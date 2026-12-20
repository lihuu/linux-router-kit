use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use flate2::Compression;
use flate2::read::{DeflateDecoder, GzDecoder};
use flate2::write::{DeflateEncoder, GzEncoder};
use futures::stream;
use http::HeaderMap;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use http_body_util::BodyExt;
use hudsucker::Body;
use std::io::{Read, Write};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentEncoding {
    Identity,
    Gzip,
    Deflate,
    Brotli,
    Zstd,
    Unsupported(String),
}

pub fn parse_content_encoding(headers: &HeaderMap) -> ContentEncoding {
    let Some(val) = headers.get(CONTENT_ENCODING) else {
        return ContentEncoding::Identity;
    };
    let Ok(s) = val.to_str() else {
        return ContentEncoding::Unsupported("non-utf8".to_string());
    };
    let norm = s.trim().to_ascii_lowercase();
    match norm.as_str() {
        "" | "identity" => ContentEncoding::Identity,
        "gzip" | "x-gzip" => ContentEncoding::Gzip,
        "deflate" => ContentEncoding::Deflate,
        "br" => ContentEncoding::Brotli,
        "zstd" => ContentEncoding::Zstd,
        other => ContentEncoding::Unsupported(other.to_string()),
    }
}

pub fn parse_content_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
}

pub fn is_rewritable_content_type(headers: &HeaderMap) -> bool {
    let Some(val) = headers.get(CONTENT_TYPE) else {
        return true;
    };
    let Ok(s) = val.to_str() else {
        return false;
    };
    let mime = s
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime.is_empty() {
        return true;
    }
    if mime == "text/event-stream" {
        return false;
    }
    if mime.starts_with("text/") {
        return true;
    }
    matches!(
        mime.as_str(),
        "application/json"
            | "application/javascript"
            | "application/x-javascript"
            | "application/ecmascript"
            | "application/xml"
            | "application/x-www-form-urlencoded"
            | "application/x-protobuf"
            | "application/protobuf"
    ) || mime.ends_with("+json")
        || mime.ends_with("+xml")
        || mime.starts_with("application/grpc")
}

pub fn decode_body(encoding: &ContentEncoding, input: &[u8], max_out: usize) -> Result<Bytes> {
    if input.is_empty() {
        return Ok(Bytes::new());
    }
    match encoding {
        ContentEncoding::Identity => Ok(Bytes::copy_from_slice(input)),
        ContentEncoding::Gzip => read_capped(GzDecoder::new(input), max_out)
            .map(Bytes::from)
            .context("gzip decode"),
        ContentEncoding::Deflate => read_capped(DeflateDecoder::new(input), max_out)
            .map(Bytes::from)
            .context("deflate decode"),
        ContentEncoding::Brotli => read_capped(brotli::Decompressor::new(input, 4096), max_out)
            .map(Bytes::from)
            .context("brotli decode"),
        ContentEncoding::Zstd => {
            let dec = zstd::stream::Decoder::new(input).context("zstd decoder init")?;
            read_capped(dec, max_out)
                .map(Bytes::from)
                .context("zstd decode")
        }
        ContentEncoding::Unsupported(other) => {
            anyhow::bail!("unsupported Content-Encoding: {other}")
        }
    }
}

pub fn encode_body(encoding: &ContentEncoding, input: &[u8]) -> Result<Bytes> {
    match encoding {
        ContentEncoding::Identity => Ok(Bytes::copy_from_slice(input)),
        ContentEncoding::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(input)?;
            Ok(Bytes::from(enc.finish()?))
        }
        ContentEncoding::Deflate => {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(input)?;
            Ok(Bytes::from(enc.finish()?))
        }
        ContentEncoding::Brotli => {
            let mut out = Vec::new();
            {
                let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
                enc.write_all(input)?;
            }
            Ok(Bytes::from(out))
        }
        ContentEncoding::Zstd => Ok(Bytes::from(zstd::stream::encode_all(input, 3)?)),
        ContentEncoding::Unsupported(other) => {
            anyhow::bail!("unsupported Content-Encoding for encode: {other}")
        }
    }
}

fn read_capped<R: Read>(mut reader: R, max_out: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_out {
            anyhow::bail!("decompressed body exceeds safety cap ({max_out} bytes)");
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

pub enum CollectedBody {
    Complete(Bytes),
    Oversized(Body),
}

/// Buffers a `hudsucker::Body` up to `max_bytes`.
/// If the stream exceeds `max_bytes`, returns a streaming `Body` combining the already-read
/// prefix with the remaining unbuffered frames so large downloads never cause OOM.
pub async fn collect_body_bounded(mut body: Body, max_bytes: usize) -> Result<CollectedBody> {
    let mut acc = BytesMut::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| anyhow::anyhow!("body frame error: {e}"))?;
        if let Ok(data) = frame.into_data() {
            if acc.len() + data.len() > max_bytes {
                let prefix = acc.freeze();
                let stream = stream::unfold(
                    (Some(prefix), Some(data), Some(body)),
                    |(mut prefix_opt, mut first_opt, mut body_opt)| async move {
                        if let Some(p) = prefix_opt.take()
                            && !p.is_empty()
                        {
                            return Some((
                                Ok::<Bytes, hudsucker::Error>(p),
                                (None, first_opt, body_opt),
                            ));
                        }
                        if let Some(f) = first_opt.take()
                            && !f.is_empty()
                        {
                            return Some((Ok(f), (None, None, body_opt)));
                        }
                        loop {
                            let b = body_opt.as_mut()?;
                            match b.frame().await {
                                Some(Ok(frame)) => {
                                    if let Ok(d) = frame.into_data()
                                        && !d.is_empty()
                                    {
                                        return Some((Ok(d), (None, None, body_opt)));
                                    }
                                    // Ignore trailers/empty frames and pull next frame.
                                }
                                Some(Err(e)) => {
                                    return Some((Err(e), (None, None, None)));
                                }
                                None => return None,
                            }
                        }
                    },
                );
                return Ok(CollectedBody::Oversized(Body::from_stream(stream)));
            }
            acc.extend_from_slice(&data);
        }
    }
    Ok(CollectedBody::Complete(acc.freeze()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_gzip_br_zstd_deflate() {
        let sample = b"{\"ads\":[1,2,3],\"items\":[\"hello\",\"world\"]}".repeat(10);
        for enc in [
            ContentEncoding::Gzip,
            ContentEncoding::Deflate,
            ContentEncoding::Brotli,
            ContentEncoding::Zstd,
        ] {
            let compressed = encode_body(&enc, &sample).unwrap();
            let decompressed = decode_body(&enc, &compressed, 1024 * 1024).unwrap();
            assert_eq!(decompressed.as_ref(), sample.as_slice());
        }
    }

    #[tokio::test]
    async fn oversized_body_streams_without_data_loss() {
        let chunks: Vec<Result<Bytes, hudsucker::Error>> = vec![
            Ok(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world ")),
            Ok(Bytes::from_static(b"from stream")),
        ];
        let body = Body::from_stream(stream::iter(chunks));
        match collect_body_bounded(body, 10).await.unwrap() {
            CollectedBody::Complete(_) => panic!("expected oversized"),
            CollectedBody::Oversized(mut rebuilt) => {
                let mut out = Vec::new();
                while let Some(f) = rebuilt.frame().await {
                    if let Ok(d) = f.unwrap().into_data() {
                        out.extend_from_slice(&d);
                    }
                }
                assert_eq!(&out, b"hello world from stream");
            }
        }
    }

    #[test]
    fn content_type_filter() {
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_TYPE,
            "application/json; charset=utf-8".parse().unwrap(),
        );
        assert!(is_rewritable_content_type(&h));
        h.insert(CONTENT_TYPE, "video/mp4".parse().unwrap());
        assert!(!is_rewritable_content_type(&h));
        h.insert(CONTENT_TYPE, "text/event-stream".parse().unwrap());
        assert!(!is_rewritable_content_type(&h));
    }
}
