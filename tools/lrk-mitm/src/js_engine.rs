use anyhow::{Context, Result};
use rquickjs::{
    Array, Context as JsContext, Ctx, Object, Runtime, TypedArray, Value, function::Func,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct PersistentStore {
    path: PathBuf,
    data: Arc<Mutex<HashMap<String, String>>>,
}

impl PersistentStore {
    pub fn load_or_new(path: PathBuf) -> Self {
        let map = if path.exists() {
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str::<HashMap<String, String>>(&s).ok())
                .unwrap_or_default()
        } else {
            HashMap::new()
        };
        Self {
            path,
            data: Arc::new(Mutex::new(map)),
        }
    }

    pub fn read(&self, key: &str) -> Option<String> {
        self.data.lock().ok()?.get(key).cloned()
    }

    pub fn write(&self, value: &str, key: &str) -> bool {
        let Ok(mut guard) = self.data.lock() else {
            return false;
        };
        guard.insert(key.to_string(), value.to_string());
        let snapshot = guard.clone();
        drop(guard);
        self.persist(&snapshot).is_ok()
    }

    pub fn remove(&self, key: &str) -> bool {
        let Ok(mut guard) = self.data.lock() else {
            return false;
        };
        guard.remove(key);
        let snapshot = guard.clone();
        drop(guard);
        self.persist(&snapshot).is_ok()
    }

    fn persist(&self, snapshot: &HashMap<String, String>) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("tmp");
        let bytes = serde_json::to_vec_pretty(snapshot)?;
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct JsRequestInput {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct JsResponseInput {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SyntheticResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct JsDoneResult {
    pub url: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub headers: Option<HashMap<String, String>>,
    pub body: Option<Vec<u8>>,
    pub short_circuit_response: Option<SyntheticResponse>,
}

#[allow(clippy::too_many_arguments)]
pub fn run_script_blocking(
    script_name: &str,
    script_source: &str,
    argument: &str,
    req: JsRequestInput,
    resp: Option<JsResponseInput>,
    store: PersistentStore,
    timeout_ms: u64,
    memory_limit_bytes: usize,
) -> Result<Option<JsDoneResult>> {
    let rt = Runtime::new().context("failed to create QuickJS runtime")?;
    rt.set_memory_limit(memory_limit_bytes);

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    let js_ctx = JsContext::full(&rt).context("failed to create QuickJS context")?;
    let done_slot: Arc<Mutex<Option<JsDoneResult>>> = Arc::new(Mutex::new(None));

    let eval_res: Result<()> = js_ctx.with(|ctx| {
        let globals = ctx.globals();

        // $request
        let req_obj = build_request_object(&ctx, &req)?;
        globals.set("$request", req_obj)?;

        // $response
        if let Some(ref r) = resp {
            let resp_obj = build_response_object(&ctx, r)?;
            globals.set("$response", resp_obj)?;
        }

        // $argument
        globals.set("$argument", argument)?;

        // $environment
        let env_obj = Object::new(ctx.clone())?;
        env_obj.set("surge-version", "5.0.0")?;
        env_obj.set("system", "Linux")?;
        env_obj.set("lrk-mitm", true)?;
        globals.set("$environment", env_obj)?;

        // $persistentStore (Surge) & $prefs (Quantumult X)
        let store_r = store.clone();
        let store_w = store.clone();
        let ps_obj = Object::new(ctx.clone())?;
        ps_obj.set(
            "read",
            Func::new(move |key: String| -> Option<String> { store_r.read(&key) }),
        )?;
        ps_obj.set(
            "write",
            Func::new(move |val: String, key: String| -> bool { store_w.write(&val, &key) }),
        )?;
        globals.set("$persistentStore", ps_obj)?;

        let prefs_r = store.clone();
        let prefs_w = store.clone();
        let prefs_rm = store.clone();
        let prefs_obj = Object::new(ctx.clone())?;
        prefs_obj.set(
            "valueForKey",
            Func::new(move |key: String| -> Option<String> { prefs_r.read(&key) }),
        )?;
        prefs_obj.set(
            "setValueForKey",
            Func::new(move |val: String, key: String| -> bool { prefs_w.write(&val, &key) }),
        )?;
        prefs_obj.set(
            "removeValueForKey",
            Func::new(move |key: String| -> bool { prefs_rm.remove(&key) }),
        )?;
        globals.set("$prefs", prefs_obj)?;

        // console.{log,info,warn,error}
        let console_obj = Object::new(ctx.clone())?;
        let name_log = script_name.to_string();
        console_obj.set(
            "log",
            Func::new(move |msg: String| {
                tracing::debug!(script = %name_log, "[JS] {}", msg);
            }),
        )?;
        let name_info = script_name.to_string();
        console_obj.set(
            "info",
            Func::new(move |msg: String| {
                tracing::info!(script = %name_info, "[JS] {}", msg);
            }),
        )?;
        let name_warn = script_name.to_string();
        console_obj.set(
            "warn",
            Func::new(move |msg: String| {
                tracing::warn!(script = %name_warn, "[JS] {}", msg);
            }),
        )?;
        let name_err = script_name.to_string();
        console_obj.set(
            "error",
            Func::new(move |msg: String| {
                tracing::warn!(script = %name_err, "[JS ERROR] {}", msg);
            }),
        )?;
        globals.set("console", console_obj)?;

        // $notification.post
        let notif_obj = Object::new(ctx.clone())?;
        let name_notif = script_name.to_string();
        notif_obj.set(
            "post",
            Func::new(
                move |title: String, sub: Option<String>, body: Option<String>| {
                    tracing::info!(
                        script = %name_notif,
                        title = %title,
                        subtitle = %sub.unwrap_or_default(),
                        body = %body.unwrap_or_default(),
                        "[JS $notification.post]"
                    );
                },
            ),
        )?;
        globals.set("$notification", notif_obj)?;

        // $done(obj)
        let done_capture = Arc::clone(&done_slot);
        let done_fn = Func::new(move |val: Option<Value<'_>>| {
            let parsed = parse_done_value(val);
            if let Ok(mut guard) = done_capture.lock()
                && guard.is_none()
            {
                *guard = parsed;
            }
        });
        globals.set("$done", done_fn)?;

        // Wrap script in an IIFE so top-level `const`/`let` do not collide across modules
        // if anything is inspected, and capture exceptions cleanly.
        if let Err(e) = ctx.eval::<Value<'_>, _>(script_source) {
            let err_detail = if e.is_exception() {
                let exc = ctx.catch();
                format_js_exception(&ctx, exc)
            } else {
                format!("{e}")
            };
            anyhow::bail!("JS execution failed in `{script_name}`: {err_detail}");
        }
        // Drain any microtasks (Promises) while the interrupt handler enforces timeout_ms.
        if let Err(e) = ctx.drain_jobs() {
            anyhow::bail!("JS pending job failed in `{script_name}`: {e}");
        }
        Ok(())
    });

    eval_res?;

    let result = done_slot.lock().ok().and_then(|mut g| g.take());
    Ok(result)
}

pub fn validate_script_syntax(script_path: &Path, script_source: &str) -> Result<()> {
    let rt = Runtime::new().context("failed to create QuickJS runtime")?;
    let ctx = JsContext::full(&rt).context("failed to create QuickJS context")?;
    ctx.with(|ctx| {
        // Parse/compile without running side effects by wrapping in `new Function(...)` or compile-only.
        let escaped = serde_json::to_string(script_source)?;
        let check_code = format!("new Function({escaped});");
        if let Err(e) = ctx.eval::<Value<'_>, _>(check_code.as_str()) {
            let detail = if e.is_exception() {
                let exc = ctx.catch();
                format_js_exception(&ctx, exc)
            } else {
                format!("{e}")
            };
            anyhow::bail!("syntax error in {}: {detail}", script_path.display());
        }
        Ok(())
    })
}

fn build_request_object<'js>(
    ctx: &Ctx<'js>,
    req: &JsRequestInput,
) -> rquickjs::Result<Object<'js>> {
    let obj = Object::new(ctx.clone())?;
    obj.set("url", req.url.as_str())?;
    obj.set("method", req.method.as_str())?;
    obj.set("headers", build_headers_object(ctx, &req.headers)?)?;
    if !req.body.is_empty() {
        obj.set("body", String::from_utf8_lossy(&req.body).as_ref())?;
        let ta = TypedArray::<u8>::new(ctx.clone(), req.body.clone())?;
        obj.set("bodyBytes", ta)?;
    } else {
        obj.set("body", "")?;
        let ta = TypedArray::<u8>::new(ctx.clone(), Vec::<u8>::new())?;
        obj.set("bodyBytes", ta)?;
    }
    Ok(obj)
}

fn build_response_object<'js>(
    ctx: &Ctx<'js>,
    resp: &JsResponseInput,
) -> rquickjs::Result<Object<'js>> {
    let obj = Object::new(ctx.clone())?;
    obj.set("status", resp.status as i32)?;
    obj.set("statusCode", resp.status as i32)?;
    obj.set("headers", build_headers_object(ctx, &resp.headers)?)?;
    obj.set("body", String::from_utf8_lossy(&resp.body).as_ref())?;
    let ta = TypedArray::<u8>::new(ctx.clone(), resp.body.clone())?;
    obj.set("bodyBytes", ta)?;
    Ok(obj)
}

fn build_headers_object<'js>(
    ctx: &Ctx<'js>,
    headers: &[(String, String)],
) -> rquickjs::Result<Object<'js>> {
    let obj = Object::new(ctx.clone())?;
    for (k, v) in headers {
        obj.set(k.as_str(), v.as_str())?;
    }
    Ok(obj)
}

fn parse_done_value(val: Option<Value<'_>>) -> Option<JsDoneResult> {
    let val = val?;
    let obj = val.into_object()?;

    let mut out = JsDoneResult::default();
    if let Ok(u) = obj.get::<_, Option<String>>("url") {
        out.url = u;
    }
    if let Ok(m) = obj.get::<_, Option<String>>("method") {
        out.method = m;
    }
    if let Ok(s) = obj.get::<_, Option<Value<'_>>>("status") {
        out.status = parse_status_value(s);
    }
    if out.status.is_none()
        && let Ok(s) = obj.get::<_, Option<Value<'_>>>("statusCode")
    {
        out.status = parse_status_value(s);
    }
    if let Ok(Some(h_obj)) = obj.get::<_, Option<Object<'_>>>("headers") {
        out.headers = Some(extract_headers_map(&h_obj));
    }
    out.body = extract_body_bytes(&obj);

    if let Ok(Some(resp_obj)) = obj.get::<_, Option<Object<'_>>>("response") {
        let status = resp_obj
            .get::<_, Option<Value<'_>>>("status")
            .ok()
            .and_then(parse_status_value)
            .or_else(|| {
                resp_obj
                    .get::<_, Option<Value<'_>>>("statusCode")
                    .ok()
                    .and_then(parse_status_value)
            })
            .unwrap_or(200);
        let headers = resp_obj
            .get::<_, Option<Object<'_>>>("headers")
            .ok()
            .flatten()
            .map(|h| extract_headers_map(&h))
            .unwrap_or_default();
        let body = extract_body_bytes(&resp_obj).unwrap_or_default();
        out.short_circuit_response = Some(SyntheticResponse {
            status,
            headers,
            body,
        });
    }

    Some(out)
}

fn parse_status_value(val: Option<Value<'_>>) -> Option<u16> {
    let val = val?;
    if let Some(n) = val.as_int() {
        return u16::try_from(n).ok();
    }
    if let Some(n) = val.as_float() {
        return u16::try_from(n as i64).ok();
    }
    if let Some(s) = val.as_string().and_then(|js| js.to_string().ok()) {
        // Handle "HTTP/1.1 200 OK" or "200"
        for tok in s.split_whitespace() {
            if let Ok(code) = tok.parse::<u16>()
                && (100..600).contains(&code)
            {
                return Some(code);
            }
        }
    }
    None
}

fn extract_headers_map(obj: &Object<'_>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for item in obj.props::<String, Value<'_>>().flatten() {
        let (k, v) = item;
        if let Some(s) = v.as_string().and_then(|js| js.to_string().ok()) {
            map.insert(k, s);
        } else if let Some(n) = v.as_int() {
            map.insert(k, n.to_string());
        } else if let Some(b) = v.as_bool() {
            map.insert(k, b.to_string());
        }
    }
    map
}

fn typed_array_to_vec(val: &Value<'_>) -> Option<Vec<u8>> {
    let ta = val
        .clone()
        .into_object()
        .and_then(|o| TypedArray::<u8>::from_object(o).ok())?;
    // SAFETY: JS execution is paused inside `$done` and we immediately copy the slice out
    // without re-entering the QuickJS runtime.
    unsafe { ta.as_bytes() }.map(|bytes| bytes.to_vec())
}

fn extract_body_bytes(obj: &Object<'_>) -> Option<Vec<u8>> {
    if let Ok(Some(val)) = obj.get::<_, Option<Value<'_>>>("bodyBytes") {
        if let Some(bytes) = typed_array_to_vec(&val) {
            return Some(bytes);
        }
        if let Some(arr) = val.into_array() {
            return extract_number_array(&arr);
        }
    }
    if let Ok(Some(body_val)) = obj.get::<_, Option<Value<'_>>>("body") {
        if let Some(s) = body_val.as_string().and_then(|js| js.to_string().ok()) {
            return Some(s.into_bytes());
        }
        if let Some(bytes) = typed_array_to_vec(&body_val) {
            return Some(bytes);
        }
    }
    None
}

fn extract_number_array(arr: &Array<'_>) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(arr.len());
    for i in 0..arr.len() {
        let v: i32 = arr.get(i).ok()?;
        out.push((v & 0xff) as u8);
    }
    Some(out)
}

fn format_js_exception<'js>(_ctx: &Ctx<'js>, exc: Value<'js>) -> String {
    if let Some(obj) = exc.as_object() {
        let msg = obj
            .get::<_, String>("message")
            .unwrap_or_else(|_| "unknown JS error".to_string());
        let stack = obj.get::<_, String>("stack").unwrap_or_default();
        if stack.is_empty() {
            msg
        } else {
            format!("{msg}\n{stack}")
        }
    } else if let Some(s) = exc.as_string().and_then(|s| s.to_string().ok()) {
        s
    } else {
        "unknown JS exception".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quickjs_es2020_json_rewrite_and_store() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PersistentStore::load_or_new(tmp.path().join("store.json"));
        let script = r#"
            const obj = JSON.parse($response.body);
            const count = obj?.items?.length ?? 0;
            const prev = $persistentStore.read("seen") ?? "0";
            $persistentStore.write(String(Number(prev) + count), "seen");
            obj.items = (obj.items || []).filter(i => !i.is_ad);
            obj.arg = $argument;
            $done({ body: JSON.stringify(obj) });
        "#;
        let out = run_script_blocking(
            "test-filter",
            script,
            "strict=1",
            JsRequestInput {
                url: "https://api.example.com/feed".to_string(),
                method: "GET".to_string(),
                headers: vec![],
                body: vec![],
            },
            Some(JsResponseInput {
                status: 200,
                headers: vec![("content-type".to_string(), "application/json".to_string())],
                body: br#"{"items":[{"id":1,"is_ad":true},{"id":2,"is_ad":false}]}"#.to_vec(),
            }),
            store.clone(),
            100,
            16 * 1024 * 1024,
        )
        .unwrap()
        .unwrap();

        let body_str = String::from_utf8(out.body.unwrap()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&body_str).unwrap();
        assert_eq!(parsed["items"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["items"][0]["id"], 2);
        assert_eq!(parsed["arg"], "strict=1");
        assert_eq!(store.read("seen").as_deref(), Some("2"));
    }

    #[test]
    fn quickjs_uint8array_bodybytes_works() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PersistentStore::load_or_new(tmp.path().join("store.json"));
        let script = r#"
            const bytes = new Uint8Array($response.bodyBytes);
            bytes[0] = 0x42;
            $done({ bodyBytes: bytes });
        "#;
        let out = run_script_blocking(
            "bytes-test",
            script,
            "",
            JsRequestInput {
                url: "https://api.example.com/pb".to_string(),
                method: "POST".to_string(),
                headers: vec![],
                body: vec![],
            },
            Some(JsResponseInput {
                status: 200,
                headers: vec![],
                body: vec![0x01, 0x02, 0x03],
            }),
            store,
            100,
            16 * 1024 * 1024,
        )
        .unwrap()
        .unwrap();
        assert_eq!(out.body.unwrap(), vec![0x42, 0x02, 0x03]);
    }

    #[test]
    fn quickjs_timeout_aborts_infinite_loop() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PersistentStore::load_or_new(tmp.path().join("store.json"));
        let start = Instant::now();
        let res = run_script_blocking(
            "loop-test",
            "while (true) {}",
            "",
            JsRequestInput {
                url: "https://api.example.com/".to_string(),
                method: "GET".to_string(),
                headers: vec![],
                body: vec![],
            },
            None,
            store,
            50,
            16 * 1024 * 1024,
        );
        assert!(res.is_err());
        assert!(start.elapsed() < Duration::from_millis(500));
    }
}
