# Security Policy

## Scope & Trust Boundaries

`linux-router-kit` manages host networking, firewalling (`nftables`), DHCP/DNS, optional proxy services, and a privileged LAN management daemon.

- **Web Console**: Intended for trusted LAN access (or explicitly ACL-restricted VPN/overlay networks). Do **not** expose ports `80`/`443`/`8443` directly to the public WAN.
- **Default Credentials**: Initial login is `admin` / `admin` and forces an immediate password change before management APIs unlock.
- **Tailscale Management**: When `tailscale_management` is enabled, restrict which tailnet devices can reach management ports using your Tailscale ACL policy rather than relying solely on the `100.64.0.0/10` range.
- **Optional `lrk-mitm`**: TLS interception uses a dual allowlist (`allowed_clients` and exact `allowed_domains`). Keep `allow_wildcard_mitm = false` unless you explicitly accept the risk, and protect `ca.key` (`0600`).
- **Secrets**: Never commit real site configs, PPPoE passwords, proxy node URIs, subscription URLs, or private keys into issues, pull requests, or repository files.

## Reporting a Vulnerability

If you discover a security vulnerability, please avoid opening a public issue with exploit details. Instead, use GitHub's **Private Vulnerability Reporting** (Security Advisories) on the repository page if enabled, or contact the maintainer privately with:

- Affected version / commit
- Reproduction steps and impact
- Any suggested fix or mitigation
