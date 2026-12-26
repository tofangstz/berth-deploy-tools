use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Result};
use berth_core::envfile::generate_hex_secret;
use berth_core::radar::RadarUiSessionInfo;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tracing::{info, warn};

use crate::server::DaemonState;

const RADAR_HTML: &str = include_str!("../assets/radar.html");
const MAX_HTTP_BYTES: usize = 64 * 1024;
const COOKIE_NAME: &str = "berth_radar_token";

struct ActiveRadarUi {
    port: u16,
    token: String,
    expires_at: DateTime<Utc>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

/// Ephemeral, disabled-by-default loopback HTTP server for the cyber-red Radar Web UI.
/// Mirrors `PgwebRegistry`: nothing listens until opened explicitly, binds `127.0.0.1`,
/// requires a one-time generated token, and shuts down automatically on TTL expiry or `--stop`.
#[derive(Clone, Default)]
pub struct RadarUiRegistry {
    active: Arc<Mutex<Option<ActiveRadarUi>>>,
}

impl RadarUiRegistry {
    /// Current session info (omits secret token so passive status checks never leak credentials).
    pub fn status(&self) -> Option<RadarUiSessionInfo> {
        let guard = self.active.lock().unwrap();
        let sess = guard.as_ref()?;
        if sess.expires_at <= Utc::now() {
            return None;
        }
        Some(RadarUiSessionInfo {
            url: format!("http://127.0.0.1:{}", sess.port),
            port: sess.port,
            launch_url: None,
            ssh_tunnel_hint: format!("ssh -L {}:127.0.0.1:{} <server>", sess.port, sess.port),
            expires_at: sess.expires_at,
        })
    }

    /// Start the ephemeral cyber-red Radar Web UI on loopback, or return the active session.
    pub async fn start(&self, state: DaemonState, ttl_minutes: u64) -> Result<RadarUiSessionInfo> {
        // If already running and not expired, return current session with launch URL.
        {
            let guard = self.active.lock().unwrap();
            if let Some(sess) = guard.as_ref() {
                if sess.expires_at > Utc::now() {
                    return Ok(RadarUiSessionInfo {
                        url: format!("http://127.0.0.1:{}", sess.port),
                        port: sess.port,
                        launch_url: Some(format!(
                            "http://127.0.0.1:{}/?token={}",
                            sess.port, sess.token
                        )),
                        ssh_tunnel_hint: format!(
                            "ssh -L {}:127.0.0.1:{} <server>",
                            sess.port, sess.port
                        ),
                        expires_at: sess.expires_at,
                    });
                }
            }
        }

        let range = state.config.radar_ui_port_range;
        let (listener, port) = bind_loopback_port(range).await?;
        let token = generate_hex_secret(16);
        let ttl_mins = ttl_minutes.clamp(5, 240);
        let expires_at = Utc::now() + chrono::Duration::minutes(ttl_mins as i64);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        {
            let mut guard = self.active.lock().unwrap();
            *guard = Some(ActiveRadarUi {
                port,
                token: token.clone(),
                expires_at,
                shutdown_tx: Some(shutdown_tx),
            });
        }

        info!(
            "Radar Web UI listening on 127.0.0.1:{} (auto-closes in {}m)",
            port, ttl_mins
        );

        let reg = self.clone();
        let token_srv = token.clone();
        let state_srv = state.clone();
        tokio::spawn(async move {
            let ttl_sleep = tokio::time::sleep(Duration::from_secs(ttl_mins * 60));
            tokio::pin!(ttl_sleep);

            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("Radar Web UI on 127.0.0.1:{} stopped by operator", port);
                        break;
                    }
                    _ = &mut ttl_sleep => {
                        info!("Radar Web UI on 127.0.0.1:{} closed (TTL expired)", port);
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _)) => {
                                let st = state_srv.clone();
                                let tok = token_srv.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = handle_http_conn(stream, st, &tok, expires_at).await {
                                        warn!("radar_ui connection error: {}", e);
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("radar_ui accept error: {}", e);
                                break;
                            }
                        }
                    }
                }
            }

            let mut guard = reg.active.lock().unwrap();
            if guard.as_ref().is_some_and(|s| s.port == port) {
                *guard = None;
            }
        });

        Ok(RadarUiSessionInfo {
            url: format!("http://127.0.0.1:{}", port),
            port,
            launch_url: Some(format!("http://127.0.0.1:{}/?token={}", port, token)),
            ssh_tunnel_hint: format!("ssh -L {}:127.0.0.1:{} <server>", port, port),
            expires_at,
        })
    }

    pub fn stop(&self) -> bool {
        let mut guard = self.active.lock().unwrap();
        if let Some(mut sess) = guard.take() {
            if let Some(tx) = sess.shutdown_tx.take() {
                let _ = tx.send(());
            }
            true
        } else {
            false
        }
    }
}

async fn bind_loopback_port(range: (u16, u16)) -> Result<(TcpListener, u16)> {
    for port in range.0..=range.1 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            return Ok((listener, port));
        }
    }
    bail!(
        "no free loopback port available in radarUiPortRange {}..={}",
        range.0,
        range.1
    )
}

struct HttpRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end;

    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await??;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("unexpected EOF reading HTTP headers");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HTTP_BYTES {
            bail!("HTTP request too large");
        }
    }

    let head_str = std::str::from_utf8(&buf[..header_end])?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or("").to_string();
    let target = req_parts.next().unwrap_or("/");

    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };

    let mut query = HashMap::new();
    if let Some(q) = raw_query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                query.insert(percent_decode(k), percent_decode(v));
            }
        }
    }

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if header_end + 4 + content_len > MAX_HTTP_BYTES {
        bail!("HTTP body exceeds limit");
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await??;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Ok(Some(HttpRequest {
        method,
        path: raw_path.to_string(),
        query,
        headers,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_cookie<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    let cookie_hdr = headers.get("cookie")?;
    for part in cookie_hdr.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

fn is_authorized(req: &HttpRequest, expected_token: &str) -> (bool, bool) {
    if let Some(auth) = req.headers.get("authorization") {
        if let Some(bearer) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            if constant_time_eq(bearer.trim(), expected_token) {
                return (true, false);
            }
        }
    }
    if let Some(cookie_tok) = extract_cookie(&req.headers, COOKIE_NAME) {
        if constant_time_eq(cookie_tok, expected_token) {
            return (true, false);
        }
    }
    if req.method == "GET" && req.path == "/" {
        if let Some(q_tok) = req.query.get("token") {
            if constant_time_eq(q_tok.trim(), expected_token) {
                return (true, true);
            }
        }
    }
    (false, false)
}

#[derive(Deserialize)]
struct MaintBody {
    enabled: bool,
    #[serde(default)]
    reason: Option<String>,
}

async fn handle_http_conn(
    mut stream: TcpStream,
    state: DaemonState,
    expected_token: &str,
    expires_at: DateTime<Utc>,
) -> Result<()> {
    let Some(req) = read_http_request(&mut stream).await? else {
        return Ok(());
    };

    let (authed, set_cookie) = is_authorized(&req, expected_token);
    if !authed {
        let body = serde_json::json!({
            "error": "Unauthorized. Open the launch URL printed by `berth-deploy radar ui`."
        })
        .to_string();
        write_response(&mut stream, 401, "application/json", body.as_bytes(), None).await?;
        return Ok(());
    }

    // Defense-in-depth for mutating POST endpoints: require custom header or Bearer auth
    if req.method == "POST" {
        let has_bearer = req.headers.contains_key("authorization");
        let has_custom = req.headers.get("x-radar-action").is_some_and(|v| v == "1");
        if !has_bearer && !has_custom {
            let body = serde_json::json!({ "error": "Missing X-Radar-Action header" }).to_string();
            write_response(&mut stream, 403, "application/json", body.as_bytes(), None).await?;
            return Ok(());
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            let extra = if set_cookie {
                Some(format!(
                    "Set-Cookie: {}={}; Path=/; HttpOnly; SameSite=Strict\r\n",
                    COOKIE_NAME, expected_token
                ))
            } else {
                None
            };
            write_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                RADAR_HTML.as_bytes(),
                extra.as_deref(),
            )
            .await?;
        }
        ("GET", "/api/radar/status") => {
            let reports = state.collect_radar_reports(None)?;
            let body = serde_json::json!({
                "expiresAt": expires_at.to_rfc3339(),
                "generatedAt": Utc::now().to_rfc3339(),
                "reports": reports,
            })
            .to_string();
            write_response(&mut stream, 200, "application/json", body.as_bytes(), None).await?;
        }
        ("POST", p) if p.starts_with("/api/radar/scan/") => {
            let proj = percent_decode(p.trim_start_matches("/api/radar/scan/"));
            match state.start_radar_scan_job(proj, true).await {
                Ok((job_id, project, action)) => {
                    let body = serde_json::json!({
                        "jobId": job_id,
                        "project": project,
                        "action": action,
                    })
                    .to_string();
                    write_response(&mut stream, 202, "application/json", body.as_bytes(), None)
                        .await?;
                }
                Err(e) => {
                    let body = serde_json::json!({ "error": format!("{:#}", e) }).to_string();
                    write_response(&mut stream, 400, "application/json", body.as_bytes(), None)
                        .await?;
                }
            }
        }
        ("POST", p) if p.starts_with("/api/radar/maintenance/") => {
            let proj = percent_decode(p.trim_start_matches("/api/radar/maintenance/"));
            let parsed: Result<MaintBody, _> = serde_json::from_slice(&req.body);
            match parsed {
                Ok(m) => match state
                    .set_project_maintenance(&proj, m.enabled, m.reason)
                    .await
                {
                    Ok(()) => {
                        let body = serde_json::json!({
                            "ok": true,
                            "project": proj,
                            "maintenanceActive": m.enabled,
                        })
                        .to_string();
                        write_response(&mut stream, 200, "application/json", body.as_bytes(), None)
                            .await?;
                    }
                    Err(e) => {
                        let body = serde_json::json!({ "error": format!("{:#}", e) }).to_string();
                        write_response(&mut stream, 400, "application/json", body.as_bytes(), None)
                            .await?;
                    }
                },
                Err(e) => {
                    let body =
                        serde_json::json!({ "error": format!("invalid JSON: {}", e) }).to_string();
                    write_response(&mut stream, 400, "application/json", body.as_bytes(), None)
                        .await?;
                }
            }
        }
        ("POST", p) if p.starts_with("/api/radar/cancel-grace/") => {
            let proj = percent_decode(p.trim_start_matches("/api/radar/cancel-grace/"));
            let cancelled = state.cancel_maintenance_grace(&proj).await;
            let body = serde_json::json!({
                "ok": true,
                "project": proj,
                "cancelled": cancelled,
            })
            .to_string();
            write_response(&mut stream, 200, "application/json", body.as_bytes(), None).await?;
        }
        _ => {
            let body = serde_json::json!({ "error": "Not found" }).to_string();
            write_response(&mut stream, 404, "application/json", body.as_bytes(), None).await?;
        }
    }

    Ok(())
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: Option<&str>,
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let csp = "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'";
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {}\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len(),
        csp
    );
    if let Some(ex) = extra_headers {
        head.push_str(ex);
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use berth_core::server_config::ServerConfig;

    #[tokio::test]
    async fn radar_ui_enforces_token_serves_html_and_shuts_down_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = ServerConfig {
            projects_dir: tmp.path().join("projects"),
            data_dir: tmp.path().join("data"),
            socket_path: tmp.path().join("daemon.sock"),
            radar_ui_port_range: (18981, 18990),
            ..ServerConfig::default()
        };
        let state = DaemonState::new(cfg).unwrap();
        assert!(state.radar_ui.status().is_none());

        let info = state.radar_ui.start(state.clone(), 15).await.unwrap();
        let launch_url = info.launch_url.clone().unwrap();
        let token = launch_url.split("token=").nth(1).unwrap().to_string();

        let client = reqwest::Client::new();

        // 1. Unauthenticated -> 401
        let unauth = client.get(&info.url).send().await.unwrap();
        assert_eq!(unauth.status().as_u16(), 401);

        // 2. Launch URL with one-time token -> 200 cyber-red HTML + HttpOnly cookie
        let html_resp = client.get(&launch_url).send().await.unwrap();
        assert_eq!(html_resp.status().as_u16(), 200);
        let set_cookie = html_resp
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let html = html_resp.text().await.unwrap();
        assert!(html.contains("BERTH <span>//</span> RADAR"));
        assert!(html.contains("#ff2a55"));

        // 3. Bearer auth on status API -> 200 JSON
        let api_resp = client
            .get(format!("{}/api/radar/status", info.url))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(api_resp.status().as_u16(), 200);
        let json: serde_json::Value = api_resp.json().await.unwrap();
        assert!(json.get("reports").unwrap().is_array());

        // 4. Stop releases the loopback port cleanly
        assert!(state.radar_ui.stop());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(state.radar_ui.status().is_none());
        let after = client.get(&info.url).send().await;
        assert!(after.is_err(), "stopped radar_ui must refuse connections");
    }
}
