//! Single-request HTTP/1.1 connections matching the slot CLI's captured Bun/axios OAuth wire
//! format (ASCII header order, exact casing, JSON key order, and gzip/deflate/br decoding).
//! No redirect, ambient proxy, or implicit HTTP retry.

use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use hyper::header::{HeaderName, HeaderValue};
use hyper::HeaderMap;
use proxy_core::{ProxyDialer, TunnelStream};
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;

use super::credential::Credential;
use super::{
    WorkerExecutor, WorkerOp, WorkerTarget, error, failure, normalize_panel_cli_version,
    normalize_panel_oauth_user_agent, read_existing_worker_config, resolve_panel_oauth_egress,
};
use crate::{contract::CLIENT_ID, credfile, js, mode};

const API: &str = "api.anthropic.com";
const TOKEN: &str = "platform.claude.com";
const MAX_BODY: usize = 4 << 20;
const MAX_HEADER_BYTES: usize = 64 << 10;
const TRANSPORT: &str = "upstream_transport_error";

/// Bundled axios User-Agent sent by official Claude Code (`refreshOAuthToken` / `getOauthProfile`).
const CLI_AXIOS_UA: &str = "axios/1.22.0";
const CLI_ACCEPT: &str = "application/json, text/plain, */*";
const CLI_ACCEPT_ENCODING: &str = "gzip, compress, deflate, br";
const CLI_OAUTH_BETA: &str = "oauth-2025-04-20";
const CLI_ANTHROPIC_VERSION: &str = "2023-06-01";

/// `CLAUDE_AI_OAUTH_SCOPES` requested by subscriber OAuth refresh calls.
const DEFAULT_REFRESH_SCOPES: [&str; 5] = [
    "user:profile",
    "user:inference",
    "user:sessions:claude_code",
    "user:mcp_servers",
    "user:file_upload",
];

/// Bun/BoringSSL-aligned TLS cipher-suite order (AES-128-GCM first on TLS 1.3 and ECDHE).
static TLS: LazyLock<Result<Arc<rustls::ClientConfig>, rustls::Error>> = LazyLock::new(|| {
    use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![X25519, SECP256R1, SECP384R1];
    let order = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
    ];
    provider
        .cipher_suites
        .sort_by_key(|suite| order.iter().position(|&id| id == u16::from(suite.suite())));
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
});

#[derive(Serialize)]
struct RefreshBody<'a> {
    grant_type: &'static str,
    refresh_token: &'a str,
    client_id: &'static str,
    scope: String,
}

#[derive(Serialize)]
struct ResetRedeemBody<'a> {
    program: &'static str,
    grant_id: &'a str,
    request_id: &'a str,
}

struct WireRequest {
    method: &'static str,
    path: String,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

pub(super) struct Client {
    pub file: PathBuf,
    pub skew_ms: i64,
    proxy: Option<ProxyDialer>,
    cli_external: String,
    cli_code: String,
    user_agent: String,
    #[cfg(test)]
    test_addr: Option<std::net::SocketAddr>,
}

pub(super) struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    headers: HeaderMap,
}

pub(super) struct TransportError {
    pub submitted: bool,
    pub code: &'static str,
    pub status: u16,
}

fn refresh_scope(scopes: &[String]) -> String {
    if scopes.is_empty() || scopes.iter().any(|s| s == "user:inference") {
        DEFAULT_REFRESH_SCOPES.join(" ")
    } else {
        scopes.join(" ")
    }
}

fn clean_header_value(v: &str) -> Result<String, &'static str> {
    if v.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(TRANSPORT);
    }
    Ok(v.to_owned())
}

impl Client {
    pub fn new(_executor: &WorkerExecutor, target: &WorkerTarget) -> Result<Self, Value> {
        let home = target
            .home_dir
            .as_deref()
            .ok_or_else(|| error("credential_required", 0))?;
        let file = credfile::assert_safe_slot_credential_paths(home)
            .map_err(|e| failure(&e.code, Some(&e.message)))?;
        let egress = resolve_panel_oauth_egress(&target.egress)
            .map_err(|e| failure(&e.code, Some(&e.message)))?;
        let proxy = if !egress.proxy_url.trim().is_empty() {
            Some(
                ProxyDialer::new(&egress.proxy_url, Duration::from_secs(30), None, cfg!(test))
                    .map_err(|_| error("config_failed", 0))?,
            )
        } else if egress.egress_mode == "transparent" && !egress.proxy_required {
            None
        } else {
            return Err(error("proxy_required", 0));
        };
        // Only these three fields are trusted from the slot. The two HTTPS origins are fixed.
        let existing = home.parent().and_then(read_existing_worker_config);
        let get = |key: &str| existing.as_ref().and_then(|map| map.get(key));
        let version = normalize_panel_cli_version(get("cli_version"));
        let skew = js::to_number(get("refresh_skew_seconds"));
        Ok(Self {
            file: super::path_resolve(&file),
            skew_ms: if skew > 0.0 {
                (skew * 1000.0) as i64
            } else {
                300_000
            },
            proxy,
            cli_external: format!("claude-cli/{version} (external, cli)"),
            cli_code: format!("claude-code/{version}"),
            user_agent: normalize_panel_oauth_user_agent(get("oauth_user_agent")),
            #[cfg(test)]
            test_addr: _executor.test_addr,
        })
    }

    /// `POST /v1/oauth/token` matching official Claude Code's Bun/axios capture:
    /// ASCII caller headers, then `Connection`, `Host`, `Content-Length`, and JS key order
    /// (`grant_type`, `refresh_token`, `client_id`, `scope`).
    pub async fn token(
        &self,
        token: &str,
        scopes: &[String],
        deadline: Instant,
    ) -> Result<Response, TransportError> {
        let body = serde_json::to_vec(&RefreshBody {
            grant_type: "refresh_token",
            refresh_token: token,
            client_id: CLIENT_ID,
            scope: refresh_scope(scopes),
        })
        .map_err(|_| TransportError {
            submitted: false,
            code: TRANSPORT,
            status: 0,
        })?;
        let req = WireRequest {
            method: "POST",
            path: "/v1/oauth/token".into(),
            headers: vec![
                ("Accept", CLI_ACCEPT.into()),
                ("Accept-Encoding", CLI_ACCEPT_ENCODING.into()),
                ("Content-Type", "application/json".into()),
                ("User-Agent", CLI_AXIOS_UA.into()),
                ("Connection", "keep-alive".into()),
                ("Host", TOKEN.into()),
                ("Content-Length", body.len().to_string()),
            ],
            body,
        };
        self.send(TOKEN, req, 1 << 20, deadline).await
    }

    pub async fn query(&self, op: WorkerOp, input: Option<&Value>, deadline: Instant) -> Value {
        let (path, body) = match op {
            WorkerOp::Usage => ("/api/oauth/usage".into(), Vec::new()),
            WorkerOp::Profile => ("/api/oauth/profile".into(), Vec::new()),
            WorkerOp::Models => ("/v1/models?limit=1000".into(), Vec::new()),
            WorkerOp::ResetStatus => (
                "/api/oauth/usage?cedar_ember=1&skip_spend=1".into(),
                Vec::new(),
            ),
            WorkerOp::ResetRedeem => match input.and_then(redeem) {
                Some(request) => request,
                None => return error("invalid_arguments", 0),
            },
            _ => return error("worker_op_invalid", 0),
        };
        let Some(cred) = Credential::load(&self.file).filter(|c| !c.access.is_empty()) else {
            return error("credential_required", 0);
        };
        let reset = matches!(op, WorkerOp::ResetStatus | WorkerOp::ResetRedeem);
        let ua = match op {
            WorkerOp::Profile => CLI_AXIOS_UA,
            WorkerOp::ResetStatus | WorkerOp::ResetRedeem => &self.cli_external,
            WorkerOp::Usage => {
                if self.user_agent.is_empty() {
                    &self.cli_code
                } else {
                    &self.user_agent
                }
            }
            WorkerOp::Models => {
                if self.user_agent.is_empty() {
                    &self.cli_external
                } else {
                    &self.user_agent
                }
            }
            _ => &self.cli_external,
        };

        // Exact Bun HTTP/1.1 header order (ASCII caller headers, then Connection, Host, Content-Length).
        // `profile` is plain axios (no anthropic-beta / anthropic-version); `usage` omits
        // anthropic-version and uses lower-case `anthropic-beta`; `models` keeps anthropic-version;
        // `reset-*` keeps `claude-cli/<v> (external, cli)` + lower-case `anthropic-beta` & `x-app`.
        let mut headers: Vec<(&'static str, String)> = Vec::with_capacity(11);
        headers.push(("Accept", CLI_ACCEPT.into()));
        headers.push(("Accept-Encoding", CLI_ACCEPT_ENCODING.into()));
        if cred.scheme == mode::AUTH_SCHEME_BEARER {
            headers.push(("Authorization", format!("Bearer {}", cred.access)));
        }
        headers.push(("Content-Type", "application/json".into()));
        headers.push(("User-Agent", ua.to_owned()));
        if op != WorkerOp::Profile {
            headers.push(("anthropic-beta", CLI_OAUTH_BETA.into()));
        }
        if op == WorkerOp::Models {
            headers.push(("anthropic-version", CLI_ANTHROPIC_VERSION.into()));
        }
        if cred.scheme == mode::AUTH_SCHEME_X_API_KEY {
            headers.push(("x-api-key", cred.access));
        }
        if reset {
            headers.push(("x-app", "cli".into()));
        }
        headers.push(("Connection", "keep-alive".into()));
        headers.push(("Host", API.into()));
        if !body.is_empty() {
            headers.push(("Content-Length", body.len().to_string()));
        }

        let req = WireRequest {
            method: if body.is_empty() { "GET" } else { "POST" },
            path,
            headers,
            body,
        };
        match self.send(API, req, MAX_BODY, deadline).await {
            Ok(response) => response.envelope(),
            Err(e) => error(e.code, e.status),
        }
    }

    async fn send(
        &self,
        host: &'static str,
        request: WireRequest,
        limit: usize,
        deadline: Instant,
    ) -> Result<Response, TransportError> {
        let mut state = TransportError {
            submitted: false,
            code: TRANSPORT,
            status: 0,
        };
        let send = async {
            #[cfg(test)]
            if let Some(addr) = self.test_addr {
                let stream = self.connect(&addr.to_string()).await?;
                return exchange(stream, request, limit, &mut state).await;
            }
            let stream = self.connect(&format!("{host}:443")).await?;
            let tls = TLS.as_ref().map_err(|_| "config_failed")?;
            let server = host.try_into().map_err(|_| "config_failed")?;
            let stream = TlsConnector::from(tls.clone())
                .connect(server, stream)
                .await
                .map_err(|_| TRANSPORT)?;
            exchange(stream, request, limit, &mut state).await
        };
        match timeout_at(deadline, send).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(code)) => Err(TransportError { code, ..state }),
            Err(_) => Err(TransportError {
                code: "worker_timeout",
                ..state
            }),
        }
    }

    async fn connect(&self, target: &str) -> Result<TunnelStream, &'static str> {
        match &self.proxy {
            Some(proxy) => proxy
                .dial(target, None, None)
                .await
                .map_err(|_| "proxy_required"),
            None => TcpStream::connect(target)
                .await
                .map(TunnelStream::from_tcp)
                .map_err(|_| TRANSPORT),
        }
    }
}

fn serialize_wire_request(request: &WireRequest) -> Result<Vec<u8>, &'static str> {
    if request.path.is_empty()
        || request
            .path
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b' '))
    {
        return Err(TRANSPORT);
    }
    let mut raw = Vec::with_capacity(512 + request.body.len());
    raw.extend_from_slice(request.method.as_bytes());
    raw.push(b' ');
    raw.extend_from_slice(request.path.as_bytes());
    raw.extend_from_slice(b" HTTP/1.1\r\n");
    for (name, value) in &request.headers {
        let clean = clean_header_value(value)?;
        raw.extend_from_slice(name.as_bytes());
        raw.extend_from_slice(b": ");
        raw.extend_from_slice(clean.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(&request.body);
    Ok(raw)
}

async fn read_line_bounded<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    budget: &mut usize,
) -> Result<Vec<u8>, &'static str> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|_| TRANSPORT)?;
        if available.is_empty() {
            return Err(TRANSPORT);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if take > *budget {
                return Err(TRANSPORT);
            }
            line.extend_from_slice(&available[..take]);
            reader.consume(take);
            *budget -= take;
            return Ok(line);
        }
        let take = available.len();
        if take > *budget {
            return Err(TRANSPORT);
        }
        line.extend_from_slice(available);
        reader.consume(take);
        *budget -= take;
    }
}

async fn read_chunked_body<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut meta_budget = MAX_HEADER_BYTES;
    loop {
        let line = read_line_bounded(reader, &mut meta_budget).await?;
        let trimmed = std::str::from_utf8(&line)
            .map_err(|_| TRANSPORT)?
            .trim_end_matches(['\r', '\n']);
        let size_hex = trimmed.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| TRANSPORT)?;
        if size == 0 {
            // Drain trailer lines until empty line.
            loop {
                let trailer = read_line_bounded(reader, &mut meta_budget).await?;
                if trailer == b"\r\n" || trailer == b"\n" {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(size) > limit {
            return Err(TRANSPORT);
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .await
            .map_err(|_| TRANSPORT)?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.map_err(|_| TRANSPORT)?;
        if &crlf != b"\r\n" {
            return Err(TRANSPORT);
        }
    }
}

async fn read_to_eof_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await.map_err(|_| TRANSPORT)?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > limit {
            return Err(TRANSPORT);
        }
        out.extend_from_slice(&buf[..n]);
    }
}

fn decode_body(
    encoding: &str,
    raw: &[u8],
    limit: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut output = Vec::new();
    let read_capped = |mut decoder: Box<dyn Read + '_>, out: &mut Vec<u8>| -> Result<(), &'static str> {
        decoder
            .by_ref()
            .take(limit as u64 + 1)
            .read_to_end(out)
            .map_err(|_| TRANSPORT)?;
        if out.len() > limit {
            return Err(TRANSPORT);
        }
        Ok(())
    };
    match encoding {
        "gzip" | "x-gzip" => {
            read_capped(Box::new(MultiGzDecoder::new(raw)), &mut output)?;
        }
        "br" => {
            read_capped(Box::new(brotli::Decompressor::new(raw, 4096)), &mut output)?;
        }
        "deflate" => {
            if read_capped(Box::new(ZlibDecoder::new(raw)), &mut output).is_err() {
                output.clear();
                read_capped(Box::new(DeflateDecoder::new(raw)), &mut output)?;
            }
        }
        _ => return Ok(raw.to_vec()),
    }
    Ok(output)
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: WireRequest,
    limit: usize,
    state: &mut TransportError,
) -> Result<Response, &'static str> {
    let wire = serialize_wire_request(&request)?;
    // Once bytes start leaving the socket we can no longer prove zero bytes reached upstream.
    state.submitted = true;
    stream.write_all(&wire).await.map_err(|_| TRANSPORT)?;
    stream.flush().await.map_err(|_| TRANSPORT)?;

    let mut reader = BufReader::new(stream);
    let mut header_budget = MAX_HEADER_BYTES;
    let status_line = read_line_bounded(&mut reader, &mut header_budget).await?;
    let status_str = std::str::from_utf8(&status_line)
        .map_err(|_| TRANSPORT)?
        .trim_end_matches(['\r', '\n']);
    let mut parts = status_str.split_whitespace();
    let version = parts.next().ok_or(TRANSPORT)?;
    if !version.starts_with("HTTP/1.") {
        return Err(TRANSPORT);
    }
    let status: u16 = parts
        .next()
        .and_then(|s| (s.len() == 3).then(|| s.parse().ok()).flatten())
        .ok_or(TRANSPORT)?;
    state.status = status;

    let mut headers = HeaderMap::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let line = read_line_bounded(&mut reader, &mut header_budget).await?;
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        let text = std::str::from_utf8(&line)
            .map_err(|_| TRANSPORT)?
            .trim_end_matches(['\r', '\n']);
        let Some((raw_name, raw_val)) = text.split_once(':') else {
            return Err(TRANSPORT);
        };
        let name = HeaderName::from_bytes(raw_name.trim().as_bytes()).map_err(|_| TRANSPORT)?;
        let val_str = raw_val.trim();
        let val = HeaderValue::from_str(val_str).map_err(|_| TRANSPORT)?;
        if name == hyper::header::CONTENT_LENGTH {
            let parsed = val_str.parse::<usize>().map_err(|_| TRANSPORT)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(TRANSPORT);
            }
            content_length = Some(parsed);
        } else if name == hyper::header::TRANSFER_ENCODING
            && val_str.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
        headers.append(name, val);
    }

    let raw_body = if matches!(status, 204 | 304) || (100..200).contains(&status) {
        Vec::new()
    } else if chunked {
        read_chunked_body(&mut reader, limit).await?
    } else if let Some(len) = content_length {
        if len > limit {
            return Err(TRANSPORT);
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await.map_err(|_| TRANSPORT)?;
        buf
    } else {
        read_to_eof_bounded(&mut reader, limit).await?
    };

    let encoding = headers
        .get(hyper::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    let body = match encoding.as_deref() {
        Some(enc @ ("gzip" | "x-gzip" | "br" | "deflate")) => {
            headers.remove(hyper::header::CONTENT_ENCODING);
            headers.remove(hyper::header::CONTENT_LENGTH);
            decode_body(enc, &raw_body, limit)?
        }
        _ => raw_body,
    };

    Ok(Response {
        status,
        headers,
        body,
    })
}

fn redeem(input: &Value) -> Option<(String, Vec<u8>)> {
    let org = input["organization_uuid"].as_str()?;
    let grant = input["grant_id"].as_str()?;
    let request = input["request_id"].as_str()?;
    let uuid = uuid::Uuid::parse_str(org).ok()?;
    let valid = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    if uuid.is_nil()
        || org.len() != 36
        || !(1..=40).contains(&grant.len())
        || !valid(grant)
        || grant.bytes().any(|b| b.is_ascii_uppercase())
        || !(1..=64).contains(&request.len())
        || !valid(request)
    {
        return None;
    }
    let body = serde_json::to_vec(&ResetRedeemBody {
        program: "cedar_ember",
        grant_id: grant,
        request_id: request,
    })
    .ok()?;
    Some((format!("/api/organizations/{uuid}/reset_rate_limits"), body))
}

impl Response {
    fn envelope(self) -> Value {
        let mut headers = Map::new();
        for key in self.headers.keys() {
            if matches!(key.as_str(), "authorization" | "set-cookie" | "x-api-key") {
                continue;
            }
            let values = self
                .headers
                .get_all(key)
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()))
                .collect::<Vec<_>>();
            headers.insert(key.to_string(), json!(values.join(", ")));
        }
        let status = self.status;
        let decoded = serde_json::from_slice::<Value>(&self.body);
        let ok = decoded.is_ok() && (200..300).contains(&status);
        let body = match decoded {
            Ok(v @ (Value::Object(_) | Value::Array(_))) => v,
            Ok(_) => json!({}),
            Err(_) => {
                let text = String::from_utf8_lossy(&self.body);
                json!({"error":{"code":"non_json", "message":&text[..text.floor_char_boundary(300)]}})
            }
        };
        json!({"ok":ok, "status":status, "body":body, "headers":headers, "via":"panel-worker"})
    }
}
