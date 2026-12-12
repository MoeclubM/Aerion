use crate::{vless_h2, vless_http, vless_websocket, vless_xhttp};
use anyhow::{Result, bail, ensure};
use std::collections::BTreeMap;
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlessTransportKind {
    Tcp,
    WebSocket,
    HttpUpgrade,
    Http2,
    Grpc,
    Xhttp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessTransportConfig {
    pub kind: VlessTransportKind,
    pub path: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    pub mode: String,
}

impl Default for VlessTransportConfig {
    fn default() -> Self {
        Self::tcp()
    }
}

impl VlessTransportConfig {
    pub fn tcp() -> Self {
        Self {
            kind: VlessTransportKind::Tcp,
            path: "/".to_string(),
            host: None,
            headers: Vec::new(),
            mode: String::new(),
        }
    }

    pub fn websocket(
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            kind: VlessTransportKind::WebSocket,
            path: normalize_path(path),
            host,
            headers,
            mode: String::new(),
        }
    }

    pub fn http_upgrade(
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            kind: VlessTransportKind::HttpUpgrade,
            path: normalize_path(path),
            host,
            headers,
            mode: String::new(),
        }
    }

    pub fn http2(
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            kind: VlessTransportKind::Http2,
            path: normalize_path(path),
            host,
            headers,
            mode: String::new(),
        }
    }

    pub fn grpc(
        service_name: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            kind: VlessTransportKind::Grpc,
            path: grpc_service_path(service_name),
            host,
            headers,
            mode: String::new(),
        }
    }

    pub fn xhttp(
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
        mode: Option<String>,
    ) -> Result<Self> {
        let mode = normalize_xhttp_mode(mode)?;
        let host = host.or_else(|| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone())
        });
        Ok(Self {
            kind: VlessTransportKind::Xhttp,
            path: normalize_path(path),
            host,
            headers,
            mode,
        })
    }

    pub fn from_network(
        network: &str,
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Result<Self> {
        let network = network.trim().to_ascii_lowercase().replace(['-', '_'], "");
        match network.as_str() {
            "" | "tcp" | "raw" => Ok(Self::tcp()),
            "ws" | "websocket" => Ok(Self::websocket(path, host, headers)),
            "httpupgrade" => Ok(Self::http_upgrade(path, host, headers)),
            "h2" | "http" | "http2" => Ok(Self::http2(path, host, headers)),
            "grpc" => Ok(Self::grpc(path, host, headers)),
            "xhttp" | "splithttp" => Self::xhttp(path, host, headers, None),
            other => bail!("unsupported VLESS transport network {other}"),
        }
    }

    pub fn from_headers(
        network: &str,
        path: Option<String>,
        headers: BTreeMap<String, String>,
    ) -> Result<Self> {
        let host = header_value(&headers, "host");
        Self::from_network(network, path, host, headers.into_iter().collect())
    }

    pub(crate) fn split_http(&self) -> bool {
        self.kind == VlessTransportKind::Xhttp
            && matches!(self.mode.as_str(), "stream-up" | "packet-up")
    }

    pub fn request_host(&self, default_host: &str) -> String {
        self.host
            .as_deref()
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .unwrap_or(default_host)
            .to_string()
    }

    pub fn alpn_protocols(&self) -> Vec<Vec<u8>> {
        match self.kind {
            VlessTransportKind::Http2 | VlessTransportKind::Grpc => vec![b"h2".to_vec()],
            // These transports write an HTTP/1.1 request, not HTTP/2 frames.
            VlessTransportKind::WebSocket
            | VlessTransportKind::HttpUpgrade
            | VlessTransportKind::Xhttp => vec![b"http/1.1".to_vec()],
            VlessTransportKind::Tcp => Vec::new(),
        }
    }

    /// Apply explicit ALPN only when it is compatible with the wire protocol.
    pub(crate) fn resolve_alpn_protocols(&self, configured: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
        let required = self.alpn_protocols();
        if configured.is_empty() {
            return Ok(required);
        }
        ensure!(
            required.is_empty() || configured == required,
            "ALPN {:?} is incompatible with {:?}; expected {:?}",
            configured,
            self.kind,
            required
        );
        Ok(configured)
    }
}

pub fn normalize_xhttp_mode(mode: Option<String>) -> Result<String> {
    let mode = mode
        .as_deref()
        .map(str::trim)
        .filter(|mode| !mode.is_empty())
        .unwrap_or("stream-one")
        .to_ascii_lowercase();
    match mode.as_str() {
        "auto" | "stream-one" => Ok("stream-one".to_string()),
        "stream-up" | "packet-up" => Ok(mode),
        other => bail!("unsupported VLESS XHTTP mode {other}"),
    }
}

fn normalize_path(path: Option<String>) -> String {
    let path = path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .unwrap_or("/");
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn header_value(headers: &BTreeMap<String, String>, name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

fn grpc_service_path(service_name: Option<String>) -> String {
    let service_name = service_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("GunService");
    if !service_name.starts_with('/') {
        return format!("/{}/Tun", percent_encode_path_segment(service_name));
    }
    let raw_last_index = service_name.rfind('/').unwrap_or(0);
    let last_index = raw_last_index.max(1);
    let raw_service = &service_name[1..last_index];
    let mut service = String::new();
    for part in raw_service.split('/') {
        if !service.is_empty() {
            service.push('/');
        }
        service.push_str(&percent_encode_path_segment(part));
    }
    let ending = &service_name[raw_last_index + 1..];
    let stream = ending.split('|').next().unwrap_or("Tun");
    if service.is_empty() {
        format!("/{}", percent_encode_path_segment(stream))
    } else {
        format!("/{}/{}", service, percent_encode_path_segment(stream))
    }
}

fn percent_encode_path_segment(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

pub trait TransportStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> TransportStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedTransportStream = Box<dyn TransportStream>;

/// Split uploads need a fresh, identically secured connection per dial.
pub async fn connect_split_transport<F, Fut>(
    transport: &VlessTransportConfig,
    default_host: &str,
    dial: F,
) -> Result<BoxedTransportStream>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<BoxedTransportStream>> + Send + 'static,
{
    ensure!(transport.split_http(), "expected a split XHTTP mode");
    vless_xhttp::connect(transport, default_host, dial).await
}

/// Create once per listener and clone into accepted connection tasks.
#[derive(Clone)]
pub struct ServerTransport {
    config: VlessTransportConfig,
    sessions: Option<vless_xhttp::Sessions>,
}

impl ServerTransport {
    pub fn new(config: VlessTransportConfig) -> Self {
        let sessions = config.split_http().then(vless_xhttp::Sessions::default);
        Self { config, sessions }
    }

    pub async fn serve<S, F, Fut>(&self, stream: S, handler: F) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: FnMut(BoxedTransportStream) -> Fut,
        Fut: std::future::Future<Output = Result<()>> + Send + 'static,
    {
        if let Some(sessions) = &self.sessions {
            return sessions
                .serve(Box::new(stream), &self.config, handler)
                .await;
        }
        serve_server_transport(stream, &self.config, handler).await
    }
}

pub async fn apply_client_transport<S>(
    stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<BoxedTransportStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match transport.kind {
        VlessTransportKind::Tcp => Ok(Box::new(stream)),
        VlessTransportKind::HttpUpgrade => {
            let mut stream = stream;
            vless_http::client_upgrade(&mut stream, transport, default_host).await?;
            Ok(Box::new(stream))
        }
        VlessTransportKind::WebSocket => Ok(Box::new(
            vless_websocket::client(stream, transport, default_host).await?,
        )),
        VlessTransportKind::Http2 => Ok(Box::new(
            vless_h2::client(stream, transport, default_host).await?,
        )),
        VlessTransportKind::Grpc => Ok(Box::new(
            vless_h2::grpc_client(stream, transport, default_host).await?,
        )),
        VlessTransportKind::Xhttp => Ok(Box::new(
            vless_xhttp::client(stream, transport, default_host).await?,
        )),
    }
}

pub async fn serve_server_transport<S, F, Fut>(
    stream: S,
    transport: &VlessTransportConfig,
    mut handler: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(BoxedTransportStream) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    if matches!(
        transport.kind,
        VlessTransportKind::Http2 | VlessTransportKind::Grpc
    ) {
        return vless_h2::serve(stream, transport, |stream| handler(Box::new(stream))).await;
    }
    handler(apply_server_transport(stream, transport).await?).await
}

async fn apply_server_transport<S>(
    stream: S,
    transport: &VlessTransportConfig,
) -> Result<BoxedTransportStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match transport.kind {
        VlessTransportKind::Tcp => Ok(Box::new(stream)),
        VlessTransportKind::HttpUpgrade => {
            let mut stream = stream;
            vless_http::server_upgrade(&mut stream, transport).await?;
            Ok(Box::new(stream))
        }
        VlessTransportKind::WebSocket => {
            Ok(Box::new(vless_websocket::server(stream, transport).await?))
        }
        VlessTransportKind::Http2 | VlessTransportKind::Grpc => {
            bail!("HTTP/2 transports require the connection dispatcher")
        }
        VlessTransportKind::Xhttp => Ok(Box::new(vless_xhttp::server(stream, transport).await?)),
    }
}

#[cfg(test)]
mod tests;
