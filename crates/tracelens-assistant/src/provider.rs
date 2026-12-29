use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use reqwest::Url;
use serde::{Deserialize, Serialize};

const MIN_TIMEOUT_SECONDS: u64 = 2;
const MAX_TIMEOUT_SECONDS: u64 = 120;
const MAX_MODEL_NAME_BYTES: usize = 128;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    LocalModel,
    ExternalOpenAiCompatible,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    pub endpoint: String,
    pub model: String,
    pub timeout_seconds: u64,
    pub temperature: f32,
    pub max_output_tokens: u16,
}

impl ProviderConfig {
    pub fn validate(&self) -> Result<(), ProviderError> {
        validate_endpoint(self.kind, &self.endpoint)?;
        if self.model.trim().is_empty()
            || self.model.len() > MAX_MODEL_NAME_BYTES
            || self.model.chars().any(char::is_control)
        {
            return Err(ProviderError::InvalidConfiguration("model name is invalid"));
        }
        if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&self.timeout_seconds) {
            return Err(ProviderError::InvalidConfiguration(
                "timeout must be between 2 and 120 seconds",
            ));
        }
        if !self.temperature.is_finite() || !(0.0..=2.0).contains(&self.temperature) {
            return Err(ProviderError::InvalidConfiguration(
                "temperature must be between 0 and 2",
            ));
        }
        if !(64..=4_096).contains(&self.max_output_tokens) {
            return Err(ProviderError::InvalidConfiguration(
                "output token limit must be between 64 and 4096",
            ));
        }
        Ok(())
    }
}

pub fn validate_endpoint(kind: ProviderKind, endpoint: &str) -> Result<Url, ProviderError> {
    if endpoint.len() > 2_048 || endpoint.chars().any(char::is_control) {
        return Err(ProviderError::InvalidConfiguration("endpoint is invalid"));
    }
    let url = Url::parse(endpoint)
        .map_err(|_| ProviderError::InvalidConfiguration("endpoint must be an absolute URL"))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ProviderError::InvalidConfiguration(
            "endpoint must not contain credentials, query parameters, or a fragment",
        ));
    }
    let host_kind = classify_endpoint_host(&url)?;
    match kind {
        ProviderKind::LocalModel => {
            if url.scheme() != "http" && url.scheme() != "https" {
                return Err(ProviderError::InvalidConfiguration(
                    "local model endpoint must use HTTP or HTTPS",
                ));
            }
            // The documented local policy requires a literal loopback IP;
            // hostnames such as "localhost" remain rejected.
            if host_kind != HostKind::LoopbackIp {
                return Err(ProviderError::InvalidConfiguration(
                    "local model endpoint must use a loopback IP address",
                ));
            }
        }
        ProviderKind::ExternalOpenAiCompatible => {
            if url.scheme() != "https" {
                return Err(ProviderError::InvalidConfiguration(
                    "external model endpoint must use HTTPS",
                ));
            }
            if matches!(
                host_kind,
                HostKind::LoopbackIp | HostKind::LocalhostName | HostKind::UnspecifiedIp
            ) {
                return Err(ProviderError::InvalidConfiguration(
                    "external model endpoint cannot target loopback",
                ));
            }
        }
    }
    Ok(url)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostKind {
    LoopbackIp,
    UnspecifiedIp,
    LocalhostName,
    Other,
}

fn classify_endpoint_host(url: &Url) -> Result<HostKind, ProviderError> {
    let host = url.host_str().ok_or(ProviderError::InvalidConfiguration(
        "endpoint host is missing",
    ))?;
    // `Url::host_str` surrounds IPv6 literals with square brackets (for
    // example "[::1]"), so strip them before parsing the address.
    let literal = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = literal.parse::<IpAddr>() {
        if ip_is_loopback(address) {
            return Ok(HostKind::LoopbackIp);
        }
        if ip_is_unspecified(address) {
            return Ok(HostKind::UnspecifiedIp);
        }
        return Ok(HostKind::Other);
    }
    // Remove trailing dots so "localhost." cannot bypass the external loopback
    // check, and treat the reserved ".localhost" names as loopback too.
    let domain = host.trim_end_matches('.');
    let domain_lowercase = domain.to_ascii_lowercase();
    if domain_lowercase == "localhost" || domain_lowercase.ends_with(".localhost") {
        return Ok(HostKind::LocalhostName);
    }
    Ok(HostKind::Other)
}

fn ip_is_loopback(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ipv4) => ipv4.is_loopback(),
        IpAddr::V6(ipv6) => {
            ipv6.is_loopback() || ipv6.to_ipv4().is_some_and(|ipv4| ipv4.is_loopback())
        }
    }
}

fn ip_is_unspecified(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ipv4) => ipv4.is_unspecified(),
        IpAddr::V6(ipv6) => {
            ipv6.is_unspecified() || ipv6.to_ipv4().is_some_and(|ipv4| ipv4.is_unspecified())
        }
    }
}

#[derive(Debug, Clone)]
pub struct CancellationToken(Arc<AtomicBool>);

impl Default for CancellationToken {
    fn default() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }
}

impl CancellationToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionRequest {
    pub system_prompt: String,
    pub user_payload: String,
}

pub type ProviderFuture<'a> =
    Pin<Box<dyn Future<Output = Result<String, ProviderError>> + Send + 'a>>;

pub trait AiProvider: Send + Sync {
    fn complete<'a>(
        &'a self,
        request: &'a CompletionRequest,
        cancellation: &'a CancellationToken,
    ) -> ProviderFuture<'a>;
}

pub struct ModelProvider {
    config: ProviderConfig,
    endpoint: Url,
    api_key: Option<String>,
    client: reqwest::Client,
}

impl ModelProvider {
    pub fn new(config: ProviderConfig, api_key: Option<String>) -> Result<Self, ProviderError> {
        config.validate()?;
        if config.kind == ProviderKind::ExternalOpenAiCompatible
            && api_key.as_ref().is_none_or(String::is_empty)
        {
            return Err(ProviderError::MissingApiKey);
        }
        if api_key
            .as_ref()
            .is_some_and(|key| key.len() > 2_560 || key.chars().any(char::is_control))
        {
            return Err(ProviderError::InvalidConfiguration("API key is invalid"));
        }
        let endpoint = validate_endpoint(config.kind, &config.endpoint)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_seconds))
            .connect_timeout(Duration::from_secs(config.timeout_seconds.min(20)))
            // Never inherit HTTP_PROXY/HTTPS_PROXY/ALL_PROXY or system proxy
            // settings: local loopback evidence must stay on loopback, and an
            // external request must reach only the endpoint shown before consent.
            .no_proxy()
            // Redirects are never followed, so a response cannot move a request
            // from loopback to an external host or from an external host to loopback.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ProviderError::ClientInitialization)?;
        Ok(Self {
            config,
            endpoint,
            api_key,
            client,
        })
    }

    pub fn config(&self) -> &ProviderConfig {
        &self.config
    }

    pub async fn test_connection(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<(), ProviderError> {
        let request = CompletionRequest {
            system_prompt: "Reply with the single word OK.".to_owned(),
            user_payload: "Connection test. No TraceLens data is included.".to_owned(),
        };
        self.complete(&request, cancellation).await.map(|_| ())
    }
}

impl AiProvider for ModelProvider {
    fn complete<'a>(
        &'a self,
        request: &'a CompletionRequest,
        cancellation: &'a CancellationToken,
    ) -> ProviderFuture<'a> {
        Box::pin(async move {
            if cancellation.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            let body = ChatCompletionRequest {
                model: &self.config.model,
                temperature: self.config.temperature,
                max_tokens: self.config.max_output_tokens,
                messages: [
                    ChatMessage {
                        role: "system",
                        content: &request.system_prompt,
                    },
                    ChatMessage {
                        role: "user",
                        content: &request.user_payload,
                    },
                ],
            };
            let mut builder = self.client.post(self.endpoint.clone()).json(&body);
            if let Some(api_key) = &self.api_key {
                builder = builder.bearer_auth(api_key);
            }
            let send = builder.send();
            tokio::pin!(send);
            let mut response = tokio::select! {
                result = &mut send => {
                    let response = result.map_err(map_request_error)?;
                    if !response.status().is_success() {
                        return Err(ProviderError::HttpStatus(response.status().as_u16()));
                    }
                    if response.content_length().is_some_and(|length| length > MAX_RESPONSE_BYTES as u64) {
                        return Err(ProviderError::ResponseTooLarge);
                    }
                    response
                }
                _ = wait_for_cancellation(cancellation) => return Err(ProviderError::Cancelled),
            };
            let mut response_bytes = Vec::new();
            loop {
                let chunk = tokio::select! {
                    result = response.chunk() => result.map_err(map_request_error)?,
                    _ = wait_for_cancellation(cancellation) => return Err(ProviderError::Cancelled),
                };
                let Some(chunk) = chunk else { break };
                if response_bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                    return Err(ProviderError::ResponseTooLarge);
                }
                response_bytes.extend_from_slice(&chunk);
            }
            let parsed: ChatCompletionResponse = serde_json::from_slice(&response_bytes)
                .map_err(|_| ProviderError::MalformedResponse)?;
            if parsed.choices.len() != 1 || parsed.choices[0].message.content.trim().is_empty() {
                return Err(ProviderError::MalformedResponse);
            }
            Ok(parsed.choices.into_iter().next().unwrap().message.content)
        })
    }
}

async fn wait_for_cancellation(cancellation: &CancellationToken) {
    loop {
        if cancellation.is_cancelled() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn map_request_error(error: reqwest::Error) -> ProviderError {
    if error.is_timeout() {
        ProviderError::Timeout
    } else {
        ProviderError::Transport
    }
}

#[derive(Serialize)]
struct ChatCompletionRequest<'a> {
    model: &'a str,
    temperature: f32,
    max_tokens: u16,
    messages: [ChatMessage<'a>; 2],
}

#[derive(Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: ChatMessageResponse,
}

#[derive(Deserialize)]
struct ChatMessageResponse {
    content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    InvalidConfiguration(&'static str),
    MissingApiKey,
    ClientInitialization,
    Timeout,
    Cancelled,
    Transport,
    HttpStatus(u16),
    MalformedResponse,
    ResponseTooLarge,
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration(message) => {
                write!(f, "provider configuration error: {message}")
            }
            Self::MissingApiKey => f.write_str("API key is required for this provider"),
            Self::ClientInitialization => f.write_str("could not initialize the HTTPS client"),
            Self::Timeout => f.write_str("model request timed out"),
            Self::Cancelled => f.write_str("model request was cancelled"),
            Self::Transport => f.write_str("model provider could not be reached"),
            Self::HttpStatus(status) => write!(f, "model provider returned HTTP status {status}"),
            Self::MalformedResponse => f.write_str(
                "model provider response did not match the expected chat completion format",
            ),
            Self::ResponseTooLarge => {
                f.write_str("model provider response exceeded the size limit")
            }
        }
    }
}

impl std::error::Error for ProviderError {}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{
        CancellationToken, ModelProvider, ProviderConfig, ProviderError, ProviderKind,
        validate_endpoint,
    };

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Temporarily points every proxy environment variable at `proxy` and
    /// removes bypass rules. Provider tests hold `ENV_LOCK` for the whole test
    /// so environment changes cannot race each other, and the guard restores
    /// the original values on drop.
    struct ProxyEnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl ProxyEnvGuard {
        fn point_to(proxy: &str) -> Self {
            let mut saved = Vec::new();
            for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
                set_env(&mut saved, key, Some(proxy));
            }
            set_env(&mut saved, "NO_PROXY", None);
            // hyper-util treats a CGI `REQUEST_METHOD` as an explicit request to
            // ignore proxy environment variables, which would mask a regression.
            set_env(&mut saved, "REQUEST_METHOD", None);
            #[cfg(not(windows))]
            {
                for key in ["http_proxy", "https_proxy", "all_proxy"] {
                    set_env(&mut saved, key, Some(proxy));
                }
                set_env(&mut saved, "no_proxy", None);
            }
            Self { saved }
        }
    }

    impl Drop for ProxyEnvGuard {
        fn drop(&mut self) {
            for (key, value) in self.saved.drain(..).rev() {
                // SAFETY: the test still holds ENV_LOCK while the guard is dropped.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    fn set_env(
        saved: &mut Vec<(&'static str, Option<OsString>)>,
        key: &'static str,
        value: Option<&str>,
    ) {
        saved.push((key, std::env::var_os(key)));
        // SAFETY: every provider test that touches the environment holds
        // ENV_LOCK for the full test, and ProxyEnvGuard restores the original
        // variables before the lock is released.
        unsafe {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }

    fn local_config(endpoint: String) -> ProviderConfig {
        ProviderConfig {
            kind: ProviderKind::LocalModel,
            endpoint,
            model: "test-model".to_owned(),
            timeout_seconds: 5,
            temperature: 0.0,
            max_output_tokens: 128,
        }
    }

    fn read_request_head(stream: &mut TcpStream) -> String {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1_024];
        while request.len() < 16 * 1_024 && !request.windows(4).any(|window| window == b"\r\n\r\n")
        {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => request.extend_from_slice(&chunk[..read]),
            }
        }
        String::from_utf8_lossy(&request).into_owned()
    }

    fn write_ok_response(stream: &mut TcpStream) {
        const BODY: &str = r#"{"choices":[{"message":{"content":"OK"}}]}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
            BODY.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    #[test]
    fn endpoint_policy_restricts_local_and_external_transports() {
        assert!(
            validate_endpoint(
                ProviderKind::LocalModel,
                "http://127.0.0.1:1234/v1/chat/completions"
            )
            .is_ok()
        );
        assert!(
            validate_endpoint(
                ProviderKind::LocalModel,
                "https://model.example/v1/chat/completions"
            )
            .is_err()
        );
        assert!(
            validate_endpoint(
                ProviderKind::ExternalOpenAiCompatible,
                "http://api.example/v1/chat/completions"
            )
            .is_err()
        );
        assert!(
            validate_endpoint(
                ProviderKind::ExternalOpenAiCompatible,
                "https://127.0.0.1/v1/chat/completions"
            )
            .is_err()
        );
        assert!(
            validate_endpoint(
                ProviderKind::ExternalOpenAiCompatible,
                "https://api.example/v1/chat/completions?key=secret"
            )
            .is_err()
        );
        assert!(
            validate_endpoint(
                ProviderKind::ExternalOpenAiCompatible,
                "https://api.example/v1/chat/completions"
            )
            .is_ok()
        );
    }

    #[test]
    fn endpoint_policy_handles_ipv6_loopback_mapped_and_localhost_hosts() {
        let local_accepted = [
            "http://127.0.0.1:1234/v1/chat/completions",
            "http://127.42.0.9:1234/v1/chat/completions",
            "http://[::1]:1234/v1/chat/completions",
            "https://[0:0:0:0:0:0:0:1]:1234/v1/chat/completions",
            "http://[::ffff:127.0.0.1]:1234/v1/chat/completions",
            "http://[::7f00:1]:1234/v1/chat/completions",
        ];
        for endpoint in local_accepted {
            assert!(
                validate_endpoint(ProviderKind::LocalModel, endpoint).is_ok(),
                "local endpoint {endpoint} should be accepted"
            );
        }

        let local_rejected = [
            "http://localhost:1234/v1/chat/completions",
            "http://0.0.0.0:1234/v1/chat/completions",
            "http://[::]:1234/v1/chat/completions",
            "http://[::ffff:0.0.0.0]:1234/v1/chat/completions",
            "http://192.168.1.10:1234/v1/chat/completions",
            "https://model.example/v1/chat/completions",
        ];
        for endpoint in local_rejected {
            assert!(
                validate_endpoint(ProviderKind::LocalModel, endpoint).is_err(),
                "local endpoint {endpoint} should be rejected"
            );
        }

        let external_rejected = [
            "https://127.0.0.1/v1/chat/completions",
            "https://127.42.0.9/v1/chat/completions",
            "https://[::1]/v1/chat/completions",
            "https://[0:0:0:0:0:0:0:1]/v1/chat/completions",
            "https://[::ffff:127.0.0.1]/v1/chat/completions",
            "https://[::ffff:7f00:1]/v1/chat/completions",
            "https://[::7f00:1]/v1/chat/completions",
            "https://[::ffff:0.0.0.0]/v1/chat/completions",
            "https://localhost/v1/chat/completions",
            "https://LOCALHOST./v1/chat/completions",
            "https://api.localhost/v1/chat/completions",
            "https://0.0.0.0/v1/chat/completions",
            "https://[::]/v1/chat/completions",
        ];
        for endpoint in external_rejected {
            assert!(
                validate_endpoint(ProviderKind::ExternalOpenAiCompatible, endpoint).is_err(),
                "external endpoint {endpoint} should be rejected"
            );
        }

        let external_accepted = [
            "https://api.example/v1/chat/completions",
            "https://192.168.1.10/v1/chat/completions",
            "https://[2001:db8::1]/v1/chat/completions",
        ];
        for endpoint in external_accepted {
            assert!(
                validate_endpoint(ProviderKind::ExternalOpenAiCompatible, endpoint).is_ok(),
                "external endpoint {endpoint} should be accepted"
            );
        }
    }

    #[test]
    fn external_provider_requires_a_key_without_exposing_it_in_errors() {
        let config = ProviderConfig {
            kind: ProviderKind::ExternalOpenAiCompatible,
            endpoint: "https://api.example/v1/chat/completions".to_owned(),
            ..local_config(String::new())
        };
        assert_eq!(
            ModelProvider::new(config, None).err(),
            Some(ProviderError::MissingApiKey)
        );
        let error = ProviderError::HttpStatus(401).to_string();
        assert!(!error.contains("Bearer"));
        assert!(!error.contains("secret"));
    }

    #[test]
    fn provider_client_ignores_environment_proxies_for_loopback_requests() {
        let _lock = env_lock();
        let direct = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let direct_address = direct.local_addr().unwrap();
        let proxy_address = proxy.local_addr().unwrap();
        direct.set_nonblocking(true).unwrap();
        proxy.set_nonblocking(true).unwrap();
        let _proxy_env = ProxyEnvGuard::point_to(&format!("http://{proxy_address}"));
        let provider = ModelProvider::new(
            local_config(format!("http://{direct_address}/v1/chat/completions")),
            None,
        )
        .unwrap();
        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Ok((mut stream, _)) = direct.accept() {
                    let request = read_request_head(&mut stream);
                    write_ok_response(&mut stream);
                    return (true, false, request);
                }
                if let Ok((mut stream, _)) = proxy.accept() {
                    let request = read_request_head(&mut stream);
                    write_ok_response(&mut stream);
                    return (false, true, request);
                }
                thread::sleep(Duration::from_millis(5));
            }
            (false, false, String::new())
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(provider.test_connection(&CancellationToken::default()));
        let (direct_hit, proxy_hit, request) = server.join().unwrap();
        assert_eq!(result, Ok(()));
        assert!(
            direct_hit,
            "loopback request did not reach the direct listener"
        );
        assert!(
            !proxy_hit,
            "loopback request was routed through the environment proxy"
        );
        assert!(
            request.starts_with("POST /v1/chat/completions HTTP/1.1"),
            "unexpected request line: {:?}",
            request.lines().next()
        );
    }

    #[test]
    fn provider_does_not_follow_redirects() {
        let _lock = env_lock();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_request_head(&mut stream);
            let _ = stream.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/v1/chat/completions\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = stream.flush();
            request
        });
        let provider = ModelProvider::new(local_config(endpoint), None).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(provider.test_connection(&CancellationToken::default()));
        let request = server.join().unwrap();
        assert_eq!(result, Err(ProviderError::HttpStatus(302)));
        assert!(request.starts_with("POST /v1/chat/completions HTTP/1.1"));
    }

    #[test]
    fn cancellation_interrupts_a_pending_provider_request() {
        let _lock = env_lock();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 4_096];
            let _ = stream.read(&mut request);
            thread::sleep(Duration::from_secs(2));
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 60\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"choices\":[{\"message\":{\"content\":\"ok\"}}]}");
        });
        let provider = ModelProvider::new(local_config(endpoint), None).unwrap();
        let cancellation = CancellationToken::default();
        let cancel_clone = cancellation.clone();
        let cancel_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            cancel_clone.cancel();
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(provider.test_connection(&cancellation));
        assert_eq!(result, Err(ProviderError::Cancelled));
        cancel_thread.join().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn request_timeout_is_returned_without_transport_details() {
        let _lock = env_lock();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 4_096];
            let _ = stream.read(&mut request);
            thread::sleep(Duration::from_millis(2_500));
        });
        let mut config = local_config(endpoint);
        config.timeout_seconds = 2;
        let provider = ModelProvider::new(config, None).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(provider.test_connection(&CancellationToken::default()));
        assert_eq!(result, Err(ProviderError::Timeout));
        server.join().unwrap();
    }
}
