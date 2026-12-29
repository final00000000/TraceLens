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
    let host = url.host_str().ok_or(ProviderError::InvalidConfiguration(
        "endpoint host is missing",
    ))?;
    match kind {
        ProviderKind::LocalModel => {
            if url.scheme() != "http" && url.scheme() != "https" {
                return Err(ProviderError::InvalidConfiguration(
                    "local model endpoint must use HTTP or HTTPS",
                ));
            }
            let is_loopback = host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback());
            if !is_loopback {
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
            if host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
            {
                return Err(ProviderError::InvalidConfiguration(
                    "external model endpoint cannot target loopback",
                ));
            }
        }
    }
    Ok(url)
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
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use super::{
        CancellationToken, ModelProvider, ProviderConfig, ProviderError, ProviderKind,
        validate_endpoint,
    };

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
    fn cancellation_interrupts_a_pending_provider_request() {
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
