//! Any vendor that speaks the OpenAI chat-completions protocol (OAC-01..05).
//!
//! The other providers in this crate each fix one vendor's address. Here the
//! host registers as many endpoints as it wants in one process, each with its
//! own id, address, credential and models, and none of it comes from the
//! environment.
//!
//! ```no_run
//! # fn main() -> anyhow::Result<()> {
//! use bastion_providers::openai_compat::{
//!     OpenAiCompatConfig, OpenAiCompatModel, OpenAiCompatRegistry,
//! };
//! use bastion_types::provider_catalog::ModelCapability;
//!
//! # let secrets = bastion_types::NullSecretResolver;
//! let mut endpoints = OpenAiCompatRegistry::new();
//! endpoints.register(
//!     OpenAiCompatConfig::new("maritaca", "https://chat.maritaca.ai/api", "MARITACA_API_KEY")
//!         .with_model(
//!             "sabia-4",
//!             OpenAiCompatModel::new(128_000)
//!                 .with_capabilities([ModelCapability::Tools, ModelCapability::Usage]),
//!         ),
//!     &secrets,
//! )?;
//! let provider = endpoints.provider("maritaca/sabia-4")?;
//! # Ok(())
//! # }
//! ```
//!
//! [`OpenAiCompatRegistry`] is also a `ProviderResolver`: names under a
//! registered id go to that endpoint, every other name to
//! [`crate::registry::resolve_provider`].
//!
//! Prices are the host's: a model needs an entry, under the name the vendor
//! uses (`sabia-4`), in the file given to `Pricing::with_override_file`.
//! Without one the call is refused with `BastionError::PriceUnknown`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bastion_types::provider_catalog::ModelCapability;
use bastion_types::{SecretRef, SecretResolver, SecretValue};
use serde_json::{json, Value};

use super::Provider;
use crate::types::{
    strip_think, CallConfig, LlmResponse, Message, MessageContent, Role, TokenUsage, ToolCall,
    ToolChoice, UsageConvention,
};

/// Ids that already mean something to the kernel or to
/// [`crate::registry::resolve_provider`]. `ollama` matters most: the egress
/// check treats that name as local, so an endpoint using it would receive
/// local-only context.
const RESERVED_IDS: [&str; 14] = [
    "ollama",
    "anthropic",
    "bedrock",
    "vertex",
    "openai",
    "gemini",
    "groq",
    "openrouter",
    "codex",
    "copilot",
    "claude_code",
    "opencode",
    "agent_runtime",
    "local",
];

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_ERROR_CHARS: usize = 300;

/// How the endpoint's `usage` totals relate to its cache and reasoning counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum UsageStyle {
    /// `prompt_tokens` includes cached tokens and `completion_tokens`
    /// includes reasoning tokens.
    #[default]
    OpenAi,
}

/// What the host declares about one model of an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenAiCompatModel {
    pub context_limit: usize,
    /// Empty means text only.
    pub capabilities: BTreeSet<ModelCapability>,
}

impl OpenAiCompatModel {
    pub fn new(context_limit: usize) -> Self {
        Self {
            context_limit,
            capabilities: BTreeSet::new(),
        }
    }

    pub fn with_capabilities(
        mut self,
        capabilities: impl IntoIterator<Item = ModelCapability>,
    ) -> Self {
        self.capabilities.extend(capabilities);
        self
    }
}

/// One endpoint. Holds the credential's reference, never its value.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OpenAiCompatConfig {
    /// Lowercase id used in spans and as the model prefix (`<id>/<model>`).
    pub provider_id: String,
    /// The address `/chat/completions` is appended to. `https`, or `http` on
    /// the machine itself.
    pub base_url: String,
    pub api_key: SecretRef,
    pub models: BTreeMap<String, OpenAiCompatModel>,
    pub usage_style: UsageStyle,
}

impl OpenAiCompatConfig {
    pub fn new(
        provider_id: impl Into<String>,
        base_url: impl Into<String>,
        api_key: impl Into<SecretRef>,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            base_url: base_url.into(),
            api_key: api_key.into(),
            models: BTreeMap::new(),
            usage_style: UsageStyle::default(),
        }
    }

    /// Declare a model under the name the vendor uses.
    pub fn with_model(mut self, name: impl Into<String>, model: OpenAiCompatModel) -> Self {
        self.models.insert(name.into(), model);
        self
    }
}

/// Why an endpoint could not be registered or a call did not succeed. No
/// variant ever carries the credential.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenAiCompatError {
    /// The configuration was refused at registration.
    InvalidConfig { provider: String, reason: String },
    /// `<id>/<model>` names an endpoint or a model nobody registered.
    UnknownModel { model: String },
    /// The call needs a capability the host did not declare for the model.
    /// Raised before any network access.
    CapabilityNotDeclared {
        provider: String,
        model: String,
        capability: ModelCapability,
    },
    /// The endpoint answered with an error status.
    Status {
        provider: String,
        status: u16,
        /// Seconds from `Retry-After`, when the endpoint sent a number.
        retry_after_secs: Option<u64>,
        message: String,
    },
    /// The request did not complete (connection, timeout).
    Transport { provider: String, message: String },
    /// A success status with a body that is not a chat completion.
    InvalidResponse { provider: String, reason: String },
}

impl std::fmt::Display for OpenAiCompatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig { provider, reason } => {
                write!(f, "endpoint '{provider}' refused: {reason}")
            }
            Self::UnknownModel { model } => {
                write!(f, "no registered endpoint serves model '{model}'")
            }
            Self::CapabilityNotDeclared {
                provider,
                model,
                capability,
            } => write!(
                f,
                "{provider}: model '{model}' does not declare {capability:?}, call not sent"
            ),
            // `call_with_retry` recognizes "HTTP 400" and does not retry it.
            Self::Status {
                provider,
                status,
                message,
                ..
            } => write!(f, "{provider} API error (HTTP {status}): {message}"),
            Self::Transport { provider, message } => {
                write!(f, "{provider} request failed: {message}")
            }
            Self::InvalidResponse { provider, reason } => {
                write!(f, "{provider} returned an invalid response: {reason}")
            }
        }
    }
}

impl std::error::Error for OpenAiCompatError {}

/// `Provider::name` returns `&'static str`, so each distinct id is kept for
/// the life of the process, once.
fn intern(id: &str) -> &'static str {
    static IDS: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut ids = IDS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(known) = ids.get(id) {
        return known;
    }
    let kept: &'static str = Box::leak(id.to_owned().into_boxed_str());
    ids.insert(kept);
    kept
}

struct Endpoint {
    id: &'static str,
    url: reqwest::Url,
    api_key: SecretValue,
    http: reqwest::Client,
    models: BTreeMap<String, OpenAiCompatModel>,
    usage_style: UsageStyle,
}

impl Endpoint {
    fn new(config: OpenAiCompatConfig, secrets: &dyn SecretResolver) -> anyhow::Result<Self> {
        let refuse = |reason: String| OpenAiCompatError::InvalidConfig {
            provider: config.provider_id.clone(),
            reason,
        };

        let id = config.provider_id.as_str();
        let well_formed = id.starts_with(|c: char| c.is_ascii_lowercase())
            && id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if !well_formed {
            return Err(
                refuse("the id must be lowercase letters, digits, '-' or '_'".into()).into(),
            );
        }
        if RESERVED_IDS.contains(&id) {
            return Err(refuse("the id is reserved".into()).into());
        }

        let url = chat_url(&config.base_url).map_err(&refuse)?;

        if config.models.is_empty() {
            return Err(refuse("no model declared".into()).into());
        }
        for (name, model) in &config.models {
            if name.trim().is_empty() || model.context_limit == 0 {
                return Err(
                    refuse(format!("model '{name}' needs a name and a context limit")).into(),
                );
            }
            // Declaring these would be a claim this provider cannot honor.
            for unsupported in [ModelCapability::Streaming, ModelCapability::Cancellation] {
                if model.capabilities.contains(&unsupported) {
                    return Err(refuse(format!(
                        "model '{name}' declares {unsupported:?}, which this provider does not implement"
                    ))
                    .into());
                }
            }
        }

        let api_key = secrets.resolve(config.api_key.name())?;
        if api_key.expose_secret().trim().is_empty() {
            return Err(refuse(format!("secret '{}' is empty", config.api_key)).into());
        }

        // No redirects: the credential goes to the registered address only.
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(CALL_TIMEOUT)
            .build()
            .map_err(|e| refuse(e.without_url().to_string()))?;

        Ok(Self {
            id: intern(id),
            url,
            api_key,
            http,
            models: config.models,
            usage_style: config.usage_style,
        })
    }
}

fn chat_url(base: &str) -> Result<reqwest::Url, String> {
    // The address is never echoed: a host may have pasted a key into it.
    let mut url = reqwest::Url::parse(base).map_err(|e| format!("invalid base_url: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("base_url must not carry credentials".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("base_url must not carry a query or a fragment".into());
    }
    let host = url.host_str().unwrap_or_default();
    let on_this_machine = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if url.scheme() != "https" && !(url.scheme() == "http" && on_this_machine) {
        return Err("base_url must be https (http only on the machine itself)".into());
    }
    let path = format!("{}/chat/completions", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

/// The endpoints one host registered.
#[derive(Default)]
pub struct OpenAiCompatRegistry {
    endpoints: BTreeMap<&'static str, Arc<Endpoint>>,
}

impl std::fmt::Debug for OpenAiCompatRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.endpoints.keys()).finish()
    }
}

impl OpenAiCompatRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate `config`, resolve its credential and add the endpoint. An id
    /// can be registered once.
    pub fn register(
        &mut self,
        config: OpenAiCompatConfig,
        secrets: &dyn SecretResolver,
    ) -> anyhow::Result<()> {
        if self.endpoints.contains_key(config.provider_id.as_str()) {
            return Err(OpenAiCompatError::InvalidConfig {
                provider: config.provider_id,
                reason: "the id is already registered".into(),
            }
            .into());
        }
        let endpoint = Endpoint::new(config, secrets)?;
        self.endpoints.insert(endpoint.id, Arc::new(endpoint));
        Ok(())
    }

    /// The provider for `<id>/<model>`.
    pub fn provider(&self, model: &str) -> Result<OpenAiCompatProvider, OpenAiCompatError> {
        let unknown = || OpenAiCompatError::UnknownModel {
            model: model.to_owned(),
        };
        let (id, name) = model.split_once('/').ok_or_else(unknown)?;
        let endpoint = self.endpoints.get(id).ok_or_else(unknown)?;
        let spec = endpoint.models.get(name).ok_or_else(unknown)?;
        Ok(OpenAiCompatProvider {
            endpoint: Arc::clone(endpoint),
            model: name.to_owned(),
            spec: spec.clone(),
        })
    }
}

impl bastion_runtime::agent::ports::ProviderResolver for OpenAiCompatRegistry {
    fn resolve(&self, model: &str) -> anyhow::Result<Box<dyn Provider>> {
        let registered = model
            .split_once('/')
            .is_some_and(|(id, _)| self.endpoints.contains_key(id));
        if registered {
            // A model missing from a registered endpoint is an error, never a
            // reason to send the prompt to another vendor.
            Ok(Box::new(self.provider(model)?))
        } else {
            crate::registry::resolve_provider(model)
        }
    }
}

/// One model of a registered endpoint. Built by
/// [`OpenAiCompatRegistry::provider`].
pub struct OpenAiCompatProvider {
    endpoint: Arc<Endpoint>,
    model: String,
    spec: OpenAiCompatModel,
}

impl std::fmt::Debug for OpenAiCompatProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenAiCompatProvider")
            .field("provider", &self.endpoint.id)
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

impl OpenAiCompatProvider {
    fn require(&self, capability: ModelCapability) -> Result<(), OpenAiCompatError> {
        if self.spec.capabilities.contains(&capability) {
            return Ok(());
        }
        Err(OpenAiCompatError::CapabilityNotDeclared {
            provider: self.endpoint.id.to_owned(),
            model: self.model.clone(),
            capability,
        })
    }

    fn build_request(&self, messages: &[Message], config: &CallConfig) -> anyhow::Result<Value> {
        if !config.tools.is_empty() || config.tool_choice.is_some() {
            self.require(ModelCapability::Tools)?;
        }
        if config.response_format.is_some() {
            self.require(ModelCapability::StructuredOutput)?;
        }

        let mut body = json!({
            "model": self.model,
            "messages": super::build_openai_messages(&config.system_prompt, messages),
            // The older name: compatible vendors document this one, and only
            // OpenAI itself moved to `max_completion_tokens`.
            "max_tokens": config.max_tokens,
        });

        let mut tools = config.tools.clone();
        match &config.tool_choice {
            // Not every vendor accepts a named choice. Offering only that tool
            // and requiring a call says the same thing in a form they all take.
            Some(ToolChoice::Forced(name)) => {
                tools.retain(|t| t["name"].as_str() == Some(name));
                if tools.is_empty() {
                    anyhow::bail!("forced tool '{name}' is not among the tools of this call");
                }
                body["tool_choice"] = json!("required");
            }
            Some(ToolChoice::Required) => body["tool_choice"] = json!("required"),
            Some(ToolChoice::Auto) | None => {}
        }
        if !tools.is_empty() {
            body["tools"] = serde_json::to_value(super::anthropic_tools_to_openai(&tools))?;
        }
        if let Some(schema) = &config.response_format {
            // Not strict, as in `groq.rs`: strict validators refuse the
            // `anyOf` + `$ref` that schemars writes for an optional enum.
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": { "name": "structured", "schema": schema, "strict": false },
            });
        }
        if let Some(temperature) = config.temperature {
            body["temperature"] = json!(temperature);
        }
        Ok(body)
    }

    async fn post(&self, body: &Value) -> Result<Value, OpenAiCompatError> {
        let provider = || self.endpoint.id.to_owned();
        let transport = |e: reqwest::Error| OpenAiCompatError::Transport {
            provider: self.endpoint.id.to_owned(),
            message: self.scrub(&e.without_url().to_string()),
        };

        let response = self
            .endpoint
            .http
            .post(self.endpoint.url.clone())
            .bearer_auth(self.endpoint.api_key.expose_secret())
            .json(body)
            .send()
            .await
            .map_err(transport)?;

        let status = response.status();
        let retry_after_secs = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let text = response.text().await.map_err(transport)?;

        if !status.is_success() {
            // A 401/403 body often repeats part of the key.
            let message = if matches!(status.as_u16(), 401 | 403) {
                "credential refused".to_owned()
            } else {
                self.scrub(&error_message(&text))
            };
            return Err(OpenAiCompatError::Status {
                provider: provider(),
                status: status.as_u16(),
                retry_after_secs,
                message,
            });
        }
        serde_json::from_str(&text).map_err(|_| OpenAiCompatError::InvalidResponse {
            provider: provider(),
            reason: "the body is not JSON".into(),
        })
    }

    fn scrub(&self, text: &str) -> String {
        text.replace(self.endpoint.api_key.expose_secret(), "<redacted>")
            .chars()
            .take(MAX_ERROR_CHARS)
            .collect()
    }

    fn parse(&self, json: &Value) -> Result<LlmResponse, OpenAiCompatError> {
        let invalid = |reason: &str| OpenAiCompatError::InvalidResponse {
            provider: self.endpoint.id.to_owned(),
            reason: reason.to_owned(),
        };
        let message = json["choices"][0]["message"]
            .as_object()
            .ok_or_else(|| invalid("no message in the first choice"))?;

        let mut tool_calls = Vec::new();
        for call in message
            .get("tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(id), Some(name)) = (call["id"].as_str(), call["function"]["name"].as_str())
            else {
                return Err(invalid("a tool call without id or name"));
            };
            // Running a tool with arguments the model did not send is worse
            // than failing the call.
            let arguments = match &call["function"]["arguments"] {
                Value::String(s) if s.trim().is_empty() => json!({}),
                Value::String(s) => serde_json::from_str(s)
                    .map_err(|_| invalid("tool arguments are not valid JSON"))?,
                Value::Null => json!({}),
                other => other.clone(),
            };
            tool_calls.push(ToolCall {
                id: id.to_owned(),
                name: name.to_owned(),
                arguments,
                extra: None,
            });
        }

        Ok(LlmResponse {
            text: strip_think(
                message
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            tool_calls: (!tool_calls.is_empty()).then_some(tool_calls),
            usage: map_usage(json, self.endpoint.usage_style),
        })
    }
}

fn error_message(body: &str) -> String {
    let json: Value = serde_json::from_str(body).unwrap_or_default();
    let message = json["error"]["message"]
        .as_str()
        .or(json["message"].as_str())
        .or(json["detail"].as_str())
        .or(json["error"].as_str());
    message.unwrap_or("no message").to_owned()
}

fn map_usage(json: &Value, style: UsageStyle) -> TokenUsage {
    let usage = &json["usage"];
    let count = |v: &Value| u32::try_from(v.as_u64().unwrap_or(0)).unwrap_or(u32::MAX);
    TokenUsage {
        input_tokens: count(&usage["prompt_tokens"]),
        output_tokens: count(&usage["completion_tokens"]),
        cache_read: count(&usage["prompt_tokens_details"]["cached_tokens"]),
        reasoning_tokens: count(&usage["completion_tokens_details"]["reasoning_tokens"]),
        convention: match style {
            UsageStyle::OpenAi => UsageConvention::Inclusive,
        },
        response_model: json["model"].as_str().map(str::to_owned),
        ..Default::default()
    }
}

#[async_trait::async_trait]
impl Provider for OpenAiCompatProvider {
    async fn complete(
        &self,
        messages: &[Message],
        config: &CallConfig,
    ) -> anyhow::Result<LlmResponse> {
        let body = self.build_request(messages, config)?;
        let json = self.post(&body).await?;
        Ok(self.parse(&json)?)
    }

    async fn complete_simple(&self, prompt: &str) -> anyhow::Result<String> {
        let messages = [Message {
            role: Role::User,
            content: MessageContent::Text(prompt.to_owned()),
        }];
        let config = CallConfig {
            max_tokens: 2048,
            ..Default::default()
        };
        Ok(self.complete(&messages, &config).await?.text)
    }

    fn context_limit(&self) -> usize {
        self.spec.context_limit
    }

    fn model_name(&self) -> &str {
        &self.model
    }

    fn name(&self) -> &'static str {
        self.endpoint.id
    }

    /// `false` sends structured output through the forced-tool-call helper.
    fn supports_json_schema(&self) -> bool {
        self.spec
            .capabilities
            .contains(&ModelCapability::StructuredOutput)
    }
}

#[cfg(test)]
mod tests;
