use super::*;
use crate::call_with_retry;
use bastion_runtime::agent::ports::ProviderResolver;
use bastion_runtime::capability::{CapabilityRegistry, InvokeCtx};
use bastion_runtime::memory::PrivacyTier;
use bastion_runtime::provider_conformance::{run_conformance, CheckOutcome};
use bastion_types::provider_catalog::ProviderModelDescriptor;
use bastion_types::BastionError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KEY_A: &str = "key-aaaa-1111";
const KEY_B: &str = "key-bbbb-2222";

struct Secrets;

impl SecretResolver for Secrets {
    fn resolve(&self, name: &str) -> Result<SecretValue, BastionError> {
        match name {
            "KEY_A" => Ok(SecretValue::new(KEY_A)),
            "KEY_B" => Ok(SecretValue::new(KEY_B)),
            "EMPTY" => Ok(SecretValue::new(" ")),
            _ => Err(BastionError::SecretNotFound { name: name.into() }),
        }
    }
}

#[derive(Clone, Debug)]
struct Seen {
    path: String,
    authorization: String,
    body: Value,
}

type Reply = (u16, &'static str, String);

/// An endpoint on a local port. Records every request and answers what
/// `reply` returns: status, extra header lines, body.
struct FakeEndpoint {
    base_url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl FakeEndpoint {
    async fn start(reply: impl Fn(&Value) -> Reply + Send + 'static) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 8192];
                let (head, body) = loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break (String::new(), Vec::new());
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
                    let length = header(&head, "content-length").parse().unwrap_or(0);
                    if raw.len() >= end + 4 + length {
                        break (head, raw[end + 4..].to_vec());
                    }
                };
                if head.is_empty() {
                    continue;
                }
                let body: Value = serde_json::from_slice(&body).unwrap();
                log.lock().unwrap().push(Seen {
                    path: head.split(' ').nth(1).unwrap().to_owned(),
                    authorization: header(&head, "authorization"),
                    body: body.clone(),
                });
                let (status, headers, text) = reply(&body);
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{text}",
                    text.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        Self { base_url, seen }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn header(head: &str, name: &str) -> String {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default()
}

fn completion(message: Value) -> String {
    json!({
        "model": "sabia-4-2026",
        "service_tier": "a-field-openai-does-not-have",
        "choices": [{ "index": 0, "message": message, "finish_reason": "stop" }],
        "usage": {
            "prompt_tokens": 100,
            "completion_tokens": 20,
            "prompt_tokens_details": { "cached_tokens": 40 },
            "completion_tokens_details": { "reasoning_tokens": 5 }
        }
    })
    .to_string()
}

/// A value for each property of an object schema.
fn fill(schema: &Value) -> Value {
    let properties = schema["properties"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let value = |p: &Value| match p["type"].as_str() {
        Some("boolean") => json!(true),
        Some("integer" | "number") => json!(1),
        _ => p.get("enum").map_or(json!("text"), |e| e[0].clone()),
    };
    Value::Object(
        properties
            .iter()
            .map(|(k, p)| (k.clone(), value(p)))
            .collect(),
    )
}

/// Behaves like a vendor: echoes text, fills the first offered tool when a
/// call is required, answers a schema when one is given.
fn vendor(body: &Value) -> Reply {
    let text = match body["messages"].as_array().unwrap().last().unwrap()["content"].as_str() {
        Some(text) => text.to_owned(),
        None => String::new(),
    };
    let message = if body["tool_choice"] == "required" {
        json!({ "role": "assistant", "content": null, "tool_calls": [{
            "id": "call_1", "type": "function",
            "function": { "name": body["tools"][0]["function"]["name"], "arguments": "{\"ok\":true}" }
        }]})
    } else if let Some(format) = body.get("response_format") {
        let answer = fill(&format["json_schema"]["schema"]);
        json!({ "role": "assistant", "content": answer.to_string() })
    } else {
        json!({ "role": "assistant", "content": text })
    };
    (200, "", completion(message))
}

fn config(id: &str, base_url: &str, key: &str, caps: &[ModelCapability]) -> OpenAiCompatConfig {
    OpenAiCompatConfig::new(id, base_url, key).with_model(
        "sabia-4",
        OpenAiCompatModel::new(128_000).with_capabilities(caps.iter().copied()),
    )
}

fn provider(base_url: &str, caps: &[ModelCapability]) -> OpenAiCompatProvider {
    let mut registry = OpenAiCompatRegistry::new();
    registry
        .register(config("maritaca", base_url, "KEY_A", caps), &Secrets)
        .unwrap();
    registry.provider("maritaca/sabia-4").unwrap()
}

fn user(text: &str) -> Vec<Message> {
    vec![Message {
        role: Role::User,
        content: MessageContent::Text(text.into()),
    }]
}

fn tool(name: &str) -> Value {
    json!({ "name": name, "description": "d", "input_schema": { "type": "object" } })
}

fn compat_error(error: &anyhow::Error) -> &OpenAiCompatError {
    error.downcast_ref().expect("a typed error")
}

// ---- OAC-01 ----

#[tokio::test]
async fn each_endpoint_receives_only_its_own_calls_and_credential() {
    let a = FakeEndpoint::start(vendor).await;
    let b = FakeEndpoint::start(vendor).await;
    let mut registry = OpenAiCompatRegistry::new();
    registry
        .register(config("maritaca", &a.base_url, "KEY_A", &[]), &Secrets)
        .unwrap();
    registry
        .register(config("together", &b.base_url, "KEY_B", &[]), &Secrets)
        .unwrap();

    let first = registry.resolve("maritaca/sabia-4").unwrap();
    let second = registry.resolve("together/sabia-4").unwrap();
    assert_eq!(first.complete_simple("to a").await.unwrap(), "to a");
    assert_eq!(second.complete_simple("to b").await.unwrap(), "to b");
    assert_eq!((first.name(), second.name()), ("maritaca", "together"));
    assert_eq!(first.model_name(), "sabia-4");

    let (a, b) = (a.seen(), b.seen());
    assert_eq!((a.len(), b.len()), (1, 1));
    assert_eq!(a[0].path, "/v1/chat/completions");
    assert_eq!(a[0].authorization, format!("Bearer {KEY_A}"));
    assert_eq!(b[0].authorization, format!("Bearer {KEY_B}"));
    assert_eq!(a[0].body["messages"][0]["content"], "to a");
    assert_eq!(a[0].body["max_tokens"], 2048);
}

#[test]
fn unknown_model_of_a_registered_endpoint_never_goes_to_another_vendor() {
    let mut registry = OpenAiCompatRegistry::new();
    registry
        .register(
            config("maritaca", "https://x.example/v1", "KEY_A", &[]),
            &Secrets,
        )
        .unwrap();
    // Without the check this would reach OpenRouter, which takes any `a/b`.
    let error = registry.resolve("maritaca/other").err().unwrap();
    assert!(matches!(
        compat_error(&error),
        OpenAiCompatError::UnknownModel { .. }
    ));
    // Every other name keeps its usual provider.
    assert_eq!(registry.resolve("llama3").unwrap().name(), "ollama");
}

#[test]
fn a_bad_configuration_is_refused_at_registration() {
    let url = "https://x.example/v1";
    let cases = [
        (
            "an id the egress check treats as local",
            config("ollama", url, "KEY_A", &[]),
        ),
        ("a built-in prefix", config("groq", url, "KEY_A", &[])),
        ("an id with a slash", config("a/b", url, "KEY_A", &[])),
        ("an uppercase id", config("Maritaca", url, "KEY_A", &[])),
        ("an empty id", config("", url, "KEY_A", &[])),
        (
            "plain http",
            config("x", "http://x.example/v1", "KEY_A", &[]),
        ),
        (
            "http to a lookalike host",
            config("x", "http://127.0.0.1.example/v1", "KEY_A", &[]),
        ),
        (
            "another scheme",
            config("x", "ftp://x.example/v1", "KEY_A", &[]),
        ),
        (
            "credentials in the address",
            config("x", "https://u:p@x.example/v1", "KEY_A", &[]),
        ),
        (
            "a key in the query",
            config("x", "https://x.example/v1?key=abc", "KEY_A", &[]),
        ),
        ("not an address", config("x", "nope", "KEY_A", &[])),
        ("an empty secret", config("x", url, "EMPTY", &[])),
        ("a missing secret", config("x", url, "MISSING", &[])),
        (
            "streaming, not implemented",
            config("x", url, "KEY_A", &[ModelCapability::Streaming]),
        ),
        (
            "cancellation, not implemented",
            config("x", url, "KEY_A", &[ModelCapability::Cancellation]),
        ),
        ("no model", OpenAiCompatConfig::new("x", url, "KEY_A")),
        (
            "no context limit",
            OpenAiCompatConfig::new("x", url, "KEY_A").with_model("m", OpenAiCompatModel::new(0)),
        ),
    ];
    for (why, case) in cases {
        let mut registry = OpenAiCompatRegistry::new();
        assert!(registry.register(case, &Secrets).is_err(), "accepted {why}");
        assert!(registry.endpoints.is_empty(), "kept {why}");
    }

    let mut registry = OpenAiCompatRegistry::new();
    registry
        .register(config("x", url, "KEY_A", &[]), &Secrets)
        .unwrap();
    assert!(registry
        .register(config("x", url, "KEY_B", &[]), &Secrets)
        .is_err());
    for local in ["http://localhost:8000/v1", "http://[::1]:8000/v1"] {
        let mut registry = OpenAiCompatRegistry::new();
        registry
            .register(config("x", local, "KEY_A", &[]), &Secrets)
            .unwrap();
    }
}

#[test]
fn a_trailing_slash_does_not_change_the_address() {
    for base in [
        "https://chat.maritaca.ai/api",
        "https://chat.maritaca.ai/api/",
    ] {
        assert_eq!(
            chat_url(base).unwrap().as_str(),
            "https://chat.maritaca.ai/api/chat/completions"
        );
    }
}

#[test]
fn local_only_context_never_reaches_an_endpoint() {
    let p = provider("http://127.0.0.1:9/v1", &[]);
    assert!(
        bastion_runtime::hooks::egress::check_egress(Some(PrivacyTier::LocalOnly), p.name())
            .is_err()
    );
}

// ---- OAC-02 ----

#[tokio::test]
async fn passes_the_shared_conformance_suite() {
    let endpoint = FakeEndpoint::start(vendor).await;
    let caps = [
        ModelCapability::Tools,
        ModelCapability::StructuredOutput,
        ModelCapability::Usage,
    ];
    let report = run_conformance(
        &provider(&endpoint.base_url, &caps),
        &ProviderModelDescriptor::new("sabia-4", 0).with_capabilities(caps),
    )
    .await;
    assert!(report.promotion_ready(), "{:?}", report.failures());
    let passed = report
        .checks
        .iter()
        .filter(|c| c.outcome == CheckOutcome::Passed)
        .count();
    assert_eq!(passed, 6, "{:?}", report.checks);
}

#[tokio::test]
async fn structured_output_uses_a_forced_tool_when_the_endpoint_has_no_native_mode() {
    let endpoint = FakeEndpoint::start(vendor).await;
    let p = provider(&endpoint.base_url, &[ModelCapability::Tools]);
    assert!(!p.supports_json_schema());
    let ctx = InvokeCtx {
        owner: "o".into(),
        privacy_tier: Some(PrivacyTier::CloudOk),
        ..Default::default()
    };
    let out = crate::complete_structured_via_forced_tool_call(
        &p,
        &mut CapabilityRegistry::new(),
        &ctx,
        &user("x"),
        &CallConfig::default(),
        json!({ "type": "object" }),
    )
    .await
    .unwrap();
    assert_eq!(out, r#"{"ok":true}"#);
    assert!(endpoint.seen()[0].body.get("response_format").is_none());
}

#[tokio::test]
async fn a_forced_tool_is_the_only_one_offered() {
    let endpoint = FakeEndpoint::start(vendor).await;
    let p = provider(&endpoint.base_url, &[ModelCapability::Tools]);
    let mut config = CallConfig {
        tools: vec![tool("other"), tool("wanted")],
        tool_choice: Some(ToolChoice::Forced("wanted".into())),
        ..Default::default()
    };
    let calls = p
        .complete(&user("x"), &config)
        .await
        .unwrap()
        .tool_calls
        .unwrap();
    assert_eq!(calls[0].name, "wanted");
    assert_eq!(calls[0].arguments, json!({ "ok": true }));
    let body = &endpoint.seen()[0].body;
    assert_eq!(body["tools"].as_array().unwrap().len(), 1);
    assert_eq!(body["tool_choice"], "required");

    config.tool_choice = Some(ToolChoice::Forced("absent".into()));
    assert!(p.complete(&user("x"), &config).await.is_err());
    assert_eq!(endpoint.seen().len(), 1);
}

#[tokio::test]
async fn error_statuses_are_typed() {
    for status in [400u16, 404, 429, 500, 503] {
        let endpoint = FakeEndpoint::start(move |_| {
            let body = json!({ "error": { "message": "what happened", "code": status } });
            (status, "retry-after: 7\r\n", body.to_string())
        })
        .await;
        let error = provider(&endpoint.base_url, &[])
            .complete(&user("x"), &CallConfig::default())
            .await
            .unwrap_err();
        assert_eq!(
            compat_error(&error),
            &OpenAiCompatError::Status {
                provider: "maritaca".into(),
                status,
                retry_after_secs: Some(7),
                message: "what happened".into(),
            }
        );
    }
}

#[tokio::test]
async fn a_400_is_not_retried() {
    let endpoint = FakeEndpoint::start(|_| (400, "", "{}".into())).await;
    let p = provider(&endpoint.base_url, &[]);
    let (messages, config) = (user("x"), CallConfig::default());
    assert!(call_with_retry(|| p.complete(&messages, &config), 2)
        .await
        .is_err());
    assert_eq!(endpoint.seen().len(), 1);
}

#[tokio::test]
async fn an_unusable_success_is_an_error() {
    let bad_arguments = completion(json!({ "content": null, "tool_calls": [{
        "id": "c", "function": { "name": "t", "arguments": "{\"path\": " }
    }]}));
    for body in ["<html>".to_owned(), "{}".to_owned(), bad_arguments] {
        let endpoint = FakeEndpoint::start(move |_| (200, "", body.clone())).await;
        let error = provider(&endpoint.base_url, &[])
            .complete(&user("x"), &CallConfig::default())
            .await
            .unwrap_err();
        assert!(matches!(
            compat_error(&error),
            OpenAiCompatError::InvalidResponse { .. }
        ));
    }
}

// ---- OAC-03 ----

#[tokio::test]
async fn an_undeclared_capability_is_refused_before_the_network() {
    let endpoint = FakeEndpoint::start(vendor).await;
    let p = provider(&endpoint.base_url, &[]);
    let with_tools = CallConfig {
        tools: vec![tool("t")],
        ..Default::default()
    };
    let with_schema = CallConfig {
        response_format: Some(json!({ "type": "object" })),
        ..Default::default()
    };
    for (config, expected) in [
        (with_tools, ModelCapability::Tools),
        (with_schema, ModelCapability::StructuredOutput),
    ] {
        let error = p.complete(&user("x"), &config).await.unwrap_err();
        assert!(matches!(
            compat_error(&error),
            OpenAiCompatError::CapabilityNotDeclared { capability, .. } if *capability == expected
        ));
    }
    assert!(endpoint.seen().is_empty());
}

// ---- OAC-04 ----

#[tokio::test]
async fn the_credential_never_appears_in_errors_or_debug() {
    let echo = |status: u16| {
        move |_: &Value| {
            let body = json!({ "error": { "message": format!("bad key {KEY_A} (key-aaaa...)") } });
            (status, "", body.to_string())
        }
    };
    for status in [401, 403, 500] {
        let endpoint = FakeEndpoint::start(echo(status)).await;
        let p = provider(&endpoint.base_url, &[]);
        let error = p
            .complete(&user("x"), &CallConfig::default())
            .await
            .unwrap_err();
        let shown = format!("{error} {error:?} {p:?}");
        assert!(!shown.contains(KEY_A), "{status}: {shown}");
        // A refused credential hides the whole message: vendors echo parts.
        assert_eq!(shown.contains("key-aaaa"), status == 500, "{shown}");
    }

    let closed = provider("http://127.0.0.1:9/v1", &[]);
    let error = closed
        .complete(&user("x"), &CallConfig::default())
        .await
        .unwrap_err();
    assert!(matches!(
        compat_error(&error),
        OpenAiCompatError::Transport { .. }
    ));
    assert!(!format!("{error:?}").contains(KEY_A));

    let config = config("x", "https://x.example/v1", "KEY_A", &[]);
    assert!(!format!("{config:?}").contains(KEY_A));
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let other = FakeEndpoint::start(vendor).await;
    let location: &'static str =
        Box::leak(format!("location: {}/chat/completions\r\n", other.base_url).into_boxed_str());
    let endpoint = FakeEndpoint::start(move |_| (307, location, "{}".into())).await;
    let error = provider(&endpoint.base_url, &[])
        .complete(&user("x"), &CallConfig::default())
        .await
        .unwrap_err();
    assert!(matches!(
        compat_error(&error),
        OpenAiCompatError::Status { status: 307, .. }
    ));
    assert!(other.seen().is_empty());
}

// ---- OAC-05 ----

#[tokio::test]
async fn usage_is_normalized() {
    let endpoint = FakeEndpoint::start(vendor).await;
    let usage = provider(&endpoint.base_url, &[])
        .complete(&user("x"), &CallConfig::default())
        .await
        .unwrap()
        .usage;
    assert_eq!((usage.input_tokens, usage.output_tokens), (100, 20));
    assert_eq!((usage.cache_read, usage.reasoning_tokens), (40, 5));
    assert_eq!(usage.convention, UsageConvention::Inclusive);
    assert_eq!(usage.response_model.as_deref(), Some("sabia-4-2026"));
    assert_eq!(usage.actual_cost_usd, None);

    let missing = map_usage(&json!({}), UsageStyle::OpenAi);
    assert_eq!((missing.input_tokens, missing.cache_read), (0, 0));
}

#[test]
fn an_id_is_kept_once() {
    let first = intern("kept-once");
    assert!(std::ptr::eq(first, intern("kept-once")));
}
