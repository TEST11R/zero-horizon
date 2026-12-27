//! Phase 3 domain types: Vault secret metadata, pre-built connector templates,
//! custom connectors, and the dynamic tool/model registry.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConnectorError {
    #[error("invalid identifier")]
    InvalidId,
    #[error("invalid connector or tool field: {0}")]
    InvalidField(&'static str),
    #[error("unknown connector template")]
    UnknownTemplate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    ApiKey,
    OAuthToken,
    SshKey,
    WebhookSecret,
    Custom,
}

/// Public metadata for a vaulted secret. Never holds plaintext bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub secret_id: Uuid,
    pub ship_id: Uuid,
    pub label: String,
    pub kind: SecretKind,
    pub fingerprint: String,
    pub masked_hint: String,
    pub created_at: u64,
    pub updated_at: u64,
}

impl SecretMetadata {
    pub fn validate(&self) -> Result<(), ConnectorError> {
        if self.secret_id.is_nil() || self.ship_id.is_nil() {
            return Err(ConnectorError::InvalidId);
        }
        if self.label.trim().is_empty()
            || self.label.len() > 128
            || self.label.chars().any(|c| c.is_control())
        {
            return Err(ConnectorError::InvalidField("label"));
        }
        if !self.fingerprint.starts_with("sha256:") || self.fingerprint.len() > 80 {
            return Err(ConnectorError::InvalidField("fingerprint"));
        }
        if self.masked_hint.is_empty() || self.masked_hint.len() > 32 {
            return Err(ConnectorError::InvalidField("masked_hint"));
        }
        if self.created_at == 0 || self.updated_at < self.created_at {
            return Err(ConnectorError::InvalidField("timestamp"));
        }
        Ok(())
    }
}

/// Compute a non-reversible SHA-256 prefix fingerprint and a safe masked hint
/// (last 4 ASCII characters only when the secret is at least 8 bytes long).
pub fn compute_secret_fingerprint_and_hint(plaintext: &[u8]) -> (String, String) {
    let digest = Sha256::digest(plaintext);
    let fingerprint = format!("sha256:{}", &hex::encode(digest)[..12]);
    let masked_hint = match std::str::from_utf8(plaintext) {
        Ok(s) => {
            let trimmed = s.trim();
            let chars: Vec<char> = trimmed.chars().collect();
            if chars.len() >= 8 && chars.iter().all(|c| !c.is_control()) {
                let tail: String = chars[chars.len() - 4..].iter().collect();
                format!("••••{tail}")
            } else {
                "••••".to_string()
            }
        }
        Err(_) => "••••".to_string(),
    };
    (fingerprint, masked_hint)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConnectorSource {
    Template { template_id: String },
    Custom,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorTransport {
    McpHttp,
    McpSse,
    McpStdio,
    OpenAiCompatible,
    HttpApi,
    Database,
    Ssh,
    NativeServer,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorTemplate {
    pub template_id: String,
    pub display_name: String,
    pub provider: String,
    pub transport: ConnectorTransport,
    pub endpoint_placeholder: String,
    pub required_secret_kind: Option<SecretKind>,
    pub description: String,
    pub starter_tools: Vec<String>,
}

/// Built-in read-only catalog of pre-built connector templates.
pub fn builtin_connector_templates() -> Vec<ConnectorTemplate> {
    vec![
        ConnectorTemplate {
            template_id: "mcp-remote".into(),
            display_name: "Remote MCP Server".into(),
            provider: "mcp".into(),
            transport: ConnectorTransport::McpHttp,
            endpoint_placeholder: "https://mcp.example.com/v1".into(),
            required_secret_kind: Some(SecretKind::ApiKey),
            description: "Connect any Streamable HTTP or SSE Model Context Protocol server.".into(),
            starter_tools: vec!["tools/list".into(), "tools/call".into()],
        },
        ConnectorTemplate {
            template_id: "openai-api".into(),
            display_name: "OpenAI API".into(),
            provider: "openai".into(),
            transport: ConnectorTransport::OpenAiCompatible,
            endpoint_placeholder: "https://api.openai.com/v1".into(),
            required_secret_kind: Some(SecretKind::ApiKey),
            description: "OpenAI chat, responses, embeddings, and compatible AI models.".into(),
            starter_tools: vec!["gpt-4.1".into(), "o3-mini".into()],
        },
        ConnectorTemplate {
            template_id: "anthropic-api".into(),
            display_name: "Anthropic API".into(),
            provider: "anthropic".into(),
            transport: ConnectorTransport::HttpApi,
            endpoint_placeholder: "https://api.anthropic.com/v1".into(),
            required_secret_kind: Some(SecretKind::ApiKey),
            description: "Anthropic Messages API for AI Pilot reasoning and tool use.".into(),
            starter_tools: vec!["claude-sonnet".into(), "claude-haiku".into()],
        },
        ConnectorTemplate {
            template_id: "openrouter".into(),
            display_name: "OpenRouter".into(),
            provider: "openrouter".into(),
            transport: ConnectorTransport::OpenAiCompatible,
            endpoint_placeholder: "https://openrouter.ai/api/v1".into(),
            required_secret_kind: Some(SecretKind::ApiKey),
            description: "Unified multi-provider AI model gateway via OpenAI-compatible API.".into(),
            starter_tools: vec!["auto-router".into(), "model-catalog".into()],
        },
        ConnectorTemplate {
            template_id: "huggingface".into(),
            display_name: "Hugging Face Inference".into(),
            provider: "huggingface".into(),
            transport: ConnectorTransport::HttpApi,
            endpoint_placeholder: "https://api-inference.huggingface.co".into(),
            required_secret_kind: Some(SecretKind::ApiKey),
            description: "Hosted open-weight models and inference endpoints on Hugging Face.".into(),
            starter_tools: vec!["text-generation".into(), "feature-extraction".into()],
        },
        ConnectorTemplate {
            template_id: "http-api".into(),
            display_name: "Custom HTTP / REST API".into(),
            provider: "http".into(),
            transport: ConnectorTransport::HttpApi,
            endpoint_placeholder: "https://api.example.com/v1".into(),
            required_secret_kind: Some(SecretKind::ApiKey),
            description: "Connect any webhook, SaaS, or internal REST API with vaulted auth.".into(),
            starter_tools: vec!["http.request".into()],
        },
        ConnectorTemplate {
            template_id: "postgres".into(),
            display_name: "PostgreSQL Database".into(),
            provider: "postgres".into(),
            transport: ConnectorTransport::Database,
            endpoint_placeholder: "postgres://db.example.com:5432/app".into(),
            required_secret_kind: Some(SecretKind::Custom),
            description: "Scoped read/query connector for a PostgreSQL database.".into(),
            starter_tools: vec!["sql.query".into(), "sql.schema".into()],
        },
        ConnectorTemplate {
            template_id: "ssh-server".into(),
            display_name: "SSH Remote Host".into(),
            provider: "ssh".into(),
            transport: ConnectorTransport::Ssh,
            endpoint_placeholder: "ssh://ops@host.example.com:22".into(),
            required_secret_kind: Some(SecretKind::SshKey),
            description: "Connect a remote Linux/Unix server with a vaulted SSH credential.".into(),
            starter_tools: vec!["ssh.exec".into(), "sftp.transfer".into()],
        },
    ]
}

pub fn find_connector_template(template_id: &str) -> Option<ConnectorTemplate> {
    builtin_connector_templates()
        .into_iter()
        .find(|t| t.template_id == template_id)
}

/// Non-secret connector configuration stored in db-ship.
/// Secrets are referenced exclusively by secret_ref_id pointing into db-vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorRecord {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub name: String,
    pub source: ConnectorSource,
    pub provider: String,
    pub transport: ConnectorTransport,
    pub endpoint_url: String,
    pub secret_ref_id: Option<Uuid>,
    pub enabled: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

impl ConnectorRecord {
    pub fn validate(&self) -> Result<(), ConnectorError> {
        if self.id.is_nil() || self.ship_id.is_nil() {
            return Err(ConnectorError::InvalidId);
        }
        if let Some(secret_id) = self.secret_ref_id {
            if secret_id.is_nil() {
                return Err(ConnectorError::InvalidId);
            }
        }
        if self.name.trim().is_empty()
            || self.name.len() > 128
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ConnectorError::InvalidField("name"));
        }
        if self.provider.trim().is_empty()
            || self.provider.len() > 64
            || self.provider.chars().any(|c| c.is_control())
        {
            return Err(ConnectorError::InvalidField("provider"));
        }
        if self.endpoint_url.trim().is_empty()
            || self.endpoint_url.len() > 512
            || self.endpoint_url.chars().any(|c| c.is_control())
        {
            return Err(ConnectorError::InvalidField("endpoint_url"));
        }
        if let ConnectorSource::Template { template_id } = &self.source {
            if find_connector_template(template_id).is_none() {
                return Err(ConnectorError::UnknownTemplate);
            }
        }
        if self.created_at == 0 || self.updated_at < self.created_at {
            return Err(ConnectorError::InvalidField("timestamp"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicToolKind {
    Tool,
    Model,
}

/// Arbitrary MCP tool, AI model, or custom operation attached to a connector in db-ship.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicToolRecord {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub connector_id: Uuid,
    pub name: String,
    pub kind: DynamicToolKind,
    pub description: String,
    pub input_schema: serde_json::Value,
    pub enabled: bool,
    pub created_at: u64,
}

impl DynamicToolRecord {
    pub fn validate(&self) -> Result<(), ConnectorError> {
        if self.id.is_nil() || self.ship_id.is_nil() || self.connector_id.is_nil() {
            return Err(ConnectorError::InvalidId);
        }
        if self.name.trim().is_empty()
            || self.name.len() > 128
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ConnectorError::InvalidField("name"));
        }
        if self.description.len() > 512 || self.description.chars().any(|c| c.is_control()) {
            return Err(ConnectorError::InvalidField("description"));
        }
        if !self.input_schema.is_object() {
            return Err(ConnectorError::InvalidField("input_schema"));
        }
        let schema_len = serde_json::to_string(&self.input_schema)
            .map(|s| s.len())
            .unwrap_or(usize::MAX);
        if schema_len > 2048 {
            return Err(ConnectorError::InvalidField("input_schema"));
        }
        if self.created_at == 0 {
            return Err(ConnectorError::InvalidField("created_at"));
        }
        Ok(())
    }
}


/// Per-Pilot authorization grant and rate/token/spend ceilings for a Ship connector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorPilotGrant {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub pilot_id: Uuid,
    pub connector_id: Uuid,
    /// Empty means all tools on that connector are allowed.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Maximum requests per 60-second window (0 = unlimited).
    pub rate_limit_per_min: u32,
    /// Maximum tokens per 30-day rolling window (0 = unlimited).
    pub token_limit_monthly: u64,
    /// Maximum spend in cents per 30-day rolling window (0 = unlimited).
    pub spend_limit_cents_monthly: u64,
    /// Unix timestamp in seconds when this grant expires (0 = no expiry).
    pub expires_at: u64,
    pub active: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

impl ConnectorPilotGrant {
    pub fn validate(&self) -> Result<(), ConnectorError> {
        if self.id.is_nil()
            || self.ship_id.is_nil()
            || self.pilot_id.is_nil()
            || self.connector_id.is_nil()
        {
            return Err(ConnectorError::InvalidId);
        }
        if self.allowed_tools.len() > 64 {
            return Err(ConnectorError::InvalidField("allowed_tools"));
        }
        for tool in &self.allowed_tools {
            if tool.trim().is_empty()
                || tool.len() > 128
                || tool.chars().any(|c| c.is_control())
            {
                return Err(ConnectorError::InvalidField("allowed_tools"));
            }
        }
        if self.created_at == 0
            || self.updated_at < self.created_at
            || (self.expires_at != 0 && self.expires_at < self.created_at)
        {
            return Err(ConnectorError::InvalidField("timestamp"));
        }
        Ok(())
    }

    pub fn is_active_at(&self, now: u64) -> bool {
        self.active && (self.expires_at == 0 || now < self.expires_at)
    }

    pub fn allows_tool(&self, tool_name: &str) -> bool {
        self.allowed_tools.is_empty() || self.allowed_tools.iter().any(|t| t == tool_name)
    }
}

/// Audit and metering record for every Bridge MCP / connector tool invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorInvocationLog {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub pilot_id: Uuid,
    pub pilot_kind: crate::ship::PilotKind,
    /// Nil UUID indicates a built-in Ship discovery tool (e.g. ship/status).
    pub connector_id: Uuid,
    pub tool_name: String,
    /// "ok" | "denied" | "rate_limited" | "quota_exceeded" | "error"
    pub status: String,
    pub latency_ms: u64,
    pub request_count: u64,
    pub tokens_used: u64,
    pub spend_cents: u64,
    pub created_at: u64,
}

impl ConnectorInvocationLog {
    pub fn validate(&self) -> Result<(), ConnectorError> {
        if self.id.is_nil() || self.ship_id.is_nil() || self.pilot_id.is_nil() {
            return Err(ConnectorError::InvalidId);
        }
        if self.tool_name.trim().is_empty()
            || self.tool_name.len() > 192
            || self.tool_name.chars().any(|c| c.is_control())
        {
            return Err(ConnectorError::InvalidField("tool_name"));
        }
        if !matches!(
            self.status.as_str(),
            "ok" | "denied" | "rate_limited" | "quota_exceeded" | "error"
        ) {
            return Err(ConnectorError::InvalidField("status"));
        }
        if self.created_at == 0 {
            return Err(ConnectorError::InvalidField("timestamp"));
        }
        Ok(())
    }
}

/// Structured reason a Pilot's connector tool invocation was denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorGrantDenial {
    NoActiveGrant,
    ToolNotAllowed,
    RateLimited,
    TokenQuotaExceeded,
    SpendLimitExceeded,
    CommercialRequestQuotaExceeded,
    CommercialTokenQuotaExceeded,
}

impl ConnectorGrantDenial {
    pub fn status_str(&self) -> &'static str {
        match self {
            Self::NoActiveGrant | Self::ToolNotAllowed => "denied",
            Self::RateLimited => "rate_limited",
            Self::TokenQuotaExceeded
            | Self::SpendLimitExceeded
            | Self::CommercialRequestQuotaExceeded
            | Self::CommercialTokenQuotaExceeded => "quota_exceeded",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_catalog_has_all_eight_templates() {
        let templates = builtin_connector_templates();
        assert_eq!(templates.len(), 8);
        for id in [
            "mcp-remote",
            "openai-api",
            "anthropic-api",
            "openrouter",
            "huggingface",
            "http-api",
            "postgres",
            "ssh-server",
        ] {
            assert!(find_connector_template(id).is_some(), "missing template {id}");
        }
    }

    #[test]
    fn secret_fingerprint_and_mask_never_expose_short_secrets() {
        let (fp1, hint1) = compute_secret_fingerprint_and_hint(b"sk-proj-supersecret9876");
        assert!(fp1.starts_with("sha256:"));
        assert_eq!(hint1, "••••9876");
        let (fp2, hint2) = compute_secret_fingerprint_and_hint(b"short");
        assert!(fp2.starts_with("sha256:"));
        assert_eq!(hint2, "••••");
    }

    #[test]
    fn connector_and_dynamic_tool_validation() {
        let ship = Uuid::new_v4();
        let conn = ConnectorRecord {
            id: Uuid::new_v4(),
            ship_id: ship,
            name: "Primary OpenAI".into(),
            source: ConnectorSource::Template {
                template_id: "openai-api".into(),
            },
            provider: "openai".into(),
            transport: ConnectorTransport::OpenAiCompatible,
            endpoint_url: "https://api.openai.com/v1".into(),
            secret_ref_id: Some(Uuid::new_v4()),
            enabled: true,
            created_at: 100,
            updated_at: 100,
        };
        assert!(conn.validate().is_ok());

        let tool = DynamicToolRecord {
            id: Uuid::new_v4(),
            ship_id: ship,
            connector_id: conn.id,
            name: "gpt-4.1".into(),
            kind: DynamicToolKind::Model,
            description: "Primary reasoning model".into(),
            input_schema: serde_json::json!({"type": "object", "properties": {"prompt": {"type": "string"}}}),
            enabled: true,
            created_at: 101,
        };
        assert!(tool.validate().is_ok());

        let mut bad_tool = tool;
        bad_tool.input_schema = serde_json::json!(["not-an-object"]);
        assert_eq!(
            bad_tool.validate(),
            Err(ConnectorError::InvalidField("input_schema"))
        );
    }
}
