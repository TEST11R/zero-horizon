//! Phase 6: Ship event bus, outbound webhooks, AI Pilot approval gates and server transfers.
use crate::entitlements::{ExecutorMode, PlanTier, ShipEntitlements};
use crate::ship::PilotKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub const APPROVAL_TTL_SECONDS: u64 = 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipEvent {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub topic: String,
    pub actor_pilot_id: Uuid,
    pub actor_kind: PilotKind,
    pub authorized_by_master_id: Option<Uuid>,
    pub summary: String,
    pub payload_json: Value,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSubscription {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub name: String,
    pub url: String,
    pub topics: Vec<String>,
    pub secret_ref: Option<Uuid>,
    pub enabled: bool,
    pub created_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebhookDeliveryStatus {
    Pending,
    Delivered,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDelivery {
    pub id: Uuid,
    pub subscription_id: Uuid,
    pub event_id: Uuid,
    pub status: WebhookDeliveryStatus,
    pub http_status: Option<u16>,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub created_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub requested_by_pilot_id: Uuid,
    pub requested_by_kind: PilotKind,
    pub action_kind: String,
    pub target_summary: String,
    pub payload_json: Value,
    pub status: ApprovalStatus,
    pub decided_by_master_id: Option<Uuid>,
    pub decision_note: Option<String>,
    pub created_at: u64,
    pub decided_at: Option<u64>,
    #[serde(default)]
    pub acted_by_pilot_id: Option<Uuid>,
    #[serde(default)]
    pub authorized_by_master_id: Option<Uuid>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Queued,
    PendingApproval,
    Running,
    Completed,
    Failed,
    BlockedByTier,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerTransferJob {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub source_server_id: Uuid,
    pub dest_server_id: Uuid,
    pub source_path: String,
    pub dest_path: String,
    pub executor_mode: ExecutorMode,
    pub requested_by_pilot_id: Uuid,
    pub authorized_by_master_id: Option<Uuid>,
    pub status: TransferStatus,
    pub bytes_transferred: u64,
    pub note: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

pub fn valid_text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(|c| c.is_control())
}

pub fn valid_topic(s: &str) -> bool {
    valid_text(s, 100)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'*'))
}

impl WebhookSubscription {
    pub fn validate(&self) -> bool {
        !self.id.is_nil()
            && !self.ship_id.is_nil()
            && valid_text(&self.name, 120)
            && parse_webhook_url(&self.url).is_some()
            && !self.topics.is_empty()
            && self.topics.len() <= 16
            && self.topics.iter().all(|t| valid_topic(t))
            && self.secret_ref.is_none_or(|s| !s.is_nil())
            && self.created_at > 0
    }
    pub fn matches(&self, topic: &str) -> bool {
        self.enabled
            && self.topics.iter().any(|t| {
                t == "*"
                    || t == topic
                    || t.strip_suffix(".*")
                        .is_some_and(|p| topic.starts_with(&format!("{p}.")))
            })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
}

/// Strict HTTP(S) URL parser. Credentials, fragments and ambiguous encodings are rejected.
pub fn parse_webhook_url(url: &str) -> Option<WebhookUrl> {
    if url.len() > 1024
        || !url.is_ascii()
        || url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\' || b == b'#')
    {
        return None;
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default = if https { 443 } else { 80 };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        h.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if tail.is_empty() {
            default
        } else {
            tail.strip_prefix(':')?.parse::<u16>().ok()?
        };
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h.to_ascii_lowercase(), p.parse::<u16>().ok()?)
    } else {
        (authority.to_ascii_lowercase(), default)
    };
    if host.is_empty()
        || port == 0
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return None;
    }
    Some(WebhookUrl { https, host, port })
}

pub fn valid_transfer_path(p: &str) -> bool {
    valid_text(p, 512)
        && p.starts_with('/')
        && !p.split('/').any(|part| part == ".." || part == ".")
        && !p.contains('\\')
}

/// Only explicitly read-only actions are within an AI Pilot's autonomous allowance.
pub fn requires_master_approval(kind: PilotKind, action: &str) -> bool {
    if kind != PilotKind::AiAgent {
        return false;
    }
    !matches!(
        action,
        "server.read" | "inventory.read" | "connector.read" | "radio.read"
    )
}

pub fn transfer_allowed(e: &ShipEntitlements, requested: ExecutorMode) -> bool {
    if requested == ExecutorMode::LocalDirect {
        return true;
    }
    e.plan_tier == PlanTier::Level3Pro50G
        && e.check_executor_mode(ExecutorMode::Level3BackendExecutor)
            .is_ok()
}

/// Accept either a JSON value or a string containing JSON, storing structured JSON.
pub fn default_payload() -> Value {
    serde_json::json!({})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automation_domain_validation_and_guardrails() {
        let mut w = WebhookSubscription {
            id: Uuid::new_v4(),
            ship_id: Uuid::new_v4(),
            name: "ops".into(),
            url: "https://hooks.example.com/events".into(),
            topics: vec!["transfer.*".into()],
            secret_ref: None,
            enabled: true,
            created_at: 1,
        };
        assert!(w.validate());
        assert!(w.matches("transfer.queued"));
        assert!(!w.matches("approval.requested"));
        w.enabled = false;
        assert!(!w.matches("transfer.queued"));
        assert!(parse_webhook_url("file:///etc/passwd").is_none());
        assert!(parse_webhook_url("https://user:pass@example.com/").is_none());
        assert_eq!(parse_webhook_url("http://[::1]:8080/x").unwrap().port, 8080);
        assert!(requires_master_approval(
            PilotKind::AiAgent,
            "server.delete"
        ));
        assert!(requires_master_approval(
            PilotKind::AiAgent,
            "connector.mutate"
        ));
        assert!(!requires_master_approval(PilotKind::AiAgent, "server.read"));
        assert!(!valid_transfer_path("/srv/../etc/passwd"));
        let s = Uuid::new_v4();
        assert!(!transfer_allowed(
            &PlanTier::BaseLocal.default_entitlements(s, 1),
            ExecutorMode::Level3BackendExecutor
        ));
        assert!(transfer_allowed(
            &PlanTier::Level3Pro50G.default_entitlements(s, 1),
            ExecutorMode::Level3BackendExecutor
        ));
    }
}
