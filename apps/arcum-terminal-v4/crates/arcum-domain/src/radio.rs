//! Radio (Timeline, Chats, Inbox) and content-addressed Cloud Object Storage domain models.
use crate::ship::PilotKind;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const MAX_RADIO_BODY_BYTES: usize = 2048;
pub const MAX_RADIO_SUBJECT_BYTES: usize = 200;
pub const MAX_CHANNEL_BYTES: usize = 64;
pub const MAX_FILENAME_BYTES: usize = 256;
pub const MAX_CONTENT_TYPE_BYTES: usize = 128;
pub const MAX_ATTACHMENTS_PER_MESSAGE: usize = 8;
pub const MAX_BLOB_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_CHAT_CHANNEL: &str = "general";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RadioError {
    #[error("invalid identifier")]
    InvalidId,
    #[error("invalid sha256 digest")]
    InvalidSha256,
    #[error("invalid filename")]
    InvalidFilename,
    #[error("invalid content type")]
    InvalidContentType,
    #[error("blob size exceeds limit")]
    BlobTooLarge,
    #[error("invalid channel name")]
    InvalidChannel,
    #[error("message body is empty or too long")]
    InvalidBody,
    #[error("subject is empty or too long")]
    InvalidSubject,
    #[error("too many attachments")]
    TooManyAttachments,
    #[error("invalid timestamp")]
    InvalidTimestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRecord {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub sha256: String,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub owner_pilot_id: Uuid,
    pub ref_count: u32,
    pub created_at: u64,
}

impl BlobRecord {
    pub fn validate(&self) -> Result<(), RadioError> {
        if self.id.is_nil() || self.ship_id.is_nil() || self.owner_pilot_id.is_nil() {
            return Err(RadioError::InvalidId);
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(RadioError::InvalidSha256);
        }
        let fname = self.filename.trim();
        if fname.is_empty()
            || fname.len() > MAX_FILENAME_BYTES
            || fname.contains('/')
            || fname.contains('\\')
            || fname.contains('\0')
        {
            return Err(RadioError::InvalidFilename);
        }
        let ct = self.content_type.trim();
        if ct.is_empty() || ct.len() > MAX_CONTENT_TYPE_BYTES || ct.contains('\0') {
            return Err(RadioError::InvalidContentType);
        }
        if self.size_bytes > MAX_BLOB_BYTES as u64 {
            return Err(RadioError::BlobTooLarge);
        }
        if self.ref_count == 0 {
            return Err(RadioError::InvalidId);
        }
        if self.created_at == 0 {
            return Err(RadioError::InvalidTimestamp);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadioScope {
    #[default]
    #[serde(alias = "Ship", alias = "SHIP")]
    Ship,
    #[serde(alias = "Public", alias = "PUBLIC")]
    Public,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioPost {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub author_pilot_id: Uuid,
    pub author_kind: PilotKind,
    pub scope: RadioScope,
    pub body: String,
    #[serde(default)]
    pub attachment_blob_ids: Vec<Uuid>,
    pub created_at: u64,
}

impl RadioPost {
    pub fn validate(&self) -> Result<(), RadioError> {
        if self.id.is_nil() || self.ship_id.is_nil() || self.author_pilot_id.is_nil() {
            return Err(RadioError::InvalidId);
        }
        let b = self.body.trim();
        if b.is_empty() || b.len() > MAX_RADIO_BODY_BYTES {
            return Err(RadioError::InvalidBody);
        }
        if self.attachment_blob_ids.len() > MAX_ATTACHMENTS_PER_MESSAGE {
            return Err(RadioError::TooManyAttachments);
        }
        if self.attachment_blob_ids.iter().any(|id| id.is_nil()) {
            return Err(RadioError::InvalidId);
        }
        if self.created_at == 0 {
            return Err(RadioError::InvalidTimestamp);
        }
        Ok(())
    }
}

pub fn normalize_channel(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('#').to_ascii_lowercase();
    if trimmed.is_empty() {
        DEFAULT_CHAT_CHANNEL.to_string()
    } else {
        trimmed
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioChatMessage {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub channel: String,
    pub sender_pilot_id: Uuid,
    pub sender_kind: PilotKind,
    pub body: String,
    #[serde(default)]
    pub attachment_blob_ids: Vec<Uuid>,
    pub created_at: u64,
}

impl RadioChatMessage {
    pub fn validate(&self) -> Result<(), RadioError> {
        if self.id.is_nil() || self.ship_id.is_nil() || self.sender_pilot_id.is_nil() {
            return Err(RadioError::InvalidId);
        }
        let ch = self.channel.trim();
        if ch.is_empty()
            || ch.len() > MAX_CHANNEL_BYTES
            || !ch
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(RadioError::InvalidChannel);
        }
        let b = self.body.trim();
        if b.is_empty() || b.len() > MAX_RADIO_BODY_BYTES {
            return Err(RadioError::InvalidBody);
        }
        if self.attachment_blob_ids.len() > MAX_ATTACHMENTS_PER_MESSAGE {
            return Err(RadioError::TooManyAttachments);
        }
        if self.attachment_blob_ids.iter().any(|id| id.is_nil()) {
            return Err(RadioError::InvalidId);
        }
        if self.created_at == 0 {
            return Err(RadioError::InvalidTimestamp);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxItemKind {
    #[default]
    #[serde(alias = "Dm", alias = "DM")]
    Dm,
    #[serde(alias = "Invite", alias = "INVITE")]
    Invite,
    #[serde(alias = "Alert", alias = "ALERT")]
    Alert,
    #[serde(alias = "ApprovalRequest", alias = "APPROVAL_REQUEST")]
    ApprovalRequest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioInboxItem {
    pub id: Uuid,
    pub recipient_pilot_id: Uuid,
    pub ship_id: Uuid,
    pub kind: InboxItemKind,
    pub sender_pilot_id: Uuid,
    pub subject: String,
    pub body: String,
    pub read: bool,
    pub created_at: u64,
}

impl RadioInboxItem {
    pub fn validate(&self) -> Result<(), RadioError> {
        if self.id.is_nil()
            || self.recipient_pilot_id.is_nil()
            || self.ship_id.is_nil()
            || self.sender_pilot_id.is_nil()
        {
            return Err(RadioError::InvalidId);
        }
        let s = self.subject.trim();
        if s.is_empty() || s.len() > MAX_RADIO_SUBJECT_BYTES {
            return Err(RadioError::InvalidSubject);
        }
        let b = self.body.trim();
        if b.is_empty() || b.len() > MAX_RADIO_BODY_BYTES {
            return Err(RadioError::InvalidBody);
        }
        if self.created_at == 0 {
            return Err(RadioError::InvalidTimestamp);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radio_domain_models_validate_cleanly() {
        let ship_id = Uuid::new_v4();
        let pilot_id = Uuid::new_v4();
        let blob = BlobRecord {
            id: Uuid::new_v4(),
            ship_id,
            sha256: "a".repeat(64),
            filename: "notes.txt".into(),
            content_type: "text/plain".into(),
            size_bytes: 128,
            owner_pilot_id: pilot_id,
            ref_count: 1,
            created_at: 1_700_000_000,
        };
        assert_eq!(blob.validate(), Ok(()));

        let mut bad_blob = blob.clone();
        bad_blob.filename = "../etc/passwd".into();
        assert_eq!(bad_blob.validate(), Err(RadioError::InvalidFilename));

        let post = RadioPost {
            id: Uuid::new_v4(),
            ship_id,
            author_pilot_id: pilot_id,
            author_kind: PilotKind::Human,
            scope: RadioScope::Ship,
            body: "Ship online".into(),
            attachment_blob_ids: vec![blob.id],
            created_at: 1_700_000_001,
        };
        assert_eq!(post.validate(), Ok(()));

        let chat = RadioChatMessage {
            id: Uuid::new_v4(),
            ship_id,
            channel: normalize_channel(" #Ops-1 "),
            sender_pilot_id: pilot_id,
            sender_kind: PilotKind::AiAgent,
            body: "All checks green".into(),
            attachment_blob_ids: vec![],
            created_at: 1_700_000_002,
        };
        assert_eq!(chat.channel, "ops-1");
        assert_eq!(chat.validate(), Ok(()));

        let inbox = RadioInboxItem {
            id: Uuid::new_v4(),
            recipient_pilot_id: pilot_id,
            ship_id,
            kind: InboxItemKind::ApprovalRequest,
            sender_pilot_id: Uuid::new_v4(),
            subject: "Deploy approval".into(),
            body: "Approve rollout to eu-west".into(),
            read: false,
            created_at: 1_700_000_003,
        };
        assert_eq!(inbox.validate(), Ok(()));
    }
}
