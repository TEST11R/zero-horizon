//! Hanger Application, Admin manual review, Approval Audit, and Hanger creation
//! (Owner decision 2026-12-31).
//!
//! A seller submits a `HangerApplication`; an Admin manually reviews it and approves or rejects it.
//! Only an Admin approval creates a `Hanger`. KYC document and country rules remain TBD/optional.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SellerEligibilityMethod {
    Kyc,
    SellerTcAccepted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HangerApplicationStatus {
    Submitted,
    UnderReview,
    Approved,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum HangerError {
    #[error("invalid hanger field: {0}")]
    Invalid(&'static str),
    #[error("invalid hanger application status transition")]
    InvalidTransition,
    #[error("hanger already created for this application")]
    AlreadyApproved,
}

/// Seller's application to open a Hanger (monthly deals shop).
/// No `Hanger` exists until an Admin approves this application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HangerApplication {
    pub application_id: Uuid,
    pub applicant_account_id: Uuid,
    pub proposed_shop_name: String,
    pub eligibility_method: SellerEligibilityMethod,
    /// TBD: KYC document requirements are an open owner decision.
    #[serde(default)]
    pub kyc_documents_ref: Option<Uuid>,
    /// TBD: Jurisdiction / country rules are an open owner decision.
    #[serde(default)]
    pub jurisdiction: Option<String>,
    pub seller_terms_version: u32,
    pub status: HangerApplicationStatus,
    pub submitted_at: u64,
    #[serde(default)]
    pub created_hanger_id: Option<Uuid>,
    pub revision: u64,
}

/// Immutable Admin audit entry for every Hanger application review/decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HangerApprovalAudit {
    pub audit_id: Uuid,
    pub application_id: Uuid,
    pub admin_account_id: Uuid,
    pub previous_status: HangerApplicationStatus,
    pub new_status: HangerApplicationStatus,
    pub decided_at: u64,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub created_hanger_id: Option<Uuid>,
}

/// Approved seller Hanger shop. Created ONLY by `HangerApplication::approve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hanger {
    pub hanger_id: Uuid,
    pub owner_account_id: Uuid,
    pub shop_name: String,
    pub eligibility_method: SellerEligibilityMethod,
    pub application_id: Uuid,
    pub approval_audit_id: Uuid,
    pub seller_terms_version: u32,
    pub created_at: u64,
}

impl HangerApplication {
    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        application_id: Uuid,
        applicant_account_id: Uuid,
        proposed_shop_name: &str,
        eligibility_method: SellerEligibilityMethod,
        kyc_documents_ref: Option<Uuid>,
        jurisdiction: Option<String>,
        seller_terms_version: u32,
        submitted_at: u64,
    ) -> Result<Self, HangerError> {
        let name = proposed_shop_name.trim().to_string();
        if application_id.is_nil()
            || applicant_account_id.is_nil()
            || name.is_empty()
            || name.len() > 80
            || seller_terms_version == 0
            || submitted_at == 0
        {
            return Err(HangerError::Invalid("application"));
        }
        Ok(Self {
            application_id,
            applicant_account_id,
            proposed_shop_name: name,
            eligibility_method,
            kyc_documents_ref,
            jurisdiction: jurisdiction.map(|j| j.trim().to_string()).filter(|j| !j.is_empty()),
            seller_terms_version,
            status: HangerApplicationStatus::Submitted,
            submitted_at,
            created_hanger_id: None,
            revision: 1,
        })
    }

    pub fn mark_under_review(
        &mut self,
        audit_id: Uuid,
        admin_account_id: Uuid,
        note: Option<String>,
        now: u64,
    ) -> Result<HangerApprovalAudit, HangerError> {
        if audit_id.is_nil() || admin_account_id.is_nil() || now == 0 {
            return Err(HangerError::Invalid("review"));
        }
        if self.status != HangerApplicationStatus::Submitted {
            return Err(HangerError::InvalidTransition);
        }
        let prev = self.status;
        self.status = HangerApplicationStatus::UnderReview;
        self.revision = self.revision.saturating_add(1);
        Ok(HangerApprovalAudit {
            audit_id,
            application_id: self.application_id,
            admin_account_id,
            previous_status: prev,
            new_status: self.status,
            decided_at: now,
            note,
            created_hanger_id: None,
        })
    }

    /// Manual Admin approval. Atomically transitions status to `Approved` and creates the single `Hanger`.
    pub fn approve(
        &mut self,
        audit_id: Uuid,
        hanger_id: Uuid,
        admin_account_id: Uuid,
        note: Option<String>,
        now: u64,
    ) -> Result<(Hanger, HangerApprovalAudit), HangerError> {
        if audit_id.is_nil() || hanger_id.is_nil() || admin_account_id.is_nil() || now == 0 {
            return Err(HangerError::Invalid("approval"));
        }
        if self.created_hanger_id.is_some() || self.status == HangerApplicationStatus::Approved {
            return Err(HangerError::AlreadyApproved);
        }
        if !matches!(
            self.status,
            HangerApplicationStatus::Submitted | HangerApplicationStatus::UnderReview
        ) {
            return Err(HangerError::InvalidTransition);
        }
        let prev = self.status;
        self.status = HangerApplicationStatus::Approved;
        self.created_hanger_id = Some(hanger_id);
        self.revision = self.revision.saturating_add(1);

        let audit = HangerApprovalAudit {
            audit_id,
            application_id: self.application_id,
            admin_account_id,
            previous_status: prev,
            new_status: HangerApplicationStatus::Approved,
            decided_at: now,
            note,
            created_hanger_id: Some(hanger_id),
        };
        let hanger = Hanger {
            hanger_id,
            owner_account_id: self.applicant_account_id,
            shop_name: self.proposed_shop_name.clone(),
            eligibility_method: self.eligibility_method,
            application_id: self.application_id,
            approval_audit_id: audit_id,
            seller_terms_version: self.seller_terms_version,
            created_at: now,
        };
        Ok((hanger, audit))
    }

    pub fn reject(
        &mut self,
        audit_id: Uuid,
        admin_account_id: Uuid,
        note: Option<String>,
        now: u64,
    ) -> Result<HangerApprovalAudit, HangerError> {
        if audit_id.is_nil() || admin_account_id.is_nil() || now == 0 {
            return Err(HangerError::Invalid("rejection"));
        }
        if !matches!(
            self.status,
            HangerApplicationStatus::Submitted | HangerApplicationStatus::UnderReview
        ) {
            return Err(HangerError::InvalidTransition);
        }
        let prev = self.status;
        self.status = HangerApplicationStatus::Rejected;
        self.revision = self.revision.saturating_add(1);
        Ok(HangerApprovalAudit {
            audit_id,
            application_id: self.application_id,
            admin_account_id,
            previous_status: prev,
            new_status: HangerApplicationStatus::Rejected,
            decided_at: now,
            note,
            created_hanger_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hanger_created_only_on_admin_approval_with_audit() {
        let mut app = HangerApplication::submit(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "Orbital Hosting",
            SellerEligibilityMethod::SellerTcAccepted,
            None,
            None,
            1,
            1_700_000_000,
        )
        .expect("submit");
        assert_eq!(app.status, HangerApplicationStatus::Submitted);
        assert!(app.created_hanger_id.is_none());

        let admin = Uuid::new_v4();
        let review_audit = app
            .mark_under_review(Uuid::new_v4(), admin, Some("checking".into()), 1_700_000_010)
            .expect("review");
        assert_eq!(review_audit.new_status, HangerApplicationStatus::UnderReview);
        assert!(app.created_hanger_id.is_none());

        let hanger_id = Uuid::new_v4();
        let (hanger, approve_audit) = app
            .approve(
                Uuid::new_v4(),
                hanger_id,
                admin,
                Some("approved".into()),
                1_700_000_020,
            )
            .expect("approve");
        assert_eq!(hanger.hanger_id, hanger_id);
        assert_eq!(hanger.application_id, app.application_id);
        assert_eq!(hanger.approval_audit_id, approve_audit.audit_id);
        assert_eq!(app.created_hanger_id, Some(hanger_id));

        // Second approval must be refused.
        assert_eq!(
            app.approve(Uuid::new_v4(), Uuid::new_v4(), admin, None, 1_700_000_030),
            Err(HangerError::AlreadyApproved)
        );
    }

    #[test]
    fn rejected_hanger_application_creates_no_hanger_and_cannot_approve_later() {
        let mut app = HangerApplication::submit(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "Rejected Shop",
            SellerEligibilityMethod::Kyc,
            None,
            Some("US".into()),
            1,
            1_700_000_000,
        )
        .expect("submit");
        let admin = Uuid::new_v4();
        let audit = app
            .reject(Uuid::new_v4(), admin, Some("incomplete".into()), 1_700_000_010)
            .expect("reject");
        assert_eq!(audit.new_status, HangerApplicationStatus::Rejected);
        assert!(app.created_hanger_id.is_none());
        assert_eq!(
            app.approve(Uuid::new_v4(), Uuid::new_v4(), admin, None, 1_700_000_020),
            Err(HangerError::InvalidTransition)
        );
    }
}
