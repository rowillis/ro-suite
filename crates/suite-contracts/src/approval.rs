//! `CON-01` out-of-band human approval proofs, authority policy, and immutable receipts.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{validate_non_empty, validate_schema_version, ContractValidationError};

/// Separation-of-duties enforcement mode for a repository trust root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoDMode {
    Solo,
    Regulated,
}

impl SoDMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Solo => "solo",
            Self::Regulated => "regulated",
        }
    }
}

impl fmt::Display for SoDMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Discriminator identifying the verification mechanism behind an approval receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalProofKind {
    TtyInteractiveAck,
    PersonSignedToken,
    SuiteSessionToken,
}

impl ApprovalProofKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TtyInteractiveAck => "tty_interactive_ack",
            Self::PersonSignedToken => "person_signed_token",
            Self::SuiteSessionToken => "suite_session_token",
        }
    }
}

/// Out-of-band Ed25519 person-signed confirmation bound to an action digest and single-use nonce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonSignedToken {
    pub schema_version: String,
    pub approver_id: String,
    pub role: String,
    pub action_digest: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct CanonicalPersonSignedClaims<'a> {
    action_digest: &'a str,
    approver_id: &'a str,
    expires_at: u64,
    issued_at: u64,
    nonce: &'a str,
    public_key_hex: &'a str,
    role: &'a str,
    schema_version: &'a str,
}

impl PersonSignedToken {
    /// Returns the deterministic canonical JSON byte payload covered by `signature_hex`.
    pub fn canonical_signing_payload(&self) -> Result<Vec<u8>, serde_json::Error> {
        let claims = CanonicalPersonSignedClaims {
            action_digest: &self.action_digest,
            approver_id: &self.approver_id,
            expires_at: self.expires_at,
            issued_at: self.issued_at,
            nonce: &self.nonce,
            public_key_hex: &self.public_key_hex,
            role: &self.role,
            schema_version: &self.schema_version,
        };
        serde_json::to_vec(&claims)
    }

    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_schema_version(&self.schema_version)?;
        validate_non_empty("approver_id", &self.approver_id)?;
        validate_non_empty("role", &self.role)?;
        validate_non_empty("action_digest", &self.action_digest)?;
        validate_non_empty("nonce", &self.nonce)?;
        validate_non_empty("public_key_hex", &self.public_key_hex)?;
        validate_non_empty("signature_hex", &self.signature_hex)?;
        if self.expires_at < self.issued_at {
            return Err(ContractValidationError::new(
                "expires_at",
                "expires_at must not precede issued_at",
            ));
        }
        Ok(())
    }
}

/// Canonical claims inside a `ro-suite` issued Ed25519 session approval token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuiteSessionClaims {
    pub schema_version: String,
    pub issuer_id: String,
    pub approver_id: String,
    pub role: String,
    pub action_digest: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: String,
}

#[derive(Serialize)]
struct CanonicalSuiteSessionClaims<'a> {
    action_digest: &'a str,
    approver_id: &'a str,
    expires_at: u64,
    issued_at: u64,
    issuer_id: &'a str,
    nonce: &'a str,
    role: &'a str,
    schema_version: &'a str,
}

impl SuiteSessionClaims {
    /// Returns the deterministic canonical JSON byte payload signed by `issuer_id`.
    pub fn canonical_signing_payload(&self) -> Result<Vec<u8>, serde_json::Error> {
        let claims = CanonicalSuiteSessionClaims {
            action_digest: &self.action_digest,
            approver_id: &self.approver_id,
            expires_at: self.expires_at,
            issued_at: self.issued_at,
            issuer_id: &self.issuer_id,
            nonce: &self.nonce,
            role: &self.role,
            schema_version: &self.schema_version,
        };
        serde_json::to_vec(&claims)
    }

    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_schema_version(&self.schema_version)?;
        validate_non_empty("issuer_id", &self.issuer_id)?;
        validate_non_empty("approver_id", &self.approver_id)?;
        validate_non_empty("role", &self.role)?;
        validate_non_empty("action_digest", &self.action_digest)?;
        validate_non_empty("nonce", &self.nonce)?;
        if self.expires_at < self.issued_at {
            return Err(ContractValidationError::new(
                "expires_at",
                "expires_at must not precede issued_at",
            ));
        }
        Ok(())
    }
}

/// Signed session approval envelope verified offline against trusted `ro-suite` issuer public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuiteSessionToken {
    pub claims: SuiteSessionClaims,
    pub signature_hex: String,
}

impl SuiteSessionToken {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        self.claims.validate()?;
        validate_non_empty("signature_hex", &self.signature_hex)?;
        Ok(())
    }
}

/// Concrete human approval proof submitted to `ro-authority`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalProof {
    TtyInteractiveAck { approver_id: String, ack_at: u64 },
    PersonSigned(PersonSignedToken),
    SuiteSession(SuiteSessionToken),
}

impl ApprovalProof {
    pub const fn proof_kind(&self) -> ApprovalProofKind {
        match self {
            Self::TtyInteractiveAck { .. } => ApprovalProofKind::TtyInteractiveAck,
            Self::PersonSigned(_) => ApprovalProofKind::PersonSignedToken,
            Self::SuiteSession(_) => ApprovalProofKind::SuiteSessionToken,
        }
    }

    pub fn validate(&self) -> Result<(), ContractValidationError> {
        match self {
            Self::TtyInteractiveAck { approver_id, .. } => {
                validate_non_empty("approver_id", approver_id)
            }
            Self::PersonSigned(token) => token.validate(),
            Self::SuiteSession(token) => token.validate(),
        }
    }
}

/// Immutable audit record persisted to `.ro/` for every verified human-gated decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalReceipt {
    pub schema_version: String,
    pub receipt_id: String,
    pub actor: String,
    pub approver_id: String,
    pub role: String,
    pub proof_kind: ApprovalProofKind,
    pub action_digest: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub verified_at: u64,
    pub sod_mode: SoDMode,
    pub nonce: String,
}

impl ApprovalReceipt {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_schema_version(&self.schema_version)?;
        validate_non_empty("receipt_id", &self.receipt_id)?;
        validate_non_empty("actor", &self.actor)?;
        validate_non_empty("approver_id", &self.approver_id)?;
        validate_non_empty("role", &self.role)?;
        validate_non_empty("action_digest", &self.action_digest)?;
        if self.sod_mode == SoDMode::Regulated && self.actor == self.approver_id {
            return Err(ContractValidationError::new(
                "approver_id",
                "regulated receipt cannot record self-approval",
            ));
        }
        if self.expires_at < self.issued_at {
            return Err(ContractValidationError::new(
                "expires_at",
                "expires_at must not precede issued_at",
            ));
        }
        Ok(())
    }
}

/// Repository authority policy stored in the out-of-repo host trust root and optional signed mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityPolicy {
    pub schema_version: String,
    pub repo_id: String,
    pub sod_mode: SoDMode,
    pub trusted_approver_keys: BTreeMap<String, String>,
    pub trusted_suite_issuer_keys: BTreeMap<String, String>,
    pub four_eyes_roles: BTreeMap<String, String>,
    pub policy_signature_hex: String,
}

#[derive(Serialize)]
struct CanonicalAuthorityPolicyBody<'a> {
    four_eyes_roles: &'a BTreeMap<String, String>,
    repo_id: &'a str,
    schema_version: &'a str,
    sod_mode: SoDMode,
    trusted_approver_keys: &'a BTreeMap<String, String>,
    trusted_suite_issuer_keys: &'a BTreeMap<String, String>,
}

impl AuthorityPolicy {
    /// Returns the deterministic canonical JSON byte payload covered by `policy_signature_hex`.
    pub fn canonical_signing_payload(&self) -> Result<Vec<u8>, serde_json::Error> {
        let body = CanonicalAuthorityPolicyBody {
            four_eyes_roles: &self.four_eyes_roles,
            repo_id: &self.repo_id,
            schema_version: &self.schema_version,
            sod_mode: self.sod_mode,
            trusted_approver_keys: &self.trusted_approver_keys,
            trusted_suite_issuer_keys: &self.trusted_suite_issuer_keys,
        };
        serde_json::to_vec(&body)
    }

    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_schema_version(&self.schema_version)?;
        validate_non_empty("repo_id", &self.repo_id)?;
        if self.sod_mode == SoDMode::Regulated
            && self.trusted_approver_keys.is_empty()
            && self.trusted_suite_issuer_keys.is_empty()
        {
            return Err(ContractValidationError::new(
                "trusted_approver_keys",
                "regulated policy requires at least one trusted approver or issuer key",
            ));
        }
        Ok(())
    }
}

/// Closed set of `CON-01` approval and trust-root refusal codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalErrorCode {
    ApprovalSelfForbidden,
    ApprovalTokenInvalid,
    ApprovalTokenExpired,
    ApprovalOutOfBandRequired,
    SodFourEyesViolation,
    ApprovalTrustRootMissing,
    ApprovalTokenReplayed,
}

impl ApprovalErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApprovalSelfForbidden => "approval_self_forbidden",
            Self::ApprovalTokenInvalid => "approval_token_invalid",
            Self::ApprovalTokenExpired => "approval_token_expired",
            Self::ApprovalOutOfBandRequired => "approval_out_of_band_required",
            Self::SodFourEyesViolation => "sod_four_eyes_violation",
            Self::ApprovalTrustRootMissing => "approval_trust_root_missing",
            Self::ApprovalTokenReplayed => "approval_token_replayed",
        }
    }
}

impl fmt::Display for ApprovalErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
