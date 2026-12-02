//! Shared Rust contract definitions bridging `ro-suite` and standalone `ro-core`.
//!
//! Modules populated for `DEL-02` / `DEL-01`:
//! - [`approval`]: `CON-01` out-of-band human approval proofs, trust-root policy, and receipts
//! - [`mcp`]: `CON-02` capability-scoped MCP tool definitions and staged mutation envelopes
//! - [`handoff`]: `SDEC-08` versioned Deliverable Handoff packages (`DEL-*@vN`) and pinned `OUT-*`
//! - [`provenance`]: `SDEC-08` goal provenance classifications and PR gate policy

use std::fmt;

pub mod approval;
pub mod handoff;
pub mod mcp;
pub mod provenance;

/// Semantic schema version for the shared `suite-contracts` crate boundary.
pub const CONTRACT_SCHEMA_VERSION: &str = "0.1.0";

/// Fail-closed validation error returned when a shared contract payload violates invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractValidationError {
    pub field: &'static str,
    pub message: &'static str,
}

impl ContractValidationError {
    pub const fn new(field: &'static str, message: &'static str) -> Self {
        Self { field, message }
    }
}

impl fmt::Display for ContractValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid contract field `{}`: {}", self.field, self.message)
    }
}

impl std::error::Error for ContractValidationError {}

pub(crate) fn validate_non_empty(
    field: &'static str,
    value: &str,
) -> Result<(), ContractValidationError> {
    if value.trim().is_empty() {
        return Err(ContractValidationError::new(field, "must not be empty"));
    }
    Ok(())
}

pub(crate) fn validate_schema_version(value: &str) -> Result<(), ContractValidationError> {
    if value != CONTRACT_SCHEMA_VERSION {
        return Err(ContractValidationError::new(
            "schema_version",
            "does not match CONTRACT_SCHEMA_VERSION",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::approval::{
        ApprovalErrorCode, ApprovalProof, ApprovalProofKind, ApprovalReceipt, AuthorityPolicy,
        PersonSignedToken, SoDMode, SuiteSessionClaims, SuiteSessionToken,
    };
    use super::handoff::{
        DeliverableHandoff, NfrToleranceBand, OutcomeOrigin, PinnedOutcome, ScopedJourney,
    };
    use super::mcp::{
        McpCapabilityManifest, McpErrorCode, McpToolCapability, McpToolDescriptor,
        StagedChangeEntry, StagedMutationEnvelope,
    };
    use super::provenance::{GoalProvenance, GoalProvenanceKind, PrGatePolicy};
    use super::CONTRACT_SCHEMA_VERSION;

    #[test]
    fn contract_schema_version_is_non_empty() {
        assert_eq!(CONTRACT_SCHEMA_VERSION, "0.1.0");
    }

    #[test]
    fn approval_contracts_round_trip_and_canonical_signing_payload() {
        let token = PersonSignedToken {
            schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
            approver_id: "rodney.willis".to_string(),
            role: "tech_lead".to_string(),
            action_digest: "sha256:abcd".to_string(),
            issued_at: 100,
            expires_at: 200,
            nonce: "nonce-123".to_string(),
            public_key_hex: "aa".repeat(32),
            signature_hex: "bb".repeat(64),
        };
        token.validate().expect("valid token");
        let p1 = token.canonical_signing_payload().expect("payload");
        let mut altered_sig = token.clone();
        altered_sig.signature_hex = "cc".repeat(64);
        assert_eq!(
            p1,
            altered_sig.canonical_signing_payload().expect("payload")
        );

        let proof = ApprovalProof::PersonSigned(token);
        let round_trip: ApprovalProof =
            serde_json::from_str(&serde_json::to_string(&proof).unwrap()).unwrap();
        assert_eq!(round_trip, proof);
        assert_eq!(round_trip.proof_kind(), ApprovalProofKind::PersonSignedToken);

        let session = SuiteSessionToken {
            claims: SuiteSessionClaims {
                schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
                issuer_id: "ro-suite-issuer-1".to_string(),
                approver_id: "qa.lead".to_string(),
                role: "qa".to_string(),
                action_digest: "sha256:abcd".to_string(),
                issued_at: 100,
                expires_at: 250,
                nonce: "nonce-456".to_string(),
            },
            signature_hex: "dd".repeat(64),
        };
        session.validate().expect("valid session token");
        assert!(session.claims.canonical_signing_payload().is_ok());

        let receipt = ApprovalReceipt {
            schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
            receipt_id: "RCPT-0001".to_string(),
            actor: "agent-coder".to_string(),
            approver_id: "rodney.willis".to_string(),
            role: "tech_lead".to_string(),
            proof_kind: ApprovalProofKind::SuiteSessionToken,
            action_digest: "sha256:abcd".to_string(),
            issued_at: 100,
            expires_at: 250,
            verified_at: 110,
            sod_mode: SoDMode::Regulated,
            nonce: "nonce-456".to_string(),
        };
        receipt.validate().expect("valid receipt");

        let mut self_receipt = receipt.clone();
        self_receipt.actor = "rodney.willis".to_string();
        assert!(self_receipt.validate().is_err());

        let mut approver_keys = BTreeMap::new();
        approver_keys.insert("rodney.willis".to_string(), "aa".repeat(32));
        let policy = AuthorityPolicy {
            schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
            repo_id: "repo-0123456789abcdef".to_string(),
            sod_mode: SoDMode::Regulated,
            trusted_approver_keys: approver_keys,
            trusted_suite_issuer_keys: BTreeMap::new(),
            four_eyes_roles: BTreeMap::new(),
            policy_signature_hex: "ee".repeat(64),
        };
        policy.validate().expect("valid regulated policy");
        assert_eq!(
            ApprovalErrorCode::ApprovalTokenReplayed.as_str(),
            "approval_token_replayed"
        );
    }

    #[test]
    fn mcp_contracts_validate_and_reject_empty_mutations() {
        let manifest = McpCapabilityManifest {
            schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
            tools: vec![McpToolDescriptor {
                name: "ro_status".to_string(),
                capability: McpToolCapability::ReadOnly,
                description: "Read repository delivery status".to_string(),
                input_schema: json!({ "type": "object" }),
            }],
        };
        manifest.validate().expect("valid manifest");

        let envelope = StagedMutationEnvelope {
            schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
            stage_id: "STG-0001".to_string(),
            tool: "ro_work_add".to_string(),
            actor: "agent-planner".to_string(),
            action_digest: "sha256:1234".to_string(),
            summary: "Add work item".to_string(),
            changes: vec![StagedChangeEntry {
                path: ".ro/goals/GOAL-0001/graph.json".to_string(),
                op: "update".to_string(),
                before_digest: Some("sha256:00".to_string()),
                after_digest: Some("sha256:11".to_string()),
                diff_summary: "+WORK-0001".to_string(),
            }],
            issued_at: 10,
            expires_at: 60,
        };
        envelope.validate().expect("valid staged envelope");
        assert_eq!(
            McpErrorCode::TestClockUnavailableInReleaseBuild.as_str(),
            "test_clock_unavailable_in_release_build"
        );
    }

    #[test]
    fn handoff_and_provenance_contracts_enforce_sdec08_invariants() {
        let handoff = DeliverableHandoff {
            schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
            deliverable_id: "DEL-02".to_string(),
            version: 1,
            target_repo: "ro-core".to_string(),
            pinned_outcomes: vec![PinnedOutcome {
                outcome_id: "OUT-04".to_string(),
                version: 1,
                statement: "Durable store".to_string(),
                origin: OutcomeOrigin::Engineering,
                success_metrics: vec!["cargo test -p ro-store exits 0".to_string()],
            }],
            journeys: vec![ScopedJourney {
                journey_id: "J-01".to_string(),
                title: "Import .gdd".to_string(),
                actors: vec!["PER-06".to_string()],
                failure_recovery: "Refuse migration_source_invalid".to_string(),
            }],
            done_means: vec!["All Batch 1 crates pass".to_string()],
            components: vec!["CMP-04".to_string()],
            contracts: vec!["CON-05".to_string()],
            adrs: vec!["SDEC-07".to_string()],
            nfr_bands: vec![NfrToleranceBand {
                metric: "status_latency_ms".to_string(),
                target: 50.0,
                soft_warn: 100.0,
                hard_ceiling: 250.0,
            }],
            non_goals: vec!["release branch governance".to_string()],
        };
        handoff.validate().expect("valid handoff");

        let planned = GoalProvenance {
            kind: GoalProvenanceKind::Planned,
            deliverable_ref: Some("DEL-02@v1".to_string()),
            tracker_ref: None,
            accountable_owner: "Rodney Willis".to_string(),
            break_glass_reason: None,
            reconciliation_ref: None,
        };
        planned.validate().expect("valid planned provenance");

        let missing_deliverable = GoalProvenance {
            deliverable_ref: None,
            ..planned
        };
        assert!(missing_deliverable.validate().is_err());

        let policy: PrGatePolicy = serde_json::from_str("\"governed\"").unwrap();
        assert_eq!(policy, PrGatePolicy::Governed);
    }
}
