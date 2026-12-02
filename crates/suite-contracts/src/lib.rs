//! Shared Rust contract definitions bridging `ro-suite` and standalone `ro-core`.
//!
//! Planned modules populated across `DEL-02` / `DEL-01`:
//! - `approval`: `CON-01` out-of-band human approval proofs and receipts
//! - `mcp`: `CON-02` capability-scoped MCP tool definitions and staged mutation envelopes
//! - `handoff`: `SDEC-08` versioned Deliverable Handoff packages (`DEL-*@vN`) and pinned `OUT-*`
//! - `provenance`: `SDEC-08` goal provenance classifications and audit signals

/// Semantic schema version for the shared `suite-contracts` crate boundary.
pub const CONTRACT_SCHEMA_VERSION: &str = "0.1.0";

#[cfg(test)]
mod tests {
    use super::CONTRACT_SCHEMA_VERSION;

    #[test]
    fn contract_schema_version_is_non_empty() {
        assert_eq!(CONTRACT_SCHEMA_VERSION, "0.1.0");
    }
}
