//! `CON-02` capability-scoped MCP tool manifest, staged mutation envelopes, and refusal codes.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{validate_non_empty, validate_schema_version, ContractValidationError};

/// Security classification of an allowlisted MCP tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpToolCapability {
    ReadOnly,
    StagedMutation,
}

/// Static allowlist descriptor for an exposed `ro mcp` tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolDescriptor {
    pub name: String,
    pub capability: McpToolCapability,
    pub description: String,
    pub input_schema: Value,
}

impl McpToolDescriptor {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_non_empty("name", &self.name)?;
        validate_non_empty("description", &self.description)?;
        if !self.input_schema.is_object() {
            return Err(ContractValidationError::new(
                "input_schema",
                "input_schema must be a JSON object",
            ));
        }
        Ok(())
    }
}

/// Complete closed capability manifest exposed by `ro mcp`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCapabilityManifest {
    pub schema_version: String,
    pub tools: Vec<McpToolDescriptor>,
}

impl McpCapabilityManifest {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_schema_version(&self.schema_version)?;
        for tool in &self.tools {
            tool.validate()?;
        }
        Ok(())
    }
}

/// Single file-level diff entry previewed before `CON-01` confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedChangeEntry {
    pub path: String,
    pub op: String,
    pub before_digest: Option<String>,
    pub after_digest: Option<String>,
    pub diff_summary: String,
}

impl StagedChangeEntry {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_non_empty("path", &self.path)?;
        validate_non_empty("op", &self.op)?;
        validate_non_empty("diff_summary", &self.diff_summary)?;
        Ok(())
    }
}

/// Staged mutation preview + `action_digest` awaiting out-of-band `CON-01` confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedMutationEnvelope {
    pub schema_version: String,
    pub stage_id: String,
    pub tool: String,
    pub actor: String,
    pub action_digest: String,
    pub summary: String,
    pub changes: Vec<StagedChangeEntry>,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl StagedMutationEnvelope {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_schema_version(&self.schema_version)?;
        validate_non_empty("stage_id", &self.stage_id)?;
        validate_non_empty("tool", &self.tool)?;
        validate_non_empty("actor", &self.actor)?;
        validate_non_empty("action_digest", &self.action_digest)?;
        validate_non_empty("summary", &self.summary)?;
        if self.changes.is_empty() {
            return Err(ContractValidationError::new(
                "changes",
                "staged mutation must contain at least one change entry",
            ));
        }
        for change in &self.changes {
            change.validate()?;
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

/// Closed set of `CON-02` MCP refusal codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpErrorCode {
    ToolNotAllowlisted,
    PathOutsideWorkspace,
    UnpinnedConfigPathForbidden,
    TestClockUnavailableInReleaseBuild,
}

impl McpErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ToolNotAllowlisted => "tool_not_allowlisted",
            Self::PathOutsideWorkspace => "path_outside_workspace",
            Self::UnpinnedConfigPathForbidden => "unpinned_config_path_forbidden",
            Self::TestClockUnavailableInReleaseBuild => "test_clock_unavailable_in_release_build",
        }
    }
}

impl fmt::Display for McpErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
