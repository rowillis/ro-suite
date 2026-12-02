//! `SDEC-08` Goal provenance classifications and PR gate policy signals.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{validate_non_empty, ContractValidationError};

/// Closed `SDEC-08` provenance classification attached to every Goal in `.ro/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GoalProvenanceKind {
    Planned,
    TrackedUnplanned,
    EmergencyHotfix,
    Unlinked,
}

impl GoalProvenanceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::TrackedUnplanned => "tracked-unplanned",
            Self::EmergencyHotfix => "emergency-hotfix",
            Self::Unlinked => "unlinked",
        }
    }
}

impl fmt::Display for GoalProvenanceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete provenance record explaining why a Goal exists and who is accountable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalProvenance {
    pub kind: GoalProvenanceKind,
    pub deliverable_ref: Option<String>,
    pub tracker_ref: Option<String>,
    pub accountable_owner: String,
    pub break_glass_reason: Option<String>,
    pub reconciliation_ref: Option<String>,
}

impl GoalProvenance {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_non_empty("accountable_owner", &self.accountable_owner)?;
        match self.kind {
            GoalProvenanceKind::Planned => {
                if self
                    .deliverable_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
                {
                    return Err(ContractValidationError::new(
                        "deliverable_ref",
                        "planned provenance requires a non-empty deliverable_ref",
                    ));
                }
            }
            GoalProvenanceKind::TrackedUnplanned => {
                if self
                    .tracker_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
                {
                    return Err(ContractValidationError::new(
                        "tracker_ref",
                        "tracked-unplanned provenance requires a non-empty tracker_ref",
                    ));
                }
            }
            GoalProvenanceKind::EmergencyHotfix => {
                if self
                    .break_glass_reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
                {
                    return Err(ContractValidationError::new(
                        "break_glass_reason",
                        "emergency-hotfix provenance requires a break_glass_reason",
                    ));
                }
            }
            GoalProvenanceKind::Unlinked => {}
        }
        Ok(())
    }
}

/// Audit policy mode for PR / goal close provenance enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrGatePolicy {
    Advisory,
    Governed,
}
