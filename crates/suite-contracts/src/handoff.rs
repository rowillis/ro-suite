//! `SDEC-08` Deliverable Handoff package contracts (`DEL-*@vN`) shared between `ro-composer` and `ro-core`.

use serde::{Deserialize, Serialize};

use crate::{validate_non_empty, validate_schema_version, ContractValidationError};

/// Originating tier for a pinned outcome (`OUT-*@vN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeOrigin {
    Product,
    Engineering,
    Platform,
}

/// Immutable version-pinned outcome referenced inside a Deliverable Handoff package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedOutcome {
    pub outcome_id: String,
    pub version: u32,
    pub statement: String,
    pub origin: OutcomeOrigin,
    pub success_metrics: Vec<String>,
}

impl PinnedOutcome {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_non_empty("outcome_id", &self.outcome_id)?;
        if self.version == 0 {
            return Err(ContractValidationError::new(
                "version",
                "outcome version must be >= 1",
            ));
        }
        validate_non_empty("statement", &self.statement)?;
        if self.success_metrics.is_empty()
            || self.success_metrics.iter().any(|m| m.trim().is_empty())
        {
            return Err(ContractValidationError::new(
                "success_metrics",
                "pinned outcome requires at least one non-empty success metric",
            ));
        }
        Ok(())
    }
}

/// Quantitative non-functional tolerance envelope inherited from a deliverable handoff.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NfrToleranceBand {
    pub metric: String,
    pub target: f64,
    pub soft_warn: f64,
    pub hard_ceiling: f64,
}

impl NfrToleranceBand {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_non_empty("metric", &self.metric)?;
        if !self.target.is_finite() || !self.soft_warn.is_finite() || !self.hard_ceiling.is_finite()
        {
            return Err(ContractValidationError::new(
                "nfr_bands",
                "NFR tolerance thresholds must be finite numbers",
            ));
        }
        Ok(())
    }
}

/// User or operator journey scoped inside a Deliverable Handoff package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedJourney {
    pub journey_id: String,
    pub title: String,
    pub actors: Vec<String>,
    pub failure_recovery: String,
}

impl ScopedJourney {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_non_empty("journey_id", &self.journey_id)?;
        validate_non_empty("title", &self.title)?;
        if self.actors.is_empty() || self.actors.iter().any(|a| a.trim().is_empty()) {
            return Err(ContractValidationError::new(
                "actors",
                "scoped journey requires at least one non-empty actor",
            ));
        }
        validate_non_empty("failure_recovery", &self.failure_recovery)?;
        Ok(())
    }
}

/// Versioned cross-repo Deliverable Handoff payload (`DEL-*@vN`) consumed by `ro goal start`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliverableHandoff {
    pub schema_version: String,
    pub deliverable_id: String,
    pub version: u32,
    pub target_repo: String,
    pub pinned_outcomes: Vec<PinnedOutcome>,
    pub journeys: Vec<ScopedJourney>,
    pub done_means: Vec<String>,
    pub components: Vec<String>,
    pub contracts: Vec<String>,
    pub adrs: Vec<String>,
    pub nfr_bands: Vec<NfrToleranceBand>,
    pub non_goals: Vec<String>,
}

impl DeliverableHandoff {
    pub fn validate(&self) -> Result<(), ContractValidationError> {
        validate_schema_version(&self.schema_version)?;
        validate_non_empty("deliverable_id", &self.deliverable_id)?;
        if self.version == 0 {
            return Err(ContractValidationError::new(
                "version",
                "deliverable version must be >= 1",
            ));
        }
        validate_non_empty("target_repo", &self.target_repo)?;
        if self.pinned_outcomes.is_empty() {
            return Err(ContractValidationError::new(
                "pinned_outcomes",
                "handoff package requires at least one pinned outcome",
            ));
        }
        for outcome in &self.pinned_outcomes {
            outcome.validate()?;
        }
        for journey in &self.journeys {
            journey.validate()?;
        }
        for band in &self.nfr_bands {
            band.validate()?;
        }
        Ok(())
    }
}
