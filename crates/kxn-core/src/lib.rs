pub mod engine;
pub mod text;
pub mod error;
pub mod models;

pub use engine::evaluator::check_rule;
pub use text::truncate;
pub use models::enums::{Condition, Level, Operator};
pub use models::rule::{ComplianceRef, ConditionNode, ParentRule, RemediationAction, Rule, RulesCondition};
pub use models::scan::{ResultScan, ScanSummary, SubResultScan};

/// Key under which a gathered resource lists the property paths whose value is
/// not known yet — a Pulumi preview describes resources before they exist, and
/// an ID, an ARN or a value the cloud picks at creation has no answer then.
/// The scan loop gives no verdict to a rule whose outcome depends on one of
/// them, instead of reading the gap as an empty string and inventing a
/// violation (or a pass).
pub const UNKNOWN_PROPERTIES_KEY: &str = "_unknown";
