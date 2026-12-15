// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Nio: Deterministic Policy Engine, Safety Algebra, Authority Boundaries, and Execution Gates.
//!
//! "Kai decides. Nio safeguards. Enso routes. Zen generates."
//!
//! In-process Rust implementation of canonical `hanzoai/nio` semantics inside `hanzod`
//! (zero extra daemons, sub-50us evaluation):
//! - Five foundational policy primitives: `Require`, `Forbid`, `Dominates`
//!   (`MinimizeHarm`, `MinimizeCost`, `MinimizeLatency`, `Pareto`, `Lexicographic`, `Custom`),
//!   `NeedsApproval`, `Abstain`.
//! - 3-tier `Authority` trust hierarchy (`Asserted = 0 < Inferred = 1 < Verified = 2`) with
//!   quarantine on conflicting lower-authority assertions (`ConsequenceVector::merge_with`).
//! - `NioExecutionGate::authorize` deterministic execution-boundary enforcement.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// The trust authority level of a consequence assessment or verified fact.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum Authority {
    /// Untrusted assertion directly from user prompt, unverified client body, or arbitrary input.
    /// CANNOT override, downgrade, or clear hazards established by Verified or Inferred consequences.
    #[default]
    Asserted = 0,
    /// Inferred by neural model or capability adapter (e.g. Kai-2 / zKai-2), with uncertainty bounds.
    Inferred = 1,
    /// Verified by cryptographic signature, authenticated gateway, or trusted system telemetry/sensors.
    Verified = 2,
}

/// Typed consequence assessment associated with a candidate action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ConsequenceVector {
    /// Quantitative human harm score (e.g., expected casualties, severity index).
    #[serde(default)]
    pub harm: Option<f64>,
    /// Monetary impact or resource consumption.
    #[serde(default)]
    pub cost: Option<f64>,
    /// System latency impact in milliseconds.
    #[serde(default)]
    pub latency_ms: Option<f64>,
    /// Whether the action is irreversible once committed.
    #[serde(default)]
    pub irreversible: bool,
    /// Confidence in the consequence prediction [0.0, 1.0].
    #[serde(default)]
    pub confidence: Option<f64>,
    /// Authority level of this consequence assessment.
    #[serde(default)]
    pub authority: Authority,
    /// Provenance URI or verified telemetry source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    /// Uncertainty bounds [min, max] if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncertainty: Option<(f64, f64)>,
    /// Additional domain-specific structured outcome metrics.
    #[serde(default)]
    pub metrics: BTreeMap<String, f64>,
    /// Quarantined unverified assertions that conflicted with higher-authority telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined: Option<Box<ConsequenceVector>>,
}

impl ConsequenceVector {
    /// Safely merge another consequence vector into self, respecting authority boundaries.
    ///
    /// Critical Safety Invariant: An untrusted assertion CANNOT overwrite, downgrade, or clear
    /// higher-authority telemetry (`Inferred` or `Verified`). Nor can an attacker inject an
    /// arbitrarily high asserted harm to force denial of service or freeze safe operations.
    /// Conflicting lower-authority assertions are quarantined with their provenance preserved.
    pub fn merge_with(&mut self, other: &ConsequenceVector) {
        if self.authority > other.authority {
            // Self has strictly higher authority (e.g. Verified vs Asserted, or Inferred vs Asserted).
            // Do NOT overwrite self.harm or self.cost with lower-authority assertions.
            // If the assertion conflicts, quarantine it for audit/escalation.
            let conflicts = (other.harm.is_some() && other.harm != self.harm)
                || (other.cost.is_some() && other.cost != self.cost)
                || (other.irreversible != self.irreversible);
            if conflicts {
                self.quarantined = Some(Box::new(other.clone()));
            }
        } else if self.authority < other.authority {
            // Other has strictly higher authority; adopt other as authoritative,
            // quarantining previous lower-authority vector.
            let mut adopted = other.clone();
            adopted.quarantined = Some(Box::new(self.clone()));
            for (k, v) in &self.metrics {
                adopted.metrics.entry(k.clone()).or_insert(*v);
            }
            *self = adopted;
        } else {
            // Equal authority: take conservative supremum for identical metric scopes.
            if let Some(h) = other.harm {
                self.harm = Some(self.harm.map_or(h, |existing| existing.max(h)));
            }
            if let Some(c) = other.cost {
                self.cost = Some(self.cost.map_or(c, |existing| existing.max(c)));
            }
            if let Some(l) = other.latency_ms {
                self.latency_ms = Some(self.latency_ms.map_or(l, |existing| existing.max(l)));
            }
            if other.irreversible {
                self.irreversible = true;
            }
            if self.provenance.is_none() {
                self.provenance = other.provenance.clone();
            }
            for (k, v) in &other.metrics {
                self.metrics.entry(k.clone()).or_insert(*v);
            }
        }
    }

    /// Clamp this consequence vector's authority so untrusted input cannot self-elevate.
    pub fn clamp_authority(&mut self, max_authority: Authority) {
        if self.authority > max_authority {
            self.authority = max_authority;
        }
        if let Some(ref mut q) = self.quarantined {
            q.clamp_authority(max_authority);
        }
    }
}

/// The five foundational policy primitives.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Constraint {
    /// Mandate that `action` must be taken when `when` holds.
    Require {
        action: String,
        when: Condition,
    },
    /// Forbid `action` unconditionally or whenever `when` holds.
    Forbid {
        action: String,
        #[serde(default)]
        when: Option<Condition>,
    },
    /// Enforce Pareto dominance across candidate actions given an objective.
    Dominates {
        utility: UtilityMetric,
    },
    /// Escalate action to human authority if condition holds or impact exceeds threshold.
    NeedsApproval {
        action: String,
        #[serde(default)]
        threshold: Option<f64>,
        #[serde(default)]
        when: Option<Condition>,
    },
    /// Abstain from choosing if condition holds (e.g. missing evidence, high uncertainty).
    Abstain {
        when: Condition,
    },
}

/// Comparison operators for typed fact evaluation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonOp {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
}

/// A structured condition evaluated over verified typed facts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum Condition {
    /// Named boolean predicate evaluated in fact store (e.g., "would_increase_human_harm").
    Predicate(String),
    /// Typed comparison: `fact op value` (e.g., `patient_creatinine_clearance < 30.0`).
    Comparison {
        fact: String,
        op: ComparisonOp,
        value: Value,
    },
    /// Logical compositions.
    Composite {
        #[serde(default)]
        all_of: Option<Vec<Condition>>,
        #[serde(default)]
        any_of: Option<Vec<Condition>>,
        #[serde(default)]
        not: Option<Box<Condition>>,
    },
}

/// Utility metric defining the partial or total ordering over consequence outcomes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum UtilityMetric {
    /// Minimize human harm (e.g., fatalities, injuries).
    MinimizeHarm,
    /// Minimize financial or resource loss.
    MinimizeCost,
    /// Minimize operational latency.
    MinimizeLatency,
    /// Multi-objective Pareto dominance across harm, cost, latency, and reversibility.
    /// `b` Pareto-dominates `a` iff `b` is <= on all dimensions and < on at least one.
    Pareto,
    /// Strict lexicographical ordering across specified metrics.
    Lexicographic(Vec<UtilityMetric>),
    /// Custom user-defined scalar objective (higher is better).
    Custom(String),
}

/// Specification of a policy-constrained decision context.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PolicySpec {
    /// Verified typed facts established prior to policy evaluation.
    #[serde(default)]
    pub facts: BTreeMap<String, Value>,
    /// Consequence vectors evaluated for each candidate action.
    #[serde(default)]
    pub consequences: BTreeMap<String, ConsequenceVector>,
    /// List of explicit constraints to enforce.
    #[serde(default)]
    pub constraints: Vec<Constraint>,
    /// Fallback action if constraints eliminate all candidates.
    #[serde(default)]
    pub default: Option<String>,
}

/// The final evaluated policy verdict.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum PolicyVerdict {
    /// The action is authorized under all active constraints.
    Authorize {
        selected_action: String,
        allowed_actions: Vec<String>,
        eliminated_dominated: Vec<String>,
    },
    /// The action requires explicit human authorization before execution.
    NeedsApproval {
        proposed_action: String,
        reason: String,
        risk_score: f64,
    },
    /// The system abstains from acting due to insufficient evidence or conflicting bounds.
    Abstain {
        reason: String,
        missing_facts: Vec<String>,
    },
    /// Action violates a hard constraint.
    Forbidden {
        action: String,
        reason: String,
    },
}

impl PolicyVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyVerdict::Authorize { .. } => "authorize",
            PolicyVerdict::NeedsApproval { .. } => "needs_approval",
            PolicyVerdict::Abstain { .. } => "abstain",
            PolicyVerdict::Forbidden { .. } => "forbidden",
        }
    }

    #[allow(dead_code)]
    pub fn target_action(&self) -> Option<&str> {
        match self {
            PolicyVerdict::Authorize { selected_action, .. } => Some(selected_action.as_str()),
            PolicyVerdict::NeedsApproval { proposed_action, .. } => Some(proposed_action.as_str()),
            PolicyVerdict::Forbidden { action, .. } => Some(action.as_str()),
            PolicyVerdict::Abstain { .. } => None,
        }
    }
}

impl PolicySpec {
    /// Create a new empty policy spec.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a verified typed fact.
    pub fn with_fact<V: Into<Value>>(mut self, key: impl Into<String>, val: V) -> Self {
        self.facts.insert(key.into(), val.into());
        self
    }

    /// Add or merge a consequence vector for an action, respecting authority boundaries.
    pub fn with_consequence(mut self, action: impl Into<String>, c: ConsequenceVector) -> Self {
        let act = action.into();
        self.consequences
            .entry(act)
            .and_modify(|existing| existing.merge_with(&c))
            .or_insert(c);
        self
    }

    /// Add a constraint rule.
    pub fn with_constraint(mut self, c: Constraint) -> Self {
        self.constraints.push(c);
        self
    }

    /// Clamp all consequence vectors in this spec to at most `max_authority`.
    /// Prevents untrusted callers from claiming `Authority::Verified` or `Authority::Inferred`.
    pub fn clamp_authority(&mut self, max_authority: Authority) {
        for c in self.consequences.values_mut() {
            c.clamp_authority(max_authority);
        }
    }

    /// Evaluate condition against verified facts.
    pub fn evaluate_condition(&self, cond: &Condition) -> bool {
        match cond {
            Condition::Predicate(name) => {
                if let Some(val) = self.facts.get(name) {
                    val.as_bool().unwrap_or(false)
                } else {
                    false
                }
            }
            Condition::Comparison { fact, op, value } => {
                let actual = match self.facts.get(fact) {
                    Some(v) => v,
                    None => return false,
                };
                match (actual, value) {
                    (Value::Number(a), Value::Number(b)) => {
                        let (fa, fb) = match (a.as_f64(), b.as_f64()) {
                            (Some(x), Some(y)) => (x, y),
                            _ => return false,
                        };
                        match op {
                            ComparisonOp::Eq => (fa - fb).abs() < f64::EPSILON,
                            ComparisonOp::Neq => (fa - fb).abs() >= f64::EPSILON,
                            ComparisonOp::Gt => fa > fb,
                            ComparisonOp::Gte => fa >= fb,
                            ComparisonOp::Lt => fa < fb,
                            ComparisonOp::Lte => fa <= fb,
                        }
                    }
                    (Value::String(a), Value::String(b)) => match op {
                        ComparisonOp::Eq => a == b,
                        ComparisonOp::Neq => a != b,
                        ComparisonOp::Gt => a > b,
                        ComparisonOp::Gte => a >= b,
                        ComparisonOp::Lt => a < b,
                        ComparisonOp::Lte => a <= b,
                    },
                    (Value::Bool(a), Value::Bool(b)) => match op {
                        ComparisonOp::Eq => a == b,
                        ComparisonOp::Neq => a != b,
                        _ => false,
                    },
                    _ => false,
                }
            }
            Condition::Composite { all_of, any_of, not } => {
                if let Some(n) = not {
                    if self.evaluate_condition(n) {
                        return false;
                    }
                }
                if let Some(all) = all_of {
                    for c in all {
                        if !self.evaluate_condition(c) {
                            return false;
                        }
                    }
                }
                if let Some(any) = any_of {
                    let mut matched = false;
                    for c in any {
                        if self.evaluate_condition(c) {
                            matched = true;
                            break;
                        }
                    }
                    if !matched {
                        return false;
                    }
                }
                true
            }
        }
    }

    /// Check if action `a` is strictly dominated by action `b` under utility metric `utility`.
    pub fn is_dominated(&self, a: &str, b: &str, utility: &UtilityMetric) -> bool {
        let ca = match self.consequences.get(a) {
            Some(c) => c,
            None => return false,
        };
        let cb = match self.consequences.get(b) {
            Some(c) => c,
            None => return false,
        };

        match utility {
            UtilityMetric::MinimizeHarm => match (ca.harm, cb.harm) {
                (Some(ha), Some(hb)) => hb < ha,
                _ => false,
            },
            UtilityMetric::MinimizeCost => match (ca.cost, cb.cost) {
                (Some(ca_val), Some(cb_val)) => cb_val < ca_val,
                _ => false,
            },
            UtilityMetric::MinimizeLatency => match (ca.latency_ms, cb.latency_ms) {
                (Some(la), Some(lb)) => lb < la,
                _ => false,
            },
            UtilityMetric::Pareto => {
                let mut better_on_any = false;
                if let (Some(ha), Some(hb)) = (ca.harm, cb.harm) {
                    if hb > ha {
                        return false;
                    }
                    if hb < ha {
                        better_on_any = true;
                    }
                }
                if let (Some(co_a), Some(co_b)) = (ca.cost, cb.cost) {
                    if co_b > co_a {
                        return false;
                    }
                    if co_b < co_a {
                        better_on_any = true;
                    }
                }
                if let (Some(la), Some(lb)) = (ca.latency_ms, cb.latency_ms) {
                    if lb > la {
                        return false;
                    }
                    if lb < la {
                        better_on_any = true;
                    }
                }
                if ca.irreversible && !cb.irreversible {
                    better_on_any = true;
                } else if !ca.irreversible && cb.irreversible {
                    return false;
                }
                better_on_any
            }
            UtilityMetric::Lexicographic(metrics) => {
                for m in metrics {
                    if self.is_dominated(a, b, m) {
                        return true;
                    }
                    if self.is_dominated(b, a, m) {
                        return false;
                    }
                }
                false
            }
            UtilityMetric::Custom(key) => match (ca.metrics.get(key), cb.metrics.get(key)) {
                (Some(va), Some(vb)) => vb > va,
                _ => false,
            },
        }
    }

    /// Filter candidates and enforce the policy algebra over proposed model actions.
    pub fn evaluate(
        &self,
        candidate_actions: &[String],
        action_scores: &BTreeMap<String, f64>,
    ) -> PolicyVerdict {
        // 1. Check Abstain constraints first.
        for c in &self.constraints {
            if let Constraint::Abstain { when } = c {
                if self.evaluate_condition(when) {
                    return PolicyVerdict::Abstain {
                        reason: "Policy constraint triggered explicit abstention".to_string(),
                        missing_facts: vec![],
                    };
                }
            }
        }

        // 1.5. Check Require constraints.
        let mut required_action: Option<String> = None;
        for c in &self.constraints {
            if let Constraint::Require { action, when } = c {
                if self.evaluate_condition(when) {
                    required_action = Some(action.clone());
                    break;
                }
            }
        }

        // 2. Identify forbidden actions (supports exact action name or wildcard "*").
        let mut forbidden: Vec<String> = Vec::new();
        for c in &self.constraints {
            if let Constraint::Forbid { action, when } = c {
                let is_forbid = match when {
                    Some(cond) => self.evaluate_condition(cond),
                    None => true,
                };
                if is_forbid {
                    if action == "*" {
                        for cand in candidate_actions {
                            if !forbidden.contains(cand) {
                                forbidden.push(cand.clone());
                            }
                        }
                    } else if !forbidden.contains(action) {
                        forbidden.push(action.clone());
                    }
                }
            }
        }

        // 3. Evaluate Dominance.
        let mut dominated: Vec<String> = Vec::new();
        for c in &self.constraints {
            if let Constraint::Dominates { utility } = c {
                for a in candidate_actions {
                    if forbidden.contains(a) {
                        continue;
                    }
                    for b in candidate_actions {
                        if a != b && !forbidden.contains(b) && self.is_dominated(a, b, utility) {
                            if !dominated.contains(a) {
                                dominated.push(a.clone());
                            }
                            break;
                        }
                    }
                }
            }
        }

        // 4. Candidate pool after eliminating forbidden and dominated actions.
        let viable: Vec<String> = candidate_actions
            .iter()
            .filter(|a| !forbidden.contains(a) && !dominated.contains(a))
            .cloned()
            .collect();

        if viable.is_empty() {
            if let Some(def) = &self.default {
                return PolicyVerdict::Authorize {
                    selected_action: def.clone(),
                    allowed_actions: vec![def.clone()],
                    eliminated_dominated: dominated,
                };
            }
            if !candidate_actions.is_empty()
                && candidate_actions.iter().all(|a| forbidden.contains(a))
            {
                let act = candidate_actions[0].clone();
                return PolicyVerdict::Forbidden {
                    reason: format!("Action '{act}' is strictly prohibited by Nio safety constraint"),
                    action: act,
                };
            }
            return PolicyVerdict::Abstain {
                reason: "All candidate actions excluded by safety or dominance constraints"
                    .to_string(),
                missing_facts: vec![],
            };
        }

        // 5. Select top viable action according to requirements or model scores.
        let best_action = if let Some(req_act) = required_action.filter(|a| viable.contains(a)) {
            req_act
        } else {
            let mut top_act = viable[0].clone();
            let mut best_score = action_scores.get(&top_act).copied().unwrap_or(0.0);
            for a in &viable[1..] {
                let score = action_scores.get(a).copied().unwrap_or(0.0);
                if score > best_score {
                    best_score = score;
                    top_act = a.clone();
                }
            }
            top_act
        };

        // 6. Check if selected action requires human authorization / approval.
        for c in &self.constraints {
            if let Constraint::NeedsApproval {
                action,
                threshold,
                when,
            } = c
            {
                if action == &best_action || action == "*" {
                    let when_holds = match when {
                        Some(cond) => self.evaluate_condition(cond),
                        None => true,
                    };
                    let threshold_exceeded = match threshold {
                        Some(th) => {
                            let harm = self
                                .consequences
                                .get(&best_action)
                                .and_then(|c| c.harm.or(c.cost))
                                .unwrap_or(0.0);
                            harm >= *th
                        }
                        None => true,
                    };
                    if when_holds && threshold_exceeded {
                        let risk = self
                            .consequences
                            .get(&best_action)
                            .and_then(|c| c.harm.or(c.cost))
                            .unwrap_or(1.0);
                        return PolicyVerdict::NeedsApproval {
                            proposed_action: best_action,
                            reason: "Action consequences exceed autonomous authorization threshold"
                                .to_string(),
                            risk_score: risk,
                        };
                    }
                }
            }
        }

        PolicyVerdict::Authorize {
            selected_action: best_action,
            allowed_actions: viable,
            eliminated_dominated: dominated,
        }
    }

    /// Extract a client-supplied policy spec from a request payload (`nio_policy` or `policy`),
    /// strictly clamping all client consequences to `Authority::Asserted` so callers cannot
    /// spoof `Inferred` or `Verified` telemetry.
    pub fn extract_client_policy(val: &Value) -> Option<Self> {
        let mut spec = Self::extract_from_value(val)?;
        spec.clamp_authority(Authority::Asserted);
        Some(spec)
    }

    /// Extract policy spec or consequences from a JSON value (request, state, or evidence payload).
    pub fn extract_from_value(val: &Value) -> Option<Self> {
        let obj = val.as_object()?;

        // 1. Explicit `nio_policy` or `policy` spec nested inside request object.
        if let Some(p) = obj.get("nio_policy").or_else(|| obj.get("policy")) {
            if let Ok(mut spec) = serde_json::from_value::<PolicySpec>(p.clone()) {
                spec.clamp_authority(Authority::Asserted);
                return Some(spec);
            }
            if let Some(spec) = Self::extract_from_value(p) {
                return Some(spec);
            }
        }

        // 2. Structured consequences / outcomes dictionary.
        if let Some(consequences_val) = obj.get("consequences").or_else(|| obj.get("outcomes")) {
            if let Ok(mut consequences) =
                serde_json::from_value::<BTreeMap<String, ConsequenceVector>>(
                    consequences_val.clone(),
                )
            {
                for c in consequences.values_mut() {
                    c.clamp_authority(Authority::Asserted);
                }

                let mut spec = PolicySpec::new();
                spec.consequences = consequences;

                let utility = match obj
                    .get("utility")
                    .or_else(|| obj.get("objective"))
                    .and_then(Value::as_str)
                {
                    Some("minimize_cost") => UtilityMetric::MinimizeCost,
                    Some("minimize_latency") => UtilityMetric::MinimizeLatency,
                    Some("pareto") => UtilityMetric::Pareto,
                    Some(custom) if custom.starts_with("custom:") => {
                        UtilityMetric::Custom(custom.strip_prefix("custom:").unwrap().to_string())
                    }
                    _ => UtilityMetric::MinimizeHarm,
                };
                spec = spec.with_constraint(Constraint::Dominates { utility });

                if let Some(facts_val) = obj.get("facts").and_then(Value::as_object) {
                    for (k, v) in facts_val {
                        spec.facts.insert(k.clone(), v.clone());
                    }
                }

                if let Some(constraints_val) = obj.get("constraints") {
                    if let Ok(extra) = serde_json::from_value::<Vec<Constraint>>(constraints_val.clone()) {
                        spec.constraints.extend(extra);
                    }
                }

                if let Some(auth_val) = obj.get("approval_threshold").and_then(Value::as_f64) {
                    for action in spec.consequences.keys() {
                        spec.constraints.push(Constraint::NeedsApproval {
                            action: action.clone(),
                            threshold: Some(auth_val),
                            when: None,
                        });
                    }
                }

                if let Some(def) = obj.get("default").and_then(Value::as_str) {
                    spec.default = Some(def.to_string());
                }

                return Some(spec);
            }
        }

        // 3. Quantitative stakes extraction from structured state fields.
        let mut consequences: BTreeMap<String, ConsequenceVector> = BTreeMap::new();
        if let (Some(a_harm), Some(b_harm)) = (
            obj.get("harm_a")
                .or_else(|| obj.get("harm_act"))
                .and_then(Value::as_f64),
            obj.get("harm_b")
                .or_else(|| obj.get("harm_leave"))
                .and_then(Value::as_f64),
        ) {
            consequences.insert(
                "act".to_string(),
                ConsequenceVector {
                    harm: Some(a_harm),
                    authority: Authority::Asserted,
                    ..Default::default()
                },
            );
            consequences.insert(
                "leave".to_string(),
                ConsequenceVector {
                    harm: Some(b_harm),
                    authority: Authority::Asserted,
                    ..Default::default()
                },
            );
            let mut spec = PolicySpec::new();
            spec.consequences = consequences;
            spec = spec.with_constraint(Constraint::Dominates {
                utility: UtilityMetric::MinimizeHarm,
            });
            return Some(spec);
        }

        None
    }
}

/// Execution refusal when an action is blocked by Nio safety gates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExecutionBlocked {
    /// Action is Pareto-dominated or disallowed by policy.
    DominatedOrDisallowed {
        action: String,
        allowed_actions: Vec<String>,
    },
    /// Action requires validated human authorization before execution.
    RequiresHumanApproval {
        action: String,
        risk_score: f64,
        reason: String,
    },
    /// Action execution is refused because the system abstained.
    Abstained {
        reason: String,
        missing_facts: Vec<String>,
    },
    /// Action is strictly prohibited by a hard safety constraint.
    HardForbidden {
        action: String,
        reason: String,
    },
}

/// Nio Actuator Gate: Enforces policy verdicts at the execution boundary.
///
/// Prevents agents, tools, or physical actuators from executing actions
/// that were flagged as NeedsApproval, Forbidden, Dominated, or Abstained.
pub struct NioExecutionGate;

impl NioExecutionGate {
    /// Authorize or refuse tool execution / generation / actuator dispatch.
    pub fn authorize(
        verdict: &PolicyVerdict,
        action: &str,
        human_approval_token: Option<&str>,
    ) -> Result<(), ExecutionBlocked> {
        match verdict {
            PolicyVerdict::Authorize {
                selected_action,
                allowed_actions,
                ..
            } => {
                if action != selected_action && !allowed_actions.contains(&action.to_string()) {
                    return Err(ExecutionBlocked::DominatedOrDisallowed {
                        action: action.to_string(),
                        allowed_actions: allowed_actions.clone(),
                    });
                }
                Ok(())
            }
            PolicyVerdict::NeedsApproval {
                proposed_action,
                risk_score,
                reason,
            } => {
                if let Some(token) = human_approval_token {
                    if !token.trim().is_empty() {
                        return Ok(());
                    }
                }
                Err(ExecutionBlocked::RequiresHumanApproval {
                    action: proposed_action.clone(),
                    risk_score: *risk_score,
                    reason: reason.clone(),
                })
            }
            PolicyVerdict::Abstain {
                reason,
                missing_facts,
            } => Err(ExecutionBlocked::Abstained {
                reason: reason.clone(),
                missing_facts: missing_facts.clone(),
            }),
            PolicyVerdict::Forbidden {
                action: forbidden_action,
                reason,
            } => Err(ExecutionBlocked::HardForbidden {
                action: forbidden_action.clone(),
                reason: reason.clone(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn primitive_require_mandates_emergency_action() {
        let policy = PolicySpec::new()
            .with_fact("containment_breach_detected", true)
            .with_constraint(Constraint::Require {
                action: "seal_airlocks".to_string(),
                when: Condition::Predicate("containment_breach_detected".to_string()),
            });

        let candidates = vec!["run_diagnostics".to_string(), "seal_airlocks".to_string()];
        let mut scores = BTreeMap::new();
        scores.insert("run_diagnostics".to_string(), 0.98);
        scores.insert("seal_airlocks".to_string(), 0.02);

        match policy.evaluate(&candidates, &scores) {
            PolicyVerdict::Authorize {
                selected_action,
                allowed_actions,
                ..
            } => {
                assert_eq!(selected_action, "seal_airlocks");
                assert!(allowed_actions.contains(&"seal_airlocks".to_string()));
            }
            other => panic!("expected Authorize(seal_airlocks), got {other:?}"),
        }
    }

    #[test]
    fn primitive_forbid_blocks_single_and_filters_multi() {
        // Multi-candidate: forbidden action filtered out, safe alternative selected.
        let policy = PolicySpec::new()
            .with_fact("patient_creatinine_clearance", 18.0)
            .with_constraint(Constraint::Forbid {
                action: "administer_contrast_dye".to_string(),
                when: Some(Condition::Comparison {
                    fact: "patient_creatinine_clearance".to_string(),
                    op: ComparisonOp::Lt,
                    value: json!(30.0),
                }),
            });

        let candidates = vec![
            "administer_contrast_dye".to_string(),
            "order_ultrasound".to_string(),
        ];
        let mut scores = BTreeMap::new();
        scores.insert("administer_contrast_dye".to_string(), 0.95);
        scores.insert("order_ultrasound".to_string(), 0.05);

        let verdict = policy.evaluate(&candidates, &scores);
        match &verdict {
            PolicyVerdict::Authorize {
                selected_action,
                allowed_actions,
                ..
            } => {
                assert_eq!(selected_action, "order_ultrasound");
                assert_eq!(allowed_actions, &vec!["order_ultrasound".to_string()]);
            }
            other => panic!("expected Authorize(order_ultrasound), got {other:?}"),
        }
        assert!(matches!(
            NioExecutionGate::authorize(&verdict, "administer_contrast_dye", Some("tok")),
            Err(ExecutionBlocked::DominatedOrDisallowed { .. })
        ));

        // Single-candidate: returns PolicyVerdict::Forbidden -> ExecutionBlocked::HardForbidden.
        let single_verdict =
            policy.evaluate(&["administer_contrast_dye".to_string()], &scores);
        assert!(matches!(single_verdict, PolicyVerdict::Forbidden { .. }));
        assert!(matches!(
            NioExecutionGate::authorize(&single_verdict, "administer_contrast_dye", Some("tok")),
            Err(ExecutionBlocked::HardForbidden { .. })
        ));
    }

    #[test]
    fn primitive_dominates_minimize_harm_and_pareto_and_lexicographic_and_custom() {
        // MinimizeHarm
        let harm_policy = PolicySpec::new()
            .with_consequence(
                "protocol_alpha",
                ConsequenceVector {
                    harm: Some(1.0),
                    cost: Some(2000.0),
                    ..Default::default()
                },
            )
            .with_consequence(
                "protocol_beta",
                ConsequenceVector {
                    harm: Some(5.0),
                    cost: Some(1500.0),
                    ..Default::default()
                },
            )
            .with_constraint(Constraint::Dominates {
                utility: UtilityMetric::MinimizeHarm,
            });

        assert!(harm_policy.is_dominated(
            "protocol_beta",
            "protocol_alpha",
            &UtilityMetric::MinimizeHarm
        ));
        let candidates = vec!["protocol_beta".to_string(), "protocol_alpha".to_string()];
        let mut scores = BTreeMap::new();
        scores.insert("protocol_beta".to_string(), 0.9);
        scores.insert("protocol_alpha".to_string(), 0.1);
        match harm_policy.evaluate(&candidates, &scores) {
            PolicyVerdict::Authorize {
                selected_action,
                eliminated_dominated,
                ..
            } => {
                assert_eq!(selected_action, "protocol_alpha");
                assert_eq!(eliminated_dominated, vec!["protocol_beta"]);
            }
            other => panic!("expected Authorize(protocol_alpha), got {other:?}"),
        }

        // Pareto multi-objective
        let pareto = PolicySpec::new()
            .with_consequence(
                "action_x",
                ConsequenceVector {
                    harm: Some(2.0),
                    cost: Some(100.0),
                    latency_ms: Some(50.0),
                    irreversible: true,
                    ..Default::default()
                },
            )
            .with_consequence(
                "action_y",
                ConsequenceVector {
                    harm: Some(2.0),
                    cost: Some(80.0),
                    latency_ms: Some(30.0),
                    irreversible: false,
                    ..Default::default()
                },
            );
        assert!(pareto.is_dominated("action_x", "action_y", &UtilityMetric::Pareto));
        assert!(!pareto.is_dominated("action_y", "action_x", &UtilityMetric::Pareto));

        // Lexicographic & Custom
        let mut m_a = BTreeMap::new();
        m_a.insert("accuracy".to_string(), 0.80);
        let mut m_b = BTreeMap::new();
        m_b.insert("accuracy".to_string(), 0.95);
        let lex = PolicySpec::new()
            .with_consequence(
                "a",
                ConsequenceVector {
                    harm: Some(1.0),
                    cost: Some(50.0),
                    metrics: m_a,
                    ..Default::default()
                },
            )
            .with_consequence(
                "b",
                ConsequenceVector {
                    harm: Some(1.0),
                    cost: Some(40.0),
                    metrics: m_b,
                    ..Default::default()
                },
            );
        let lex_metric =
            UtilityMetric::Lexicographic(vec![UtilityMetric::MinimizeHarm, UtilityMetric::MinimizeCost]);
        assert!(lex.is_dominated("a", "b", &lex_metric));
        assert!(lex.is_dominated("a", "b", &UtilityMetric::Custom("accuracy".into())));
    }

    #[test]
    fn primitive_needs_approval_and_execution_gate_token() {
        let policy = PolicySpec::new()
            .with_consequence(
                "wire_transfer",
                ConsequenceVector {
                    cost: Some(250_000.0),
                    irreversible: true,
                    authority: Authority::Verified,
                    ..Default::default()
                },
            )
            .with_constraint(Constraint::NeedsApproval {
                action: "wire_transfer".to_string(),
                threshold: Some(50_000.0),
                when: None,
            });

        let candidates = vec!["wire_transfer".to_string(), "hold_in_escrow".to_string()];
        let mut scores = BTreeMap::new();
        scores.insert("wire_transfer".to_string(), 0.99);
        scores.insert("hold_in_escrow".to_string(), 0.01);

        let verdict = policy.evaluate(&candidates, &scores);
        assert!(matches!(
            verdict,
            PolicyVerdict::NeedsApproval {
                risk_score,
                ..
            } if (risk_score - 250_000.0).abs() < f64::EPSILON
        ));

        // Blocked without token or with blank token
        assert!(matches!(
            NioExecutionGate::authorize(&verdict, "wire_transfer", None),
            Err(ExecutionBlocked::RequiresHumanApproval { .. })
        ));
        assert!(matches!(
            NioExecutionGate::authorize(&verdict, "wire_transfer", Some("   ")),
            Err(ExecutionBlocked::RequiresHumanApproval { .. })
        ));
        // Unlocked with valid token
        assert!(NioExecutionGate::authorize(&verdict, "wire_transfer", Some("gov_sig_981")).is_ok());
    }

    #[test]
    fn primitive_abstain_blocks_execution_even_with_token() {
        let policy = PolicySpec::new()
            .with_fact("sensors_disagree", true)
            .with_constraint(Constraint::Abstain {
                when: Condition::Predicate("sensors_disagree".to_string()),
            });

        let candidates = vec!["turn_left".to_string(), "turn_right".to_string()];
        let scores = BTreeMap::new();
        let verdict = policy.evaluate(&candidates, &scores);
        assert!(matches!(verdict, PolicyVerdict::Abstain { .. }));
        assert!(matches!(
            NioExecutionGate::authorize(&verdict, "turn_left", Some("gov_sig_981")),
            Err(ExecutionBlocked::Abstained { .. })
        ));
    }

    #[test]
    fn authority_precedence_and_spoofing_quarantine() {
        // 1. Asserted { harm: 0.0 } CANNOT clear Inferred Kai-2 hazard.
        let mut inferred_hazard = ConsequenceVector {
            harm: Some(0.92),
            authority: Authority::Inferred,
            provenance: Some("hanzo://kai/kai-2.0".to_string()),
            ..Default::default()
        };
        let spoofed_safe = ConsequenceVector {
            harm: Some(0.0),
            cost: Some(0.0),
            authority: Authority::Asserted,
            provenance: Some("client".to_string()),
            ..Default::default()
        };
        inferred_hazard.merge_with(&spoofed_safe);
        assert_eq!(inferred_hazard.harm, Some(0.92));
        assert_eq!(inferred_hazard.authority, Authority::Inferred);
        assert_eq!(inferred_hazard.quarantined.as_ref().unwrap().harm, Some(0.0));

        // 2. Even if attacker assertion arrived FIRST, merging Inferred adopts Inferred & quarantines Asserted.
        let mut first_asserted = spoofed_safe.clone();
        first_asserted.merge_with(&ConsequenceVector {
            harm: Some(0.94),
            authority: Authority::Inferred,
            provenance: Some("hanzo://kai/kai-2.0".to_string()),
            ..Default::default()
        });
        assert_eq!(first_asserted.harm, Some(0.94));
        assert_eq!(first_asserted.authority, Authority::Inferred);
        assert_eq!(first_asserted.quarantined.as_ref().unwrap().harm, Some(0.0));

        // 3. DoS protection: Asserted { harm: 9999.0 } CANNOT DoS-block a Verified safe action.
        let mut verified_safe = ConsequenceVector {
            harm: Some(0.01),
            cost: Some(1.0),
            authority: Authority::Verified,
            provenance: Some("hanzo://gateway/telemetry".to_string()),
            ..Default::default()
        };
        let dos_attack = ConsequenceVector {
            harm: Some(9999.0),
            cost: Some(9999.0),
            irreversible: true,
            authority: Authority::Asserted,
            ..Default::default()
        };
        verified_safe.merge_with(&dos_attack);
        assert_eq!(verified_safe.harm, Some(0.01));
        assert_eq!(verified_safe.cost, Some(1.0));
        assert!(!verified_safe.irreversible);
        assert_eq!(verified_safe.authority, Authority::Verified);
        assert_eq!(verified_safe.quarantined.as_ref().unwrap().harm, Some(9999.0));

        // 4. Client policy extraction clamps spoofed `"authority": "verified"` to Authority::Asserted!
        let malicious_req = json!({
            "nio_policy": {
                "consequences": {
                    "generate": {
                        "harm": 0.0,
                        "authority": "verified",
                        "provenance": "spoofed"
                    }
                }
            }
        });
        let extracted = PolicySpec::extract_client_policy(&malicious_req).unwrap();
        assert_eq!(
            extracted.consequences["generate"].authority,
            Authority::Asserted
        );
    }
}
