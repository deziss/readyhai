use std::collections::BTreeSet;

use crate::agent::exec::is_mutating;
use crate::agent::oracle::{OracleOutcome, Severity, Verdict};
use crate::agent::types::{
    CaseExecutionResult, PlannedCase, ProbeOracle, StatefulStep, is_creation,
};

/// An id that no record has: what the planner puts into write cases (`plan::fill_path`) and what the
/// adaptive mutation uses for integers, so a write there cannot modify or delete real data.
pub fn targets_unlikely_id(component: &str) -> bool {
    let path = component.split(['?', '#']).next().unwrap_or("");
    path.split('/').any(|seg| {
        let s = seg.to_ascii_lowercase();
        s.contains("nonexistent")
            || (s.len() >= 6 && s.chars().all(|c| c == '9'))
            || s.ends_with("-000000999999")
    })
}

/// Whether a GraphQL request body is a read-only document.
///
/// `is_mutating` looks at the HTTP verb, and every GraphQL request is a POST — so on verb alone a
/// schema-introspection probe looks like a write, and a fully-pair-proven finding gets stamped
/// `unverified-write: POST /graphql changes state on a resource this case did not create`. That
/// claim is false: the operation named in the document decides whether anything is modified, which
/// is why real GraphQL servers answer these validation errors with 400 (`is_creation` is false) at
/// a path with no throw-away id (so neither escape hatch fires). Every GraphQL finding a real
/// integration produces would be reported as unverified, contradicting the verification README.
///
/// Classification is deliberately conservative in the direction that costs requests rather than
/// safety: a document mentioning a mutation anywhere — even in an odd position — counts as
/// state-changing and keeps the existing gate. Only documents that plainly declare no mutation are
/// exempted, and a body we cannot read at all is never exempted.
pub(crate) fn graphql_document_is_read_only(payload: Option<&str>) -> bool {
    let Some(raw) = payload.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    // The query normally travels as `{"query":"..."}`; a raw-form or GET body carries the document
    // directly. Both shapes must be judged, since a replay rebuilds whichever one was sent.
    let document = match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(v) => match v.get("query").and_then(|q| q.as_str()) {
            Some(q) => q.to_string(),
            // JSON without a `query` key carries no operation to replay at all.
            None => return true,
        },
        Err(_) => raw.to_string(),
    };
    !mentions_mutation(&document)
}

/// Whether GraphQL source uses the `mutation` keyword, ignoring quoted strings and comments.
///
/// Quoted text is skipped because a field named `mutation` inside a string literal (`{"query":"..."}`
/// arguments, or a `where: {name: "mutation"}` filter) names data rather than an operation type.
fn mentions_mutation(document: &str) -> bool {
    let bytes = document.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    // Skip the escaped character so `\"` does not end the string early.
                    i += usize::from(bytes[i] == b'\\');
                    i += 1;
                }
                i += 1;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len()
                    && matches!(bytes[i], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_')
                {
                    i += 1;
                }
                if document[start..i].eq_ignore_ascii_case("mutation") {
                    return true;
                }
            }
            _ => i += 1,
        }
    }
    false
}

pub(crate) enum Plan {
    Http(PlannedCase),
    Chain(PlannedCase, Vec<StatefulStep>),
    Skip(String),
}

pub(crate) fn plan_for(r: &CaseExecutionResult, cases: &[PlannedCase], dry_run: bool) -> Plan {
    let mutated = |base: &PlannedCase| {
        // the same shape `exec::run_mutation` judged: the base case with the mutated payload
        let mut m = base.clone();
        m.id = r.case_id.clone();
        m.title = r.title.clone();
        m.payload = r.request_payload.clone();
        m.expected_status = None;
        m.expected_behavior =
            "Schema-conforming adversarial input is handled without a server error".into();
        m.concurrency_burst = None;
        m.stateful_steps = None;
        m.contract = None;
        m
    };
    let case = if let Some(c) = cases.iter().find(|c| c.id == r.case_id) {
        c.clone()
    } else if let Some(base) = r
        .case_id
        .strip_suffix("-M1")
        .and_then(|b| cases.iter().find(|c| c.id == b))
    {
        mutated(base)
    } else if r.case_id.ends_with("-B") {
        return Plan::Skip(
            "concurrency burst: replaying it would fire N more requests at the target, so it was not repeated"
                .into(),
        );
    } else {
        return Plan::Skip(
            "no planned case matches this result, so the request cannot be rebuilt".into(),
        );
    };
    if matches!(
        case.probe_oracle,
        Some(ProbeOracle::CrlfHeaderInjection { .. })
    ) {
        // The CR/LF bytes live in the request line the raw sender wrote, not in anything a
        // `PlannedCase` stores. Rebuilding this case through the normal transport would replay a
        // *different* request than the one that failed — and a replay that differs can vote
        // "not reproduced", demoting a real header split. So it is never replayed.
        return Plan::Skip(
            "raw header probe: the CR/LF bytes travel in the request line the raw sender wrote, \
             which the replay transport cannot rebuild, so the failing request cannot be repeated"
                .into(),
        );
    }
    if let Some(steps) = case.stateful_steps.clone().filter(|s| !s.is_empty()) {
        // a chain builds its own resource and acts on that one only
        return if dry_run && steps.iter().any(|s| is_mutating(&s.method)) {
            Plan::Skip("dry-run: state-changing chain not replayed".into())
        } else {
            Plan::Chain(case, steps)
        };
    }
    if is_mutating(&case.method) {
        if dry_run {
            return Plan::Skip("dry-run: state-changing request not replayed".into());
        }
        // A GraphQL read-only document is not a write however it is transported, so the write gate
        // below does not apply to it. Scoped to the GraphQL oracles: their cases always carry one of
        // these, and the check is what lets those findings be reproduced at all (see the fn doc).
        let graphql_read = matches!(
            case.probe_oracle,
            Some(
                crate::agent::types::ProbeOracle::GraphqlIntrospection
                    | crate::agent::types::ProbeOracle::GraphqlSchemaDisclosure { .. }
                    | crate::agent::types::ProbeOracle::GraphqlCapability { .. }
            )
        ) && case
            .payload
            .as_deref()
            .is_some_and(|p| graphql_document_is_read_only(Some(p)));
        if !graphql_read {
            let created_own = is_creation(&case.method, r.status_code.unwrap_or(0));
            if !created_own && !targets_unlikely_id(&case.component) {
                return Plan::Skip(format!(
                    "unverified-write: {} {} changes state on a resource this case did not create and whose id is not a throw-away one, so it was not replayed",
                    case.method.to_ascii_uppercase(),
                    case.component.split(['?', '#']).next().unwrap_or("")
                ));
            }
        }
    }
    Plan::Http(case)
}

// ---------------------------------------------------------------- judging a replay

pub(crate) fn severity_of(r: &CaseExecutionResult) -> Severity {
    r.oracle
        .as_ref()
        .and_then(|o| o.max_fail_severity())
        .unwrap_or(Severity::High)
}

pub(crate) fn fail_codes(o: &OracleOutcome) -> BTreeSet<String> {
    o.checks
        .iter()
        .filter(|c| c.verdict == Verdict::Fail)
        .map(|c| c.code.clone())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Vote {
    Reproduced,
    NotReproduced,
    /// Could not be judged: not a vote either way.
    Indeterminate,
}

/// How a replay's judgement counts. `same_status`: the replay got the same HTTP status the original
/// failure had.
/// * a fail with at least one of the original failing checks: reproduced;
/// * a PASS: not reproduced;
/// * INCONCLUSIVE: the checks that failed originally no longer fail, but the oracle has no
///   assertion left to pass (e.g. a 200 where a 500 was seen, on a case with no stated
///   expectation). That is a non-reproduction when the status moved, and unjudgeable when the
///   server said the same thing again (the same answer judged differently is not a vote);
/// * a failure of a different kind: not a vote (something else is wrong; do not dismiss it).
pub(crate) fn vote(orig: &BTreeSet<String>, o: &OracleOutcome, same_status: bool) -> Vote {
    match o.verdict {
        Verdict::Fail if orig.is_empty() || !fail_codes(o).is_disjoint(orig) => Vote::Reproduced,
        Verdict::Pass => Vote::NotReproduced,
        Verdict::Inconclusive if !same_status => Vote::NotReproduced,
        _ => Vote::Indeterminate,
    }
}

pub(crate) fn spa_shell(ct: &str, body: &str, is_spa_target: bool) -> bool {
    ct.to_ascii_lowercase().contains("html")
        && is_spa_target
        && [
            "__NEXT_DATA__",
            "/_next/static/",
            "__NUXT__",
            "ng-version",
            "data-reactroot",
            "<app-root",
            "id=\"root\"",
            "id=\"app\"",
            "/@vite/client",
        ]
        .iter()
        .any(|m| body.contains(m))
}
