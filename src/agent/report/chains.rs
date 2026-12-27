//! Attack-chain view: what the stateful step sequences of a run actually did, rendered from the
//! evidence that is already recorded, with nothing added.
//!
//! ## Why this module contains no analysis
//!
//! A multi-step case (create an object as `alice`, read it back as `bob`, reuse a token twice)
//! already records its own per-step evidence: `CaseExecutionResult::stateful_chain` is a
//! `Vec<StatefulStepExecution>` written by the stateful runner at execution time, so each entry
//! carries the step number, the identity that made the request, the resolved path, the status, the
//! latency, the identifiers harvested from that step's response, and whether a violation condition
//! fired. Defects point back at those cases through `TriagedDefect::case_ids`. Every fact below
//! comes from one of those two places. This module deliberately computes no new verdict, no
//! likelihood, and no notion of "prerequisite" or "gating": a renderer that invents a relationship
//! turns a transcript into a claim, and inventing claims is what this repo's doctrine exists to
//! prevent. (The compile-time attack DAG in `agent::plan::dag` is a separate thing and has no
//! runtime gate here -- see the note in `docs/architecture.md`.)
//!
//! ## Escaping and redaction
//!
//! 1. **Renderer-specific escaping only.** Target- and model-derived text goes through the same
//!    `md_*` / `html_escape` helpers as the sibling sections. This section has one surface the
//!    others lack: harvested values are printed as name/value pairs, so they render as inline code
//!    (Markdown) or `<code>` (HTML) rather than as prose, which stops a hostile value from becoming
//!    a heading or a link.
//! 2. **No new copy of a secret.** `extracted_values` was already redacted when the runner wrote it
//!    (`stateful::vars::storable_value` replaces values whose key looks secret with `[REDACTED]`),
//!    and `resolved_path` holds the *display* substitution (`disp_path`), not the real one. This
//!    module only reads those stored fields and never asks the runner for live values, so it cannot
//!    undo a redaction. A test pins that a secret-named value still reads `[REDACTED]` after
//!    rendering.
//! 3. **Nothing is inferred about identities.** `actor` is printed verbatim as recorded (`alice`,
//!    `bob`, `anon`, `admin`, or any role a config declared). A blank actor renders as
//!    `unspecified`; it is never guessed to be the owner.
//! 4. **Omit, don't pad.** When no executed case carried a stateful chain, the section is not
//!    emitted at all -- the renderers return `""`. The absence of multi-step cases is not a finding
//!    and gets no heading.
//!
//! ## Verification commands
//!
//! ```bash
//! PATH="$HOME/.cargo/bin:$PATH" cargo test --bin readyhai -- report::chains
//! ```

use std::collections::{HashMap, HashSet};

use crate::agent::types::{
    AgentRunReport, CaseExecutionResult, StatefulStepExecution, TriagedDefect,
};

use super::helpers::{html_escape, md_code, md_text};

/// A chain plus the defect that cites it. `defect_id` is resolved through
/// `TriagedDefect::case_ids`, the same join the rest of the report uses; `None` means no defect
/// cites the case -- because it passed, or because it failed without being triaged -- and is
/// therefore *not* a statement that the chain is harmless.
pub struct ChainView<'a, 'd> {
    pub case_id: &'a str,
    pub title: &'a str,
    pub technique: &'a str,
    pub status: &'a str,
    pub steps: &'a [StatefulStepExecution],
    pub defect_id: Option<&'d str>,
}

/// Collect every executed case that recorded a non-empty stateful chain, in report order, joined to
/// the defect that cites it. An empty chain is skipped: it proves nothing and would render as an
/// empty row that looks like a step.
pub fn chains_in<'a, 'd>(
    cases: &'a [CaseExecutionResult],
    defects: &'d [TriagedDefect],
) -> Vec<ChainView<'a, 'd>> {
    let mut defect_of: HashMap<&str, &str> = HashMap::new();
    for d in defects {
        for id in &d.case_ids {
            // First citing defect wins. Several defects on one case are already visible in the
            // Defects table; repeating a transcript per defect would imply separate executions.
            defect_of.entry(id.as_str()).or_insert(d.id.as_str());
        }
    }
    cases
        .iter()
        .filter(|c| c.stateful_chain.as_deref().is_some_and(|s| !s.is_empty()))
        .map(|c| ChainView {
            case_id: &c.case_id,
            title: &c.title,
            technique: &c.technique,
            status: &c.status,
            steps: c.stateful_chain.as_deref().unwrap_or_default(),
            defect_id: defect_of.get(c.case_id.as_str()).copied(),
        })
        .collect()
}

fn actor_of(s: &StatefulStepExecution) -> &str {
    if s.actor.trim().is_empty() {
        "unspecified"
    } else {
        s.actor.as_str()
    }
}

/// Distinct identities in a chain, first-seen order.
fn actors_in_order(steps: &[StatefulStepExecution]) -> Vec<&str> {
    let mut seen: Vec<&str> = Vec::with_capacity(steps.len());
    let mut set = HashSet::new();
    for s in steps {
        if set.insert(actor_of(s)) {
            seen.push(actor_of(s));
        }
    }
    seen
}

/// Harvested identifiers as `step N -> name: value`, sorted by name for stable output and capped
/// per step so one large response cannot dominate the report.
fn harvested(steps: &[StatefulStepExecution], cap: usize) -> Vec<String> {
    let mut out = vec![];
    for s in steps {
        let mut keys: Vec<&String> = s.extracted_values.keys().collect();
        keys.sort();
        for k in keys.into_iter().take(cap) {
            out.push(format!(
                "step {} \u{2192} {}: {}",
                s.step_number, k, s.extracted_values[k]
            ));
        }
    }
    out
}

/// (steps, steps that completed, violation seen, error seen).
///
/// "Completed" is the honest reading of `StatefulStepExecution::passed`: `stateful::exchange`
/// records every answered step with `passed: true`, and the scenario runner clears it for a
/// transport error, an aborted setup step, or a step whose violation condition fired
/// (`scenario.rs`, `run.log[idx].passed = false`). It is therefore **not** "the expected status matched" -- the
/// expectation lives on the planned `StatefulStep`, not on this record -- and no wording here may
/// imply that it is. Likewise the violation comes from the recorded flag rather than being
/// re-derived from a status code: the runner and `judge_stateful` decide what a violation is, and a
/// renderer that re-judged would offer a second answer able to contradict the first.
fn chain_facts(steps: &[StatefulStepExecution]) -> (usize, usize, bool, bool) {
    (
        steps.len(),
        steps.iter().filter(|s| s.passed).count(),
        steps.iter().any(|s| s.violation_triggered),
        steps.iter().any(|s| s.error_detail.is_some()),
    )
}

/// The case status in words that do not over-promise. `INCONCLUSIVE` and `BLOCKED` keep their own
/// names because softening them is exactly how an unevaluated result becomes a pass.
fn status_words(s: &str) -> &str {
    match s {
        "FAIL" => "failed",
        "PASS" => "held",
        "WARN" => "warned",
        other => other,
    }
}

fn http_words(code: u16) -> String {
    if code == 0 {
        // The runner leaves 0 when no answer came back at all; "0" would read like a real status.
        "no answer".to_string()
    } else {
        code.to_string()
    }
}

fn summary_words(passed: usize, n: usize) -> String {
    if passed == n {
        "every step completed".to_string()
    } else {
        format!("{passed} of {n} steps completed")
    }
}

/// Render collected chains as Markdown. Returns `""` for an empty list -- see rule 4.
pub fn md_chains(chains: &[ChainView<'_, '_>]) -> String {
    if chains.is_empty() {
        return String::new();
    }
    let mut md = format!("## Attack chains ({})\n\n", chains.len());
    md.push_str("Multi-step cases exactly as executed: each step shows the identity that made the request, the path after variable substitution, the answer, and any identifier that step harvested for later steps. Values appear as recorded, so secret-named ones read `[REDACTED]`. `Completed` is the recorded bit: the step answered with no transport error and tripped no violation condition. It does **not** mean a status expectation matched -- the step record carries no expectation, only the answer. Nothing is inferred here, and a step that was never sent does not appear.\n\n");
    for c in chains {
        let (n, passed, violation, errored) = chain_facts(c.steps);
        md.push_str(&format!(
            "**{} - {}**\n\n{}{} ({} step(s), {}){}\n\n",
            md_code(c.case_id),
            md_text(c.title),
            if violation {
                "**Violation condition met.** "
            } else {
                ""
            },
            status_words(c.status),
            n,
            summary_words(passed, n),
            if errored {
                ", at least one step recorded an error"
            } else {
                ""
            }
        ));
        md.push_str(&format!(
            "Identities involved: {}\n\n",
            actors_in_order(c.steps)
                .iter()
                .map(|a| md_code(a))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        md.push_str("| Step | Identity | Request | HTTP | Latency | Completed | Violation | Recorded |\n| ---: | :--- | :--- | :--- | ---: | :--- | :--- | :--- |\n");
        for s in c.steps {
            md.push_str(&format!(
                "| {} | {} | {} {} | **{}** | {} ms | {} | {} | {} |\n",
                s.step_number,
                md_code(actor_of(s)),
                md_code(&s.method),
                md_code(&s.resolved_path),
                md_text(&http_words(s.status_code)),
                s.latency_ms,
                if s.passed { "yes" } else { "**no**" },
                if s.violation_triggered { "yes" } else { "-" },
                md_text(s.error_detail.as_deref().unwrap_or(""))
            ));
        }
        let got = harvested(c.steps, 8);
        if !got.is_empty() {
            md.push_str("\nValues carried forward:\n\n");
            for g in &got {
                md.push_str(&format!("- {}\n", md_code(g)));
            }
        }
        if let Some(d) = c.defect_id {
            md.push_str(&format!("\nCited by defect {}.\n", md_code(d)));
        }
        md.push('\n');
    }
    md
}

/// Render collected chains as an HTML card. Returns `""` for an empty list -- see rule 4.
pub fn html_chains(chains: &[ChainView<'_, '_>]) -> String {
    if chains.is_empty() {
        return String::new();
    }
    let mut h = format!(
        "<div class=\"card\"><h2>Attack chains ({})</h2>",
        chains.len()
    );
    h.push_str("<p class=\"mut\">Multi-step cases as executed: the identity that made each request, the path after variable substitution, the answer, and the identifier each step harvested for later steps. Values appear as recorded, so secret-named ones read <code>[REDACTED]</code>. <b>Completed</b> is the recorded bit: the step answered with no transport error and tripped no violation condition. It does <b>not</b> mean a status expectation matched &mdash; the step record carries no expectation, only the answer. A step that was never sent does not appear.</p><div class=\"wrap\"><table><thead><tr><th>Case</th><th>Step</th><th>Identity</th><th>Request</th><th>HTTP</th><th>Completed</th><th>Violation</th><th>Carried / recorded</th></tr></thead><tbody>");
    for c in chains {
        let (n, passed, violation, _) = chain_facts(c.steps);
        let actors: Vec<String> = actors_in_order(c.steps)
            .iter()
            .map(|a| format!("<code>{}</code>", html_escape(a)))
            .collect();
        h.push_str(&format!(
            "<tr><td colspan=\"8\"><code>{}</code> &middot; {} &middot; <b>{}</b>{} &middot; {} &middot; identities {}{}</td></tr>",
            html_escape(c.case_id),
            html_escape(c.title),
            html_escape(status_words(c.status)),
            if violation { " &middot; <b>violation condition met</b>" } else { "" },
            html_escape(&summary_words(passed, n)),
            actors.join(", "),
            c.defect_id
                .map(|d| format!(" &middot; defect <code>{}</code>", html_escape(d)))
                .unwrap_or_default()
        ));
        for s in c.steps {
            let mut keys: Vec<&String> = s.extracted_values.keys().collect();
            keys.sort();
            let mut carried: Vec<String> = keys
                .into_iter()
                .take(8)
                .map(|k| {
                    format!(
                        "<code>{}={}</code>",
                        html_escape(k),
                        html_escape(&s.extracted_values[k])
                    )
                })
                .collect();
            if let Some(e) = &s.error_detail {
                carried.push(format!("<span class=\"mut\">{}</span>", html_escape(e)));
            }
            h.push_str(&format!(
                "<tr><td class=\"mut\">{}</td><td>{}</td><td><code>{}</code></td><td><code>{} {}</code></td><td>{}<div class=\"mut\">{} ms</div></td><td class=\"st-{}\">{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(c.case_id),
                s.step_number,
                html_escape(actor_of(s)),
                html_escape(&s.method),
                html_escape(&s.resolved_path),
                html_escape(&http_words(s.status_code)),
                s.latency_ms,
                if s.passed { "PASS" } else { "FAIL" },
                if s.passed { "yes" } else { "<b>no</b>" },
                if s.violation_triggered { "<b>yes</b>" } else { "-" },
                carried.join(" ")
            ));
        }
    }
    h.push_str("</tbody></table></div></div>");
    h
}

/// Markdown section for a whole run; `""` when no case recorded a chain.
pub fn chains_markdown(rep: &AgentRunReport) -> String {
    md_chains(&chains_in(&rep.executed_results, &rep.triaged_defects))
}

/// HTML card for a whole run; `""` when no case recorded a chain.
pub fn chains_html(rep: &AgentRunReport) -> String {
    html_chains(&chains_in(&rep.executed_results, &rep.triaged_defects))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as Map;

    fn step(n: u32, actor: &str, path: &str, status: u16) -> StatefulStepExecution {
        StatefulStepExecution {
            step_number: n,
            actor: actor.into(),
            method: "GET".into(),
            resolved_path: path.into(),
            status_code: status,
            latency_ms: 5,
            extracted_values: Map::new(),
            passed: status == 200,
            violation_triggered: false,
            error_detail: None,
        }
    }

    fn case(
        id: &str,
        status: &str,
        chain: Option<Vec<StatefulStepExecution>>,
    ) -> CaseExecutionResult {
        CaseExecutionResult {
            case_id: id.into(),
            title: "cross-tenant read".into(),
            technique: "bola".into(),
            status: status.into(),
            stateful_chain: chain,
            ..Default::default()
        }
    }

    fn defect(id: &str, case_ids: &[&str]) -> TriagedDefect {
        TriagedDefect {
            id: id.into(),
            title: "Missing ownership check".into(),
            case_ids: case_ids.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn views<'a, 'd>(
        cases: &'a [CaseExecutionResult],
        defects: &'d [TriagedDefect],
    ) -> Vec<ChainView<'a, 'd>> {
        chains_in(cases, defects)
    }

    #[test]
    fn a_run_without_a_stateful_case_renders_no_section() {
        let cases = vec![case("c1", "PASS", None), case("c2", "PASS", Some(vec![]))];
        let v = views(&cases, &[]);
        assert!(v.is_empty());
        assert_eq!(md_chains(&v), "");
        assert_eq!(html_chains(&v), "");
    }

    #[test]
    fn a_chain_renders_every_step_with_its_identity_and_answer() {
        let mut s2 = step(2, "bob", "/api/items/42", 200);
        s2.extracted_values.insert("owner".into(), "alice".into());
        let cases = vec![case(
            "bola-1",
            "FAIL",
            Some(vec![step(1, "alice", "/api/items", 201), s2]),
        )];
        let md = md_chains(&views(&cases, &[]));
        assert!(md.contains("## Attack chains (1)"), "{md}");
        assert!(md.contains("/api/items/42"), "{md}");
        assert!(md.contains("`bob`"), "{md}");
        assert!(md.contains("201"), "{md}");
        assert!(md.contains("step 2 \u{2192} owner: alice"), "{md}");
        // step()'s fixture derives `passed` from status==200, so the 201 step reads incomplete
        assert!(md.contains("1 of 2 steps completed"), "{md}");
        let html = html_chains(&views(&cases, &[]));
        assert!(html.contains("/api/items/42"), "{html}");
        assert!(html.contains("<code>bob</code>"), "{html}");
    }

    #[test]
    fn a_secret_named_harvested_value_stays_redacted() {
        // The runner already stored `[REDACTED]` for secret-looking keys (stateful/vars.rs); the
        // renderer prints what was stored and cannot resolve it.
        let mut s = step(1, "alice", "/api/login", 200);
        s.extracted_values
            .insert("access_token".into(), "[REDACTED]".into());
        s.extracted_values.insert("id".into(), "42".into());
        let cases = vec![case("chain-1", "FAIL", Some(vec![s]))];
        let md = md_chains(&views(&cases, &[]));
        assert!(md.contains("access_token: [REDACTED]"), "{md}");
        assert!(md.contains("id: 42"), "{md}");
        assert!(html_chains(&views(&cases, &[])).contains("access_token=[REDACTED]"));
    }

    #[test]
    fn a_harvested_value_cannot_inject_report_markup() {
        let mut s = step(1, "alice", "/api/x", 200);
        s.extracted_values.insert(
            "note".into(),
            "<script>alert(1)</script> ## h [](javascript:alert(1))".into(),
        );
        let cases = vec![case("chain-1", "FAIL", Some(vec![s]))];
        let md = md_chains(&views(&cases, &[]));
        assert!(!md.contains("<script>"), "{md}");
        assert!(md.contains("\u{2039}script\u{203a}"), "{md}");
        // The value lands inside an inline code span, which is why `##` cannot open a heading and
        // `[](...)` cannot become a link: md_code strips the only characters (`` ` `` , newlines)
        // that could close the span early.
        let line = md
            .lines()
            .find(|l| l.contains("alert(1)"))
            .expect("value rendered");
        assert!(line.starts_with("- `") && line.ends_with('`'), "{line}");
        assert!(!md.lines().any(|l| l.starts_with("## h")), "{md}");
        assert!(!md.lines().any(|l| l.starts_with('[')), "{md}");
        let html = html_chains(&views(&cases, &[]));
        assert!(!html.contains("<script>alert"), "{html}");
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(html.contains("<code>note=&lt;script&gt;"), "{html}");
    }

    #[test]
    fn a_violation_is_reported_from_the_recorded_flag_not_from_status() {
        // A step can fail its expectation with no violation, and the security claim rests on the
        // violation; the two must not be conflated.
        let mut v2 = step(2, "bob", "/api/items/42", 200);
        v2.violation_triggered = true;
        // as the runner does (scenario.rs): a violating step is not "passed"
        v2.passed = false;
        let cases = vec![case(
            "bola-9",
            "FAIL",
            Some(vec![step(1, "alice", "/api/items", 201), v2]),
        )];
        assert!(md_chains(&views(&cases, &[])).contains("Violation condition met"));
        assert!(html_chains(&views(&cases, &[])).contains("violation condition met"));
    }

    #[test]
    fn a_step_that_never_answered_says_no_answer_not_zero() {
        let mut s = step(1, "alice", "/api/items", 0);
        s.passed = false;
        s.error_detail = Some("step 1 transport error: connection refused".into());
        let cases = vec![case("chain-err", "BLOCKED", Some(vec![s]))];
        let md = md_chains(&views(&cases, &[]));
        assert!(md.contains("no answer"), "{md}");
        assert!(md.contains("connection refused"), "{md}");
        assert!(md.contains("at least one step recorded an error"), "{md}");
        assert!(md.contains("BLOCKED"), "{md}");
        assert!(html_chains(&views(&cases, &[])).contains("no answer"));
    }

    #[test]
    fn a_chain_is_linked_to_the_defect_that_cites_it() {
        let cases = vec![case(
            "bola-1",
            "FAIL",
            Some(vec![step(1, "alice", "/api/i", 200)]),
        )];
        let defects = vec![defect("D-1", &["bola-1"])];
        assert!(md_chains(&views(&cases, &defects)).contains("Cited by defect `D-1`"));
        assert!(html_chains(&views(&cases, &defects)).contains("defect <code>D-1</code>"));
        // and the link is absent, not guessed, when no defect cites the case
        assert!(!md_chains(&views(&cases, &[])).contains("Cited by defect"));
    }

    #[test]
    fn the_chain_card_is_well_formed_html() {
        // The section is spliced straight into the report document, so an unbalanced tag would
        // corrupt everything rendered after it, not just this card.
        let mut s = step(1, "alice", "/api/items", 201);
        s.extracted_values.insert("id".into(), "42".into());
        let mut s2 = step(2, "bob", "/api/items/42", 200);
        s2.violation_triggered = true;
        s2.passed = false;
        let cases = vec![case("bola-1", "FAIL", Some(vec![s, s2]))];
        let html = html_chains(&views(&cases, &[defect("D-1", &["bola-1"])]));
        for tag in [
            "table", "thead", "tbody", "tr", "td", "th", "code", "div", "p", "b",
        ] {
            // "<th" would also match "<thead>", so count the exact opening forms
            let open = html.matches(&format!("<{tag}>")).count()
                + html.matches(&format!("<{tag} ")).count();
            let close = html.matches(&format!("</{tag}>")).count();
            assert_eq!(open, close, "unbalanced <{tag}> in {html}");
        }
        assert!(html.ends_with("</div></div>"), "{html}");
    }

    #[test]
    fn many_chains_are_all_rendered_in_order() {
        let cases = vec![
            case("a-1", "PASS", Some(vec![step(1, "alice", "/a", 200)])),
            case("b-1", "FAIL", Some(vec![step(1, "bob", "/b", 403)])),
            case("solo", "FAIL", None),
        ];
        let md = md_chains(&views(&cases, &[]));
        assert!(md.contains("## Attack chains (2)"), "{md}");
        let a = md.find("`a-1`").expect("a-1");
        let b = md.find("`b-1`").expect("b-1");
        assert!(a < b, "report order preserved: {md}");
        assert!(!md.contains("`solo`"), "single-request case excluded: {md}");
    }

    #[test]
    fn an_empty_actor_is_not_guessed_to_be_the_owner() {
        let cases = vec![case(
            "chain-1",
            "FAIL",
            Some(vec![step(1, "   ", "/api/items", 200)]),
        )];
        assert!(md_chains(&views(&cases, &[])).contains("`unspecified`"));
        assert!(html_chains(&views(&cases, &[])).contains("<code>unspecified</code>"));
    }

    /// Fields `AgentRunReport` requires when deserialized (they carry no `#[serde(default)]`). Going
    /// through JSON keeps this test honest about the stored-run shape instead of leaning on a Rust
    /// struct literal that would silently drift.
    fn report_json(executed: serde_json::Value) -> AgentRunReport {
        serde_json::from_value(serde_json::json!({
            "id": "run-1",
            "target": "http://t",
            "profile": "standard",
            "model": "none",
            "provider": "deterministic",
            "started_at": "t0",
            "finished_at": null,
            "status": "completed",
            "steps": [],
            "planned_cases": [],
            "executed_results": executed,
            "triaged_defects": [],
            "evidence_ledger": null,
            "approval_status": null,
            "approved_by": null,
            "approval_notes": null,
            "approved_at": null,
            "error": null
        }))
        .expect("minimal report")
    }

    #[test]
    fn both_report_formats_render_the_chain_of_a_stateful_case() {
        use crate::agent::report::{generate_agent_html_report, generate_agent_markdown_report};
        let rep = report_json(serde_json::json!([{
            "case_id": "bola-1",
            "title": "cross-tenant read",
            "component": "/api/items/{id}",
            "technique": "bola",
            "status": "FAIL",
            "latency_ms": 9,
            "reproduction_curl": "",
            "evidence": "",
            "is_spa_shell": false,
            "stateful_chain": [
                {
                    "step_number": 1, "actor": "alice", "method": "POST",
                    "resolved_path": "/api/items", "status_code": 201, "latency_ms": 4,
                    "extracted_values": {"id": "42", "access_token": "[REDACTED]"},
                    "passed": true, "violation_triggered": false, "error_detail": null
                },
                {
                    "step_number": 2, "actor": "bob", "method": "GET",
                    "resolved_path": "/api/items/42", "status_code": 200, "latency_ms": 5,
                    "extracted_values": {},
                    "passed": true, "violation_triggered": true, "error_detail": null
                }
            ]
        }]));
        let md = generate_agent_markdown_report(&rep);
        assert!(md.contains("## Attack chains (1)"), "{md}");
        assert!(md.contains("`bob`"), "{md}");
        assert!(md.contains("/api/items/42"), "{md}");
        assert!(md.contains("access_token: [REDACTED]"), "{md}");
        assert!(md.contains("Violation condition met"), "{md}");
        let html = generate_agent_html_report(&rep);
        assert!(html.contains("Attack chains (1)"), "{html}");
        assert!(html.contains("/api/items/42"), "{html}");
        assert!(html.contains("access_token=[REDACTED]"), "{html}");
    }

    #[test]
    fn no_chain_section_appears_for_a_run_with_only_single_request_cases() {
        use crate::agent::report::{generate_agent_html_report, generate_agent_markdown_report};
        let rep = report_json(serde_json::json!([{
            "case_id": "xss-1",
            "title": "reflected input",
            "component": "/q",
            "technique": "xss",
            "status": "FAIL",
            "latency_ms": 3,
            "reproduction_curl": "",
            "evidence": "",
            "is_spa_shell": false
        }]));
        let md = generate_agent_markdown_report(&rep);
        assert!(!md.contains("Attack chains"), "{md}");
        assert!(
            md.contains("## Executed scenarios"),
            "other sections intact"
        );
        assert!(!generate_agent_html_report(&rep).contains("Attack chains"));
    }
}
