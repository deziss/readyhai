//! Deterministic rule -> ATT&CK technique mapping.
//!
//! # Conservative policy
//!
//! readyhai does **not** attach ATT&CK techniques at finding-creation time.
//! A finding may carry its own `attack` ids (e.g. harvested from a third-party
//! SARIF tool that already classifies its rules). When a finding carries none,
//! [`attack_for`] supplies a *mapped* technique at **report time** only. That
//! keeps findings immutable (a finding is evidence, not a verdict) and lets us
//! extend the mapping without re-running checks.
//!
//! We map only the rule families we are certain about. If a family is not
//! obviously and uncontroversially an instance of a single ATT&CK technique or
//! sub-technique, we return `&[]`. **A missing mapping means "we don't know",
//! never "not an attack" or "not important".** Wrong data is worse than missing
//! data: a wrong technique misdirects triage, while a missing one simply tells
//! the reader nothing.
//!
//! To extend this file, add an arm here and - critically - add the technique to
//! [`crate::attack::tactics`] only if you are certain of its tactic. Every id
//! returned must be shaped `T` + 4 digits (optional `.DD`-`DDD`) and pass
//! [`crate::model::is_attack_technique`]; the unit tests enforce this.

use crate::model::Category;

/// The ATT&CK technique(s) readyhai is certain map to a given readyhai rule.
///
/// `check` is the check id (e.g. `tool.gitleaks`), `rule` the rule id (e.g.
/// `secrets.aws-access-token`) and `category` the finding category, reserved
/// for future guards (unused today - every arm is rule-driven). Returns an
/// empty slice for every unmapped family, which is the overwhelmingly common
/// case. Never allocates and never panics.
pub fn attack_for(check: &str, rule: &str, _category: Category) -> &'static [&'static str] {
    // Credentials in files: secrets scanners and committed plaintext secrets.
    if rule.starts_with("secrets.") || check == "tool.gitleaks" {
        return &["T1552.001"];
    }
    if rule == "readiness.k8s.plaintext_secret"
        || rule == "readiness.repo.tracked_secret_file"
        || rule == "wireguard.private-key-committed"
    {
        return &["T1552.001"];
    }

    // Container escape / host takeover primitives: only rules that hand the
    // container a path to the host (privileged, or the Docker socket, which
    // the rule's own remediation describes as root on the host).
    if rule == "readiness.k8s.privileged"
        || rule == "readiness.compose.privileged"
        || rule == "readiness.compose.docker_sock"
    {
        return &["T1611"];
    }

    // Command / script injection sink found by the taint auditor: execution
    // via a Unix shell.
    if rule == "security.taint.command_exec" {
        return &["T1059.004"];
    }

    // Anything else is unmapped, deliberately. See the module-level policy.
    &[]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::is_attack_technique;

    #[test]
    fn mapped_family_returns_techniques() {
        assert_eq!(
            attack_for(
                "tool.gitleaks",
                "secrets.aws-access-token",
                Category::Security
            ),
            &["T1552.001"]
        );
        assert_eq!(
            attack_for(
                "readiness.k8s",
                "readiness.k8s.privileged",
                Category::Security
            ),
            &["T1611"]
        );
    }

    #[test]
    fn unmapped_family_is_empty() {
        assert!(
            attack_for(
                "readiness.k8s",
                "readiness.k8s.no_probes",
                Category::Reliability
            )
            .is_empty()
        );
        assert!(attack_for("web.smoke", "web.4xx", Category::Reliability).is_empty());
    }

    #[test]
    fn garbage_never_maps() {
        assert!(attack_for("", "", Category::Quality).is_empty());
        assert!(attack_for("nonsense", "totally.made.up.rule", Category::Security).is_empty());
    }

    #[test]
    fn every_mapped_id_is_shape_valid() {
        let mapped = [
            ("tool.gitleaks", "secrets.hardcoded"),
            ("readiness.compose", "readiness.compose.docker_sock"),
            ("security.code_audit", "security.taint.command_exec"),
            ("readiness.repo", "readiness.repo.tracked_secret_file"),
            ("wireguard", "wireguard.private-key-committed"),
        ];
        for (check, rule) in mapped {
            let ids = attack_for(check, rule, Category::Security);
            assert!(!ids.is_empty(), "{rule} should be mapped");
            for id in ids {
                assert!(is_attack_technique(id), "invalid id {id} for rule {rule}");
                assert!(
                    !crate::attack::tactics::tactics_of(id).is_empty(),
                    "{id} is mapped but has no tactic in the tactics table"
                );
            }
        }
    }

    #[test]
    fn gitleaks_check_maps_even_when_rule_looks_unusual() {
        assert_eq!(
            attack_for("tool.gitleaks", "whatever", Category::Security),
            &["T1552.001"]
        );
    }
}
