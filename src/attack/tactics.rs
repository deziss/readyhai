//! Static ATT&CK technique -> tactic table.
//!
//! This is deliberately a *partial* table: it lists only the technique ids
//! readyhai can realistically emit (from [`crate::attack::mapping`] or
//! harvested from third-party SARIF tags) whose tactic mapping we are certain
//! about. Absence from this table means "tactic unknown to us", NOT "not an
//! ATT&CK technique" - use [`crate::model::is_attack_technique`] for shape
//! validity.
//!
//! Tactic slugs follow the MITRE ATT&CK Enterprise matrix and use the
//! kebab-case form used throughout readyhai docs (`initial-access`, not
//! `TA0001`).

/// A technique id and the tactics it is mapped to in the Enterprise matrix.
#[allow(dead_code)] // read only through tactics_of() on the table below
pub struct Technique {
    /// Technique or sub-technique id, e.g. `T1552.001`.
    pub id: &'static str,
    /// Kebab-case tactic slugs (one technique may serve several tactics).
    pub tactics: &'static [&'static str],
}

/// Certain technique -> tactic mappings only. Do NOT add an entry unless the
/// current Enterprise-matrix mapping is known for sure: a wrong tactic is
/// worse than a missing one.
#[allow(dead_code)] // root of the table below; consumed via tactics_of()
const TABLE: &[Technique] = &[
    Technique {
        id: "T1190",
        tactics: &["initial-access"],
    },
    Technique {
        id: "T1078",
        tactics: &[
            "initial-access",
            "persistence",
            "privilege-escalation",
            "defense-evasion",
        ],
    },
    Technique {
        id: "T1078.004",
        tactics: &[
            "initial-access",
            "persistence",
            "privilege-escalation",
            "defense-evasion",
        ],
    },
    Technique {
        id: "T1059",
        tactics: &["execution"],
    },
    Technique {
        id: "T1059.004",
        tactics: &["execution"],
    },
    Technique {
        id: "T1552.001",
        tactics: &["credential-access"],
    },
    Technique {
        id: "T1552.004",
        tactics: &["credential-access"],
    },
    Technique {
        id: "T1552.005",
        tactics: &["credential-access"],
    },
    Technique {
        id: "T1611",
        tactics: &["privilege-escalation", "defense-evasion"],
    },
    Technique {
        id: "T1613",
        tactics: &["discovery"],
    },
    Technique {
        id: "T1068",
        tactics: &["privilege-escalation"],
    },
    Technique {
        id: "T1195.002",
        tactics: &["initial-access"],
    },
    Technique {
        id: "T1127",
        tactics: &["defense-evasion"],
    },
    Technique {
        id: "T1505.003",
        tactics: &["persistence"],
    },
];

/// Tactics for a technique id, or an empty slice when the technique is not in
/// the (intentionally partial) table. Never panics; unknown or garbage input
/// simply returns `&[]`.
#[allow(dead_code)] // public helper: used by consumers grouping by tactic
pub fn tactics_of(technique: &str) -> &'static [&'static str] {
    TABLE
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(technique))
        .map_or(&[], |t| t.tactics)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_known_technique() {
        assert_eq!(tactics_of("T1552.001"), &["credential-access"]);
        assert!(!tactics_of("T1611").is_empty());
        assert!(tactics_of("T1078").contains(&"privilege-escalation"));
    }

    #[test]
    fn lookup_is_case_insensitive() {
        assert_eq!(tactics_of("t1059"), &["execution"]);
    }

    #[test]
    fn unknown_or_garbage_is_empty() {
        assert!(tactics_of("T9999").is_empty());
        assert!(tactics_of("not-a-technique").is_empty());
        assert!(tactics_of("").is_empty());
    }

    #[test]
    fn every_entry_is_shape_valid_and_maps_a_tactic() {
        for t in TABLE {
            assert!(
                crate::model::is_attack_technique(t.id),
                "bad id in tactics table: {}",
                t.id
            );
            assert!(!t.tactics.is_empty(), "no tactics for {}", t.id);
        }
    }
}
