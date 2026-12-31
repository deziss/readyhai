//! Loads the embedded attack-data packs (`attack-data/*.tsv`) into `PlannedCase`s.
//!
//! The point of moving payloads out of `injection.rs` and into data is *not* tidiness: it is that a
//! payload table can be measured, diffed and overridden by an operator, while a `push_case` buried
//! in a 900-line planner cannot. That only holds if loading is strict, so this module's contract is:
//!
//! - **A malformed row is an error, never a skip.** A row that silently fails to parse is a probe
//!   that silently never runs, and the run then reads as "checked, nothing found". `load` collects
//!   every problem with file:line and refuses the whole pack.
//! - **Every row binds an oracle.** A payload with no decision rule can only ever produce class
//!   evidence, and history says it gets reported as more than that. `oracle` has no `none` value.
//! - **Nothing here touches the network.** This returns plans; the scope guard, rate limit, risk
//!   gate and dry-run refusal downstream are unchanged. A new row cannot widen what is allowed.
//! - **`risk` can only lower, never raise.** See [`cases_for`].

use super::injection::ParamKind;
use crate::agent::types::ProbeOracle;

/// Column names, in the order they must appear. Order is pinned (not looked up per row) so a
/// reordered file cannot silently swap `payload` and `oracle_arg` and put an oracle argument on the
/// wire.
const COLUMNS: [&str; 8] = [
    "id",
    "applies",
    "depth",
    "risk",
    "payload",
    "oracle",
    "oracle_arg",
    "why",
];

/// Placeholder a pack uses for this run's out-of-band callback URL, substituted the same way the
/// hand-written probes do it (`exec::probe`).
const OAST_PLACEHOLDER: &str = "{{OAST_URL}}";

/// Placeholder substituted with a well-formed benign value for the parameter under test. Differential
/// oracles need their baseline to be *acceptable to the target*, or a size difference between the
/// probe and the control is a confound no judge can separate from a real effect.
const SAMPLE_PLACEHOLDER: &str = "{sample}";

#[derive(Debug, Clone)]
pub struct Row {
    pub pack: String,
    pub line: usize,
    pub id: String,
    pub applies: ParamKind,
    pub deep_only: bool,
    pub risk: String,
    pub payload: String,
    pub oracle: OracleSpec,
    pub why: String,
}

/// How a row's hit is decided. Mirrors `ProbeOracle` but keeps the pack format stable, so renaming
/// a Rust variant cannot quietly change what an operator's own pack file means.
#[derive(Debug, Clone)]
pub enum OracleSpec {
    Judge,
    SstiEval(String),
    TimeDelay { min_delay_ms: u64 },
    BoolDiffFalse(String),
    Oast,
}

#[derive(Debug, Default)]
pub struct Pack {
    pub rows: Vec<Row>,
    /// Parsed files that came from the embedded build-time copy, for the report note.
    pub embedded_files: Vec<String>,
    /// Parsed files that came from `READYHAI_ATTACK_DATA_DIR`, which replaces the embedded copy.
    pub override_files: Vec<String>,
    pub problems: Vec<String>,
}

impl Pack {
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// Load the pack: the operator directory when configured, otherwise the embedded copy.
///
/// Returns `Pack::problems` non-empty rather than partially loading. A half-loaded pack is the
/// dangerous case: the operator believes a payload set shipped, and the run's silence about that
/// class looks like a negative result.
pub fn load() -> Pack {
    load_from(override_dir().as_deref())
}

/// The loader with the source chosen by the caller. Split from `load` so the behaviour that matters
/// -- an override *replaces*, a broken pack yields nothing -- can be tested without mutating process
/// environment, which other tests read concurrently.
pub fn load_from(over: Option<&std::path::Path>) -> Pack {
    // An override *replaces* the embedded pack: an operator who points the variable somewhere must
    // get what they pointed at, not a merge they did not ask for and cannot predict.
    let (mut files, mut problems): (Vec<(String, String)>, Vec<String>) = match over {
        Some(dir) => match read_dir_tsv(dir) {
            Ok(files) => (files, Vec::new()),
            Err(err) => (
                Vec::new(),
                vec![format!("attack data dir {}: {err}", dir.display())],
            ),
        },
        None => (
            super::super::exploit::attack_data_pack::EMBEDDED_ATTACK_DATA
                .iter()
                .map(|(p, t)| (p.to_string(), (*t).to_string()))
                .collect(),
            Vec::new(),
        ),
    };
    files.sort();
    let mut pack = Pack::default();
    let mut rows = Vec::new();
    let mut ids: Vec<(String, String)> = Vec::new();
    for (path, text) in files {
        let is_override = over.is_some();
        let name = path
            .rsplit('/')
            .next()
            .unwrap_or(&path)
            .trim_end_matches(".tsv");
        if is_override {
            pack.override_files.push(path.clone());
        } else {
            pack.embedded_files.push(path.clone());
        }
        match parse(name, &path, &text) {
            Ok(parsed) => {
                for r in &parsed {
                    if ids.iter().any(|(p, i)| p == name && i == &r.id) {
                        problems.push(format!("{path}: duplicate id `{}`", r.id));
                    }
                    ids.push((name.to_string(), r.id.clone()));
                }
                rows.extend(parsed);
            }
            Err(errs) => problems.extend(errs),
        }
    }
    if problems.is_empty() {
        pack.rows = rows;
    }
    pack.problems = problems;
    pack
}

fn override_dir() -> Option<std::path::PathBuf> {
    std::env::var("READYHAI_ATTACK_DATA_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
}

fn read_dir_tsv(dir: &std::path::Path) -> Result<Vec<(String, String)>, String> {
    let rd = std::fs::read_dir(dir).map_err(|e| format!("cannot read directory: {e}"))?;
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if !(p.is_file() && p.extension().is_some_and(|x| x == "tsv")) {
            continue;
        }
        let text = std::fs::read_to_string(&p)
            .map_err(|e| format!("{} is not readable UTF-8 text: {e}", p.display()))?;
        out.push((p.to_string_lossy().replace('\\', "/"), text));
    }
    out.sort();
    if out.is_empty() {
        return Err(format!(
            "{} contains no .tsv files (the override replaces the embedded pack, so an empty \
             directory means no packs at all)",
            dir.display()
        ));
    }
    Ok(out)
}

/// Parse one TSV. Every problem is reported, with a line number, before giving up.
fn parse(name: &str, path: &str, text: &str) -> Result<Vec<Row>, Vec<String>> {
    let mut problems = Vec::new();
    let mut rows = Vec::new();
    let mut header_seen = false;
    for (idx, raw) in text.lines().enumerate() {
        let line = idx + 1;
        let trimmed = raw.trim_end();
        if trimmed.trim().is_empty() || trimmed.trim_start().starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if !header_seen {
            header_seen = true;
            match check_header(&cols) {
                Ok(()) => continue,
                Err(err) => {
                    problems.push(format!("{path}:{line}: bad header: {err}"));
                    return Err(problems);
                }
            }
        }
        if cols.len() != COLUMNS.len() {
            problems.push(format!(
                "{path}:{line}: expected {} tab-separated columns, found {}",
                COLUMNS.len(),
                cols.len()
            ));
            continue;
        }
        let [id, applies, depth, risk, payload, oracle, oracle_arg, why] = cols.as_slice() else {
            unreachable!("length checked above");
        };
        let mut bad = |msg: String| problems.push(format!("{path}:{line}: (id `{id}`) {msg}"));
        if id.trim().is_empty() {
            bad("id is empty".into());
            continue;
        }
        let Some(applies) = parse_applies(applies) else {
            bad(format!(
                "`applies` must name a parameter class (`{}`), got `{applies}`",
                APPLIES.join("`, `")
            ));
            continue;
        };
        let deep_only = match depth.trim() {
            "standard" => false,
            "deep" => true,
            other => {
                bad(format!(
                    "`depth` must be `standard` or `deep`, got `{other}`"
                ));
                continue;
            }
        };
        let risk = match risk.trim() {
            r @ ("critical" | "high" | "medium" | "low") => r.to_string(),
            other => {
                bad(format!(
                    "`risk` must be critical/high/medium/low, got `{other}`"
                ));
                continue;
            }
        };
        if payload.is_empty() {
            bad("payload is empty".into());
            continue;
        }
        if payload.chars().any(char::is_control) {
            bad(
                "payload contains a control character; percent-encode it and say so in `why`"
                    .into(),
            );
            continue;
        }
        let Some(oracle) = parse_oracle(oracle, oracle_arg, payload) else {
            bad(format!(
                "`oracle`/`oracle_arg` are not a valid binding (`{oracle}` / `{oracle_arg}`); \
                 every row must name how a hit is decided"
            ));
            continue;
        };
        if why.trim().len() < 20 {
            bad(
                "`why` must state the mechanism the payload gets past, in at least 20 characters"
                    .into(),
            );
            continue;
        }
        rows.push(Row {
            pack: name.to_string(),
            line,
            id: id.to_string(),
            applies,
            deep_only,
            risk,
            payload: payload.to_string(),
            oracle,
            why: why.trim().to_string(),
        });
    }
    if !header_seen {
        problems.push(format!("{path}: file is empty"));
    }
    if problems.is_empty() {
        Ok(rows)
    } else {
        Err(problems)
    }
}

fn check_header(cols: &[&str]) -> Result<(), String> {
    let found: Vec<&str> = cols.iter().map(|c| c.trim()).collect();
    if found != COLUMNS {
        return Err(format!(
            "expected `{}`, found `{}`",
            COLUMNS.join("`, `"),
            found.join("`, `")
        ));
    }
    Ok(())
}

const APPLIES: [&str; 7] = [
    "Redirect",
    "UrlLike",
    "FilePath",
    "TemplateOrText",
    "SqlOrLookup",
    "CmdExec",
    "Generic",
];

fn parse_applies(s: &str) -> Option<ParamKind> {
    match s.trim() {
        "Redirect" => Some(ParamKind::Redirect),
        "UrlLike" => Some(ParamKind::UrlLike),
        "FilePath" => Some(ParamKind::FilePath),
        "TemplateOrText" => Some(ParamKind::TemplateOrText),
        "SqlOrLookup" => Some(ParamKind::SqlOrLookup),
        "CmdExec" => Some(ParamKind::CmdExec),
        "Generic" => Some(ParamKind::Generic),
        _ => None,
    }
}

fn parse_oracle(kind: &str, arg: &str, payload: &str) -> Option<OracleSpec> {
    // `oracle` is a keyword, so surrounding space is noise. `oracle_arg` is data: it participates in
    // the length comparison below and is placed on the wire, so trimming it while leaving `payload`
    // alone would make the check lie. It is used verbatim.
    match kind.trim() {
        // `judge` needs no argument; a stray one means the author meant something else.
        "judge" if arg.is_empty() => Some(OracleSpec::Judge),
        "ssti_eval" if !arg.is_empty() => Some(OracleSpec::SstiEval(arg.to_string())),
        "time_delay" => arg
            .parse::<u64>()
            .ok()
            .filter(|ms| (500..=30_000).contains(ms))
            .map(|min_delay_ms| OracleSpec::TimeDelay { min_delay_ms }),
        "bool_diff_false" => {
            // Both halves must carry the sample, or they are not the same request with a different
            // truth value. And they must be the *same length*: a length difference is a second
            // difference, and nothing downstream can tell "the false predicate returned less" from
            // "a shorter request returned less". Rejected at load rather than judged at runtime,
            // because by then it has already burned a probe and produced a confident-looking answer.
            let comparable =
                arg.contains(SAMPLE_PLACEHOLDER) && payload.contains(SAMPLE_PLACEHOLDER);
            let same_shape = comparable && arg.chars().count() == payload.chars().count();
            if same_shape {
                Some(OracleSpec::BoolDiffFalse(arg.to_string()))
            } else {
                None
            }
        }
        "oast_placeholder" if arg == OAST_PLACEHOLDER && payload.contains(OAST_PLACEHOLDER) => {
            Some(OracleSpec::Oast)
        }
        _ => None,
    }
}

/// A row resolved against one concrete parameter: payload rendered, oracle built, risk clamped.
/// Returned rather than pushed, so the caller keeps the one `push_case` it already has and the
/// case's risk/scope behaviour stays in exactly one place.
#[derive(Debug)]
pub struct Prepared {
    pub id: String,
    pub pack: String,
    pub payload: String,
    pub risk: String,
    pub oracle: Option<ProbeOracle>,
    /// True when the only decision rule is `judge`: worth saying out loud, because such a probe
    /// can never produce a proof, only class evidence.
    pub class_evidence_only: bool,
    pub why: String,
}

impl Prepared {
    /// Title subject: the *mechanism* the row claims to get past, not a vulnerability name. A row
    /// proves a payload was accepted or an expression evaluated; naming it "SQL injection" in the
    /// title would put a conclusion in the place where the evidence belongs.
    pub fn title_subject(&self) -> String {
        let first = self.why.split(':').next().unwrap_or(&self.why);
        let mut out: String = first.chars().take(72).collect();
        if !out.ends_with('.') {
            out.push('.');
        }
        out
    }

    /// What a *pass* requires, phrased from the oracle: the reader of a report should see the same
    /// standard the judge applied, not a rewording of it.
    pub fn behaviour(&self) -> String {
        match (&self.oracle, self.class_evidence_only) {
            (Some(ProbeOracle::Ssti { expected_eval }), _) => format!(
                "the evaluated value {expected_eval} must never appear; the expression must be rendered literally or rejected"
            ),
            (Some(ProbeOracle::TimeDelay { min_delay_ms, .. }), _) => format!(
                "latency must not reach {min_delay_ms} ms while a matched baseline stays well below it"
            ),
            (Some(ProbeOracle::BooleanDiff { .. }), _) => "the true and false predicates must not produce different result sets".to_string(),
            (Some(ProbeOracle::OastCallback { .. }), _) => {
                "the target must not dial back to this run's callback URL".to_string()
            }
            // Class evidence only, and titled as such so nobody reads a quiet response as a refutation.
            (_, true) => "must not produce an error, leak or file-content signature; no proof class behind this probe".to_string(),
            (_, false) => "must not produce a measurable differential".to_string(),
        }
    }
}

/// Highest risk the deterministic planner allows for a class. A pack row may ask for *less* and
/// gets it; asking for more is clamped down, so adding a row to a file cannot escalate what the
/// loop is willing to attempt. Injection is the class with a destructive tail (data extraction,
/// command execution), so its ceiling is the class's own existing one, not something new.
fn clamp_risk(row_risk: &str, class_ceiling: &str) -> String {
    let rank = |s: &str| match s {
        "critical" => 3,
        "high" => 2,
        "medium" => 1,
        _ => 0,
    };
    if rank(row_risk) <= rank(class_ceiling) {
        row_risk.to_string()
    } else {
        class_ceiling.to_string()
    }
}

/// Rows that apply to this parameter class, at this depth, rendered into payloads and oracles.
///
/// `make_payload` wraps a raw value into this parameter's transport (query string or JSON body),
/// which is why it is a closure: only the caller knows the shape. It is called for the probe *and*
/// for the differential baseline, so both halves go through identical encoding and the only
/// difference between them is the payload text.
pub fn cases_for(
    pack: &Pack,
    kind: &ParamKind,
    deep: bool,
    sample: &str,
    mut make_payload: impl FnMut(&str) -> String,
) -> Vec<Prepared> {
    let mut out = Vec::new();
    for row in &pack.rows {
        if std::mem::discriminant(&row.applies) != std::mem::discriminant(kind) {
            continue;
        }
        if row.deep_only && !deep {
            continue;
        }
        // `build_oracle` answers None for a `judge` row, which is a real binding (class evidence,
        // not proof), not a failure: keep the row and say which kind it is.
        let oracle = build_oracle(&row.oracle, sample, &mut make_payload);
        let class_evidence_only = oracle.is_none();
        out.push(Prepared {
            id: row.id.clone(),
            pack: row.pack.clone(),
            payload: make_payload(&substitute(&row.payload, sample)),
            risk: clamp_risk(&row.risk, "critical"),
            oracle,
            class_evidence_only,
            why: row.why.clone(),
        });
    }
    out
}

fn substitute(payload: &str, sample: &str) -> String {
    payload.replace(SAMPLE_PLACEHOLDER, sample)
}

fn build_oracle(
    spec: &OracleSpec,
    sample: &str,
    make_payload: &mut impl FnMut(&str) -> String,
) -> Option<ProbeOracle> {
    Some(match spec {
        // Class evidence only, and reported as such below. Kept as an explicit pack value rather
        // than an absent oracle so the count of judge-only rows stays visible.
        OracleSpec::Judge => return None,
        OracleSpec::SstiEval(expected) => ProbeOracle::Ssti {
            expected_eval: expected.clone(),
        },
        OracleSpec::TimeDelay { min_delay_ms } => ProbeOracle::TimeDelay {
            baseline_payload: make_payload(sample),
            min_delay_ms: *min_delay_ms,
        },
        OracleSpec::BoolDiffFalse(false_payload) => ProbeOracle::BooleanDiff {
            baseline_payload: make_payload(sample),
            false_payload: make_payload(&substitute(false_payload, sample)),
        },
        OracleSpec::Oast => ProbeOracle::OastCallback {
            placeholder: OAST_PLACEHOLDER.to_string(),
            wait_ms: 800,
            skill: None,
        },
    })
}

/// One-line disclosure for `report.json`: what shipped, from where, and how many rows can only
/// ever be class evidence. Never derived from the target.
pub fn description(pack: &Pack) -> String {
    if !pack.problems.is_empty() {
        return format!(
            "attack-data packs did NOT load ({} problem(s), first: {}); the run used only the \
             built-in probes",
            pack.problems.len(),
            pack.problems[0]
        );
    }
    let judged = pack
        .rows
        .iter()
        .filter(|r| matches!(r.oracle, OracleSpec::Judge))
        .count();
    let source = if pack.override_files.is_empty() {
        format!("embedded ({} file(s))", pack.embedded_files.len())
    } else {
        format!(
            "operator directory ({} file(s)); embedded copy not used",
            pack.override_files.len()
        )
    };
    format!(
        "attack-data packs: {source}, {} payload(s); {judged} are judged from the response only \
         (class evidence, not proof) and {} carry a differential, timing, evaluation or \
         out-of-band oracle",
        pack.rows.len(),
        pack.rows.len() - judged
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tsv(rows: &[&str]) -> String {
        let mut out = COLUMNS.join("\t");
        for r in rows {
            out.push('\n');
            out.push_str(r);
        }
        out.push('\n');
        out
    }

    const OK: &str = "x\tCmdExec\tstandard\tcritical\t127.0.0.1; sleep 3\ttime_delay\t3000\tposix shell separator, the default one a command builder forgets to quote";

    fn one(line: &str) -> Result<Vec<Row>, Vec<String>> {
        parse("t", "t.tsv", &tsv(&[line]))
    }

    #[test]
    fn the_shipped_packs_all_parse() {
        // The point of the strict loader: this test *is* the data-file validation. Edit a TSV to
        // have a bad column count, an invented `applies`, a bool pair of different lengths, an
        // `ssti_eval` with no argument, or a `why` too short to be a mechanism, and it fails here
        // instead of shipping a payload set that silently loads fewer rows than it looks to have.
        let pack = load();
        assert!(
            pack.problems.is_empty(),
            "shipped attack-data did not load: {:?}",
            pack.problems
        );
        assert!(
            pack.rows.len() >= 20,
            "only {} rows loaded across the shipped packs",
            pack.rows.len()
        );
        assert!(!pack.embedded_files.is_empty());
    }

    #[test]
    fn a_shipped_pack_actually_fires_against_a_matching_parameter() {
        // A file that parses but never matches any `ParamKind` is a payload nobody sends. Checked by
        // driving `cases_for` with the class each row names, so `applies` cannot rot into a word
        // that no classifier returns.
        let pack = load();
        assert!(!pack.is_empty());
        for class in [
            ParamKind::FilePath,
            ParamKind::TemplateOrText,
            ParamKind::SqlOrLookup,
            ParamKind::CmdExec,
        ] {
            let made = cases_for(&pack, &class, true, "sample", |v| format!("q={v}"));
            let named = pack
                .rows
                .iter()
                .filter(|r| std::mem::discriminant(&r.applies) == std::mem::discriminant(&class))
                .count();
            assert!(
                named > 0 && made.len() == named,
                "{class:?}: {named} row(s) name this class but {} case(s) were built",
                made.len()
            );
        }
    }

    #[test]
    fn deep_only_rows_stay_out_of_a_standard_plan() {
        let pack = load();
        let standard = cases_for(&pack, &ParamKind::SqlOrLookup, false, "s", |v| {
            v.to_string()
        });
        let deep = cases_for(&pack, &ParamKind::SqlOrLookup, true, "s", |v| v.to_string());
        assert!(
            deep.len() > standard.len(),
            "deep produced {} and standard {} -- the depth flag is not being honoured",
            deep.len(),
            standard.len()
        );
    }

    #[test]
    fn a_bad_row_is_reported_with_its_line_rather_than_skipped() {
        // Five different ways a row goes wrong, all of them previously able to pass as "loaded fine".
        let mut cases: Vec<(String, &str)> = vec![
            (
                "x\tCmdExec\tstandard\tcritical\tonly\tseven\tcolumns".into(),
                "columns",
            ),
            (
                "x\tNope\tstandard\tcritical\tp\tjudge\t\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                "applies",
            ),
            (
                "x\tCmdExec\tsometimes\tcritical\tp\tjudge\t\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .into(),
                "depth",
            ),
            (
                "x\tCmdExec\tstandard\tsuper-critical\tp\tjudge\t\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .into(),
                "risk",
            ),
            (
                "x\tCmdExec\tstandard\tcritical\t\tjudge\t\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                "payload",
            ),
        ];
        cases.push((
            "x\tCmdExec\tstandard\tcritical\tp\tjudge\t\tshort".into(),
            // a `why` this short states no mechanism, so the row is a guess.
            "mechanism",
        ));
        for (line, needle) in cases {
            let errs = one(&line).expect_err("must not load");
            assert!(
                errs.iter().any(|e| e.contains(needle)) && errs.iter().any(|e| e.contains(":2:")),
                "error for `{line}` did not name `{needle}` with a line number: {errs:?}"
            );
        }
    }

    #[test]
    fn an_oracle_binding_is_mandatory_and_its_argument_is_checked() {
        // `none` is not a value: a row must either bind a differential oracle or explicitly accept
        // being class-evidence-only via `judge`, and `judge` must not be hiding an unusable argument.
        for (line, why) in [
            (
                "x\tCmdExec\tstandard\tcritical\tp\tnone\t\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "oracle",
            ),
            (
                "x\tCmdExec\tstandard\tcritical\tp\tjudge\tnot-used\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "oracle",
            ),
            (
                "x\tCmdExec\tstandard\tcritical\tp\ttime_delay\tnotanumber\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "oracle",
            ),
            (
                "x\tTemplateOrText\tstandard\tcritical\tp\tssti_eval\t\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "oracle",
            ),
            // time delay of 50 ms is a measurement of nothing.
            (
                "x\tCmdExec\tstandard\tcritical\tp\ttime_delay\t50\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "oracle",
            ),
        ] {
            let errs = one(line).expect_err(&format!("{:?} must not load: {why}", line));
            assert!(
                errs.iter().any(|e| e.contains("oracle")),
                "expected an oracle complaint for `{line}`, got {errs:?}"
            );
        }
        assert_eq!(
            one("x\tTemplateOrText\tstandard\tcritical\tp\tssti_eval\t105623\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn a_boolean_pair_of_different_lengths_is_refused_at_load() {
        // The whole reason `bool_diff_false` is checked instead of trusted: `' OR '1'='1` (11 chars)
        // against `' AND '1'='2` (12) differs in *two* ways, so a result difference cannot be
        // attributed to the truth value. Measured, not assumed.
        let unequal = one(
            "x\tSqlOrLookup\tstandard\tcritical\t{sample}' OR '1'='1\tbool_diff_false\t{sample}' AND '1'='2\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        assert!(unequal.is_err(), "a length-confounded pair loaded");
        let equal = one("x\tSqlOrLookup\tstandard\tcritical\t{sample}' OR '1'='1\tbool_diff_false\t{sample}' OR '1'='2\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .expect("equal-length pair must load");
        assert_eq!(equal.len(), 1);
    }

    #[test]
    fn the_differential_baseline_is_the_same_request_without_the_payload() {
        // If the baseline were built differently from the probe, the differential would be measuring
        // the difference between two request shapes. Both must come from the same wrapper.
        let pack = Pack {
            rows: one(OK).unwrap(),
            ..Default::default()
        };
        let made = cases_for(&pack, &ParamKind::CmdExec, false, "1.2.3.4", |v| {
            format!("host={v}&x=1")
        });
        assert_eq!(made.len(), 1);
        let prep = &made[0];
        assert_eq!(prep.payload, "host=127.0.0.1; sleep 3&x=1");
        match &prep.oracle {
            Some(ProbeOracle::TimeDelay {
                baseline_payload,
                min_delay_ms,
            }) => {
                assert_eq!(baseline_payload, "host=1.2.3.4&x=1");
                assert_eq!(*min_delay_ms, 3000);
            }
            other => panic!("expected a time delay oracle, got {other:?}"),
        }
        assert!(!prep.class_evidence_only);
    }

    #[test]
    fn a_judge_row_is_kept_and_advertised_as_class_evidence_only() {
        let row = format!(
            "x\tFilePath\tstandard\thigh\tp\tjudge\t\t{}",
            "a".repeat(30)
        );
        let pack = Pack {
            rows: one(&row).unwrap(),
            ..Default::default()
        };
        let made = cases_for(&pack, &ParamKind::FilePath, false, "s", |v| v.to_string());
        assert_eq!(made.len(), 1, "a judge row must still be sent");
        assert!(made[0].oracle.is_none());
        assert!(made[0].class_evidence_only);
        assert!(
            made[0]
                .behaviour()
                .contains("no proof class behind this probe"),
            "the expected-behaviour text must say the probe cannot prove: {:?}",
            made[0].behaviour()
        );
    }

    #[test]
    fn a_row_cannot_raise_the_risk_its_class_allows() {
        // Data must not be able to escalate what the loop attempts. The clamp is one-directional.
        assert_eq!(clamp_risk("low", "critical"), "low");
        assert_eq!(clamp_risk("critical", "critical"), "critical");
        assert_eq!(clamp_risk("critical", "high"), "high");
        assert_eq!(clamp_risk("high", "medium"), "medium");
    }

    #[test]
    fn a_bad_header_or_empty_file_fails_the_load_instead_of_yielding_nothing() {
        let bad = parse("t", "t.tsv", "a\tb\tc\td\te\tf\tg\th\n").unwrap_err();
        assert!(bad[0].contains("bad header"), "{bad:?}");
        let empty = parse("t", "t.tsv", "").unwrap_err();
        assert!(empty[0].contains("empty"), "{empty:?}");
        // Column order is pinned too: swapping payload and oracle_arg must not parse.
        let swapped = parse(
            "t",
            "t.tsv",
            "id\tapplies\tdepth\trisk\toracle\toracle_arg\tpayload\twhy\n",
        )
        .unwrap_err();
        assert!(swapped[0].contains("bad header"), "{swapped:?}");
    }

    #[test]
    fn a_payload_needing_a_control_byte_is_rejected_not_guessed() {
        // TSV cannot carry a raw tab or newline, and silently percent-encoding on the loader's behalf
        // would change what the row tests. Better to refuse the row and make the author say what the
        // target must decode.
        let line = format!(
            "x\tCmdExec\tstandard\tcritical\t127.0.0.1\tsleep\ttime_delay\t3000\t{}",
            "a".repeat(30)
        );
        let errs = parse("t", "t.tsv", &tsv(&[&line])).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("columns") || e.contains("control")),
            "{errs:?}"
        );
    }

    #[test]
    fn duplicate_ids_are_a_problem_not_a_last_one_wins() {
        // Two rows with the same id: the titles would collide and one of them could be edited
        // without changing anything, so the pack is refused instead of "the later one wins".
        let dir = std::env::temp_dir().join(format!("rh-packs-dup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("mine.tsv"), tsv(&[OK, OK])).unwrap();
        let pack = load_from(Some(&dir));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            pack.problems.iter().any(|p| p.contains("duplicate id")),
            "{:?}",
            pack.problems
        );
        assert!(pack.rows.is_empty(), "a pack with a duplicate shipped rows");
    }

    #[test]
    fn the_description_names_the_source_and_separates_proof_from_class_evidence() {
        let mut pack = Pack::default();
        pack.rows = parse("t", "t.tsv", &tsv(&[OK])).unwrap();
        let note = description(&pack);
        assert!(note.contains("embedded"), "{note}");
        assert!(note.contains("1 payload"), "{note}");
        assert!(
            note.contains("0 are judged from the response only"),
            "{note}"
        );
        assert!(note.contains("1 carry a differential"), "{note}");

        let broken = Pack {
            problems: vec!["t.tsv:2: bad header".into()],
            ..Default::default()
        };
        let note = description(&broken);
        assert!(note.contains("did NOT load"), "{note}");
        assert!(note.contains("bad header"), "{note}");
    }

    #[test]
    fn a_missing_override_directory_is_reported_instead_of_silently_using_the_embedded_pack() {
        // The dangerous version of an override mistake is a working run: point
        // READYHAI_ATTACK_DATA_DIR at a typo'd path, silently use the embedded pack, and the
        // operator's payloads never ran while the report says the pack shipped.
        let dir = std::env::temp_dir().join(format!("rh-packs-missing-{}", std::process::id()));
        let pack = load_from(Some(&dir));
        assert!(
            !pack.problems.is_empty() && pack.rows.is_empty(),
            "a missing override dir produced {} rows and no problems",
            pack.rows.len()
        );
        assert!(description(&pack).contains("did NOT load"));
    }

    #[test]
    fn an_empty_override_directory_is_a_problem_because_it_replaces_everything() {
        let dir = std::env::temp_dir().join(format!("rh-packs-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pack = load_from(Some(&dir));
        let _ = std::fs::remove_dir(&dir);
        assert!(
            pack.problems.iter().any(|p| p.contains("no .tsv files")),
            "{:?}",
            pack.problems
        );
        assert!(pack.rows.is_empty());
    }

    #[test]
    fn an_operator_pack_overrides_rather_than_merges() {
        let dir = std::env::temp_dir().join(format!("rh-packs-own-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("mine.tsv"), tsv(&[OK])).unwrap();
        let pack = load_from(Some(&dir));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(pack.problems.is_empty(), "{:?}", pack.problems);
        assert_eq!(pack.rows.len(), 1, "expected only the operator's row");
        assert!(pack.override_files.len() == 1 && pack.embedded_files.is_empty());
        assert!(description(&pack).contains("operator directory"));
    }
}
#[cfg(test)]
mod planner_tests {
    use super::*;
    use crate::agent::attacks::injection::{
        plan_injection_attacks_noting, plan_injection_attacks_with_pack,
    };
    use crate::agent::discover::{Discovery, SpecDoc};
    use crate::agent::exec::Credentials;
    use crate::agent::plan::Depth;
    use crate::qa::plan::Op;

    /// One row that no built-in probe sends, so a plan containing it can only have come from the
    /// pack. Written to a scratch dir and loaded through `load_from`, then handed to the planner
    /// directly -- no process environment touched, because other tests read it concurrently.
    const PACK_ROW: &str = "smarty-brackets-test\tTemplateOrText\tstandard\tcritical\t[[1337*79]]\tssti_eval\t105623\tsmarty accepts square bracket delimiters when configured so a bare brace probe can miss it";

    fn pack_with(dir: &std::path::Path, row: &str) -> Pack {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("t.tsv"),
            format!("{}\n{row}\n", COLUMNS.join("\t")),
        )
        .unwrap();
        let pack = load_from(Some(dir));
        assert!(pack.problems.is_empty(), "{:?}", pack.problems);
        pack
    }

    fn discovery() -> Discovery {
        let doc = SpecDoc {
            base_path: String::new(),
            source: "openapi.json".into(),
            doc: serde_json::json!({
                "openapi": "3.0.0",
                "info": {"title": "t", "version": "1"},
                "paths": {
                    "/render": {
                        "get": {
                            "parameters": [
                                {"name": "name", "in": "query", "schema": {"type": "string"}}
                            ]
                        }
                    }
                }
            }),
            ops: vec![Op {
                method: "GET".into(),
                path: "/render".into(),
                operation_id: None,
                secured: false,
                has_body: false,
            }],
        };
        Discovery {
            spec: Some(doc),
            ..Default::default()
        }
    }

    #[test]
    fn a_pack_row_reaches_a_real_plan_as_a_sendable_case() {
        let dir = std::env::temp_dir().join(format!("rh-packs-plan-{}", std::process::id()));
        let pack = pack_with(&dir, PACK_ROW);
        assert_eq!(
            pack.rows.len(),
            1,
            "operator pack should replace the embedded one"
        );
        let cases = emit(&pack);
        let _ = std::fs::remove_dir_all(&dir);

        let hit = cases
            .iter()
            .find(|c| {
                c.payload
                    .as_deref()
                    .is_some_and(|p| p.contains("%5B%5B1337*79%5D%5D") || p.contains("[[1337*79]]"))
            })
            .unwrap_or_else(|| {
                panic!(
                    "pack row never reached the planner; plan was {:?}",
                    cases.iter().map(|c| &c.title).collect::<Vec<_>>()
                )
            });
        // Not merely present: it must carry *its own* oracle, be wrapped in the query string the
        // target actually expects, and name the row so a report reader can trace a finding back to
        // the pack that produced it.
        match &hit.probe_oracle {
            Some(ProbeOracle::Ssti { expected_eval }) => assert_eq!(expected_eval, "105623"),
            other => panic!("row asked for an evaluation oracle, got {other:?}"),
        }
        assert!(hit.title.contains("smarty-brackets-test"), "{}", hit.title);
        assert!(hit.title.contains("/render"), "{}", hit.title);
        let payload = hit.payload.clone().unwrap_or_default();
        assert!(
            payload.contains("name="),
            "not in this param's transport: {payload}"
        );
        assert!(
            hit.input_hint.len() > 20,
            "the row's `why` must reach the hint"
        );
        assert_eq!(hit.technique, "injection");
        // Provenance must be on the case: the planner's cut order relies on it so added payloads are
        // what the cap spends, never an existing probe (see `plan_order`).
        assert_eq!(
            hit.source.as_deref(),
            Some(super::super::injection::PACK_CASE_SOURCE),
            "a pack case must be identifiable as one after planning"
        );
        // and the built-in probes on the same target must *not* carry it
        assert!(
            cases
                .iter()
                .filter(|c| c.source.as_deref() == Some(super::super::injection::PACK_CASE_SOURCE))
                .count()
                < cases.len(),
            "every injection case was tagged as pack-sourced"
        );
    }

    #[test]
    fn a_pack_row_restating_a_builtin_payload_is_not_sent_twice() {
        // `{{1337*79}}` is in the shipped pack *and* hardcoded in the planner, on purpose: the pack
        // is a complete description of what is tried. Sending it twice would double the requests to
        // a live target for one measurement and spend two of a small `max_cases` budget.
        let dir = std::env::temp_dir().join(format!("rh-packs-dup-{}", std::process::id()));
        let row = "jinja-test\tTemplateOrText\tstandard\tcritical\t{{1337*79}}\tssti_eval\t105623\tjinja2 and twig action syntax; the product appearing means the server evaluated it";
        let pack = pack_with(&dir, row);
        let cases = emit(&pack);
        let _ = std::fs::remove_dir_all(&dir);

        let payloads: Vec<&str> = cases.iter().filter_map(|c| c.payload.as_deref()).collect();
        let mut sorted = payloads.clone();
        sorted.sort_unstable();
        let before = sorted.len();
        sorted.dedup();
        assert_eq!(
            before,
            sorted.len(),
            "the planner sent a duplicate payload: {payloads:?}"
        );
        assert!(
            payloads.iter().any(|p| p.contains("1337*79")),
            "expected the SSTI probe once, got {payloads:?}"
        );
    }

    #[test]
    fn a_pack_that_failed_validation_contributes_no_payloads_at_all() {
        // Strict refusal has a consequence the planner depends on: a pack with a bad row must add
        // nothing, even rows that parsed fine. If a partially-accepted pack still reached the wire,
        // an operator who edited the pack during a run would find half their payloads sent, and a
        // report saying "packs did NOT load" would itself be false.
        let dir = std::env::temp_dir().join(format!("rh-packs-broken-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("t.tsv"),
            format!(
                "{}\n{PACK_ROW}\nbroken-row-not-enough-columns\n",
                COLUMNS.join("\t")
            ),
        )
        .unwrap();
        let pack = load_from(Some(&dir));
        assert!(
            !pack.problems.is_empty(),
            "a short row should have been refused"
        );
        let cases = emit(&pack);
        let _ = std::fs::remove_dir_all(&dir);

        let payloads: Vec<&str> = cases.iter().filter_map(|c| c.payload.as_deref()).collect();
        // `1337*79` alone would be a false check: the built-in planner sends `{{1337*79}}` on its
        // own. `[[` only ever comes from the pack row.
        assert!(
            !payloads.iter().any(|p| p.contains("[[1337")),
            "a refused pack still reached the plan: {payloads:?}"
        );
        assert!(
            cases
                .iter()
                .all(|c| !c.title.contains("smarty-brackets-test")),
            "a refused pack still reached the plan"
        );
    }

    #[test]
    fn payloads_the_budget_cannot_fit_are_named_in_the_plan_rather_than_dropped_silently() {
        // The pack is not the limiter any more; the injection profile's per-run budget is, and it is
        // what keeps most shipped payloads off the wire. A plan that composed 40 probes and sent 12
        // reads exactly like a plan that only ever had 12, which is how this went unnoticed once
        // already. So the cut has to be stated, with the number that came from the pack.
        let dir = std::env::temp_dir().join(format!("rh-packs-budget-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut tsv = String::from("id\tapplies	depth	risk	payload	oracle	oracle_arg	why\n");
        for i in 0..80 {
            tsv.push_str(&format!(
                "bulk-{i}\tTemplateOrText\tstandard\tlow\t[[{i}*79]]\tssti_eval\tvalue\tbreadth row number {i}\n"
            ));
        }
        std::fs::write(dir.join("bulk.tsv"), &tsv).unwrap();
        let pack = load_from(Some(&dir));
        assert!(pack.problems.is_empty(), "{:?}", pack.problems);
        assert!(pack.rows.len() > 60, "want a pack bigger than the budget");

        let mut notes = Vec::new();
        let cases = plan_injection_attacks_noting(
            &discovery(),
            &Credentials::default(),
            Depth::Standard,
            &pack,
            &mut notes,
        );

        assert_eq!(cases.len(), 12, "standard sends 12 injection probes");
        let note = notes
            .iter()
            .find(|n| n.starts_with("injection budget:"))
            .unwrap_or_else(|| panic!("the budget cut was not disclosed; notes were {notes:?}"));
        assert!(
            note.contains("from the attack-data payload pack"),
            "the note must say how much of the cut was operator-supplied payload: {note}"
        );

        // The count must be arithmetic, not a restatement of the pack size: `deep` fits exactly 16
        // more probes, so it must report exactly 16 fewer dropped. Nothing here is removed before
        // this point, so both numbers describe the same composed set cut at two different heights.
        let dropped_in = |n: &str| -> usize {
            n.split("; ")
                .nth(1)
                .and_then(|rest| rest.split(' ').next())
                .and_then(|d| d.parse().ok())
                .unwrap_or_else(|| panic!("could not read a count out of {n:?}"))
        };
        let standard_dropped = dropped_in(note);
        let mut deep_notes = Vec::new();
        let deep = plan_injection_attacks_noting(
            &discovery(),
            &Credentials::default(),
            Depth::Deep,
            &pack,
            &mut deep_notes,
        );
        let _ = std::fs::remove_dir_all(&dir);

        let deep_note = deep_notes
            .iter()
            .find(|n| n.starts_with("injection budget:"))
            .unwrap_or_else(|| panic!("deep cut not disclosed; notes were {deep_notes:?}"));
        // `deep` probes more targets and more variants per target, so it composes a strictly larger
        // set than `standard`. What must never happen is a probe falling out of *both* the plan and
        // the count: sent + reported has to grow with the budget while the reported drop shrinks. A
        // note that understates the cut fails one of these two.
        assert!(
            deep.len() + dropped_in(deep_note) > cases.len() + standard_dropped,
            "deep composed no more than standard: {}+{} vs {}+{}",
            deep.len(),
            dropped_in(deep_note),
            cases.len(),
            standard_dropped
        );
        assert!(
            dropped_in(deep_note) < standard_dropped,
            "a bigger budget reported an equal or bigger cut: {deep_note}"
        );
        assert_eq!(
            deep.len(),
            28,
            "deep sends 28 injection probes, so the note cannot describe a budget the planner lacks"
        );
    }

    #[test]
    fn a_run_that_fits_its_budget_says_nothing_about_the_budget() {
        // The disclosure is a warning, not a banner: an empty note when nothing was cut is what keeps
        // it meaningful when it does appear.
        let dir = std::env::temp_dir().join(format!("rh-packs-fit-{}", std::process::id()));
        let pack = pack_with(&dir, PACK_ROW);
        let mut notes = Vec::new();
        let cases = plan_injection_attacks_noting(
            &discovery(),
            &Credentials::default(),
            Depth::Standard,
            &pack,
            &mut notes,
        );
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            cases.len() < 12,
            "expected the built-in probes plus one row to fit: {} cases",
            cases.len()
        );
        assert!(
            !notes.iter().any(|n| n.starts_with("injection budget:")),
            "a cut that did not happen was reported: {notes:?}"
        );
    }

    #[test]
    fn a_operator_can_raise_the_ceiling_that_limits_the_packs() {
        // `attack-data/README.md` tells operators to raise the injection budget, so there has to be a
        // way to raise it. Parsing is tested in pure form because the planner reads the process
        // environment, which other tests read concurrently. The shapes that matter are the ones that
        // would otherwise be silent: a value that failed to parse falling back to the default, and a
        // `0` meaning "send no injection probes at all", which reads as a clean target.
        use crate::agent::attacks::injection::{
            HARD_MAX_INJECTION_PROBES, INJECTION_PROBES_ENV, parse_injection_probes,
        };
        const DEEP: usize = 28;
        assert_eq!(parse_injection_probes(None, DEEP), (DEEP, None));
        assert_eq!(parse_injection_probes(Some("   "), DEEP), (DEEP, None));
        assert_eq!(parse_injection_probes(Some("60"), DEEP), (60, None));
        assert_eq!(parse_injection_probes(Some("1_00"), DEEP), (100, None));

        for bad in ["0", "-3", "many", "12.5", "twelve"] {
            let (n, note) = parse_injection_probes(Some(bad), DEEP);
            assert_eq!(n, DEEP, "{bad} must not change the budget");
            let note = note.unwrap_or_else(|| panic!("{bad} was ignored without a word"));
            assert!(
                note.contains(INJECTION_PROBES_ENV) && note.contains(bad),
                "the note must name the variable and the rejected value: {note}"
            );
        }
        let (n, note) = parse_injection_probes(Some("100000"), DEEP);
        assert_eq!(n, HARD_MAX_INJECTION_PROBES);
        assert!(note.unwrap().contains("ceiling"), "a clamp must say so");
    }

    /// Build cases through the real planner, with the pack supplied rather than read from env.
    fn emit(pack: &Pack) -> Vec<crate::agent::types::PlannedCase> {
        plan_injection_attacks_with_pack(
            &discovery(),
            &Credentials::default(),
            Depth::Standard,
            pack,
        )
    }
}
