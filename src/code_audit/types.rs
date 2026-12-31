use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tree_sitter::Parser;

use crate::model::{Finding, Severity};

pub const MAX_FILES: usize = 2500;
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    Php,
}

impl Lang {
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "py" => Some(Self::Python),
            "js" | "mjs" | "cjs" | "jsx" => Some(Self::JavaScript),
            "ts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "go" => Some(Self::Go),
            "php" => Some(Self::Php),
            _ => None,
        }
    }

    /// Is this language's grammar compiled into this binary (see the `grammar-*` features)?
    pub fn grammar_available(self) -> bool {
        match self {
            Self::Python => cfg!(feature = "grammar-python"),
            Self::JavaScript => cfg!(feature = "grammar-javascript"),
            Self::TypeScript | Self::Tsx => cfg!(feature = "grammar-typescript"),
            Self::Go => cfg!(feature = "grammar-go"),
            Self::Php => cfg!(feature = "grammar-php"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::Go => "go",
            Self::Php => "php",
        }
    }

    pub fn parser(self) -> Option<Parser> {
        // A missing grammar is None, never a silent wrong answer: the auditor counts those
        // files as skipped and the check reports them as Partial.
        let lang: Option<tree_sitter::Language> = match self {
            Self::Python => {
                #[cfg(feature = "grammar-python")]
                {
                    Some(tree_sitter_python::LANGUAGE.into())
                }
                #[cfg(not(feature = "grammar-python"))]
                {
                    None
                }
            }
            Self::JavaScript => {
                #[cfg(feature = "grammar-javascript")]
                {
                    Some(tree_sitter_javascript::LANGUAGE.into())
                }
                #[cfg(not(feature = "grammar-javascript"))]
                {
                    None
                }
            }
            Self::TypeScript => {
                #[cfg(feature = "grammar-typescript")]
                {
                    Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                }
                #[cfg(not(feature = "grammar-typescript"))]
                {
                    None
                }
            }
            Self::Tsx => {
                #[cfg(feature = "grammar-typescript")]
                {
                    Some(tree_sitter_typescript::LANGUAGE_TSX.into())
                }
                #[cfg(not(feature = "grammar-typescript"))]
                {
                    None
                }
            }
            Self::Go => {
                #[cfg(feature = "grammar-go")]
                {
                    Some(tree_sitter_go::LANGUAGE.into())
                }
                #[cfg(not(feature = "grammar-go"))]
                {
                    None
                }
            }
            Self::Php => {
                #[cfg(feature = "grammar-php")]
                {
                    Some(tree_sitter_php::LANGUAGE_PHP.into())
                }
                #[cfg(not(feature = "grammar-php"))]
                {
                    None
                }
            }
        };
        let mut p = Parser::new();
        p.set_language(&lang?).ok()?;
        Some(p)
    }
}

/// The classes of sink the AST detectors recognise.
///
/// A kind exists here only if some language analyzer has a matcher that can actually
/// produce a [`SinkHit`] for it, pinned by a test on real source. Nothing is listed "for
/// coverage": an unmatchable kind would let the tool claim it examined a bug class it
/// never looked at. Whether a kind also drives a *dynamic* probe is a separate question,
/// answered per kind in `crate::agent::whitebox`; kinds with no sound probe are reported
/// as static-only evidence, never as tested negatives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SinkKind {
    SqlInjection,
    CommandExec,
    Ssrf,
    PathTraversal,
    ServerSideTemplate,
    /// User data reaching an output sink: `echo`/`print`, `res.send(req.query.x)`,
    /// `el.innerHTML = …`.
    Xss,
    /// User data becoming a redirect target: `redirect(req.query.next)`,
    /// `res.writeHead(302, {Location: …})`.
    OpenRedirect,
    /// User data reaching a response-header setter: `res.setHeader`, PHP `header()`.
    HeaderInjection,
    /// User data interpolated into an LDAP filter.
    LdapInjection,
    /// User data interpolated into an XPath expression.
    XPathInjection,
    /// A whole request payload used as a query document (`db.find(req.body)`, `$where`).
    NoSqlInjection,
    /// An XML parser constructed with external-entity processing left on.
    Xxe,
    /// A deserialiser that can execute attacker-controlled types: `pickle.loads`,
    /// `yaml.load`, `ObjectInputStream`, PHP `unserialize`.
    UnsafeDeserialization,
    /// An interpreter fed attacker-controlled code: `eval`, `exec`, `new Function`,
    /// `vm.runInContext`.
    CodeEvaluation,
    /// A non-cryptographic RNG used to build a token, password, key or nonce.
    InsecureRandom,
    /// A JWT verify/decode call with signature verification switched off.
    JwtAlgNone,
    /// A CORS policy granting a wildcard (or reflected) origin together with credentials.
    CorsWildcardCredentials,
    /// Unsanitised user input written into a log line (log forging).
    LogInjection,
    /// A whole request payload object copied into a model or document update.
    MassAssignment,
    /// A counter or balance read and written back with no lock or atomic operator (TOCTOU).
    ReadModifyWrite,
}

impl SinkKind {
    pub fn rule_id(self) -> &'static str {
        match self {
            SinkKind::SqlInjection => "security.taint.sql_injection",
            SinkKind::CommandExec => "security.taint.command_exec",
            SinkKind::Ssrf => "security.taint.ssrf",
            SinkKind::PathTraversal => "security.taint.path_traversal",
            SinkKind::ServerSideTemplate => "security.taint.ssti",
            SinkKind::Xss => "security.taint.xss",
            SinkKind::OpenRedirect => "security.taint.open_redirect",
            SinkKind::HeaderInjection => "security.taint.header_injection",
            SinkKind::LdapInjection => "security.taint.ldap_injection",
            SinkKind::XPathInjection => "security.taint.xpath_injection",
            SinkKind::NoSqlInjection => "security.taint.nosql_injection",
            SinkKind::Xxe => "security.config.xxe",
            SinkKind::UnsafeDeserialization => "security.taint.deserialization",
            SinkKind::CodeEvaluation => "security.taint.code_evaluation",
            SinkKind::InsecureRandom => "security.config.insecure_random",
            SinkKind::JwtAlgNone => "security.config.jwt_alg_none",
            SinkKind::CorsWildcardCredentials => "security.config.cors_wildcard_credentials",
            SinkKind::LogInjection => "security.taint.log_injection",
            SinkKind::MassAssignment => "security.taint.mass_assignment",
            SinkKind::ReadModifyWrite => "security.pattern.read_modify_write",
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            SinkKind::CommandExec
            | SinkKind::UnsafeDeserialization
            | SinkKind::CodeEvaluation
            | SinkKind::Xxe => Severity::Critical,
            SinkKind::SqlInjection
            | SinkKind::Ssrf
            | SinkKind::PathTraversal
            | SinkKind::ServerSideTemplate
            | SinkKind::Xss
            | SinkKind::LdapInjection
            | SinkKind::XPathInjection
            | SinkKind::JwtAlgNone => Severity::High,
            SinkKind::OpenRedirect
            | SinkKind::HeaderInjection
            | SinkKind::NoSqlInjection
            | SinkKind::CorsWildcardCredentials
            | SinkKind::MassAssignment => Severity::Medium,
            // Weak RNG is only exploitable when the value is a secret, and the matcher
            // cannot see how the caller uses it: Medium states the certainty of the
            // evidence, not the worst-case story.
            SinkKind::InsecureRandom | SinkKind::LogInjection | SinkKind::ReadModifyWrite => {
                Severity::Medium
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SinkKind::SqlInjection => "dynamic SQL execution",
            SinkKind::CommandExec => "dynamic OS command execution",
            SinkKind::Ssrf => "server-side HTTP request to dynamic URL",
            SinkKind::PathTraversal => "filesystem access with dynamic path",
            SinkKind::ServerSideTemplate => "template rendering with dynamic input",
            SinkKind::Xss => "user input written to a response or DOM output sink",
            SinkKind::OpenRedirect => "redirect target taken from user input",
            SinkKind::HeaderInjection => "response header value taken from user input",
            SinkKind::LdapInjection => "LDAP filter built from user input",
            SinkKind::XPathInjection => "XPath expression built from user input",
            SinkKind::NoSqlInjection => "query document taken whole from user input",
            SinkKind::Xxe => "XML parser without external-entity protection",
            SinkKind::UnsafeDeserialization => "deserialisation of untrusted bytes",
            SinkKind::CodeEvaluation => "code evaluation of dynamic input",
            SinkKind::InsecureRandom => "non-cryptographic RNG used for a secret",
            SinkKind::JwtAlgNone => "JWT signature verification disabled",
            SinkKind::CorsWildcardCredentials => "wildcard CORS origin with credentials",
            SinkKind::LogInjection => "user input written unescaped into a log",
            SinkKind::MassAssignment => "request body copied whole into a model update",
            SinkKind::ReadModifyWrite => "read-modify-write with no lock or atomic update",
        }
    }

    pub fn technique_hint(self) -> &'static str {
        match self {
            SinkKind::SqlInjection => "sqli",
            SinkKind::CommandExec => "cmdi",
            SinkKind::Ssrf => "ssrf",
            SinkKind::PathTraversal => "traversal",
            SinkKind::ServerSideTemplate => "ssti",
            SinkKind::Xss => "xss",
            SinkKind::OpenRedirect => "redirect",
            SinkKind::HeaderInjection => "header",
            SinkKind::LdapInjection => "ldap",
            SinkKind::XPathInjection => "xpath",
            SinkKind::NoSqlInjection => "nosql",
            SinkKind::Xxe => "xxe",
            SinkKind::UnsafeDeserialization => "deser",
            SinkKind::CodeEvaluation => "code",
            SinkKind::InsecureRandom => "random",
            SinkKind::JwtAlgNone => "jwt",
            SinkKind::CorsWildcardCredentials => "cors",
            SinkKind::LogInjection => "log",
            SinkKind::MassAssignment => "mass_assign",
            SinkKind::ReadModifyWrite => "race",
        }
    }

    /// Whether a sink of this kind can be *measured* dynamically against a live target by
    /// `crate::agent::whitebox`, or is only ever static evidence.
    ///
    /// This exists so reporting cannot drift into claiming a dynamic check that was never
    /// built: a kind is `true` here only when a probe with a real oracle is wired for it.
    pub fn has_dynamic_probe(self) -> bool {
        matches!(
            self,
            SinkKind::SqlInjection
                | SinkKind::CommandExec
                | SinkKind::Ssrf
                | SinkKind::PathTraversal
                | SinkKind::ServerSideTemplate
                | SinkKind::Xss
                | SinkKind::OpenRedirect
                | SinkKind::LdapInjection
                | SinkKind::XPathInjection
                | SinkKind::NoSqlInjection
                | SinkKind::CodeEvaluation
                | SinkKind::JwtAlgNone
                | SinkKind::CorsWildcardCredentials
                | SinkKind::MassAssignment
                | SinkKind::ReadModifyWrite
        )
    }

    /// Why a kind has no dynamic probe, for reporting. Empty for kinds that do have one.
    ///
    /// Naming the reason is what keeps a static-only kind from silently reading as "checked
    /// and safe": the reader sees which measurement was impossible and why.
    pub fn static_only_reason(self) -> &'static str {
        match self {
            // This claim had to be rewritten when the raw-transport CRLF probes landed
            // (`attacks::crlf`): an oracle that diffs a raw response's header block against a
            // baseline now exists, so the old reason ("no oracle inspects response headers") is
            // simply untrue. What is still true is that no probe derives *from this finding*: the
            // raw probes are planned from URL parameters the run discovered, not from a sink read
            // out of the repository, so a repo-level header-injection sink cannot fund or aim a
            // probe, and pairing the two would credit the sink with a test it did not cause.
            SinkKind::HeaderInjection => {
                "no probe derives from a repository sink: header splitting is probed from \
                 discovered URL parameters by the raw-transport CRLF checks, which a repo finding \
                 cannot aim or fund"
            }
            // An external-entity reference cannot be measured through anything the HTTP oracle
            // sees: a delay cannot be attributed to the parser, and a file read needs to guess
            // the wrapper *and* that it is echoed. Claiming a clean negative from either would
            // be a false capability, so XXE stays static evidence.
            SinkKind::Xxe => "no external-entity retrieval is observable through the HTTP oracle",
            // A 5xx from a deserialiser is a normal consequence of malformed bytes and says
            // nothing about code execution; without a gadget-chain encoder there is no payload
            // whose *absence* of effect would mean safe.
            SinkKind::UnsafeDeserialization => {
                "no sound dynamic consequence to measure without a gadget chain"
            }
            // Weak randomness is only a vulnerability if the value is a secret, which the AST
            // cannot see; two samples could not distinguish a CSPRNG from `random.random()`.
            SinkKind::InsecureRandom => {
                "reachability (secret vs. non-secret use) is not observable from the AST"
            }
            // Log forging is only visible in the log sink itself, which the agent does not read.
            SinkKind::LogInjection => "the log sink is outside what the HTTP oracle can observe",
            _ => "",
        }
    }

    /// Every kind, in a fixed order (used by reporting and by tests that iterate the taxonomy).
    pub const ALL: [SinkKind; 20] = [
        SinkKind::SqlInjection,
        SinkKind::CommandExec,
        SinkKind::Ssrf,
        SinkKind::PathTraversal,
        SinkKind::ServerSideTemplate,
        SinkKind::Xss,
        SinkKind::OpenRedirect,
        SinkKind::HeaderInjection,
        SinkKind::LdapInjection,
        SinkKind::XPathInjection,
        SinkKind::NoSqlInjection,
        SinkKind::Xxe,
        SinkKind::UnsafeDeserialization,
        SinkKind::CodeEvaluation,
        SinkKind::InsecureRandom,
        SinkKind::JwtAlgNone,
        SinkKind::CorsWildcardCredentials,
        SinkKind::LogInjection,
        SinkKind::MassAssignment,
        SinkKind::ReadModifyWrite,
    ];
}

#[derive(Debug, Clone)]
pub struct SinkHit {
    pub kind: SinkKind,
    pub file: String,
    pub line: u32,
    pub callee: String,
    pub via_fn: String,
}

#[derive(Debug, Clone)]
pub struct DiscoveredEndpoint {
    pub method: String,
    pub path: String,
    pub handler: String,
    pub file: String,
    pub line: u32,
    pub guards: Vec<String>,
    pub params: Vec<String>,
    pub sinks: Vec<SinkHit>,
}

#[derive(Debug, Default, Clone)]
pub struct CodeInventory {
    pub endpoints: Vec<DiscoveredEndpoint>,
    pub imports_by_file: BTreeMap<String, Vec<String>>,
    pub imported_packages: BTreeSet<String>,
    pub findings: Vec<Finding>,
    pub unreadable: Vec<String>,
    /// Files whose language grammar was compiled out (`grammar-*` features), reported so a
    /// narrowed build never claims an audit it did not perform. Format: `<lang>:<rel path>`.
    pub grammar_skipped: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FunctionInfo {
    pub file: String,
    pub name: String,
    #[allow(dead_code)]
    pub line: u32,
    pub params: Vec<String>,
    pub calls: Vec<String>,
    pub sinks: Vec<SinkHit>,
}

#[derive(Debug, Clone)]
pub struct RawEndpoint {
    pub method: String,
    pub path: String,
    pub handler: String,
    pub file: String,
    pub line: u32,
    pub guards: Vec<String>,
    pub params: Vec<String>,
    pub inline_calls: Vec<String>,
    pub inline_sinks: Vec<SinkHit>,
}

pub fn remediation_for(k: SinkKind) -> &'static str {
    match k {
        SinkKind::SqlInjection => {
            "Use parameterized queries / prepared statements instead of formatting or concatenating SQL."
        }
        SinkKind::CommandExec => {
            "Avoid shell invocation; pass static command arrays directly without shell=True or sh -c."
        }
        SinkKind::Ssrf => {
            "Validate outbound URLs against an explicit host/scheme allowlist and block loopback/metadata IPs."
        }
        SinkKind::PathTraversal => {
            "Canonicalize and constrain resolved file paths under an allowed base directory."
        }
        SinkKind::ServerSideTemplate => {
            "Render static template files with auto-escaping instead of compiling user strings as templates."
        }
        SinkKind::Xss => {
            "Escape for the output context (HTML entity / attribute / JS escaping) and set Content-Type so untrusted text is never parsed as markup."
        }
        SinkKind::OpenRedirect => {
            "Resolve redirects against an allowlist of known internal paths; never send a caller-supplied URL to the Location header."
        }
        SinkKind::HeaderInjection => {
            "Reject CR/LF (and NUL) in any value used for a response header, or source the header from an allowlist of fixed strings."
        }
        SinkKind::LdapInjection => {
            "Escape filter metacharacters per RFC 4515 or build filters with a library that parameterises values."
        }
        SinkKind::XPathInjection => {
            "Use parameterised/bound XPath variables instead of concatenating values into the expression."
        }
        SinkKind::NoSqlInjection => {
            "Coerce every query field to a scalar and pick allowlisted keys; never pass a request object straight to the driver."
        }
        SinkKind::Xxe => {
            "Disable external entities, DTDs and network resolution on the XML parser before it parses untrusted data."
        }
        SinkKind::UnsafeDeserialization => {
            "Deserialise data into a fixed schema (JSON into typed structs) instead of a polymorphic object stream."
        }
        SinkKind::CodeEvaluation => {
            "Replace eval/exec/dynamic Function with an interpreter of the specific expression syntax you actually need, or a lookup table."
        }
        SinkKind::InsecureRandom => {
            "Generate secrets from a cryptographically secure RNG (secrets.token_urlsafe, crypto/rand, crypto.randomBytes)."
        }
        SinkKind::JwtAlgNone => {
            "Pin the accepted algorithm set on the verify/decode call and reject tokens whose header alg is not in it."
        }
        SinkKind::CorsWildcardCredentials => {
            "Resolve the allowed origin from an allowlist and echo that exact value; never pair a wildcard or reflected origin with Access-Control-Allow-Credentials."
        }
        SinkKind::LogInjection => {
            "Strip CR/LF and control characters from values before logging, or log structured fields instead of a formatted line."
        }
        SinkKind::MassAssignment => {
            "Copy an explicit allowlist of fields into the model, or use DTO Input types instead of binding the payload object."
        }
        SinkKind::ReadModifyWrite => {
            "Do the update in one atomic operation (UPDATE ... SET x = x + 1, a DB transaction with a row lock, or a compare-and-swap)."
        }
    }
}
