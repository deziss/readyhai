use std::collections::BTreeSet;
use tree_sitter::Node;

use crate::model::{Category, Finding, Severity};

use super::ast::{
    first_named_nodes, interpolation_is_dynamic, is_dynamic_expr, is_public_utility_route,
    is_sensitive_or_mutating_endpoint, node_text, unquote,
};
use super::types::{DiscoveredEndpoint, SinkKind};

pub fn classify_sink(
    callee: &str,
    args: &[Node<'_>],
    src: &[u8],
    dynamic_vars: &BTreeSet<String>,
) -> Option<SinkKind> {
    let cl = callee.to_ascii_lowercase();
    let short = cl.rsplit(['.', ':', '>']).next().unwrap_or(cl.as_str());

    // 1. SQL execution
    if matches!(
        short,
        "execute"
            | "executemany"
            | "executescript"
            | "queryrow"
            | "mysqli_query"
            | "pg_query"
            | "$queryrawunsafe"
            | "$executerawunsafe"
    ) || ((short == "query" || short == "raw" || short == "exec")
        && (cl.contains("db")
            || cl.contains("conn")
            || cl.contains("cur")
            || cl.contains("cursor")
            || cl.contains("pool")
            || cl.contains("sql")
            || cl.contains("pdo")
            || cl.contains("sequelize")
            || cl.contains("knex")))
    {
        if let Some(first_arg) = args.first()
            && is_dynamic_expr(*first_arg, src, dynamic_vars)
        {
            return Some(SinkKind::SqlInjection);
        }
        return None;
    }

    // 2. OS Command Execution
    if cl.ends_with("os.system")
        || cl.ends_with("os.popen")
        || cl == "exec.command"
        || cl == "exec.commandcontext"
        || matches!(short, "shell_exec" | "passthru" | "proc_open" | "execsync")
        || (short == "system" || (short == "exec" && !cl.contains("db") && !cl.contains("sql")))
        || (cl.contains("child_process") && matches!(short, "exec" | "execsync"))
        || (cl.contains("subprocess.")
            && matches!(short, "run" | "popen" | "call" | "check_output"))
    {
        if cl == "exec.command" || cl == "exec.commandcontext" {
            let offset = usize::from(cl == "exec.commandcontext");
            // Go `exec.Command("sh", "-c", dynamic_cmd)` or `exec.Command(dynamic_bin, ...)`
            let first_dyn = args
                .get(offset)
                .is_some_and(|a| is_dynamic_expr(*a, src, dynamic_vars));
            let shell_c = args.len() >= offset + 3
                && args.get(offset).is_some_and(|a| {
                    let s = unquote(node_text(*a, src));
                    matches!(s.as_str(), "sh" | "bash" | "/bin/sh" | "/bin/bash" | "cmd")
                })
                && is_dynamic_expr(args[offset + 2], src, dynamic_vars);
            if first_dyn || shell_c {
                return Some(SinkKind::CommandExec);
            }
            return None;
        }
        if cl.contains("subprocess.") {
            let first_dyn = args
                .first()
                .is_some_and(|a| is_dynamic_expr(*a, src, dynamic_vars));
            let has_shell_true = args
                .iter()
                .any(|a| node_text(*a, src).replace(' ', "").contains("shell=True"));
            if first_dyn && (has_shell_true || args.first().is_some_and(|a| a.kind() != "list")) {
                return Some(SinkKind::CommandExec);
            }
            return None;
        }
        if args
            .first()
            .is_some_and(|a| is_dynamic_expr(*a, src, dynamic_vars))
        {
            return Some(SinkKind::CommandExec);
        }
        return None;
    }

    // 3. SSRF
    if cl.starts_with("requests.")
        || cl.starts_with("httpx.")
        || cl.contains("urlopen")
        || cl == "fetch"
        || cl.starts_with("axios.")
        || cl == "axios"
        || cl == "http.get"
        || cl == "http.post"
        || cl == "http.newrequest"
    {
        let url_arg = if cl == "http.newrequest" {
            args.get(1)
        } else {
            args.first()
        };
        if url_arg.is_some_and(|a| is_dynamic_expr(*a, src, dynamic_vars)) {
            return Some(SinkKind::Ssrf);
        }
        return None;
    }

    // 4. SSTI
    if matches!(
        short,
        "render_template_string" | "renderstring" | "from_string"
    ) || (short == "render" && cl.starts_with("ejs."))
    {
        if args
            .first()
            .is_some_and(|a| is_dynamic_expr(*a, src, dynamic_vars))
        {
            return Some(SinkKind::ServerSideTemplate);
        }
        return None;
    }

    // 5a. Unsafe deserialisation of untrusted bytes. The dangerous property is the *format*, not the
    //     argument's dynamism: these readers instantiate attacker-chosen types.
    {
        let obvious = matches!(
            cl.as_str(),
            "pickle.loads"
                | "cpickle.loads"
                | "dill.loads"
                | "shelve.load"
                | "yaml.load"
                | "yaml.full_load"
                | "yaml.unsafe_load"
                | "marshal.loads"
                | "unserialize"
        ) || cl.contains("objectinputstream")
            || cl.contains("jackson") && cl.contains("enabledefaulttyping")
            || short == "readobject"
            || short == "unserialize";
        let yaml_unsafe = short.starts_with("safe_load")
            && args
                .iter()
                .any(|a| node_text(*a, src).replace(' ', "").contains("UnsafeLoader"));
        let gob_unsafe = matches!(short, "unmarshal" | "unmarshalfromstring" | "readuntrusted")
            && (cl.contains("gob") || cl.contains("xml"))
            && args
                .first()
                .is_some_and(|a| is_dynamic_expr(*a, src, dynamic_vars))
            || cl == "gob.newdecoder";
        if obvious || yaml_unsafe || gob_unsafe {
            return Some(SinkKind::UnsafeDeserialization);
        }
    }

    // 5b. Code evaluation of dynamic input: an interpreter fed a value. Kept strictly apart from
    //     CommandExec (`os.system`), because the fix and the probe differ.
    if matches!(
        short,
        "eval" | "exec" | "compile" | "runincontext" | "runinnewcontext" | "compilefunction"
    ) && !(cl.contains("db") || cl.contains("sql") || cl.contains("cursor"))
        && !cl.starts_with("subprocess.")
        && !cl.ends_with("os.system")
    {
        if args
            .first()
            .or_else(|| {
                if short == "runincontext" || short == "runinnewcontext" {
                    args.get(1)
                } else {
                    None
                }
            })
            .is_some_and(|a| is_dynamic_expr(*a, src, dynamic_vars))
        {
            return Some(SinkKind::CodeEvaluation);
        }
        return None;
    }

    // 5c. LDAP filter / XPath expression built from user input. The query dialect *in the literal
    //     text* is what makes the match unambiguous, so this is not "a string with user data in it".
    if node_text_is_ldap_filter(callee, args, src, dynamic_vars) {
        return Some(SinkKind::LdapInjection);
    }
    if node_text_is_xpath(callee, args, src, dynamic_vars) {
        return Some(SinkKind::XPathInjection);
    }

    // 5d. A query *document* taken whole from the request (`db.find(req.body)`), or a JS
    //     `$where`/`$func` operator, whose value is executed server-side.
    if matches!(
        short,
        "find"
            | "findone"
            | "findoneandupdate"
            | "findoneandreplace"
            | "updateone"
            | "update"
            | "replaceone"
            | "deleteone"
            | "countdocuments"
            | "aggregate"
            | "query"
    ) && (cl.contains("db")
        || cl.contains("collection")
        || cl.contains("model")
        || cl.contains("mongo")
        || cl.contains("col"))
        && args.first().is_some_and(|a| whole_request_value(*a, src))
    {
        return Some(SinkKind::NoSqlInjection);
    }
    if args
        .iter()
        .any(|a| is_dynamic_expr(*a, src, dynamic_vars) && node_text(*a, src).contains("$where"))
    {
        return Some(SinkKind::NoSqlInjection);
    }

    // 5e. JWT signature verification switched off.
    if cl.contains("jwt") && matches!(short, "verify") {
        let disabled = args.iter().any(|a| {
            let t = node_text(*a, src);
            let c = t
                .replace([' ', '\n', '\t', '"', '\''], "")
                .to_ascii_lowercase();
            c.contains("algorithms:[none]") || c.contains("ignoreexpiration:true")
        }) || args.iter().any(|a| {
            let t = node_text(*a, src);
            unquote(t).eq_ignore_ascii_case("none")
        });
        if disabled {
            return Some(SinkKind::JwtAlgNone);
        }
    }

    // 5f. Response-header writes and redirect targets, both parameterised by user input.
    if matches!(short, "setheader" | "header" | "set")
        && (cl.contains("res")
            || cl.contains("response")
            || cl.contains("header")
            || cl.contains("w.")
            || short == "header")
    {
        let value = if short == "header" && !cl.contains('.') && !cl.contains("res") {
            // PHP `header($v)`: the single argument *is* the header line.
            args.first()
        } else {
            args.get(1).or(args.first())
        };
        if value.is_some_and(|a| user_driven_arg(*a, src, dynamic_vars)) {
            if short == "header"
                && args
                    .first()
                    .is_some_and(|a| node_text(*a, src).to_ascii_lowercase().contains("location"))
            {
                return Some(SinkKind::OpenRedirect);
            }
            return Some(SinkKind::HeaderInjection);
        }
    }
    if matches!(short, "redirect" | "redirectto" | "location")
        || (matches!(short, "redirect") && cl.starts_with("http."))
    {
        let target = target_url_arg(short, args);
        if target.is_some_and(|t| user_driven_arg(t, src, dynamic_vars)) {
            return Some(SinkKind::OpenRedirect);
        }
    }

    // 5g. An XML parser left able to resolve external entities, and a deserialising XML unmarshaller.
    if matches!(
        callee.trim(),
        "DocumentBuilder" | "XMLReader" | "SAXParser" | "SAXReader" | "XMLReader.For",
    ) || (matches!(short, "loadxml" | "simplexml_load_string" | "xml" | "parse")
        && args
            .iter()
            .any(|a| node_text(*a, src).contains("LIBXML_NOENT")))
        || args.iter().any(|a| {
            let c: String = node_text(*a, src)
                .chars()
                .filter(|ch| ch.is_alphanumeric() || *ch == '=')
                .collect::<String>()
                .to_ascii_lowercase();
            [
                "prohibitdoctypedecl=false",
                "resolveentities=true",
                "loadexternalentities=true",
                "loaddtd=true",
                "huge_tree=true",
                "handlerefsfalse",
            ]
            .iter()
            .any(|k| c.replace('_', "").contains(&k.replace('_', "")))
        })
        || (cl.contains("xml") && matches!(short, "unmarshal" | "unmarshalfromstring"))
    {
        return Some(SinkKind::Xxe);
    }

    // 5h. A non-cryptographic RNG used for a secret is matched in `classify_sink_node`, which can
    //     see the *name* being assigned; a bare `random.choice(...)` call is not a sink.

    // 5i. Logging user input unescaped (log forging): the logged text carries interpolated or
    //     directly-request-sourced values, so CRLF/markers land in the log as attacker text.
    {
        let logger_shaped = cl.contains("log")
            || cl.starts_with("console.")
            || cl.contains("logger")
            || matches!(
                short,
                "print" | "printf" | "println" | "writeln" | "printerrln"
            );
        let log_method = matches!(
            short,
            "info"
                | "warning"
                | "warn"
                | "error"
                | "debug"
                | "exception"
                | "critical"
                | "log"
                | "logf"
                | "printf"
                | "println"
                | "writeln"
                | "printerrln"
                | "trace"
                | "fatal"
                | "print"
        );
        if logger_shaped
            && log_method
            && args.iter().any(|a| user_driven_arg(*a, src, dynamic_vars))
        {
            return Some(SinkKind::LogInjection);
        }
    }

    // 5j. A whole request body copied into a model / document update.
    if matches!(
        short,
        "create"
            | "update"
            | "save"
            | "populate"
            | "fill"
            | "bulkwrite"
            | "insertone"
            | "assign"
            | "setattrs"
            | "updatebyid"
            | "findoneandupdate"
            | "findoneandreplace"
            | "findbyidandupdate"
            | "findbyidandremove"
            | "newfromrequest"
    ) && (cl.contains("model")
        || cl.contains("user")
        || cl.contains("record")
        || cl.contains("document")
        || cl.contains(".create")
        || matches!(short, "assign" | "setattrs" | "populate" | "fill")
        || cl.contains("db."))
        && args.iter().any(|a| whole_request_value(*a, src))
    {
        return Some(SinkKind::MassAssignment);
    }
    if matches!(
        short,
        "updates" | "updateattributes" | "updateattributesfromjson"
    ) && args.iter().any(|a| whole_request_value(*a, src))
    {
        return Some(SinkKind::MassAssignment);
    }

    // 5k. CORS policy that grants any origin *and* allows credentials.
    if callee.trim().starts_with("cors")
        || cl.contains(".cors")
        || cl.contains("corsmiddleware")
        || cl.contains("addcors")
    {
        let flat: String = args
            .iter()
            .map(|a| node_text(*a, src))
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '\'' && *c != '"')
            .collect::<String>()
            .to_ascii_lowercase();
        let any_origin = [
            "origin:*",
            "reflectorigin:true",
            "allow_origin:*",
            "allow_origins:[*]",
            "origin:req.headers.origin",
        ]
        .iter()
        .any(|k| flat.contains(k));
        let creds = [
            "credentials:true",
            "allow_credentials:true",
            "allowcredentials(true)",
        ]
        .iter()
        .any(|k| flat.contains(k));
        if any_origin && creds {
            return Some(SinkKind::CorsWildcardCredentials);
        }
    }

    // 6. Path traversal
    if matches!(
        short,
        "send_file"
            | "sendfile"
            | "servefile"
            | "readfile"
            | "readfilesync"
            | "file_get_contents"
            | "open"
    ) || cl == "os.open"
        || cl == "os.readfile"
        || cl == "codecs.open"
    {
        let target_arg = if short == "servefile" {
            args.get(2)
        } else {
            args.first()
        };
        if target_arg.is_some_and(|a| is_dynamic_expr(*a, src, dynamic_vars)) {
            return Some(SinkKind::PathTraversal);
        }
    }
    None
}

/// The redirect target among a redirect call's arguments: `http.Redirect(w, r, url, code)` takes it
/// third, `res.redirect(url)` and Flask `redirect(url)` first, `res.redirect(code, url)` second.
fn target_url_arg<'n>(short: &str, args: &[Node<'n>]) -> Option<Node<'n>> {
    if short == "redirect" && args.len() >= 3 {
        return Some(args[2]);
    }
    if args.len() == 2 && args[0].kind().contains("number") {
        return Some(args[1]);
    }
    args.first().cloned()
}

/// Whether an argument is plausibly *user-driven* for sinks where "unknown node kind" is not
/// enough evidence: it either interpolates, names a request accessor outright, or is a
/// variable/field the walker's local taint tracking proved came from the request.
pub fn user_driven_arg(n: Node<'_>, src: &[u8], dynamic_vars: &BTreeSet<String>) -> bool {
    interpolation_is_dynamic(n, src, dynamic_vars)
        || names_direct_request_value(n, src)
        || matches!(
            n.kind(),
            "identifier" | "subscript" | "subscript_expression" | "member_expression" | "attribute"
        ) && is_dynamic_expr(n, src, dynamic_vars)
}

/// Names that always start an attacker-controlled expression when they are the *root* of it.
/// Rooting matters: `htmlEscape(req.query.q)` must not read as user data at a sink that receives
/// the *escape call*, while `req.query.q` and `r.URL.Query().Get("u")` must.
const REQUEST_ROOTS: [&str; 14] = [
    "req.",
    "req[",
    "req?",
    "request.",
    "request[",
    "ctx.request",
    "c.request",
    "r.url",
    "r.body",
    "r.query",
    "r.form",
    "$_get",
    "$_post",
    "$_cookie",
];
/// Whole-object request values that are user data with no accessor at all.
const REQUEST_VALUES: [&str; 8] = [
    "req",
    "request",
    "req.body",
    "req.json",
    "request.json",
    "request.body",
    "request.args",
    "request.form",
];

/// Whether the node's text is rooted in an attacker-controlled request value.
pub fn names_direct_request_value(n: Node<'_>, src: &[u8]) -> bool {
    let compact: String = node_text(n, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if compact.is_empty() {
        return false;
    }
    // A `$where`-style query document is user data wherever it appears.
    if compact.contains("$where") {
        return true;
    }
    REQUEST_VALUES.contains(&compact.as_str())
        || REQUEST_ROOTS.iter().any(|root| compact.starts_with(root))
}

/// Whether this argument is a *whole* attacker-controlled object (the mass-assignment and NoSQL
/// shape): `req.body`, `request.json`, `c.Request.Body`, `**kwargs` from a parsed body, `$_POST`.
pub fn whole_request_value(n: Node<'_>, src: &[u8]) -> bool {
    let t = node_text(n, src).trim();
    let c = t.replace(' ', "");
    matches!(
        c.as_str(),
        "req.body"
            | "request.body"
            | "req.json"
            | "request.json"
            | "c.Request.Body"
            | "r.Body"
            | "$_POST"
            | "$_REQUEST"
            | "$_GET"
            | "ctx.Request.Body"
    ) || c.ends_with(".body")
        || c.ends_with(".json()")
        || c.ends_with(".json")
        || c.starts_with("**req.body")
        || c.starts_with("**request.json")
        || c.contains("ParseForm")
        || c.contains("ShouldBind")
        || c.contains("BindJSON")
        || c.contains("$_POST")
        || c.contains("$_REQUEST")
}

/// Whether an argument is a dynamic *LDAP filter*: interpolated/concatenated text containing the
/// `(` `attr=` `)` filter grammar. The dialect in the literal is the evidence, so this cannot fire
/// on an arbitrary dynamic string.
pub fn node_text_is_ldap_filter(
    callee: &str,
    args: &[Node<'_>],
    src: &[u8],
    dynamic_vars: &BTreeSet<String>,
) -> bool {
    let search_shaped = {
        let short = callee
            .to_ascii_lowercase()
            .rsplit(['.', ':'])
            .next()
            .unwrap_or("")
            .to_string();
        let cl = callee.to_ascii_lowercase();
        matches!(
            short.as_str(),
            "search_s" | "search" | "search_st" | "browse" | "list" | "search_one_level"
        ) && (cl.contains("ldap") || cl.contains("conn") || cl.contains("c."))
            || matches!(short.as_str(), "search" | "query") && cl.contains("ldap")
    };
    let filter_arg_shape = |n: &Node<'_>| {
        let t = node_text(*n, src);
        let lt = t.to_ascii_lowercase();
        looks_like_ldap_filter_text(&lt) && interpolates_user_data(*n)
    };
    if args.iter().any(filter_arg_shape) {
        // A filter string literal with interpolation in it is conclusive on its own; a receiver in
        // the shape of an LDAP search makes it conclusive even through a variable.
        return true;
    }
    search_shaped
        && args
            .iter()
            .any(|a| is_dynamic_expr(*a, src, dynamic_vars) && a.kind() == "identifier")
}

/// `(uid=x)`, `(&(cn=%s)(objectClass=person))` \\u{2014} a real LDAP filter has at least one
/// `(attribute=` step, and either a grouping operator, a second step, or one of the directory
/// attributes servers actually use. Arbitrary prose does not look like that, which is what keeps
/// this from matching "any dynamic string".
fn looks_like_ldap_filter_text(lower: &str) -> bool {
    let steps = count_filter_steps(lower);
    if steps == 0 {
        return false;
    }
    let grouped = lower.contains("(&") || lower.contains("(|") || lower.contains("=(!");
    let named = [
        "(uid=",
        "(cn=",
        "(objectclass=",
        "(mail=",
        "(samaccountname=",
        "(member=",
        "(sn=",
        "(groupmembership=",
    ]
    .iter()
    .any(|k| lower.contains(k));
    grouped || named || steps >= 2
}

/// Counts `(attr=` steps: an opening paren, at least one attribute char, then `=` before the close.
fn count_filter_steps(text: &str) -> usize {
    let b = text.as_bytes();
    let mut n = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'(' {
            let mut j = i + 1;
            let mut saw_attr = false;
            while j < b.len() && b[j] != b')' {
                if b[j] == b'=' && saw_attr {
                    n += 1;
                    break;
                }
                if b[j].is_ascii_alphanumeric() || matches!(b[j], b'.' | b'_' | b'-' | b'$') {
                    saw_attr = true;
                }
                j += 1;
            }
            i = j.max(i + 1);
        }
        i += 1;
    }
    n
}

/// Whether the node's own text is an interpolated / concatenated string that carries user data.
fn interpolates_user_data(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "string"
            | "template_string"
            | "binary_operator"
            | "binary_expression"
            | "encapsed_string"
            | "concatenation"
    )
}

/// Same idea for XPath: `//user[name="{x}"]` or `concat(//x, y)`. XPath is recognised by location
/// steps plus a predicate containing interpolation, which ordinary text does not look like.
pub fn node_text_is_xpath(
    callee: &str,
    args: &[Node<'_>],
    src: &[u8],
    dynamic_vars: &BTreeSet<String>,
) -> bool {
    let short = callee
        .to_ascii_lowercase()
        .rsplit(['.', ':'])
        .next()
        .unwrap_or("")
        .to_string();
    let xpath_call = matches!(
        short.as_str(),
        "xpath" | "xpath1" | "findnodes" | "findvalue" | "query" | "eval" | "select"
    ) && (callee.to_ascii_lowercase().contains("xpath")
        || callee.to_ascii_lowercase().contains("tree")
        || callee.to_ascii_lowercase().contains("doc")
        || callee.to_ascii_lowercase().contains("et")
        || callee.to_ascii_lowercase().contains("xml"));
    if !xpath_call && short != "xpath" {
        return false;
    }
    args.iter().any(|a| {
        let t = node_text(*a, src);
        let looks = (t.contains("//") || t.starts_with('/')) && t.contains('[') && t.contains('=');
        interpolates_user_data(*a) && looks
            || (xpath_call && is_dynamic_expr(*a, src, dynamic_vars))
    })
}

/// Node-shaped sinks: writes to the response, DOM sinks, header-map assignment, code built with
/// `new Function`, a token built from a weak RNG, and read-modify-write updates. None of these is a
/// callee-name match, so each walker calls this for every node it visits.
///
/// Returns `(kind, callee_text)` so the caller can record the hit exactly as it records a
/// `classify_sink` hit.
pub fn classify_sink_node(
    n: Node<'_>,
    src: &[u8],
    dynamic_vars: &BTreeSet<String>,
) -> Option<(SinkKind, String)> {
    match n.kind() {
        // `el.innerHTML = req.query.q`, `resp.headers["X"] = v`, `user.role = body.role`
        "assignment_expression"
        | "assignment"
        | "augmented_assignment"
        | "short_var_declaration"
        | "assignment_statement" => {
            return classify_assignment_sink(n, src, dynamic_vars);
        }
        // `const reset_token = Math.random().toString(36)` - the same flaw, declaration syntax.
        "variable_declarator" => {
            let (Some(name_n), Some(val_n)) = (
                n.child_by_field_name("name"),
                n.child_by_field_name("value"),
            ) else {
                return None;
            };
            let target = node_text(name_n, src).trim().to_string();
            if names_secret_name(&target) && weak_rng_text(node_text(val_n, src)) {
                return Some((SinkKind::InsecureRandom, format!("{target} = rand")));
            }
            return None;
        }
        // `const t = new Function("return " + req.body.exp)`
        "new_expression" | "object_creation_expression" => {
            let ty = n
                .child_by_field_name("constructor")
                .or_else(|| n.child_by_field_name("type"))
                .map(|c| node_text(c, src).trim().to_string())
                .unwrap_or_default();
            if ty == "Function" {
                let args: Vec<Node<'_>> = n
                    .child_by_field_name("arguments")
                    .map(|a| first_named_nodes(a, 3))
                    .unwrap_or_default();
                if args.iter().any(|a| is_dynamic_expr(*a, src, dynamic_vars)) {
                    return Some((SinkKind::CodeEvaluation, "new Function".into()));
                }
            }
            // Java-style `new ObjectInputStream(in)` is caught by the callee matcher instead.
            return None;
        }
        // PHP has no `echo()` call: `echo` is a statement node.
        "echo_statement" | "echo" | "print_intrinsic" | "print" => {
            let text = node_text(n, src);
            for child in first_named_nodes(n, 6) {
                if user_driven_arg(child, src, dynamic_vars)
                    && (text.trim_start().starts_with("echo")
                        || text.trim_start().starts_with("print"))
                {
                    return Some((SinkKind::Xss, text.trim_end_matches(';').trim().to_string()));
                }
            }
            return None;
        }
        _ => {}
    }
    // A direct response write: `w.Write([]byte(userInput))`, `http.Redirect(w, r, dyn, 302)`.
    if matches!(
        n.kind(),
        "call_expression" | "call" | "function_call_expression"
    ) {
        let func = n.child_by_field_name("function")?;
        let callee = node_text(func, src).trim().to_string();
        let short = callee
            .to_ascii_lowercase()
            .rsplit(['.', ':', '>'])
            .next()
            .unwrap_or("")
            .to_string();
        let args: Vec<Node<'_>> = n
            .child_by_field_name("arguments")
            .map(|a| first_named_nodes(a, 4))
            .unwrap_or_default();
        match short.as_str() {
            "write" | "writestring" | "fprintf" | "fprint" | "html" | "send" => {
                // Response bodies only: the receiver must *be* the response/writer, so a log or
                // file `write` is not reported as output encoding. `fmt.Fprintf` is matched by its
                // first argument (the io.Writer) instead of a receiver.
                let root = node_text(func, src)
                    .trim()
                    .split(['.', '('])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let receiver_is_response = matches!(
                    root.as_str(),
                    "w" | "rw" | "res" | "resp" | "response" | "out" | "writer"
                ) || short == "fprintf"
                    || short == "fprint";
                if !receiver_is_response {
                    return None;
                }
                let idx = if short == "fprintf" || short == "fprint" {
                    // fmt.Fprintf(w, "…", v)
                    if args
                        .first()
                        .is_some_and(|a| node_text(*a, src).trim() != "w")
                    {
                        return None;
                    }
                    2
                } else {
                    0
                };
                if args
                    .get(idx)
                    .is_some_and(|a| user_driven_arg(*a, src, dynamic_vars))
                {
                    return Some((SinkKind::Xss, callee));
                }
            }
            "redirect"
                if callee.contains("http.")
                    || callee.contains("res.")
                    || callee.contains("response.") =>
            {
                if let Some(t) = target_url_arg(&short, &args)
                    && user_driven_arg(t, src, dynamic_vars)
                {
                    return Some((SinkKind::OpenRedirect, callee));
                }
            }
            "set"
                if (callee.contains("Header()") || callee.contains("header"))
                    && args
                        .get(1)
                        .is_some_and(|a| user_driven_arg(*a, src, dynamic_vars)) =>
            {
                return Some((SinkKind::HeaderInjection, callee));
            }
            _ => {}
        }
    }
    None
}

/// Assignment-shaped sinks: DOM/`innerHTML` writes, header-map writes, weak-RNG token definitions,
/// and non-atomic read-modify-write updates.
fn classify_assignment_sink(
    n: Node<'_>,
    src: &[u8],
    dynamic_vars: &BTreeSet<String>,
) -> Option<(SinkKind, String)> {
    let (Some(left), Some(right)) = (
        n.child_by_field_name("left"),
        n.child_by_field_name("right"),
    ) else {
        return None;
    };
    let target = node_text(left, src).trim().to_string();
    // Go wraps both sides in an `expression_list`; every other grammar puts the expression here.
    let rhs = if right.kind() == "expression_list" {
        right.named_child(0).unwrap_or(right)
    } else {
        right
    };
    let lowered = target.to_ascii_lowercase();

    // DOM XSS and raw-output assignment sinks.
    if matches!(
        lowered.as_str(),
        "innerhtml" | "outerhtml" | "innertext" | "document.write"
    ) || lowered.ends_with(".innerhtml")
        || lowered.ends_with(".outerhtml")
        || lowered.ends_with(".innertext")
        || lowered.ends_with(".srcdoc")
    {
        if user_driven_arg(rhs, src, dynamic_vars) {
            return Some((SinkKind::Xss, format!("{target} =")));
        }
        return None;
    }

    // Response header assigned through a mapping: `resp.headers["X-T"] = req.args[...]`.
    if lowered.contains("headers") && lowered.contains('[') {
        if user_driven_arg(rhs, src, dynamic_vars) {
            return Some((SinkKind::HeaderInjection, format!("{target} =")));
        }
        return None;
    }

    // A token/password/key/nonce/salt built from a weak RNG. The *name* is the evidence that the
    // value is a secret; without that the assignment could be anything.
    if names_secret_name(&lowered) && weak_rng_text(node_text(rhs, src)) {
        return Some((SinkKind::InsecureRandom, format!("{target} = rand")));
    }

    // Read-modify-write on an attribute/element with no lock: the *same* path appears on both sides
    // of an arithmetic update. `acc.balance = acc.balance - 10`, `counter["n"] = counter["n"] + 1`.
    if is_read_modify_write(&target, rhs, src) {
        return Some((
            SinkKind::ReadModifyWrite,
            format!("{target} = {target} +/-"),
        ));
    }
    None
}

/// Whether a name says "this value is a secret", which is what makes a weak RNG a vulnerability
/// rather than a harmless random number.
fn names_secret_name(lower: &str) -> bool {
    [
        "token",
        "secret",
        "password",
        "passwd",
        "apikey",
        "api_key",
        "nonce",
        "salt",
        "otp",
        "sessionid",
        "csrf",
        "key",
    ]
    .iter()
    .any(|k| lower.contains(k))
}

/// Whether an expression is built from a non-cryptographic generator. `secrets`, `crypto`,
/// `rand.Read`, `randomBytes` and `uuid` are deliberately absent: they are the fix, not the flaw.
fn weak_rng_text(raw: &str) -> bool {
    let l: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let weak_gen = l.contains("random.")
        || l.contains("math.random")
        || l.contains("mt_rand")
        || l.starts_with("randomize(")
        || l.starts_with("uniqid(")
        || (l.contains("rand.") && !l.contains("rand.read"))
        || l.starts_with("randint")
        || l.starts_with("rand64")
        || l.starts_with("rand.float")
        || l.starts_with("random.choice")
        || l.starts_with("random.random")
        || l.starts_with("rand(");
    weak_gen && !l.contains("crypto") && !l.contains("secrets.") && !l.contains("randombytes")
}

/// `x.bal = x.bal - 5` (or the `+=` form): the stored value is read to compute the value written
/// back, which is the TOCTOU shape. Go's `atomic.AddInt64` and SQL `UPDATE ... SET x = x + 1` are
/// excluded because they are atomic at the layer that matters; callers only reach here for
/// assignment nodes inside a function body.
fn is_read_modify_write(target: &str, rhs: Node<'_>, src: &[u8]) -> bool {
    if !target.contains('.') && !target.contains('[') {
        // A bare local cannot be a shared-state race; requiring a receiver keeps this honest.
        return false;
    }
    let right = node_text(rhs, src).trim().to_string();
    let op_plus = right.contains('+');
    let op_minus = right.contains('-');
    if !(op_plus || op_minus) {
        return false;
    }
    let left_of_expr = right.split(['+', '-']).next().unwrap_or("").trim();
    left_of_expr == target
}

/// The dynamic part of an f-string / template literal / concatenation, if any.
pub fn detect_missing_guards(endpoints: &[DiscoveredEndpoint], findings: &mut Vec<Finding>) {
    let protected: Vec<&DiscoveredEndpoint> = endpoints
        .iter()
        .filter(|e| !e.guards.is_empty() && !is_public_utility_route(&e.path))
        .collect();
    if protected.len() < 2 {
        return;
    }
    let sample_guards: Vec<String> = protected
        .iter()
        .take(3)
        .map(|e| format!("{} {} ({})", e.method, e.path, e.guards.join(",")))
        .collect();

    let mut seen = BTreeSet::new();
    for ep in endpoints {
        if !ep.guards.is_empty()
            || is_public_utility_route(&ep.path)
            || !is_sensitive_or_mutating_endpoint(ep)
        {
            continue;
        }
        if !seen.insert((ep.method.clone(), ep.path.clone())) {
            continue;
        }
        let mut f = Finding::new(
            "security.code_audit",
            "security.auth.missing_guard",
            Category::Security,
            Severity::High,
            format!(
                "Endpoint {} {} lacks authentication guard present on sibling routes",
                ep.method, ep.path
            ),
            format!("{}:{}", ep.file, ep.line),
        )
        .detail(format!(
            "Sibling endpoints enforce auth middleware ({}) while handler `{}` at {}:{} has none.",
            sample_guards.join("; "),
            ep.handler,
            ep.file,
            ep.line
        ))
        .remediation("Attach the service's authentication/authorization middleware or decorator before exposing this handler.")
        .fp_key(format!("missing_guard|{}|{}", ep.method, ep.path));
        f.finalize();
        findings.push(f);
    }
}
