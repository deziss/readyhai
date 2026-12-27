//! One test per `SinkKind`, each on a real source snippet in a language whose grammar the build
//! actually compiled. The rule these tests enforce is the repo's doctrine: a kind may not exist in
//! the taxonomy unless a matcher fires on real code (see `SinkKind` docs).
//!
//! A test asserts on the *rule id* appearing in `inv.findings`, which is exactly what a user sees,
//! so a matcher that silently stops matching fails here rather than shrinking coverage unnoticed.

use std::collections::BTreeSet;

use super::types::SinkKind;

// The snippet-on-disk harness. Every fixture-writing test in this file is gated on one of these
// four grammar features (`grammar-typescript` has no fixture here), so with `--no-default-features`
// the helpers compiled unreferenced — and the CI job whose purpose is keeping the slim build
// warning-free (`.github/workflows/ci.yml`, "Run clippy (no default features)": "a
// `--no-default-features` build must stay warning-free too, or the slim build rots silently") failed
// on *the guard itself*, four `function is never used` errors, ever since the B2 taxonomy work
// added them. Gating the harness on exactly the features that use it is the same rule the tests
// already follow. The two grammar-independent registry tests below stay ungated on purpose, because
// CI runs the test suite with the grammars compiled out too.
#[cfg(any(
    feature = "grammar-python",
    feature = "grammar-javascript",
    feature = "grammar-go",
    feature = "grammar-php"
))]
mod harness {
    use crate::code_audit::{audit_tree, types::SinkKind};
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    pub(super) fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rh-sinkkinds-{tag}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub(super) fn write(dir: &Path, rel: &str, body: &str) {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, body).unwrap();
    }

    /// Rule ids present in the findings, as a set for exact membership assertions.
    pub(super) fn rules(dir: &Path) -> BTreeSet<String> {
        let inv = audit_tree(dir);
        inv.findings.iter().map(|f| f.rule.clone()).collect()
    }

    /// Asserts the kind fired *and* that nothing was silently un-parsed (a skipped grammar would make
    /// a "no sinks" result meaningless, which the repo treats as a false negative).
    pub(super) fn assert_fires(dir: &Path, kind: SinkKind) {
        let inv = audit_tree(dir);
        assert!(
            inv.grammar_skipped.is_empty(),
            "grammar was compiled out for {kind:?}: {:?}",
            inv.grammar_skipped
        );
        let present: BTreeSet<&str> = inv.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(
            present.contains(kind.rule_id()),
            "expected {} in findings, got {present:?}",
            kind.rule_id()
        );
        // And the finding must carry a file:linkage so white-box -> dynamic linkage can use it.
        let f = inv
            .findings
            .iter()
            .find(|f| f.rule == kind.rule_id())
            .unwrap();
        assert!(
            f.location.contains(':') && f.location != ":",
            "{} Finding must locate file:line, got {:?}",
            kind.rule_id(),
            f.location
        );
    }
}

// The gated tests below call these by bare name, exactly as before.
#[cfg(any(
    feature = "grammar-python",
    feature = "grammar-javascript",
    feature = "grammar-go",
    feature = "grammar-php"
))]
use harness::{assert_fires, rules, temp_dir, write};

// ---------------------------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "grammar-python")]
#[test]
fn python_matches_preexisting_kinds() {
    let dir = temp_dir("py-base");
    write(
        &dir,
        "app.py",
        r#"import os, requests, sqlite3, jinja2
from flask import request, render_template_string

@app.route("/a")
def a():
    conn = sqlite3.connect("x.db")
    return conn.execute("SELECT * FROM u WHERE n = '%s'" % request.args["n"])

@app.route("/b")
def b():
    return os.system("ping -c1 " + request.args["host"])

@app.route("/c")
def c():
    return requests.get(request.args["url"]).text

@app.route("/d")
def d():
    return open("/srv/" + request.args["f"]).read()

@app.route("/e")
def e():
    return render_template_string(request.args["tpl"])
"#,
    );
    for k in [
        SinkKind::SqlInjection,
        SinkKind::CommandExec,
        SinkKind::Ssrf,
        SinkKind::PathTraversal,
        SinkKind::ServerSideTemplate,
    ] {
        assert_fires(&dir, k);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-python")]
#[test]
fn python_xss_from_echo_style_output_sink() {
    let dir = temp_dir("py-xss");
    write(
        &dir,
        "app.py",
        r#"from flask import request

@app.route("/greet")
def greet(resp):
    body = "Hello " + request.args["name"]
    resp.write(body)
    return resp
"#,
    );
    assert_fires(&dir, SinkKind::Xss);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-python")]
#[test]
fn python_open_redirect_and_header_injection() {
    let dir = temp_dir("py-redir");
    write(
        &dir,
        "app.py",
        r#"from flask import request, redirect

@app.route("/go")
def go():
    nxt = request.args["next"]
    return redirect(nxt)
"#,
    );
    assert_fires(&dir, SinkKind::OpenRedirect);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("py-header");
    write(
        &dir,
        "app.py",
        r#"@app.route("/who")
def who(resp):
    resp.headers["X-User-Agent"] = request.headers["User-Agent"]
    return resp
"#,
    );
    assert_fires(&dir, SinkKind::HeaderInjection);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-python")]
#[test]
fn python_ldap_and_xpath_injection() {
    let dir = temp_dir("py-ldap");
    write(
        &dir,
        "app.py",
        r#"import ldap

@app.route("/lookup")
def lookup(conn):
    name = request.args["uid"]
    return conn.search_s(
        "dc=corp,dc=example",
        ldap.SCOPE_SUBTREE,
        f"(uid={name})",
        ["cn"],
    )
"#,
    );
    assert_fires(&dir, SinkKind::LdapInjection);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("py-xpath");
    write(
        &dir,
        "app.py",
        r#"from lxml import etree

@app.route("/u")
def u(tree):
    who = request.args["name"]
    return tree.xpath(f"//user[name='{who}']/email/text()")
"#,
    );
    assert_fires(&dir, SinkKind::XPathInjection);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-python")]
#[test]
fn python_unsafe_deserialisation_and_code_evaluation() {
    let dir = temp_dir("py-deser");
    write(
        &dir,
        "app.py",
        r#"import pickle, yaml

@app.post("/restore")
def restore():
    blob = request.get_data()
    return pickle.loads(blob)

@app.post("/conf")
def conf():
    return yaml.load(request.get_data())
"#,
    );
    assert_fires(&dir, SinkKind::UnsafeDeserialization);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("py-eval");
    write(
        &dir,
        "app.py",
        r#"@app.post("/calc")
def calc():
    expr = request.json["expr"]
    return eval(expr)
"#,
    );
    assert_fires(&dir, SinkKind::CodeEvaluation);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-python")]
#[test]
fn python_weak_rng_for_token_and_log_injection() {
    let dir = temp_dir("py-rng");
    write(
        &dir,
        "app.py",
        r#"import random, string

@app.get("/signup")
def signup():
    token = "".join(random.choice(string.ascii_letters) for _ in range(32))
    return {"token": token}
"#,
    );
    assert_fires(&dir, SinkKind::InsecureRandom);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("py-log");
    write(
        &dir,
        "app.py",
        r#"import logging

logger = logging.getLogger(__name__)

@app.post("/login")
def login():
    user = request.json["username"]
    logger.info(f"failed login for {user}")
    return {"ok": False}
"#,
    );
    assert_fires(&dir, SinkKind::LogInjection);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-python")]
#[test]
fn python_mass_assignment_and_read_modify_write() {
    let dir = temp_dir("py-mass");
    write(
        &dir,
        "app.py",
        r#"@app.patch("/me")
def patch_me(user):
    user.update(**request.json)
    return user
"#,
    );
    // `user.update(**request.json)`: body-object-into-model-update.
    let rs = rules(&dir);
    assert!(
        rs.contains(SinkKind::MassAssignment.rule_id()),
        "expected mass assignment, got {rs:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("py-rmw");
    write(
        &dir,
        "app.py",
        r#"@app.post("/withdraw")
def withdraw(account, amount):
    account.balance = account.balance - amount
    account.save()
"#,
    );
    assert_fires(&dir, SinkKind::ReadModifyWrite);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-python")]
#[test]
fn python_xxe_from_parser_configuration() {
    let dir = temp_dir("py-xxe");
    write(
        &dir,
        "app.py",
        r#"from lxml import etree

@app.post("/import")
def import_doc():
    parser = etree.XMLParser(resolve_entities=True, load_dtd=True)
    return etree.fromstring(request.get_data(), parser)
"#,
    );
    assert_fires(&dir, SinkKind::Xxe);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// JavaScript / TypeScript
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "grammar-javascript")]
#[test]
fn js_dom_xss_and_response_send() {
    let dir = temp_dir("js-xss");
    write(
        &dir,
        "routes/x.js",
        r#"const express = require("express");
const app = express();

app.get("/search", (req, res) => {
  res.send("<h1>Results for " + req.query.q + "</h1>");
});

app.get("/preview", function (req, res) {
  document.getElementById("out").innerHTML = req.query.frags;
  res.end();
});
"#,
    );
    assert_fires(&dir, SinkKind::Xss);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-javascript")]
#[test]
fn js_open_redirect_and_header_injection() {
    let dir = temp_dir("js-redir");
    write(
        &dir,
        "routes/r.js",
        r#"app.get("/go", (req, res) => {
  res.redirect(302, req.query.next);
});
"#,
    );
    assert_fires(&dir, SinkKind::OpenRedirect);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("js-header");
    write(
        &dir,
        "routes/h.js",
        r#"app.get("/echo", (req, res) => {
  res.setHeader("X-Custom", req.query.v);
  res.end();
});
"#,
    );
    assert_fires(&dir, SinkKind::HeaderInjection);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-javascript")]
#[test]
fn js_nosql_and_code_evaluation() {
    let dir = temp_dir("js-nosql");
    write(
        &dir,
        "routes/q.js",
        r#"app.get("/u", async (req, res) => {
  const docs = await db.collection("users").find(req.body).toArray();
  res.json(docs);
});
"#,
    );
    assert_fires(&dir, SinkKind::NoSqlInjection);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("js-where");
    write(
        &dir,
        "routes/w.js",
        r#"app.get("/s", async (req, res) => {
  const rows = await db.collection("items").find({ $where: req.query.expr }).toArray();
  res.json(rows);
});
"#,
    );
    assert_fires(&dir, SinkKind::NoSqlInjection);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("js-func");
    write(
        &dir,
        "routes/c.js",
        r#"app.post("/calc", (req, res) => {
  const fn = new Function("return " + req.body.expr);
  res.json({ out: fn() });
});
"#,
    );
    assert_fires(&dir, SinkKind::CodeEvaluation);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-javascript")]
#[test]
fn js_jwt_alg_none_and_cors_wildcard_with_credentials() {
    let dir = temp_dir("js-jwt");
    write(
        &dir,
        "auth/v.js",
        r#"const jwt = require("jsonwebtoken");

function verify(tok) {
  return jwt.verify(tok, SECRET, { algorithms: ["none"] });
}
"#,
    );
    assert_fires(&dir, SinkKind::JwtAlgNone);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("js-cors");
    write(
        &dir,
        "app.js",
        r#"const cors = require("cors");
app.use(cors({ origin: "*", credentials: true }));
"#,
    );
    assert_fires(&dir, SinkKind::CorsWildcardCredentials);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-javascript")]
#[test]
fn js_mass_assignment_weak_rng_log_and_race() {
    let dir = temp_dir("js-mass");
    write(
        &dir,
        "routes/m.js",
        r#"app.patch("/profile", async (req, res) => {
  const u = await User.findByIdAndUpdate(req.user.id, req.body, { new: true });
  res.json(u);
});
"#,
    );
    assert_fires(&dir, SinkKind::MassAssignment);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("js-rng");
    write(
        &dir,
        "auth/t.js",
        r#"function newToken() {
  const reset_token = Math.random().toString(36).slice(2);
  return reset_token;
}
"#,
    );
    assert_fires(&dir, SinkKind::InsecureRandom);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("js-log");
    write(
        &dir,
        "routes/l.js",
        r#"app.post("/login", (req, res) => {
  console.log("failed login " + req.body.username);
  res.sendStatus(401);
});
"#,
    );
    assert_fires(&dir, SinkKind::LogInjection);
    let _ = std::fs::remove_dir_all(&dir);

    let dir = temp_dir("js-rmw");
    write(
        &dir,
        "routes/b.js",
        r#"app.post("/debit", (req, res) => {
  account.balance = account.balance - req.body.amount;
  res.json(account);
});
"#,
    );
    assert_fires(&dir, SinkKind::ReadModifyWrite);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// Go
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "grammar-go")]
#[test]
fn go_preexisting_kinds_and_xss_open_redirect_header() {
    let dir = temp_dir("go-base");
    write(
        &dir,
        "main.go",
        r#"package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

func search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	db.QueryRow("SELECT * FROM u WHERE n = '" + q + "'")
}

func ping(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	out, _ := exec.Command("sh", "-c", cmd).Output()
	w.Write(out)
}

func preview(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fmt.Fprintf(w, "hello %s", name)
	w.Write([]byte(name))
}

func go2(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	http.Redirect(w, r, next, http.StatusFound)
}

func tag(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Tag", r.URL.Query().Get("tag"))
}

func main() {}
"#,
    );
    for k in [
        SinkKind::SqlInjection,
        SinkKind::CommandExec,
        SinkKind::Xss,
        SinkKind::OpenRedirect,
        SinkKind::HeaderInjection,
    ] {
        assert_fires(&dir, k);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-go")]
#[test]
fn go_gob_deserialisation_weak_random_and_race() {
    let dir = temp_dir("go-deser");
    write(
        &dir,
        "svc/dec.go",
        r#"package svc

import (
	"encoding/gob"
	"math/rand"
)

type Payload struct{ N int }

func Decode(blob []byte) Payload {
	var p Payload
	dec := gob.NewDecoder(bufReader(blob))
	dec.Decode(&p)
	return p
}

func MakeNonce() int64 {
	nonce := rand.Int63()
	return nonce
}

func Withdraw(acc *Account, amt int) {
	acc.Balance = acc.Balance - amt
}
"#,
    );
    // gob.Decode into a struct from untrusted bytes, a nonce from math/rand, and a read-modify-
    // write balance update.
    let rs = rules(&dir);
    for k in [
        SinkKind::UnsafeDeserialization,
        SinkKind::InsecureRandom,
        SinkKind::ReadModifyWrite,
    ] {
        assert!(
            rs.contains(k.rule_id()),
            "missing {} in {rs:?}",
            k.rule_id()
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// PHP
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "grammar-php")]
#[test]
fn php_echo_xss_header_redirect_and_deserialisation() {
    let dir = temp_dir("php-xss");
    write(
        &dir,
        "index.php",
        r#"<?php
$name = $_GET['name'];
echo "<h1>Hello " . $name . "</h1>";

header('Location: ' . $_GET['next']);

$blob = unserialize($_COOKIE['prefs']);

$acc['bal'] = $acc['bal'] - 5;
"#,
    );
    for k in [
        SinkKind::Xss,
        SinkKind::OpenRedirect,
        SinkKind::UnsafeDeserialization,
        SinkKind::ReadModifyWrite,
    ] {
        assert_fires(&dir, k);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "grammar-php")]
#[test]
fn php_xxe_from_libxml_noent() {
    let dir = temp_dir("php-xxe");
    write(
        &dir,
        "import.php",
        r#"<?php
$d = new DOMDocument();
$d->loadXML($_GET['xml'], LIBXML_NOENT);
"#,
    );
    assert_fires(&dir, SinkKind::Xxe);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// Cross-cutting invariants
// ---------------------------------------------------------------------------------------------

/// Every kind must be reachable from *some* matcher family, and every kind's `rule_id` must be
/// unique and follow the repo's `security.<family>.<name>` convention. This is the registry check
/// for the taxonomy: adding a variant without a rule id, or with a duplicate, fails here.
#[test]
fn taxonomy_is_unique_and_rule_ids_follow_convention() {
    let mut seen = BTreeSet::new();
    for k in SinkKind::ALL {
        assert!(
            seen.insert(k.rule_id()),
            "duplicate rule id {}",
            k.rule_id()
        );
        let id = k.rule_id();
        let parts: Vec<&str> = id.split('.').collect();
        assert_eq!(
            parts.len(),
            3,
            "rule id {id} must be security.<family>.<name>"
        );
        assert_eq!(parts[0], "security");
        assert!(["taint", "config", "pattern"].contains(&parts[1]), "{id}");
        assert!(!k.label().is_empty());
        assert!(!k.technique_hint().is_empty());
        // A kind either drives a probe, or must explain why it cannot.
        if !k.has_dynamic_probe() {
            assert!(
                !k.static_only_reason().is_empty(),
                "{k:?} is static-only but states no reason"
            );
        } else {
            assert!(k.static_only_reason().is_empty(), "{k:?} has both");
        }
    }
    assert_eq!(SinkKind::ALL.len(), 20);
}

/// The static/dynamic split the white-box planner relies on: exactly these 15 kinds have probes.
#[test]
fn probe_split_is_the_documented_one() {
    let probing: Vec<&str> = SinkKind::ALL
        .iter()
        .filter(|k| k.has_dynamic_probe())
        .map(|k| k.technique_hint())
        .collect();
    assert_eq!(
        probing,
        vec![
            "sqli",
            "cmdi",
            "ssrf",
            "traversal",
            "ssti",
            "xss",
            "redirect",
            "ldap",
            "xpath",
            "nosql",
            "code",
            "jwt",
            "cors",
            "mass_assign",
            "race"
        ]
    );
    let static_only: Vec<&str> = SinkKind::ALL
        .iter()
        .filter(|k| !k.has_dynamic_probe())
        .map(|k| k.technique_hint())
        .collect();
    assert_eq!(static_only, vec!["header", "xxe", "deser", "random", "log"]);
}

/// Clean code must stay clean: a fixed-up version of every new sink shape produces no findings for
/// the new rule ids. Without this, the matchers would be "always on" and the negatives worthless.
#[cfg(all(
    feature = "grammar-python",
    feature = "grammar-javascript",
    feature = "grammar-go"
))]
#[test]
fn parameterised_and_escaped_code_produces_no_new_sink_findings() {
    let dir = temp_dir("clean");
    write(
        &dir,
        "app.py",
        r#"import sqlite3, html, logging, secrets

logger = logging.getLogger(__name__)

@app.route("/safe")
def safe(conn, resp):
    rows = conn.execute("SELECT * FROM u WHERE n = ?", (request.args["n"],)).fetchall()
    resp.headers["X-Static"] = "v1"
    logger.info("failed login for user id %d", uid)
    return html.escape(request.args["n"])

@app.route("/safe2")
def safe2():
    token = secrets.token_urlsafe(32)
    return redirect("/home")
"#,
    );
    write(
        &dir,
        "routes/safe.js",
        r#"app.get("/safe", (req, res) => {
  res.setHeader("X-Req-Id", requestId());
  res.send(htmlEscape(req.query.q));
});
app.use(cors({ origin: "https://app.corp.example", credentials: true }));
"#,
    );
    let found = rules(&dir);
    let new_rules: Vec<&str> = SinkKind::ALL
        .iter()
        .map(|k| k.rule_id())
        .filter(|r| !r.starts_with("security.taint.sql_injection"))
        .filter(|r| found.contains(*r))
        .collect();
    assert!(
        new_rules.is_empty(),
        "hardened snippets still matched: {new_rules:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
