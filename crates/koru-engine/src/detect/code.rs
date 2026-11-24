//! Server-side code injection: PHP, ASP and JSP code or webshells sent as
//! parameter values, and eval-style payloads for Python and Node.

use std::sync::LazyLock;

use super::util::{PhraseSet, find, has, hit, is_word};
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct CodeInjection;

/// PHP functions that run code or commands, or write files.
const PHP_EXEC: &[&str] = &[
    "system", "shell_exec", "passthru", "proc_open", "popen", "pcntl_exec", "phpinfo", "eval",
    "assert", "create_function", "call_user_func", "call_user_func_array", "file_put_contents",
    "exec", "fputs", "fwrite", "include", "require", "include_once", "require_once", "preg_replace",
    "array_map", "usort", "base64_decode", "gzinflate", "str_rot13", "move_uploaded_file",
];

static SUPERGLOBALS: LazyLock<PhraseSet> =
    LazyLock::new(|| PhraseSet::new(&["$_get", "$_post", "$_request", "$_cookie", "$_server", "$_files", "$_session", "$globals"]));

static OTHER_RUNTIMES: LazyLock<PhraseSet> = LazyLock::new(|| {
    PhraseSet::new(&[
        "__import__(", "require('child_process')", "require(\"child_process\")", "process.mainmodule",
        "global.process.mainmodule", "process.binding(", "os.system(", "os.popen(", "subprocess.popen(",
        "subprocess.check_output(", "subprocess.call(", "subprocess.run(", "runtime.getruntime().exec(",
        "kernel.exec", "io.popen(", "open3.", "child_process",
    ])
});

/// A call to one of `PHP_EXEC` that reads as code: not a method (`re.exec(`),
/// with an argument that is a string, a variable or another call.
fn php_call(lower: &[u8]) -> Option<&'static str> {
    for name in PHP_EXEC {
        let n = name.as_bytes();
        let mut from = 0;
        while let Some(i) = find(&lower[from..], n) {
            let at = from + i;
            from = at + 1;
            let before = at.checked_sub(1).map(|p| lower[p]);
            if before.is_some_and(|b| is_word(b) || b == b'.' || b == b'>' || b == b'$') {
                continue;
            }
            let rest = lower[at + n.len()..].trim_ascii_start();
            let Some(args) = rest.strip_prefix(b"(") else {
                // `include 'x';`, `require $_GET[f];`
                if matches!(*name, "include" | "require" | "include_once" | "require_once") && matches!(rest.first(), Some(b'$' | b'\'' | b'"')) && rest.contains(&b';') {
                    return Some(name);
                }
                continue;
            };
            let args = args.trim_ascii_start();
            let codey = match args.first() {
                Some(b')') => *name == "phpinfo",
                Some(b'$' | b'\'' | b'"' | b'`' | b'@') => true,
                Some(c) if c.is_ascii_alphabetic() => {
                    // A nested call: eval(base64_decode(…)), assert(system(…))
                    let end = args.iter().position(|b| !is_word(*b)).unwrap_or(args.len());
                    args.get(end) == Some(&b'(') && PHP_EXEC.contains(&std::str::from_utf8(&args[..end]).unwrap_or(""))
                }
                _ => false,
            };
            // Weak names need a strong argument to count on their own.
            let weak = matches!(*name, "exec" | "assert" | "fputs" | "fwrite" | "preg_replace" | "array_map" | "usort" | "base64_decode" | "gzinflate" | "str_rot13" | "include" | "require" | "include_once" | "require_once" | "move_uploaded_file");
            if codey && (!weak || matches!(args.first(), Some(b'$')) || SUPERGLOBALS.any(args)) {
                return Some(name);
            }
        }
    }
    None
}

/// Calls that hide the function name: `(system)('id')`, `$f[0]('id')`,
/// `@$x("id")`, `system(whoami)`.
fn php_indirect_call(lower: &[u8]) -> Option<&'static str> {
    for (i, &b) in lower.iter().enumerate() {
        match b {
            b'(' => {
                // (name)(…  or  (['name'])[0](…
                let inner = &lower[i + 1..];
                let Some(close) = inner.iter().take(40).position(|&c| c == b')') else { continue };
                let name: Vec<u8> = inner[..close].iter().copied().filter(|c| !matches!(c, b'\'' | b'"' | b'[' | b']' | b' ')).collect();
                let after = &inner[close + 1..];
                let after = if after.starts_with(b"[") { after.iter().position(|&c| c == b']').map_or(after, |p| &after[p + 1..]) } else { after };
                if after.starts_with(b"(") && PHP_EXEC.iter().any(|n| n.as_bytes() == name) {
                    return Some("PHP function called through a parenthesised name");
                }
            }
            b'$' if lower.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') => {
                let mut j = i + 1;
                while lower.get(j).is_some_and(|c| is_word(*c)) {
                    j += 1;
                }
                let mut indexed = false;
                while lower.get(j) == Some(&b'[') {
                    let Some(p) = lower[j..].iter().take(40).position(|&c| c == b']') else { break };
                    j += p + 1;
                    indexed = true;
                }
                let silenced = i > 0 && lower[i - 1] == b'@';
                let arg = lower.get(j + 1).copied();
                if lower.get(j) == Some(&b'(') && (indexed || silenced) && arg.is_some_and(|c| matches!(c, b'\'' | b'"' | b'$' | b')') || c.is_ascii_digit()) {
                    return Some("PHP variable called as a function");
                }
            }
            _ => {}
        }
    }
    // system(whoami): an unquoted command name as the only argument.
    for name in ["system", "passthru", "shell_exec", "exec", "popen"] {
        if let Some(i) = super::util::find_call(lower, name) {
            let args = lower[i + name.len()..].trim_ascii_start();
            let args = args.strip_prefix(b"(").unwrap_or(args);
            if let Some(close) = args.iter().take(40).position(|&c| c == b')')
                && super::cmdi::is_command(args[..close].split(|c| *c == b' ').next().unwrap_or_default())
            {
                return Some("PHP command execution with a bare command");
            }
        }
    }
    None
}

impl ValueDetector for CodeInjection {
    fn name(&self) -> &'static str {
        "code"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind.is_parameter() || kind.is_name() || matches!(kind, Kind::Path | Kind::Header)
    }

    fn detect(&self, bytes: &[u8], kind: Kind) -> Option<Hit> {
        let cat = Category::CodeInjection;
        // A parameter that names a PHP callable, or a path that routes to
        // one (ThinkPHP `\think\app/invokefunction`).
        let t = bytes.trim_ascii().to_ascii_lowercase();
        if kind.is_parameter() && matches!(&t[..], b"call_user_func" | b"call_user_func_array" | b"shell_exec" | b"passthru" | b"phpinfo" | b"proc_open" | b"create_function") {
            return hit(cat, Severity::High, "value is the name of a PHP execution function");
        }
        // These two are also ordinary words: a theme of "system", a chat
        // message whose role is "system". In a query string or a form, where
        // PHP callbacks are passed, worth a little: enough to tip a request
        // that has something else wrong with it. In a JSON or XML document
        // they are words, and say nothing.
        if matches!(kind, Kind::QueryValue | Kind::FormValue | Kind::MultipartValue | Kind::PathSegment | Kind::CookieValue | Kind::RefererQuery) && matches!(&t[..], b"assert" | b"system") {
            return hit(cat, Severity::Low, "value is a word that is also a PHP execution function");
        }
        if has(&t, "invokefunction") || has(&t, "\\think\\") {
            return hit(cat, Severity::High, "framework route that invokes an arbitrary function");
        }
        // Prototype pollution: a key that reaches Object.prototype.
        if has(&t, "__proto__") || has(&t, "constructor") && has(&t, "prototype") {
            let key = kind.is_name()
                && (has(&t, "__proto__") || has(&t, "constructor.prototype") || has(&t, "constructor[prototype]") || has(&t, "constructor][prototype]"));
            let in_value = has(&t, "\"__proto__\"") || has(&t, "__proto__[") || has(&t, "__proto__.") || has(&t, "[__proto__]") || has(&t, "constructor[prototype]") || has(&t, "constructor.prototype.");
            if key || (in_value && t.len() <= 2048 && kind != Kind::Header) {
                return hit(cat, Severity::Critical, "prototype pollution key");
            }
        }
        if has(&t, "_$$nd_func$$_") {
            return hit(Category::Deserialization, Severity::Critical, "node-serialize function marker");
        }
        if bytes.len() < 6 || !bytes.iter().any(|b| matches!(b, b'(' | b'<' | b'$')) {
            return None;
        }
        // `${@print(md5(1))}`: PHP evaluates the call inside a complex variable.
        if let Some(i) = find(&t, b"${@").or_else(|| find(&t, b"{${")) {
            let body = &t[i..t.len().min(i + 200)];
            if body.contains(&b'(') && body.contains(&b')') {
                return hit(cat, Severity::Critical, "PHP complex-variable expression calling a function");
            }
        }
        // Classic ASP / VBScript webshell text, however the keywords are split.
        let dense: Vec<u8> = t.iter().copied().filter(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'&')).collect();
        if (has(&t, "on error resume next") || has(&dense, "server.scripttimeout")) && (has(&dense, "execute(") || has(&dense, "eval(") || has(&dense, "createobject(")) {
            return hit(cat, Severity::Critical, "VBScript code that evaluates or creates objects");
        }
        // Server-side includes.
        if let Some(i) = find(&t, b"<!--#") {
            let directive = &t[i + 5..];
            if [&b"exec"[..], b"include", b"echo", b"printenv", b"config", b"set", b"flastmod", b"fsize"].iter().any(|d| directive.trim_ascii_start().starts_with(d)) {
                return hit(cat, Severity::Critical, "server-side include directive");
            }
        }
        let lower = bytes[..bytes.len().min(32 * 1024)].to_ascii_lowercase();
        let trimmed = lower.trim_ascii();
        // A long value is a document (a tutorial, a pasted file); a short
        // one that is code was written to be run.
        let short = bytes.len() <= 600;
        let superglobal = SUPERGLOBALS.any(&lower);

        let php_tag = find(&lower, b"<?php").or_else(|| find(&lower, b"<?=")).or_else(|| find(&lower, b"<? "));
        if let Some(i) = php_tag {
            let body = &lower[i..];
            let call = php_call(body);
            if trimmed.starts_with(b"<?") && short || (call.is_some() && superglobal) || (short && (call.is_some() || superglobal || body.contains(&b'`'))) {
                return hit(cat, Severity::Critical, "PHP code in a request value");
            }
            if kind != Kind::Header && call.is_some() {
                return hit(cat, Severity::High, "PHP code with an execution function");
            }
        }
        if let Some(i) = find(&lower, b"<%") {
            let body = &lower[i..lower.len().min(i + 400)];
            let runs = ["eval", "execute", "request(", "request.", "runtime", "createobject", "response.write", "processbuilder"].iter().filter(|k| has(body, k)).count();
            if runs >= 2 || (runs == 1 && short && has(body, "%>")) {
                return hit(cat, Severity::Critical, "ASP/JSP code block in a request value");
            }
        }
        if kind == Kind::Header {
            return None;
        }
        if let Some(name) = php_call(&lower) {
            if short || superglobal {
                return hit(cat, Severity::Critical, format!("call to the PHP function {name}()"));
            }
            return hit(cat, Severity::Medium, format!("PHP function {name}() in a long value"));
        }
        if superglobal && short && (lower.contains(&b'(') || lower.contains(&b'`')) {
            return hit(cat, Severity::Critical, "PHP request variable used in code");
        }
        if short && let Some(what) = php_indirect_call(&lower) {
            return hit(cat, Severity::Critical, what);
        }
        // `$_SERVER['x'];`: a superglobal being indexed.
        if short && let Some((at, name)) = SUPERGLOBALS.first_at(&lower) {
            if lower.get(at + name.len()) == Some(&b'[') {
                return hit(cat, Severity::Critical, "PHP request variable indexed in a value");
            }
            if kind.is_name() && at == 0 {
                return hit(cat, Severity::High, "parameter named after a PHP superglobal");
            }
        }
        if let Some(found) = OTHER_RUNTIMES.first(&lower) {
            let sev = if short { Severity::Critical } else { Severity::High };
            return hit(cat, sev, format!("code that starts a process ({found})"));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(v: &str) -> u32 {
        CodeInjection.detect(v.as_bytes(), Kind::QueryValue).map_or(0, |h| h.severity.score())
    }

    #[test]
    fn words_that_are_also_functions() {
        let at = |v: &str, kind| CodeInjection.detect(v.as_bytes(), kind).map_or(0, |h| h.severity.score());
        // Where PHP callbacks are passed: worth a little.
        assert_eq!(at("system", Kind::QueryValue), 2);
        assert_eq!(at("assert", Kind::FormValue), 2);
        // In a document: a theme, a chat role.
        assert_eq!(at("system", Kind::JsonValue), 0);
        assert_eq!(at("assert", Kind::XmlText), 0);
        // The unmistakable ones, anywhere.
        assert_eq!(at("shell_exec", Kind::JsonValue), 4);
        assert_eq!(at("system('id')", Kind::JsonValue), 5);
    }

    #[test]
    fn attacks() {
        for v in [
            "<?php @eval($_POST['x']);?>",
            "<!--#exec cmd=\"ls\" -->",
            "<!--#include virtual=\"/etc/passwd\" -->",
            "<?php $_POST[cmd];",
            "<?php system($_GET[cmd]);",
            "<?=`$_GET[0]`?>",
            "<%eval request(\"sb\")%>",
            "<%execute(request(\"cmd\"))%>",
            "<% Runtime.getRuntime().exec(request.getParameter(\"c\")); %>",
            "[0:system('touch /tmp/success')]",
            "phpinfo()",
            ";phpinfo();",
            "eval($_REQUEST[1])",
            "assert($_POST[x])",
            "${@eval($_POST[1])}",
            "eval(base64_decode('cGhwaW5mbygpOw=='))",
            "passthru(\"id\");",
            "include $_GET['f'];",
            "__import__('os').system('id')",
            "require('child_process').exec('id')",
            "process.mainModule.require('fs')",
        ] {
            assert_eq!(score(v), 5, "{v}");
        }
    }

    #[test]
    fn benign() {
        for v in [
            "var m = re.exec(str); if (m) { console.log(m[1]); }",
            "the system (version 2) is down",
            "assert(x > 0)",
            "eval(1+1)",
            "exec('ls')",
            "price < 5% and <? unknown",
            "50% <% off today %>",
            "call the function system() carefully",
            "$_ is a variable",
            "how do I use include in C?",
            "window.eval(code)",
            "obj->system('x')",
            "phpinfo is a function",
        ] {
            assert!(score(v) < 5, "{v} scored {}", score(v));
        }
    }
}
