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
        if kind.is_parameter() && matches!(&t[..], b"call_user_func" | b"call_user_func_array" | b"shell_exec" | b"passthru" | b"phpinfo" | b"proc_open" | b"create_function" | b"assert" | b"system") {
            return hit(cat, Severity::High, "value is the name of a PHP execution function");
        }
        if has(&t, "invokefunction") || has(&t, "\\think\\") {
            return hit(cat, Severity::High, "framework route that invokes an arbitrary function");
        }
        if bytes.len() < 6 || !bytes.iter().any(|b| matches!(b, b'(' | b'<' | b'$')) {
            return None;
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
