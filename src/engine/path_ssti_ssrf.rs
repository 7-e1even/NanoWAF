use crate::config::L1WebConfig;
use crate::normalize::truncate;
use crate::types::{Finding, Layer, Severity};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

const LFI_WRAPPERS: &[&str] = &[
    "php://filter",
    "php://input",
    "expect://",
    "phar://",
    "zip://",
    "jar:http://",
    "jar:https://",
    "jar:file://",
    "netdoc://",
    "file:///etc/",
    "file:///proc/",
    "file:///c:/",
];

const SENSITIVE_TARGETS: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/hosts",
    "/proc/self/environ",
    "/proc/self/cmdline",
    "/proc/version",
    "windows/win.ini",
    "windows/system32/drivers/etc/hosts",
    "/c$/users/",
    "/c$/windows/",
    "/d$/",
    "/admin$/",
    "ntuser.dat",
    "boot.ini",
    ".ssh/id_rsa",
    ".ssh/authorized_keys",
    ".aws/credentials",
    ".git/config",
    ".git/head",
    "/.git/",
    "web.config",
    "web-inf/web.xml",
    "web-inf/classes",
    "meta-inf/context.xml",
];

fn path_lfi_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        let mut pats: Vec<&str> = Vec::with_capacity(LFI_WRAPPERS.len() + SENSITIVE_TARGETS.len());
        pats.extend_from_slice(LFI_WRAPPERS);
        pats.extend_from_slice(SENSITIVE_TARGETS);
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(pats)
            .expect("path LFI AhoCorasick valid")
    })
}

const SSRF_SCHEMES: &[&str] = &[
    "gopher://",
    "dict://",
    "ldap://",
    "ldaps://",
    "tftp://",
    "netdoc://",
];

fn ssrf_schemes_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(SSRF_SCHEMES)
            .expect("SSRF schemes AhoCorasick valid")
    })
}

/// Fast single-pass prefilter for `inspect_xxe_and_deser` covering ALL XXE/SSI/Deser/NoSQL/LDAP/PHP-object triggers.
fn xxe_deser_prefilter_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build([
                "<!doctype",
                "<!entity",
                "<xi:include",
                "2001/xinclude",
                "schemalocation=",
                "xs:include",
                "xsd:include",
                "xs:import",
                "xsd:import",
                "xsl:include",
                "xsl:import",
                "<!--#",
                "@type",
                "ro0ab",
                "aced0005",
                "aaeaaad",
                "$type",
                "typenamehandling",
                "objectdataprovider",
                "soap-env",
                "python/object",
                "<java.util.priorityqueue",
                "<dynamic-proxy>",
                "<javax.imageio",
                "<org.codehaus.groovy",
                "serialization=",
                "__nosql_op__:",
                "[$",
                "$where",
                "$or:",
                "$or\":",
                "$ne:",
                "$regex:",
                "db.",
                "new date()",
                "*)(",
                "*(|",
                ")(|",
                ")(&",
                ")(!",
                "(&(",
                "!(cn=",
                "!(uid=",
                ":2.5.13.",
                "o:",
            ])
            .expect("XXE/Deser prefilter AhoCorasick valid")
    })
}

fn is_clean_script_snippet(s: &str) -> bool {
    if s.is_empty() || s.len() > 4096 || s.contains('\u{FFFD}') {
        return false;
    }
    let mut non_ascii = 0usize;
    let mut total = 0usize;
    for ch in s.chars() {
        total += 1;
        let cp = ch as u32;
        if cp < 0x09 || (cp > 0x0D && cp < 0x20) || cp == 0x7F {
            return false;
        }
        if !ch.is_ascii() {
            non_ascii += 1;
        }
    }
    non_ascii * 5 <= total
}

/// Path Traversal, LFI, and sensitive file disclosure detector.
pub fn inspect_path_traversal(location: &str, input: &str) -> Option<Finding> {
    if input.len() < 3 {
        return None;
    }

    // URI CRLF splitting (`%0d`/`%0a` decoded inside uri.path)
    if location == "uri.path" && (input.contains('\r') || input.contains('\n')) {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "crlf_injection".into(),
            rule_id: "L1-URI-CRLF".into(),
            severity: Severity::High,
            score: 85,
            location: location.into(),
            matched_sample: truncate(input, 100),
            explanation: "CRLF control character injected into URI path".into(),
            token_trace: Some("uri_crlf".into()),
        });
    }

    let has_backslash = input.as_bytes().contains(&b'\\');
    let norm_slash: Cow<'_, str> = if has_backslash {
        Cow::Owned(input.replace('\\', "/"))
    } else {
        Cow::Borrowed(input)
    };
    let s = norm_slash.as_ref();

    if let Some(m) = path_lfi_ac().find(s) {
        let idx = m.pattern().as_usize();
        if idx < LFI_WRAPPERS.len() {
            let proto = LFI_WRAPPERS[idx];
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "lfi".into(),
                rule_id: "L1-LFI-WRAPPER".into(),
                severity: Severity::Critical,
                score: 90,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation: format!("Dangerous file/stream wrapper `{proto}` detected"),
                token_trace: Some(format!("wrapper={proto}")),
            });
        } else {
            let target = SENSITIVE_TARGETS[idx - LFI_WRAPPERS.len()];
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "path_traversal".into(),
                rule_id: "L1-PATH-SENSITIVE".into(),
                severity: Severity::Critical,
                score: 90,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation: format!("Sensitive system/credential file target `{target}` detected"),
                token_trace: Some(format!("target={target}")),
            });
        }
    }

    // Tomcat / F5 BIG-IP / Proxy path-parameter traversal bypass (`/..;/`)
    if s.contains("..;/") || s.contains("/..;") {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "path_traversal".into(),
            rule_id: "L1-PATH-SEMICOLON-BYPASS".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "Path parameter traversal bypass (`..;/`) detected (Tomcat/F5 BIG-IP class)"
                .into(),
            token_trace: Some("bypass=..;/".into()),
        });
    }

    let is_upload_or_path =
        location == "uri.path" || location.starts_with("multipart.filename");
    if !is_upload_or_path && !s.contains("..") {
        return None;
    }

    let lower = s.to_ascii_lowercase();

    // Dangerous script file upload extensions on multipart filenames
    if location.starts_with("multipart.filename") {
        let trim_l = lower.trim_end_matches([' ', '.', '\0']);
        for ext in [
            ".php", ".phtml", ".php5", ".phar", ".jsp", ".jspx", ".asp", ".aspx", ".ashx",
            ".asmx", ".cer", ".htaccess", ".war",
        ] {
            if trim_l.ends_with(ext) {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "file_upload".into(),
                    rule_id: "L1-FILE-UPLOAD-EXT".into(),
                    severity: Severity::Critical,
                    score: 90,
                    location: location.into(),
                    matched_sample: truncate(input, 100),
                    explanation: format!(
                        "Executable server-side script upload filename extension (`{ext}`) detected"
                    ),
                    token_trace: Some(format!("upload_ext={ext}")),
                });
            }
        }
    }

    // Double-extension executable upload/access bypass (`.php.jpg`, `.jsp.png`, `.jspx.gif`)
    if is_upload_or_path {
        for ext in [".php.", ".phtml.", ".jsp.", ".jspx.", ".asp.", ".aspx."] {
            if lower.contains(ext) {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "file_upload".into(),
                    rule_id: "L1-PATH-DOUBLE-EXT".into(),
                    severity: Severity::High,
                    score: 80,
                    location: location.into(),
                    matched_sample: truncate(input, 100),
                    explanation: format!(
                        "Double-extension executable filename bypass (`{ext}`) detected"
                    ),
                    token_trace: Some(format!("double_ext={ext}")),
                });
            }
        }
    }

    let dotdot_count = lower.matches("../").count() + usize::from(lower.ends_with("/.."));
    let has_backslash_traversal = input.contains("..\\");
    let single_dotdot_suspicious = dotdot_count == 1
        && (location.starts_with("uri.")
            || lower.trim() == "../"
            || lower.trim() == ".."
            || has_backslash_traversal
            || lower.contains(".env")
            || lower.contains("etc/")
            || lower.contains(".php")
            || lower.contains(".jsp")
            || lower.contains(".asp")
            || lower.contains(".lua")
            || lower.contains("admin/")
            || lower.contains("config/"));
    if dotdot_count >= 2 || single_dotdot_suspicious {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "path_traversal".into(),
            rule_id: "L1-PATH-DOTDOT".into(),
            severity: Severity::High,
            score: if dotdot_count >= 2 { 85 } else { 70 },
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: format!("Directory traversal sequence (`../` x{dotdot_count}) detected"),
            token_trace: Some(format!("traversal_depth={dotdot_count}")),
        });
    }

    None
}

/// Unified Expression Language & Server-Side Script Injection Engine (V2):
/// - Jinja2 / Twig / Freemarker / SpEL / OGNL / EL / Groovy / ASP / JSP / PHP / CMS templates
/// - Log4Shell nested lookup folding (`${${lower:j}ndi:...}`)
/// - Inline comment stripping (`/*...*/`) & string-concat folding (`'a'+'b'`) inside expressions
pub fn inspect_ssti(location: &str, input: &str) -> Option<Finding> {
    if input.len() < 4 {
        return None;
    }

    // Fast zero-allocation precheck: every SSTI/EL/JNDI/ClassLoader/PHP-framework trigger needs a structural delimiter
    if !input.bytes().any(|b| {
        matches!(
            b,
            b'{' | b'<' | b'$' | b'#' | b'@' | b'%' | b'(' | b'.' | b'[' | b'\\'
        )
    }) {
        return None;
    }

    // 1. Collapse Log4j nested lookup obfuscation: `${lower:j}` / `${::-j}` -> `j`
    let unfolded: Cow<'_, str> = if input.contains("${") {
        Cow::Owned(unfold_log4j_lookups(input))
    } else {
        Cow::Borrowed(input)
    };

    // Also compute comment-stripped, string-concat-folded & escaped-EL (`$\A{` -> `${`) view
    let folded_expr = fold_expression_obfuscation(unfolded.as_ref());
    let lower_folded = folded_expr.to_ascii_lowercase();

    for jndi in [
        "${jndi:ldap",
        "${jndi:rmi",
        "${jndi:dns",
        "${jndi:iiop",
        "${jndi:corba",
    ] {
        if lower_folded.contains(jndi) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "ssti".into(),
                rule_id: "L1-JNDI-LOG4SHELL".into(),
                severity: Severity::Critical,
                score: 100,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation: format!(
                    "JNDI lookup injection (`{jndi}`) detected after expression unfolding"
                ),
                token_trace: Some(format!("unfolded={}", truncate(&unfolded, 80))),
            });
        }
    }

    // 2. Standalone OGNL / SpEL / Groovy / Server-Side Script Tag detection (even without `%{...}`)
    // Catches OGNL `(#context=#attr['...'])`, `#req=#context.get(...)`, `@java.lang.Runtime@getRuntime()`,
    // Groovy `"...".execute()`, ASP `<%eval request(...)%>`, PHP `<?php ... ?>`
    if let Some(f) = inspect_expression_languages(location, input, &lower_folded) {
        return Some(f);
    }

    // 3. Delimited Template / Expression Language extraction
    let delimiters = [
        ("{{", "}}"),
        ("${", "}"),
        ("#{", "}"),
        ("%{", "}"),
        ("<%", "%>"),
        ("<?php", "?>"),
        ("<?=", "?>"),
        ("*{", "}"),
        ("{%", "%}"),
        ("<#", ">"),
        ("[#", "]"),
    ];

    let mut found_exprs: Vec<(&str, &str)> = Vec::new();
    for (open, close) in delimiters {
        let mut start = 0;
        while let Some(pos) = folded_expr[start..].find(open) {
            let expr_start = start + pos + open.len();
            let end_rel = if close == ">" || close == "]" {
                find_unquoted_close(&folded_expr[expr_start..], close.as_bytes()[0])
            } else {
                folded_expr[expr_start..].find(close)
            };
            if let Some(end_rel) = end_rel {
                let inner = &folded_expr[expr_start..expr_start + end_rel];
                if !inner.is_empty() && inner.len() <= 2048 {
                    found_exprs.push((open, inner));
                }
                start = expr_start + end_rel + close.len();
            } else {
                break;
            }
        }
    }

    const HIGH_RISK_GADGETS: &[&str] = &[
        "__class__",
        "__mro__",
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__import__",
        "__init__",
        "cycler",
        "joiner",
        "lipsum",
        "namespace",
        "popen",
        "os.system",
        "runtime.getruntime",
        "@java.lang.runtime@",
        "t(java.lang.runtime)",
        "processbuilder",
        "getenginebyname",
        "freemarker.template.utility.execute",
        "freemarker.template.utility.objectconstructor",
        "freemarker.template.utility.jythonruntime",
        "objectconstructor",
        "jythonruntime",
        "?new(",
        "?api",
        "javax.script",
        "ognlcontext",
        "memberaccess",
        "opensymphony.xwork2",
        "httpservletrequest",
        "httpservletresponse",
        "getwriter()",
        "jndi:",
        "eval ",
        "eval(",
        "exec(",
        "execute(",
        "system(",
        "passthru(",
        "shell_exec(",
        "proc_open(",
        "call_user_func",
        "phpinfo(",
        "file_get_contents(",
        "file_put_contents(",
        "constructor",
        "__proto__",
        "child_process",
        "mainmodule",
        "global.process",
        "require(",
        "subprocess",
        "os.popen",
        "getclass()",
        "forname(",
        "classloader",
        "self._template",
    ];

    for (open, inner) in found_exprs {
        let lower = inner.to_ascii_lowercase();
        for gadget in HIGH_RISK_GADGETS {
            if lower.contains(gadget) {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "ssti".into(),
                    rule_id: "L1-SSTI-GADGET".into(),
                    severity: Severity::Critical,
                    score: 95,
                    location: location.into(),
                    matched_sample: truncate(input, 120),
                    explanation: format!(
                        "Template/Expression injection gadget `{gadget}` inside `{open}...`"
                    ),
                    token_trace: Some(format!("delim={open} gadget={gadget}")),
                });
            }
        }

        let compact: String = lower.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if is_arithmetic_probe(&compact) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "ssti".into(),
                rule_id: "L1-SSTI-PROBE".into(),
                severity: Severity::High,
                score: 75,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation: format!(
                    "Arithmetic template injection probe `{open}{inner}` detected"
                ),
                token_trace: Some(format!("delim={open} probe={compact}")),
            });
        }
    }

    None
}

fn inspect_expression_languages(
    location: &str,
    raw_input: &str,
    lower_folded: &str,
) -> Option<Finding> {
    // A. OGNL / Struts2 expression chains (including after `\xXX` + `'a'+'b'` folding!)
    let has_ognl_chain = (lower_folded.contains("#context")
        && (lower_folded.contains("#attr")
            || lower_folded.contains("setmemberaccess")
            || lower_folded.contains("opensymphony.xwork2")
            || lower_folded.contains("ognlcontext")
            || lower_folded.contains("valuestack")
            || lower_folded.contains(".get(")))
        || lower_folded.contains("@java.lang.runtime@getruntime")
        || lower_folded.contains("ognl.ognlcontext@default_member_access");
    if has_ognl_chain {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "expression_injection".into(),
            rule_id: "L1-EL-OGNL".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(raw_input, 120),
            explanation: "OGNL / Struts2 context/runtime expression injection detected".into(),
            token_trace: Some("el=ognl".into()),
        });
    }

    // B. Groovy / Java reflection / sandbox code execution (`"cmd".execute()`, `getClass().forName("java.lang.Runtime")`, `Runtime.getRuntime().exec`)
    if (lower_folded.contains("\".execute()") || lower_folded.contains("'.execute()"))
        || (lower_folded.contains("java.lang.runtime")
            && (lower_folded.contains(".exec(") || lower_folded.contains("forname(")))
        || (lower_folded.contains("processbuilder") && lower_folded.contains(".start()"))
        || (lower_folded.contains("getclass().forname(") && lower_folded.contains("runtime"))
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "expression_injection".into(),
            rule_id: "L1-EL-JVM-EXEC".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(raw_input, 120),
            explanation: "JVM / Groovy runtime command execution expression detected".into(),
            token_trace: Some("el=jvm_groovy_exec".into()),
        });
    }

    // B2. CMS / FreeMarker / Smarty / Handlebars / Twig / Velocity Server-Side Template engines
    if let Some(f) = detect_template_engine_directives(location, raw_input, lower_folded) {
        return Some(f);
    }

    // C. Server-side script tag execution (ASP/JSP `<%...%>` or PHP `<?php ...` even WITHOUT closing `?>`!)
    if let Some(pos) = lower_folded.find("<?php").or_else(|| lower_folded.find("<?=")) {
        let inner = &lower_folded[pos + 3..];
        if inner.contains("system(")
            || inner.contains("exec(")
            || inner.contains("passthru(")
            || inner.contains("shell_exec(")
            || inner.contains("eval(")
            || inner.contains("assert(")
            || inner.contains("popen(")
            || inner.contains("proc_open(")
            || inner.contains("$_get")
            || inner.contains("$_post")
            || inner.contains("$_request")
            || inner.contains("base64_decode(")
            || inner.contains("phpinfo(")
        {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "webshell".into(),
                rule_id: "L1-SCRIPT-PHP".into(),
                severity: Severity::Critical,
                score: 95,
                location: location.into(),
                matched_sample: truncate(raw_input, 120),
                explanation: "Server-side PHP execution tag (`<?php` / `<?=`) detected".into(),
                token_trace: Some("script=php".into()),
            });
        }
    }

    // C2. Embedded Lua OS command execution (APISIX / OpenResty / Redis Lua script injection)
    if (lower_folded.contains("require('os')") || lower_folded.contains("require(\"os\")") || lower_folded.contains("io.popen("))
        && (lower_folded.contains("os.execute(") || lower_folded.contains("io.popen(") || lower_folded.contains(".execute("))
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: "L1-EL-LUA-EXEC".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(raw_input, 120),
            explanation: "Embedded Lua OS/IO command execution script detected".into(),
            token_trace: Some("el=lua_exec".into()),
        });
    }

    if let Some(pos) = lower_folded.find("<%") {
        if let Some(end) = lower_folded[pos + 2..].find("%>") {
            let inner = &lower_folded[pos + 2..pos + 2 + end];
            if is_clean_script_snippet(inner) {
                let has_paired_backtick = inner
                    .find('`')
                    .and_then(|s| inner[s + 1..].find('`').map(|e| e >= 2))
                    .unwrap_or(false);
                if inner.contains("eval")
                    || inner.contains("execute")
                    || inner.contains("request(")
                    || inner.contains("runtime")
                    || inner.contains("processbuilder")
                    || inner.contains("getruntime")
                    || inner.contains("system(")
                    || inner.contains("popen(")
                    || inner.contains("import os")
                    || inner.contains("subprocess")
                    || inner.contains("io.popen")
                    || inner.contains("kernel.")
                    || has_paired_backtick
                {
                    return Some(Finding {
                        layer: Layer::L1WebSemantic,
                        category: "webshell".into(),
                        rule_id: "L1-SCRIPT-ASP-JSP".into(),
                        severity: Severity::Critical,
                        score: 95,
                        location: location.into(),
                        matched_sample: truncate(raw_input, 120),
                        explanation: "Server-side ASP/JSP/ERB/Mako script evaluation tag `<% ... %>` detected"
                            .into(),
                        token_trace: Some("script=asp_jsp_erb".into()),
                    });
                }
            }
        }
    }

    // F. Java ClassLoader property-path manipulation (Spring4Shell / Struts2 ClassLoader class)
    if lower_folded.contains("class.module.classloader")
        || lower_folded.contains("class.classloader.resources")
        || lower_folded.contains("class.classloader.urls")
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: "L1-EL-CLASSLOADER".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(raw_input, 120),
            explanation: "Java ClassLoader property-path manipulation (`class.module.classLoader` / `class.classLoader`) detected".into(),
            token_trace: Some("el=java_classloader".into()),
        });
    }

    // G. PHP framework reflection controller dispatch (`\think\app/invokefunction`, `think\request` + callback)
    if (lower_folded.contains("\\think\\app")
        || lower_folded.contains("/think/app")
        || lower_folded.contains("\\think\\request")
        || lower_folded.contains("\\think\\template"))
        && (lower_folded.contains("invokefunction")
            || lower_folded.contains("call_user_func")
            || lower_folded.contains("display"))
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: "L1-EL-PHP-FRAMEWORK-RCE".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(raw_input, 120),
            explanation: "PHP framework reflection / dynamic function invocation dispatch detected"
                .into(),
            token_trace: Some("el=php_framework_reflection".into()),
        });
    }

    // D. Comment-obfuscated CMS / PHP template directive injection (e.g. `{pboot:if((get/*-*/(...)))}`
    // where inline comments `/*...*/` were stripped inside `{...:if(...)}`)
    if raw_input.contains("/*")
        && lower_folded.contains(":if(")
        && (lower_folded.contains("get(")
            || lower_folded.contains("eval(")
            || lower_folded.contains("system(")
            || lower_folded.contains("assert("))
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "ssti".into(),
            rule_id: "L1-SSTI-CMS-OBF".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(raw_input, 120),
            explanation: "Comment-obfuscated server-side template conditional execution detected"
                .into(),
            token_trace: Some("ssti=cms_comment_obf".into()),
        });
    }

    // E. Drupal / PHP render-array callback injection (`#post_render`, `#pre_render`, `#lazy_builder`)
    for render_key in ["#post_render", "#pre_render", "#lazy_builder", "#access_callback"] {
        if lower_folded.contains(render_key) {
            for cb in [
                "=exec",
                "=system",
                "=passthru",
                "=shell_exec",
                "=assert",
                "=call_user_func",
                "\"exec\"",
                "\"system\"",
            ] {
                if lower_folded.contains(cb) {
                    return Some(Finding {
                        layer: Layer::L1WebSemantic,
                        category: "rce".into(),
                        rule_id: "L1-EL-RENDER-CALLBACK".into(),
                        severity: Severity::Critical,
                        score: 95,
                        location: location.into(),
                        matched_sample: truncate(raw_input, 120),
                        explanation: format!(
                            "Framework render-array callback injection (`{render_key}` + `{cb}`) detected"
                        ),
                        token_trace: Some(format!("render_key={render_key}")),
                    });
                }
            }
        }
    }

    None
}

#[inline]
fn any_contains(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn find_unquoted_close(s: &str, close: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == close {
            return Some(i);
        }
    }
    None
}

fn ssti_finding(
    location: &str,
    raw_input: &str,
    rule_id: &str,
    explanation: &str,
    trace: &str,
) -> Finding {
    Finding {
        layer: Layer::L1WebSemantic,
        category: "ssti".into(),
        rule_id: rule_id.into(),
        severity: Severity::Critical,
        score: 95,
        location: location.into(),
        matched_sample: truncate(raw_input, 120),
        explanation: explanation.into(),
        token_trace: Some(trace.into()),
    }
}

/// Declarative per-engine SSTI directive detectors (FreeMarker, Smarty, Handlebars, Twig, Velocity, CMS).
fn detect_template_engine_directives(
    location: &str,
    raw_input: &str,
    lower: &str,
) -> Option<Finding> {
    const PHP_EXEC_SINKS: &[&str] = &[
        "system(",
        "exec(",
        "passthru(",
        "shell_exec(",
        "phpinfo(",
        "eval(",
        "assert(",
        "file_get_contents(",
        "file_put_contents(",
    ];

    if lower.contains("runphp=") && lower.contains('{') && lower.contains('}') {
        return Some(ssti_finding(
            location,
            raw_input,
            "L1-SSTI-RUNPHP",
            "Server-side CMS template PHP execution directive (`runphp=`) detected",
            "ssti=runphp",
        ));
    }

    // FreeMarker directives (`<#assign>`, `[#assign]`, `freemarker.template.utility.*`)
    const FM_DIRECTIVES: &[&str] = &[
        "<#assign",
        "[#assign",
        "<#function",
        "[#function",
        "<#include",
        "[#include",
        "<#import",
        "[#import",
    ];
    const FM_SINKS: &[&str] = &[
        "?new(",
        "?api",
        "execute",
        "runtime",
        "processbuilder",
        "getclass",
        "classloader",
        "${",
    ];
    if lower.contains("freemarker.template.utility.")
        || (any_contains(lower, FM_DIRECTIVES) && any_contains(lower, FM_SINKS))
    {
        return Some(ssti_finding(
            location,
            raw_input,
            "L1-SSTI-FREEMARKER",
            "FreeMarker server-side template injection directive detected",
            "ssti=freemarker",
        ));
    }

    // Smarty tags, conditionals, math equation, and modifier RCE (`{"id"|system}`)
    const SMARTY_DIRECT: &[&str] = &[
        "{php}",
        "{/php}",
        "smarty_internal_",
        "$smarty.template_object",
        "{system(",
        "{exec(",
        "{passthru(",
        "{shell_exec(",
        "{eval(",
        "{assert(",
        "{phpinfo(",
        "self::getstreamvariable(",
    ];
    const SMARTY_MODIFIERS: &[&str] = &["|system", "|exec", "|passthru", "|shell_exec"];
    let smarty_if_exec =
        lower.contains("{if ") && lower.contains("{/if}") && any_contains(lower, PHP_EXEC_SINKS);
    let smarty_math_exec = lower.contains("{math ")
        && lower.contains("equation=")
        && any_contains(lower, &["exec", "system", "passthru", "phpinfo", "chr(", "`"]);
    let smarty_modifier_rce =
        lower.contains('{') && lower.contains('}') && any_contains(lower, SMARTY_MODIFIERS);
    if any_contains(lower, SMARTY_DIRECT) || smarty_if_exec || smarty_math_exec || smarty_modifier_rce
    {
        return Some(ssti_finding(
            location,
            raw_input,
            "L1-SSTI-SMARTY",
            "Smarty server-side template injection tag/modifier detected",
            "ssti=smarty",
        ));
    }

    // Handlebars block-helper prototype/constructor chain
    if lower.contains("{{#with")
        && any_contains(lower, &["lookup ", "constructor", "__proto__", "as |"])
    {
        return Some(ssti_finding(
            location,
            raw_input,
            "L1-SSTI-HANDLEBARS",
            "Handlebars block-helper prototype/constructor SSTI chain detected",
            "ssti=handlebars",
        ));
    }

    // Twig callback-filter RCE (`{{['id']|filter('system')}}`, `_self.env.registerUndefinedFilterCallback`)
    if lower.contains("{{")
        && (lower.contains("registerundefinedfiltercallback")
            || (any_contains(lower, &["|filter(", "|map(", "|reduce(", "|sort("])
                && any_contains(
                    lower,
                    &[
                        "'system'",
                        "\"system\"",
                        "'exec'",
                        "\"exec\"",
                        "'passthru'",
                        "\"passthru\"",
                        "'shell_exec'",
                        "\"shell_exec\"",
                    ],
                )))
    {
        return Some(ssti_finding(
            location,
            raw_input,
            "L1-SSTI-TWIG",
            "Twig callback-filter server-side template injection detected",
            "ssti=twig",
        ));
    }

    // Apache Velocity directive injection
    if lower.contains("#set(")
        && any_contains(
            lower,
            &[
                "getclass(",
                "forname(",
                "runtime",
                "processbuilder",
                "classloader",
                ".exec(",
            ],
        )
    {
        return Some(ssti_finding(
            location,
            raw_input,
            "L1-SSTI-VELOCITY",
            "Apache Velocity server-side template injection directive detected",
            "ssti=velocity",
        ));
    }

    None
}

/// Strip inline C-style `/*...*/` comments, fold string concatenations `'a'+'b'` / `"a"+"b"`,
/// and normalize escaped EL sequences (`$\A{...}` -> `${...}`) inside expression-language payloads.
fn fold_expression_obfuscation(input: &str) -> Cow<'_, str> {
    let has_escaped_el = input.contains("$\\");
    if !has_escaped_el
        && !input.contains("/*")
        && !input.contains("'+'")
        && !input.contains("\"+\"")
        && !input.contains("' + '")
    {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut no_comment = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            if let Some(end_rel) = input[i + 2..].find("*/") {
                i += 2 + end_rel + 2;
                continue;
            }
        }
        // Collapse Java EL backslash-escape bypass: `$\A{...}` / `$\x{...}` -> `${...}`
        if bytes[i] == b'$' && i + 3 < bytes.len() && bytes[i + 1] == b'\\' {
            let mut k = i + 2;
            while k < bytes.len() && k < i + 6 && bytes[k].is_ascii_alphanumeric() {
                k += 1;
            }
            if k > i + 2 && k < bytes.len() && bytes[k] == b'{' {
                no_comment.push_str("${");
                i = k + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        no_comment.push(ch);
        i += ch.len_utf8();
    }
    Cow::Owned(
        no_comment
            .replace("'+'", "")
            .replace("\"+\"", "")
            .replace("' + '", "")
            .replace("\" + \"", ""),
    )
}

/// Fold Log4j nested lookups like `${${lower:j}ndi:${::-l}dap://...}` into `${jndi:ldap://...}`.
fn unfold_log4j_lookups(input: &str) -> String {
    let mut cur = input.to_string();
    for _ in 0..4 {
        let mut next = String::with_capacity(cur.len());
        let bytes = cur.as_bytes();
        let mut i = 0;
        let mut changed = false;

        while i < bytes.len() {
            if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(rel_end) = cur[i + 2..].find('}') {
                    let inner = &cur[i + 2..i + 2 + rel_end];
                    if !inner.contains("${") {
                        let lower = inner.to_ascii_lowercase();
                        if let Some(val) = lower
                            .strip_prefix("lower:")
                            .or_else(|| lower.strip_prefix("upper:"))
                            .or_else(|| inner.rsplit_once(":-").map(|(_, r)| r))
                        {
                            next.push_str(val);
                            i += 2 + rel_end + 1;
                            changed = true;
                            continue;
                        }
                    }
                }
            }
            let ch = cur[i..].chars().next().unwrap();
            next.push(ch);
            i += ch.len_utf8();
        }

        if !changed {
            break;
        }
        cur = next;
    }
    cur
}

fn is_arithmetic_probe(compact: &str) -> bool {
    if compact.len() < 3 || compact.len() > 32 {
        return false;
    }
    // Accept 2+ numeric (or quoted-numeric) operands chained by `*`, `/`, `+`, `-` (e.g. `7*7`, `233*233*233`)
    let mut op_count = 0usize;
    for part in compact.split(['*', '/', '+', '-']) {
        let clean = part.trim_matches('\'').trim_matches('"');
        if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        op_count += 1;
    }
    op_count >= 2
}

fn has_external_xml_schema_or_xsl_ref(lower: &str) -> bool {
    let is_external_non_w3 = |val: &str| -> bool {
        val.split_ascii_whitespace().any(|tok| {
            let t = tok.trim_matches(['"', '\'']);
            let has_scheme = t.starts_with("http://")
                || t.starts_with("https://")
                || t.starts_with("file://")
                || t.starts_with("ftp://");
            has_scheme
                && !t.contains("://www.w3.org/")
                && !t.contains("://w3.org/")
                && !t.contains("://schemas.xmlsoap.org/")
        })
    };
    for attr in ["schemalocation=", "nonamespaceschemalocation="] {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(attr) {
            let val_start = search + rel + attr.len();
            let rest = lower[val_start..].trim_start();
            let attr_val = if let Some(q) = rest.as_bytes().first().copied().filter(|&b| b == b'"' || b == b'\'') {
                let inner = &rest[1..];
                inner.split(q as char).next().unwrap_or("")
            } else {
                rest.split(|c: char| c.is_ascii_whitespace() || c == '>').next().unwrap_or("")
            };
            if is_external_non_w3(attr_val) {
                return true;
            }
            search = val_start;
        }
    }
    for tag in [
        "<xs:include",
        "<xsd:include",
        "<xs:import",
        "<xsd:import",
        "<xsl:include",
        "<xsl:import",
    ] {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(tag) {
            let t_start = search + rel;
            let t_end = lower[t_start..]
                .find('>')
                .map(|p| t_start + p)
                .unwrap_or(lower.len());
            let tag_slice = &lower[t_start..t_end];
            for attr in ["schemalocation=", "namespace=", "href="] {
                if let Some(p) = tag_slice.find(attr) {
                    let rest = tag_slice[p + attr.len()..].trim_start();
                    let attr_val = if let Some(q) =
                        rest.as_bytes().first().copied().filter(|&b| b == b'"' || b == b'\'')
                    {
                        rest[1..].split(q as char).next().unwrap_or("")
                    } else {
                        rest.split(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
                            .next()
                            .unwrap_or("")
                    };
                    if is_external_non_w3(attr_val) {
                        return true;
                    }
                }
            }
            search = t_end.saturating_add(1).min(lower.len());
        }
    }
    false
}

/// XXE (XML External Entity & External DTD Subset) & Unsafe Deserialization (Fastjson / Java / XStream / PHP / YAML / NoSQL / LDAP / SSI).
pub fn inspect_xxe_and_deser(location: &str, input: &str) -> Option<Finding> {
    if location.contains("[$") {
        let loc_lower = location.to_ascii_lowercase();
        if [
            "[$ne]", "[$gt]", "[$gte]", "[$lt]", "[$lte]", "[$regex]", "[$where]", "[$nin]",
            "[$exists]", "[$expr]", "[$or]", "[$and]", "[$function]",
        ]
        .iter()
        .any(|op| loc_lower.contains(op))
        {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "nosql_injection".into(),
                rule_id: "L1-NOSQL-OP".into(),
                severity: Severity::High,
                score: 80,
                location: location.into(),
                matched_sample: truncate(&format!("{location}={input}"), 120),
                explanation:
                    "MongoDB/NoSQL bracket query operator injection (`[$ne]`/`[$regex]`/`[$where]`) detected"
                        .into(),
                token_trace: Some(truncate(location, 60)),
            });
        }
    }
    if input.len() < 8 {
        return None;
    }
    if !xxe_deser_prefilter_ac().is_match(input) {
        return None;
    }
    let lower = input.to_ascii_lowercase();

    // 1A. XXE inline <!ENTITY ... SYSTEM|PUBLIC|file://|http://
    if (lower.contains("<!doctype") || lower.contains("<!entity"))
        && lower.contains("<!entity")
        && (lower.contains("system")
            || lower.contains("public")
            || lower.contains("file://")
            || lower.contains("http://")
            || lower.contains("https://"))
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "xxe".into(),
            rule_id: "L1-XXE-ENTITY".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "XML External Entity (XXE) declaration with SYSTEM/PUBLIC entity detected"
                .into(),
            token_trace: Some("xml=<!ENTITY+SYSTEM|PUBLIC>".into()),
        });
    }

    // 1B. XXE External DTD Subset: `<!DOCTYPE root SYSTEM "...">` (even without inline `<!ENTITY`!)
    // Carefully ignores standard benign W3C HTML/XHTML/SVG/MathML public doctypes (zero FP!)
    if let Some(dt_pos) = lower.find("<!doctype") {
        let dt_end = lower[dt_pos..]
            .find('>')
            .map(|p| dt_pos + p + 1)
            .unwrap_or(lower.len());
        let dt_decl = &lower[dt_pos..dt_end];
        let is_w3c_standard_doctype = dt_decl.contains("-//w3c//dtd")
            || dt_decl.contains("-//ietf//dtd")
            || dt_decl.contains("http://www.w3.org/tr/");
        if !is_w3c_standard_doctype && dt_decl.contains(" system ") {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "xxe".into(),
                rule_id: "L1-XXE-EXTERNAL-DTD".into(),
                severity: Severity::Critical,
                score: 90,
                location: location.into(),
                matched_sample: truncate(&input[dt_pos..dt_end], 120),
                explanation: "XML External DTD subset (`<!DOCTYPE ... SYSTEM>`) XXE vector detected"
                    .into(),
                token_trace: Some("xml=<!DOCTYPE+SYSTEM>".into()),
            });
        }
    }

    // 1C. XInclude injection (any namespace prefix bound to `2001/xinclude` OR `<xi:include`)
    // and External XML Schema / XSLT inclusion (`schemaLocation`, `<xs:include>`, `<xsl:import>`, etc.)
    if (lower.contains("<xi:include")
        || (lower.contains("2001/xinclude") && lower.contains("include")))
        && lower.contains("href=")
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "xxe".into(),
            rule_id: "L1-XXE-XINCLUDE".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "XML XInclude external resource inclusion (`2001/XInclude`) detected".into(),
            token_trace: Some("xml=xinclude".into()),
        });
    }
    if has_external_xml_schema_or_xsl_ref(&lower) {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "xxe".into(),
            rule_id: "L1-XXE-EXTERNAL-SCHEMA".into(),
            severity: Severity::High,
            score: 85,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "XML external schemaLocation / XSD / XSLT resource inclusion detected".into(),
            token_trace: Some("xml=external_schema".into()),
        });
    }

    // 1D. Server-Side Includes (SSI) injection (`<!--#exec cmd=...-->`, `<!--#include virtual=...-->`)
    if let Some(pos) = lower.find("<!--#") {
        let after = &lower[pos + 5..];
        let is_ssi = [
            "exec ", "exec\t", "include ", "include\t", "echo ", "config ", "fsize ",
            "flastmod ", "set ", "printenv", "if ",
        ]
        .iter()
        .any(|d| after.starts_with(d));
        if is_ssi {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "rce".into(),
                rule_id: "L1-SSI-DIRECTIVE".into(),
                severity: Severity::Critical,
                score: 90,
                location: location.into(),
                matched_sample: truncate(&input[pos..], 120),
                explanation: "Server-Side Includes (SSI) directive injection (`<!--#...-->`) detected"
                    .into(),
                token_trace: Some("ssi_directive".into()),
            });
        }
    }

    // 2. Fastjson / Jackson polymorphic `@type` gadget chains
    if lower.contains("@type:") || lower.contains("\"@type\"") {
        for gadget in [
            "jdbcrowsetimpl",
            "java.lang.class",
            "templatesimpl",
            "jndidatasourcefactory",
            "xbean",
            "bcel",
            "basicdatasource",
            "processbuilder",
            "inetaddress",
            "java.net.url",
            "jtatransactionmanager",
        ] {
            if lower.contains(gadget) {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "deserialization".into(),
                    rule_id: "L1-DESER-FASTJSON".into(),
                    severity: Severity::Critical,
                    score: 95,
                    location: location.into(),
                    matched_sample: truncate(input, 120),
                    explanation: format!(
                        "Fastjson/Jackson polymorphic `@type` gadget `{gadget}` detected"
                    ),
                    token_trace: Some(format!("deser_gadget={gadget}")),
                });
            }
        }
    }

    // 3. Java Serialization magic header (`rO0AB` base64 of `0xAC 0xED 0x00 0x05`)
    if input.contains("rO0AB") || lower.contains("aced0005") {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "deserialization".into(),
            rule_id: "L1-DESER-JAVA".into(),
            severity: Severity::High,
            score: 85,
            location: location.into(),
            matched_sample: truncate(input, 100),
            explanation:
                "Java binary ObjectInputStream serialization stream (`rO0AB` / `aced0005`) detected"
                    .into(),
            token_trace: Some("magic=java_serialization".into()),
        });
    }

    // 3B. .NET BinaryFormatter / Json.NET / XAML / SOAP unsafe deserialization indicators
    let is_dotnet_binary = input.contains("AAEAAAD/////") || input.contains("AAEAAAD%2F%2F%2F%2F%2F");
    let is_dotnet_type_gadget = (lower.contains("\"$type\"") || lower.contains("typenamehandling"))
        && [
            "system.windows.data.objectdataprovider",
            "system.diagnostics.process",
            "system.web.ui.losformatter",
            "system.runtime.serialization.formatters",
            "system.management.automation",
            "microsoft.visualbasic",
        ]
        .iter()
        .any(|g| lower.contains(g));
    let is_dotnet_xaml_soap = (lower.contains("objectdataprovider") && lower.contains("methodname"))
        || (lower.contains("soap-env") && lower.contains("system.diagnostics.process"));
    if is_dotnet_binary || is_dotnet_type_gadget || is_dotnet_xaml_soap {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "dotnet_deser".into(),
            rule_id: "L1-DESER-DOTNET".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: ".NET unsafe deserialization stream or type-binding indicator detected"
                .into(),
            token_trace: Some("deser=dotnet".into()),
        });
    }

    // 4. Python YAML unsafe object deserialization
    if lower.contains("!!python/object") || lower.contains("tag:yaml.org,2002:python/object") {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "deserialization".into(),
            rule_id: "L1-DESER-YAML".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "Unsafe Python YAML `!!python/object` deserialization gadget detected"
                .into(),
            token_trace: Some("yaml=python/object".into()),
        });
    }

    // 5. XStream XML Java Deserialization gadgets
    if lower.contains("<java.util.priorityqueue")
        || lower.contains("<dynamic-proxy>")
        || lower.contains("<javax.imageio")
        || lower.contains("<org.codehaus.groovy")
        || lower.contains("serialization='custom'")
        || lower.contains("serialization=\"custom\"")
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "deserialization".into(),
            rule_id: "L1-DESER-XSTREAM".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "Java XStream XML deserialization gadget detected".into(),
            token_trace: Some("xstream_gadget".into()),
        });
    }

    // 6. NoSQL Injection: JSON `$op` marker, query/form bracket operators (`user[$ne]`), MongoDB expressions & JS timing DoS
    let loc_lower = location.to_ascii_lowercase();
    let has_nosql_bracket_key = [
        "[$ne]", "[$gt]", "[$gte]", "[$lt]", "[$lte]", "[$regex]", "[$where]", "[$nin]",
        "[$exists]", "[$expr]", "[$or]", "[$and]", "[$function]",
    ]
    .iter()
    .any(|op| loc_lower.contains(op) || lower.contains(op));
    let has_nosql_expr = lower.contains("$where:")
        || lower.contains("$where\":")
        || lower.contains("$or: [")
        || lower.contains("$or\":[")
        || lower.contains("$ne:")
        || lower.contains("$regex:")
        || (lower.contains("db.")
            && [".insert(", ".find(", ".findone(", ".drop(", ".remove(", ".update(", ".eval("]
                .iter()
                .any(|m| lower.contains(m)))
        || (lower.contains("new date()") && lower.contains("while("));
    if input.starts_with("__NOSQL_OP__:") || has_nosql_bracket_key || has_nosql_expr {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "nosql_injection".into(),
            rule_id: "L1-NOSQL-OP".into(),
            severity: Severity::High,
            score: 80,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation:
                "MongoDB/NoSQL query operator or expression injection (`$ne`/`$regex`/`$where`/etc.) detected"
                    .into(),
            token_trace: Some(truncate(input, 60)),
        });
    }

    // 7. LDAP Injection (RFC 4515 filter boolean breakout & Extensible Match OID syntax)
    let has_ldap_breakout = (lower.contains("*)(")
        || lower.contains("*(|")
        || lower.contains(")(|")
        || lower.contains(")(&")
        || lower.contains(")(!")
        || lower.contains("))(|("))
        && (lower.contains("=(")
            || lower.contains("=*")
            || lower.contains("uid=")
            || lower.contains("userpassword=")
            || lower.contains("objectclass=")
            || lower.contains("cn=")
            || lower.contains("mail=")
            || lower.contains("sn="));
    let has_ldap_nested_filter = lower.contains("(&(")
        && (lower.contains("(!(") || lower.contains("(|("))
        && (lower.contains("uid=")
            || lower.contains("userpassword=")
            || lower.contains("objectclass=")
            || lower.contains("cn="));
    let has_ldap_negated_wildcard =
        (lower.contains("!(cn=*)") || lower.contains("!(uid=*)") || lower.contains("*(|(objectclass=*))"))
            && lower.contains(')');
    let has_ldap_oid_match = lower.contains(":2.5.13.") && lower.contains(":=");
    if has_ldap_breakout || has_ldap_nested_filter || has_ldap_negated_wildcard || has_ldap_oid_match {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "ldap_injection".into(),
            rule_id: "L1-LDAP-FILTER".into(),
            severity: Severity::High,
            score: 85,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "LDAP filter boolean breakout / extensible-match injection detected".into(),
            token_trace: Some("ldap_filter_breakout".into()),
        });
    }

    // 8. PHP Object Injection `O:<len>:"<Class>":<props>:{`
    if let Some(pos) = input.find("O:") {
        let tail = &input[pos + 2..];
        let mut parts = tail.splitn(4, ':');
        if let (Some(n1), Some(cls), Some(n2), Some(rest)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            if !n1.is_empty()
                && n1.bytes().all(|b| b.is_ascii_digit())
                && cls.starts_with('"')
                && cls.ends_with('"')
                && !n2.is_empty()
                && n2.bytes().all(|b| b.is_ascii_digit())
                && rest.starts_with('{')
            {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "deserialization".into(),
                    rule_id: "L1-DESER-PHP".into(),
                    severity: Severity::High,
                    score: 85,
                    location: location.into(),
                    matched_sample: truncate(&input[pos..], 120),
                    explanation: format!(
                        "PHP serialized object injection (`O:{n1}:{cls}`) detected"
                    ),
                    token_trace: Some(format!("php_obj={cls}")),
                });
            }
        }
    }

    None
}

/// Universal SSRF & Cloud Metadata / Internal IP Guard (V2):
/// - Handles RFC 3986 + WHATWG URL differential authorities (`@` userinfo confusion, `http:\\`, `//host`)
/// - All obfuscated IPv4/IPv6 formats + AWS IPv6 IMDS (`fd00:ec2::254`) + wildcard DNS-rebinding domains (`.nip.io`, `.sslip.io`, `.localtest.me`)
pub fn inspect_ssrf(location: &str, input: &str) -> Option<Finding> {
    if input.len() < 6 {
        return None;
    }
    if !input.as_bytes().contains(&b':') && !input.starts_with("//") {
        return None;
    }

    if let Some(m) = ssrf_schemes_ac().find(input) {
        let scheme = SSRF_SCHEMES[m.pattern().as_usize()];
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "ssrf".into(),
            rule_id: "L1-SSRF-SCHEME".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: format!("Non-HTTP SSRF protocol scheme `{scheme}` detected"),
            token_trace: Some(format!("scheme={scheme}")),
        });
    }

    // Only allocate lowercase copy if input can actually contain an HTTP(S) or protocol-relative URL
    if !input.starts_with("//")
        && !crate::normalize::contains_ascii_ignore_case(input, "http://")
        && !crate::normalize::contains_ascii_ignore_case(input, "https://")
        && !crate::normalize::contains_ascii_ignore_case(input, "http:\\")
        && !crate::normalize::contains_ascii_ignore_case(input, "https:\\")
    {
        return None;
    }

    let lower = input.to_ascii_lowercase();

    // Normalize backslash URL bypass (`http:\\127.0.0.1` -> `http://127.0.0.1`)
    let norm_url = if lower.contains("http:\\") || lower.contains("https:\\") {
        lower.replace('\\', "/")
    } else {
        lower
    };

    let mut scan = norm_url.as_str();
    while let Some((pos, skip)) = find_next_url_authority(scan) {
        let after_scheme = &scan[pos + skip..];
        let authority = after_scheme
            .split(|c: char| matches!(c, '/' | '?' | '#' | ' ' | '"' | '\'' | '<' | '>' | ')'))
            .next()
            .unwrap_or("");

        // Differential URL Authority Check: inspect BOTH sides of `@` (defeats `http://127.0.0.1@good.com` & `http://good.com@127.0.0.1`)!
        let mut candidate_hosts: Vec<&str> = Vec::with_capacity(2);
        if authority.starts_with('[') {
            if let Some(end_b) = authority.find(']') {
                candidate_hosts.push(&authority[1..end_b]);
            }
        } else if let Some((userinfo, hostport)) = authority.rsplit_once('@') {
            let h1 = hostport.trim_start_matches('[').split(']').next().unwrap_or(hostport);
            let h1_host = h1.split(':').next().unwrap_or(h1);
            candidate_hosts.push(h1_host);
            let (h0_host, h0_port) = userinfo
                .split_once(':')
                .map(|(u, p)| (u, Some(p)))
                .unwrap_or((userinfo, None));
            if !h0_host.is_empty() {
                candidate_hosts.push(h0_host);
            }
            // RFC 3986 Authority Confusion: `http(s)://<ipv4>:<port>@<host>` where userinfo masquerades as an IP:port authority
            if location != "header.referer"
                && location != "header.origin"
                && !h1_host.is_empty()
                && h0_host.parse::<std::net::Ipv4Addr>().is_ok()
                && h0_port
                    .and_then(|p| p.parse::<u16>().ok())
                    .map(|p| p > 0)
                    .unwrap_or(false)
            {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "ssrf".into(),
                    rule_id: "L1-SSRF-AUTHORITY-CONFUSION".into(),
                    severity: Severity::High,
                    score: 85,
                    location: location.into(),
                    matched_sample: truncate(&scan[pos..], 120),
                    explanation: format!(
                        "RFC 3986 URL authority userinfo confusion (`{userinfo}@{h1_host}`) detected"
                    ),
                    token_trace: Some(format!("userinfo={userinfo} host={h1_host}")),
                });
            }
        } else {
            candidate_hosts.push(authority.split(':').next().unwrap_or(authority));
        }

        for host in candidate_hosts {
            if let Some(reason) = classify_internal_host(host) {
                // Avoid FP on `Referer: http://127.0.0.1:...` or `Origin: http://localhost:...` during local dev/tests!
                if location == "header.referer" || location == "header.origin" {
                    continue;
                }
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "ssrf".into(),
                    rule_id: "L1-SSRF-INTERNAL".into(),
                    severity: Severity::Critical,
                    score: 90,
                    location: location.into(),
                    matched_sample: truncate(&scan[pos..], 120),
                    explanation: format!("SSRF target resolves to {reason} (`{host}`)"),
                    token_trace: Some(format!("host={host} target={reason}")),
                });
            }
        }

        scan = after_scheme;
    }

    None
}

fn find_next_url_authority(s: &str) -> Option<(usize, usize)> {
    let p_https = s.find("https://").map(|p| (p, 8));
    let p_http = s.find("http://").map(|p| (p, 7));
    // Also detect standalone protocol-relative URLs starting at index 0 (`//169.254.169.254/...`)
    let p_proto_rel = if s.starts_with("//") && s.len() > 4 {
        Some((0, 2))
    } else {
        None
    };

    [p_https, p_http, p_proto_rel]
        .into_iter()
        .flatten()
        .min_by_key(|(p, _)| *p)
}

pub fn classify_internal_host(host: &str) -> Option<&'static str> {
    let h = host.trim().trim_end_matches('.');
    if h.is_empty() {
        return None;
    }

    if h == "localhost"
        || h.ends_with(".localhost")
        || h == "ip6-localhost"
        || h == "metadata.google.internal"
        || h == "metadata.goog"
        || h == "metadata.azure.com"
        || h == "instance-data"
        || h.ends_with(".internal")
        || h.ends_with(".svc.cluster.local")
        || h == "kubernetes.default"
        || h == "localtest.me"
        || h.ends_with(".localtest.me")
        || h == "lvh.me"
        || h.ends_with(".lvh.me")
        || h == "vcap.me"
        || h.ends_with(".vcap.me")
    {
        return Some("internal/metadata/rebinding hostname");
    }

    // Wildcard DNS services resolving embedded IPs (`127.0.0.1.nip.io`, `169-254-169-254.sslip.io`)
    for suffix in [".nip.io", ".xip.io", ".sslip.io"] {
        if let Some(prefix) = h.strip_suffix(suffix) {
            let normalized_ip = prefix.replace('-', ".");
            // Extract trailing IPv4 pattern if prefixed with subdomain (e.g. `app.127.0.0.1.nip.io`)
            let tail_parts: Vec<&str> = normalized_ip.split('.').collect();
            if tail_parts.len() >= 4 {
                let last4 = tail_parts[tail_parts.len() - 4..].join(".");
                if let Some(ip) = parse_obfuscated_ip(&last4) {
                    if let Some(reason) = classify_ip(ip) {
                        return Some(reason);
                    }
                }
            }
        }
    }

    if let Some(ip) = parse_obfuscated_ip(h) {
        return classify_ip(ip);
    }

    None
}

fn classify_ip(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            if v4.is_loopback() || v4.is_unspecified() {
                Some("loopback/unspecified IPv4")
            } else if oct[0] == 169 && oct[1] == 254 {
                Some("cloud IMDS / link-local IPv4 (169.254.x.x)")
            } else if oct[0] == 100 && oct[1] == 100 && oct[2] == 100 && oct[3] == 200 {
                Some("Alibaba Cloud IMDS IPv4 (100.100.100.200)")
            } else if v4.is_private() {
                Some("RFC1918 private IPv4")
            } else if oct[0] == 100 && (oct[1] & 0xC0) == 64 {
                Some("CGNAT internal IPv4 (100.64.0.0/10)")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return classify_ip(IpAddr::V4(mapped));
            }
            if v6.is_loopback() || v6.is_unspecified() {
                Some("loopback/unspecified IPv6")
            } else {
                let segs = v6.segments();
                if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
                    return Some("AWS IPv6 IMDS (fd00:ec2::254)");
                }
                if (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80 {
                    Some("ULA/link-local internal IPv6")
                } else {
                    None
                }
            }
        }
    }
}

fn parse_obfuscated_ip(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return Some(IpAddr::V6(v6));
    }

    if !host.contains('.') {
        let num = if let Some(hex) = host.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).ok()
        } else if host.starts_with('0') && host.len() > 1 && host.bytes().all(|b| b.is_ascii_digit())
        {
            u32::from_str_radix(host, 8).ok()
        } else if host.bytes().all(|b| b.is_ascii_digit()) {
            host.parse::<u32>().ok()
        } else {
            None
        };
        if let Some(n) = num {
            return Some(IpAddr::V4(Ipv4Addr::from(n)));
        }
        return None;
    }

    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for p in &parts {
        let v = if let Some(hex) = p.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).ok()?
        } else if p.starts_with('0') && p.len() > 1 {
            u32::from_str_radix(p, 8).ok()?
        } else {
            p.parse::<u32>().ok()?
        };
        vals.push(v);
    }

    let ip_u32 = match vals.as_slice() {
        [a, b] if *a <= 0xFF && *b <= 0xFFFFFF => (a << 24) | b,
        [a, b, c] if *a <= 0xFF && *b <= 0xFF && *c <= 0xFFFF => (a << 24) | (b << 16) | c,
        [a, b, c, d] if *a <= 0xFF && *b <= 0xFF && *c <= 0xFF && *d <= 0xFF => {
            (a << 24) | (b << 16) | (c << 8) | d
        }
        _ => return None,
    };
    Some(IpAddr::V4(Ipv4Addr::from(ip_u32)))
}

/// GraphQL query depth, alias amplification, and optional introspection guard.
pub fn inspect_graphql(query: &str, cfg: &L1WebConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut depth: usize = 0;
    let mut max_depth: usize = 0;
    let mut aliases: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut prev_ident = false;

    for ch in query.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                prev_ident = false;
            }
            '{' => {
                depth += 1;
                if depth > max_depth {
                    max_depth = depth;
                }
                prev_ident = false;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                prev_ident = false;
            }
            ':' if prev_ident => {
                aliases += 1;
                prev_ident = false;
            }
            c if c.is_ascii_alphanumeric() || c == '_' => {
                prev_ident = true;
            }
            c if c.is_ascii_whitespace() => {}
            _ => {
                prev_ident = false;
            }
        }
    }

    if max_depth > cfg.graphql_max_depth {
        findings.push(Finding {
            layer: Layer::L1WebSemantic,
            category: "graphql_abuse".into(),
            rule_id: "L1-GQL-DEPTH".into(),
            severity: Severity::High,
            score: 80,
            location: "graphql.query".into(),
            matched_sample: format!("depth={max_depth}"),
            explanation: format!(
                "GraphQL query nesting depth ({max_depth}) exceeds limit ({})",
                cfg.graphql_max_depth
            ),
            token_trace: Some(format!("max_depth={max_depth}")),
        });
    }

    if aliases > cfg.graphql_max_aliases {
        findings.push(Finding {
            layer: Layer::L1WebSemantic,
            category: "graphql_abuse".into(),
            rule_id: "L1-GQL-ALIASES".into(),
            severity: Severity::High,
            score: 80,
            location: "graphql.query".into(),
            matched_sample: format!("aliases={aliases}"),
            explanation: format!(
                "GraphQL alias amplification ({aliases}) exceeds limit ({})",
                cfg.graphql_max_aliases
            ),
            token_trace: Some(format!("aliases={aliases}")),
        });
    }

    if cfg.graphql_block_introspection && (query.contains("__schema") || query.contains("__type")) {
        findings.push(Finding {
            layer: Layer::L1WebSemantic,
            category: "graphql_abuse".into(),
            rule_id: "L1-GQL-INTROSPECTION".into(),
            severity: Severity::Medium,
            score: 65,
            location: "graphql.query".into(),
            matched_sample: truncate(query, 100),
            explanation: "GraphQL introspection query (`__schema`/`__type`) blocked by policy"
                .into(),
            token_trace: None,
        });
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xxe_dtd_el_and_ssrf_bypasses() {
        // External DTD XXE without inline <!ENTITY
        assert!(inspect_xxe_and_deser(
            "body.xml",
            r#"<?xml version="1.0"?><!DOCTYPE foo SYSTEM "http://evil.test/dtd"><x/>"#
        )
        .is_some());
        // Benign HTML W3C DOCTYPE must NOT trigger XXE!
        assert!(inspect_xxe_and_deser(
            "body.raw",
            r#"<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">"#
        )
        .is_none());

        // Arbitrary namespace-prefix XML XInclude & external XSD schemaLocation alongside W3C xmlns
        assert!(inspect_xxe_and_deser(
            "body.raw",
            r#"<?xml version="1.0"?><x xmlns:a="http://www.w3.org/2001/XInclude"><a:include href="file:///etc/passwd" parse="text"/></x>"#
        )
        .is_some());
        assert!(inspect_xxe_and_deser(
            "body.raw",
            r#"<?xml version="1.0"?><xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:include schemaLocation="http://attacker.test/evil.xsd"/></xs:schema>"#
        )
        .is_some());
        // Benign W3C schemaLocation must NOT FP
        assert!(inspect_xxe_and_deser(
            "body.raw",
            r#"<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://www.w3.org/2001/XMLSchema http://www.w3.org/2001/XMLSchema.xsd"/>"#
        )
        .is_none());

        // SSRF bypasses: userinfo confusion, backslash, nip.io rebinding, AWS IPv6 IMDS
        for u in [
            "http://127.0.0.1@example.com/a",
            "http://example.com@169.254.169.254/latest",
            "https://198.51.100.10:8080@example.com/path",
            "http:\\\\127.0.0.1/admin",
            "http://127.0.0.1.nip.io/secret",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "//169.254.169.254/latest/meta-data/",
        ] {
            assert!(inspect_ssrf("query.url", u).is_some(), "Missed SSRF: {u}");
        }
        assert!(inspect_ssrf("query.url", "https://docs.rs/hyper/latest/").is_none());

        // B3: SSTI template variants (FreeMarker, Smarty, Handlebars, Velocity, ERB, chained EL arithmetic)
        for ssti in [
            r#"<#assign x="freemarker.template.utility.Execute"?new()>${x("id")}"#,
            r#"[#assign ex="freemarker.template.utility.ObjectConstructor"?new()]${ex("java.lang.ProcessBuilder","id").start()}"#,
            "{php}phpinfo();{/php}",
            "{if system('id')}{/if}",
            r#"{{#with "s" as |string|}}{{lookup string.sub "constructor"}}"#,
            "{{constructor.constructor('return process')()}}",
            r#"#set($x="")$x.getClass().forName("java.lang.Runtime")"#,
            "<%= system('id') %>",
            "${233*233*233}",
        ] {
            assert!(inspect_ssti("query.tpl", ssti).is_some(), "Missed SSTI: {ssti}");
        }

        for benign in [
            "{ viewer { login repositories(first: 5) { nodes { name } } } }",
            "Please select a subscription plan or contact support.",
            "<html><body><p>Hello world</p></body></html>",
        ] {
            assert!(
                inspect_ssti("body.raw", benign).is_none(),
                "Unexpected SSTI FP on benign: {benign}"
            );
        }
    }
}
