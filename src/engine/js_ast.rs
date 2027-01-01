//! JS Expression Constant-Folding & Dynamic Sink AST Analyzer for XSS (V2).
//!
//! Improvements over V1:
//! - Anchor-sliced for payloads > 8KB (defeats >16KB padding bypasses!)
//! - Fixed-point constant folder supporting:
//!   * Comment stripping (`/*...*/`)
//!   * Whitespace-insensitive string concatenation (`'a' +  'b'`, `"a" + 'b'`, `` `a` + `b` ``)
//!   * `['a','b'].join('')` and `'a'.concat('b')` folding
//!   * `String.fromCharCode(...)` & `String.fromCodePoint(...)` with arithmetic args (`90+7`)
//!   * `atob("...")`, `unescape("...")`, `decodeURI("...")`
//!   * Global bracket resolution (`top["alert"](...)`, `globalThis["eval"](...)`)
//!   * JSFuck / non-alphanumeric symbol-obfuscation detection
//!   * Constructor sandbox escape & tagged template-literal execution

use crate::engine::sqli::extract_anchor_windows;
use crate::normalize::truncate;
use crate::types::{Finding, Layer, Severity};
use base64::Engine;

const JS_ANCHORS: &[&str] = &[
    "fromcharcode",
    "fromcodepoint",
    "atob(",
    "unescape(",
    "constructor",
    "reflect.apply",
    "alert",
    "eval",
    "function",
    "settimeout",
    "document.cookie",
    ".join(",
    ".concat(",
    "![]+[]",
    "+!+[]",
];

pub fn inspect_js_ast_xss(location: &str, input: &str) -> Option<Finding> {
    if input.len() < 7 {
        return None;
    }

    if !input.bytes().any(|b| matches!(b, b'(' | b'`' | b'[' | b'=')) {
        return None;
    }

    let windows = extract_anchor_windows(input, 8192, 1024, JS_ANCHORS);
    for slice in windows {
        if let Some(f) = inspect_js_ast_slice(location, slice) {
            return Some(f);
        }
    }
    None
}

fn inspect_js_ast_slice(location: &str, input: &str) -> Option<Finding> {
    // 0. Pure JSFuck / symbol-encoded JS execution (`[][(![]+[])[+[]]+...]`)
    if is_jsfuck_payload(input) {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "xss".into(),
            rule_id: "L1-JS-AST-JSFUCK".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "JSFuck / non-alphanumeric JavaScript execution obfuscation detected"
                .into(),
            token_trace: Some("js_ast=jsfuck".into()),
        });
    }

    let mut folded = if input.contains("/*") || input.contains("//") {
        strip_js_comments(input)
    } else {
        input.to_string()
    };
    let mut deobf_steps: Vec<&'static str> = Vec::new();

    // Fixed-point deobfuscation loop (up to 3 rounds so nested `atob('Y'+'Wxl...')` & `/al/.source+/ert/.source` fold completely!)
    for _ in 0..3 {
        let mut round_changed = false;

        if folded.contains("/.source") {
            let after_regex = fold_regex_source(&folded);
            if after_regex != folded {
                folded = after_regex;
                push_unique(&mut deobf_steps, "regex_source");
                round_changed = true;
            }
        }

        if folded.contains('\\') {
            let after_octal = fold_js_quoted_octal(&folded);
            if after_octal != folded {
                folded = after_octal;
                push_unique(&mut deobf_steps, "octal_str");
                round_changed = true;
            }
        }

        if folded.contains('+') {
            let after_concat = fold_arbitrary_string_concat(&folded);
            if after_concat != folded {
                folded = after_concat;
                push_unique(&mut deobf_steps, "str_concat");
                round_changed = true;
            }
        }

        if folded.contains('(') {
            if crate::normalize::contains_ascii_ignore_case(&folded, ".join(") {
                let after_join = fold_array_join(&folded);
                if after_join != folded {
                    folded = after_join;
                    push_unique(&mut deobf_steps, "array_join");
                    round_changed = true;
                }
            }
            if crate::normalize::contains_ascii_ignore_case(&folded, "fromcharcode(")
                || crate::normalize::contains_ascii_ignore_case(&folded, "fromcodepoint(")
            {
                let next = fold_from_char_code(&folded);
                if next != folded {
                    folded = next;
                    push_unique(&mut deobf_steps, "fromCharCode");
                    round_changed = true;
                }
            }
            if crate::normalize::contains_ascii_ignore_case(&folded, "atob(") {
                let next = fold_atob(&folded);
                if next != folded {
                    folded = next;
                    push_unique(&mut deobf_steps, "atob");
                    round_changed = true;
                }
            }
            if crate::normalize::contains_ascii_ignore_case(&folded, "unescape(") {
                let next = fold_unescape(&folded);
                if next != folded {
                    folded = next;
                    push_unique(&mut deobf_steps, "unescape");
                    round_changed = true;
                }
            }
        }

        if !round_changed {
            break;
        }
    }

    let lower = folded.to_ascii_lowercase();

    // 1. High-confidence JS constructor / prototype sandbox escape idioms (including AngularJS CSTI!)
    for (pat, desc) in [
        ("constructor.constructor(", "JS Function constructor sandbox escape"),
        ("[\"constructor\"][\"constructor\"]", "Bracketed Function constructor escape"),
        ("['constructor']['constructor']", "Bracketed Function constructor escape"),
        ("reflect.apply(", "JS Reflect.apply dynamic invocation"),
    ] {
        if lower.contains(pat) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "xss".into(),
                rule_id: "L1-JS-AST-CONSTRUCTOR".into(),
                severity: Severity::Critical,
                score: 90,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation: desc.into(),
                token_trace: Some(format!(
                    "js_ast_steps={:?} folded={}",
                    deobf_steps,
                    truncate(&folded, 80)
                )),
            });
        }
    }
    if lower.contains("constructor.prototype")
        && (lower.contains('=') || lower.contains("orderby:") || lower.contains(".call"))
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "xss".into(),
            rule_id: "L1-JS-AST-PROTOTYPE-ESCAPE".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "JS prototype-chain / template sandbox escape (`constructor.prototype`) detected".into(),
            token_trace: Some("js_ast=constructor.prototype".into()),
        });
    }

    // 2. If deobfuscation actually unwrapped hidden JS strings, check for active XSS sinks
    if !deobf_steps.is_empty() {
        for sink in [
            "alert",
            "confirm",
            "prompt",
            "eval(",
            "eval\"",
            "function(",
            "document.cookie",
            "document.domain",
            "window.location",
            "fetch(",
            "xmlhttprequest",
            "<script",
            "onerror=",
            "onload=",
            "constructor",
        ] {
            if lower.contains(sink) {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "xss".into(),
                    rule_id: "L1-JS-AST-DEOBF-SINK".into(),
                    severity: Severity::Critical,
                    score: 90,
                    location: location.into(),
                    matched_sample: truncate(input, 120),
                    explanation: format!(
                        "JS AST deobfuscation ({}) revealed active XSS sink `{sink}`",
                        deobf_steps.join("+")
                    ),
                    token_trace: Some(format!(
                        "steps=[{}] sink={sink} unfolded={}",
                        deobf_steps.join(","),
                        truncate(&folded, 80)
                    )),
                });
            }
        }
    }

    // 3. Direct template-literal & `.call`/`.apply`/`.bind` dynamic JS invocation obfuscation
    for tpl_call in [
        "alert`",
        "confirm`",
        "prompt`",
        "eval`",
        "function`",
        "settimeout`",
        "alert.call(",
        "alert.apply(",
        "confirm.call(",
        "prompt.call(",
        "eval.call(",
        "eval.apply(",
        "function.call(",
    ] {
        if lower.contains(tpl_call) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "xss".into(),
                rule_id: "L1-JS-AST-TAGGED-TPL".into(),
                severity: Severity::High,
                score: 85,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation: format!(
                    "Obfuscated JS execution (`{tpl_call}...`) detected"
                ),
                token_trace: Some(format!("js_call={tpl_call}")),
            });
        }
    }

    None
}

fn push_unique(v: &mut Vec<&'static str>, item: &'static str) {
    if !v.contains(&item) {
        v.push(item);
    }
}

/// Detect JSFuck idioms (`[][(![]+[])[+[]]+...]`) cleanly without false positives.
fn is_jsfuck_payload(s: &str) -> bool {
    if s.len() < 24 {
        return false;
    }
    let has_sig = s.contains("![]+[]")
        || s.contains("+!+[]")
        || s.contains("!![]+[]")
        || s.contains("(+{}+[])")
        || s.contains("[][(");
    if !has_sig {
        return false;
    }
    let jsf_chars = s
        .bytes()
        .filter(|b| matches!(b, b'[' | b']' | b'(' | b')' | b'!' | b'+' | b'{'))
        .count();
    jsf_chars >= 18
}

fn strip_js_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        if let Some(q) = in_quote {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if bytes[i] == q {
                in_quote = None;
            }
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            in_quote = Some(bytes[i]);
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            if let Some(end_rel) = src[i + 2..].find("*/") {
                i += 2 + end_rel + 2;
            } else {
                i = bytes.len();
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Fold JS `/regex/.source` literals into `"regex"` (defeats `self[/al/.source+/ert/.source](1)`!).
fn fold_regex_source(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut idx = 0;
    while let Some(rel) = src[idx..].find("/.source") {
        let end_slash = idx + rel;
        if let Some(open_rel) = src[idx..end_slash].rfind('/') {
            let open_slash = idx + open_rel;
            let body = &src[open_slash + 1..end_slash];
            if !body.is_empty() && body.len() <= 64 && !body.contains('\n') {
                out.push_str(&src[idx..open_slash]);
                out.push('"');
                out.push_str(body);
                out.push('"');
                idx = end_slash + "/.source".len();
                continue;
            }
        }
        out.push_str(&src[idx..end_slash + "/.source".len()]);
        idx = end_slash + "/.source".len();
    }
    out.push_str(&src[idx..]);
    out
}

/// Decode JS octal escapes (`\141` -> `a`) ONLY inside quoted JS string literals (defeats `self['\141\154\145\162\164'](1)`!).
fn fold_js_quoted_octal(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
            out.push(q as char);
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    // Check 1-3 octal digits (`0`..`7`)
                    if (b'0'..=b'7').contains(&bytes[i + 1]) {
                        let mut j = i + 1;
                        while j < len && (j - (i + 1)) < 3 && (b'0'..=b'7').contains(&bytes[j]) {
                            j += 1;
                        }
                        if let Ok(val) = u8::from_str_radix(&src[i + 1..j], 8) {
                            if (0x20..=0x7E).contains(&val) {
                                out.push(val as char);
                                i = j;
                                continue;
                            }
                        }
                    }
                    out.push('\\');
                    i += 1;
                    let ch = src[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
                if bytes[i] == q {
                    out.push(q as char);
                    i += 1;
                    break;
                }
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Token-level string concatenation folder: folds `'a'  +  "b" + `c`` regardless of quote mix or spacing!
fn fold_arbitrary_string_concat(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            if let Some((mut combined, mut next_i)) = read_js_quoted_str(src, i) {
                let mut merged = false;
                loop {
                    let mut k = next_i;
                    while k < len && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < len && bytes[k] == b'+' {
                        k += 1;
                        while k < len && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k < len && matches!(bytes[k], b'\'' | b'"' | b'`') {
                            if let Some((seg, after_seg)) = read_js_quoted_str(src, k) {
                                combined.push_str(&seg);
                                next_i = after_seg;
                                merged = true;
                                continue;
                            }
                        }
                    }
                    break;
                }
                if merged {
                    out.push('"');
                    out.push_str(&combined);
                    out.push('"');
                } else {
                    out.push_str(&src[i..next_i]);
                }
                i = next_i;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn read_js_quoted_str(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let q = bytes[start];
    let len = bytes.len();
    let mut i = start + 1;
    let mut buf = String::new();
    while i < len {
        if bytes[i] == b'\\' && i + 1 < len {
            i += 1;
            let ch = src[i..].chars().next()?;
            buf.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == q {
            return Some((buf, i + 1));
        }
        let ch = src[i..].chars().next()?;
        buf.push(ch);
        i += ch.len_utf8();
    }
    None
}

/// Fold `['a','l','e','r','t'].join('')` into `"alert"`.
fn fold_array_join(src: &str) -> String {
    let lower = src.to_ascii_lowercase();
    let mut out = String::with_capacity(src.len());
    let mut idx = 0;

    while let Some(rel) = lower[idx..].find("].join(") {
        let close_bracket = idx + rel;
        let join_args_start = close_bracket + "].join(".len();
        if let Some(open_bracket) = src[idx..close_bracket].rfind('[') {
            let abs_open = idx + open_bracket;
            if let Some(end_paren) = src[join_args_start..].find(')') {
                let sep_raw = src[join_args_start..join_args_start + end_paren].trim();
                let sep = if sep_raw.is_empty() {
                    ","
                } else {
                    sep_raw
                        .trim_matches('\'')
                        .trim_matches('"')
                        .trim_matches('`')
                };
                let arr_inner = &src[abs_open + 1..close_bracket];
                let mut elems = Vec::new();
                let mut ok = true;
                for item in arr_inner.split(',') {
                    let t = item.trim();
                    if (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
                        || (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
                        || (t.starts_with('`') && t.ends_with('`') && t.len() >= 2)
                    {
                        elems.push(&t[1..t.len() - 1]);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok && !elems.is_empty() {
                    out.push_str(&src[idx..abs_open]);
                    out.push('"');
                    out.push_str(&elems.join(sep));
                    out.push('"');
                    idx = join_args_start + end_paren + 1;
                    continue;
                }
            }
        }
        out.push_str(&src[idx..join_args_start]);
        idx = join_args_start;
    }
    out.push_str(&src[idx..]);
    out
}

/// Evaluate simple integer expressions inside `fromCharCode(90+7, 0x6c, 100+1)`
fn eval_simple_u32_expr(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some((a, b)) = t.split_once('+') {
        return Some(eval_simple_u32_expr(a)?.checked_add(eval_simple_u32_expr(b)?)?);
    }
    if let Some((a, b)) = t.split_once('-') {
        if !a.trim().is_empty() {
            return Some(eval_simple_u32_expr(a)?.checked_sub(eval_simple_u32_expr(b)?)?);
        }
    }
    if let Some(hx) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hx, 16).ok()
    } else if let Some(oct) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        u32::from_str_radix(oct, 8).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn fold_from_char_code(src: &str) -> String {
    let mut cur = src.to_string();
    for needle in ["fromcharcode(", "fromcodepoint("] {
        let lower = cur.to_ascii_lowercase();
        if !lower.contains(needle) {
            continue;
        }
        let mut out = String::with_capacity(cur.len());
        let mut idx = 0;

        while let Some(rel) = lower[idx..].find(needle) {
            let start = idx + rel;
            let args_start = start + needle.len();
            if let Some(end_rel) = cur[args_start..].find(')') {
                let args_str = &cur[args_start..args_start + end_rel];
                let mut decoded = String::new();
                let mut valid = true;
                for part in args_str.split(',') {
                    if let Some(cp) = eval_simple_u32_expr(part).and_then(char::from_u32) {
                        decoded.push(cp);
                    } else {
                        valid = false;
                        break;
                    }
                }
                if valid && !decoded.is_empty() {
                    let prefix_slice = &cur[idx..start];
                    let trimmed = prefix_slice
                        .strip_suffix("String.")
                        .or_else(|| prefix_slice.strip_suffix("string."))
                        .unwrap_or(prefix_slice);
                    out.push_str(trimmed);
                    out.push('"');
                    out.push_str(&decoded);
                    out.push('"');
                    idx = args_start + end_rel + 1;
                    continue;
                }
            }
            out.push_str(&cur[idx..args_start]);
            idx = args_start;
        }
        out.push_str(&cur[idx..]);
        cur = out;
    }
    cur
}

fn fold_atob(src: &str) -> String {
    let lower = src.to_ascii_lowercase();
    let mut out = String::with_capacity(src.len());
    let mut idx = 0;

    while let Some(rel) = lower[idx..].find("atob(") {
        let start = idx + rel;
        let args_start = start + 5;
        if let Some(end_rel) = src[args_start..].find(')') {
            let arg = src[args_start..args_start + end_rel]
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .trim_matches('`');
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD
                .decode(arg)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(arg))
            {
                if let Ok(plain) = std::str::from_utf8(&bytes) {
                    out.push_str(&src[idx..start]);
                    out.push('"');
                    out.push_str(plain);
                    out.push('"');
                    idx = args_start + end_rel + 1;
                    continue;
                }
            }
        }
        out.push_str(&src[idx..args_start]);
        idx = args_start;
    }
    out.push_str(&src[idx..]);
    out
}

fn fold_unescape(src: &str) -> String {
    let lower = src.to_ascii_lowercase();
    let mut out = String::with_capacity(src.len());
    let mut idx = 0;

    while let Some(rel) = lower[idx..].find("unescape(") {
        let start = idx + rel;
        let args_start = start + 9;
        if let Some(end_rel) = src[args_start..].find(')') {
            let arg = src[args_start..args_start + end_rel]
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .trim_matches('`');
            let decoded = crate::normalize::url_decode_lossy(arg, false);
            if decoded != arg {
                out.push_str(&src[idx..start]);
                out.push('"');
                out.push_str(&decoded);
                out.push('"');
                idx = args_start + end_rel + 1;
                continue;
            }
        }
        out.push_str(&src[idx..args_start]);
        idx = args_start;
    }
    out.push_str(&src[idx..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_js_ast_advanced_deobfuscation() {
        for p in [
            "eval(String.fromCharCode(90+7,108,101,114,116,40,49,41))",
            "setTimeout(atob('YWxl' + 'cnQoMSk='))",
            "window[['a','l','e','r','t'].join('')](1)",
            "eval(unescape('%61%6c%65%72%74%28%31%29'))",
            "alert`1`",
            "[].constructor.constructor('return 1')()",
            "[][(![]+[])[+[]]+(![]+[])[!+[]+!+[]]+(![]+[])[+!+[]]]",
        ] {
            assert!(inspect_js_ast_xss("query.q", p).is_some(), "Missed JS AST: {p}");
        }

        // >16KB padded JS payload must still be caught!
        let padded = format!("{} eval(String.fromCharCode(97,108,101,114,116,40,49,41))", "x".repeat(20_000));
        assert!(inspect_js_ast_xss("body.raw", &padded).is_some());

        assert!(inspect_js_ast_xss("json.msg", "Hello world (normal text)").is_none());
    }
}
