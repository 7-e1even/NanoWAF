use crate::normalize::truncate;
use crate::types::{Finding, Layer, Severity};

/// WHATWG-aligned HTML5 Tag/Attribute State-Machine + URI/CSS/JS-Breakout XSS Analyzer (V2).
///
/// Key guarantees:
/// - Quote-aware HTML5 attribute tokenizer (cannot be fooled by `>` inside quoted attrs or `/` separators)
/// - Never early-returns past bracket/global JS invocation (`top['alert']('XSS')` without `=` or `<`!)
/// - Zero-FP on incomplete `<script` search prefixes, `javascript:void 0;`, and React JSX `onClick={(e) => ...}`
pub fn inspect_xss(location: &str, input: &str) -> Option<Finding> {
    if input.len() < 4 {
        return None;
    }

    // Zero-allocation byte pre-check covering ALL XSS surfaces before lowercasing
    if !input
        .bytes()
        .any(|b| matches!(b, b'<' | b':' | b'=' | b'[' | b'('))
    {
        return None;
    }

    let lower = input.to_ascii_lowercase();

    // Refine pre-check for colon-only strings without executable URI schemes
    if !lower.contains('<')
        && !lower.contains('=')
        && !lower.contains('[')
        && !lower.contains('(')
        && !lower.contains("javascript:")
        && !lower.contains("vbscript:")
        && !lower.contains("livescript:")
        && !lower.contains("data:")
    {
        return None;
    }

    // 1. Dangerous executable URI schemes (ignore benign no-ops & plain prose titles like `JavaScript: Basics of JavaScript Language`)
    for scheme in ["javascript:", "vbscript:", "livescript:"] {
        if let Some((pos, tail)) = find_scheme_and_tail_ignoring_ws(&lower, scheme) {
            let trimmed_tail = tail.trim();
            let benign_noop = trimmed_tail.is_empty()
                || trimmed_tail == ";"
                || trimmed_tail.starts_with("void(0)")
                || trimmed_tail.starts_with("void( 0 )")
                || trimmed_tail.starts_with("void 0")
                || trimmed_tail.starts_with("void(false)")
                || trimmed_tail.starts_with(";\"")
                || trimmed_tail.starts_with(";'")
                || trimmed_tail.starts_with(";\\");
            let in_html_attr = lower.contains('<')
                || lower.contains("href=")
                || lower.contains("src=")
                || lower.contains("action=");
            let looks_like_prose_title = scheme == "javascript:"
                && !in_html_attr
                && tail.starts_with(' ')
                && trimmed_tail.contains(' ')
                && !trimmed_tail.bytes().any(|b| {
                    matches!(
                        b,
                        b'(' | b')' | b'=' | b';' | b'.' | b'[' | b']' | b'{' | b'}' | b'`' | b'/' | b'\\' | b'%' | b'&' | b'+' | b'!' | b'~' | b'$' | b'?' | b'\'' | b'"'
                    )
                })
                && !contains_xss_sink_token(trimmed_tail);
            if !benign_noop && !looks_like_prose_title {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "xss".into(),
                    rule_id: "L1-XSS-URI-SCHEME".into(),
                    severity: Severity::Critical,
                    score: 85,
                    location: location.into(),
                    matched_sample: truncate(&input[pos.min(input.len())..], 100),
                    explanation: format!("Executable URI scheme `{scheme}` detected"),
                    token_trace: Some(format!("scheme={scheme}")),
                });
            }
        }
    }
    if lower.contains("data:text/html") || lower.contains("data:image/svg+xml") {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "xss".into(),
            rule_id: "L1-XSS-DATA-URI".into(),
            severity: Severity::High,
            score: 80,
            location: location.into(),
            matched_sample: truncate(input, 100),
            explanation: "Active HTML/SVG data: URI payload detected".into(),
            token_trace: Some("scheme=data:text/html|svg".into()),
        });
    }

    // 2. WHATWG-aligned quote-aware HTML5 tag & attribute state machine
    if lower.contains('<') {
        if let Some(f) = scan_html5_tags(location, input, &lower) {
            return Some(f);
        }
        // 2B. Sanitizer-strip mutation XSS (mXSS): detect dummy inline tags nested INSIDE an open
        // HTML tag's attribute region (e.g. `<x a="1" o<x>nfocus=alert(1)>` -> `<x a="1" onfocus=alert(1)>`)
        if lower.contains('>') && lower.contains('=') {
            if let Some(collapsed) = collapse_nested_inline_tags(&lower) {
                if let Some(f) = scan_html5_tags(location, input, &collapsed) {
                    return Some(f);
                }
                if let Some(ev) = find_event_handler(&collapsed) {
                    return Some(Finding {
                        layer: Layer::L1WebSemantic,
                        category: "xss".into(),
                        rule_id: "L1-XSS-MXSS-NESTED-TAG".into(),
                        severity: Severity::Critical,
                        score: 90,
                        location: location.into(),
                        matched_sample: truncate(input, 100),
                        explanation: format!(
                            "Sanitizer-strip nested-tag mXSS concealing event handler `{ev}=` detected"
                        ),
                        token_trace: Some(format!("mxss_event={ev}=")),
                    });
                }
            }
        }
    }

    // 3. HTML attribute / tag breakout without a full valid `<tag ...>` (e.g. `" autofocus onfocus="alert(1)`, `> onerror=alert(1)`)
    if (lower.contains('"')
        || lower.contains('\'')
        || lower.contains('`')
        || lower.contains("*/")
        || lower.contains('>')
        || lower.contains('<'))
        && find_event_handler(&lower).is_some()
    {
        if let Some(ev) = find_event_handler(&lower) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "xss".into(),
                rule_id: "L1-XSS-ATTR-BREAKOUT".into(),
                severity: Severity::High,
                score: 80,
                location: location.into(),
                matched_sample: truncate(input, 100),
                explanation: format!("HTML attribute breakout with event handler `{ev}=` detected"),
                token_trace: Some(format!("attr_breakout={ev}=")),
            });
        }
    }

    // 4. CSS expression() XSS
    if lower.contains("expression(")
        && (lower.contains("alert") || lower.contains("eval") || lower.contains("style"))
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "xss".into(),
            rule_id: "L1-XSS-CSS-EXPR".into(),
            severity: Severity::High,
            score: 80,
            location: location.into(),
            matched_sample: truncate(input, 100),
            explanation: "CSS expression() XSS execution payload detected".into(),
            token_trace: Some("css=expression()".into()),
        });
    }

    // 5. JS obfuscated global bracket access & JSFuck (`top['alert']('XSS')`, `window['ale'+'rt']`, `frames[(+{}+[])...]`)
    // Strictly inspect the bracket index expression itself (NOT unrelated `this[i]` paired with `function()` elsewhere!)
    if lower.contains('[') {
        let deobf = fold_js_obfuscation(&lower);
        if let Some(bracket_hit) = find_dangerous_global_bracket_access(&deobf) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "xss".into(),
                rule_id: "L1-XSS-JS-OBF".into(),
                severity: Severity::Critical,
                score: 85,
                location: location.into(),
                matched_sample: truncate(input, 100),
                explanation: format!(
                    "Obfuscated JavaScript global bracket / JSFuck XSS execution (`{bracket_hit}`) detected"
                ),
                token_trace: Some(format!("bracket_sink={bracket_hit}")),
            });
        }
    }

    // 5.5 Modern JS XSS idioms: optional chaining (`alert?.(`), grouped invocation (`(alert)(`),
    // and prototype-pollution constructor chains (`__proto__[...]=...constructor(`)
    for idiom in [
        "alert?.(",
        "confirm?.(",
        "prompt?.(",
        "eval?.(",
        "(alert)(",
        "(confirm)(",
        "(prompt)(",
        "(eval)(",
    ] {
        if lower.contains(idiom) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "xss".into(),
                rule_id: "L1-XSS-JS-CALL".into(),
                severity: Severity::Critical,
                score: 85,
                location: location.into(),
                matched_sample: truncate(input, 100),
                explanation: format!("JavaScript execution idiom `{idiom}` detected"),
                token_trace: Some(format!("js_call={idiom}")),
            });
        }
    }
    if (lower.contains("__proto__[") || lower.contains("constructor[prototype]"))
        && (lower.contains(".constructor(") || lower.contains("alert(") || lower.contains("eval("))
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "xss".into(),
            rule_id: "L1-XSS-PROTO-GADGET".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 100),
            explanation: "Prototype pollution paired with JS constructor/execution gadget detected"
                .into(),
            token_trace: Some("proto_gadget".into()),
        });
    }

    // 6. JS string/statement breakout paired with DOM/execution sink
    let has_js_breakout = lower.contains("'-")
        || lower.contains("\"-")
        || lower.contains("';")
        || lower.contains("\";")
        || lower.contains("');")
        || lower.contains("\");")
        || lower.contains("\"));")
        || lower.contains("'));")
        || lower.contains("${")
        || lower.contains("top['")
        || lower.contains("window['")
        || lower.contains("self['")
        || lower.contains("globalthis['");
    if has_js_breakout
        && [
            "alert(",
            "alert'",
            "alert`",
            "confirm(",
            "prompt(",
            "eval(",
            "document.cookie",
            "document.domain",
            "window.location",
            "fromcharcode(",
        ]
        .iter()
        .any(|sink| lower.contains(sink))
    {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "xss".into(),
            rule_id: "L1-XSS-JS-BREAKOUT".into(),
            severity: Severity::High,
            score: 80,
            location: location.into(),
            matched_sample: truncate(input, 100),
            explanation: "JavaScript context breakout paired with execution/DOM sink detected"
                .into(),
            token_trace: Some("js_breakout+sink".into()),
        });
    }

    None
}

#[derive(Debug)]
struct HtmlAttr<'a> {
    name: &'a str,
    value: &'a str,
    quoted: bool,
    has_eq: bool,
}

/// Quote-aware HTML5 tag & attribute scanner (tracks `"..."` and `'...'` so `>` inside attributes cannot break out).
fn scan_html5_tags(location: &str, input: &str, lower: &str) -> Option<Finding> {
    let bytes = lower.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let tag_start = i;
        i += 1;
        if i >= len {
            break;
        }

        // Skip standard HTML comments `<!-- ... -->` (don't skip unclosed comments or conditional directives)
        if lower[i..].starts_with("!--") {
            if let Some(end_c) = lower[i + 3..].find("-->") {
                i += 3 + end_c + 3;
                continue;
            }
        }

        let is_closing = bytes[i] == b'/';
        if is_closing {
            i += 1;
        }

        let name_start = i;
        while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b':')
        {
            i += 1;
        }
        let tag_name = &lower[name_start..i];
        if tag_name.is_empty() {
            continue;
        }

        // Parse attributes with quote-aware state machine until unquoted `>` or EOF
        let mut attrs: Vec<HtmlAttr<'_>> = Vec::new();
        let mut closed = false;

        while i < len {
            // Skip whitespace and `/` attribute separators (HTML5 allows `<svg/onload=...>`)
            while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/' || bytes[i] == 0x0c) {
                i += 1;
            }
            if i >= len {
                break;
            }
            if bytes[i] == b'>' {
                closed = true;
                i += 1;
                break;
            }
            if bytes[i] == b'<' {
                // Broken unclosed tag before next tag
                break;
            }

            let an_start = i;
            while i < len
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'=' | b'>' | b'/' | b'<' | 0x0c)
            {
                i += 1;
            }
            let attr_name = &lower[an_start..i];
            if attr_name.is_empty() {
                i += 1;
                continue;
            }

            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }

            let (attr_val, quoted, has_eq) = if i < len && bytes[i] == b'=' {
                i += 1;
                while i < len && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let q = bytes[i];
                    i += 1;
                    let v_start = i;
                    while i < len && bytes[i] != q {
                        i += 1;
                    }
                    let v = &lower[v_start..i];
                    if i < len && bytes[i] == q {
                        i += 1;
                    }
                    (v, true, true)
                } else {
                    let v_start = i;
                    while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                    (&lower[v_start..i], false, true)
                }
            } else {
                ("", false, false)
            };

            attrs.push(HtmlAttr {
                name: attr_name,
                value: attr_val,
                quoted,
                has_eq,
            });
            if attrs.len() >= 32 {
                break;
            }
        }

        // A. Dangerous executable HTML tags (including XML-namespaced `<x:script>` / `<xhtml:script>`)
        let local_tag = tag_name.rsplit(':').next().unwrap_or(tag_name);
        if matches!(
            local_tag,
            "script" | "iframe" | "object" | "embed" | "applet" | "base" | "frameset"
        ) {
            // Require valid tag grammar:
            // - either has at least one explicit `attr=val`,
            // - OR is closed with `>` AND doesn't contain prose words/punctuation masquerading as valueless attrs
            //   (e.g. `<script  ability, but it > the capabilities...`)!
            let has_explicit_attr = attrs.iter().any(|a| a.has_eq);
            let prose_fake_attrs = !has_explicit_attr
                && attrs.len() >= 2
                && attrs.iter().any(|a| {
                    a.name.contains(',')
                        || !matches!(a.name, "async" | "defer" | "nomodule" | "crossorigin" | "sandbox")
                });
            let valid_tag = has_explicit_attr || (closed && !prose_fake_attrs);
            if valid_tag {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "xss".into(),
                    rule_id: "L1-XSS-EXEC-TAG".into(),
                    severity: Severity::Critical,
                    score: 90,
                    location: location.into(),
                    matched_sample: truncate(&input[tag_start..], 100),
                    explanation: format!("Dangerous executable HTML tag `<{tag_name}>` detected"),
                    token_trace: Some(format!("tag=<{tag_name}> closed={closed} attrs={}", attrs.len())),
                });
            }
        }

        // B. Inline event handlers `on[a-z]{3,32}=...`
        for attr in &attrs {
            if is_html_event_attr(attr.name) && !attr.value.is_empty() {
                // Distinguish benign React/TSX JSX callbacks (`<a onClick={(e) => e.preventDefault()}>`)
                // from executable HTML event handlers!
                let is_benign_jsx_callback = !attr.quoted
                    && attr.value.starts_with('{')
                    && !contains_xss_sink_token(attr.value);
                if !is_benign_jsx_callback {
                    return Some(Finding {
                        layer: Layer::L1WebSemantic,
                        category: "xss".into(),
                        rule_id: "L1-XSS-TAG-EVENT".into(),
                        severity: Severity::Critical,
                        score: 90,
                        location: location.into(),
                        matched_sample: truncate(&input[tag_start..], 100),
                        explanation: format!(
                            "HTML tag `<{tag_name}>` with inline event handler `{}=` detected",
                            attr.name
                        ),
                        token_trace: Some(format!("tag=<{tag_name}> attr={}=", attr.name)),
                    });
                }
            }

            // C. Dangerous attributes (`srcdoc`, `formaction`, `style` with expression/javascript)
            if matches!(attr.name, "srcdoc" | "formaction") && !attr.value.is_empty() {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "xss".into(),
                    rule_id: "L1-XSS-SRCDOC".into(),
                    severity: Severity::High,
                    score: 85,
                    location: location.into(),
                    matched_sample: truncate(&input[tag_start..], 100),
                    explanation: format!(
                        "HTML tag `<{tag_name}>` with executable `{}` attribute",
                        attr.name
                    ),
                    token_trace: Some(format!("tag=<{tag_name}> attr={}", attr.name)),
                });
            }

            if attr.name == "style"
                && (attr.value.contains("expression(")
                    || attr.value.contains("javascript:")
                    || attr.value.contains("@import"))
            {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "xss".into(),
                    rule_id: "L1-XSS-CSS-ATTR".into(),
                    severity: Severity::High,
                    score: 80,
                    location: location.into(),
                    matched_sample: truncate(&input[tag_start..], 100),
                    explanation: format!("HTML tag `<{tag_name}>` with active CSS style payload"),
                    token_trace: Some(format!("tag=<{tag_name}> attr=style")),
                });
            }

            // C2. HTML5 anchor download of active web documents (`<a download="x.html">`)
            if matches!(local_tag, "a" | "area")
                && attr.name == "download"
                && [".html", ".htm", ".shtml", ".svg", ".xhtml", ".js"]
                    .iter()
                    .any(|ext| attr.value.trim().ends_with(ext))
            {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "xss".into(),
                    rule_id: "L1-XSS-DOWNLOAD-HTML".into(),
                    severity: Severity::High,
                    score: 80,
                    location: location.into(),
                    matched_sample: truncate(&input[tag_start..], 100),
                    explanation: format!(
                        "HTML tag `<{tag_name}>` forces active web document download (`download={}`)",
                        attr.value
                    ),
                    token_trace: Some(format!("tag=<{tag_name}> attr=download")),
                });
            }

            // C3. Legacy HTML dangling-markup / external resource `background` attribute injection
            if matches!(local_tag, "body" | "table" | "td" | "tr")
                && attr.name == "background"
                && (attr.value.starts_with("//")
                    || attr.value.starts_with("javascript:")
                    || attr.value.starts_with("vbscript:"))
            {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "xss".into(),
                    rule_id: "L1-XSS-BG-INJ".into(),
                    severity: Severity::High,
                    score: 80,
                    location: location.into(),
                    matched_sample: truncate(&input[tag_start..], 100),
                    explanation: format!(
                        "HTML tag `<{tag_name}>` injects external/active `background` URL attribute"
                    ),
                    token_trace: Some(format!("tag=<{tag_name}> attr=background")),
                });
            }
        }

        // D. Active SVG / MathML / Meta vector tags
        if matches!(tag_name, "svg" | "math" | "meta" | "animate" | "set") {
            let has_active_attr = attrs.iter().any(|a| {
                matches!(
                    a.name,
                    "http-equiv" | "xlink:href" | "attributename" | "values" | "to" | "from"
                ) && !a.value.is_empty()
                    && (a.name != "values" && a.name != "to" && a.name != "from"
                        || a.value.contains("javascript:")
                        || a.value.contains("alert")
                        || a.value.contains("eval"))
            });
            if has_active_attr {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "xss".into(),
                    rule_id: "L1-XSS-ACTIVE-SVG".into(),
                    severity: Severity::High,
                    score: 80,
                    location: location.into(),
                    matched_sample: truncate(&input[tag_start..], 100),
                    explanation: format!(
                        "Active vector/meta tag `<{tag_name}>` with executable attribute detected"
                    ),
                    token_trace: Some(format!("tag=<{tag_name}>")),
                });
            }
        }
    }

    None
}

fn is_html_event_attr(name: &str) -> bool {
    name.len() >= 5
        && name.len() <= 34
        && name.starts_with("on")
        && name.bytes().all(|b| b.is_ascii_alphabetic())
}

fn contains_xss_sink_token(s: &str) -> bool {
    [
        "alert",
        "confirm",
        "prompt",
        "eval",
        "function",
        "document.cookie",
        "document.domain",
        "location",
        "fetch(",
        "fromcharcode",
        "atob(",
        "constructor",
        "import(",
        "javascript:",
    ]
    .iter()
    .any(|k| s.contains(k))
}

fn find_scheme_and_tail_ignoring_ws(lower: &str, scheme: &str) -> Option<(usize, String)> {
    if let Some(p) = lower.find(scheme) {
        return Some((p, lower[p + scheme.len()..].to_string()));
    }
    // Strip WHATWG URL C0 controls (0x00..=0x1F) including tab/CR/LF
    let compact: String = lower
        .chars()
        .filter(|&c| (c as u32) >= 0x20)
        .collect();
    compact
        .find(scheme)
        .map(|p| (p, compact[p + scheme.len()..].to_string()))
}

/// Collapse dummy short tags (`<x>`, `</x>`, `<b>`) nested directly inside an open HTML tag's attribute
/// section (classic sanitizer-strip mutation XSS such as `<x ... o<x>nfocus=alert(1)>`).
/// Returns `None` with zero work unless an inner `<[a-z]{1,4}>` actually appears before a tag's closing `>`.
fn collapse_nested_inline_tags(lower: &str) -> Option<String> {
    let bytes = lower.as_bytes();
    let len = bytes.len();
    let mut out = String::new();
    let mut i = 0usize;
    let mut in_tag = false;
    let mut changed = false;

    while i < len {
        let b = bytes[i];
        if !in_tag {
            if b == b'<' && i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'/') {
                in_tag = true;
            }
            let ch = lower[i..].chars().next().unwrap();
            if changed {
                out.push(ch);
            }
            i += ch.len_utf8();
            continue;
        }
        if b == b'>' {
            in_tag = false;
            if changed {
                out.push('>');
            }
            i += 1;
            continue;
        }
        // Inside an unclosed `<tag ...>`: strip nested short dummy tag `<[a-z]{1,4}>` or `</[a-z]{1,4}>`
        // (even if preceded by an unclosed quote like `<x " o<x>nfocus=...>`)
        if b == b'<' {
            let mut j = i + 1;
            if j < len && bytes[j] == b'/' {
                j += 1;
            }
            let name_start = j;
            while j < len && bytes[j].is_ascii_alphabetic() && (j - name_start) <= 4 {
                j += 1;
            }
            if j > name_start && (j - name_start) <= 4 && j < len && bytes[j] == b'>' {
                if !changed {
                    out.reserve(len);
                    out.push_str(&lower[..i]);
                    changed = true;
                }
                i = j + 1;
                continue;
            }
        }
        let ch = lower[i..].chars().next().unwrap();
        if changed {
            out.push(ch);
        }
        i += ch.len_utf8();
    }

    if changed { Some(out) } else { None }
}

/// Strip JS inline comments `/*...*/` and fold simple string concatenations `'a'+'b'` / `"a"+"b"`.
fn fold_js_obfuscation(lower: &str) -> String {
    let mut no_comment = String::with_capacity(lower.len());
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            if let Some(end_rel) = lower[i + 2..].find("*/") {
                i += 2 + end_rel + 2;
            } else {
                i = bytes.len();
            }
            continue;
        }
        let ch = lower[i..].chars().next().unwrap();
        no_comment.push(ch);
        i += ch.len_utf8();
    }
    no_comment
        .replace("'+'", "")
        .replace("\"+\"", "")
        .replace("' + '", "")
        .replace("\" + \"", "")
}

/// Inspect the actual bracket index `[...]` right after a global JS object (`window[...]`, `top[...]`, `self[...]`, etc.).
/// Prevents false positives on benign JS utility functions like `function(){...json[this[i]]...}`!
fn find_dangerous_global_bracket_access(deobf: &str) -> Option<String> {
    const GLOBALS: &[&str] = &[
        "window[",
        "self[",
        "top[",
        "parent[",
        "frames[",
        "globalthis[",
        "document[",
        "this[",
    ];
    const SINKS: &[&str] = &[
        "alert",
        "confirm",
        "prompt",
        "eval",
        "settimeout",
        "setinterval",
        "cookie",
        "domain",
        "location",
        "constructor",
        "fromcharcode",
        "atob",
        "write",
        "fetch",
        "+{}+[]",
        "![]+[]",
        "+!![]",
        "!+[]",
    ];
    let bytes = deobf.as_bytes();
    for g in GLOBALS {
        let mut search = 0;
        while let Some(rel) = deobf[search..].find(g) {
            let abs = search + rel;
            let boundary_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
            if boundary_ok {
                let open = abs + g.len() - 1;
                // Find balanced closing ']'
                let mut depth = 0usize;
                let mut close_pos = None;
                for (off, &b) in bytes[open..].iter().enumerate().take(256) {
                    if b == b'[' {
                        depth += 1;
                    } else if b == b']' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            close_pos = Some(open + off);
                            break;
                        }
                    }
                }
                if let Some(cp) = close_pos {
                    let inside = &deobf[open + 1..cp];
                    if let Some(sink) = SINKS.iter().find(|&&s| inside.contains(s)) {
                        return Some(format!("{}{sink}]", g));
                    }
                }
            }
            search = abs + g.len();
        }
    }
    None
}

fn find_event_handler(s: &str) -> Option<&'static str> {
    const EVENTS: &[&str] = &[
        "onerror",
        "onload",
        "onclick",
        "onmouseover",
        "onmouseenter",
        "onmousemove",
        "onmouseout",
        "onmousedown",
        "onmouseup",
        "onfocus",
        "onfocusin",
        "onfocusout",
        "onblur",
        "oninput",
        "onchange",
        "onsubmit",
        "onreset",
        "onselect",
        "onkeydown",
        "onkeyup",
        "onkeypress",
        "onwheel",
        "onscroll",
        "onresize",
        "oncopy",
        "oncut",
        "onpaste",
        "ondrag",
        "ondrop",
        "oncontextmenu",
        "onanimationstart",
        "onanimationend",
        "ontransitionend",
        "ontoggle",
        "onpointerenter",
        "onpointerover",
        "onpointerdown",
        "onpointerup",
        "onpointermove",
        "onauxclick",
        "onbeforeinput",
        "onbegin",
        "onpageshow",
        "onhashchange",
        "onpopstate",
        "onunload",
        "onbeforeunload",
        "onplay",
        "onended",
        "oncanplay",
        "onstart",
        "onfinish",
        "oncontentvisibilityautostatechange",
    ];
    let bytes = s.as_bytes();
    for &ev in EVENTS {
        let mut search_from = 0;
        while let Some(pos) = s[search_from..].find(ev) {
            let abs = search_from + pos;
            let boundary_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
            let after = abs + ev.len();
            let mut j = after;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if boundary_ok && j < bytes.len() && bytes[j] == b'=' {
                // Skip benign React/TSX JSX callbacks `onClick={(e) => ...}` without XSS sinks
                let mut k = j + 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b'{' {
                    let preview = &s[k..(k + 80).min(s.len())];
                    if !contains_xss_sink_token(preview) {
                        search_from = abs + ev.len();
                        continue;
                    }
                }
                return Some(ev);
            }
            search_from = abs + ev.len();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xss_bypasses_and_zero_fp() {
        for atk in [
            "<script>alert(1)</script>",
            "<svg/onload=alert(1)>",
            "<a title=\"a>b\" onclick=alert(1)>x</a>",
            "<a href=\"#\" download=\"page.html\">Click</a>",
            "<body background=\"//example.test/?x\">",
            "<x a=\"1\" o<x>nfocus=alert(1)>",
            "> onerror=alert(1) <",
            "java\x01script:alert(1)",
            "top['alert']('XSS');//",
            "window['ale'+'rt'](1)",
            "javascript:alert(1)",
            "\" autofocus onfocus=\"alert(1)",
        ] {
            assert!(inspect_xss("query.q", atk).is_some(), "Missed XSS: {atk}");
        }

        for benign in [
            "1<script",
            "javascript:void 0;",
            "javascript:void(0)",
            "<a href=\"/report.pdf\" download=\"report.pdf\">Download PDF</a>",
            "<a onClick={(e) => e.preventDefault()}>Hover me</a>",
            "When x < 10 and y > 2",
        ] {
            assert!(
                inspect_xss("query.q", benign).is_none(),
                "Unexpected XSS FP on benign: {benign}"
            );
        }
    }
}
