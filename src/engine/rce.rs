use crate::normalize::truncate;
use crate::types::{Finding, Layer, Severity};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::sync::OnceLock;

const RCE_IDIOMS: &[(&str, &str, &str)] = &[
    ("/dev/tcp/", "L1-RCE-DEVTCP", "Bash /dev/tcp reverse shell idiom"),
    ("/dev/udp/", "L1-RCE-DEVUDP", "Bash /dev/udp reverse shell idiom"),
    ("${ifs}", "L1-RCE-IFS", "Shell ${IFS} whitespace bypass token"),
    ("$ifs", "L1-RCE-IFS", "Shell $IFS whitespace bypass token"),
    ("bash -i", "L1-RCE-REVSHELL", "Interactive bash reverse shell"),
    ("sh -i", "L1-RCE-REVSHELL", "Interactive sh reverse shell"),
    ("nc -e ", "L1-RCE-NETCAT", "Netcat -e reverse shell execution"),
    ("ncat -e ", "L1-RCE-NETCAT", "Ncat -e reverse shell execution"),
    ("mkfifo /tmp/", "L1-RCE-MKFIFO", "Named pipe reverse shell idiom"),
    ("base64 -d", "L1-RCE-B64PIPE", "Shell base64 decode execution chain"),
    ("base64 --decode", "L1-RCE-B64PIPE", "Shell base64 decode execution chain"),
    ("python -c ", "L1-RCE-PY", "Inline Python one-liner execution"),
    ("python3 -c ", "L1-RCE-PY", "Inline Python3 one-liner execution"),
    ("perl -e ", "L1-RCE-PERL", "Inline Perl one-liner execution"),
    ("php -r ", "L1-RCE-PHP", "Inline PHP CLI execution"),
    ("powershell -enc", "L1-RCE-PS", "Encoded PowerShell execution"),
    ("powershell -e ", "L1-RCE-PS", "Encoded PowerShell execution"),
    ("powershell -w hidden", "L1-RCE-PS", "Hidden PowerShell execution"),
    ("cmd.exe /c", "L1-RCE-CMD", "Windows cmd.exe /c execution"),
    ("cmd /c ", "L1-RCE-CMD", "Windows cmd /c execution"),
    ("| set /a ", "L1-RCE-CMD", "Windows cmd arithmetic `set /a` injection"),
    ("|set /a ", "L1-RCE-CMD", "Windows cmd arithmetic `set /a` injection"),
    ("& set /a ", "L1-RCE-CMD", "Windows cmd arithmetic `set /a` injection"),
    ("; set /a ", "L1-RCE-CMD", "Windows cmd arithmetic `set /a` injection"),
    ("certutil -urlcache", "L1-RCE-LOLBIN", "Windows certutil download LOLBin"),
    ("mshta http", "L1-RCE-LOLBIN", "Windows mshta remote execution"),
    ("/???/", "L1-RCE-WILDCARD", "POSIX wildcard command obfuscation (`/???/...`)"),
    (
        "--open-files-in-pager=",
        "L1-RCE-ARG-INJ",
        "Git/CLI `--open-files-in-pager=` command argument injection",
    ),
    (
        "--upload-pack=",
        "L1-RCE-ARG-INJ",
        "Git `--upload-pack=` command argument injection",
    ),
    (
        "--checkpoint-action=exec=",
        "L1-RCE-ARG-INJ",
        "Tar `--checkpoint-action=exec=` command argument injection",
    ),
    (
        "-oproxycommand=",
        "L1-RCE-ARG-INJ",
        "SSH `-oProxyCommand=` command argument injection",
    ),
    (
        "-tvtt=",
        "L1-RCE-ARG-INJ",
        "Archive/Zip `-TvTT=` test-command argument injection",
    ),
];

fn rce_idioms_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        let pats: Vec<&str> = RCE_IDIOMS.iter().map(|(p, _, _)| *p).collect();
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(pats)
            .expect("RCE idioms AhoCorasick valid")
    })
}

/// Industrial-grade OS Command Injection / RCE & CLI Argument Injection semantic analyzer (V3).
///
/// Key guarantees:
/// - Bash/POSIX lexical pre-normalization: decodes ANSI-C quoting (`$'...'`, `\xHH`, `\OOO`, `\uHHHH`)
///   and parameter expansions (`${PATH:0:1}` -> `/`, `${IFS}` -> ` `, `${x:-cmd}` -> `cmd`), plus
///   command-name-agnostic structural detection for `$()`, backticks, `${VAR:offset:len}`, and `$'...'`.
/// - Handles shell quoting/backslash deobfuscation, brace expansion `{cmd,arg}`, wildcard path idioms,
///   explicit POSIX binary paths (`/bin/*`, `/usr/bin/*`), and dangerous CLI argument injection.
/// - Enforces strict shell token & redirection grammar so high-entropy packed telemetry blobs,
///   benign multiline prose, URLs, and binary uploads NEVER cause false positives.
pub fn inspect_rce(location: &str, input: &str) -> Option<Finding> {
    if input.len() < 3 {
        return None;
    }

    // Zero-allocation fast precheck before any shell normalization or lowercasing
    if !input.bytes().any(|b| {
        matches!(
            b,
            b';' | b'|'
                | b'&'
                | b'$'
                | b'`'
                | b'/'
                | b'\\'
                | b'\n'
                | b'\r'
                | b'{'
                | b'('
                | b'-'
                | b' '
                | b'\t'
        )
    }) {
        return None;
    }

    // 0. Bash lexical normalization (`$'...'` ANSI-C quoting & `${VAR:offset:len}` / `${IFS}` expansions)
    let (norm_cow, obf) = normalize_shell_obfuscation(input);
    let was_transformed = matches!(norm_cow, std::borrow::Cow::Owned(_));
    let effective = norm_cow.as_ref();
    let is_binary_extract = location.contains(".strings[");

    // 0.1 Structural Bash parameter substring slicing (`${PATH:0:1}`, `${HOME:0:1}`, `${SHELL: -2}`)
    if obf.has_param_slice {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: "L1-RCE-PARAM-SLICE".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "Bash parameter substring slicing expansion (`${VAR:offset:len}`) detected"
                .into(),
            token_trace: Some("bash_obf=param_slice".into()),
        });
    }

    // 0.2 Structural Bash ANSI-C / locale quoting (`$'\x69\x64'`, `$'\151\144'`, `; $'id'`, `; $"id"`)
    if obf.has_ansi_c_quote && (obf.ansi_c_had_escape || obf.ansi_c_after_sep) {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: "L1-RCE-ANSI-C-QUOTE".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "Bash ANSI-C / locale quoting (`$'...'` / `$\"...\"`) command obfuscation detected".into(),
            token_trace: Some(format!("decoded={}", truncate(effective, 80))),
        });
    }

    // 1. Single-pass Aho-Corasick scan for high-confidence reverse shells, one-liners & CLI arg injection
    let ac = rce_idioms_ac();
    if let Some(m) = ac.find(input).or_else(|| {
        if was_transformed {
            ac.find(effective)
        } else {
            None
        }
    }) {
        let (needle, rule_id, desc) = RCE_IDIOMS[m.pattern().as_usize()];
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: rule_id.into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: desc.into(),
            token_trace: Some(format!("idiom={needle}")),
        });
    }

    // Fast exit for plain space/dash/slash text that has no shell separators, braces, subshells, vars, or `system(`
    let has_complex_shell_trigger = effective.bytes().any(|b| {
        matches!(
            b,
            b';' | b'|' | b'&' | b'$' | b'`' | b'\n' | b'\r' | b'{' | b'(' | b'>' | b'<'
        )
    });
    if !has_complex_shell_trigger {
        return None;
    }

    let lower = effective.to_ascii_lowercase();

    // 0.3 Shell variable assignment + variable command execution (`a=id;$a`, `a=i;b=d;$a$b`)
    if let Some(trace) = detect_shell_var_exec(&lower) {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: "L1-RCE-VAR-EXEC".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: "Shell variable assignment followed by variable command execution detected"
                .into(),
            token_trace: Some(trace),
        });
    }

    // 1.5 Brace expansion shell bypass: `{cat,/etc/passwd}`, `{curl,http://...}`, `{bash,-i}`
    if let Some(cmd) = detect_brace_expansion_cmd(&lower) {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: "L1-RCE-BRACE-EXP".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: format!("Shell brace-expansion command `{cmd}` detected"),
            token_trace: Some(format!("brace_cmd={cmd}")),
        });
    }

    // 1.6 Direct `system('cmd ...')` / `system("cmd ...")` execution call
    if let Some(pos) = lower.find("system('").or_else(|| lower.find("system(\"")) {
        let inner = &lower[pos + 8..];
        if let Some(m) = match_shell_command(inner.trim_start()) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "rce".into(),
                rule_id: "L1-RCE-SYSTEM-CALL".into(),
                severity: Severity::Critical,
                score: 90,
                location: location.into(),
                matched_sample: truncate(&input[pos.min(input.len())..], 120),
                explanation: format!("Inline `system(...)` call executing `{}` detected", m.cmd),
                token_trace: Some(format!("system_cmd={}", m.cmd)),
            });
        }
    }

    // 1.65 Classic ASP / VBScript string-concatenation obfuscated Execute / Eval (`"Ex"&"ecute"`, `"Ev"&"al"`, `On Error Resume Next`)
    if lower.contains('&') && (lower.contains("execute") || lower.contains("eval") || lower.contains("\"&\"") || lower.contains("'&'") || lower.contains("resume next")) {
        if let Some(vbs_hit) = detect_vbscript_obf_rce(&lower) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "rce".into(),
                rule_id: "L1-RCE-VBS-OBF".into(),
                severity: Severity::Critical,
                score: 90,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation: format!("Obfuscated ASP/VBScript code execution (`{vbs_hit}`) detected"),
                token_trace: Some(format!("vbs_rce={vbs_hit}")),
            });
        }
    }

    // 2. Command substitution `$(...)` or backticks `` `...` `` (command-name agnostic)
    if let Some((syntax, inner)) = extract_command_substitution(effective, is_binary_extract) {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: "L1-RCE-SUBSHELL".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: format!("Shell command substitution (`{syntax}`) detected"),
            token_trace: Some(format!("subshell={}", truncate(&inner, 64))),
        });
    }

    // 3. Chained command separators: `;`, `|`, `||`, `&&`, `&`, `\n`, `\r`, `\r\n`
    let is_http_url = lower.starts_with("http://") || lower.starts_with("https://");
    let query_qmark_pos = if is_http_url { lower.find('?') } else { None };
    let is_graphql_doc = looks_like_graphql_document(effective);
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let sep_len = match bytes[i] {
            b';' | b'\n' => 1,
            b'\r' => if i + 1 < bytes.len() && bytes[i + 1] == b'\n' { 2 } else { 1 },
            b'|' => if i + 1 < bytes.len() && bytes[i + 1] == b'|' { 2 } else { 1 },
            b'&' => if i + 1 < bytes.len() && bytes[i + 1] == b'&' { 2 } else { 1 },
            _ => 0,
        };

        if sep_len > 0 {
            let sep = &lower[i..i + sep_len];
            let raw_after = &lower[i + sep_len..];
            let after = raw_after.trim_start_matches([' ', '\t']);
            let is_newline_sep = matches!(sep, "\n" | "\r" | "\r\n");

            let is_benign_url_query_amp = sep == "&"
                && !raw_after.starts_with([' ', '\t'])
                && query_qmark_pos.map(|q| i > q).unwrap_or(false);

            if let Some(m) = match_shell_command(after) {
                let is_benign_graphql_field = is_newline_sep
                    && is_graphql_doc
                    && !m.explicit_bin_path
                    && m.class == CommandClass::Standalone
                    && m.rest_same_line
                        .split(['\n', '\r'])
                        .next()
                        .unwrap_or("")
                        .trim()
                        .is_empty();
                let looks_like_shell = if is_benign_graphql_field
                    || (is_benign_url_query_amp
                        && (m.rest_same_line.is_empty() || m.rest_same_line.starts_with('&')))
                {
                    false
                } else if !is_newline_sep {
                    true
                } else {
                    m.is_valid_after_newline()
                };
                if looks_like_shell {
                    return Some(Finding {
                        layer: Layer::L1WebSemantic,
                        category: "rce".into(),
                        rule_id: "L1-RCE-CHAIN".into(),
                        severity: Severity::Critical,
                        score: 85,
                        location: location.into(),
                        matched_sample: truncate(input, 120),
                        explanation: format!(
                            "Shell command chaining (`{sep} {}`) detected",
                            m.cmd
                        ),
                        token_trace: Some(format!("sep={sep:?} cmd={}", m.cmd)),
                    });
                }
            }
            i += sep_len;
        } else {
            i += 1;
        }
    }

    None
}

#[derive(Default)]
struct ShellObfSignals {
    has_param_slice: bool,
    has_ansi_c_quote: bool,
    ansi_c_had_escape: bool,
    ansi_c_after_sep: bool,
}

/// Bash/POSIX lexical normalizer:
/// - Unwraps & decodes ANSI-C `$'...'` quoting (`\xHH`, `\OOO` octal, `\uHHHH`, and already-decoded `$'id'`)
/// - Folds parameter expansions (`${PATH:0:1}` -> `/`, `${HOME:0:1}` -> `/`, `${IFS}` -> ` `, `${x:-val}` -> `val`)
/// - Records structural evasion signals (`${VAR:offset[:len]}`, `$'...'` after separator/with escapes)
fn normalize_shell_obfuscation<'a>(input: &'a str) -> (std::borrow::Cow<'a, str>, ShellObfSignals) {
    if !input.contains('$') {
        return (std::borrow::Cow::Borrowed(input), ShellObfSignals::default());
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut signals = ShellObfSignals::default();
    let mut i = 0usize;
    let mut changed = false;

    while i < len {
        // 1. ANSI-C quoting `$'...'` & Bash locale quoting `$"..."`
        if bytes[i] == b'$' && i + 1 < len && (bytes[i + 1] == b'\'' || bytes[i + 1] == b'"') {
            let quote_res = if bytes[i + 1] == b'\'' {
                decode_ansi_c_quote(input, i)
            } else {
                decode_bash_locale_quote(input, i)
            };
            if let Some((decoded, end_idx, had_esc)) = quote_res {
                signals.has_ansi_c_quote = true;
                if had_esc {
                    signals.ansi_c_had_escape = true;
                }
                let prefix_before = input[..i].trim_end_matches(|c: char| {
                    c == ' '
                        || c == '\t'
                        || c.is_ascii_alphanumeric()
                        || matches!(c, '/' | '.' | '_' | '-' | '\'' | '"' | '\\')
                });
                if prefix_before
                    .bytes()
                    .last()
                    .map(|b| matches!(b, b';' | b'|' | b'&' | b'\n' | b'\r'))
                    .unwrap_or(false)
                {
                    let since_sep = &input[prefix_before.len()..i];
                    if !since_sep.trim().contains(' ') {
                        signals.ansi_c_after_sep = true;
                    }
                }
                out.push_str(&decoded);
                i = end_idx;
                changed = true;
                continue;
            }
        }

        // 2. Parameter expansion: `${...}`
        if bytes[i] == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
            if let Some(rel_end) = input[i + 2..].find('}') {
                let inner = &input[i + 2..i + 2 + rel_end];
                if !inner.contains("${") && inner.len() <= 128 {
                    if let Some(folded) = fold_bash_param_expansion(inner, &mut signals) {
                        out.push_str(&folded);
                        i = i + 2 + rel_end + 1;
                        changed = true;
                        continue;
                    }
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if changed {
        (std::borrow::Cow::Owned(out), signals)
    } else {
        (std::borrow::Cow::Borrowed(input), signals)
    }
}

fn decode_ansi_c_quote(input: &str, dollar_pos: usize) -> Option<(String, usize, bool)> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let max_end = (dollar_pos + 2 + 256).min(len);
    let mut i = dollar_pos + 2;
    let mut out = String::new();
    let mut had_esc = false;

    while i < max_end {
        if bytes[i] == b'\'' {
            if out.is_empty() || !is_clean_shell_snippet(&out) {
                return None;
            }
            return Some((out, i + 1, had_esc));
        }
        if bytes[i] < 0x09 || (bytes[i] > 0x0D && bytes[i] < 0x20) || bytes[i] == 0x7F {
            return None;
        }
        if bytes[i] == b'\\' && i + 1 < len {
            match bytes[i + 1] {
                b'x' | b'X' => {
                    let mut j = i + 2;
                    while j < len && j < i + 4 && bytes[j].is_ascii_hexdigit() {
                        j += 1;
                    }
                    if j > i + 2 {
                        if let Ok(val) = u8::from_str_radix(&input[i + 2..j], 16) {
                            if val < 0x09 || (val > 0x0D && val < 0x20) || val == 0x7F {
                                return None;
                            }
                            had_esc = true;
                            out.push(val as char);
                            i = j;
                            continue;
                        }
                    }
                }
                b'0'..=b'7' => {
                    let mut j = i + 1;
                    while j < len && j < i + 4 && matches!(bytes[j], b'0'..=b'7') {
                        j += 1;
                    }
                    if let Ok(val) = u8::from_str_radix(&input[i + 1..j], 8) {
                        if val < 0x09 || (val > 0x0D && val < 0x20) || val == 0x7F {
                            return None;
                        }
                        had_esc = true;
                        out.push(val as char);
                        i = j;
                        continue;
                    }
                }
                b'u' if i + 5 < len => {
                    if let Ok(cp) = u32::from_str_radix(&input[i + 2..i + 6], 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            had_esc = true;
                            out.push(ch);
                            i += 6;
                            continue;
                        }
                    }
                }
                b'n' => {
                    had_esc = true;
                    out.push('\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    had_esc = true;
                    out.push('\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    had_esc = true;
                    out.push('\t');
                    i += 2;
                    continue;
                }
                other => {
                    if other.is_ascii() {
                        out.push(other as char);
                        i += 2;
                    } else {
                        let ch = input[i + 1..].chars().next()?;
                        if ch == '\u{FFFD}' {
                            return None;
                        }
                        out.push(ch);
                        i += 1 + ch.len_utf8();
                    }
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next()?;
        if ch == '\u{FFFD}' {
            return None;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn decode_bash_locale_quote(input: &str, dollar_pos: usize) -> Option<(String, usize, bool)> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = dollar_pos + 2;
    let mut out = String::new();
    while i < len {
        if bytes[i] == b'"' {
            return Some((out, i + 1, false));
        }
        if bytes[i] == b'\\' && i + 1 < len {
            let ch = input[i + 1..].chars().next()?;
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        let ch = input[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn is_bash_arith_expr(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 24
        && t.bytes().any(|b| b.is_ascii_digit())
        && t.bytes().all(|b| {
            b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'*' | b'/' | b'%' | b'(' | b')' | b' ')
        })
}

fn detect_shell_var_exec(lower: &str) -> Option<String> {
    if !lower.contains('=') || !lower.contains('$') {
        return None;
    }
    let mut assigned_vars: Vec<&str> = Vec::new();
    for raw_seg in lower.split(|c| matches!(c, ';' | '|' | '&' | '\n' | '\r')) {
        let seg = raw_seg.trim();
        if seg.is_empty() || !is_clean_shell_snippet(seg) {
            continue;
        }
        // Check command-position `$var` / `${var}` invocation matching a previously assigned variable
        let first_tok = seg.split_ascii_whitespace().next().unwrap_or("");
        if first_tok.starts_with('$')
            && !assigned_vars.is_empty()
            && first_tok.len() <= 128
            && first_tok.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'$' | b'{' | b'}' | b'_' | b'/' | b'.' | b'-' | b'\'' | b'"')
            })
        {
            for &var in &assigned_vars {
                let p1 = format!("${var}");
                let p2 = format!("${{{var}}}");
                let has_bounded_p1 = first_tok.match_indices(&p1).any(|(pos, _)| {
                    let after = pos + p1.len();
                    after == first_tok.len()
                        || !first_tok.as_bytes()[after].is_ascii_alphanumeric()
                            && first_tok.as_bytes()[after] != b'_'
                });
                if has_bounded_p1 || first_tok.contains(&p2) {
                    return Some(format!("var_exec={var} tok={}", truncate(first_tok, 32)));
                }
            }
        }
        // Record shell variable assignments (`a=id`, `a=i`, `cmd=/bin/id`)
        if let Some((lhs, rhs)) = seg.split_once('=') {
            let valid_var = !lhs.is_empty()
                && lhs.len() <= 24
                && (lhs.as_bytes()[0].is_ascii_alphabetic() || lhs.as_bytes()[0] == b'_')
                && lhs
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_');
            let clean_rhs = !rhs.is_empty()
                && !rhs.starts_with('=')
                && rhs.len() <= 256
                && is_clean_shell_snippet(rhs);
            if valid_var && clean_rhs && assigned_vars.len() < 16 {
                assigned_vars.push(lhs);
            }
        }
    }
    None
}

fn fold_bash_param_expansion(inner: &str, signals: &mut ShellObfSignals) -> Option<String> {
    if inner.is_empty() {
        return Some(String::new());
    }
    if inner.eq_ignore_ascii_case("ifs") {
        return Some(" ".to_string());
    }
    if let Some((var, rest)) = inner.split_once(':') {
        let valid_var = !var.is_empty()
            && (var.as_bytes()[0].is_ascii_alphabetic() || var.as_bytes()[0] == b'_')
            && var
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if valid_var {
            if let Some(default_val) = rest.strip_prefix('-').or_else(|| rest.strip_prefix('=')) {
                if !default_val.is_empty() {
                    return Some(default_val.to_string());
                }
            }
            // Supports `${PATH:0:1}`, `${PATH::1}` (omitted offset=0), `${PATH:1-1:1}`, `${SHELL: -2}`
            let mut parts = rest.split(':');
            let off_s = parts.next().unwrap_or("").trim();
            let len_s = parts.next().map(str::trim);
            let extra = parts.next();
            let off_ok = if off_s.is_empty() {
                len_s.is_some()
            } else {
                is_bash_arith_expr(off_s)
            };
            let len_ok = len_s.map(is_bash_arith_expr).unwrap_or(true);
            if extra.is_none() && off_ok && len_ok {
                signals.has_param_slice = true;
                let off_val = if off_s.is_empty() {
                    Some(0)
                } else {
                    off_s.parse::<i64>().ok()
                };
                let len_val = len_s.and_then(|l| l.parse::<i64>().ok());
                if len_val == Some(0) {
                    return Some(String::new());
                }
                if var.eq_ignore_ascii_case("ifs") {
                    return Some(" ".to_string());
                }
                if off_val == Some(0)
                    && len_val == Some(1)
                    && matches!(
                        var.to_ascii_uppercase().as_str(),
                        "PATH" | "HOME" | "PWD" | "SHELL" | "OLDPWD" | "TMPDIR" | "BASH" | "MAIL" | "_"
                    )
                {
                    return Some("/".to_string());
                }
                return Some(String::new());
            }
        }
    }
    if let Some((var, _)) = inner.split_once("%%") {
        if matches!(
            var.to_ascii_uppercase().as_str(),
            "PATH" | "HOME" | "PWD" | "SHELL" | "OLDPWD"
        ) {
            return Some("/".to_string());
        }
    }
    None
}

fn detect_brace_expansion_cmd(lower: &str) -> Option<&'static str> {
    let mut start = 0;
    while let Some(rel) = lower[start..].find('{') {
        let open = start + rel;
        if let Some(end_rel) = lower[open + 1..].find('}') {
            let inner = &lower[open + 1..open + 1 + end_rel];
            if inner.len() <= 128 && !inner.contains(':') && !inner.contains('"') {
                if let Some((first, rest)) = inner.split_once(',') {
                    let cmd = first.trim();
                    let arg = rest.trim();
                    if matches!(
                        cmd,
                        "cat"
                            | "curl"
                            | "wget"
                            | "bash"
                            | "sh"
                            | "nc"
                            | "python"
                            | "python3"
                            | "perl"
                            | "php"
                            | "touch"
                            | "rm"
                            | "chmod"
                            | "id"
                            | "ls"
                            | "uname"
                    ) && (arg.starts_with('/')
                        || arg.starts_with('-')
                        || arg.starts_with("http://")
                        || arg.starts_with("https://"))
                    {
                        return Some(match_known_cmd_name(cmd)?);
                    }
                }
            }
            start = open + 1 + end_rel + 1;
        } else {
            break;
        }
    }
    None
}

fn looks_like_graphql_document(s: &str) -> bool {
    let t = s.trim();
    let starts_gql = t.starts_with("query")
        || t.starts_with("mutation")
        || t.starts_with("subscription")
        || t.starts_with("fragment")
        || t.starts_with('{');
    if !starts_gql || !t.ends_with('}') {
        return false;
    }
    let opens = t.bytes().filter(|&b| b == b'{').count();
    let closes = t.bytes().filter(|&b| b == b'}').count();
    opens >= 1 && opens == closes
}

fn is_clean_shell_snippet(inner: &str) -> bool {
    if inner.contains('\u{FFFD}') {
        return false;
    }
    let mut non_ascii = 0usize;
    for ch in inner.chars() {
        if ch.is_control() && !matches!(ch, '\t' | '\n' | '\r') {
            return false;
        }
        if !ch.is_ascii() {
            non_ascii += 1;
        }
    }
    non_ascii * 4 <= inner.chars().count()
}

fn looks_like_backtick_shell_command(inner: &str) -> bool {
    if !is_clean_shell_snippet(inner) {
        return false;
    }
    // Reject regex character classes & LaTeX snippets accidentally bounded by two backticks
    if inner.contains("\\\\") || inner.contains("[!") || inner.contains("]+") {
        return false;
    }
    let first_tok = inner
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | '>' | '<'))
        .next()
        .unwrap_or("");
    if first_tok.is_empty()
        || first_tok.len() > 64
        || !first_tok.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'.' | b'-' | b'_' | b'$' | b'\'' | b'"' | b'\\' | b'?' | b'*' | b'{' | b'}' | b'=')
        })
    {
        return false;
    }
    let cleaned: String = first_tok
        .replace("''", "")
        .replace("\"\"", "")
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    let cleaned_lower = cleaned.to_ascii_lowercase();
    let base = if cleaned_lower.starts_with('/') || cleaned_lower.starts_with("./") {
        cleaned_lower.rsplit('/').next().unwrap_or(&cleaned_lower)
    } else {
        cleaned_lower.as_str()
    };

    if match_known_cmd_name(base).is_some() {
        return true;
    }
    // Explicit POSIX binary path or wildcard bin path (`/bin/...`, `/usr/local/bin/...`, `/???/c?t`)
    if cleaned_lower.starts_with("/bin/")
        || cleaned_lower.starts_with("/usr/")
        || cleaned_lower.starts_with("/sbin/")
        || cleaned_lower.starts_with("./")
        || is_wildcard_posix_bin_path(&cleaned_lower)
    {
        return true;
    }
    // Shell variable execution / expansion / pipelines inside backticks (e.g. `$a`, `a=id;$a`, `cmd|sh`)
    // Strictly require genuine shell syntax so packed telemetry blobs never FP!
    if inner.contains("${")
        || inner.contains("/etc/")
        || inner.contains("/dev/tcp/")
        || detect_shell_var_exec(&inner.to_ascii_lowercase()).is_some()
    {
        return true;
    }
    false
}

fn extract_command_substitution(
    s: &str,
    is_binary_extract: bool,
) -> Option<(&'static str, String)> {
    let bytes = s.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = s[search..].find("$(") {
        let start = search + rel;
        let mut depth = 1usize;
        let mut j = start + 2;
        let mut matched_end = None;
        while j < bytes.len() {
            if bytes[j] == b'(' {
                depth += 1;
            } else if bytes[j] == b')' {
                depth -= 1;
                if depth == 0 {
                    matched_end = Some(j);
                    break;
                }
            }
            j += 1;
        }
        if let Some(end) = matched_end {
            let inner = s[start + 2..end].trim();
            let first_word = inner
                .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | '>' | '<'))
                .next()
                .unwrap_or("");
            // Reject high-entropy packed bot telemetry gibberish inside `$(...)` like `$(B&u%v:Aeh)`
            let first_word_valid = !first_word.is_empty()
                && first_word.len() <= 96
                && first_word.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'/' | b'.' | b'-' | b'_' | b'$' | b'\'' | b'"' | b'\\' | b'?' | b'*' | b'{')
                })
                && (inner.contains(' ')
                    || inner.contains('\t')
                    || inner.starts_with('/')
                    || inner.contains('$')
                    || inner.contains('\'')
                    || inner.contains('"')
                    || inner.contains('\\')
                    || inner.contains('?')
                    || match_known_cmd_name(&first_word.to_ascii_lowercase()).is_some()
                    || inner.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/')
                    }));
            let valid = !inner.is_empty()
                && inner.len() <= 512
                && inner.bytes().filter(|&b| b == b'\n').count() < 3
                && is_clean_shell_snippet(inner)
                && first_word_valid
                && inner
                    .bytes()
                    .next()
                    .map(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'$' | b'\'' | b'"' | b'\\' | b'?'))
                    .unwrap_or(false)
                && (!is_binary_extract
                    || (inner.len() >= 2
                        && inner.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(
                                    b,
                                    b' ' | b'\t' | b'/' | b'.' | b'-' | b'_' | b'$' | b'\'' | b'"' | b'|' | b';' | b'>' | b'<' | b'(' | b')'
                                )
                        })));
            if valid {
                return Some(("$(...)", inner.to_string()));
            }
            search = end + 1;
        } else {
            break;
        }
    }

    let mut bt_pos = 0usize;
    while let Some(rel) = s[bt_pos..].find('`') {
        let open = bt_pos + rel;
        if let Some(end_rel) = s[open + 1..].find('`') {
            let close = open + 1 + end_rel;
            let inner = s[open + 1..close].trim();
            let valid = !inner.is_empty()
                && inner.len() <= 256
                && inner.bytes().filter(|&b| b == b'\n').count() < 2
                && looks_like_backtick_shell_command(inner)
                && (!is_binary_extract
                    || (inner.len() >= 2
                        && (inner.contains(' ')
                            || inner.starts_with('/')
                            || match_known_cmd_name(&inner.to_ascii_lowercase()).is_some())));
            if valid {
                return Some(("`...`", inner.to_string()));
            }
            bt_pos = close + 1;
        } else {
            break;
        }
    }

    None
}

fn match_known_cmd_name(cmd: &str) -> Option<&'static str> {
    const COMMANDS: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "csh",
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "python",
        "python2",
        "python3",
        "perl",
        "ruby",
        "php",
        "node",
        "lua",
        "whoami",
        "uname",
        "hostname",
        "id",
        "cat",
        "tac",
        "nl",
        "head",
        "tail",
        "ls",
        "dir",
        "pwd",
        "env",
        "printenv",
        "chmod",
        "chown",
        "rm",
        "cp",
        "mv",
        "mkdir",
        "touch",
        "tee",
        "dd",
        "base64",
        "xxd",
        "nslookup",
        "dig",
        "getent",
        "ping",
        "telnet",
        "awk",
        "gawk",
        "sed",
        "find",
        "xargs",
        "nohup",
        "mkfifo",
        "busybox",
        "tftp",
        "scp",
        "ssh",
        "crontab",
        "gcc",
        "echo",
        "printf",
        "eval",
        "exec",
        "ifconfig",
        "netstat",
        "powershell",
        "pwsh",
        "certutil",
        "bitsadmin",
        "mshta",
        "wmic",
        "rundll32",
        "sleep",
    ];
    COMMANDS.iter().copied().find(|&c| c == cmd)
}

/// Validate that a shell redirection target (`> /tmp/out` or `>shell.php`) is a clean POSIX path,
/// NOT random packed telemetry noise like `>oLjPc).#ka0vw7yOwc7W$rAv...`.
fn is_valid_redir_target(after_redir: &str) -> bool {
    let t = after_redir.trim_start_matches(['>', '<', '&', ' ', '\t']);
    let tok = t
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&'))
        .next()
        .unwrap_or("");
    if tok.is_empty() || tok.len() > 128 {
        return false;
    }
    tok.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~' | b'$')
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandClass {
    Standalone,
    Network,
    EchoLike,
    StrictArg,
    ExplicitOrUnambiguous,
}

struct ShellCommandMatch<'a> {
    cmd: &'a str,
    class: CommandClass,
    rest_same_line: &'a str,
    explicit_bin_path: bool,
}

impl ShellCommandMatch<'_> {
    fn is_valid_after_newline(&self) -> bool {
        let line = self
            .rest_same_line
            .split(['\n', '\r'])
            .next()
            .unwrap_or("")
            .trim();
        let is_standalone_line =
            line.is_empty() || line.starts_with(['|', ';', '&', '>', '<']);
        if self.explicit_bin_path {
            return true;
        }
        if is_standalone_line && self.class == CommandClass::Standalone {
            return true;
        }
        has_shell_arg_syntax(line, self.cmd, self.class, !line.is_empty())
    }
}

fn classify_command(cmd: &str) -> CommandClass {
    match cmd {
        "id" | "whoami" | "uname" | "hostname" | "ls" | "dir" | "pwd" | "env" | "printenv"
        | "sh" | "bash" | "zsh" | "dash" | "ifconfig" | "netstat" => CommandClass::Standalone,
        "ping" | "dig" | "nslookup" | "nc" | "ncat" | "netcat" | "curl" | "wget" | "telnet"
        | "ssh" | "scp" => CommandClass::Network,
        "echo" | "printf" | "eval" | "exec" => CommandClass::EchoLike,
        "cat" | "find" | "sleep" | "head" | "tail" | "cp" | "mv" | "dd" | "rm" | "touch"
        | "tee" | "nl" | "tac" | "sed" | "awk" | "lua" | "gcc" => CommandClass::StrictArg,
        _ => CommandClass::ExplicitOrUnambiguous,
    }
}

fn has_shell_arg_syntax(
    line: &str,
    cmd: &str,
    class: CommandClass,
    has_ws_before_arg: bool,
) -> bool {
    let arg_seg = line.split([';', '|', '&']).next().unwrap_or("").trim();
    if arg_seg.is_empty() {
        return false;
    }
    let first_arg = arg_seg.split_ascii_whitespace().next().unwrap_or("");
    let looks_like_hostname_arg = class == CommandClass::Network
        && has_ws_before_arg
        && first_arg.contains('.')
        && first_arg.len() >= 4
        && first_arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'/'));
    let looks_like_numeric_arg = matches!(cmd, "sleep" | "ping" | "nc")
        && has_ws_before_arg
        && arg_seg
            .bytes()
            .next()
            .map(|b| b.is_ascii_digit())
            .unwrap_or(false);
    let echo_printf_arg_ok = class == CommandClass::EchoLike
        && has_ws_before_arg
        && !first_arg.is_empty()
        && arg_seg.len() <= 128
        && !(cmd == "echo"
            && matches!(
                first_arg,
                "of" | "the"
                    | "in"
                    | "to"
                    | "is"
                    | "was"
                    | "are"
                    | "for"
                    | "with"
                    | "on"
                    | "at"
                    | "by"
                    | "from"
                    | "and"
                    | "or"
                    | "that"
                    | "this"
            ));

    arg_seg.starts_with('-')
        || arg_seg.starts_with('/')
        || arg_seg.starts_with("./")
        || arg_seg.starts_with("../")
        || arg_seg.starts_with('$')
        || arg_seg.starts_with('\'')
        || arg_seg.starts_with('"')
        || ((arg_seg.starts_with('>') || arg_seg.starts_with('<'))
            && is_valid_redir_target(arg_seg))
        || arg_seg.contains("http://")
        || arg_seg.contains("https://")
        || arg_seg.contains("/etc/")
        || arg_seg.contains("/tmp/")
        || arg_seg.contains("/bin/")
        || arg_seg.contains("/var/")
        || looks_like_hostname_arg
        || looks_like_numeric_arg
        || echo_printf_arg_ok
}

fn match_shell_command<'a>(fragment: &'a str) -> Option<ShellCommandMatch<'a>> {
    let raw_token = fragment
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | '>' | '<' | ')'))
        .next()?;

    if raw_token.is_empty() || raw_token.len() > 64 {
        return None;
    }

    if raw_token.contains("://") || raw_token.contains('=') {
        return None;
    }
    // Handle form-encoded `+`-space shell arguments inside JSON/Multipart/Base64 (e.g. `|getent+hosts+evil.com&`)
    let (effective_token, plus_rest) = if let Some((head, tail)) = raw_token.split_once('+') {
        if matches!(
            head,
            "getent"
                | "nslookup"
                | "dig"
                | "curl"
                | "wget"
                | "bash"
                | "sh"
                | "python"
                | "python3"
                | "perl"
                | "nc"
                | "ncat"
                | "cat"
                | "whoami"
                | "uname"
                | "ping"
                | "powershell"
                | "cmd.exe"
        ) && !tail.is_empty()
            && (tail.contains('+') || tail.contains('/') || tail.contains('.') || tail.starts_with('-'))
        {
            (head, Some(tail))
        } else {
            (raw_token, None)
        }
    } else {
        (raw_token, None)
    };
    let stripped_empty = effective_token
        .replace("``", "")
        .replace("$()", "")
        .replace("$@", "")
        .replace("$*", "")
        .replace("${}", "");
    let unescaped: String = stripped_empty
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();

    let explicit_bin_path = unescaped.starts_with("/bin/")
        || unescaped.starts_with("/usr/bin/")
        || unescaped.starts_with("/sbin/")
        || unescaped.starts_with("/usr/sbin/")
        || is_wildcard_posix_bin_path(&unescaped);
    let cmd_base = if unescaped.starts_with('/') || unescaped.starts_with("./") {
        unescaped.rsplit('/').next().unwrap_or(&unescaped)
    } else if unescaped.contains('/') {
        return None;
    } else {
        unescaped.as_str()
    };

    let matched: &'static str = if let Some(known) = match_known_cmd_name(cmd_base) {
        known
    } else if explicit_bin_path
        && !cmd_base.is_empty()
        && cmd_base.len() <= 32
        && cmd_base.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'?' | b'*' | b'[' | b']')
        })
    {
        "posix_bin"
    } else {
        return None;
    };

    let immediate_after = if let Some(tail) = plus_rest {
        tail
    } else {
        &fragment[raw_token.len()..]
    };
    let rest_same_line = immediate_after.trim_start_matches([' ', '\t']);

    if (immediate_after.starts_with('>') || immediate_after.starts_with('<'))
        && !is_valid_redir_target(immediate_after)
    {
        return None;
    }

    let class = if explicit_bin_path && matched == "posix_bin" {
        CommandClass::ExplicitOrUnambiguous
    } else {
        classify_command(matched)
    };
    let has_ws_before_arg = plus_rest.is_some()
        || immediate_after
            .chars()
            .next()
            .map(|c| c == ' ' || c == '\t')
            .unwrap_or(false);

    let needs_strict_check = !explicit_bin_path
        && matches!(
            matched,
            "id" | "cat"
                | "ls"
                | "dir"
                | "find"
                | "sleep"
                | "head"
                | "tail"
                | "env"
                | "nc"
                | "sh"
                | "cp"
                | "mv"
                | "dd"
                | "rm"
                | "touch"
                | "tee"
                | "echo"
                | "printf"
                | "eval"
                | "exec"
                | "pwd"
                | "nl"
                | "tac"
                | "sed"
                | "awk"
                | "dig"
                | "nslookup"
                | "ssh"
                | "scp"
                | "lua"
                | "gcc"
                | "ping"
        );
    if needs_strict_check {
        let line = rest_same_line.split(['\n', '\r']).next().unwrap_or("");
        let standalone_ok = class == CommandClass::Standalone
            && (rest_same_line.is_empty()
                || rest_same_line.starts_with(['|', ';', '&', '\n', '\r']));
        if !(standalone_ok || has_shell_arg_syntax(line, matched, class, has_ws_before_arg)) {
            return None;
        }
    }

    Some(ShellCommandMatch {
        cmd: matched,
        class,
        rest_same_line,
        explicit_bin_path,
    })
}

/// Detect ASP/VBScript code execution obfuscated with `&` string concatenation or error suppression
/// (e.g. `"Ex"&"ecute(...)`, `"Ev"&"al(...)`, `On Error Resume Next` paired with `Execute`/`Eval`/`CreateObject`).
fn detect_vbscript_obf_rce(lower: &str) -> Option<&'static str> {
    let has_vbs_concat = lower.contains("\"&\"")
        || lower.contains("\" & \"")
        || lower.contains("\"&")
        || lower.contains("&\"");
    let has_on_error = lower.contains("on error resume next");
    if !has_vbs_concat && !has_on_error {
        return None;
    }
    let folded = lower
        .replace("\" & \"", "")
        .replace("\"&\"", "")
        .replace("' & '", "")
        .replace("'&'", "");
    if folded.contains("createobject(")
        && (folded.contains("wscript.shell")
            || folded.contains("scripting.filesystemobject")
            || folded.contains("shell.application"))
    {
        return Some("createobject");
    }
    if has_on_error && (folded.contains("execute(") || folded.contains("execute ") || folded.contains("eval(")) {
        return Some("on_error+execute");
    }
    // Folded VBScript `&`-concatenation producing `execute(` / `eval(` / `executeglobal(` that wasn't literal before
    if has_vbs_concat {
        let had_literal = lower.contains("execute(") || lower.contains("executeglobal(") || lower.contains("eval(");
        if !had_literal
            && (folded.contains("execute(")
                || folded.contains("executeglobal(")
                || folded.contains("eval(")
                || (folded.contains("execute") && folded.contains("eval") && folded.contains("request")))
        {
            return Some("concat_execute_eval");
        }
        // Also catch obfuscated `Ev`+`al` / `Ex`+`ecute` with `&` and VBScript `Execute`/`Response.Write`/`Request(`
        let stripped_amp_quotes: String = lower
            .chars()
            .filter(|&c| !matches!(c, '"' | '&' | ' ' | '\t'))
            .collect();
        if stripped_amp_quotes.contains("execute(")
            && (stripped_amp_quotes.contains("eval(")
                || stripped_amp_quotes.contains("onerrorresumenext")
                || stripped_amp_quotes.contains("request(")
                || stripped_amp_quotes.contains("response.write"))
        {
            return Some("vbs_obf_execute");
        }
    }
    None
}

/// Detect glob-obfuscated system binary paths like `/?in/id`, `/usr/?in/id`, `/*bin/whoami`, `/[b]in/sh`.
fn is_wildcard_posix_bin_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() > 64 {
        return false;
    }
    let Some((dir_part, base)) = path.rsplit_once('/') else {
        return false;
    };
    if base.is_empty() || dir_part.is_empty() {
        return false;
    }
    let has_glob = dir_part.contains('?') || dir_part.contains('*') || dir_part.contains('[');
    if !has_glob {
        return false;
    }
    let last_dir = dir_part.rsplit('/').next().unwrap_or("");
    matches!(last_dir.len(), 2..=8)
        && last_dir.bytes().all(|b| {
            matches!(
                b,
                b'b' | b'i' | b'n' | b's' | b'?' | b'*' | b'[' | b']' | b'-'
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rce_coverage_and_zero_telemetry_fp() {
        for atk in [
            "127.0.0.1;cat /etc/passwd",
            "aaa|touch /tmp/test_file;",
            "x; {cat,/etc/passwd}",
            "name=-TvTT=id>out.txt # a.zip",
            "127.0.0.1;c'a't /etc/passwd",
            "$(whoami)",
            // B1: command-name agnostic subshell & backticks
            "127.0.0.1$(echo RCE_MARKER)",
            "$(printf id)",
            "`printf id`",
            "$(hostname)",
            "127.0.0.1$(/usr/local/bin/custom_cmd)",
            // B2: \n, \r, \r\n, single & separators + no-arg commands
            "127.0.0.1\nid",
            "127.0.0.1\rid",
            "127.0.0.1\r\nid",
            "127.0.0.1& id",
            "127.0.0.1&id",
            "127.0.0.1\nwhoami",
            "127.0.0.1\nls",
            "127.0.0.1\nc'a't /etc/passwd",
            "127.0.0.1; echo RCE_MARKER",
            "127.0.0.1& printf id",
            // C3: Bash parameter slicing & ANSI-C quoting + explicit POSIX binary paths
            "127.0.0.1;${PATH:0:1}usr${PATH:0:1}bin${PATH:0:1}id",
            "127.0.0.1;${PATH:0:1}usr${PATH:0:1}bin${PATH:0:1}whoami",
            "127.0.0.1;${HOME:0:1}bin${HOME:0:1}sh",
            "127.0.0.1;$'\\x69\\x64'",
            "127.0.0.1;$'\\x77\\x68\\x6f\\x61\\x6d\\x69'",
            "127.0.0.1;$'\\151\\144'",
            "127.0.0.1;$'id'",
            "127.0.0.1;c$'\\x61't /etc/passwd",
            "127.0.0.1;/usr/bin/rev",
            // Self-audit hardening: omitted/arith slice, $"...", glob paths, var exec, eval/exec
            "127.0.0.1;${PATH::1}usr${PATH::1}bin${PATH::1}id",
            "127.0.0.1;${PATH:1-1:1}bin${PATH:1-1:1}id",
            "127.0.0.1;$\"id\"",
            "127.0.0.1;$\"whoami\"",
            "127.0.0.1;/usr/bin/i?",
            "127.0.0.1;/bin/i[d]",
            "127.0.0.1;/?in/id",
            "127.0.0.1;a=id;$a",
            "127.0.0.1;a=i;b=d;$a$b",
            "127.0.0.1;eval id",
            "127.0.0.1;exec /bin/sh",
            "|getent+hosts+probe.example.test&",
            "On Error Resume Next: \"Ex\"&\"ecute\"(\"cmd\")",
        ] {
            assert!(inspect_rce("query.q", atk).is_some(), "Missed RCE: {atk}");
        }

        // Packed telemetry noise & benign prose/URLs must NEVER FP!
        for benign in [
            r#"|nc>oLjPc).#ka0vw7yOwc7W$rAvM6lYO)^1wClrp*IH|e3>M{jD$!S~-9g)z_WFIG7"#,
            "Mozilla/5.0 (Windows NT 6.3; WOW64; Trident/7.0; Touch; rv:11.0) like Gecko",
            "Author & publisher",
            "Hello\nPython is a great language",
            "Line 1\nCost is $'50'",
            "https://example.com/page?foo=bar&id=42",
            "https://example.com/page?foo=bar&id",
            "Inline Math\r\n------------------\r\nInline math has 1 or 2 forms and a&b",
            "[Launcher] Starting in `production` env, Vue v3.2.47",
            "Run `npm install` before starting",
            "query PostComments($postId: ID!) {\n  postComments(postId: $postId) {\n    id\n    name\n  }\n}",
            "telemetry $'\\¦non-ascii\\Û' and $\"\\¦utf8\" safe",
            "`cuK}4ZtWa*xnr%MKy] iNX#;36[*aK[u26Wpb0(K=<$(B&u%v:Aeh)2%aW!O@BV^`",
        ] {
            assert!(
                inspect_rce("json.field", benign).is_none(),
                "Unexpected RCE FP on benign: {benign}"
            );
        }
    }
}
