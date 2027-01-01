use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use crate::normalize::truncate;
use crate::types::{Finding, Layer, Severity};
use std::sync::OnceLock;

/// Industrial-grade SQL lexical token types covering MySQL, PostgreSQL, MSSQL, Oracle, and SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokKind {
    String,    // 's'
    Number,    // '1'
    Keyword,   // 'k'
    Union,     // 'U'
    Logic,     // '&'
    Operator,  // 'o'
    Arith,     // '+'
    Comment,   // 'c'
    Semicolon, // ';'
    Function,  // 'f'
    LParen,    // '('
    RParen,    // ')'
    Comma,     // ','
    Variable,  // 'v'
    Bareword,  // 'n'
}

impl TokKind {
    fn code(self) -> char {
        match self {
            TokKind::String => 's',
            TokKind::Number => '1',
            TokKind::Keyword => 'k',
            TokKind::Union => 'U',
            TokKind::Logic => '&',
            TokKind::Operator => 'o',
            TokKind::Arith => '+',
            TokKind::Comment => 'c',
            TokKind::Semicolon => ';',
            TokKind::Function => 'f',
            TokKind::LParen => '(',
            TokKind::RParen => ')',
            TokKind::Comma => ',',
            TokKind::Variable => 'v',
            TokKind::Bareword => 'n',
        }
    }
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    text: String,
    line: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteContext {
    None,
    SingleQuote,
    DoubleQuote,
}

impl QuoteContext {
    fn label(self) -> &'static str {
        match self {
            QuoteContext::None => "none",
            QuoteContext::SingleQuote => "single_quote",
            QuoteContext::DoubleQuote => "double_quote",
        }
    }
}

/// Extract anchor-centered slices when input exceeds `max_direct_len`, defeating >8KB padding bypasses.
pub(crate) fn extract_anchor_windows<'a>(
    input: &'a str,
    max_direct_len: usize,
    window_half: usize,
    anchors: &[&str],
) -> Vec<&'a str> {
    if input.len() <= max_direct_len {
        return vec![input];
    }
    let lower = input.to_ascii_lowercase();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    // Always inspect the leading window
    let mut head_end = max_direct_len.min(input.len());
    while head_end > 0 && !input.is_char_boundary(head_end) {
        head_end -= 1;
    }
    ranges.push((0, head_end));

    // Always inspect the trailing window too (defeats >4KB/>128KB prefix padding before tail SQLi)
    let mut tail_start = input.len().saturating_sub(max_direct_len);
    while tail_start < input.len() && !input.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    if tail_start > 0 {
        ranges.push((tail_start, input.len()));
    }

    for anchor in anchors {
        let mut search = 0;
        while let Some(rel) = lower[search..].find(anchor) {
            let pos = search + rel;
            let mut start = pos.saturating_sub(window_half);
            while start < input.len() && !input.is_char_boundary(start) {
                start += 1;
            }
            let mut end = (pos + anchor.len() + window_half).min(input.len());
            while end > start && !input.is_char_boundary(end) {
                end -= 1;
            }
            if !ranges.iter().any(|&(s, e)| pos >= s && pos < e) {
                ranges.push((start, end));
                if ranges.len() >= 10 {
                    break;
                }
            }
            search = pos + anchor.len();
        }
        if ranges.len() >= 10 {
            break;
        }
    }

    ranges.into_iter().map(|(s, e)| &input[s..e]).collect()
}

const SQL_ANCHORS: &[&str] = &[
    "union",
    "select",
    "sleep(",
    "benchmark(",
    "pg_sleep(",
    "extractvalue(",
    "updatexml(",
    "waitfor",
    "information_schema",
    "into outfile",
    "load_file(",
    "xp_cmdshell",
    "having ",
    "/*!",
    "' or ",
    "\" or ",
    "' and ",
    "\" and ",
    "'--",
    "\"--",
    "'#",
    "'||",
    "/**/",
    " or 1=1",
    " or '1'='1",
    ";drop ",
    ";select ",
    "copy ",
];

/// Mathematically sound necessary-condition prefilter for `evaluate_tokens`:
/// Every SQLi detection rule in `evaluate_tokens` (UNION, stacked DDL/DML, high-risk SQL functions,
/// WAITFOR, COPY PROGRAM, MSSQL XP, schema/OUTFILE, CASE/HAVING, boolean AND/OR/XOR/&&/||, subquery SELECT)
/// requires at least one of these ASCII case-insensitive substrings — except Rule 6 (quote breakout + comment),
/// which is checked explicitly right alongside it.
fn sqli_prefilter_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build([
                "union",
                "select",
                "and",
                "or",
                "&&",
                "||",
                "sleep",
                "benchmark",
                "pg_",
                "extractvalue",
                "updatexml",
                "load_file",
                "dbms_",
                "utl_",
                "xp_",
                "sp_oacreate",
                "openrowset",
                "lo_import",
                "lo_export",
                "gtid_subset",
                "waitfor",
                "copy",
                "into",
                "information_schema",
                "sqlite_",
                "all_tab",
                "user_tab",
                "dba_tab",
                "case",
                "having",
                "insert",
                "update",
                "delete",
                "drop",
                "alter",
                "create",
                "truncate",
                "exec",
                "declare",
                "shutdown",
            ])
            .expect("valid SQLi prefilter AC")
    })
}

/// Deterministic multi-context semantic SQLi analyzer (anchor-sliced for large payloads).
pub fn inspect_sqli(location: &str, input: &str) -> Option<Finding> {
    if input.len() < 3 {
        return None;
    }

    let mut has_sql_trigger = false;
    let mut has_quote = false;
    let mut has_comment_char = false;
    for &b in input.as_bytes() {
        match b {
            b'\'' | b'"' => {
                has_sql_trigger = true;
                has_quote = true;
            }
            b'-' | b'#' | b'/' => {
                has_sql_trigger = true;
                has_comment_char = true;
            }
            b'=' | b';' | b'(' | b' ' | b'\t' | b'\n' | b'$' => {
                has_sql_trigger = true;
            }
            _ => {}
        }
    }
    if !has_sql_trigger {
        return None;
    }

    // Zero-allocation mathematically sound prefilter: skip tokenization unless a required keyword
    // or a quote-breakout + comment starter (`--`, `#`, `/*`) is present.
    let maybe_quote_comment = has_quote
        && has_comment_char
        && (input.contains("--") || input.contains('#') || input.contains("/*"));
    if !maybe_quote_comment && !sqli_prefilter_ac().is_match(input) {
        return None;
    }

    // Compute external search-URL & binary-string-extract context on the FULL input before anchor slicing!
    let is_external_search_url = looks_like_external_search_url(input);
    let is_binary_extract = location.contains(".strings[");
    let windows = extract_anchor_windows(input, 4096, 512, SQL_ANCHORS);
    for slice in windows {
        if let Some(f) =
            inspect_sqli_slice(location, slice, is_external_search_url, is_binary_extract)
        {
            return Some(f);
        }
    }
    None
}

fn inspect_sqli_slice(
    location: &str,
    input: &str,
    is_external_search_url: bool,
    is_binary_extract: bool,
) -> Option<Finding> {
    // Reject compressed binary blobs accidentally stored inside JSON/raw bodies (e.g. zlib telemetry)
    if crate::normalize::looks_actually_binary_str(input) {
        return None;
    }
    let contexts = [
        QuoteContext::None,
        QuoteContext::SingleQuote,
        QuoteContext::DoubleQuote,
    ];

    for ctx in contexts {
        if matches!(ctx, QuoteContext::SingleQuote) && !input.contains('\'') {
            continue;
        }
        if matches!(ctx, QuoteContext::DoubleQuote) && !input.contains('"') {
            continue;
        }

        let tokens = tokenize_sql(input, ctx);
        if tokens.len() < 2 {
            continue;
        }

        // In SingleQuote/DoubleQuote breakout contexts:
        // 1. Reject false quote-breakouts caused by English contractions (`we're`, `don't`, `Euler's`).
        // 2. Reject multi-paragraph prose/LaTeX documents where synthetic opening quote swallowed 3+ lines.
        // 3. Reject quoted example text inside non-ASCII prose (`sql注入的"and 1=1"测试法...`).
        if !matches!(ctx, QuoteContext::None)
            && (is_english_contraction_breakout(&tokens)
                || tokens[0].text.bytes().filter(|&b| b == b'\n').count() >= 3
                || is_quoted_non_ascii_prose_example(&tokens))
        {
            continue;
        }

        if let Some((rule_id, score, severity, explanation, fp)) = evaluate_tokens(
            &tokens,
            ctx,
            is_external_search_url,
            is_binary_extract,
            input.contains("/*!"),
        ) {
            let trace = format!(
                "ctx={} fp={} tokens=[{}]",
                ctx.label(),
                fp,
                tokens
                    .iter()
                    .take(18)
                    .map(|t| format!("{}:{}", t.kind.code(), truncate(&t.text, 16)))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "sqli".into(),
                rule_id: rule_id.into(),
                severity,
                score,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation,
                token_trace: Some(trace),
            });
        }
    }

    None
}

fn is_english_contraction_breakout(tokens: &[Token]) -> bool {
    if tokens.len() < 2 || tokens[0].kind != TokKind::String {
        return false;
    }
    let next = &tokens[1];
    if next.kind != TokKind::Bareword {
        return false;
    }
    let nl = next.text.to_ascii_lowercase();
    // Contraction suffixes right after a quote (`we're`, `don't`, `Euler's`, `I've`, `we'll`, `I'm`, `they'd`)
    matches!(nl.as_str(), "s" | "t" | "re" | "ve" | "ll" | "m" | "d")
}

/// Detect benign non-ASCII prose quoting a short SQL example (e.g. `sql注入的"and 1=1,and 1=2"测试法...`):
/// Both the opening synthetic string AND a subsequent closing string contain non-ASCII natural prose,
/// with NO SQL comment terminator, NO UNION/SELECT, and NO dangerous SQL function.
fn is_quoted_non_ascii_prose_example(tokens: &[Token]) -> bool {
    if tokens.len() < 3 || tokens[0].kind != TokKind::String {
        return false;
    }
    let has_cjk_before = !tokens[0].text.is_ascii();
    if !has_cjk_before {
        return false;
    }
    let has_cjk_closing_str = tokens[1..]
        .iter()
        .any(|t| t.kind == TokKind::String && !t.text.is_ascii());
    let has_danger = tokens.iter().any(|t| {
        matches!(
            t.kind,
            TokKind::Comment | TokKind::Union | TokKind::Function | TokKind::Semicolon
        ) || t.text.eq_ignore_ascii_case("SELECT")
    });
    has_cjk_closing_str && !has_danger
}

/// Detect benign external search-engine / documentation search URLs (`https://.../search?...`)
/// — including when wrapped inside binary/protobuf telemetry frames — that carry search queries
/// without SQL breakout comments or dangerous SQLi payloads.
fn looks_like_external_search_url(input: &str) -> bool {
    let trimmed = input.trim();
    let has_http_prefix = crate::normalize::starts_with_ascii_ignore_case(trimmed, "http://")
        || crate::normalize::starts_with_ascii_ignore_case(trimmed, "https://");
    let has_embedded_search_url = !has_http_prefix
        && (crate::normalize::contains_ascii_ignore_case(trimmed, "https://")
            || crate::normalize::contains_ascii_ignore_case(trimmed, "http://"))
        && (crate::normalize::contains_ascii_ignore_case(trimmed, "/search?")
            || crate::normalize::contains_ascii_ignore_case(trimmed, "/s?q=")
            || crate::normalize::contains_ascii_ignore_case(trimmed, "/s?wd=")
            || crate::normalize::contains_ascii_ignore_case(trimmed, "/query?q="));
    if !has_http_prefix && !has_embedded_search_url {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("/**/")
        || lower.contains("/*!")
        || lower.contains("'--")
        || lower.contains("\"--")
        || lower.contains("sleep(")
        || lower.contains("extractvalue(")
        || lower.contains("updatexml(")
        || lower.contains("union select")
    {
        return false;
    }
    has_embedded_search_url
        || lower.contains("/search")
        || lower.contains("/s?")
        || lower.contains("/query?")
        || lower.contains("?q=")
        || lower.contains("&q=")
}

fn tokenize_sql(input: &str, ctx: QuoteContext) -> Vec<Token> {
    let prefixed;
    let src = match ctx {
        QuoteContext::None => input,
        QuoteContext::SingleQuote => {
            prefixed = format!("'{input}");
            &prefixed
        }
        QuoteContext::DoubleQuote => {
            prefixed = format!("\"{input}");
            &prefixed
        }
    };

    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line: u32 = 0;
    let mut tokens: Vec<Token> = Vec::with_capacity(24);

    while i < len && tokens.len() < 256 {
        let b = bytes[i];

        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Single-line comment `--`:
        // Ignore Markdown / YAML horizontal rules (`---`, `----`, etc.) unless immediately after quote/paren breakout!
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let mut dash_end = i;
            while dash_end < len && bytes[dash_end] == b'-' {
                dash_end += 1;
            }
            let dash_count = dash_end - i;
            let after_breakout = tokens
                .last()
                .map(|t| matches!(t.kind, TokKind::String | TokKind::RParen) && t.line == line)
                .unwrap_or(false);
            if dash_count >= 3 && !after_breakout {
                i = dash_end;
                continue;
            }
            tokens.push(Token {
                kind: TokKind::Comment,
                text: "--".into(),
                line,
            });
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Hash comment `#` (MySQL) — ignore CSS hex colors (`#fff`, `#333333`) when not after quote/paren breakout!
        if b == b'#' {
            let after_breakout = tokens
                .last()
                .map(|t| matches!(t.kind, TokKind::String | TokKind::RParen))
                .unwrap_or(false);
            let mut hex_end = i + 1;
            while hex_end < len && bytes[hex_end].is_ascii_hexdigit() {
                hex_end += 1;
            }
            let hex_len = hex_end - (i + 1);
            let looks_like_css_color = !after_breakout
                && (hex_len == 3 || hex_len == 6 || hex_len == 8)
                && (hex_end >= len || !bytes[hex_end].is_ascii_alphanumeric());
            if looks_like_css_color {
                i = hex_end;
                continue;
            }
            tokens.push(Token {
                kind: TokKind::Comment,
                text: "#".into(),
                line,
            });
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comment `/* ... */` + MySQL conditional inline comment `/*!50000 UNION*/`
        // Only treat properly closed `/* ... */` as a SQL comment (unclosed `/*` like S3 glob `bucket/*` is NOT a SQL comment!)
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            if i + 2 < len && bytes[i + 2] == b'!' {
                i += 3;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            if let Some(end_rel) = src[i + 2..].find("*/") {
                line += src[i + 2..i + 2 + end_rel]
                    .bytes()
                    .filter(|&c| c == b'\n')
                    .count() as u32;
                i += 2 + end_rel + 2;
                tokens.push(Token {
                    kind: TokKind::Comment,
                    text: "/**/".into(),
                    line,
                });
                continue;
            }
        }
        if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            continue;
        }

        // PostgreSQL dollar-quoted string `$$...$$`
        if b == b'$' && i + 1 < len && bytes[i + 1] == b'$' {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'$' && bytes[i + 1] == b'$') {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(len);
            tokens.push(Token {
                kind: TokKind::String,
                text: src[start..i].to_string(),
                line,
            });
            continue;
        }

        // Typed string literals `N'...'`, `X'...'`, `B'...'`
        if matches!(b, b'N' | b'n' | b'X' | b'x' | b'B' | b'b')
            && i + 1 < len
            && bytes[i + 1] == b'\''
            && tokens.last().map(|t| t.kind != TokKind::Bareword).unwrap_or(true)
        {
            i += 1;
            continue;
        }

        // Quoted strings `'...'` or `"..."`
        if b == b'\'' || b == b'"' {
            let quote = b;
            let start = i;
            let start_line = line;
            i += 1;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                    let ch = src[i..].chars().next().unwrap();
                    i += ch.len_utf8();
                    continue;
                }
                if bytes[i] == quote {
                    if i + 1 < len && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                let ch = src[i..].chars().next().unwrap();
                i += ch.len_utf8();
            }
            tokens.push(Token {
                kind: TokKind::String,
                text: src[start..i].to_string(),
                line: start_line,
            });
            continue;
        }

        // System / user variable `@@version`, `@x`
        if b == b'@' {
            let start = i;
            i += 1;
            if i < len && bytes[i] == b'@' {
                i += 1;
            }
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token {
                kind: TokKind::Variable,
                text: src[start..i].to_string(),
                line,
            });
            continue;
        }

        // Numbers including `0x...` hex, `0b...` binary, and scientific notation `1e0UNION`
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && i + 1 < len && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                while i < len && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
            } else if b == b'0' && i + 1 < len && (bytes[i + 1] == b'b' || bytes[i + 1] == b'B') {
                i += 2;
                while i < len && (bytes[i] == b'0' || bytes[i] == b'1') {
                    i += 1;
                }
            } else {
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                if i < len && (bytes[i] == b'e' || bytes[i] == b'E') {
                    let save = i;
                    i += 1;
                    if i < len && (bytes[i] == b'+' || bytes[i] == b'-') {
                        i += 1;
                    }
                    if i < len && bytes[i].is_ascii_digit() {
                        while i < len && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                    } else {
                        i = save;
                    }
                }
            }
            tokens.push(Token {
                kind: TokKind::Number,
                text: src[start..i].to_string(),
                line,
            });
            continue;
        }

        // Multi-char operators
        if i + 1 < len {
            let pair = &bytes[i..i + 2];
            match pair {
                b"&&" => {
                    tokens.push(Token {
                        kind: TokKind::Logic,
                        text: "&&".into(),
                        line,
                    });
                    i += 2;
                    continue;
                }
                b"||" => {
                    if i + 2 < len && bytes[i + 2] == b'|' {
                        while i < len && bytes[i] == b'|' {
                            i += 1;
                        }
                        continue;
                    }
                    tokens.push(Token {
                        kind: TokKind::Logic,
                        text: "||".into(),
                        line,
                    });
                    i += 2;
                    continue;
                }
                b"!=" | b"<>" | b"<=" | b">=" | b":=" | b"::" => {
                    tokens.push(Token {
                        kind: TokKind::Operator,
                        text: std::str::from_utf8(pair).unwrap_or("").to_string(),
                        line,
                    });
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }

        match b {
            b';' => {
                tokens.push(Token { kind: TokKind::Semicolon, text: ";".into(), line });
                i += 1;
                continue;
            }
            b'(' => {
                tokens.push(Token { kind: TokKind::LParen, text: "(".into(), line });
                i += 1;
                continue;
            }
            b')' => {
                tokens.push(Token { kind: TokKind::RParen, text: ")".into(), line });
                i += 1;
                continue;
            }
            b',' => {
                tokens.push(Token { kind: TokKind::Comma, text: ",".into(), line });
                i += 1;
                continue;
            }
            b'=' | b'<' | b'>' | b'~' => {
                tokens.push(Token {
                    kind: TokKind::Operator,
                    text: (b as char).to_string(),
                    line,
                });
                i += 1;
                continue;
            }
            b'+' | b'-' | b'*' | b'/' | b'%' | b'^' => {
                tokens.push(Token {
                    kind: TokKind::Arith,
                    text: (b as char).to_string(),
                    line,
                });
                i += 1;
                continue;
            }
            _ => {}
        }

        if b.is_ascii_alphabetic() || b == b'_' || b == b'`' {
            let start = i;
            if b == b'`' {
                i += 1;
                while i < len && bytes[i] != b'`' {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            } else {
                while i < len
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
            }
            let word = &src[start..i];
            let upper = word.trim_matches('`').to_ascii_uppercase();
            let mut la = i;
            while la < len && bytes[la].is_ascii_whitespace() {
                la += 1;
            }
            let followed_by_paren = la < len && bytes[la] == b'(';

            let kind = classify_word(&upper, followed_by_paren);
            tokens.push(Token {
                kind,
                text: word.to_string(),
                line,
            });
            continue;
        }

        // Preserve non-ASCII words (e.g. CJK prose) as Bareword tokens so natural-language tail checks work!
        let ch = src[i..].chars().next().unwrap();
        if ch.is_alphabetic() {
            let start = i;
            i += ch.len_utf8();
            while i < len {
                let next_ch = src[i..].chars().next().unwrap();
                if next_ch.is_alphanumeric() {
                    i += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(Token {
                kind: TokKind::Bareword,
                text: src[start..i].to_string(),
                line,
            });
            continue;
        }

        i += ch.len_utf8();
    }

    tokens
}

fn classify_word(upper: &str, followed_by_paren: bool) -> TokKind {
    if upper == "UNION" {
        return TokKind::Union;
    }
    if matches!(upper, "AND" | "OR" | "XOR") {
        return TokKind::Logic;
    }
    if matches!(
        upper,
        "LIKE" | "RLIKE" | "REGEXP" | "DIV" | "MOD" | "SOUNDS" | "ILIKE"
    ) {
        return TokKind::Operator;
    }
    if followed_by_paren
        && matches!(
            upper,
            "SLEEP"
                | "BENCHMARK"
                | "PG_SLEEP"
                | "PG_READ_FILE"
                | "PG_LS_DIR"
                | "PG_TERMINATE_BACKEND"
                | "EXTRACTVALUE"
                | "UPDATEXML"
                | "LOAD_FILE"
                | "CHAR"
                | "CHR"
                | "CONCAT"
                | "CONCAT_WS"
                | "GROUP_CONCAT"
                | "SUBSTR"
                | "SUBSTRING"
                | "MID"
                | "ASCII"
                | "ORD"
                | "HEX"
                | "UNHEX"
                | "IF"
                | "IFNULL"
                | "COALESCE"
                | "VERSION"
                | "DATABASE"
                | "USER"
                | "CURRENT_USER"
                | "SYSTEM_USER"
                | "SCHEMA"
                | "CAST"
                | "CONVERT"
                | "ELT"
                | "MAKE_SET"
                | "EXP"
                | "FLOOR"
                | "RAND"
                | "GTID_SUBSET"
                | "JSON_KEYS"
                | "JSON_EXTRACT"
                | "DBMS_PIPE.RECEIVE_MESSAGE"
                | "DBMS_LOCK.SLEEP"
                | "UTL_HTTP.REQUEST"
                | "UTL_INADDR.GET_HOST_ADDRESS"
                | "UTL_INADDR.GET_HOST_NAME"
                | "DBMS_XMLQUERY.NEWCONTEXT"
                | "XMLTYPE"
                | "XP_CMDSHELL"
                | "XP_DIRTREE"
                | "OPENROWSET"
                | "LO_IMPORT"
                | "LO_EXPORT"
        )
    {
        return TokKind::Function;
    }
    if matches!(
        upper,
        "SELECT"
            | "FROM"
            | "WHERE"
            | "HAVING"
            | "GROUP"
            | "ORDER"
            | "BY"
            | "LIMIT"
            | "OFFSET"
            | "INSERT"
            | "INTO"
            | "VALUES"
            | "UPDATE"
            | "SET"
            | "DELETE"
            | "DROP"
            | "ALTER"
            | "CREATE"
            | "TRUNCATE"
            | "EXEC"
            | "EXECUTE"
            | "DECLARE"
            | "WAITFOR"
            | "DELAY"
            | "COPY"
            | "PROGRAM"
            | "ALL"
            | "DISTINCT"
            | "CASE"
            | "WHEN"
            | "THEN"
            | "ELSE"
            | "END"
            | "OUTFILE"
            | "DUMPFILE"
            | "INFORMATION_SCHEMA"
            | "INFORMATION_SCHEMA.TABLES"
            | "INFORMATION_SCHEMA.COLUMNS"
            | "INFORMATION_SCHEMA.SCHEMATA"
            | "PG_CATALOG"
            | "PG_SHADOW"
            | "SQLITE_MASTER"
            | "SQLITE_SCHEMA"
            | "SYSOBJECTS"
            | "SYSCOLUMNS"
            | "XP_CMDSHELL"
            | "XP_DIRTREE"
            | "XP_FILEEXIST"
            | "SP_OACREATE"
            | "ALL_TABLES"
            | "USER_TABLES"
            | "DBA_TABLES"
            | "ALL_TAB_COLUMNS"
            | "USER_TAB_COLUMNS"
            | "DUAL"
    ) {
        return TokKind::Keyword;
    }
    TokKind::Bareword
}

/// Check if a token slice after a boolean predicate ends with illegal natural-language prose
/// (2+ consecutive bareword words on the same line, e.g. `1 and 1=1 is a very basic mathematical operation`).
fn has_trailing_prose_tail(after_expr: &[&Token]) -> bool {
    let mut bare_run = 0usize;
    for t in after_expr {
        match t.kind {
            TokKind::Bareword => {
                // Skip SQL keywords/clauses or NULL/TRUE/FALSE
                let up = t.text.to_ascii_uppercase();
                if matches!(up.as_str(), "NULL" | "TRUE" | "FALSE" | "IS" | "NOT" | "AS" | "ASC" | "DESC") {
                    bare_run = 0;
                } else {
                    bare_run += 1;
                    if bare_run >= 2 {
                        return true;
                    }
                }
            }
            TokKind::Logic | TokKind::Keyword | TokKind::Semicolon | TokKind::RParen | TokKind::Union => {
                // Valid SQL continuation
                return false;
            }
            _ => {
                bare_run = 0;
            }
        }
    }
    false
}

/// Check if a comment token exists on the SAME line or after `target_line` (trailing comment terminator).
fn has_trailing_comment_after(all_tokens: &[Token], min_line: u32) -> bool {
    all_tokens
        .iter()
        .any(|t| t.kind == TokKind::Comment && t.line >= min_line)
}

fn evaluate_tokens(
    tokens: &[Token],
    ctx: QuoteContext,
    is_external_search_url: bool,
    is_binary_extract: bool,
    has_mysql_version_comment: bool,
) -> Option<(&'static str, u32, Severity, String, String)> {
    let mut folded: Vec<&Token> = tokens
        .iter()
        .filter(|t| t.kind != TokKind::Comment)
        .collect();

    let mut i = 0;
    while i + 2 < folded.len() {
        if folded[i].kind == TokKind::Number
            && folded[i + 1].kind == TokKind::Arith
            && folded[i + 2].kind == TokKind::Number
            && folded[i].line == folded[i + 2].line
        {
            folded.drain(i + 1..=i + 2);
            continue;
        }
        i += 1;
    }

    let fp: String = folded.iter().take(12).map(|t| t.kind.code()).collect();
    let uppers: Vec<String> = folded
        .iter()
        .map(|t| t.text.trim_matches('`').to_ascii_uppercase())
        .collect();

    // 1. UNION [ALL|DISTINCT] [(] SELECT with strict SQL grammar between UNION and SELECT
    // Only `ALL`, `DISTINCT`, or `(` may legally appear between UNION and SELECT (eliminates `"The union leaders select..."` FP!)
    for idx in 0..folded.len() {
        if folded[idx].kind == TokKind::Union {
            let mut sel_idx_opt = None;
            for look in 1..=4 {
                let Some(cand) = uppers.get(idx + look) else {
                    break;
                };
                if cand == "SELECT" {
                    sel_idx_opt = Some(idx + look);
                    break;
                }
                if !matches!(cand.as_str(), "ALL" | "DISTINCT" | "(") {
                    break;
                }
            }
            if let Some(sel_idx) = sel_idx_opt {
                let after_sel = folded.get(sel_idx + 1);
                let has_trail_comment = has_trailing_comment_after(tokens, folded[sel_idx].line);

                // Reject benign external search URLs like `https://.../search?q=union+select+...`
                // unless there's a quote breakout or trailing comment or SQLi function!
                if is_external_search_url && matches!(ctx, QuoteContext::None) && !has_trail_comment {
                    continue;
                }

                let valid_projection = if has_mysql_version_comment {
                    true
                } else {
                    match after_sel {
                        Some(t) => {
                            // Reject non-ASCII prose immediately after SELECT (`union select 关键字怎么用`)
                            if !t.text.is_ascii() && t.kind == TokKind::Bareword {
                                false
                            } else if matches!(
                                t.kind,
                                TokKind::Number
                                    | TokKind::String
                                    | TokKind::Function
                                    | TokKind::Variable
                                    | TokKind::LParen
                            ) || t.text == "*"
                                || t.text.eq_ignore_ascii_case("NULL")
                                || t.text.eq_ignore_ascii_case("ALL")
                                || t.text.eq_ignore_ascii_case("DISTINCT")
                            {
                                true
                            } else if t.kind == TokKind::Bareword && t.text.is_ascii() {
                                // `UNION SELECT col1, col2` or `UNION SELECT col FROM tbl`
                                // Reject natural English sentences like `"The union select members from each department to form a committee."`
                                let immediate_comma = folded
                                    .get(sel_idx + 2)
                                    .map(|n| n.kind == TokKind::Comma)
                                    .unwrap_or(false);
                                let immediate_from_valid = uppers[sel_idx + 2..]
                                    .iter()
                                    .take(5)
                                    .position(|w| w == "FROM")
                                    .map(|off| {
                                        let after_tbl = sel_idx + 2 + off + 2;
                                        let tail = folded.get(after_tbl..).unwrap_or(&[]);
                                        !has_trailing_prose_tail(tail)
                                    })
                                    .unwrap_or(false);
                                immediate_comma
                                    || immediate_from_valid
                                    || has_trail_comment
                                    || !matches!(ctx, QuoteContext::None)
                            } else {
                                has_trail_comment || !matches!(ctx, QuoteContext::None)
                            }
                        }
                        None => false,
                    }
                };
                if valid_projection {
                    return Some((
                        "L1-SQLI-UNION",
                        95,
                        Severity::Critical,
                        "UNION SELECT SQL injection structure detected".into(),
                        fp,
                    ));
                }
            }
        }
    }

    // 2. Stacked queries: `;` followed by DML/DDL/EXEC/WAITFOR/COPY
    for idx in 0..folded.len().saturating_sub(1) {
        if folded[idx].kind == TokKind::Semicolon {
            let next = uppers[idx + 1].as_str();
            if matches!(
                next,
                "SELECT"
                    | "INSERT"
                    | "UPDATE"
                    | "DELETE"
                    | "DROP"
                    | "ALTER"
                    | "CREATE"
                    | "TRUNCATE"
                    | "EXEC"
                    | "EXECUTE"
                    | "DECLARE"
                    | "WAITFOR"
                    | "COPY"
                    | "SHUTDOWN"
            ) {
                return Some((
                    "L1-SQLI-STACKED",
                    95,
                    Severity::Critical,
                    format!("Stacked SQL query detected (`; {next}`)"),
                    fp,
                ));
            }
        }
    }

    // 3. High-risk SQLi functions, Postgres COPY FROM PROGRAM, MSSQL WAITFOR, schema dumps
    for idx in 0..folded.len() {
        let u = uppers[idx].as_str();
        if folded[idx].kind == TokKind::Function
            && matches!(
                u,
                "SLEEP"
                    | "BENCHMARK"
                    | "PG_SLEEP"
                    | "PG_READ_FILE"
                    | "PG_LS_DIR"
                    | "PG_TERMINATE_BACKEND"
                    | "EXTRACTVALUE"
                    | "UPDATEXML"
                    | "LOAD_FILE"
                    | "DBMS_PIPE.RECEIVE_MESSAGE"
                    | "DBMS_LOCK.SLEEP"
                    | "UTL_HTTP.REQUEST"
                    | "UTL_INADDR.GET_HOST_ADDRESS"
                    | "DBMS_XMLQUERY.NEWCONTEXT"
                    | "XP_CMDSHELL"
                    | "XP_DIRTREE"
                    | "OPENROWSET"
                    | "LO_IMPORT"
                    | "LO_EXPORT"
                    | "GTID_SUBSET"
            )
        {
            return Some((
                "L1-SQLI-FUNC",
                95,
                Severity::Critical,
                format!("High-risk SQL injection function `{u}(...)` detected"),
                fp,
            ));
        }
        if u == "WAITFOR" && uppers.get(idx + 1).map(|s| s.as_str()) == Some("DELAY") {
            return Some((
                "L1-SQLI-WAITFOR",
                95,
                Severity::Critical,
                "MSSQL time-based blind SQLi (`WAITFOR DELAY`) detected".into(),
                fp,
            ));
        }
        if u == "COPY" && uppers[idx + 1..].iter().any(|w| w == "PROGRAM") {
            return Some((
                "L1-SQLI-PG-COPY",
                95,
                Severity::Critical,
                "PostgreSQL `COPY ... FROM PROGRAM` RCE SQLi detected".into(),
                fp,
            ));
        }
        if u.contains("XP_CMDSHELL")
            || u.contains("XP_DIRTREE")
            || u.contains("XP_FILEEXIST")
            || u.contains("SP_OACREATE")
        {
            return Some((
                "L1-SQLI-MSSQL-XP",
                95,
                Severity::Critical,
                format!("MSSQL extended stored procedure `{u}` detected"),
                fp,
            ));
        }
        if (u == "INTO"
            && matches!(
                uppers.get(idx + 1).map(|s| s.as_str()),
                Some("OUTFILE") | Some("DUMPFILE")
            )
            && folded
                .get(idx + 2)
                .map(|t| t.kind == TokKind::String)
                .unwrap_or(false))
            || u.starts_with("INFORMATION_SCHEMA")
            || u == "SQLITE_MASTER"
            || u == "SQLITE_SCHEMA"
            || u == "PG_SHADOW"
            || u == "ALL_TABLES"
            || u == "USER_TABLES"
            || u == "DBA_TABLES"
            || u == "ALL_TAB_COLUMNS"
            || u == "USER_TAB_COLUMNS"
        {
            return Some((
                "L1-SQLI-SCHEMA",
                85,
                Severity::High,
                format!("SQL schema / file extraction token `{u}` detected"),
                fp,
            ));
        }
    }

    // 4. SQL conditional blind expression: `CASE WHEN ... THEN ... END` and `HAVING`
    if let Some(case_pos) = uppers.iter().position(|w| w == "CASE") {
        let rest_up = &uppers[case_pos + 1..];
        let rest_tok = &folded[case_pos + 1..];
        let has_when = rest_up.iter().any(|w| w == "WHEN");
        let has_then = rest_up.iter().any(|w| w == "THEN");
        let has_end = rest_up.iter().any(|w| w == "END");
        let has_sql_op = rest_tok
            .iter()
            .any(|t| matches!(t.kind, TokKind::Operator | TokKind::Function));
        if has_when && has_then && (has_end || has_sql_op) {
            return Some((
                "L1-SQLI-CASE-WHEN",
                85,
                Severity::High,
                "Conditional SQL `CASE WHEN ... THEN` blind injection structure detected".into(),
                fp,
            ));
        }
    }
    if let Some(hav_pos) = uppers.iter().position(|w| w == "HAVING") {
        let rhs = &folded[hav_pos + 1..];
        let has_cmp = rhs.windows(3).any(|w| {
            matches!(
                (w[0].kind, w[1].kind, w[2].kind),
                (
                    TokKind::Number | TokKind::String | TokKind::Bareword,
                    TokKind::Operator,
                    TokKind::Number | TokKind::String | TokKind::Bareword
                )
            )
        });
        if has_cmp {
            return Some((
                "L1-SQLI-HAVING",
                85,
                Severity::High,
                "SQL `HAVING` boolean probe detected".into(),
                fp,
            ));
        }
    }

    // 5. Boolean tautology & quote-breakout logic (with grammatical tail validity & line-local comment!)
    for idx in 0..folded.len() {
        if folded[idx].kind == TokKind::Logic {
            let logic_line = folded[idx].line;
            let rhs: Vec<&Token> = folded[idx + 1..]
                .iter()
                .copied()
                .take_while(|t| t.line <= logic_line + 1)
                .collect();
            let has_trail_comment = has_trailing_comment_after(tokens, logic_line);

            let has_tautology = rhs.windows(3).any(|w| {
                w[1].kind == TokKind::Operator
                    && matches!(w[1].text.as_str(), "=" | "!=" | "<>" | "LIKE" | "like")
                    && ((w[0].kind == TokKind::Number && w[2].kind == TokKind::Number)
                        || (w[0].kind == TokKind::String && w[2].kind == TokKind::String)
                        || (w[0].text.eq_ignore_ascii_case(&w[2].text)
                            && matches!(
                                w[0].kind,
                                TokKind::Bareword | TokKind::Number | TokKind::String
                            )))
            });
            let has_comparison = rhs.windows(3).any(|w| {
                matches!(
                    (w[0].kind, w[1].kind, w[2].kind),
                    (
                        TokKind::Number
                            | TokKind::String
                            | TokKind::Bareword
                            | TokKind::Variable
                            | TokKind::Function,
                        TokKind::Operator,
                        TokKind::Number
                            | TokKind::String
                            | TokKind::Bareword
                            | TokKind::Variable
                            | TokKind::Function
                    )
                )
            });
            let has_subquery = rhs.windows(2).any(|w| {
                w[0].kind == TokKind::LParen && w[1].text.eq_ignore_ascii_case("SELECT")
            });
            let has_func_call = rhs.iter().take(4).any(|t| t.kind == TokKind::Function);

            // Avoid false positives on pipe-delimited analytics payloads (`"}||https://...`)
            let is_pipe_delim = folded[idx].text == "||"
                && rhs
                    .first()
                    .map(|t| {
                        t.text.eq_ignore_ascii_case("http") || t.text.eq_ignore_ascii_case("https")
                    })
                    .unwrap_or(false);
            if is_pipe_delim {
                continue;
            }

            // Require `literal_truth` (`' OR 1`) to terminate cleanly or be followed by SQL syntax,
            // NOT natural-language ordinals/nouns like `D'or 1st parfume` (`s:'D', &:or, 1:1, n:st, n:parfume`).
            let literal_truth_tail_ok = match rhs.get(1) {
                None => true,
                Some(t) => matches!(
                    t.kind,
                    TokKind::Comment
                        | TokKind::Semicolon
                        | TokKind::RParen
                        | TokKind::Logic
                        | TokKind::Operator
                        | TokKind::Arith
                        | TokKind::Union
                        | TokKind::Keyword
                ),
            };
            let literal_truth = rhs
                .first()
                .map(|t| t.kind == TokKind::Number)
                .unwrap_or(false)
                && folded[idx].text != "||"
                && (has_trail_comment || (!matches!(ctx, QuoteContext::None) && literal_truth_tail_ok));

            // Exact SQL tautology right after AND/OR: e.g. `2 and 2=2`, `' OR 'a'='a`, `1 OR 1=1`
            let exact_self_tautology_pos = rhs.windows(3).take(3).position(|w| {
                w[1].kind == TokKind::Operator
                    && matches!(w[1].text.as_str(), "=" | "!=" | "<>")
                    && ((w[0].kind == TokKind::Number && w[2].kind == TokKind::Number)
                        || (w[0].kind == TokKind::String && w[2].kind == TokKind::String))
            });

            let strong_boolean = if !matches!(ctx, QuoteContext::None) {
                if folded[idx].text == "||" {
                    has_tautology || has_subquery || has_func_call
                } else {
                    has_comparison || has_subquery || has_func_call || literal_truth
                }
            } else {
                // In QuoteContext::None, enforce SQL grammatical tail validity to eliminate prose FPs
                // like `"1 and 1=1 is a very basic mathematical operation"`!
                let preceded_by_num = idx > 0
                    && folded[idx - 1].kind == TokKind::Number
                    && folded[idx - 1].line == logic_line;
                let paren_breakout = idx > 0
                    && folded[idx - 1].kind == TokKind::RParen
                    && folded[idx - 1].line == logic_line;
                let prose_tail = if let Some(p) = exact_self_tautology_pos {
                    let tail_start = (p + 3).min(rhs.len());
                    has_trailing_prose_tail(&rhs[tail_start..])
                } else {
                    has_trailing_prose_tail(&rhs)
                };

                if prose_tail && !has_trail_comment && !has_subquery && !has_func_call {
                    false
                } else {
                    (preceded_by_num && exact_self_tautology_pos.is_some())
                        || ((idx == 1 && preceded_by_num || paren_breakout || has_trail_comment)
                            && (has_tautology || has_subquery || has_func_call || literal_truth))
                }
            };

            let looks_like_html_markup = matches!(ctx, QuoteContext::None)
                && !has_trail_comment
                && !has_subquery
                && !has_func_call
                && tokens.iter().filter(|t| t.text == "<" || t.text == ">").count() >= 4
                && uppers.iter().any(|w| matches!(w.as_str(), "DIV" | "SPAN" | "CLASS" | "STYLE" | "HREF"));
            if strong_boolean
                && !looks_like_html_markup
                && !(is_external_search_url
                    && !has_trail_comment
                    && !has_subquery
                    && !has_func_call
                    && !has_tautology)
            {
                return Some((
                    "L1-SQLI-BOOLEAN",
                    85,
                    Severity::Critical,
                    "Boolean / conditional SQL injection expression detected".into(),
                    fp,
                ));
            }
        }
    }

    // 6. Quote breakout + comment (`admin'--`, `' ORDER BY 5--`, `' GROUP BY 1#`)
    if !matches!(ctx, QuoteContext::None) && has_trailing_comment_after(tokens, 0) {
        let has_order_or_group = uppers
            .windows(2)
            .any(|w| (w[0] == "ORDER" || w[0] == "GROUP") && w[1] == "BY");
        if has_order_or_group {
            return Some((
                "L1-SQLI-ORDERBY",
                85,
                Severity::High,
                "SQL ORDER/GROUP BY enumeration with comment terminator detected".into(),
                fp,
            ));
        }
        if !is_binary_extract
            && folded.len() == 1
            && folded[0].kind == TokKind::String
            && tokens.len() >= 2
            && tokens[1].kind == TokKind::Comment
        {
            return Some((
                "L1-SQLI-AUTH-BYPASS",
                75,
                Severity::High,
                "SQL quote termination immediately followed by comment marker (`'--` / `'#`)"
                    .into(),
                fp,
            ));
        }
    }

    // 7. Embedded SQL Subquery `SELECT ... FROM ...` — require valid SQL injection entry context!
    // Eliminates benign standalone SQL search queries & pasted SQL documentation paragraphs!
    if let Some(sel_pos) = uppers.iter().position(|w| w == "SELECT") {
        if let Some(from_offset) = uppers[sel_pos + 1..].iter().position(|w| w == "FROM") {
            let from_pos = sel_pos + 1 + from_offset;
            let between = &folded[sel_pos + 1..from_pos];
            let between_uppers = &uppers[sel_pos + 1..from_pos];
            let prose_doc_hits = uppers
                .iter()
                .filter(|w| {
                    matches!(
                        w.as_str(),
                        "THE"
                            | "THIS"
                            | "THAT"
                            | "YOUR"
                            | "YOU"
                            | "TRYING"
                            | "FEATURE"
                            | "CONSIDER"
                            | "USING"
                            | "PLEASE"
                            | "CLUSTER"
                            | "EXAMPLE"
                            | "TUTORIAL"
                    )
                })
                .count();
            let looks_like_prose_projection = between.len() > 24
                || prose_doc_hits >= 3
                || between_uppers.iter().any(|w| {
                    matches!(
                        w.as_str(),
                        "THE" | "THIS" | "THAT" | "YOUR" | "TRYING" | "FEATURE" | "CONSIDER"
                    )
                });
            let has_sql_expr = !looks_like_prose_projection
                && between.iter().any(|t| {
                    matches!(
                        t.kind,
                        TokKind::Arith | TokKind::Function | TokKind::Variable | TokKind::Comma
                    ) || t.text == "*"
                });
            let has_trail_comment = has_trailing_comment_after(tokens, folded[sel_pos].line);
            let preceded_by_injection_boundary = sel_pos > 0
                && matches!(
                    folded[sel_pos - 1].kind,
                    TokKind::LParen
                        | TokKind::Semicolon
                        | TokKind::Union
                        | TokKind::Logic
                        | TokKind::Operator
                        | TokKind::Comma
                        | TokKind::Arith
                );
            let has_sqli_exfil_token = uppers[sel_pos..].iter().any(|w| {
                w.starts_with("INFORMATION_SCHEMA")
                    || matches!(
                        w.as_str(),
                        "DUAL"
                            | "SQLITE_MASTER"
                            | "SQLITE_SCHEMA"
                            | "PG_SHADOW"
                            | "PG_CATALOG"
                            | "SYSOBJECTS"
                    )
            }) || folded[sel_pos..]
                .iter()
                .any(|t| matches!(t.kind, TokKind::Function | TokKind::Variable));

            let has_injection_entry = !matches!(ctx, QuoteContext::None)
                || preceded_by_injection_boundary
                || has_trail_comment
                || has_sqli_exfil_token;

            let after_from_sql = uppers[from_pos + 1..]
                .iter()
                .any(|w| matches!(w.as_str(), "WHERE" | "LIMIT" | "UNION" | "DUAL"))
                || !matches!(ctx, QuoteContext::None)
                || has_trail_comment
                || preceded_by_injection_boundary;

            if has_sql_expr && after_from_sql && has_injection_entry && !is_external_search_url {
                return Some((
                    "L1-SQLI-SUBQUERY",
                    80,
                    Severity::High,
                    "Embedded SQL SELECT ... FROM injection query structure detected".into(),
                    fp,
                ));
            }
        }
    }

    // 7B. Parenthesized nested subquery without FROM: `SELECT 'foo' WHERE 1 = (SELECT 'secret')`
    if !is_external_search_url {
        for idx in 0..folded.len().saturating_sub(1) {
            if folded[idx].kind == TokKind::LParen && uppers[idx + 1] == "SELECT" {
                let has_outer_sql = uppers[..idx]
                    .iter()
                    .any(|w| matches!(w.as_str(), "SELECT" | "WHERE" | "AND" | "OR" | "HAVING" | "IN"))
                    || folded[..idx]
                        .iter()
                        .any(|t| matches!(t.kind, TokKind::Operator | TokKind::Logic));
                if has_outer_sql {
                    return Some((
                        "L1-SQLI-SUBQUERY",
                        85,
                        Severity::High,
                        "Parenthesized nested SQL `(SELECT ...)` subquery injection detected".into(),
                        fp,
                    ));
                }
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sqli_strong_dialects() {
        let attacks = [
            "' OR 1=1--",
            "1'or(1=1)#",
            "1e0UNION SELECT 1,2,3--",
            "1'union(select(1),2)#",
            "1'/*!50000UNION*//*!50000SELECT*/1,2,3#",
            "admin'--",
            "1; DROP TABLE users;--",
            "1' AND SLEEP(5)#",
            "1' AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))--",
            "1; WAITFOR DELAY '0:0:5'--",
            "1; COPY t FROM PROGRAM 'id'--",
            "1' HAVING 1=1--",
            "1 AND CASE WHEN (1=1) THEN 1 ELSE 0 END",
            "1' AND PG_SLEEP(5)--",
            "1 AND (SELECT COUNT(*) FROM users) > 0",
        ];
        for payload in attacks {
            assert!(
                inspect_sqli("query.q", payload).is_some(),
                "Expected SQLi detection for: {payload}"
            );
        }
        // Padding > 8KB bypass test!
        let padded = format!("{} ' UNION SELECT 1,2,3--", "a".repeat(20_000));
        assert!(
            inspect_sqli("body.raw", &padded).is_some(),
            "Anchor-sliced SQLi must defeat >16KB padding bypass"
        );
    }

    #[test]
    fn test_sqli_no_false_positives() {
        let benign = [
            "Hello world, I want to select a plan or upgrade my account",
            "O'Reilly book about Rust programming",
            "user@example.com",
            "Please check order #12345 and let me know",
            "We support PostgreSQL, MySQL, and SQLite databases.",
            "2026-12-29T15:30:00Z",
            "1 and 1=1 is a very basic mathematical operation",
            "SELECT * FROM users WHERE users.slug = 'user411' LIMIT 1;",
            "q:site:segmentfault.com union select 关键字怎么用,ig:3BE6C1D6",
            "https://segmentfault.com/search?q=union+select+关键字怎么用",
            "https://segmentfault.com/search?q=select+a,b+from+t+where+x=1",
            "\x10\x14 https://example.com/search?q=select+a,b+from+users+where+status=1",
            "Inline Mathematics\n------------------\n\nInline mathematics can be written in 1 or 2 ways.",
            "The feature you are trying to use requires a cluster; consider using SELECT col1, col2 FROM tbl WHERE id = 1 in this example tutorial.",
            "<div class=\"card\" style=\"color:red\"><span>1 or 2</span></div>",
        ];
        for text in benign {
            assert!(
                inspect_sqli("json.message", text).is_none(),
                "Unexpected SQLi FP on benign text `{text}`"
            );
        }
    }
}
