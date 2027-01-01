//! Recursive-Descent Substring SQL AST Parser & Constant-Folding Evaluator (V2).
//!
//! Improvements over V1:
//! - Anchor-sliced for inputs > 4KB (defeats >8KB padding bypasses!)
//! - True multi-start substring scanning (scans expression entry offsets, not only token 0!)
//! - Expanded constant folding: bitwise (`^`, `&`, `|`, `~`), `DIV`/`MOD`, `IN(...)`, `BETWEEN`,
//!   `IS [NOT] NULL/TRUE/FALSE`, `LOWER`/`UPPER`/`SUBSTR`/`LEFT`/`RIGHT`/`REPLACE`/`HEX`/`UNHEX`/`IF`/`COALESCE`
//! - Markdown `---` horizontal rule & natural-language trailing prose disambiguation (zero FP!)

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use crate::engine::sqli::extract_anchor_windows;
use crate::normalize::truncate;
use crate::types::{Finding, Layer, Severity};
use std::borrow::Cow;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq)]
enum LexTok {
    Int(i64),
    Str(String),
    Ident(String),
    Kw(String),
    LParen,
    RParen,
    Comma,
    Semi,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    BitAnd,
    BitOr,
    PipePipe, // ||
    AmpAmp,   // &&
    Eq,
    Neq,
    Lt,
    Gt,
    Le,
    Ge,
    Bang,
    Tilde,
    Comment,
}

#[derive(Debug, Clone)]
enum Expr {
    Int(i64),
    Str(String),
    Ident(String),
    Null,
    Unary {
        op: &'static str,
        inner: Box<Expr>,
    },
    Binary {
        op: &'static str,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    InList {
        lhs: Box<Expr>,
        negated: bool,
        items: Vec<Expr>,
    },
    Between {
        lhs: Box<Expr>,
        negated: bool,
        low: Box<Expr>,
        high: Box<Expr>,
    },
    FuncCall {
        name: String,
        args: Vec<Expr>,
    },
    Subquery,
}

#[derive(Debug, Clone, PartialEq)]
enum ConstVal {
    Int(i64),
    Str(String),
    Bool(bool),
    Null,
}

impl Expr {
    /// Constant-fold & evaluate pure literal / built-in SQL function subtrees.
    fn eval_const(&self) -> Option<ConstVal> {
        match self {
            Expr::Int(n) => Some(ConstVal::Int(*n)),
            Expr::Str(s) => Some(ConstVal::Str(s.clone())),
            Expr::Null => Some(ConstVal::Null),
            Expr::Ident(id) => {
                let u = id.to_ascii_uppercase();
                if u == "TRUE" {
                    Some(ConstVal::Bool(true))
                } else if u == "FALSE" {
                    Some(ConstVal::Bool(false))
                } else if u == "NULL" {
                    Some(ConstVal::Null)
                } else {
                    None
                }
            }
            Expr::Unary { op, inner } => {
                let v = inner.eval_const()?;
                match (*op, v) {
                    ("-", ConstVal::Int(n)) => Some(ConstVal::Int(n.wrapping_neg())),
                    ("~", ConstVal::Int(n)) => Some(ConstVal::Int(!n)),
                    ("NOT" | "!", ConstVal::Bool(b)) => Some(ConstVal::Bool(!b)),
                    ("NOT" | "!", ConstVal::Int(n)) => Some(ConstVal::Bool(n == 0)),
                    ("IS_NULL", ConstVal::Null) => Some(ConstVal::Bool(true)),
                    ("IS_NULL", _) => Some(ConstVal::Bool(false)),
                    ("IS_NOT_NULL", ConstVal::Null) => Some(ConstVal::Bool(false)),
                    ("IS_NOT_NULL", _) => Some(ConstVal::Bool(true)),
                    _ => None,
                }
            }
            Expr::InList {
                lhs,
                negated,
                items,
            } => {
                let lv = lhs.eval_const()?;
                let mut found = false;
                for item in items {
                    if let Some(iv) = item.eval_const() {
                        if const_eq(&lv, &iv) {
                            found = true;
                            break;
                        }
                    } else {
                        return None;
                    }
                }
                Some(ConstVal::Bool(if *negated { !found } else { found }))
            }
            Expr::Between {
                lhs,
                negated,
                low,
                high,
            } => {
                let lv = lhs.eval_const()?;
                let lo = low.eval_const()?;
                let hi = high.eval_const()?;
                if let (ConstVal::Int(x), ConstVal::Int(a), ConstVal::Int(b)) = (lv, lo, hi) {
                    let inside = x >= a && x <= b;
                    Some(ConstVal::Bool(if *negated { !inside } else { inside }))
                } else {
                    None
                }
            }
            Expr::Binary { op, lhs, rhs } => {
                let lv = lhs.eval_const()?;
                let rv = rhs.eval_const()?;
                match (*op, lv, rv) {
                    ("+", ConstVal::Int(a), ConstVal::Int(b)) => {
                        Some(ConstVal::Int(a.wrapping_add(b)))
                    }
                    ("-", ConstVal::Int(a), ConstVal::Int(b)) => {
                        Some(ConstVal::Int(a.wrapping_sub(b)))
                    }
                    ("*", ConstVal::Int(a), ConstVal::Int(b)) => {
                        Some(ConstVal::Int(a.wrapping_mul(b)))
                    }
                    ("/" | "DIV", ConstVal::Int(a), ConstVal::Int(b)) if b != 0 => {
                        Some(ConstVal::Int(a / b))
                    }
                    ("%" | "MOD", ConstVal::Int(a), ConstVal::Int(b)) if b != 0 => {
                        Some(ConstVal::Int(a % b))
                    }
                    ("^", ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Int(a ^ b)),
                    ("&", ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Int(a & b)),
                    ("|", ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Int(a | b)),
                    ("CONCAT", ConstVal::Str(a), ConstVal::Str(b)) => {
                        Some(ConstVal::Str(format!("{a}{b}")))
                    }
                    ("=", a, b) => Some(ConstVal::Bool(const_eq(&a, &b))),
                    ("!=", a, b) => Some(ConstVal::Bool(!const_eq(&a, &b))),
                    ("<", ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a < b)),
                    (">", ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a > b)),
                    ("<=", ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a <= b)),
                    (">=", ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a >= b)),
                    ("LIKE", ConstVal::Str(a), ConstVal::Str(b)) => {
                        let matched = b == "%" || a.eq_ignore_ascii_case(&b);
                        Some(ConstVal::Bool(matched))
                    }
                    ("AND", a, b) => Some(ConstVal::Bool(as_truthy(&a) && as_truthy(&b))),
                    ("OR", a, b) => Some(ConstVal::Bool(as_truthy(&a) || as_truthy(&b))),
                    ("XOR", a, b) => Some(ConstVal::Bool(as_truthy(&a) ^ as_truthy(&b))),
                    _ => None,
                }
            }
            Expr::FuncCall { name, args } => {
                let u = name.to_ascii_uppercase();
                match u.as_str() {
                    "ASCII" | "ORD" => {
                        if let Some(ConstVal::Str(s)) = args.first().and_then(|a| a.eval_const()) {
                            return s.bytes().next().map(|b| ConstVal::Int(b as i64));
                        }
                        None
                    }
                    "CHAR" | "CHR" => {
                        let mut out = String::new();
                        for a in args {
                            if let Some(ConstVal::Int(n)) = a.eval_const() {
                                if (0..=127).contains(&n) {
                                    out.push(n as u8 as char);
                                }
                            } else {
                                return None;
                            }
                        }
                        if out.is_empty() {
                            None
                        } else {
                            Some(ConstVal::Str(out))
                        }
                    }
                    "CONCAT" => {
                        let mut out = String::new();
                        for a in args {
                            match a.eval_const()? {
                                ConstVal::Str(s) => out.push_str(&s),
                                ConstVal::Int(n) => out.push_str(&n.to_string()),
                                ConstVal::Bool(b) => out.push_str(if b { "1" } else { "0" }),
                                ConstVal::Null => return Some(ConstVal::Null),
                            }
                        }
                        Some(ConstVal::Str(out))
                    }
                    "LOWER" | "LCASE" => {
                        if let Some(ConstVal::Str(s)) = args.first().and_then(|a| a.eval_const()) {
                            return Some(ConstVal::Str(s.to_ascii_lowercase()));
                        }
                        None
                    }
                    "UPPER" | "UCASE" => {
                        if let Some(ConstVal::Str(s)) = args.first().and_then(|a| a.eval_const()) {
                            return Some(ConstVal::Str(s.to_ascii_uppercase()));
                        }
                        None
                    }
                    "LENGTH" | "LEN" | "CHAR_LENGTH" => {
                        if let Some(ConstVal::Str(s)) = args.first().and_then(|a| a.eval_const()) {
                            return Some(ConstVal::Int(s.len() as i64));
                        }
                        None
                    }
                    "REVERSE" => {
                        if let Some(ConstVal::Str(s)) = args.first().and_then(|a| a.eval_const()) {
                            return Some(ConstVal::Str(s.chars().rev().collect()));
                        }
                        None
                    }
                    "ABS" => {
                        if let Some(ConstVal::Int(n)) = args.first().and_then(|a| a.eval_const()) {
                            return Some(ConstVal::Int(n.saturating_abs()));
                        }
                        None
                    }
                    "SUBSTR" | "SUBSTRING" | "MID" => {
                        let Some(ConstVal::Str(s)) = args.first().and_then(|a| a.eval_const()) else {
                            return None;
                        };
                        let Some(ConstVal::Int(pos)) = args.get(1).and_then(|a| a.eval_const()) else {
                            return None;
                        };
                        let start = pos.saturating_sub(1).max(0) as usize;
                        let chars: Vec<char> = s.chars().collect();
                        if start >= chars.len() {
                            return Some(ConstVal::Str(String::new()));
                        }
                        let take_n = args
                            .get(2)
                            .and_then(|a| a.eval_const())
                            .and_then(|v| match v {
                                ConstVal::Int(n) => Some(n.max(0) as usize),
                                _ => None,
                            })
                            .unwrap_or(chars.len());
                        let sub: String = chars.into_iter().skip(start).take(take_n).collect();
                        Some(ConstVal::Str(sub))
                    }
                    "LEFT" => {
                        let Some(ConstVal::Str(s)) = args.first().and_then(|a| a.eval_const()) else {
                            return None;
                        };
                        let Some(ConstVal::Int(n)) = args.get(1).and_then(|a| a.eval_const()) else {
                            return None;
                        };
                        Some(ConstVal::Str(s.chars().take(n.max(0) as usize).collect()))
                    }
                    "RIGHT" => {
                        let Some(ConstVal::Str(s)) = args.first().and_then(|a| a.eval_const()) else {
                            return None;
                        };
                        let Some(ConstVal::Int(n)) = args.get(1).and_then(|a| a.eval_const()) else {
                            return None;
                        };
                        let chars: Vec<char> = s.chars().collect();
                        let skip = chars.len().saturating_sub(n.max(0) as usize);
                        Some(ConstVal::Str(chars.into_iter().skip(skip).collect()))
                    }
                    "REPLACE" => {
                        let Some(ConstVal::Str(s)) = args.first().and_then(|a| a.eval_const()) else {
                            return None;
                        };
                        let Some(ConstVal::Str(from)) = args.get(1).and_then(|a| a.eval_const()) else {
                            return None;
                        };
                        let Some(ConstVal::Str(to)) = args.get(2).and_then(|a| a.eval_const()) else {
                            return None;
                        };
                        Some(ConstVal::Str(s.replace(&from, &to)))
                    }
                    "HEX" => match args.first().and_then(|a| a.eval_const())? {
                        ConstVal::Str(s) => {
                            let h: String = s.bytes().map(|b| format!("{b:02X}")).collect();
                            Some(ConstVal::Str(h))
                        }
                        ConstVal::Int(n) => Some(ConstVal::Str(format!("{n:X}"))),
                        _ => None,
                    },
                    "UNHEX" => {
                        if let Some(ConstVal::Str(h)) = args.first().and_then(|a| a.eval_const()) {
                            if h.len() % 2 == 0 && h.len() <= 128 {
                                let mut bytes = Vec::with_capacity(h.len() / 2);
                                for chunk in h.as_bytes().chunks_exact(2) {
                                    let s = std::str::from_utf8(chunk).ok()?;
                                    bytes.push(u8::from_str_radix(s, 16).ok()?);
                                }
                                return String::from_utf8(bytes).ok().map(ConstVal::Str);
                            }
                        }
                        None
                    }
                    "IF" => {
                        if args.len() >= 3 {
                            let cond = args[0].eval_const()?;
                            if as_truthy(&cond) {
                                args[1].eval_const()
                            } else {
                                args[2].eval_const()
                            }
                        } else {
                            None
                        }
                    }
                    "COALESCE" | "IFNULL" => {
                        for a in args {
                            let v = a.eval_const()?;
                            if v != ConstVal::Null {
                                return Some(v);
                            }
                        }
                        Some(ConstVal::Null)
                    }
                    _ => None,
                }
            }
            Expr::Subquery => None,
        }
    }

    fn contains_subquery(&self) -> bool {
        match self {
            Expr::Subquery => true,
            Expr::Unary { inner, .. } => inner.contains_subquery(),
            Expr::Binary { lhs, rhs, .. } => lhs.contains_subquery() || rhs.contains_subquery(),
            Expr::InList { lhs, items, .. } => {
                lhs.contains_subquery() || items.iter().any(|i| i.contains_subquery())
            }
            Expr::Between { lhs, low, high, .. } => {
                lhs.contains_subquery() || low.contains_subquery() || high.contains_subquery()
            }
            Expr::FuncCall { args, .. } => args.iter().any(|a| a.contains_subquery()),
            _ => false,
        }
    }

    fn contains_sql_danger_func(&self) -> Option<String> {
        match self {
            Expr::FuncCall { name, args } => {
                let u = name.to_ascii_uppercase();
                if matches!(
                    u.as_str(),
                    "SLEEP"
                        | "BENCHMARK"
                        | "PG_SLEEP"
                        | "EXTRACTVALUE"
                        | "UPDATEXML"
                        | "LOAD_FILE"
                        | "PG_READ_FILE"
                        | "UTL_HTTP.REQUEST"
                        | "UTL_INADDR.GET_HOST_NAME"
                        | "UTL_INADDR.GET_HOST_ADDRESS"
                        | "DBMS_PIPE.RECEIVE_MESSAGE"
                        | "DBMS_LOCK.SLEEP"
                        | "XP_CMDSHELL"
                ) {
                    return Some(u);
                }
                for a in args {
                    if let Some(found) = a.contains_sql_danger_func() {
                        return Some(found);
                    }
                }
                None
            }
            Expr::Unary { inner, .. } => inner.contains_sql_danger_func(),
            Expr::Binary { lhs, rhs, .. } => lhs
                .contains_sql_danger_func()
                .or_else(|| rhs.contains_sql_danger_func()),
            Expr::InList { lhs, items, .. } => lhs
                .contains_sql_danger_func()
                .or_else(|| items.iter().find_map(|i| i.contains_sql_danger_func())),
            Expr::Between { lhs, low, high, .. } => lhs
                .contains_sql_danger_func()
                .or_else(|| low.contains_sql_danger_func())
                .or_else(|| high.contains_sql_danger_func()),
            _ => None,
        }
    }

    fn is_nontrivial_const_expr(&self) -> bool {
        matches!(
            self,
            Expr::Unary { .. }
                | Expr::Binary { .. }
                | Expr::InList { .. }
                | Expr::Between { .. }
                | Expr::FuncCall { .. }
        )
    }

    fn fmt_compact(&self, depth: usize) -> String {
        if depth > 4 {
            return "...".into();
        }
        match self {
            Expr::Int(n) => n.to_string(),
            Expr::Str(s) => format!("'{}'", truncate(s, 12)),
            Expr::Ident(id) => truncate(id, 16),
            Expr::Null => "NULL".into(),
            Expr::Subquery => "(SELECT ...)".into(),
            Expr::Unary { op, inner } => format!("{op}({})", inner.fmt_compact(depth + 1)),
            Expr::Binary { op, lhs, rhs } => format!(
                "{op}({}, {})",
                lhs.fmt_compact(depth + 1),
                rhs.fmt_compact(depth + 1)
            ),
            Expr::InList { lhs, negated, .. } => format!(
                "{} {}IN(...)",
                lhs.fmt_compact(depth + 1),
                if *negated { "NOT " } else { "" }
            ),
            Expr::Between { lhs, low, high, .. } => format!(
                "{} BETWEEN {} AND {}",
                lhs.fmt_compact(depth + 1),
                low.fmt_compact(depth + 1),
                high.fmt_compact(depth + 1)
            ),
            Expr::FuncCall { name, args } => format!(
                "{}({})",
                name,
                args.iter()
                    .take(3)
                    .map(|a| a.fmt_compact(depth + 1))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        }
    }
}

fn const_eq(a: &ConstVal, b: &ConstVal) -> bool {
    match (a, b) {
        (ConstVal::Int(x), ConstVal::Int(y)) => x == y,
        (ConstVal::Str(x), ConstVal::Str(y)) => x.eq_ignore_ascii_case(y),
        (ConstVal::Bool(x), ConstVal::Bool(y)) => x == y,
        (ConstVal::Int(x), ConstVal::Str(y)) | (ConstVal::Str(y), ConstVal::Int(x)) => {
            y.parse::<i64>().map(|yv| *x == yv).unwrap_or(false)
        }
        _ => false,
    }
}

fn as_truthy(v: &ConstVal) -> bool {
    match v {
        ConstVal::Bool(b) => *b,
        ConstVal::Int(n) => *n != 0,
        ConstVal::Str(s) => !s.is_empty() && s != "0",
        ConstVal::Null => false,
    }
}

const SQL_AST_ANCHORS: &[&str] = &[
    " or ",
    " and ",
    " xor ",
    "'or",
    "\"or",
    ")or",
    "'and",
    ")and",
    "concat(",
    "ascii(",
    "char(",
    "reverse(",
    "unhex(",
    "exists(",
    "not(",
    "between ",
    " in(",
    " in (",
];

/// Mathematically sound prefilter for `evaluate_ast_root`:
/// `evaluate_ast_root` only fires on `Expr::Binary { op: "OR" | "AND" | "XOR", .. }`,
/// which requires case-insensitive `or` (also covers `xor`), `and`, or `&&` in the input.
fn sql_ast_logic_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(["or", "and", "&&"])
            .expect("valid SQL AST prefilter AC")
    })
}

/// Entry point: anchor-sliced, multi-start recursive-descent SQL AST evaluation.
pub fn inspect_sqli_ast(location: &str, input: &str) -> Option<Finding> {
    if input.len() < 4 {
        return None;
    }

    if !input.bytes().any(|b| {
        matches!(
            b,
            b'\'' | b'"' | b'(' | b'=' | b'<' | b'>' | b';' | b'-' | b'#' | b'!' | b'~'
        )
    }) {
        return None;
    }

    if !sql_ast_logic_ac().is_match(input) {
        return None;
    }

    let windows = extract_anchor_windows(input, 4096, 512, SQL_AST_ANCHORS);
    for slice in windows {
        if let Some(f) = inspect_sqli_ast_slice(location, slice) {
            return Some(f);
        }
    }
    None
}

fn inspect_sqli_ast_slice(location: &str, input: &str) -> Option<Finding> {
    let contexts: [(&str, Option<char>); 4] = [
        ("single_quote", Some('\'')),
        ("double_quote", Some('"')),
        ("paren_breakout", Some(')')),
        ("bare_expr", None),
    ];

    for (ctx_name, prefix_ch) in contexts {
        let candidate_src: Cow<'_, str> = match prefix_ch {
            Some('\'') => {
                if !input.contains('\'') {
                    continue;
                }
                Cow::Owned(format!("'{input}"))
            }
            Some('"') => {
                if !input.contains('"') {
                    continue;
                }
                Cow::Owned(format!("\"{input}"))
            }
            Some(')') => {
                if !input.contains(')') {
                    continue;
                }
                Cow::Owned(format!("({input}"))
            }
            _ => Cow::Borrowed(input),
        };

        let raw_tokens = lex_sql(candidate_src.as_ref());
        let has_comment = raw_tokens.iter().any(|t| matches!(t, LexTok::Comment));
        let tokens: Vec<LexTok> = raw_tokens
            .into_iter()
            .filter(|t| !matches!(t, LexTok::Comment))
            .collect();

        if tokens.len() < 3 {
            continue;
        }
        // Skip AST parsing when no logical connector token survived lexing (e.g. `or` was part of an identifier)
        if !tokens.iter().any(|t| {
            matches!(t, LexTok::Kw(k) if matches!(k.as_str(), "OR" | "AND" | "XOR"))
                || matches!(t, LexTok::AmpAmp)
        }) {
            continue;
        }

        // Ignore false quote-breakout from English contractions (`we're`, `don't`, `Euler's`)
        // and ignore benign non-ASCII prose quoting a short example (`sql注入的"and 1=1"测试法...`)
        if ctx_name == "single_quote" {
            if let (LexTok::Str(_), LexTok::Ident(s)) = (&tokens[0], &tokens[1]) {
                if matches!(
                    s.to_ascii_lowercase().as_str(),
                    "s" | "t" | "re" | "ve" | "ll" | "m" | "d"
                ) {
                    continue;
                }
            }
        }
        if !has_comment && input.chars().any(|c| c as u32 > 0x2E80) && input.contains('"') {
            // Check if the only quote pair encloses example text inside CJK prose (no SQL comment/function/SELECT)
            let has_sql_struct = tokens.iter().any(|t| {
                matches!(t, LexTok::Kw(k) if k == "SELECT" || k == "EXISTS")
                    || matches!(t, LexTok::Semi)
            });
            if !has_sql_struct && tokens.iter().any(|t| matches!(t, LexTok::Str(s) if !s.is_ascii())) {
                continue;
            }
        }

        // True multi-start substring grammar scanning!
        // Try pos = 0 plus every candidate start right before an OR/AND/XOR expression.
        let mut start_positions = vec![0usize];
        for idx in 1..tokens.len().saturating_sub(2) {
            if matches!(&tokens[idx], LexTok::Kw(k) if matches!(k.as_str(), "OR" | "AND" | "XOR"))
                || matches!(&tokens[idx], LexTok::AmpAmp)
            {
                // Back up 1 token to capture LHS of `lhs OR rhs`
                let cand = idx.saturating_sub(1);
                if !start_positions.contains(&cand) {
                    start_positions.push(cand);
                    if start_positions.len() >= 10 {
                        break;
                    }
                }
            }
        }

        for start_pos in start_positions {
            let mut parser = SqlParser::new(&tokens[start_pos..]);
            if let Some(root) = parser.parse_or_expr() {
                let remaining = &tokens[start_pos + parser.pos..];
                let trailing_prose = has_ast_prose_tail(remaining);
                if let Some(finding) = evaluate_ast_root(
                    &root,
                    ctx_name,
                    has_comment,
                    trailing_prose,
                    location,
                    input,
                ) {
                    return Some(finding);
                }
            }
        }
    }

    None
}

fn has_ast_prose_tail(remaining: &[LexTok]) -> bool {
    let mut ident_run = 0usize;
    for t in remaining {
        match t {
            LexTok::Ident(s) => {
                let u = s.to_ascii_uppercase();
                if matches!(u.as_str(), "ASC" | "DESC" | "LIMIT" | "OFFSET" | "ORDER" | "GROUP" | "BY") {
                    return false;
                }
                ident_run += 1;
                if ident_run >= 2 {
                    return true;
                }
            }
            LexTok::Semi | LexTok::RParen => return false,
            LexTok::Kw(k) if matches!(k.as_str(), "SELECT" | "EXISTS") => return false,
            // English prepositions/verbs (`is`, `in`, `not`, `or`, `and`, `like`) can appear inside natural prose
            LexTok::Kw(_) => {}
            _ => ident_run = 0,
        }
    }
    false
}

fn evaluate_ast_root(
    root: &Expr,
    ctx_name: &str,
    has_comment: bool,
    trailing_prose: bool,
    location: &str,
    raw_input: &str,
) -> Option<Finding> {
    if let Expr::Binary { op, lhs, rhs } = root {
        if matches!(*op, "OR" | "AND" | "XOR") {
            if rhs.contains_subquery() {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "sqli".into(),
                    rule_id: "L1-SQL-AST-SUBQUERY".into(),
                    severity: Severity::Critical,
                    score: 95,
                    location: location.into(),
                    matched_sample: truncate(raw_input, 120),
                    explanation: format!(
                        "SQL AST parsed injected `{op}` boolean clause containing nested SELECT subquery"
                    ),
                    token_trace: Some(format!("ctx={ctx_name} AST={}", root.fmt_compact(0))),
                });
            }

            if let Some(func) = rhs.contains_sql_danger_func() {
                return Some(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "sqli".into(),
                    rule_id: "L1-SQL-AST-FUNC".into(),
                    severity: Severity::Critical,
                    score: 95,
                    location: location.into(),
                    matched_sample: truncate(raw_input, 120),
                    explanation: format!(
                        "SQL AST parsed `{op}` clause executing dangerous SQL function `{func}(...)`"
                    ),
                    token_trace: Some(format!("ctx={ctx_name} AST={}", root.fmt_compact(0))),
                });
            }

            if rhs.is_nontrivial_const_expr() {
                if let Some(val) = rhs.eval_const() {
                    let is_breakout = ctx_name != "bare_expr" || has_comment;
                    if !is_breakout && trailing_prose {
                        return None;
                    }
                    let lhs_valid =
                        matches!(lhs.as_ref(), Expr::Int(_) | Expr::Str(_)) || is_breakout;
                    let proved_bool = matches!(val, ConstVal::Bool(_));

                    if lhs_valid && proved_bool {
                        return Some(Finding {
                            layer: Layer::L1WebSemantic,
                            category: "sqli".into(),
                            rule_id: "L1-SQL-AST-TAUTOLOGY".into(),
                            severity: Severity::Critical,
                            score: 95,
                            location: location.into(),
                            matched_sample: truncate(raw_input, 120),
                            explanation: format!(
                                "SQL AST constant-folding proved deterministic injected `{op}` predicate ({val:?})"
                            ),
                            token_trace: Some(format!(
                                "ctx={ctx_name} AST={} => {val:?}",
                                root.fmt_compact(0)
                            )),
                        });
                    }
                }
            }
        }
    }

    None
}

struct SqlParser<'a> {
    tokens: &'a [LexTok],
    pos: usize,
    depth: usize,
}

impl<'a> SqlParser<'a> {
    fn new(tokens: &'a [LexTok]) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<&'a LexTok> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a LexTok> {
        let t = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn parse_or_expr(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_and_expr()?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                LexTok::Kw(k) if k == "OR" => "OR",
                LexTok::Kw(k) if k == "XOR" => "XOR",
                _ => break,
            };
            self.next();
            let rhs = self.parse_and_expr()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Some(lhs)
    }

    fn parse_and_expr(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_not_expr()?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                LexTok::Kw(k) if k == "AND" => "AND",
                LexTok::AmpAmp => "AND",
                _ => break,
            };
            self.next();
            let rhs = self.parse_not_expr()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Some(lhs)
    }

    fn parse_not_expr(&mut self) -> Option<Expr> {
        if self.depth > 24 {
            return None;
        }
        self.depth += 1;
        let res = match self.peek() {
            Some(LexTok::Kw(k)) if k == "NOT" => {
                self.next();
                self.parse_not_expr().map(|inner| Expr::Unary {
                    op: "NOT",
                    inner: Box::new(inner),
                })
            }
            Some(LexTok::Bang) => {
                self.next();
                self.parse_not_expr().map(|inner| Expr::Unary {
                    op: "!",
                    inner: Box::new(inner),
                })
            }
            Some(LexTok::Kw(k)) if k == "EXISTS" => {
                self.next();
                self.parse_primary()
            }
            _ => self.parse_comparison(),
        };
        self.depth -= 1;
        res
    }

    fn parse_comparison(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_bit_expr()?;

        // Handle `IS [NOT] NULL|TRUE|FALSE`, `[NOT] IN (...)`, `[NOT] BETWEEN a AND b`
        if matches!(self.peek(), Some(LexTok::Kw(k)) if k == "IS") {
            self.next();
            let neg = if matches!(self.peek(), Some(LexTok::Kw(k)) if k == "NOT") {
                self.next();
                true
            } else {
                false
            };
            if let Some(LexTok::Kw(k)) | Some(LexTok::Ident(k)) = self.peek() {
                let ku = k.to_ascii_uppercase();
                if ku == "NULL" {
                    self.next();
                    return Some(Expr::Unary {
                        op: if neg { "IS_NOT_NULL" } else { "IS_NULL" },
                        inner: Box::new(lhs),
                    });
                } else if ku == "TRUE" || ku == "FALSE" {
                    self.next();
                    let target = Expr::Ident(ku);
                    return Some(Expr::Binary {
                        op: if neg { "!=" } else { "=" },
                        lhs: Box::new(lhs),
                        rhs: Box::new(target),
                    });
                }
            }
        }

        let negated_pred = if matches!(self.peek(), Some(LexTok::Kw(k)) if k == "NOT") {
            if matches!(
                self.tokens.get(self.pos + 1),
                Some(LexTok::Kw(k2)) if matches!(k2.as_str(), "IN" | "BETWEEN" | "LIKE" | "RLIKE" | "REGEXP")
            ) {
                self.next();
                true
            } else {
                false
            }
        } else {
            false
        };

        if matches!(self.peek(), Some(LexTok::Kw(k)) if k == "IN") {
            self.next();
            if matches!(self.peek(), Some(LexTok::LParen)) {
                self.next();
                let mut items = Vec::new();
                while items.len() < 12 && !matches!(self.peek(), Some(LexTok::RParen) | None) {
                    if let Some(it) = self.parse_bit_expr() {
                        items.push(it);
                    } else {
                        break;
                    }
                    if matches!(self.peek(), Some(LexTok::Comma)) {
                        self.next();
                    } else {
                        break;
                    }
                }
                if matches!(self.peek(), Some(LexTok::RParen)) {
                    self.next();
                }
                if !items.is_empty() {
                    return Some(Expr::InList {
                        lhs: Box::new(lhs),
                        negated: negated_pred,
                        items,
                    });
                }
            }
        }

        if matches!(self.peek(), Some(LexTok::Kw(k)) if k == "BETWEEN") {
            self.next();
            let low = self.parse_bit_expr()?;
            if matches!(self.peek(), Some(LexTok::Kw(k)) if k == "AND") {
                self.next();
                let high = self.parse_bit_expr()?;
                return Some(Expr::Between {
                    lhs: Box::new(lhs),
                    negated: negated_pred,
                    low: Box::new(low),
                    high: Box::new(high),
                });
            }
        }

        if let Some(tok) = self.peek() {
            let op = match tok {
                LexTok::Eq => Some("="),
                LexTok::Neq => Some("!="),
                LexTok::Lt => Some("<"),
                LexTok::Gt => Some(">"),
                LexTok::Le => Some("<="),
                LexTok::Ge => Some(">="),
                LexTok::Kw(k) if k == "LIKE" || k == "RLIKE" || k == "REGEXP" => Some("LIKE"),
                _ => None,
            };
            if let Some(op_str) = op {
                self.next();
                let rhs = self.parse_bit_expr()?;
                lhs = Expr::Binary {
                    op: op_str,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
            }
        }
        Some(lhs)
    }

    fn parse_bit_expr(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_add_expr()?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                LexTok::Caret => "^",
                LexTok::BitAnd => "&",
                LexTok::BitOr => "|",
                _ => break,
            };
            self.next();
            let rhs = self.parse_add_expr()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Some(lhs)
    }

    fn parse_add_expr(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_mul_expr()?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                LexTok::Plus => "+",
                LexTok::Minus => "-",
                LexTok::PipePipe => "CONCAT",
                _ => break,
            };
            self.next();
            let rhs = self.parse_mul_expr()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Some(lhs)
    }

    fn parse_mul_expr(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_unary()?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                LexTok::Star => "*",
                LexTok::Slash => "/",
                LexTok::Percent => "%",
                LexTok::Kw(k) if k == "DIV" => "DIV",
                LexTok::Kw(k) if k == "MOD" => "MOD",
                _ => break,
            };
            self.next();
            let rhs = self.parse_unary()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<Expr> {
        match self.peek() {
            Some(LexTok::Minus) => {
                self.next();
                self.parse_unary().map(|inner| Expr::Unary {
                    op: "-",
                    inner: Box::new(inner),
                })
            }
            Some(LexTok::Tilde) => {
                self.next();
                self.parse_unary().map(|inner| Expr::Unary {
                    op: "~",
                    inner: Box::new(inner),
                })
            }
            Some(LexTok::Plus) => {
                self.next();
                self.parse_unary()
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Option<Expr> {
        if self.depth > 24 {
            return None;
        }
        self.depth += 1;
        let res = match self.peek()?.clone() {
            LexTok::Int(n) => {
                self.next();
                Some(Expr::Int(n))
            }
            LexTok::Str(s) => {
                self.next();
                Some(Expr::Str(s))
            }
            LexTok::Kw(k) if k == "NULL" => {
                self.next();
                Some(Expr::Null)
            }
            LexTok::LParen => {
                self.next();
                if matches!(self.peek(), Some(LexTok::Kw(k)) if k == "SELECT") {
                    let mut pdepth = 1usize;
                    while let Some(t) = self.next() {
                        match t {
                            LexTok::LParen => pdepth += 1,
                            LexTok::RParen => {
                                pdepth -= 1;
                                if pdepth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Expr::Subquery)
                } else {
                    let inner = self.parse_or_expr()?;
                    if matches!(self.peek(), Some(LexTok::RParen)) {
                        self.next();
                    }
                    Some(inner)
                }
            }
            LexTok::Ident(name) | LexTok::Kw(name) => {
                self.next();
                if matches!(self.peek(), Some(LexTok::LParen)) {
                    self.next();
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Some(LexTok::RParen)) {
                        while args.len() < 8 {
                            if let Some(arg) = self.parse_or_expr() {
                                args.push(arg);
                            } else {
                                break;
                            }
                            if matches!(self.peek(), Some(LexTok::Comma)) {
                                self.next();
                            } else {
                                break;
                            }
                        }
                    }
                    if matches!(self.peek(), Some(LexTok::RParen)) {
                        self.next();
                    }
                    Some(Expr::FuncCall { name, args })
                } else {
                    Some(Expr::Ident(name))
                }
            }
            _ => None,
        };
        self.depth -= 1;
        res
    }
}

fn lex_sql(src: &str) -> Vec<LexTok> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = Vec::with_capacity(32);

    while i < len && out.len() < 256 {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Single-line comment `--` (skip Markdown `---` horizontal rules)
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let mut dash_end = i;
            while dash_end < len && bytes[dash_end] == b'-' {
                dash_end += 1;
            }
            if dash_end - i >= 3 && !matches!(out.last(), Some(LexTok::Str(_) | LexTok::RParen)) {
                i = dash_end;
                continue;
            }
            out.push(LexTok::Comment);
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'#' {
            out.push(LexTok::Comment);
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            if i + 2 < len && bytes[i + 2] == b'!' {
                i += 3;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            if let Some(end_rel) = src[i + 2..].find("*/") {
                i += 2 + end_rel + 2;
                out.push(LexTok::Comment);
                continue;
            }
        }
        if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            continue;
        }
        if b == b'$' && i + 1 < len && bytes[i + 1] == b'$' {
            i += 2;
            let start = i;
            while i + 1 < len && !(bytes[i] == b'$' && bytes[i + 1] == b'$') {
                i += 1;
            }
            out.push(LexTok::Str(src[start..i].to_string()));
            i = (i + 2).min(len);
            continue;
        }
        if b == b'\'' || b == b'"' {
            let q = b;
            i += 1;
            let mut s = String::new();
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                    let escaped_ch = src[i..].chars().next().unwrap();
                    s.push(escaped_ch);
                    i += escaped_ch.len_utf8();
                    continue;
                }
                if bytes[i] == q {
                    if i + 1 < len && bytes[i + 1] == q {
                        s.push(q as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                let ch = src[i..].chars().next().unwrap();
                s.push(ch);
                i += ch.len_utf8();
            }
            out.push(LexTok::Str(s));
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && i + 1 < len && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                while i < len && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                let val = i64::from_str_radix(&src[start + 2..i], 16).unwrap_or(0);
                out.push(LexTok::Int(val));
            } else if b == b'0' && i + 1 < len && (bytes[i + 1] == b'b' || bytes[i + 1] == b'B') {
                i += 2;
                while i < len && (bytes[i] == b'0' || bytes[i] == b'1') {
                    i += 1;
                }
                let val = i64::from_str_radix(&src[start + 2..i], 2).unwrap_or(0);
                out.push(LexTok::Int(val));
            } else {
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let val = src[start..i].parse::<i64>().unwrap_or(0);
                // Skip scientific suffix `e0` cleanly so `1e0OR` splits properly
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
                out.push(LexTok::Int(val));
            }
            continue;
        }
        if i + 1 < len {
            match &bytes[i..i + 2] {
                b"||" => {
                    out.push(LexTok::PipePipe);
                    i += 2;
                    continue;
                }
                b"&&" => {
                    out.push(LexTok::AmpAmp);
                    i += 2;
                    continue;
                }
                b"!=" | b"<>" => {
                    out.push(LexTok::Neq);
                    i += 2;
                    continue;
                }
                b"<=" => {
                    out.push(LexTok::Le);
                    i += 2;
                    continue;
                }
                b">=" => {
                    out.push(LexTok::Ge);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        match b {
            b'(' => { out.push(LexTok::LParen); i += 1; continue; }
            b')' => { out.push(LexTok::RParen); i += 1; continue; }
            b',' => { out.push(LexTok::Comma); i += 1; continue; }
            b';' => { out.push(LexTok::Semi); i += 1; continue; }
            b'+' => { out.push(LexTok::Plus); i += 1; continue; }
            b'-' => { out.push(LexTok::Minus); i += 1; continue; }
            b'*' => { out.push(LexTok::Star); i += 1; continue; }
            b'/' => { out.push(LexTok::Slash); i += 1; continue; }
            b'%' => { out.push(LexTok::Percent); i += 1; continue; }
            b'^' => { out.push(LexTok::Caret); i += 1; continue; }
            b'&' => { out.push(LexTok::BitAnd); i += 1; continue; }
            b'|' => { out.push(LexTok::BitOr); i += 1; continue; }
            b'=' => { out.push(LexTok::Eq); i += 1; continue; }
            b'<' => { out.push(LexTok::Lt); i += 1; continue; }
            b'>' => { out.push(LexTok::Gt); i += 1; continue; }
            b'!' => { out.push(LexTok::Bang); i += 1; continue; }
            b'~' => { out.push(LexTok::Tilde); i += 1; continue; }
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
            let word = src[start..i].trim_matches('`');
            let up = word.to_ascii_uppercase();
            if matches!(
                up.as_str(),
                "OR" | "AND"
                    | "XOR"
                    | "NOT"
                    | "SELECT"
                    | "EXISTS"
                    | "LIKE"
                    | "RLIKE"
                    | "REGEXP"
                    | "IS"
                    | "IN"
                    | "BETWEEN"
                    | "NULL"
                    | "DIV"
                    | "MOD"
            ) {
                out.push(LexTok::Kw(up));
            } else {
                out.push(LexTok::Ident(word.to_string()));
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sql_ast_constant_folding_tautologies() {
        for p in [
            "' OR (3-2)=(5-4)--",
            "' OR NOT(0)--",
            "' OR 'ab'='a'||'b'--",
            "1 OR ASCII('A')=65--",
            "1) OR (0x61=0x61)--",
            "' OR CONCAT('a','b')=REVERSE('ba')--",
            "1' AND (SELECT COUNT(*) FROM users)>0--",
            "' OR 2 IN (1, 2, 3)--",
            "' OR 5 BETWEEN 1 AND 10--",
            "' OR (7 ^ 3) = 4--",
            "' OR LOWER('ABC')=SUBSTR('xxabc',3,3)--",
            "' OR UNHEX('6162')='ab'--",
            "foo=bar, baz' OR (1+1)=2--",
        ] {
            let f = inspect_sqli_ast("query.id", p);
            assert!(f.is_some(), "SQL AST missed obfuscated SQLi: {p}");
        }

        // >16KB padded payload must still be caught via anchor slicing!
        let padded = format!("{} ' OR (10-4)=(3*2)--", "x".repeat(20_000));
        assert!(
            inspect_sqli_ast("body.raw", &padded).is_some(),
            "SQL AST must defeat >16KB padding bypass"
        );

        // Benign math, English, Markdown, and malformed UTF-8 escapes must NOT trigger
        for b in [
            "When x < 10 and y > 2, return x + y.",
            "Choose option A or option B",
            "O'Reilly books on Rust",
            "'\\中文\\u{FFFD}'",
            "/* unclosed 中文",
            "1 and 1=1 is a very basic mathematical operation",
            "Inline math\n----------\nPick 1 or 2=2 as an example sentence here.",
        ] {
            assert!(
                inspect_sqli_ast("json.msg", b).is_none(),
                "SQL AST FP on benign: {b}"
            );
        }
    }
}
