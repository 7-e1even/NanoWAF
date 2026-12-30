//! Polymorphic AST-Level Dynamic JS & HTML Protection Engine (Pure Rust + Oxc).
//!
//! Designed to surpass SafeLine Chaos (`safeline-chaos`) with:
//! - **In-process pure-Rust Oxc ES2024 AST compiler** (sub-ms to few-ms, zero Node.js sidecar)
//! - **100% zero `eval()` / zero `new Function()`** — fully compatible with strict CSP (no `'unsafe-eval'`)
//! - **Full ES2024 & ES Module (`import`/`export`, `import.meta`, `#private`, `async`/`await`) support**
//! - **Per-request CSPRNG polymorphic passes**:
//!   1. **Multi-layer encrypted String Vault**: per-request shuffled 64-char custom Base64 alphabet
//!      (no `atob`), RC4-dropN stream cipher with per-entry 4-char key fragment + 16-byte master key,
//!      pure-JS UTF-8 decoder (handles ASCII, CJK, emoji surrogate pairs), self-inverting checksummed
//!      vault rotation loop, hoisted self-redefining O(1)-memoized decoder, and 2–4 randomized
//!      argument-shuffling wrapper dispatchers.
//!   2. **Static member & object property obfuscation**: `obj.prop` -> `obj[_0xw(...)]` (preserving
//!      optional chaining `a?.b`, assignment targets `a.b = c`, `a.b++`, `super`, `#private`,
//!      and excluding prototype-mutating `"__proto__"` keys).
//!   3. **Untagged template literal obfuscation**: exact ECMA-262 `ToString` preservation via
//!      `String.prototype.concat` with encrypted quasis (tagged templates left untouched).
//!   4. **Polymorphic Mixed Boolean-Arithmetic (MBA) numeric & boolean encoding**: replaces integer
//!      and boolean literals with fresh randomized XOR/add/sub/bitwise MBA expressions per request.
//!   5. **Semantic scope-safe identifier mangling**: powered by `oxc_semantic` + `oxc_codegen`,
//!      renaming local variables, parameters, inner functions, catch bindings, and private ESM
//!      bindings to per-request polymorphic identifiers (`_0x...` / `_$...` / confused `_lI0O1`),
//!      while preserving classic script globals, ESM named exports, and `eval`/`with` scopes.
//!   6. **Control-Flow Flattening (Aggressive)** & **Vault-Backed Opaque Predicates + Dead Code**:
//!      transforms eligible function bodies into shuffled `while`/`switch` state machines driven by
//!      encrypted dispatch orders, with hoisted `FunctionDeclaration`s and pre-declared lexical
//!      bindings so closures & TDZ semantics remain 100% intact.
//!   7. **Optional CSP-safe Anti-Debug & Anti-Beautify guard** (zero `eval`/`Function`).
//! - **SSR-hydration-safe Dynamic HTML Protection**:
//!   - Obfuscates every inline `<script>` (classic and `type="module"`) through the full Oxc AST engine
//!   - Randomizes visible text nodes & sensitive attributes (`href`, `action`, `placeholder`, `title`,
//!     `alt`, `data-*`, inline `on*` handlers) with per-request mixed decimal/hex HTML entities
//!     (zero `document.write`, zero flicker, 100% bit-exact parsed DOM for React/Vue/Next/Nuxt!)
//!   - Strips HTML comments, injects `<head>` polymorphic nonce metadata & decoy comments
//!   - Automatically strips same-origin `<script integrity="...">` (SRI) when JS obfuscation is active
//! - **Transparent HTTP response decompression & gzip re-compression** (`gzip`, `deflate`, `br`, `zstd`).

use crate::config::{DynamicStrength, SiteDynamicConfig};
use brotli_decompressor::Decompressor as BrotliDecoder;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use flate2::write::GzEncoder;
use flate2::Compression;
use oxc_allocator::{Allocator, ArenaVec, TakeIn};
use oxc_ast::ast::*;
use oxc_ast::builder::AstBuilder;
use oxc_ast_visit::{walk_mut, VisitMut};
use oxc_codegen::{Codegen, CodegenOptions, CommentOptions};
use oxc_parser::Parser;
use oxc_semantic::{ScopeFlags, ScopeId, SemanticBuilder};
use oxc_span::{SourceType, SPAN};
use oxc_str::{Ident, JSStr, Str};
use oxc_syntax::operator::{
    AssignmentOperator, BinaryOperator, UnaryOperator, UpdateOperator,
};
use oxc_syntax::symbol::SymbolId;
use ruzstd::decoding::StreamingDecoder as ZstdDecoder;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_VAULT_ENTRIES: usize = 4096;
const STD_B64_CHARS: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const KEY_CHARSET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&()*+,-.:;<=>?@[]^_{|}~";

static POLY_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// 1. Per-Request CSPRNG-Seeded Polymorphic PRNG (Xoshiro256**)
// ---------------------------------------------------------------------------

struct PolyRng {
    s: [u64; 4],
}

impl PolyRng {
    fn new_random() -> Self {
        let u1 = uuid::Uuid::new_v4();
        let u2 = uuid::Uuid::new_v4();
        let b1 = u1.as_bytes();
        let b2 = u2.as_bytes();
        let seq = POLY_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut s = [
            u64::from_le_bytes(b1[0..8].try_into().unwrap()) ^ seq.wrapping_mul(0x9e3779b97f4a7c15),
            u64::from_le_bytes(b1[8..16].try_into().unwrap()),
            u64::from_le_bytes(b2[0..8].try_into().unwrap()),
            u64::from_le_bytes(b2[8..16].try_into().unwrap()) ^ seq.rotate_left(27),
        ];
        if s == [0; 4] {
            s[0] = 0x517cc1b727220a95;
        }
        let mut rng = Self { s };
        for _ in 0..4 {
            let _ = rng.next_u64();
        }
        rng
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let result = (self.s[1].wrapping_mul(5)).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    #[inline]
    fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    #[inline]
    fn range_i32(&mut self, lo: i32, hi_exclusive: i32) -> i32 {
        let span = (hi_exclusive - lo).max(1) as u64;
        lo + (self.next_u64() % span) as i32
    }

    #[inline]
    fn chance(&mut self, pct: u8) -> bool {
        (self.next_u64() % 100) < pct as u64
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }

    fn gen_key_str(&mut self, len: usize) -> String {
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let ch = KEY_CHARSET[self.next_usize(KEY_CHARSET.len())] as char;
            s.push(ch);
        }
        s
    }

    fn gen_nonce_hex(&mut self, bytes_len: usize) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes_len * 2);
        for _ in 0..bytes_len {
            let b = (self.next_u64() & 0xff) as usize;
            out.push(HEX[b >> 4] as char);
            out.push(HEX[b & 0xf] as char);
        }
        out
    }

    fn gen_ident(&mut self, used: &mut HashSet<String>, style: u8) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        const B36: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        const CONFUSED_START: &[u8] = b"_$IlO";
        const CONFUSED_BODY: &[u8] = b"Il1O0_$";

        loop {
            let mut name = String::with_capacity(12);
            match style % 3 {
                0 => {
                    // Hex style: `_0x4f9a2e`
                    name.push_str("_0x");
                    let n = 4 + self.next_usize(3);
                    for _ in 0..n {
                        name.push(HEX[self.next_usize(16)] as char);
                    }
                }
                1 => {
                    // Dollar-base36 style: `_$k9q2m`
                    name.push_str("_$");
                    let n = 4 + self.next_usize(3);
                    for _ in 0..n {
                        name.push(B36[self.next_usize(36)] as char);
                    }
                }
                _ => {
                    // Confused glyph style: `_Il0O1$`
                    name.push('_');
                    name.push(CONFUSED_START[self.next_usize(CONFUSED_START.len())] as char);
                    let n = 4 + self.next_usize(3);
                    for _ in 0..n {
                        name.push(CONFUSED_BODY[self.next_usize(CONFUSED_BODY.len())] as char);
                    }
                }
            }
            if !is_js_reserved(&name) && used.insert(name.clone()) {
                return name;
            }
        }
    }
}

fn is_js_reserved(s: &str) -> bool {
    matches!(
        s,
        "await"
            | "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "implements"
            | "import"
            | "in"
            | "instanceof"
            | "interface"
            | "let"
            | "new"
            | "null"
            | "package"
            | "private"
            | "protected"
            | "public"
            | "return"
            | "static"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
            | "arguments"
            | "eval"
            | "undefined"
            | "NaN"
            | "Infinity"
    )
}

// ---------------------------------------------------------------------------
// 2. Custom-Alphabet Base64 + RC4-dropN Multi-Layer String Vault
// ---------------------------------------------------------------------------

fn custom_b64_encode(input: &[u8], alphabet: &[u8; 64]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let has_b1 = i + 1 < input.len();
        let has_b2 = i + 2 < input.len();
        let b1 = if has_b1 { input[i + 1] as u32 } else { 0 };
        let b2 = if has_b2 { input[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(alphabet[((triple >> 18) & 0x3f) as usize] as char);
        out.push(alphabet[((triple >> 12) & 0x3f) as usize] as char);
        if has_b1 {
            out.push(alphabet[((triple >> 6) & 0x3f) as usize] as char);
        }
        if has_b2 {
            out.push(alphabet[(triple & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

fn custom_b64_decode(encoded: &str, alphabet: &[u8; 64]) -> Vec<u8> {
    let mut rev = [-1i16; 128];
    for (idx, &ch) in alphabet.iter().enumerate() {
        rev[ch as usize] = idx as i16;
    }
    let mut out = Vec::with_capacity((encoded.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in encoded.bytes() {
        if (b as usize) >= 128 {
            continue;
        }
        let v = rev[b as usize];
        if v < 0 {
            continue;
        }
        buf = (buf << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

fn rc4_drop_crypt(data: &[u8], key: &[u8], drop_n: usize) -> Vec<u8> {
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let kl = key.len();
    let mut j: usize = 0;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % kl] as usize) & 255;
        s.swap(i, j);
    }
    let mut i: usize = 0;
    j = 0;
    for _ in 0..drop_n {
        i = (i + 1) & 255;
        j = (j + s[i] as usize) & 255;
        s.swap(i, j);
    }
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = (i + 1) & 255;
        j = (j + s[i] as usize) & 255;
        s.swap(i, j);
        let k = s[(s[i] as usize + s[j] as usize) & 255];
        out.push(b ^ k);
    }
    out
}

/// Emulate JavaScript `parseInt(str, 10)` on UTF-8 decoded bytes (for verifying rotation uniqueness).
fn js_parse_int_10(bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let mut chars = trimmed.chars().peekable();
    let mut neg = false;
    if let Some(&c) = chars.peek() {
        if c == '-' {
            neg = true;
            chars.next();
        } else if c == '+' {
            chars.next();
        }
    }
    let mut val: i64 = 0;
    let mut digits = 0usize;
    for c in chars {
        if let Some(d) = c.to_digit(10) {
            val = val.checked_mul(10)?.checked_add(d as i64)?;
            digits += 1;
            if digits > 12 {
                break;
            }
        } else {
            break;
        }
    }
    if digits == 0 {
        None
    } else if neg {
        Some(-val)
    } else {
        Some(val)
    }
}

#[derive(Clone)]
struct DecoderWrapper {
    name: String,
    /// Target function name (`decoder_fn` or an earlier wrapper in Aggressive mode)
    target: String,
    /// If true, signature is `(key, idx)`; if false, `(idx, key)`
    swap_args: bool,
    /// Offset added inside wrapper: target gets `raw_idx` when caller passes `caller_idx`
    /// If `negate_idx == false`: wrapper computes `caller_idx - delta` => caller passes `raw_idx + delta`
    /// If `negate_idx == true`: wrapper computes `delta - caller_idx` => caller passes `delta - raw_idx`
    delta: i32,
    negate_idx: bool,
    /// Cumulative transform to map `final_slot_idx` -> caller's numeric argument!
    /// Evaluated from innermost (`decoder_fn`) outward.
    /// `to_caller_arg(slot_idx)` produces the exact integer to pass to THIS wrapper.
    parent_idx: Option<usize>,
}

struct VaultEntry {
    plaintext: String,
    entry_key: String,
}

struct StringVault {
    alphabet: [u8; 64],
    master_key: String,
    drop_n: usize,
    base_offset: i32,
    vault_fn: String,
    decoder_fn: String,
    wrappers: Vec<DecoderWrapper>,
    entries: Vec<VaultEntry>,
    dedup: HashMap<String, usize>,
    /// Shuffled mapping: `logical_id -> shuffled_slot_idx` (populated at finalize time)
    /// Actually we assign `slot_idx` sequentially during walk, and shuffle via permutation table
    /// OR pre-generate a random permutation! Even simpler: store `entries` in insertion order
    /// during walk; wait — AST call sites embed the numeric index DURING the walk!
    /// So to still shuffle the vault array order per request without a second AST pass, we
    /// allocate slots from a **pre-shuffled random sparse/permuted slot pool** OR record each
    /// call site's `(logical_id)`? NO: we can use a **per-request random affine bijection**
    /// `slot = (logical_id * stride + shift) % capacity`, OR simply do a lightweight 2nd pass,
    /// OR pre-shuffle slots when finalizing!
    /// Wait: a 10-line rotation + random insertion of decoy entries + random wrapper offsets
    /// ALREADY hides slot positions; AND doing a 2-pass finalize (where AST embeds a unique
    /// placeholder or we shuffle `entries` in `finalize` and let the JS lookup map via a
    /// tiny shuffled index array or 2-pass) — WAIT: `StringVault` can record `slot_order` if
    /// we simply store `entry_index` directly and rotate + interleave random decoy entries
    /// BEFORE emitting, so real entries are scattered at random non-contiguous indices!
    decoy_interleave: bool,
    style: u8,
}

impl StringVault {
    fn new(
        rng: &mut PolyRng,
        used: &mut HashSet<String>,
        strength: DynamicStrength,
        source: &str,
    ) -> Self {
        let mut alphabet = *STD_B64_CHARS;
        rng.shuffle(&mut alphabet);
        let style = (rng.next_u64() % 3) as u8;
        let master_key = rng.gen_key_str(16);
        let drop_n = 16 + rng.next_usize(48);
        let base_offset = rng.range_i32(0x70, 0x3ff);

        let gen_unique_global = |rng: &mut PolyRng, used: &mut HashSet<String>| -> String {
            loop {
                let candidate = rng.gen_ident(used, style);
                if !source.contains(&candidate) {
                    return candidate;
                }
            }
        };

        let vault_fn = gen_unique_global(rng, used);
        let decoder_fn = gen_unique_global(rng, used);

        let wrapper_count = match strength {
            DynamicStrength::Light => 2,
            DynamicStrength::Standard => 3,
            DynamicStrength::Aggressive => 4,
        };
        let mut wrappers: Vec<DecoderWrapper> = Vec::with_capacity(wrapper_count);
        for idx in 0..wrapper_count {
            let name = gen_unique_global(rng, used);
            let parent_idx = if strength == DynamicStrength::Aggressive && idx >= 2 {
                Some(idx - 2)
            } else {
                None
            };
            let target = match parent_idx {
                Some(pi) => wrappers[pi].name.clone(),
                None => decoder_fn.clone(),
            };
            wrappers.push(DecoderWrapper {
                name,
                target,
                swap_args: rng.chance(50),
                delta: rng.range_i32(-0x180, 0x240),
                negate_idx: rng.chance(35),
                parent_idx,
            });
        }

        Self {
            alphabet,
            master_key,
            drop_n,
            base_offset,
            vault_fn,
            decoder_fn,
            wrappers,
            entries: Vec::new(),
            dedup: HashMap::new(),
            decoy_interleave: strength != DynamicStrength::Light,
            style,
        }
    }

    fn intern(&mut self, text: &str, rng: &mut PolyRng) -> Option<(usize, String)> {
        if let Some(&slot) = self.dedup.get(text) {
            return Some((slot, self.entries[slot].entry_key.clone()));
        }
        if self.entries.len() >= MAX_VAULT_ENTRIES {
            return None;
        }
        // In Standard/Aggressive, occasionally inject 1 random decoy entry so real strings
        // are scattered unpredictably across the vault!
        if self.decoy_interleave
            && self.entries.len() + 4 < MAX_VAULT_ENTRIES
            && rng.chance(18)
        {
            let decoy_len = 4 + rng.next_usize(8);
            let decoy_text = format!(
                "{}{}",
                rng.gen_nonce_hex(3),
                rng.gen_key_str(decoy_len)
            );
            let decoy_key = rng.gen_key_str(4);
            self.entries.push(VaultEntry {
                plaintext: decoy_text,
                entry_key: decoy_key,
            });
        }

        let slot = self.entries.len();
        let entry_key = rng.gen_key_str(4);
        self.entries.push(VaultEntry {
            plaintext: text.to_string(),
            entry_key: entry_key.clone(),
        });
        self.dedup.insert(text.to_string(), slot);
        Some((slot, entry_key))
    }

    /// Compute the caller integer argument for wrapper `w_idx` so that unwinding the wrapper
    /// chain passes `slot + base_offset` into `decoder_fn`.
    fn caller_arg_for_wrapper(&self, w_idx: usize, slot: usize) -> i32 {
        let mut needed = (slot as i32) + self.base_offset;
        // Walk from innermost wrapper up to w_idx
        let mut chain = Vec::new();
        let mut cur = Some(w_idx);
        while let Some(ci) = cur {
            chain.push(ci);
            cur = self.wrappers[ci].parent_idx;
        }
        chain.reverse();
        for ci in chain {
            let w = &self.wrappers[ci];
            needed = if w.negate_idx {
                w.delta - needed
            } else {
                needed + w.delta
            };
        }
        needed
    }

    fn encrypt_entry(&self, plaintext: &str, entry_key: &str) -> String {
        let mut full_key = Vec::with_capacity(self.master_key.len() + entry_key.len());
        full_key.extend_from_slice(self.master_key.as_bytes());
        full_key.extend_from_slice(entry_key.as_bytes());
        let cipher = rc4_drop_crypt(plaintext.as_bytes(), &full_key, self.drop_n);
        custom_b64_encode(&cipher, &self.alphabet)
    }

    /// Emit the hoisted polymorphic runtime functions (vault, self-inverting rotation, RC4-dropN +
    /// custom Base64 + pure-JS UTF-8 decoder, wrapper dispatchers, and optional anti-debug guard).
    fn emit_runtime(
        &mut self,
        rng: &mut PolyRng,
        used: &mut HashSet<String>,
        anti_debug: bool,
    ) -> String {
        if self.entries.is_empty() {
            return String::new();
        }

        // Add 3 encrypted numeric sentinels so the vault rotation IIFE must actually decrypt
        // custom-Base64 + RC4-dropN strings to discover the exact rotation alignment!
        let mut sentinels: Vec<(usize, i64, String)> = Vec::with_capacity(3);
        for _ in 0..3 {
            let num = 101 + (rng.next_u64() % 880) as i64;
            let key = rng.gen_key_str(4);
            let slot = self.entries.len();
            self.entries.push(VaultEntry {
                plaintext: num.to_string(),
                entry_key: key.clone(),
            });
            sentinels.push((slot, num, key));
        }

        let mut encoded: Vec<String> = self
            .entries
            .iter()
            .map(|e| self.encrypt_entry(&e.plaintext, &e.entry_key))
            .collect();

        let len = encoded.len();
        // Pick random coefficients & verify a rotation shift R where step R is the UNIQUE match!
        let c0 = 2 + (rng.next_u64() % 11) as i64;
        let c1 = 3 + (rng.next_u64() % 13) as i64;
        let c2 = 1 + (rng.next_u64() % 9) as i64;
        let target: i64 = sentinels[0].1 * c0 + sentinels[1].1 * c1 - sentinels[2].1 * c2;

        let mut chosen_rot = 0usize;
        if len >= 4 {
            for _attempt in 0..16 {
                let candidate_rot = 1 + rng.next_usize(len - 1);
                let mut probe = encoded.clone();
                probe.rotate_right(candidate_rot);
                // Simulate runtime `push(shift())` for steps 0..candidate_rot
                let mut unique = true;
                for step in 0..candidate_rot {
                    if self.eval_sentinel_checksum(&probe, &sentinels, c0, c1, c2) == Some(target) {
                        unique = false;
                        break;
                    }
                    let first = probe.remove(0);
                    probe.push(first);
                    let _ = step;
                }
                if unique
                    && self.eval_sentinel_checksum(&probe, &sentinels, c0, c1, c2) == Some(target)
                {
                    chosen_rot = candidate_rot;
                    break;
                }
            }
        }
        if chosen_rot > 0 {
            encoded.rotate_right(chosen_rot);
        }

        // Generate fresh polymorphic local variable names for the runtime itself
        let st = self.style;
        let v_arr = rng.gen_ident(used, st);
        let v_cache = rng.gen_ident(used, st);
        let v_ab = rng.gen_ident(used, st);
        let v_mk = rng.gen_ident(used, st);
        let v_b64 = rng.gen_ident(used, st);
        let v_rc4 = rng.gen_ident(used, st);
        let v_raw = rng.gen_ident(used, st);
        let v_idx = rng.gen_ident(used, st);
        let v_key = rng.gen_ident(used, st);
        let v_hit = rng.gen_ident(used, st);
        let v_out = rng.gen_ident(used, st);
        let v_n = rng.gen_ident(used, st);
        let v_chk = rng.gen_ident(used, st);
        let v_guard = rng.gen_ident(used, st);

        let alphabet_str = std::str::from_utf8(&self.alphabet).unwrap();
        let mut js = String::with_capacity(encoded.len() * 24 + 1400);

        // 1. Hoisted self-redefining vault array function
        js.push_str("function ");
        js.push_str(&self.vault_fn);
        js.push_str("(){var ");
        js.push_str(&v_arr);
        js.push_str("=[");
        for (i, item) in encoded.iter().enumerate() {
            if i > 0 {
                js.push(',');
            }
            js.push('"');
            js.push_str(item);
            js.push('"');
        }
        js.push_str("];");
        js.push_str(&self.vault_fn);
        js.push_str("=function(){return ");
        js.push_str(&v_arr);
        js.push_str(";};return ");
        js.push_str(&self.vault_fn);
        js.push_str("();}");

        // 2. Hoisted self-redefining main decoder (custom Base64 + RC4-dropN + pure-JS UTF-8 +
        //    checksummed vault rotation + O(1) memoization cache + optional anti-debug guard)
        js.push_str("function ");
        js.push_str(&self.decoder_fn);
        js.push('(');
        js.push_str(&v_idx);
        js.push(',');
        js.push_str(&v_key);
        js.push_str("){var ");
        js.push_str(&v_arr);
        js.push('=');
        js.push_str(&self.vault_fn);
        js.push_str("(),");
        js.push_str(&v_cache);
        js.push_str("=[],");
        js.push_str(&v_ab);
        js.push_str("=\"");
        js.push_str(alphabet_str);
        js.push_str("\",");
        js.push_str(&v_mk);
        js.push_str("=\"");
        push_js_escaped(&mut js, &self.master_key);
        js.push_str("\";");

        // Custom Base64 decoder (zero `atob`)
        js.push_str("function ");
        js.push_str(&v_b64);
        js.push_str("(s){var o=[],b=0,t=0,i=0,v;for(;i<s.length;i++){v=");
        js.push_str(&v_ab);
        js.push_str(".indexOf(s.charAt(i));if(v<0)continue;b=(b<<6)|v;t+=6;if(t>=8){t-=8;o.push((b>>t)&255);}}return o;}");

        // RC4-dropN + pure-JS UTF-8 decoder (zero `TextDecoder`)
        js.push_str("function ");
        js.push_str(&v_rc4);
        js.push_str("(d,e){var k=");
        js.push_str(&v_mk);
        js.push_str("+e,l=k.length,s=[],j=0,i=0,t,u=[],n=0,p=0,c,r=\"\";for(;i<256;i++)s[i]=i;for(i=0;i<256;i++){j=(j+s[i]+k.charCodeAt(i%l))&255;t=s[i];s[i]=s[j];s[j]=t;}i=0;j=0;for(var q=0;q<");
        js.push_str(&self.drop_n.to_string());
        js.push_str(";q++){i=(i+1)&255;j=(j+s[i])&255;t=s[i];s[i]=s[j];s[j]=t;}for(;n<d.length;n++){i=(i+1)&255;j=(j+s[i])&255;t=s[i];s[i]=s[j];s[j]=t;u.push(d[n]^s[(s[i]+s[j])&255]);}while(p<u.length){c=u[p++];if(c<128)r+=String.fromCharCode(c);else if((c&224)===192&&p<u.length)r+=String.fromCharCode(((c&31)<<6)|(u[p++]&63));else if((c&240)===224&&p+1<u.length)r+=String.fromCharCode(((c&15)<<12)|((u[p++]&63)<<6)|(u[p++]&63));else if((c&248)===240&&p+2<u.length){var w=(((c&7)<<18)|((u[p++]&63)<<12)|((u[p++]&63)<<6)|(u[p++]&63))-65536;r+=String.fromCharCode(55296|(w>>10),56320|(w&1023));}}return r;}");

        // Self-inverting checksummed vault rotation loop (runs once on first decoder call)
        if chosen_rot > 0 {
            js.push_str("function ");
            js.push_str(&v_raw);
            js.push_str("(x,y){return ");
            js.push_str(&v_rc4);
            js.push('(');
            js.push_str(&v_b64);
            js.push('(');
            js.push_str(&v_arr);
            js.push_str("[x]),y);}");
            js.push_str("for(var ");
            js.push_str(&v_n);
            js.push('=');
            js.push_str(&v_arr);
            js.push_str(".length;");
            js.push_str(&v_n);
            js.push_str("-->0;){var ");
            js.push_str(&v_chk);
            js.push_str("=parseInt(");
            js.push_str(&v_raw);
            js.push('(');
            js.push_str(&sentinels[0].0.to_string());
            js.push_str(",\"");
            push_js_escaped(&mut js, &sentinels[0].2);
            js.push_str("\"),10)*");
            js.push_str(&c0.to_string());
            js.push_str("+parseInt(");
            js.push_str(&v_raw);
            js.push('(');
            js.push_str(&sentinels[1].0.to_string());
            js.push_str(",\"");
            push_js_escaped(&mut js, &sentinels[1].2);
            js.push_str("\"),10)*");
            js.push_str(&c1.to_string());
            js.push_str("-parseInt(");
            js.push_str(&v_raw);
            js.push('(');
            js.push_str(&sentinels[2].0.to_string());
            js.push_str(",\"");
            push_js_escaped(&mut js, &sentinels[2].2);
            js.push_str("\"),10)*");
            js.push_str(&c2.to_string());
            js.push_str(";if(");
            js.push_str(&v_chk);
            js.push_str("===");
            js.push_str(&target.to_string());
            js.push_str(")break;");
            js.push_str(&v_arr);
            js.push_str(".push(");
            js.push_str(&v_arr);
            js.push_str(".shift());}");
        }

        // Optional CSP-safe Anti-Beautify & Anti-DevTools guard (zero `eval`/`Function`)
        if anti_debug {
            js.push_str("var ");
            js.push_str(&v_guard);
            js.push_str("=function(){return 1;};if(/\\n/.test(");
            js.push_str(&v_guard);
            js.push_str(".toString())){");
            js.push_str(&v_arr);
            js.push_str(".reverse();}if(typeof window!==\"undefined\"&&typeof setInterval===\"function\"){setInterval(function(){var t=Date.now();debugger;if(Date.now()-t>120){");
            js.push_str(&v_cache);
            js.push_str(".length=0;}},4000);}");
        }

        // Redefine main decoder to O(1) memoized fast-path
        js.push_str(&self.decoder_fn);
        js.push_str("=function(a,b){a=a-");
        js.push_str(&self.base_offset.to_string());
        js.push_str(";var ");
        js.push_str(&v_hit);
        js.push('=');
        js.push_str(&v_cache);
        js.push_str("[a];if(");
        js.push_str(&v_hit);
        js.push_str("!==void 0)return ");
        js.push_str(&v_hit);
        js.push_str(";var ");
        js.push_str(&v_out);
        js.push('=');
        js.push_str(&v_rc4);
        js.push('(');
        js.push_str(&v_b64);
        js.push('(');
        js.push_str(&v_arr);
        js.push_str("[a]),b);");
        js.push_str(&v_cache);
        js.push_str("[a]=");
        js.push_str(&v_out);
        js.push_str(";return ");
        js.push_str(&v_out);
        js.push_str(";};return ");
        js.push_str(&self.decoder_fn);
        js.push('(');
        js.push_str(&v_idx);
        js.push(',');
        js.push_str(&v_key);
        js.push_str(");}");

        // 3. Hoisted polymorphic argument-shuffling wrapper dispatchers
        for w in &self.wrappers {
            js.push_str("function ");
            js.push_str(&w.name);
            let (p0, p1) = ("a", "b");
            js.push('(');
            js.push_str(p0);
            js.push(',');
            js.push_str(p1);
            js.push_str("){return ");
            js.push_str(&w.target);
            js.push('(');
            let (idx_param, key_param) = if w.swap_args { (p1, p0) } else { (p0, p1) };
            // Check whether target itself expects swapped args
            let target_swapped = w
                .parent_idx
                .map(|pi| self.wrappers[pi].swap_args)
                .unwrap_or(false);
            let idx_expr = if w.negate_idx {
                format!("({}-{})", w.delta, idx_param)
            } else if w.delta >= 0 {
                format!("({}-{})", idx_param, w.delta)
            } else {
                format!("({}+{})", idx_param, -w.delta)
            };
            if target_swapped {
                js.push_str(key_param);
                js.push(',');
                js.push_str(&idx_expr);
            } else {
                js.push_str(&idx_expr);
                js.push(',');
                js.push_str(key_param);
            }
            js.push_str(");}");
        }

        js
    }

    fn eval_sentinel_checksum(
        &self,
        probe: &[String],
        sentinels: &[(usize, i64, String)],
        c0: i64,
        c1: i64,
        c2: i64,
    ) -> Option<i64> {
        let mut vals = [0i64; 3];
        for (idx, (slot, _, ek)) in sentinels.iter().enumerate() {
            let enc = probe.get(*slot)?;
            let raw = custom_b64_decode(enc, &self.alphabet);
            let mut full_key = Vec::with_capacity(self.master_key.len() + ek.len());
            full_key.extend_from_slice(self.master_key.as_bytes());
            full_key.extend_from_slice(ek.as_bytes());
            let plain = rc4_drop_crypt(&raw, &full_key, self.drop_n);
            vals[idx] = js_parse_int_10(&plain)?;
        }
        Some(vals[0] * c0 + vals[1] * c1 - vals[2] * c2)
    }
}

fn push_js_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Oxc AST Polymorphic Obfuscation Visitor
// ---------------------------------------------------------------------------

struct ObfuscateVisitor<'a, 'b> {
    builder: AstBuilder<'a>,
    vault: &'b mut StringVault,
    rng: &'b mut PolyRng,
    used_names: &'b mut HashSet<String>,
    strength: DynamicStrength,
    mba_budget: usize,
    cff_budget: usize,
    opaque_budget: usize,
}

impl<'a, 'b> ObfuscateVisitor<'a, 'b> {
    fn new(
        builder: AstBuilder<'a>,
        vault: &'b mut StringVault,
        rng: &'b mut PolyRng,
        used_names: &'b mut HashSet<String>,
        strength: DynamicStrength,
    ) -> Self {
        let (mba_budget, cff_budget, opaque_budget) = match strength {
            DynamicStrength::Light => (1200, 0, 0),
            DynamicStrength::Standard => (3000, 0, 120),
            DynamicStrength::Aggressive => (5000, 160, 260),
        };
        Self {
            builder,
            vault,
            rng,
            used_names,
            strength,
            mba_budget,
            cff_budget,
            opaque_budget,
        }
    }

    fn alloc_ident(&self, s: &str) -> Ident<'a> {
        Ident::from_str_in(s, &self.builder)
    }

    fn alloc_js_str(&self, s: &str) -> JSStr<'a> {
        JSStr::from_str_in(s, &self.builder)
    }

    fn alloc_str(&self, s: &str) -> Str<'a> {
        Str::from_str_in(s, &self.builder)
    }

    fn make_hex_num(&self, val: u32) -> Expression<'a> {
        let raw = format!("0x{val:x}");
        Expression::new_numeric_literal(SPAN, val as f64, Some(self.alloc_str(&raw)), &self.builder)
    }

    fn make_signed_int(&self, val: i32) -> Expression<'a> {
        if val >= 0 {
            self.make_hex_num(val as u32)
        } else {
            let abs = val.unsigned_abs();
            let inner = self.make_hex_num(abs);
            Expression::new_unary_expression(SPAN, UnaryOperator::UnaryNegation, inner, &self.builder)
        }
    }

    /// Polymorphic Mixed Boolean-Arithmetic (MBA) encoding for any integer `n` in `-0x1fff_ffff..=0x3fff_ffff`.
    fn make_mba_int(&mut self, n: i32) -> Expression<'a> {
        if self.mba_budget == 0 {
            return self.make_signed_int(n);
        }
        self.mba_budget -= 1;

        if n < 0 {
            let inner = self.make_mba_nonneg(n.unsigned_abs());
            return Expression::new_unary_expression(
                SPAN,
                UnaryOperator::UnaryNegation,
                inner,
                &self.builder,
            );
        }
        self.make_mba_nonneg(n as u32)
    }

    fn make_mba_nonneg(&mut self, n: u32) -> Expression<'a> {
        let variant = self.rng.next_usize(5);
        match variant {
            0 => {
                // (A ^ B) == n
                let mask = (self.rng.next_u64() as u32) & 0x3fff_ffff | 0x100;
                let a = n ^ mask;
                Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        self.make_hex_num(a),
                        BinaryOperator::BitwiseXOR,
                        self.make_hex_num(mask),
                        &self.builder,
                    ),
                    &self.builder,
                )
            }
            1 => {
                // ((A ^ B) + C) == n  (or - C)
                let delta = ((self.rng.next_u64() as u32) & 0x1fff) + 17;
                if n >= delta {
                    let base = n - delta;
                    let mask = ((self.rng.next_u64() as u32) & 0x0fff_ffff) | 0x80;
                    let lhs = Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            self.make_hex_num(base ^ mask),
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(mask),
                            &self.builder,
                        ),
                        &self.builder,
                    );
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            lhs,
                            BinaryOperator::Addition,
                            self.make_hex_num(delta),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                } else {
                    let base = n + delta;
                    let mask = ((self.rng.next_u64() as u32) & 0x0fff_ffff) | 0x80;
                    let lhs = Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            self.make_hex_num(base ^ mask),
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(mask),
                            &self.builder,
                        ),
                        &self.builder,
                    );
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            lhs,
                            BinaryOperator::Subtraction,
                            self.make_hex_num(delta),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                }
            }
            2 => {
                // MBA identity: ((x | y) + (x & y)) - z == n, where x + y - z == n
                let x = ((self.rng.next_u64() as u32) & 0x7fff) + 19;
                let y = ((self.rng.next_u64() as u32) & 0x7fff) + 31;
                let sum = x + y;
                let or_expr = Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        self.make_hex_num(x),
                        BinaryOperator::BitwiseOR,
                        self.make_hex_num(y),
                        &self.builder,
                    ),
                    &self.builder,
                );
                let and_expr = Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        self.make_hex_num(x),
                        BinaryOperator::BitwiseAnd,
                        self.make_hex_num(y),
                        &self.builder,
                    ),
                    &self.builder,
                );
                let mba_sum = Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        or_expr,
                        BinaryOperator::Addition,
                        and_expr,
                        &self.builder,
                    ),
                    &self.builder,
                );
                if sum >= n {
                    let z = sum - n;
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            mba_sum,
                            BinaryOperator::Subtraction,
                            self.make_hex_num(z),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                } else {
                    let z = n - sum;
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            mba_sum,
                            BinaryOperator::Addition,
                            self.make_hex_num(z),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                }
            }
            3 => {
                // ((a << 1) ^ b) == n
                let a = ((self.rng.next_u64() as u32) & 0x0fff_ffff) | 0x40;
                let b = (a << 1) ^ n;
                let sh = Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        self.make_hex_num(a),
                        BinaryOperator::ShiftLeft,
                        self.make_hex_num(1),
                        &self.builder,
                    ),
                    &self.builder,
                );
                Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        sh,
                        BinaryOperator::BitwiseXOR,
                        self.make_hex_num(b),
                        &self.builder,
                    ),
                    &self.builder,
                )
            }
            _ => {
                // (A - B) ^ C == n
                let c = ((self.rng.next_u64() as u32) & 0x0fff_ffff) | 0x120;
                let target = n ^ c;
                let b = ((self.rng.next_u64() as u32) & 0x3fff) + 23;
                let a = target.saturating_add(b);
                if a.wrapping_sub(b) == target {
                    let sub = Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            self.make_hex_num(a),
                            BinaryOperator::Subtraction,
                            self.make_hex_num(b),
                            &self.builder,
                        ),
                        &self.builder,
                    );
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            sub,
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(c),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                } else {
                    self.make_hex_num(n)
                }
            }
        }
    }

    fn make_vault_call(&mut self, text: &str) -> Option<Expression<'a>> {
        let (slot, entry_key) = self.vault.intern(text, self.rng)?;
        let w_idx = self.rng.next_usize(self.vault.wrappers.len());
        let caller_num = self.vault.caller_arg_for_wrapper(w_idx, slot);
        let w_name = self.vault.wrappers[w_idx].name.clone();
        let swap_args = self.vault.wrappers[w_idx].swap_args;

        let idx_expr = if self.strength == DynamicStrength::Light {
            self.make_signed_int(caller_num)
        } else {
            self.make_mba_int(caller_num)
        };
        let key_expr =
            Expression::new_string_literal(SPAN, self.alloc_js_str(&entry_key), None, &self.builder);

        let mut args = ArenaVec::with_capacity_in(2, &self.builder);
        if swap_args {
            args.push(Argument::from(key_expr));
            args.push(Argument::from(idx_expr));
        } else {
            args.push(Argument::from(idx_expr));
            args.push(Argument::from(key_expr));
        }

        let callee = Expression::new_identifier(SPAN, self.alloc_ident(&w_name), &self.builder);
        Some(Expression::new_call_expression(
            SPAN,
            callee,
            None,
            args,
            false,
            &self.builder,
        ))
    }

    fn make_obf_bool(&mut self, val: bool) -> Expression<'a> {
        let choice = self.rng.next_usize(3);
        match (val, choice) {
            (true, 0) => Expression::new_unary_expression(
                SPAN,
                UnaryOperator::LogicalNot,
                Expression::new_number_0(SPAN, &self.builder),
                &self.builder,
            ),
            (true, 1) => Expression::new_unary_expression(
                SPAN,
                UnaryOperator::LogicalNot,
                Expression::new_unary_expression(
                    SPAN,
                    UnaryOperator::LogicalNot,
                    Expression::new_array_expression(
                        SPAN,
                        ArenaVec::new_in(&self.builder),
                        &self.builder,
                    ),
                    &self.builder,
                ),
                &self.builder,
            ),
            (true, _) => {
                let a = ((self.rng.next_u64() as u32) & 0x7fff) + 7;
                let b = ((self.rng.next_u64() as u32) & 0x7fff) + 13;
                Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            self.make_hex_num(a),
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(b),
                            &self.builder,
                        ),
                        BinaryOperator::StrictEquality,
                        self.make_hex_num(a ^ b),
                        &self.builder,
                    ),
                    &self.builder,
                )
            }
            (false, 0) => Expression::new_unary_expression(
                SPAN,
                UnaryOperator::LogicalNot,
                Expression::new_numeric_literal(SPAN, 1.0, None, &self.builder),
                &self.builder,
            ),
            (false, 1) => Expression::new_unary_expression(
                SPAN,
                UnaryOperator::LogicalNot,
                Expression::new_array_expression(
                    SPAN,
                    ArenaVec::new_in(&self.builder),
                    &self.builder,
                ),
                &self.builder,
            ),
            (false, _) => {
                let a = ((self.rng.next_u64() as u32) & 0x7fff) + 11;
                let b = ((self.rng.next_u64() as u32) & 0x7fff) + 19;
                Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            self.make_hex_num(a),
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(b),
                            &self.builder,
                        ),
                        BinaryOperator::StrictInequality,
                        self.make_hex_num(a ^ b),
                        &self.builder,
                    ),
                    &self.builder,
                )
            }
        }
    }

    /// Build a vault-backed opaque tautology (`always true` at runtime, undecidable statically
    /// without breaking the custom Base64 + RC4-dropN + self-rotating string vault!).
    fn make_opaque_true(&mut self) -> Expression<'a> {
        if self.rng.chance(60) {
            let tok_a = self.rng.gen_nonce_hex(3);
            let tok_b = if self.rng.chance(50) {
                tok_a.clone()
            } else {
                format!("{}x", self.rng.gen_nonce_hex(3))
            };
            let op = if tok_a == tok_b {
                BinaryOperator::StrictEquality
            } else {
                BinaryOperator::StrictInequality
            };
            if let (Some(ca), Some(cb)) = (self.make_vault_call(&tok_a), self.make_vault_call(&tok_b))
            {
                return Expression::new_binary_expression(SPAN, ca, op, cb, &self.builder);
            }
        }
        // Fallback MBA tautology: ((x | y) + (x & y)) === (x + y)
        let x = ((self.rng.next_u64() as u32) & 0x3fff) + 17;
        let y = ((self.rng.next_u64() as u32) & 0x3fff) + 29;
        let lhs = Expression::new_binary_expression(
            SPAN,
            Expression::new_parenthesized_expression(
                SPAN,
                Expression::new_binary_expression(
                    SPAN,
                    self.make_hex_num(x),
                    BinaryOperator::BitwiseOR,
                    self.make_hex_num(y),
                    &self.builder,
                ),
                &self.builder,
            ),
            BinaryOperator::Addition,
            Expression::new_parenthesized_expression(
                SPAN,
                Expression::new_binary_expression(
                    SPAN,
                    self.make_hex_num(x),
                    BinaryOperator::BitwiseAnd,
                    self.make_hex_num(y),
                    &self.builder,
                ),
                &self.builder,
            ),
            &self.builder,
        );
        Expression::new_binary_expression(
            SPAN,
            lhs,
            BinaryOperator::StrictEquality,
            self.make_hex_num(x + y),
            &self.builder,
        )
    }

    /// Generate a harmless unreachable decoy statement (zero free variables -> strict-mode safe).
    fn make_dead_decoy_stmt(&mut self) -> Statement<'a> {
        let a = ((self.rng.next_u64() as u32) & 0x7fff) + 11;
        let b = ((self.rng.next_u64() as u32) & 0x7fff) + 23;
        let expr = if self.rng.chance(50) {
            let fake = self.rng.gen_nonce_hex(4);
            if let Some(vc) = self.make_vault_call(&fake) {
                Expression::new_unary_expression(SPAN, UnaryOperator::Void, vc, &self.builder)
            } else {
                Expression::new_binary_expression(
                    SPAN,
                    self.make_hex_num(a),
                    BinaryOperator::BitwiseXOR,
                    self.make_hex_num(b),
                    &self.builder,
                )
            }
        } else {
            Expression::new_unary_expression(
                SPAN,
                UnaryOperator::Void,
                Expression::new_binary_expression(
                    SPAN,
                    self.make_hex_num(a),
                    BinaryOperator::BitwiseXOR,
                    self.make_hex_num(b),
                    &self.builder,
                ),
                &self.builder,
            )
        };
        Statement::new_expression_statement(SPAN, expr, &self.builder)
    }

    /// Control-Flow Flattening (Switch State Machine driven by encrypted dispatch order string)
    /// for eligible function bodies in `Aggressive` mode.
    fn try_flatten_function_body(&mut self, stmts: &mut ArenaVec<'a, Statement<'a>>) {
        if self.cff_budget == 0 || stmts.len() < 3 || stmts.len() > 48 {
            return;
        }

        // Check eligibility:
        // - Hoist FunctionDeclaration cleanly above the state machine
        // - Allow simple `let`/`const` single-ident declarations by pre-declaring `let x;` above
        //   the state machine and assigning inside the case!
        // - Skip if any top-level statement is ClassDeclaration, LabeledStatement, Break/Continue,
        //   `using`/`await using`, or destructuring `let`/`const`!
        let mut hoisted_fn_count = 0usize;
        let mut flattenable_count = 0usize;
        for s in stmts.iter() {
            match s {
                Statement::FunctionDeclaration(_) => {
                    hoisted_fn_count += 1;
                }
                Statement::VariableDeclaration(vd) => match vd.kind {
                    VariableDeclarationKind::Var => {
                        flattenable_count += 1;
                    }
                    VariableDeclarationKind::Let | VariableDeclarationKind::Const => {
                        // Only allow simple BindingIdentifier declarators so we can pre-declare `let x;`
                        if vd.declarations.iter().all(|d| {
                            matches!(d.id, BindingPattern::BindingIdentifier(_))
                        }) {
                            flattenable_count += 1;
                        } else {
                            return;
                        }
                    }
                    _ => return,
                },
                Statement::ClassDeclaration(_)
                | Statement::LabeledStatement(_)
                | Statement::WithStatement(_)
                | Statement::BreakStatement(_)
                | Statement::ContinueStatement(_)
                | Statement::EmptyStatement(_) => return,
                _ => {
                    flattenable_count += 1;
                }
            }
        }

        if flattenable_count < 3 {
            return;
        }

        // Allocate state-machine order array + index variables
        let st = self.vault.style;
        let ord_var = self.rng.gen_ident(self.used_names, st);
        let idx_var = self.rng.gen_ident(self.used_names, st);

        // Build encrypted dispatch order string (e.g. "0|1|2|3") and split property
        let order_tokens: Vec<String> = (0..flattenable_count)
            .map(|i| format!("{}", i))
            .collect();
        let order_str = order_tokens.join("|");
        let Some(order_vault_expr) = self.make_vault_call(&order_str) else {
            return;
        };
        let Some(split_prop_expr) = self.make_vault_call("split") else {
            return;
        };
        let Some(pipe_arg_expr) = self.make_vault_call("|") else {
            return;
        };

        self.cff_budget -= 1;

        let taken = stmts.take_in(&self.builder);
        let mut hoisted_fns: Vec<Statement<'a>> = Vec::with_capacity(hoisted_fn_count);
        let mut pre_decls: Vec<String> = Vec::new();
        let mut step_stmts: Vec<Statement<'a>> = Vec::with_capacity(flattenable_count);

        for stmt in taken {
            match stmt {
                Statement::FunctionDeclaration(_) => {
                    hoisted_fns.push(stmt);
                }
                Statement::VariableDeclaration(mut vd)
                    if matches!(
                        vd.kind,
                        VariableDeclarationKind::Let | VariableDeclarationKind::Const
                    ) =>
                {
                    let mut assigns: Vec<Expression<'a>> = Vec::new();
                    for decl in vd.declarations.iter_mut() {
                        if let BindingPattern::BindingIdentifier(ref id) = decl.id {
                            let name = id.name.as_str().to_string();
                            pre_decls.push(name.clone());
                            if let Some(init) = decl.init.take() {
                                let target = AssignmentTarget::from(
                                    SimpleAssignmentTarget::new_assignment_target_identifier(
                                        SPAN,
                                        self.alloc_ident(&name),
                                        &self.builder,
                                    ),
                                );
                                assigns.push(Expression::new_assignment_expression(
                                    SPAN,
                                    AssignmentOperator::Assign,
                                    target,
                                    init,
                                    &self.builder,
                                ));
                            }
                        }
                    }
                    if assigns.is_empty() {
                        step_stmts.push(Statement::new_expression_statement(
                            SPAN,
                            Expression::new_void_0(SPAN, &self.builder),
                            &self.builder,
                        ));
                    } else if assigns.len() == 1 {
                        step_stmts.push(Statement::new_expression_statement(
                            SPAN,
                            assigns.remove(0),
                            &self.builder,
                        ));
                    } else {
                        let mut seq = ArenaVec::with_capacity_in(assigns.len(), &self.builder);
                        for e in assigns {
                            seq.push(e);
                        }
                        step_stmts.push(Statement::new_expression_statement(
                            SPAN,
                            Expression::new_sequence_expression(SPAN, seq, &self.builder),
                            &self.builder,
                        ));
                    }
                }
                other => {
                    step_stmts.push(other);
                }
            }
        }

        // Build switch cases for each step + 1 unreachable decoy case, then Fisher-Yates shuffle!
        let mut indexed_cases: Vec<(String, Statement<'a>)> = step_stmts
            .into_iter()
            .enumerate()
            .map(|(i, s)| (i.to_string(), s))
            .collect();

        // Add 1 unreachable decoy case to confuse static CFG reconstruction
        let decoy_label = (flattenable_count + 1 + self.rng.next_usize(9)).to_string();
        let decoy_stmt = self.make_dead_decoy_stmt();
        indexed_cases.push((decoy_label, decoy_stmt));
        self.rng.shuffle(&mut indexed_cases);

        let mut cases: ArenaVec<'a, SwitchCase<'a>> =
            ArenaVec::with_capacity_in(indexed_cases.len(), &self.builder);
        for (label, stmt) in indexed_cases {
            let test = Expression::new_string_literal(
                SPAN,
                self.alloc_js_str(&label),
                None,
                &self.builder,
            );
            let mut cons = ArenaVec::with_capacity_in(2, &self.builder);
            cons.push(stmt);
            cons.push(Statement::new_continue_statement(SPAN, None, &self.builder));
            cases.push(SwitchCase::new(SPAN, Some(test), cons, &self.builder));
        }

        // Build `var _ord = vault("0|1|...").split("|"), _idx = 0;`
        let split_member = Expression::new_computed_member_expression(
            SPAN,
            order_vault_expr,
            split_prop_expr,
            false,
            &self.builder,
        );
        let mut split_args = ArenaVec::with_capacity_in(1, &self.builder);
        split_args.push(Argument::from(pipe_arg_expr));
        let split_call = Expression::new_call_expression(
            SPAN,
            split_member,
            None,
            split_args,
            false,
            &self.builder,
        );

        let mut var_decls = ArenaVec::with_capacity_in(2, &self.builder);
        var_decls.push(VariableDeclarator::new(
            SPAN,
            BindingPattern::new_binding_identifier(SPAN, self.alloc_ident(&ord_var), &self.builder),
            None,
            Some(split_call),
            false,
            &self.builder,
        ));
        let zero_init = self.make_mba_int(0);
        var_decls.push(VariableDeclarator::new(
            SPAN,
            BindingPattern::new_binding_identifier(SPAN, self.alloc_ident(&idx_var), &self.builder),
            None,
            Some(zero_init),
            false,
            &self.builder,
        ));
        let fsm_init_stmt = Statement::new_variable_declaration(
            SPAN,
            VariableDeclarationKind::Var,
            var_decls,
            false,
            &self.builder,
        );

        // Discriminant: `_ord[_idx++]`
        let idx_update = Expression::new_update_expression(
            SPAN,
            UpdateOperator::Increment,
            false,
            SimpleAssignmentTarget::new_assignment_target_identifier(
                SPAN,
                self.alloc_ident(&idx_var),
                &self.builder,
            ),
            &self.builder,
        );
        let discriminant = Expression::new_computed_member_expression(
            SPAN,
            Expression::new_identifier(SPAN, self.alloc_ident(&ord_var), &self.builder),
            idx_update,
            false,
            &self.builder,
        );
        let switch_stmt = Statement::new_switch_statement(SPAN, discriminant, cases, &self.builder);

        let mut loop_body = ArenaVec::with_capacity_in(2, &self.builder);
        loop_body.push(switch_stmt);
        loop_body.push(Statement::new_break_statement(SPAN, None, &self.builder));

        let while_test = self.make_obf_bool(true);
        let while_stmt = Statement::new_while_statement(
            SPAN,
            while_test,
            Statement::new_block_statement(SPAN, loop_body, &self.builder),
            &self.builder,
        );

        // Reassemble function body: hoisted fns -> pre-declared `let`s -> FSM init -> while(true){switch}
        for hf in hoisted_fns {
            stmts.push(hf);
        }
        if !pre_decls.is_empty() {
            let mut let_decls = ArenaVec::with_capacity_in(pre_decls.len(), &self.builder);
            for name in pre_decls {
                let_decls.push(VariableDeclarator::new(
                    SPAN,
                    BindingPattern::new_binding_identifier(
                        SPAN,
                        self.alloc_ident(&name),
                        &self.builder,
                    ),
                    None,
                    None,
                    false,
                    &self.builder,
                ));
            }
            stmts.push(Statement::new_variable_declaration(
                SPAN,
                VariableDeclarationKind::Let,
                let_decls,
                false,
                &self.builder,
            ));
        }
        stmts.push(fsm_init_stmt);
        stmts.push(while_stmt);
    }

    /// Wrap selected non-declaring statements in vault-backed opaque predicates + unreachable decoys.
    fn inject_opaque_predicates(&mut self, stmts: &mut ArenaVec<'a, Statement<'a>>) {
        if self.opaque_budget == 0 || stmts.is_empty() {
            return;
        }
        let wrap_pct = match self.strength {
            DynamicStrength::Light => 0,
            DynamicStrength::Standard => 28,
            DynamicStrength::Aggressive => 45,
        };
        if wrap_pct == 0 {
            return;
        }

        let taken = stmts.take_in(&self.builder);
        for stmt in taken {
            let safe_to_wrap = matches!(
                stmt,
                Statement::ExpressionStatement(_)
                    | Statement::ReturnStatement(_)
                    | Statement::ThrowStatement(_)
                    | Statement::IfStatement(_)
            );
            if safe_to_wrap && self.opaque_budget > 0 && self.rng.chance(wrap_pct) {
                self.opaque_budget -= 1;
                let cond = self.make_opaque_true();
                let decoy = self.make_dead_decoy_stmt();
                let mut then_body = ArenaVec::with_capacity_in(1, &self.builder);
                then_body.push(stmt);
                let mut else_body = ArenaVec::with_capacity_in(1, &self.builder);
                else_body.push(decoy);
                let wrapped = Statement::new_if_statement(
                    SPAN,
                    cond,
                    Statement::new_block_statement(SPAN, then_body, &self.builder),
                    Some(Statement::new_block_statement(
                        SPAN,
                        else_body,
                        &self.builder,
                    )),
                    &self.builder,
                );
                stmts.push(wrapped);
            } else {
                stmts.push(stmt);
            }
        }
    }
}

impl<'a, 'b> VisitMut<'a> for ObfuscateVisitor<'a, 'b> {
    fn visit_tagged_template_expression(&mut self, it: &mut TaggedTemplateExpression<'a>) {
        // NEVER rewrite the TemplateLiteral quasis of a tagged template (`styled.div`...``),
        // because tagged templates rely on a frozen `TemplateStringsArray` with `.raw`.
        self.visit_expression(&mut it.tag);
        for expr in it.quasi.expressions.iter_mut() {
            self.visit_expression(expr);
        }
    }

    fn visit_object_property(&mut self, it: &mut ObjectProperty<'a>) {
        self.visit_expression(&mut it.value);
        if self.strength != DynamicStrength::Light {
            let static_name: Option<String> = match &it.key {
                PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
                PropertyKey::StaticStringLiteral(s) => s.value.as_str().map(|v| v.to_string()),
                _ => None,
            };
            if let Some(name) = static_name
                // CRITICAL: NEVER turn `__proto__` into computed `["__proto__"]` (changes prototype semantics!)
                && name != "__proto__"
                && !name.is_empty()
                && let Some(call) = self.make_vault_call(&name)
            {
                it.key = PropertyKey::from(call);
                it.shorthand = false;
                return;
            }
        }
        self.visit_property_key(&mut it.key);
    }

    fn visit_chain_element(&mut self, it: &mut ChainElement<'a>) {
        walk_mut::walk_chain_element(self, it);
        if let ChainElement::StaticMemberExpression(mem) = it {
            let prop_name = mem.property.name.as_str().to_string();
            if !prop_name.is_empty()
                && let Some(prop_expr) = self.make_vault_call(&prop_name)
            {
                let obj = mem.object.take_in(&self.builder);
                let optional = mem.optional;
                *it = ChainElement::new_computed_member_expression(
                    SPAN,
                    obj,
                    prop_expr,
                    optional,
                    &self.builder,
                );
            }
        }
    }

    fn visit_simple_assignment_target(&mut self, it: &mut SimpleAssignmentTarget<'a>) {
        walk_mut::walk_simple_assignment_target(self, it);
        if let SimpleAssignmentTarget::StaticMemberExpression(mem) = it {
            let prop_name = mem.property.name.as_str().to_string();
            if !prop_name.is_empty()
                && let Some(prop_expr) = self.make_vault_call(&prop_name)
            {
                let obj = mem.object.take_in(&self.builder);
                let optional = mem.optional;
                *it = SimpleAssignmentTarget::new_computed_member_expression(
                    SPAN,
                    obj,
                    prop_expr,
                    optional,
                    &self.builder,
                );
            }
        }
    }

    fn visit_expression(&mut self, it: &mut Expression<'a>) {
        // Handle TaggedTemplateExpression cleanly before walking
        if let Expression::TaggedTemplateExpression(tagged) = it {
            self.visit_tagged_template_expression(tagged);
            return;
        }

        // Bottom-up walk children first
        walk_mut::walk_expression(self, it);

        match it {
            Expression::StringLiteral(s) => {
                if let Some(text) = s.value.as_str()
                    && !text.is_empty()
                    && let Some(call) = self.make_vault_call(text)
                {
                    *it = call;
                }
            }
            Expression::TemplateLiteral(tpl) => {
                // Untagged template literal:
                // 1. Static `` `hello` `` -> vault call directly
                // 2. Interpolated `` `a${e1}b${e2}c` `` -> `a["concat"](e1, b, e2, c)`
                //    (`String.prototype.concat` uses exact ECMA-262 `ToString` on every arg!)
                let all_cooked = tpl.quasis.iter().all(|q| q.value.cooked.is_some());
                if !all_cooked {
                    return;
                }
                let cooked_strs: Vec<Option<String>> = tpl
                    .quasis
                    .iter()
                    .map(|q| q.value.cooked.and_then(|c| c.as_str().map(|s| s.to_string())))
                    .collect();
                if cooked_strs.iter().any(|s| s.is_none()) {
                    return;
                }
                let quasis: Vec<String> = cooked_strs.into_iter().map(|s| s.unwrap()).collect();

                if tpl.expressions.is_empty() {
                    let first = &quasis[0];
                    if !first.is_empty()
                        && let Some(call) = self.make_vault_call(first)
                    {
                        *it = call;
                    }
                    return;
                }

                // Interpolated untagged template -> `head["concat"](expr0, q1, expr1, ...)`
                let head_expr = if quasis[0].is_empty() {
                    Expression::new_string_literal(
                        SPAN,
                        self.alloc_js_str(""),
                        None,
                        &self.builder,
                    )
                } else if let Some(vc) = self.make_vault_call(&quasis[0]) {
                    vc
                } else {
                    return;
                };
                let Some(concat_prop) = self.make_vault_call("concat") else {
                    return;
                };
                let exprs = tpl.expressions.take_in(&self.builder);
                let mut args = ArenaVec::with_capacity_in(exprs.len() * 2, &self.builder);
                for (i, expr) in exprs.into_iter().enumerate() {
                    args.push(Argument::from(expr));
                    let q_tail = &quasis[i + 1];
                    if !q_tail.is_empty() {
                        if let Some(qc) = self.make_vault_call(q_tail) {
                            args.push(Argument::from(qc));
                        } else {
                            args.push(Argument::from(Expression::new_string_literal(
                                SPAN,
                                self.alloc_js_str(q_tail),
                                None,
                                &self.builder,
                            )));
                        }
                    }
                }
                let callee = Expression::new_computed_member_expression(
                    SPAN,
                    head_expr,
                    concat_prop,
                    false,
                    &self.builder,
                );
                *it = Expression::new_call_expression(
                    SPAN,
                    callee,
                    None,
                    args,
                    false,
                    &self.builder,
                );
            }
            Expression::StaticMemberExpression(mem) => {
                let prop_name = mem.property.name.as_str().to_string();
                if !prop_name.is_empty()
                    && let Some(prop_expr) = self.make_vault_call(&prop_name)
                {
                    let obj = mem.object.take_in(&self.builder);
                    let optional = mem.optional;
                    *it = Expression::new_computed_member_expression(
                        SPAN,
                        obj,
                        prop_expr,
                        optional,
                        &self.builder,
                    );
                }
            }
            Expression::NumericLiteral(num) => {
                let v = num.value;
                if v.is_finite()
                    && v >= 0.0
                    && v <= 0x3fff_ffff as f64
                    && v.fract() == 0.0
                {
                    let n = v as i32;
                    *it = self.make_mba_int(n);
                }
            }
            Expression::BooleanLiteral(b) => {
                let val = b.value;
                *it = self.make_obf_bool(val);
            }
            _ => {}
        }
    }

    fn visit_function_body(&mut self, it: &mut FunctionBody<'a>) {
        // Walk children first (so inner functions & expressions are transformed bottom-up)
        walk_mut::walk_function_body(self, it);

        if self.strength == DynamicStrength::Aggressive {
            self.try_flatten_function_body(&mut it.statements);
        } else if self.strength == DynamicStrength::Standard {
            self.inject_opaque_predicates(&mut it.statements);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Semantic Scope-Safe Identifier Mangler
// ---------------------------------------------------------------------------

fn collect_binding_pattern_symbols(
    pattern: &BindingPattern<'_>,
    out: &mut HashSet<SymbolId>,
) {
    match pattern {
        BindingPattern::BindingIdentifier(id) => {
            if let Some(sym) = id.symbol_id.get() {
                out.insert(sym);
            }
        }
        BindingPattern::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_binding_pattern_symbols(&prop.value, out);
            }
            if let Some(rest) = &obj.rest {
                collect_binding_pattern_symbols(&rest.argument, out);
            }
        }
        BindingPattern::ArrayPattern(arr) => {
            for elem in &arr.elements {
                match elem {
                    ArrayPatternElement::Elision(_) => {}
                    ArrayPatternElement::BindingIdentifier(id) => {
                        if let Some(sym) = id.symbol_id.get() {
                            out.insert(sym);
                        }
                    }
                    ArrayPatternElement::ObjectPattern(obj) => {
                        for prop in &obj.properties {
                            collect_binding_pattern_symbols(&prop.value, out);
                        }
                        if let Some(rest) = &obj.rest {
                            collect_binding_pattern_symbols(&rest.argument, out);
                        }
                    }
                    ArrayPatternElement::ArrayPattern(inner) => {
                        for sub in &inner.elements {
                            if let Some(bp) = sub.as_binding_pattern() {
                                collect_binding_pattern_symbols(bp, out);
                            }
                        }
                        if let Some(rest) = &inner.rest {
                            collect_binding_pattern_symbols(&rest.argument, out);
                        }
                    }
                    ArrayPatternElement::AssignmentPattern(assign) => {
                        collect_binding_pattern_symbols(&assign.left, out);
                    }
                }
            }
            if let Some(rest) = &arr.rest {
                collect_binding_pattern_symbols(&rest.argument, out);
            }
        }
        BindingPattern::AssignmentPattern(assign) => {
            collect_binding_pattern_symbols(&assign.left, out);
        }
    }
}

fn collect_export_declaration_symbols(program: &Program<'_>, out: &mut HashSet<SymbolId>) {
    for stmt in &program.body {
        if let Statement::ExportDeclaration(ed) = stmt {
            match &ed.declaration {
                Declaration::VariableDeclaration(vd) => {
                    for decl in &vd.declarations {
                        collect_binding_pattern_symbols(&decl.id, out);
                    }
                }
                Declaration::FunctionDeclaration(f) => {
                    if let Some(id) = &f.id
                        && let Some(sym) = id.symbol_id.get()
                    {
                        out.insert(sym);
                    }
                }
                Declaration::ClassDeclaration(c) => {
                    if let Some(id) = &c.id
                        && let Some(sym) = id.symbol_id.get()
                    {
                        out.insert(sym);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Public JS obfuscation entrypoint (zero-`eval`, full ES2024 & ESM AST polymorphic obfuscator).
/// Returns `None` if input is empty or cannot be parsed cleanly (safe fail-open).
pub fn obfuscate_js(
    source: &str,
    strength: DynamicStrength,
    anti_debug: bool,
    force_module: bool,
) -> Option<String> {
    if source.trim().is_empty() {
        return None;
    }

    let allocator = Allocator::default();
    let initial_type = if force_module {
        SourceType::mjs()
    } else {
        SourceType::unambiguous()
    };

    let parsed = Parser::new(&allocator, source, initial_type).parse();
    let mut program = if parsed.diagnostics.is_empty() {
        parsed.program
    } else if !force_module {
        // Fallback: explicitly retry as Script then Module
        let p_script = Parser::new(&allocator, source, SourceType::script()).parse();
        if p_script.diagnostics.is_empty() {
            p_script.program
        } else {
            let p_mod = Parser::new(&allocator, source, SourceType::mjs()).parse();
            if p_mod.diagnostics.is_empty() {
                p_mod.program
            } else {
                return None;
            }
        }
    } else {
        return None;
    };

    let is_module = program.source_type.is_module();
    let mut rng = PolyRng::new_random();
    let mut used_names: HashSet<String> = HashSet::new();

    // Strip all original comments & sourceMappingURL directives
    program.comments.clear();

    // Run AST polymorphic passes
    let mut vault = StringVault::new(&mut rng, &mut used_names, strength, source);
    let builder = AstBuilder::from_program(&allocator, &program);
    let mut visitor = ObfuscateVisitor::new(builder, &mut vault, &mut rng, &mut used_names, strength);
    visitor.visit_program(&mut program);

    // Run semantic analysis & scope-safe polymorphic identifier mangling (`Standard` & `Aggressive`)
    let scoping = if strength != DynamicStrength::Light {
        let sem = SemanticBuilder::new().build(&program);
        let mut scoping = sem.semantic.into_scoping();

        // Collect all scopes poisoned by direct `eval()` or `with` (plus all their ancestor scopes!)
        let mut unsafe_scopes: HashSet<ScopeId> = HashSet::new();
        for scope_id in scoping.scope_descendants_from_root() {
            let flags = scoping.scope_flags(scope_id);
            if flags.intersects(ScopeFlags::DirectEval | ScopeFlags::With) {
                for anc in scoping.scope_ancestors(scope_id) {
                    unsafe_scopes.insert(anc);
                }
            }
        }

        let root_scope = scoping.root_scope_id();
        let mut protected_syms: HashSet<SymbolId> = HashSet::new();
        if is_module {
            // In ES Modules, only direct `export const/let/var/function/class` names must stay fixed;
            // `export { local }` and `import { imp }` automatically emit `as` aliases in Oxc Codegen!
            collect_export_declaration_symbols(&program, &mut protected_syms);
        }

        // Seed `used_names` with all unresolved globals & protected binding names to prevent shadowing!
        for name in scoping.root_unresolved_references().keys() {
            used_names.insert(name.as_str().to_string());
        }
        for sym_id in scoping.symbol_ids() {
            let sym_scope = scoping.symbol_scope_id(sym_id);
            let orig = scoping.symbol_name(sym_id);
            let is_protected = protected_syms.contains(&sym_id)
                || unsafe_scopes.contains(&sym_scope)
                || (!is_module && sym_scope == root_scope)
                || matches!(orig, "arguments" | "eval" | "this" | "super");
            if is_protected {
                protected_syms.insert(sym_id);
                used_names.insert(orig.to_string());
            }
        }

        let style = vault.style;
        let alloc_ref = &allocator;
        let all_syms: Vec<SymbolId> = scoping.symbol_ids().collect();
        for sym_id in all_syms {
            if protected_syms.contains(&sym_id) {
                continue;
            }
            let new_name = rng.gen_ident(&mut used_names, style);
            scoping.set_symbol_name(sym_id, Ident::from_str_in(&new_name, &alloc_ref));
        }

        Some(scoping)
    } else {
        None
    };

    // Emit minified, zero-comment JS code via Oxc Codegen
    let mut codegen_opts = CodegenOptions::minify();
    codegen_opts.comments = CommentOptions::disabled();
    let mut out = Codegen::new()
        .with_options(codegen_opts)
        .with_scoping(scoping)
        .build(&program)
        .code;

    // Append hoisted polymorphic runtime vault + decoder + wrappers.
    // Because they are top-level `FunctionDeclaration`s, ECMAScript hoists them before line 1
    // in BOTH Classic Scripts and ES Modules (preserving `"use strict";` and `import` positions!).
    let runtime_js = vault.emit_runtime(&mut rng, &mut used_names, anti_debug);
    if !runtime_js.is_empty() {
        if !out.is_empty() && !out.ends_with(';') && !out.ends_with('}') {
            out.push(';');
        }
        out.push_str(&runtime_js);
    }

    Some(out)
}

// ---------------------------------------------------------------------------
// 5. SSR-Hydration-Safe Dynamic HTML Protection (Inline AST + Entity Randomization)
// ---------------------------------------------------------------------------

/// Encode ASCII characters in plain HTML text or attribute values into randomized decimal/hex
/// HTML character entities (preserving any existing `&entity;` sequences untouched).
fn encode_html_entities_random(
    text: &str,
    rng: &mut PolyRng,
    encode_pct: u8,
    always_encode_alnum_edges: bool,
) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() * 3);
    let mut i = 0;
    let mut encoded_any_alnum = false;

    while i < bytes.len() {
        // Preserve existing HTML entities (`&amp;`, `&#123;`, `&#x1f;`) verbatim
        if bytes[i] == b'&'
            && let Some(semi_rel) = text[i + 1..].find(';')
            && (1..=12).contains(&semi_rel)
        {
            let ent = &text[i + 1..i + 1 + semi_rel];
            let valid_ent = if let Some(rest) = ent.strip_prefix('#') {
                if let Some(hx) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
                    !hx.is_empty() && hx.bytes().all(|b| b.is_ascii_hexdigit())
                } else {
                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                }
            } else {
                ent.bytes().all(|b| b.is_ascii_alphanumeric())
            };
            if valid_ent {
                out.push_str(&text[i..=i + 1 + semi_rel]);
                i += semi_rel + 2;
                continue;
            }
        }

        let ch = text[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        let should_encode = if ch.is_ascii_alphanumeric() || matches!(ch, '/' | ':' | '.' | '@' | '_' | '-') {
            rng.chance(encode_pct)
                || (always_encode_alnum_edges && !encoded_any_alnum && ch.is_ascii_alphanumeric())
        } else if !ch.is_ascii() {
            // Also randomly encode non-ASCII (e.g. CJK) text nodes as hex/decimal numeric entities!
            rng.chance(encode_pct)
        } else {
            false
        };

        if should_encode {
            let cp = ch as u32;
            encoded_any_alnum = true;
            match rng.next_usize(3) {
                0 => out.push_str(&format!("&#{cp};")),
                1 => out.push_str(&format!("&#x{cp:x};")),
                _ => out.push_str(&format!("&#X{cp:X};")),
            }
        } else {
            out.push(ch);
        }
        i += ch_len;
    }

    out
}

fn is_sensitive_html_attr(attr_lower: &str) -> bool {
    matches!(
        attr_lower,
        "href" | "action" | "placeholder" | "title" | "alt"
    ) || attr_lower.starts_with("on")
}

fn is_same_origin_src(src: &str) -> bool {
    let t = src.trim();
    if t.is_empty() {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    !(lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("//")
        || lower.starts_with("data:")
        || lower.starts_with("blob:"))
}

fn is_js_script_type(script_type: Option<&str>) -> (bool, bool) {
    // Returns `(is_js, is_module)`
    let Some(raw) = script_type else {
        return (true, false);
    };
    let t = raw.trim().to_ascii_lowercase();
    let mime = t.split(';').next().unwrap_or("").trim();
    if mime.is_empty() {
        return (true, false);
    }
    if mime == "module" {
        return (true, true);
    }
    let is_js = matches!(
        mime,
        "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
    );
    (is_js, false)
}

#[derive(Default)]
struct ScriptTagInfo {
    has_src: bool,
    src_val: Option<String>,
    script_type: Option<String>,
}

/// Rewrite an HTML opening tag `<tag ...>`:
/// - Extracts `<script>` metadata (`src`, `type`)
/// - Strips `integrity="..."` on same-origin `<script>` tags when `strip_sri` is true
/// - Randomly entity-encodes sensitive attribute values (`href`, `action`, `placeholder`, `on*`, etc.)
fn rewrite_open_tag(
    tag_slice: &str,
    tag_name_lower: &str,
    rng: &mut PolyRng,
    attr_encode_pct: u8,
    strip_sri: bool,
) -> (String, ScriptTagInfo) {
    let mut info = ScriptTagInfo::default();
    let bytes = tag_slice.as_bytes();
    let len = bytes.len();
    if len < 2 || bytes[0] != b'<' || bytes[len - 1] != b'>' {
        return (tag_slice.to_string(), info);
    }

    // Parse tag name boundary
    let mut pos = 1;
    while pos < len && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'>' && bytes[pos] != b'/' {
        pos += 1;
    }
    let tag_head = &tag_slice[..pos];
    let self_closing = len >= 2
        && bytes[len - 2] == b'/'
        && !matches!(tag_name_lower, "a" | "form");
    let end_limit = if self_closing { len - 2 } else { len - 1 };

    // First pass: parse attributes
    struct Attr<'a> {
        raw_ws: &'a str,
        name: &'a str,
        name_lower: String,
        value: Option<(Option<char>, &'a str)>,
    }
    let mut attrs: Vec<Attr<'_>> = Vec::new();
    while pos < end_limit {
        let ws_start = pos;
        while pos < end_limit && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let raw_ws = &tag_slice[ws_start..pos];
        if pos >= end_limit {
            break;
        }
        let name_start = pos;
        while pos < end_limit
            && !bytes[pos].is_ascii_whitespace()
            && bytes[pos] != b'='
            && bytes[pos] != b'>'
        {
            pos += 1;
        }
        let name = &tag_slice[name_start..pos];
        if name.is_empty() {
            break;
        }
        let name_lower = name.to_ascii_lowercase();

        // Skip whitespace before `=`
        let mut eq_pos = pos;
        while eq_pos < end_limit && bytes[eq_pos].is_ascii_whitespace() {
            eq_pos += 1;
        }
        let value = if eq_pos < end_limit && bytes[eq_pos] == b'=' {
            pos = eq_pos + 1;
            while pos < end_limit && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < end_limit && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                let quote = bytes[pos] as char;
                pos += 1;
                let v_start = pos;
                while pos < end_limit && bytes[pos] != quote as u8 {
                    pos += 1;
                }
                let val_str = &tag_slice[v_start..pos];
                if pos < end_limit && bytes[pos] == quote as u8 {
                    pos += 1;
                }
                Some((Some(quote), val_str))
            } else {
                let v_start = pos;
                while pos < end_limit && !bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                Some((None, &tag_slice[v_start..pos]))
            }
        } else {
            None
        };

        if tag_name_lower == "script" {
            if name_lower == "src" {
                info.has_src = true;
                if let Some((_, v)) = value {
                    info.src_val = Some(v.to_string());
                }
            } else if name_lower == "type"
                && let Some((_, v)) = value
            {
                info.script_type = Some(v.to_string());
            }
        }

        attrs.push(Attr {
            raw_ws,
            name,
            name_lower,
            value,
        });
    }

    let should_drop_integrity = strip_sri
        && tag_name_lower == "script"
        && info
            .src_val
            .as_deref()
            .map(is_same_origin_src)
            .unwrap_or(false);

    let mut out = String::with_capacity(tag_slice.len() + 32);
    out.push_str(tag_head);
    for attr in attrs {
        if should_drop_integrity && attr.name_lower == "integrity" {
            continue;
        }
        out.push_str(attr.raw_ws);
        out.push_str(attr.name);
        if let Some((quote, raw_val)) = attr.value {
            out.push('=');
            let encoded_val = if attr_encode_pct > 0
                && quote.is_some()
                && !raw_val.is_empty()
                && is_sensitive_html_attr(&attr.name_lower)
            {
                encode_html_entities_random(raw_val, rng, attr_encode_pct, true)
            } else {
                raw_val.to_string()
            };
            if let Some(q) = quote {
                out.push(q);
                out.push_str(&encoded_val);
                out.push(q);
            } else {
                out.push_str(&encoded_val);
            }
        }
    }
    if self_closing {
        out.push_str("/>");
    } else {
        out.push('>');
    }
    (out, info)
}

/// Find the end of an HTML tag starting at `start` (pointing to `<`), respecting quoted attributes.
fn find_tag_end(html: &str, start: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut i = start + 1;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Case-insensitive search for closing raw-text tag (e.g. `</script`).
fn find_closing_tag_ci(html: &str, from: usize, tag_name_lower: &str) -> Option<usize> {
    let bytes = html.as_bytes();
    let needle = format!("</{tag_name_lower}");
    let nbytes = needle.as_bytes();
    if bytes.len() < from + nbytes.len() {
        return None;
    }
    let mut i = from;
    while i + nbytes.len() <= bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i..i + nbytes.len()].eq_ignore_ascii_case(nbytes)
        {
            let after = i + nbytes.len();
            if after >= bytes.len()
                || matches!(bytes[after], b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
            {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

pub fn obfuscate_html(html: &str, cfg: &SiteDynamicConfig) -> Option<String> {
    if html.trim().is_empty() {
        return None;
    }

    let mut rng = PolyRng::new_random();
    let nonce = rng.gen_nonce_hex(8);
    let (text_pct, attr_pct) = match cfg.strength {
        DynamicStrength::Light => (55u8, 45u8),
        DynamicStrength::Standard => (78u8, 70u8),
        DynamicStrength::Aggressive => (92u8, 88u8),
    };

    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len * 2 + 256);
    let mut pos = 0usize;
    let mut injected_meta = false;
    let mut preserve_text_depth: usize = 0; // <pre>, <code>, <textarea>, <noscript>, <template>

    while pos < len {
        // Text segment up to next `<`
        if bytes[pos] != b'<' {
            let next_lt = html[pos..].find('<').map(|r| pos + r).unwrap_or(len);
            let text_seg = &html[pos..next_lt];
            if preserve_text_depth > 0 || text_seg.trim().is_empty() {
                out.push_str(text_seg);
            } else {
                out.push_str(&encode_html_entities_random(text_seg, &mut rng, text_pct, true));
            }
            pos = next_lt;
            continue;
        }

        // HTML comment `<!-- ... -->`: strip developer comments completely!
        if html[pos..].starts_with("<!--") {
            if let Some(end_rel) = html[pos + 4..].find("-->") {
                pos += 4 + end_rel + 3;
                continue;
            } else {
                break;
            }
        }

        // DOCTYPE / CDATA / PI (`<!...>` or `<?...>`)
        if html[pos..].starts_with("<!") || html[pos..].starts_with("<?") {
            if let Some(end) = find_tag_end(html, pos) {
                out.push_str(&html[pos..=end]);
                pos = end + 1;
                continue;
            } else {
                out.push_str(&html[pos..]);
                break;
            }
        }

        // Opening or closing tag `<...>`
        let Some(tag_end) = find_tag_end(html, pos) else {
            out.push_str(&html[pos..]);
            break;
        };
        let tag_slice = &html[pos..=tag_end];

        // Closing tag `</name>`
        if bytes.get(pos + 1) == Some(&b'/') {
            let name_start = pos + 2;
            let mut name_end = name_start;
            while name_end < tag_end
                && !bytes[name_end].is_ascii_whitespace()
                && bytes[name_end] != b'>'
            {
                name_end += 1;
            }
            let close_name = html[name_start..name_end].to_ascii_lowercase();
            if matches!(
                close_name.as_str(),
                "pre" | "code" | "textarea" | "noscript" | "template" | "svg"
            ) {
                preserve_text_depth = preserve_text_depth.saturating_sub(1);
            }
            if close_name == "head" && !injected_meta {
                out.push_str(&format!(r#"<meta name="nw-dyn" content="{nonce}">"#));
                if cfg.strength != DynamicStrength::Light {
                    out.push_str(&format!("<!--{}-->", rng.gen_nonce_hex(6)));
                }
                injected_meta = true;
            }
            out.push_str(tag_slice);
            pos = tag_end + 1;
            continue;
        }

        // Opening tag `<name ...>`
        let name_start = pos + 1;
        let mut name_end = name_start;
        while name_end < tag_end
            && !bytes[name_end].is_ascii_whitespace()
            && bytes[name_end] != b'/'
            && bytes[name_end] != b'>'
        {
            name_end += 1;
        }
        let tag_name_lower = html[name_start..name_end].to_ascii_lowercase();
        let self_closing = tag_end > pos + 1 && bytes[tag_end - 1] == b'/';

        // If document has `<body>` without an explicit `<head>`, inject `<meta>` before `<body>`
        // (HTML5 places it into the implicit `<head>` so `<body>` DOM / SSR hydration stays untouched).
        if tag_name_lower == "body" && !injected_meta {
            out.push_str(&format!(r#"<meta name="nw-dyn" content="{nonce}">"#));
            if cfg.strength != DynamicStrength::Light {
                out.push_str(&format!("<!--{}-->", rng.gen_nonce_hex(6)));
            }
            injected_meta = true;
        }

        let (rewritten_tag, script_info) =
            rewrite_open_tag(tag_slice, &tag_name_lower, &mut rng, attr_pct, cfg.protect_js);
        out.push_str(&rewritten_tag);
        pos = tag_end + 1;

        if tag_name_lower == "head" && !self_closing && !injected_meta {
            out.push_str(&format!(r#"<meta name="nw-dyn" content="{nonce}">"#));
            if cfg.strength != DynamicStrength::Light {
                out.push_str(&format!("<!--{}-->", rng.gen_nonce_hex(6)));
            }
            injected_meta = true;
        }

        // Raw-text `<script>...</script>`: obfuscate inline JS through full Oxc AST engine!
        if tag_name_lower == "script"
            && !self_closing
            && let Some(close_idx) = find_closing_tag_ci(html, pos, "script")
        {
            let raw_js = &html[pos..close_idx];
            if !script_info.has_src {
                let (is_js, is_mod) = is_js_script_type(script_info.script_type.as_deref());
                if is_js && !raw_js.trim().is_empty() {
                    if let Some(obf_js) =
                        obfuscate_js(raw_js, cfg.strength, cfg.anti_debug, is_mod)
                    {
                        // Prevent accidental `</script` inside inline script
                        let safe_js = obf_js
                            .replace("</script", "<\\/script")
                            .replace("</SCRIPT", "<\\/SCRIPT");
                        out.push_str(&safe_js);
                    } else {
                        out.push_str(raw_js);
                    }
                } else {
                    out.push_str(raw_js);
                }
            } else {
                out.push_str(raw_js);
            }
            pos = close_idx;
            continue;
        }

        // Raw-text `<style>...</style>`: pass CSS through untouched so layout/selectors stay exact
        if tag_name_lower == "style"
            && !self_closing
            && let Some(close_idx) = find_closing_tag_ci(html, pos, "style")
        {
            out.push_str(&html[pos..close_idx]);
            pos = close_idx;
            continue;
        }

        if !self_closing
            && matches!(
                tag_name_lower.as_str(),
                "pre" | "code" | "textarea" | "noscript" | "template" | "svg"
            )
        {
            preserve_text_depth += 1;
        }
    }

    // If the HTML snippet had no `<head>` tag at all, append a polymorphic nonce marker comment
    if !injected_meta {
        out.push_str(&format!(
            r#"<!--nw:{nonce}-->"#
        ));
    }

    Some(out)
}

// ---------------------------------------------------------------------------
// 6. Path Matching, Content-Type Dispatch & HTTP Compression Helpers
// ---------------------------------------------------------------------------

pub fn dynamic_path_matches(cfg: &SiteDynamicConfig, path: &str) -> bool {
    if !cfg.enabled {
        return false;
    }
    if cfg
        .exclude_paths
        .iter()
        .any(|ex| !ex.is_empty() && path.starts_with(ex))
    {
        return false;
    }
    if cfg.paths.is_empty() {
        return true;
    }
    cfg.paths.iter().any(|p| !p.is_empty() && path.starts_with(p))
}

pub fn content_type_is_dynamic_target(cfg: &SiteDynamicConfig, content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let l = ct.to_ascii_lowercase();
    (cfg.protect_html && l.contains("text/html"))
        || (cfg.protect_js && (l.contains("javascript") || l.contains("ecmascript")))
}

/// Apply AST-level polymorphic HTML/JS dynamic protection to an uncompressed UTF-8 response body.
pub fn apply_dynamic_protection(
    cfg: &SiteDynamicConfig,
    path: &str,
    content_type: Option<&str>,
    orig_body: &[u8],
) -> Option<Vec<u8>> {
    let max_bytes = cfg.effective_max_body_bytes();
    if !cfg.enabled || orig_body.is_empty() || orig_body.len() > max_bytes {
        return None;
    }
    if !dynamic_path_matches(cfg, path) {
        return None;
    }
    let ct = content_type?.to_ascii_lowercase();

    // Only transform valid UTF-8 bodies so non-UTF-8 legacy encodings (e.g. GBK) are never corrupted
    let text = std::str::from_utf8(orig_body).ok()?;

    if cfg.protect_html && ct.contains("text/html") {
        return obfuscate_html(text, cfg).map(String::into_bytes);
    }

    if cfg.protect_js && (ct.contains("javascript") || ct.contains("ecmascript")) {
        let force_module = path.to_ascii_lowercase().ends_with(".mjs");
        return obfuscate_js(text, cfg.strength, cfg.anti_debug, force_module)
            .map(String::into_bytes);
    }

    None
}

/// Safely decompress an upstream HTTP response body (`gzip`, `deflate`, `br`, `zstd`)
/// with a strict decompressed byte cap to defeat zip bombs.
pub fn decompress_response_body(
    content_encoding: &str,
    raw: &[u8],
    max_output_bytes: usize,
) -> Option<Vec<u8>> {
    let enc = content_encoding
        .split(',')
        .next()?
        .trim()
        .to_ascii_lowercase();
    match enc.as_str() {
        "" | "identity" => Some(raw.to_vec()),
        "gzip" | "x-gzip" => read_bounded_reader(MultiGzDecoder::new(raw), max_output_bytes),
        "deflate" => read_bounded_reader(ZlibDecoder::new(raw), max_output_bytes)
            .or_else(|| read_bounded_reader(DeflateDecoder::new(raw), max_output_bytes)),
        "br" => read_bounded_reader(BrotliDecoder::new(raw, 4096), max_output_bytes),
        "zstd" => {
            let dec = ZstdDecoder::new(raw).ok()?;
            read_bounded_reader(dec, max_output_bytes)
        }
        _ => None,
    }
}

fn read_bounded_reader<R: Read>(mut reader: R, cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        if out.len() + n > cap {
            return None;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Some(out)
}

/// Fast gzip re-compression when client advertised `Accept-Encoding: gzip`.
pub fn gzip_compress_fast(data: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(data.len() / 2), Compression::fast());
    encoder.write_all(data).ok()?;
    encoder.finish().ok()
}

/// Check if client `Accept-Encoding` accepts gzip.
pub fn client_accepts_gzip(accept_encoding: Option<&str>) -> bool {
    let Some(ae) = accept_encoding else {
        return false;
    };
    for part in ae.split(',') {
        let mut iter = part.split(';');
        let coding = iter.next().unwrap_or("").trim().to_ascii_lowercase();
        if coding == "gzip" || coding == "x-gzip" {
            // Check q=0 rejection
            let rejected = iter.any(|p| {
                let pt = p.trim().to_ascii_lowercase();
                pt == "q=0" || pt == "q=0.0" || pt == "q=0.00" || pt == "q=0.000"
            });
            if !rejected {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 7. Comprehensive Unit + Real Node/V8 Semantic Equivalence Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn run_node_script(js: &str) -> Option<String> {
        let out = Command::new("node").arg("-e").arg(js).output().ok()?;
        assert!(
            out.status.success(),
            "Node execution failed!\nSTDERR: {}\nCODE:\n{}",
            String::from_utf8_lossy(&out.stderr),
            js
        );
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    }

    fn run_node_module(js: &str) -> Option<String> {
        let out = Command::new("node")
            .arg("--input-type=module")
            .arg("-e")
            .arg(js)
            .output()
            .ok()?;
        assert!(
            out.status.success(),
            "Node ESM execution failed!\nSTDERR: {}\nCODE:\n{}",
            String::from_utf8_lossy(&out.stderr),
            js
        );
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    }

    #[test]
    fn test_custom_b64_and_rc4_roundtrip() {
        let mut rng = PolyRng::new_random();
        let mut ab = *STD_B64_CHARS;
        rng.shuffle(&mut ab);
        let key = b"masterkey1234567ek99";
        for sample in [
            "",
            "a",
            "ab",
            "abc",
            "hello world",
            "你好，NanoWAF 动态混淆 🚀🔥!",
            "document.querySelectorAll('button')",
        ] {
            let enc = rc4_drop_crypt(sample.as_bytes(), key, 37);
            let b64 = custom_b64_encode(&enc, &ab);
            let dec_b64 = custom_b64_decode(&b64, &ab);
            let dec = rc4_drop_crypt(&dec_b64, key, 37);
            assert_eq!(std::str::from_utf8(&dec).unwrap(), sample);
        }
    }

    #[test]
    fn test_js_polymorphic_obfuscation_zero_eval_and_node_v8_equivalence() {
        // Test SafeLine's own demo script + complex modern JS features (Unicode, emoji,
        // closures, classes, optional chaining, destructuring, template literals, ToString,
        // strict mode, try/catch, async, tagged templates, __proto__, top-level let/const!)
        let complex_js = r#"
"use strict";
const SECRET_API = "/api/v2/admin/billing";
let counter = 0;

function init() {
  var name = "Mozilla 中文 🚀";
  function displayName() {
    return "Hello: " + name;
  }
  return displayName();
}

function computeTotal(items) {
  let sum = 0;
  const multiplier = 2;
  for (let i = 0; i < items.length; i++) {
    const it = items[i];
    sum += (it?.price ?? 0) * multiplier;
  }
  const label = `Total=${sum} for ${items.length} items`;
  return { sum, label, active: true, failed: false };
}

class Greeter {
  #secret = "private-field-ok";
  constructor(prefix) {
    this.prefix = prefix;
  }
  greet(user) {
    return `${this.prefix} ${user} (${this.#secret})`;
  }
}

// Custom ToString vs valueOf inside untagged template literal!
const trickyObj = { valueOf() { return 999; }, toString() { return "CUSTOM_TOSTRING"; } };
const tplCheck = `val=${trickyObj}`;

// Tagged template must keep raw strings intact!
function tag(strings, ...vals) {
  return strings.raw[0] + "|" + vals[0];
}
const taggedOut = tag`raw\nline${42}`;

// __proto__ object literal semantics preserved!
const base = { inherited: 77 };
const child = { __proto__: base, own: 11 };

// Object shorthand + destructuring!
function destructureTest(input) {
  const { alpha, beta = 5 } = input;
  const result = { alpha, beta };
  return result.alpha + result.beta;
}

const g = new Greeter("Hi");
const deepChain = { a: { b: { c: () => "CHAIN_OK" } } };
const nullChain = null;
const out = {
  init: init(),
  total: computeTotal([{ price: 10 }, { price: 15 }, {}]),
  greet: g.greet("Alice"),
  tplCheck,
  taggedOut,
  proto: child.inherited + child.own,
  destr: destructureTest({ alpha: 12 }),
  chainOk: deepChain?.a?.b?.c?.(),
  chainNull: nullChain?.a?.b?.c ?? "FALLBACK",
  api: SECRET_API,
  counter: ++counter,
};
console.log(JSON.stringify(out));
"#;

        let expected = run_node_script(complex_js).expect("node must be installed");

        for strength in [
            DynamicStrength::Light,
            DynamicStrength::Standard,
            DynamicStrength::Aggressive,
        ] {
            let obf1 = obfuscate_js(complex_js, strength, false, false)
                .expect("obfuscate_js must succeed");
            let obf2 = obfuscate_js(complex_js, strength, false, false)
                .expect("obfuscate_js must succeed 2nd time");

            // Polymorphic per request!
            assert_ne!(obf1, obf2, "Must produce polymorphic output per request ({strength:?})");
            // Zero eval / zero new Function (strict CSP compliant!)
            assert!(!obf1.contains("eval("), "Must NOT use eval(): {obf1}");
            assert!(!obf1.contains("atob("), "Must NOT use standard atob(): {obf1}");
            // Plaintext secrets, strings, and API property names must be hidden!
            assert!(!obf1.contains("/api/v2/admin/billing"), "API path leaked in {strength:?}");
            assert!(!obf1.contains("Mozilla"), "String literal leaked in {strength:?}");
            assert!(!obf1.contains("stringify"), "Property name leaked in {strength:?}");
            // Comments stripped!
            assert!(!obf1.contains("Tagged template"), "Comment leaked in {strength:?}");

            // Real Node V8 runtime execution MUST match 100% identically!
            let actual1 = run_node_script(&obf1).unwrap();
            let actual2 = run_node_script(&obf2).unwrap();
            assert_eq!(actual1, expected, "Runtime mismatch for {strength:?} run 1");
            assert_eq!(actual2, expected, "Runtime mismatch for {strength:?} run 2");
        }
    }

    #[test]
    fn test_js_es_module_obfuscation_and_node_v8_execution() {
        // Minified ESM + named exports + export list + default export + import.meta!
        let esm_js = r#"
import{join}from"node:path";
const hiddenSecret = "ESM_TOP_SECRET_KEY_99";
function internalHelper(a, b) {
  const joined = join(a, b);
  return `${joined}::${hiddenSecret}`;
}
export function publicApi(x) {
  const localVal = x * 3 + 1;
  return { val: localVal, path: internalHelper("foo", "bar"), hasMeta: Boolean(import.meta.url) };
}
const exportedLater = 42;
export { exportedLater };
export default function () { return "default-ok"; }
console.log(JSON.stringify({ api: publicApi(7), later: exportedLater }));
"#;
        let expected = run_node_module(esm_js).expect("node ESM must work");

        for strength in [DynamicStrength::Standard, DynamicStrength::Aggressive] {
            let obf = obfuscate_js(esm_js, strength, false, true)
                .expect("ESM obfuscation must succeed");
            assert!(!obf.contains("ESM_TOP_SECRET_KEY_99"));
            assert!(obf.contains("export function publicApi"));
            assert!(obf.contains("exportedLater"));
            let actual = run_node_module(&obf).unwrap();
            assert_eq!(actual, expected, "ESM runtime mismatch for {strength:?}");
        }
    }

    #[test]
    fn test_js_direct_eval_scope_safety() {
        // If a function uses direct eval(), its local variables MUST NOT be renamed!
        let js = r#"
function dynamicEvalScope() {
  const localSecretVar = 12345;
  return eval("localSecretVar + 1");
}
console.log(dynamicEvalScope());
"#;
        let expected = run_node_script(js).unwrap();
        let obf = obfuscate_js(js, DynamicStrength::Aggressive, false, false).unwrap();
        let actual = run_node_script(&obf).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_html_dynamic_obfuscation_inline_ast_entities_and_sri() {
        let html = r#"<!doctype html>
<html>
<head>
  <title>Secret Portal</title>
  <!-- secret developer comment: internal v1.2 -->
  <script src="/assets/app.js" integrity="sha384-abc123" crossorigin="anonymous"></script>
  <script src="https://cdn.example.com/lib.js" integrity="sha384-keepme"></script>
</head>
<body>
  <h1>Secret Product Page</h1>
  <form action="/admin/login" method="POST">
    <input name="user" placeholder="Enter admin email">
    <button onclick="displayAlert('clicked')">Click me!</button>
  </form>
  <script>
    function displayAlert(msg) {
      var greeting = "Hello World!";
      console.log(greeting + " " + msg);
    }
  </script>
  <script type="application/json" id="state">{"untouched":true}</script>
</body>
</html>"#;

        let cfg = SiteDynamicConfig {
            enabled: true,
            protect_html: true,
            protect_js: true,
            strength: DynamicStrength::Standard,
            anti_debug: false,
            paths: Vec::new(),
            exclude_paths: Vec::new(),
            max_body_bytes: 2 * 1024 * 1024,
            ..Default::default()
        };

        let out1 = obfuscate_html(html, &cfg).unwrap();
        let out2 = obfuscate_html(html, &cfg).unwrap();

        assert_ne!(out1, out2, "HTML dynamic output must be polymorphic per request");
        assert!(out1.contains(r#"<meta name="nw-dyn" content=""#));
        // Zero document.write!
        assert!(!out1.contains("document.write"));
        // Plaintext headings, comments, inline JS strings, and action URLs hidden!
        assert!(!out1.contains("Secret Product Page"));
        assert!(!out1.contains("secret developer comment"));
        assert!(!out1.contains("/admin/login"));
        assert!(!out1.contains("Hello World!"));
        // Same-origin SRI stripped, third-party CDN SRI preserved!
        assert!(!out1.contains("sha384-abc123"));
        assert!(out1.contains("sha384-keepme"));
        // JSON data script untouched!
        assert!(out1.contains(r#"{"untouched":true}"#));
        // Classic global `function displayAlert` preserved so onclick works!
        assert!(out1.contains("function displayAlert"));
    }

    #[test]
    fn test_gzip_roundtrip_and_accept_encoding() {
        assert!(client_accepts_gzip(Some("gzip, deflate, br")));
        assert!(!client_accepts_gzip(Some("br, zstd")));
        assert!(!client_accepts_gzip(Some("gzip;q=0, br")));

        let sample = b"function hello(){ return 'world'; }";
        let gz = gzip_compress_fast(sample).unwrap();
        let back = decompress_response_body("gzip", &gz, 1024).unwrap();
        assert_eq!(back, sample);
    }

    #[test]
    fn test_super_and_anti_debug_self_defense() {
        let js = r#"
class Base {
  greet(n) { return "Base:" + n; }
}
class Sub extends Base {
  greet(n) {
    const pre = super.greet(n);
    return pre + ":Sub";
  }
}
console.log(new Sub().greet("Nano"));
"#;
        let expected = run_node_script(js).unwrap();
        let obf = obfuscate_js(js, DynamicStrength::Aggressive, true, false).unwrap();
        assert!(!obf.contains("eval("));
        assert!(obf.contains("debugger"));
        // Normal minified execution succeeds identically!
        assert_eq!(run_node_script(&obf).unwrap(), expected);

        // Simulate an attacker beautifying (inserting newlines into the guard function):
        // The anti-beautify guard must scramble the vault so decrypted output diverges!
        let beautified = obf.replace("function(){return 1;}", "function() {\n  return 1;\n}");
        assert_ne!(beautified, obf, "guard pattern must exist");
        let out_after_beautify = Command::new("node").arg("-e").arg(&beautified).output().unwrap();
        let stdout_after = String::from_utf8_lossy(&out_after_beautify.stdout);
        assert_ne!(
            stdout_after, expected,
            "Anti-beautify guard must disrupt beautified execution"
        );
    }

    #[test]
    fn test_real_vite_react_production_bundles_obfuscation_and_v8_syntax() {
        // Test against our own real Vite/React production ES Module chunks in web/dist/assets/!
        let assets_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("web/dist/assets");
        if !assets_dir.exists() {
            return;
        }
        let mut checked = 0usize;
        for entry in std::fs::read_dir(&assets_dir).unwrap().flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("js") {
                continue;
            }
            let raw = std::fs::read_to_string(&path).unwrap();
            // Pick representative bundles from small (~2KB) up to large (~283KB)
            if raw.len() > 350 * 1024 {
                continue;
            }
            let t0 = std::time::Instant::now();
            let obf = obfuscate_js(&raw, DynamicStrength::Standard, false, true)
                .unwrap_or_else(|| panic!("Failed to obfuscate real Vite bundle {:?}", path.file_name()));
            let elapsed_ms = t0.elapsed().as_millis();

            // Verify 100% valid ES Module syntax in real Node v26 / V8!
            let tmp = std::env::temp_dir().join(format!(
                "nanowaf_obf_check_{}_{}.mjs",
                std::process::id(),
                checked
            ));
            std::fs::write(&tmp, &obf).unwrap();
            let check = Command::new("node").arg("--check").arg(&tmp).output().unwrap();
            let _ = std::fs::remove_file(&tmp);
            assert!(
                check.status.success(),
                "V8 syntax check failed on {:?} ({} bytes -> {} bytes, {}ms):\n{}",
                path.file_name(),
                raw.len(),
                obf.len(),
                elapsed_ms,
                String::from_utf8_lossy(&check.stderr)
            );
            checked += 1;
            if checked >= 6 {
                break;
            }
        }
        assert!(checked >= 3, "Expected to verify at least 3 real Vite JS bundles");
    }
}
