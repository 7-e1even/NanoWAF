//! Hardcore Polymorphic AST-Level Dynamic JS & HTML Protection Engine (Pure Rust + Oxc).
//!
//! Engineered to dramatically surpass SafeLine Chaos (`safeline-chaos`) and mainstream JS obfuscators:
//! - **In-process pure-Rust Oxc ES2024 AST compiler** (few-ms latency, zero Node.js sidecar)
//! - **100% zero `eval()` / zero `new Function()`** — fully compatible with strict CSP (`'unsafe-eval'` not required)
//! - **Full ES2024 & ES Module (`import`/`export`, `import.meta`, `#private`, `async`/`await`, `BigInt`) support**
//! - **Per-request CSPRNG polymorphic multi-stage hardening**:
//!   1. **Dual-Stage Polymorphic String Vault 2.0**:
//!      - Per-request shuffled URL-safe 64-char Base64 alphabet (zero `atob`)
//!      - Per-request randomly selected rolling stream-feedback cipher (CBC-XOR / Position-Affine /
//!        Bit-Rotate Plaintext-Feedback / ARX Chaining) stacked over RC4-dropN (32..96 drop)
//!      - **Integer-keyed call sites** (32-bit per-entry keys encoded as runtime-seeded MBA — ZERO
//!        plaintext key strings at call sites!)
//!      - **Multi-shard string splitting**: splits long strings (`>= 10` chars) across 2–3 separate
//!        encrypted vault slots concatenated at runtime
//!      - **Runtime-derived numeric seeds (`_0xSeed`)**: 4 encrypted rotation sentinels derive a
//!        runtime seed array used to mask numbers, vault indices, opaque predicates, and CFF state IDs
//!        — defeating static constant folding completely!
//!      - **Self-obfuscated Runtime**: the vault/decoder/wrappers runtime itself passes through an
//!        Oxc AST obfuscation pass (hidden method names via XOR bootstrap table, MBA constants,
//!        local identifier mangling, opaque predicates & CFF) so no clean RC4/Base64 signatures exist!
//!   2. **Cryptographic Anti-Beautify & Anti-DevTools Key Binding (`anti_debug`)**:
//!      - Computes FNV-1a 32-bit hash of a polymorphic minified probe function's `.toString()` and
//!        mixes it directly into the RC4 master key — **no `if` branch to patch out**; beautifying
//!        or tampering silently corrupts every string, runtime seed, and CFF state transition!
//!      - Plus CSP-safe DevTools timing & console-getter traps (zero `eval`/`Function`).
//!   3. **Per-Function Polymorphic Proxy Dispatchers & Variable-Dependent Bitwise MBA**:
//!      - Injects per-function local proxy objects (`_0xp`) with encrypted keys that virtualize
//!        binary operators, standalone function calls, and local string-vault delegates
//!      - Bitwise operators (`^`, `&`, `|`) emit **variable-dependent MBA** identities valid for
//!        both `Number` and `BigInt` (`(a|b)&~(a&b)`, `~(~a|~b)`, `~(~a&~b)`), defeating constant folding!
//!   4. **Dynamic Branching State-Machine Control-Flow Flattening (`Aggressive` / `Extreme`)**:
//!      - Replaces static `"0|1|2"` order arrays with 29-bit randomized state IDs, **runtime-seeded
//!        switch discriminants & dynamic `case` labels**, stateful XOR/additive transitions,
//!        **flattened `if/else` branches**, and opaque-guarded decoy CFG cycles!
//!   5. **Dual-Mode Dynamic HTML Protection**:
//!      - **`HtmlProtectMode::Entity` (SSR & CSP safe)**: randomized decimal/hex HTML entities,
//!        shuffled tag attribute order, HTML5 tag-case polymorphism (outside `<svg>`), stripped
//!        comments, same-origin SRI stripping, and full AST obfuscation of all inline `<script>`s.
//!      - **`HtmlProtectMode::Shell` (Hardcore Full-Page Encrypted Vault Shell)**:
//!        pre-obfuscates inline `<script>`s, encrypts the entire HTML document with the dual-stage
//!        cipher, scatters shuffled ciphertext shards + fake decoy shards across randomized `<meta>` /
//!        `<template>` / `<script type="application/octet-stream">` nodes, and compiles the
//!        anti-hook (`Document.prototype.write.call`) + environment-key-bound bootloader through the
//!        full Extreme Oxc AST obfuscator — zero original HTML in wire response and zero WAF branding!
//! - **Transparent HTTP response decompression & gzip re-compression** (`gzip`, `deflate`, `br`, `zstd`).

use crate::config::{DynamicStrength, HtmlProtectMode, SiteDynamicConfig};
use brotli_decompressor::Decompressor as BrotliDecoder;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use flate2::write::GzEncoder;
use flate2::Compression;
use oxc_allocator::{Allocator, ArenaBox, ArenaVec, TakeIn};
use oxc_ast::ast::*;
use oxc_ast::builder::AstBuilder;
use oxc_ast_visit::{walk_mut, VisitMut};
use oxc_codegen::{Codegen, CodegenOptions, CommentOptions};
use oxc_parser::Parser;
use oxc_semantic::{ScopeFlags, ScopeId, SemanticBuilder};
use oxc_span::{SourceType, SPAN};
use oxc_str::{Ident, JSStr, Str};
use oxc_syntax::operator::{
    AssignmentOperator, BinaryOperator, UnaryOperator,
};
use oxc_syntax::symbol::SymbolId;
use ruzstd::decoding::StreamingDecoder as ZstdDecoder;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_VAULT_ENTRIES: usize = 6144;
/// URL-safe Base64 character set: safe inside JS string literals AND HTML attributes/raw tags!
const URLSAFE_B64_CHARS: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const KEY_CHARSET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&()*+,-.:;<=>?@[]^_{|}~";

static POLY_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// 1. Per-Request CSPRNG-Seeded Polymorphic PRNG (Xoshiro256**) & FNV-1a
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
    fn next_state_id(&mut self, used: &mut HashSet<u32>) -> u32 {
        loop {
            let id = 0x0010_0000 + ((self.next_u64() as u32) & 0x1fef_ffff);
            if used.insert(id) {
                return id;
            }
        }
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

    fn gen_alpha_key(&mut self, len: usize) -> String {
        const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut s = String::with_capacity(len);
        s.push(ALNUM[self.next_usize(52)] as char);
        for _ in 1..len {
            s.push(ALNUM[self.next_usize(ALNUM.len())] as char);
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
                    name.push_str("_0x");
                    let n = 4 + self.next_usize(3);
                    for _ in 0..n {
                        name.push(HEX[self.next_usize(16)] as char);
                    }
                }
                1 => {
                    name.push_str("_$");
                    let n = 4 + self.next_usize(3);
                    for _ in 0..n {
                        name.push(B36[self.next_usize(36)] as char);
                    }
                }
                _ => {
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

/// Bit-exact 32-bit FNV-1a hash (matches JS shift-add multiply by 0x01000193).
fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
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
// 2. Dual-Stage Polymorphic Cipher (Custom Base64 + Rolling Feedback + RC4-dropN)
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
    let kl = key.len().max(1);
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

#[derive(Clone)]
struct DualCipherParams {
    alphabet: [u8; 64],
    master_key: String,
    drop_n: usize,
    stream_mode: u8,
    iv: u8,
    salt: u8,
    mul: u8,
    rot: u8,
    rot_mask: u8,
}

impl DualCipherParams {
    fn new_random(rng: &mut PolyRng) -> Self {
        let mut alphabet = *URLSAFE_B64_CHARS;
        rng.shuffle(&mut alphabet);
        let master_key = rng.gen_key_str(18);
        let drop_n = 32 + rng.next_usize(64);
        let stream_mode = (rng.next_u64() % 4) as u8;
        let iv = 1 + (rng.next_u64() % 254) as u8;
        let salt = 1 + (rng.next_u64() % 254) as u8;
        let mul = ((1 + (rng.next_u64() % 63) as u8) << 1) | 1; // odd 3..127
        let rot = 1 + (rng.next_u64() % 7) as u8; // 1..=7
        let rot_mask = 1 + (rng.next_u64() % 254) as u8;
        Self {
            alphabet,
            master_key,
            drop_n,
            stream_mode,
            iv,
            salt,
            mul,
            rot,
            rot_mask,
        }
    }

    fn apply_stream_forward(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        match self.stream_mode {
            0 => {
                // CBC-XOR feedback chaining
                let mut prev = self.iv;
                for &b in data {
                    let c = b ^ prev ^ self.salt;
                    out.push(c);
                    prev = c;
                }
            }
            1 => {
                // Position-dependent affine + XOR
                for (i, &b) in data.iter().enumerate() {
                    let offs = (i.wrapping_mul(self.mul as usize).wrapping_add(self.salt as usize) & 255) as u8;
                    let c = b.wrapping_add(offs) ^ self.iv;
                    out.push(c);
                }
            }
            2 => {
                // Bit-rotation + plaintext-stream feedback
                let mut prev = self.iv;
                for &b in data {
                    let c = (b ^ prev).rotate_left(self.rot as u32);
                    out.push(c);
                    prev = b;
                }
            }
            _ => {
                // Nonlinear ARX chaining
                let mut prev = self.iv;
                for &b in data {
                    let c = (b ^ self.salt).wrapping_add(prev);
                    out.push(c);
                    prev = c ^ self.rot_mask;
                }
            }
        }
        out
    }

    fn apply_stream_inverse(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        match self.stream_mode {
            0 => {
                let mut prev = self.iv;
                for &c in data {
                    let b = c ^ prev ^ self.salt;
                    out.push(b);
                    prev = c;
                }
            }
            1 => {
                for (i, &c) in data.iter().enumerate() {
                    let offs = (i.wrapping_mul(self.mul as usize).wrapping_add(self.salt as usize) & 255) as u8;
                    let b = (c ^ self.iv).wrapping_sub(offs);
                    out.push(b);
                }
            }
            2 => {
                let mut prev = self.iv;
                for &c in data {
                    let b = c.rotate_right(self.rot as u32) ^ prev;
                    out.push(b);
                    prev = b;
                }
            }
            _ => {
                let mut prev = self.iv;
                for &c in data {
                    let b = c.wrapping_sub(prev) ^ self.salt;
                    out.push(b);
                    prev = c ^ self.rot_mask;
                }
            }
        }
        out
    }

    fn encrypt_bytes(&self, plain: &[u8], full_key: &[u8]) -> String {
        let rc4 = rc4_drop_crypt(plain, full_key, self.drop_n);
        let chained = self.apply_stream_forward(&rc4);
        custom_b64_encode(&chained, &self.alphabet)
    }

    fn decrypt_str(&self, encoded: &str, full_key: &[u8]) -> Vec<u8> {
        let raw = custom_b64_decode(encoded, &self.alphabet);
        let unchained = self.apply_stream_inverse(&raw);
        rc4_drop_crypt(&unchained, full_key, self.drop_n)
    }

    /// Emit the JS inverse stream transform on byte array `arr_var` in-place (returns `arr_var`).
    fn emit_js_stream_inverse(&self, arr_var: &str, len_key: &str) -> String {
        match self.stream_mode {
            0 => format!(
                "for(var _p={iv},_q=0;_q<{arr}[{lk}];_q++){{var _c={arr}[_q];{arr}[_q]=_c^_p^{salt};_p=_c;}}",
                iv = self.iv,
                salt = self.salt,
                arr = arr_var,
                lk = len_key,
            ),
            1 => format!(
                "for(var _q=0;_q<{arr}[{lk}];_q++){{{arr}[_q]=((({arr}[_q]^{iv})-((_q*{mul}+{salt})&255))&255);}}",
                iv = self.iv,
                mul = self.mul,
                salt = self.salt,
                arr = arr_var,
                lk = len_key,
            ),
            2 => format!(
                "for(var _p={iv},_q=0;_q<{arr}[{lk}];_q++){{var _c={arr}[_q];var _b=(((_c>>>{rot})|((_c<<{r8})&255))&255)^_p;{arr}[_q]=_b;_p=_b;}}",
                iv = self.iv,
                rot = self.rot,
                r8 = 8 - self.rot,
                arr = arr_var,
                lk = len_key,
            ),
            _ => format!(
                "for(var _p={iv},_q=0;_q<{arr}[{lk}];_q++){{var _c={arr}[_q];{arr}[_q]=((_c-_p)&255)^{salt};_p=_c^{rm};}}",
                iv = self.iv,
                salt = self.salt,
                rm = self.rot_mask,
                arr = arr_var,
                lk = len_key,
            ),
        }
    }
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
    target: String,
    swap_args: bool,
    delta: i32,
    negate_idx: bool,
    key_xor: u32,
    parent_idx: Option<usize>,
}

struct VaultEntry {
    plaintext: String,
    /// 30-bit integer key (eliminates plaintext 4-char key strings at every call site!)
    entry_key: u32,
}

struct StringVault {
    cipher: DualCipherParams,
    base_offset: i32,
    vault_fn: String,
    init_fn: String,
    seed_fn: String,
    decoder_fn: String,
    wrappers: Vec<DecoderWrapper>,
    entries: Vec<VaultEntry>,
    dedup: HashMap<String, usize>,
    decoy_interleave: bool,
    style: u8,
    strength: DynamicStrength,
    /// 4 pre-chosen rotation sentinel values & multipliers -> known runtime seeds during AST walk!
    sentinel_nums: [i64; 4],
    seed_muls: [u32; 4],
    seeds: [u32; 4],
    seeds_used: bool,
    /// Cryptographic anti-beautify probe function source + FNV-1a 32-bit hash (mixed into key!)
    probe_fn: Option<String>,
    probe_src: Option<String>,
    probe_hash: Option<u32>,
}

impl StringVault {
    fn new(
        rng: &mut PolyRng,
        used: &mut HashSet<String>,
        strength: DynamicStrength,
        anti_debug: bool,
        source: &str,
    ) -> Self {
        let cipher = DualCipherParams::new_random(rng);
        let style = (rng.next_u64() % 3) as u8;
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
        let init_fn = gen_unique_global(rng, used);
        let seed_fn = gen_unique_global(rng, used);
        let decoder_fn = gen_unique_global(rng, used);

        let (probe_fn, probe_src, probe_hash) = if anti_debug {
            let pfn = gen_unique_global(rng, used);
            let pa = 1000 + (rng.next_u64() % 89000);
            let pb = 1000 + (rng.next_u64() % 89000);
            let psrc = format!("function {pfn}(){{return {pa}^{pb};}}");
            let ph = fnv1a_32(psrc.as_bytes());
            (Some(pfn), Some(psrc), Some(ph))
        } else {
            (None, None, None)
        };

        // Pre-choose 4 rotation sentinel numbers & seed multipliers so the AST visitor knows
        // `_0xSeed(0..3)` values during AST rewriting!
        let mut sentinel_nums = [0i64; 4];
        let mut seed_muls = [0u32; 4];
        for k in 0..4 {
            sentinel_nums[k] = 107 + (rng.next_u64() % 870) as i64;
            seed_muls[k] = 0x1_0001 + ((rng.next_u64() as u32) & 0x6_ffff);
        }
        let mut seeds = [0u32; 4];
        for k in 0..4 {
            let n0 = sentinel_nums[k] as u32;
            let n1 = sentinel_nums[(k + 1) % 4] as u32;
            seeds[k] = (n0.wrapping_mul(seed_muls[k]).wrapping_add(n1)) & 0x1fff_ffff;
        }

        let wrapper_count = match strength {
            DynamicStrength::Light => 2,
            DynamicStrength::Standard => 3,
            DynamicStrength::Aggressive => 4,
            DynamicStrength::Extreme => 6,
        };
        let mut wrappers: Vec<DecoderWrapper> = Vec::with_capacity(wrapper_count);
        for idx in 0..wrapper_count {
            let name = gen_unique_global(rng, used);
            let parent_idx = match strength {
                DynamicStrength::Aggressive if idx >= 2 => Some(idx - 2),
                DynamicStrength::Extreme if idx >= 2 => Some(idx - 2),
                _ => None,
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
                negate_idx: rng.chance(40),
                key_xor: ((rng.next_u64() as u32) & 0x1fff_ffff) | 0x1010,
                parent_idx,
            });
        }

        Self {
            cipher,
            base_offset,
            vault_fn,
            init_fn,
            seed_fn,
            decoder_fn,
            wrappers,
            entries: Vec::new(),
            dedup: HashMap::new(),
            decoy_interleave: strength != DynamicStrength::Light,
            style,
            strength,
            sentinel_nums,
            seed_muls,
            seeds,
            seeds_used: false,
            probe_fn,
            probe_src,
            probe_hash,
        }
    }

    fn build_full_key(&self, entry_key: u32) -> Vec<u8> {
        let mut full = Vec::with_capacity(self.cipher.master_key.len() + 8);
        full.extend_from_slice(self.cipher.master_key.as_bytes());
        full.extend_from_slice(&entry_key.to_le_bytes());
        if let Some(ph) = self.probe_hash {
            full.extend_from_slice(&ph.to_le_bytes());
        }
        full
    }

    fn intern(&mut self, text: &str, rng: &mut PolyRng) -> Option<(usize, u32)> {
        if let Some(&slot) = self.dedup.get(text) {
            return Some((slot, self.entries[slot].entry_key));
        }
        if self.entries.len() >= MAX_VAULT_ENTRIES {
            return None;
        }
        // Scatter random decoy entries between real entries so slot positions are unpredictable
        let decoy_pct = match self.strength {
            DynamicStrength::Light => 0,
            DynamicStrength::Standard => 18,
            DynamicStrength::Aggressive => 25,
            DynamicStrength::Extreme => 32,
        };
        if self.decoy_interleave
            && self.entries.len() + 8 < MAX_VAULT_ENTRIES
            && rng.chance(decoy_pct)
        {
            let decoy_len = 4 + rng.next_usize(10);
            let decoy_text = format!("{}{}", rng.gen_nonce_hex(3), rng.gen_key_str(decoy_len));
            let decoy_key = 0x0100_0001 + ((rng.next_u64() as u32) & 0x1eff_fffe);
            self.entries.push(VaultEntry {
                plaintext: decoy_text,
                entry_key: decoy_key,
            });
        }

        let slot = self.entries.len();
        let entry_key = 0x0100_0001 + ((rng.next_u64() as u32) & 0x1eff_fffe);
        self.entries.push(VaultEntry {
            plaintext: text.to_string(),
            entry_key,
        });
        self.dedup.insert(text.to_string(), slot);
        Some((slot, entry_key))
    }

    /// Compute `(caller_idx_arg, caller_key_arg)` for wrapper `w_idx` so unwinding the wrapper
    /// chain passes `(slot + base_offset, entry_key)` to `decoder_fn`.
    fn caller_args_for_wrapper(&self, w_idx: usize, slot: usize, entry_key: u32) -> (i32, u32) {
        let mut needed_idx = (slot as i32) + self.base_offset;
        let mut needed_key = entry_key;
        let mut chain = Vec::new();
        let mut cur = Some(w_idx);
        while let Some(ci) = cur {
            chain.push(ci);
            cur = self.wrappers[ci].parent_idx;
        }
        chain.reverse();
        for ci in chain {
            let w = &self.wrappers[ci];
            needed_idx = if w.negate_idx {
                w.delta - needed_idx
            } else {
                needed_idx + w.delta
            };
            needed_key ^= w.key_xor;
        }
        (needed_idx, needed_key)
    }

    fn encrypt_entry(&self, plaintext: &str, entry_key: u32) -> String {
        let fk = self.build_full_key(entry_key);
        self.cipher.encrypt_bytes(plaintext.as_bytes(), &fk)
    }

    fn eval_sentinel_checksum(
        &self,
        probe: &[String],
        sentinels: &[(usize, i64, u32)],
        coeffs: [i64; 4],
    ) -> Option<i64> {
        let mut vals = [0i64; 4];
        for (idx, (slot, _, ek)) in sentinels.iter().enumerate() {
            let enc = probe.get(*slot)?;
            let fk = self.build_full_key(*ek);
            let plain = self.cipher.decrypt_str(enc, &fk);
            vals[idx] = js_parse_int_10(&plain)?;
        }
        Some(
            vals[0] * coeffs[0]
                + vals[1] * coeffs[1]
                - vals[2] * coeffs[2]
                + vals[3] * coeffs[3],
        )
    }

    /// Emit the hoisted, **self-obfuscated** polymorphic runtime (vault array, dual-stage decoder,
    /// checksummed rotation + runtime seed array `_0xSeed`, cryptographic anti-beautify key binding,
    /// anti-DevTools guards, and multi-hop wrapper dispatchers).
    fn emit_runtime(
        &mut self,
        rng: &mut PolyRng,
        used: &mut HashSet<String>,
        anti_debug: bool,
    ) -> String {
        if self.entries.is_empty() && !self.seeds_used {
            return String::new();
        }

        // Push 4 encrypted numeric sentinels whose decrypted values derive `_0xSeed(0..3)`!
        let mut sentinels: Vec<(usize, i64, u32)> = Vec::with_capacity(4);
        for k in 0..4 {
            let num = self.sentinel_nums[k];
            let ek = 0x0100_0001 + ((rng.next_u64() as u32) & 0x1eff_fffe);
            let slot = self.entries.len();
            self.entries.push(VaultEntry {
                plaintext: num.to_string(),
                entry_key: ek,
            });
            sentinels.push((slot, num, ek));
        }

        let mut encoded: Vec<String> = self
            .entries
            .iter()
            .map(|e| self.encrypt_entry(&e.plaintext, e.entry_key))
            .collect();

        let len = encoded.len();
        let coeffs = [
            2 + (rng.next_u64() % 11) as i64,
            3 + (rng.next_u64() % 13) as i64,
            1 + (rng.next_u64() % 9) as i64,
            2 + (rng.next_u64() % 7) as i64,
        ];
        let target: i64 = sentinels[0].1 * coeffs[0]
            + sentinels[1].1 * coeffs[1]
            - sentinels[2].1 * coeffs[2]
            + sentinels[3].1 * coeffs[3];

        let mut chosen_rot = 0usize;
        if len >= 5 {
            for _attempt in 0..20 {
                let candidate_rot = 1 + rng.next_usize(len - 1);
                let mut probe = encoded.clone();
                probe.rotate_right(candidate_rot);
                let mut unique = true;
                for _step in 0..candidate_rot {
                    if self.eval_sentinel_checksum(&probe, &sentinels, coeffs) == Some(target) {
                        unique = false;
                        break;
                    }
                    let first = probe.remove(0);
                    probe.push(first);
                }
                if unique && self.eval_sentinel_checksum(&probe, &sentinels, coeffs) == Some(target)
                {
                    chosen_rot = candidate_rot;
                    break;
                }
            }
        }
        if chosen_rot > 0 {
            encoded.rotate_right(chosen_rot);
        }

        // Per-request bootstrap XOR key for hiding ALL built-in property names inside runtime!
        let boot_xor = 17 + (rng.next_u64() % 190) as u8;
        let enc_prop = |name: &str| -> String {
            let nums: Vec<String> = name
                .bytes()
                .map(|b| (b ^ boot_xor).to_string())
                .collect();
            format!("_bt([{}])", nums.join(","))
        };

        let p_len = enc_prop("length");
        let p_idx_of = enc_prop("indexOf");
        let p_char_at = enc_prop("charAt");
        let p_char_code = enc_prop("charCodeAt");
        let p_push = enc_prop("push");
        let p_shift = enc_prop("shift");
        let p_to_str = enc_prop("toString");
        let p_rev = enc_prop("reverse");
        let p_split = enc_prop("split");

        // Per-request non-alphabet delimiter (URL-safe Base64 never contains any of these!)
        const DELIMS: &[u8] = b"~|!:$#.";
        let delim_byte = DELIMS[rng.next_usize(DELIMS.len())];
        let delim_char = delim_byte as char;
        let p_delim = format!("_bt([{}])", delim_byte ^ boot_xor);

        // Pack all encrypted vault entries into 2–4 concatenated chunks (ZERO giant ArrayExpression
        // of strings in the AST — defeats webcrack/synchrony string-array detectors AND shrinks size!)
        let packed = encoded.join(&delim_char.to_string());
        let chunk_cnt = if packed.len() < 96 {
            2usize
        } else {
            (3 + rng.next_usize(3)).min(packed.len() / 24).max(2)
        };
        let chunk_len = packed.len().div_ceil(chunk_cnt);
        let mut packed_chunks: Vec<&str> = Vec::with_capacity(chunk_cnt);
        let mut poff = 0;
        while poff < packed.len() {
            let pend = (poff + chunk_len).min(packed.len());
            packed_chunks.push(&packed[poff..pend]);
            poff = pend;
        }

        let alphabet_str = std::str::from_utf8(&self.cipher.alphabet).unwrap();
        let stream_inv_js = self.cipher.emit_js_stream_inverse("o", "mL");

        let mut rt = String::with_capacity(packed.len() + 3400);

        // 1. Hoisted self-redefining packed vault function (returns unpacked array on demand)
        rt.push_str("function ");
        rt.push_str(&self.vault_fn);
        rt.push_str("(sp,dl){var arr=(");
        for (i, chunk) in packed_chunks.iter().enumerate() {
            if i > 0 {
                rt.push('+');
            }
            rt.push('"');
            rt.push_str(chunk);
            rt.push('"');
        }
        rt.push_str(")[sp](dl);");
        rt.push_str(&self.vault_fn);
        rt.push_str("=function(){return arr;};return ");
        rt.push_str(&self.vault_fn);
        rt.push_str("();}");

        // 2. Hoisted initializer: decodes hidden runtime method names, computes FNV-1a integrity
        //    hash of probe function (if anti_debug), rotates vault until 4-sentinel checksum matches,
        //    derives runtime numeric seeds `_S = [s0, s1, s2, s3]`, and redefines BOTH `seed_fn`
        //    and `decoder_fn` to O(1) fast paths!
        rt.push_str("function ");
        rt.push_str(&self.init_fn);
        rt.push_str("(){");
        rt.push_str("function _bt(a){for(var r=\"\",i=0;i<a.length;i++)r+=String.fromCharCode(a[i]^");
        rt.push_str(&boot_xor.to_string());
        rt.push_str(");return r;}");
        rt.push_str("var mL=");
        rt.push_str(&p_len);
        rt.push_str(",mI=");
        rt.push_str(&p_idx_of);
        rt.push_str(",mC=");
        rt.push_str(&p_char_at);
        rt.push_str(",mK=");
        rt.push_str(&p_char_code);
        rt.push_str(",mP=");
        rt.push_str(&p_push);
        rt.push_str(",mH=");
        rt.push_str(&p_shift);
        rt.push_str(",mT=");
        rt.push_str(&p_to_str);
        rt.push_str(",mR=");
        rt.push_str(&p_rev);
        rt.push_str(",mS=");
        rt.push_str(&p_split);
        rt.push_str(",mD=");
        rt.push_str(&p_delim);
        rt.push(';');

        // Master key bytes (XOR-masked array so master key doesn't sit as one plain string!)
        let mk_mask = 23 + (rng.next_u64() % 200) as u8;
        let mk_bytes: Vec<String> = self
            .cipher
            .master_key
            .bytes()
            .map(|b| (b ^ mk_mask).to_string())
            .collect();
        rt.push_str("var arr=");
        rt.push_str(&self.vault_fn);
        rt.push_str("(mS,mD),cache=[],ab=\"");
        rt.push_str(alphabet_str);
        rt.push_str("\",mk=[");
        rt.push_str(&mk_bytes.join(","));
        rt.push_str("],mb=[];for(var mi=0;mi<mk[mL];mi++)mb[mP](mk[mi]^");
        rt.push_str(&mk_mask.to_string());
        rt.push_str(");");

        // Cryptographic Anti-Beautify integrity key derivation (zero `if` branch to remove!)
        if let Some(ref pfn) = self.probe_fn {
            rt.push_str("var ph=2166136261,ps=");
            rt.push_str(pfn);
            rt.push_str("[mT]();for(var pi=0;pi<ps[mL];pi++){ph^=ps[mK](pi);ph=(ph+(ph<<1)+(ph<<4)+(ph<<7)+(ph<<8)+(ph<<24))>>>0;}");
        }

        // Custom URL-safe Base64 + inverse rolling stream feedback decoder
        rt.push_str("function b64(s){var o=[],b=0,t=0,i=0,v;for(;i<s[mL];i++){v=ab[mI](s[mC](i));if(v<0)continue;b=(b<<6)|v;t+=6;if(t>=8){t-=8;o[mP]((b>>t)&255);}}");
        rt.push_str(&stream_inv_js);
        rt.push_str("return o;}");

        // RC4-dropN + pure-JS UTF-8 decoder (accepts 30-bit integer entry key `ek`!)
        rt.push_str("function rc4(d,ek){var kb=[];for(var ki=0;ki<mb[mL];ki++)kb[mP](mb[ki]);kb[mP](ek&255,(ek>>>8)&255,(ek>>>16)&255,(ek>>>24)&255);");
        if self.probe_fn.is_some() {
            rt.push_str("kb[mP](ph&255,(ph>>>8)&255,(ph>>>16)&255,(ph>>>24)&255);");
        }
        rt.push_str("var l=kb[mL],s=[],j=0,i=0,t,u=[],n=0,p=0,c,r=\"\";for(;i<256;i++)s[i]=i;for(i=0;i<256;i++){j=(j+s[i]+kb[i%l])&255;t=s[i];s[i]=s[j];s[j]=t;}i=0;j=0;for(var q=0;q<");
        rt.push_str(&self.cipher.drop_n.to_string());
        rt.push_str(";q++){i=(i+1)&255;j=(j+s[i])&255;t=s[i];s[i]=s[j];s[j]=t;}for(;n<d[mL];n++){i=(i+1)&255;j=(j+s[i])&255;t=s[i];s[i]=s[j];s[j]=t;u[mP](d[n]^s[(s[i]+s[j])&255]);}while(p<u[mL]){c=u[p++];if(c<128)r+=String.fromCharCode(c);else if((c&224)===192&&p<u[mL])r+=String.fromCharCode(((c&31)<<6)|(u[p++]&63));else if((c&240)===224&&p+1<u[mL])r+=String.fromCharCode(((c&15)<<12)|((u[p++]&63)<<6)|(u[p++]&63));else if((c&248)===240&&p+2<u[mL]){var w=(((c&7)<<18)|((u[p++]&63)<<12)|((u[p++]&63)<<6)|(u[p++]&63))-65536;r+=String.fromCharCode(55296|(w>>10),56320|(w&1023));}}return r;}");

        // Vault raw accessor + 4-sentinel checksummed rotation + runtime seed derivation
        rt.push_str("function raw(x,y){return rc4(b64(arr[x]),y);}");
        rt.push_str("var sv0=0,sv1=0,sv2=0,sv3=0;");
        if chosen_rot > 0 {
            rt.push_str("for(var rn=arr[mL];rn-->0;){");
        }
        rt.push_str(&format!(
            "sv0=parseInt(raw({s0},{k0}),10);sv1=parseInt(raw({s1},{k1}),10);sv2=parseInt(raw({s2},{k2}),10);sv3=parseInt(raw({s3},{k3}),10);",
            s0 = sentinels[0].0,
            k0 = sentinels[0].2,
            s1 = sentinels[1].0,
            k1 = sentinels[1].2,
            s2 = sentinels[2].0,
            k2 = sentinels[2].2,
            s3 = sentinels[3].0,
            k3 = sentinels[3].2,
        ));
        if chosen_rot > 0 {
            rt.push_str(&format!(
                "if((sv0*{c0}+sv1*{c1}-sv2*{c2}+sv3*{c3})==={tgt})break;arr[mP](arr[mH]());}}",
                c0 = coeffs[0],
                c1 = coeffs[1],
                c2 = coeffs[2],
                c3 = coeffs[3],
                tgt = target,
            ));
        }

        // Compute runtime numeric seeds `_S = [s0, s1, s2, s3]` directly from decrypted sentinels!
        rt.push_str(&format!(
            "var sd=[((sv0*{m0}+sv1)&536870911),((sv1*{m1}+sv2)&536870911),((sv2*{m2}+sv3)&536870911),((sv3*{m3}+sv0)&536870911)];",
            m0 = self.seed_muls[0],
            m1 = self.seed_muls[1],
            m2 = self.seed_muls[2],
            m3 = self.seed_muls[3],
        ));

        // Optional CSP-safe browser anti-DevTools traps (zero `eval`/`Function`, silently corrupts seeds & cache!)
        if anti_debug {
            let interval_ms = 2500 + rng.next_usize(2500);
            rt.push_str("if(typeof window!==\"undefined\"&&typeof setInterval===\"function\"){");
            // Trap 1: DevTools debugger timing drift poisons `sd` & `cache` & reverses `arr`
            rt.push_str(&format!(
                "setInterval(function(){{var t=Date.now();debugger;if(Date.now()-t>120){{cache[mL]=0;arr[mR]();sd[0]^=7331;}}}},{interval_ms});"
            ));
            // Trap 2: Console inspection getter trap (triggers when DevTools console logs/inspects)
            rt.push_str("try{var tr={};Object.defineProperty(tr,\"id\",{get:function(){cache[mL]=0;sd[1]^=9187;return 0;}});if(typeof console!==\"undefined\"&&typeof console.debug===\"function\"){console.debug(tr);}}catch(_e){}");
            rt.push('}');
        }

        // Redefine `seed_fn`, `decoder_fn`, and `init_fn` to O(1) fast paths
        rt.push_str(&self.seed_fn);
        rt.push_str("=function(i){return sd[i];};");
        rt.push_str(&self.decoder_fn);
        rt.push_str("=function(a,b){a=a-");
        rt.push_str(&self.base_offset.to_string());
        rt.push_str(";var hit=cache[a];if(hit!==void 0)return hit;var out=raw(a,b);cache[a]=out;return out;};");
        rt.push_str(&self.init_fn);
        rt.push_str("=function(){};}");

        // 3. Hoisted lazy-bootstrapping `seed_fn` & `decoder_fn`
        rt.push_str("function ");
        rt.push_str(&self.seed_fn);
        rt.push_str("(i){");
        rt.push_str(&self.init_fn);
        rt.push_str("();return ");
        rt.push_str(&self.seed_fn);
        rt.push_str("(i);}");

        rt.push_str("function ");
        rt.push_str(&self.decoder_fn);
        rt.push_str("(a,b){");
        rt.push_str(&self.init_fn);
        rt.push_str("();return ");
        rt.push_str(&self.decoder_fn);
        rt.push_str("(a,b);}");

        // 4. Hoisted polymorphic argument-shuffling & key-masking wrapper dispatchers
        for w in &self.wrappers {
            rt.push_str("function ");
            rt.push_str(&w.name);
            rt.push_str("(a,b){return ");
            rt.push_str(&w.target);
            rt.push('(');
            let (idx_param, key_param) = if w.swap_args { ("b", "a") } else { ("a", "b") };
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
            let key_expr = format!("({}^{})", key_param, w.key_xor);
            if target_swapped {
                rt.push_str(&key_expr);
                rt.push(',');
                rt.push_str(&idx_expr);
            } else {
                rt.push_str(&idx_expr);
                rt.push(',');
                rt.push_str(&key_expr);
            }
            rt.push_str(");}");
        }

        // 5. Run the Runtime JS ITSELF through an Oxc AST self-obfuscation pass!
        let mut final_rt = obfuscate_runtime_js(&rt, rng, used, self.style, self.strength)
            .unwrap_or(rt);

        // 6. Append the exact verbatim anti-beautify probe function AFTER runtime codegen so its
        //    `.toString()` matches `fnv1a_32(probe_src)` bit-for-bit!
        if let Some(ref psrc) = self.probe_src {
            if !final_rt.ends_with(';') && !final_rt.ends_with('}') {
                final_rt.push(';');
            }
            final_rt.push_str(psrc);
        }

        final_rt
    }
}

/// Dedicated Oxc AST self-obfuscation pass for the Vault Runtime itself:
/// - Polymorphic constant MBA for all numbers (255, 256, drop_n, offsets, XOR keys, sentinels)
/// - Obfuscated booleans + opaque MBA predicates + dead-code chaff inside runtime functions
/// - Semantic scope-safe renaming of ALL internal runtime variables & parameters to uniform confused names
struct RuntimeObfVisitor<'a, 'b> {
    builder: AstBuilder<'a>,
    rng: &'b mut PolyRng,
    strength: DynamicStrength,
}

impl<'a, 'b> RuntimeObfVisitor<'a, 'b> {
    fn alloc_str(&self, s: &str) -> Str<'a> {
        Str::from_str_in(s, &self.builder)
    }

    fn make_hex(&self, v: u32) -> Expression<'a> {
        let raw = format!("0x{v:x}");
        Expression::new_numeric_literal(SPAN, v as f64, Some(self.alloc_str(&raw)), &self.builder)
    }

    fn make_const_mba(&mut self, n: u32) -> Expression<'a> {
        match self.rng.next_usize(4) {
            0 => {
                let mask = ((self.rng.next_u64() as u32) & 0x0fff_ffff) | 0x101;
                Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        self.make_hex(n ^ mask),
                        BinaryOperator::BitwiseXOR,
                        self.make_hex(mask),
                        &self.builder,
                    ),
                    &self.builder,
                )
            }
            1 => {
                let delta = ((self.rng.next_u64() as u32) & 0xfff) + 19;
                if n >= delta {
                    let base = n - delta;
                    let mask = ((self.rng.next_u64() as u32) & 0x07ff_ffff) | 0x81;
                    let lhs = Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            self.make_hex(base ^ mask),
                            BinaryOperator::BitwiseXOR,
                            self.make_hex(mask),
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
                            self.make_hex(delta),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                } else {
                    let base = n + delta;
                    let mask = ((self.rng.next_u64() as u32) & 0x07ff_ffff) | 0x81;
                    let lhs = Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            self.make_hex(base ^ mask),
                            BinaryOperator::BitwiseXOR,
                            self.make_hex(mask),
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
                            self.make_hex(delta),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                }
            }
            2 => {
                // ((x | y) + (x & y)) - z == n
                let x = ((self.rng.next_u64() as u32) & 0x3fff) + 13;
                let y = ((self.rng.next_u64() as u32) & 0x3fff) + 29;
                let sum = x + y;
                let mba = Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        Expression::new_parenthesized_expression(
                            SPAN,
                            Expression::new_binary_expression(
                                SPAN,
                                self.make_hex(x),
                                BinaryOperator::BitwiseOR,
                                self.make_hex(y),
                                &self.builder,
                            ),
                            &self.builder,
                        ),
                        BinaryOperator::Addition,
                        Expression::new_parenthesized_expression(
                            SPAN,
                            Expression::new_binary_expression(
                                SPAN,
                                self.make_hex(x),
                                BinaryOperator::BitwiseAnd,
                                self.make_hex(y),
                                &self.builder,
                            ),
                            &self.builder,
                        ),
                        &self.builder,
                    ),
                    &self.builder,
                );
                if sum >= n {
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            mba,
                            BinaryOperator::Subtraction,
                            self.make_hex(sum - n),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                } else {
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            mba,
                            BinaryOperator::Addition,
                            self.make_hex(n - sum),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                }
            }
            _ => {
                let a = ((self.rng.next_u64() as u32) & 0x07ff_ffff) | 0x41;
                let b = (a << 1) ^ n;
                let sh = Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        self.make_hex(a),
                        BinaryOperator::ShiftLeft,
                        self.make_hex(1),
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
                        self.make_hex(b),
                        &self.builder,
                    ),
                    &self.builder,
                )
            }
        }
    }

    fn make_opaque_tautology(&mut self) -> Expression<'a> {
        let x = ((self.rng.next_u64() as u32) & 0x1fff) + 17;
        let y = ((self.rng.next_u64() as u32) & 0x1fff) + 31;
        let lhs = Expression::new_binary_expression(
            SPAN,
            Expression::new_parenthesized_expression(
                SPAN,
                Expression::new_binary_expression(
                    SPAN,
                    self.make_hex(x),
                    BinaryOperator::BitwiseOR,
                    self.make_hex(y),
                    &self.builder,
                ),
                &self.builder,
            ),
            BinaryOperator::Addition,
            Expression::new_parenthesized_expression(
                SPAN,
                Expression::new_binary_expression(
                    SPAN,
                    self.make_hex(x),
                    BinaryOperator::BitwiseAnd,
                    self.make_hex(y),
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
            self.make_hex(x + y),
            &self.builder,
        )
    }
}

impl<'a, 'b> VisitMut<'a> for RuntimeObfVisitor<'a, 'b> {
    fn visit_expression(&mut self, it: &mut Expression<'a>) {
        walk_mut::walk_expression(self, it);
        if let Expression::NumericLiteral(num) = it {
            let v = num.value;
            if v.is_finite() && v >= 0.0 && v <= 0x3fff_ffff as f64 && v.fract() == 0.0 {
                let pct = match self.strength {
                    DynamicStrength::Light => 35,
                    DynamicStrength::Standard => 70,
                    DynamicStrength::Aggressive => 90,
                    DynamicStrength::Extreme => 100,
                };
                if self.rng.chance(pct) {
                    *it = self.make_const_mba(v as u32);
                }
            }
        }
    }

    fn visit_function_body(&mut self, it: &mut FunctionBody<'a>) {
        walk_mut::walk_function_body(self, it);
        if matches!(
            self.strength,
            DynamicStrength::Aggressive | DynamicStrength::Extreme
        ) && it.statements.len() >= 2
        {
            let taken = it.statements.take_in(&self.builder);
            let wrap_pct = if self.strength == DynamicStrength::Extreme { 40 } else { 25 };
            for stmt in taken {
                if matches!(
                    stmt,
                    Statement::ReturnStatement(_) | Statement::ExpressionStatement(_)
                ) && self.rng.chance(wrap_pct)
                {
                    let cond = self.make_opaque_tautology();
                    let a = ((self.rng.next_u64() as u32) & 0x3fff) + 7;
                    let b = ((self.rng.next_u64() as u32) & 0x3fff) + 19;
                    let decoy = Statement::new_expression_statement(
                        SPAN,
                        Expression::new_unary_expression(
                            SPAN,
                            UnaryOperator::Void,
                            Expression::new_binary_expression(
                                SPAN,
                                self.make_hex(a),
                                BinaryOperator::BitwiseXOR,
                                self.make_hex(b),
                                &self.builder,
                            ),
                            &self.builder,
                        ),
                        &self.builder,
                    );
                    let mut tb = ArenaVec::with_capacity_in(1, &self.builder);
                    tb.push(stmt);
                    let mut eb = ArenaVec::with_capacity_in(1, &self.builder);
                    eb.push(decoy);
                    it.statements.push(Statement::new_if_statement(
                        SPAN,
                        cond,
                        Statement::new_block_statement(SPAN, tb, &self.builder),
                        Some(Statement::new_block_statement(SPAN, eb, &self.builder)),
                        &self.builder,
                    ));
                } else {
                    it.statements.push(stmt);
                }
            }
        }
    }
}

fn obfuscate_runtime_js(
    runtime_src: &str,
    rng: &mut PolyRng,
    used_names: &mut HashSet<String>,
    style: u8,
    strength: DynamicStrength,
) -> Option<String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, runtime_src, SourceType::script()).parse();
    if !parsed.diagnostics.is_empty() {
        return None;
    }
    let mut program = parsed.program;
    program.comments.clear();

    let builder = AstBuilder::from_program(&allocator, &program);
    let mut vis = RuntimeObfVisitor {
        builder,
        rng,
        strength,
    };
    vis.visit_program(&mut program);

    // Semantically rename ALL internal runtime variables/params/inner fns while preserving
    // top-level hoisted function names (which the obfuscated program calls!)
    let sem = SemanticBuilder::new().build(&program);
    let mut scoping = sem.semantic.into_scoping();
    let root_scope = scoping.root_scope_id();
    for name in scoping.root_unresolved_references().keys() {
        used_names.insert(name.as_str().to_string());
    }
    let all_syms: Vec<SymbolId> = scoping.symbol_ids().collect();
    let alloc_ref = &allocator;
    for sym_id in all_syms {
        if scoping.symbol_scope_id(sym_id) == root_scope {
            used_names.insert(scoping.symbol_name(sym_id).to_string());
            continue;
        }
        let orig = scoping.symbol_name(sym_id);
        if matches!(orig, "arguments" | "eval" | "this" | "super") {
            continue;
        }
        let new_name = rng.gen_ident(used_names, style);
        scoping.set_symbol_name(sym_id, Ident::from_str_in(&new_name, &alloc_ref));
    }

    let mut opts = CodegenOptions::minify();
    opts.comments = CommentOptions::disabled();
    Some(
        Codegen::new()
            .with_options(opts)
            .with_scoping(Some(scoping))
            .build(&program)
            .code,
    )
}

// ---------------------------------------------------------------------------
// 3. Per-Function Local Proxy Dispatchers + Oxc AST Polymorphic Visitor
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ProxySlotKind {
    BinOp(BinaryOperator),
    Call(u8), // arity 0..=3
    VaultForward { wrapper_idx: usize, idx_mask: i32, key_mask: u32 },
}

struct LocalProxyScope {
    var_name: String,
    slots: Vec<(String, ProxySlotKind)>,
    binop_keys: HashMap<BinaryOperator, String>,
    call_keys: HashMap<u8, String>,
    vault_fwd: Option<(String, usize, i32, u32)>,
}

impl LocalProxyScope {
    fn new(var_name: String) -> Self {
        Self {
            var_name,
            slots: Vec::new(),
            binop_keys: HashMap::new(),
            call_keys: HashMap::new(),
            vault_fwd: None,
        }
    }
}

struct ObfuscateVisitor<'a, 'b> {
    builder: AstBuilder<'a>,
    vault: &'b mut StringVault,
    rng: &'b mut PolyRng,
    used_names: &'b mut HashSet<String>,
    strength: DynamicStrength,
    mba_budget: usize,
    cff_budget: usize,
    opaque_budget: usize,
    proxy_budget: usize,
    /// Stack of active per-function local proxy scopes (`None` sentinel inside params/static blocks)
    proxy_stack: Vec<Option<LocalProxyScope>>,
    /// Guard flag to avoid recursively proxying inside freshly generated proxy helper bodies
    suppress_proxy: bool,
}

impl<'a, 'b> ObfuscateVisitor<'a, 'b> {
    fn new(
        builder: AstBuilder<'a>,
        vault: &'b mut StringVault,
        rng: &'b mut PolyRng,
        used_names: &'b mut HashSet<String>,
        strength: DynamicStrength,
    ) -> Self {
        let (mba_budget, cff_budget, opaque_budget, proxy_budget) = match strength {
            DynamicStrength::Light => (1200, 0, 0, 0),
            DynamicStrength::Standard => (3500, 0, 140, 180),
            DynamicStrength::Aggressive => (6000, 180, 300, 500),
            DynamicStrength::Extreme => (12000, 450, 600, 1200),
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
            proxy_budget,
            proxy_stack: Vec::new(),
            suppress_proxy: false,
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

    /// Emit `_0xSeed(k)` — resolves at runtime from the 4 decrypted rotation sentinels.
    fn make_seed_call(&mut self, slot: usize) -> Expression<'a> {
        self.vault.seeds_used = true;
        let callee = Expression::new_identifier(
            SPAN,
            self.alloc_ident(&self.vault.seed_fn.clone()),
            &self.builder,
        );
        let mut args = ArenaVec::with_capacity_in(1, &self.builder);
        args.push(Argument::from(self.make_hex_num(slot as u32)));
        Expression::new_call_expression(SPAN, callee, None, args, false, &self.builder)
    }

    /// Runtime-seeded Mixed Boolean-Arithmetic (MBA) for any non-negative `n <= 0x3fff_ffff`.
    /// Because `_0xSeed(k)` is derived at runtime from the RC4-decrypted vault rotation sentinels,
    /// static AST constant folding CANNOT simplify this expression!
    fn make_seeded_mba_u32(&mut self, n: u32) -> Expression<'a> {
        if self.mba_budget == 0 {
            return self.make_hex_num(n);
        }
        self.mba_budget -= 1;

        let use_seed = match self.strength {
            DynamicStrength::Light => self.rng.chance(30),
            DynamicStrength::Standard => self.rng.chance(70),
            DynamicStrength::Aggressive => self.rng.chance(88),
            DynamicStrength::Extreme => true,
        };

        if use_seed {
            let k = self.rng.next_usize(4);
            let sv = self.vault.seeds[k];
            let seed_expr = self.make_seed_call(k);
            match self.rng.next_usize(4) {
                0 => {
                    // (_0xSeed(k) ^ (sv ^ n)) == n
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            seed_expr,
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(sv ^ n),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                }
                1 => {
                    // ((_0xSeed(k) ^ mask) ^ (sv ^ mask ^ n)) == n
                    let mask = ((self.rng.next_u64() as u32) & 0x1fff_ffff) | 0x105;
                    let lhs = Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            seed_expr,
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
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(sv ^ mask ^ n),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                }
                2 => {
                    // (_0xSeed(k) + (n - sv)) or (_0xSeed(k) - (sv - n)) == n
                    if n >= sv {
                        Expression::new_parenthesized_expression(
                            SPAN,
                            Expression::new_binary_expression(
                                SPAN,
                                seed_expr,
                                BinaryOperator::Addition,
                                self.make_hex_num(n - sv),
                                &self.builder,
                            ),
                            &self.builder,
                        )
                    } else {
                        Expression::new_parenthesized_expression(
                            SPAN,
                            Expression::new_binary_expression(
                                SPAN,
                                seed_expr,
                                BinaryOperator::Subtraction,
                                self.make_hex_num(sv - n),
                                &self.builder,
                            ),
                            &self.builder,
                        )
                    }
                }
                _ => {
                    // Two-seed XOR: ((_0xSeed(k) ^ _0xSeed(k2)) ^ (sv ^ sv2 ^ n)) == n
                    let k2 = (k + 1 + self.rng.next_usize(3)) % 4;
                    let sv2 = self.vault.seeds[k2];
                    let seed2_expr = self.make_seed_call(k2);
                    let pair = Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            seed_expr,
                            BinaryOperator::BitwiseXOR,
                            seed2_expr,
                            &self.builder,
                        ),
                        &self.builder,
                    );
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            pair,
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(sv ^ sv2 ^ n),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                }
            }
        } else {
            self.make_const_mba_nonneg(n)
        }
    }

    fn make_mba_int(&mut self, n: i32) -> Expression<'a> {
        if self.mba_budget == 0 {
            return self.make_signed_int(n);
        }
        if n < 0 {
            let inner = self.make_seeded_mba_u32(n.unsigned_abs());
            return Expression::new_unary_expression(
                SPAN,
                UnaryOperator::UnaryNegation,
                inner,
                &self.builder,
            );
        }
        self.make_seeded_mba_u32(n as u32)
    }

    fn make_const_mba_nonneg(&mut self, n: u32) -> Expression<'a> {
        match self.rng.next_usize(4) {
            0 => {
                let mask = ((self.rng.next_u64() as u32) & 0x3fff_ffff) | 0x100;
                Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        self.make_hex_num(n ^ mask),
                        BinaryOperator::BitwiseXOR,
                        self.make_hex_num(mask),
                        &self.builder,
                    ),
                    &self.builder,
                )
            }
            1 => {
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
                let x = ((self.rng.next_u64() as u32) & 0x7fff) + 19;
                let y = ((self.rng.next_u64() as u32) & 0x7fff) + 31;
                let sum = x + y;
                let mba_sum = Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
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
                    ),
                    &self.builder,
                );
                if sum >= n {
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            mba_sum,
                            BinaryOperator::Subtraction,
                            self.make_hex_num(sum - n),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                } else {
                    Expression::new_parenthesized_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            mba_sum,
                            BinaryOperator::Addition,
                            self.make_hex_num(n - sum),
                            &self.builder,
                        ),
                        &self.builder,
                    )
                }
            }
            _ => {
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
        }
    }

    /// Emit a single integer-keyed Vault lookup (optionally routed through the current function's
    /// local proxy delegate `_0xp[vault(fwd_key)](idx ^ m1, key ^ m2)`!).
    fn make_vault_call_raw(&mut self, text: &str, allow_local_proxy: bool) -> Option<Expression<'a>> {
        let (slot, entry_key) = self.vault.intern(text, self.rng)?;

        // Route part of lookups through the current function's local proxy forwarder!
        let fwd_pct = match self.strength {
            DynamicStrength::Light => 0,
            DynamicStrength::Standard => 30,
            DynamicStrength::Aggressive => 45,
            DynamicStrength::Extreme => 60,
        };
        if allow_local_proxy
            && !self.suppress_proxy
            && fwd_pct > 0
            && self.rng.chance(fwd_pct)
            && let Some(Some(scope)) = self.proxy_stack.last_mut()
            && scope.slots.len() < 16
        {
            let proxy_var = scope.var_name.clone();
            let (fwd_key, w_idx, idx_mask, key_mask) = if let Some(existing) = &scope.vault_fwd {
                existing.clone()
            } else {
                let fk = self.rng.gen_alpha_key(5);
                let wi = self.rng.next_usize(self.vault.wrappers.len());
                let im = self.rng.range_i32(0x101, 0x3fff);
                let km = ((self.rng.next_u64() as u32) & 0x1fff_ffff) | 0x2020;
                scope.slots.push((
                    fk.clone(),
                    ProxySlotKind::VaultForward {
                        wrapper_idx: wi,
                        idx_mask: im,
                        key_mask: km,
                    },
                ));
                scope.vault_fwd = Some((fk.clone(), wi, im, km));
                (fk, wi, im, km)
            };

            let (caller_num, caller_key) = self.vault.caller_args_for_wrapper(w_idx, slot, entry_key);
            let masked_idx = caller_num ^ idx_mask;
            let masked_key = caller_key ^ key_mask;
            let key_prop_expr = self.make_vault_call_raw(&fwd_key, false)?;
            let idx_expr = self.make_mba_int(masked_idx);
            let key_expr = self.make_seeded_mba_u32(masked_key);
            let callee = Expression::new_computed_member_expression(
                SPAN,
                Expression::new_identifier(SPAN, self.alloc_ident(&proxy_var), &self.builder),
                key_prop_expr,
                false,
                &self.builder,
            );
            let mut args = ArenaVec::with_capacity_in(2, &self.builder);
            args.push(Argument::from(idx_expr));
            args.push(Argument::from(key_expr));
            return Some(Expression::new_call_expression(
                SPAN,
                callee,
                None,
                args,
                false,
                &self.builder,
            ));
        }

        let w_idx = self.rng.next_usize(self.vault.wrappers.len());
        let (caller_num, caller_key) = self.vault.caller_args_for_wrapper(w_idx, slot, entry_key);
        let w_name = self.vault.wrappers[w_idx].name.clone();
        let swap_args = self.vault.wrappers[w_idx].swap_args;

        let idx_expr = if self.strength == DynamicStrength::Light {
            self.make_signed_int(caller_num)
        } else {
            self.make_mba_int(caller_num)
        };
        let key_expr = if self.strength == DynamicStrength::Light {
            self.make_hex_num(caller_key)
        } else {
            self.make_seeded_mba_u32(caller_key)
        };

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

    /// Vault lookup with **Multi-Shard String Splitting** for longer strings (`>= 10` chars):
    /// Splits sensitive URLs/messages across 2–3 separate encrypted Vault slots so dumping the
    /// Vault array never reveals the full string in any single entry!
    fn make_vault_call(&mut self, text: &str) -> Option<Expression<'a>> {
        let shard_pct = match self.strength {
            DynamicStrength::Light => 0,
            DynamicStrength::Standard => 45,
            DynamicStrength::Aggressive => 75,
            DynamicStrength::Extreme => 95,
        };
        let char_indices: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
        if shard_pct > 0
            && char_indices.len() >= 10
            && char_indices.len() <= 4096
            && self.rng.chance(shard_pct)
        {
            let chunks = if matches!(
                self.strength,
                DynamicStrength::Aggressive | DynamicStrength::Extreme
            ) && char_indices.len() >= 18
                && self.rng.chance(60)
            {
                3usize
            } else {
                2usize
            };

            let mut cuts = Vec::with_capacity(chunks + 1);
            cuts.push(0usize);
            let step = char_indices.len() / chunks;
            for c in 1..chunks {
                let jitter = self.rng.range_i32(-(step as i32 / 3).max(1), (step as i32 / 3).max(2));
                let idx = ((c * step) as i32 + jitter)
                    .clamp((c * 2) as i32, (char_indices.len() - (chunks - c) * 2) as i32)
                    as usize;
                cuts.push(char_indices[idx]);
            }
            cuts.push(text.len());

            let mut parts: Vec<Expression<'a>> = Vec::with_capacity(chunks);
            for w in cuts.windows(2) {
                let piece = &text[w[0]..w[1]];
                if !piece.is_empty() {
                    parts.push(self.make_vault_call_raw(piece, true)?);
                }
            }
            if parts.len() >= 2 {
                let mut acc = parts.remove(0);
                for p in parts {
                    acc = self.maybe_proxy_binop(BinaryOperator::Addition, acc, p);
                }
                return Some(acc);
            }
        }
        self.make_vault_call_raw(text, true)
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
                let k = self.rng.next_usize(4);
                let sv = self.vault.seeds[k];
                let mask = ((self.rng.next_u64() as u32) & 0x7fff) + 7;
                let seed_expr = self.make_seed_call(k);
                Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            seed_expr,
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(mask),
                            &self.builder,
                        ),
                        BinaryOperator::StrictEquality,
                        self.make_hex_num(sv ^ mask),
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
                let k = self.rng.next_usize(4);
                let sv = self.vault.seeds[k];
                let mask = ((self.rng.next_u64() as u32) & 0x7fff) + 11;
                let seed_expr = self.make_seed_call(k);
                Expression::new_parenthesized_expression(
                    SPAN,
                    Expression::new_binary_expression(
                        SPAN,
                        Expression::new_binary_expression(
                            SPAN,
                            seed_expr,
                            BinaryOperator::BitwiseXOR,
                            self.make_hex_num(mask),
                            &self.builder,
                        ),
                        BinaryOperator::StrictInequality,
                        self.make_hex_num(sv ^ mask),
                        &self.builder,
                    ),
                    &self.builder,
                )
            }
        }
    }

    /// Build a vault-and-seed-backed opaque tautology (`always true` at runtime, undecidable
    /// statically without breaking both the dual-stage String Vault AND runtime seeds!).
    fn make_opaque_true(&mut self) -> Expression<'a> {
        if self.rng.chance(55) {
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
            if let (Some(ca), Some(cb)) = (
                self.make_vault_call_raw(&tok_a, true),
                self.make_vault_call_raw(&tok_b, true),
            ) {
                return Expression::new_binary_expression(SPAN, ca, op, cb, &self.builder);
            }
        }
        // Seed-backed algebraic identity: ((_0xSeed(k) | m) + (_0xSeed(k) & m)) === (_0xSeed(k) + m)
        let k = self.rng.next_usize(4);
        let sv = self.vault.seeds[k];
        let m = ((self.rng.next_u64() as u32) & 0x3fff) + 29;
        let s1 = self.make_seed_call(k);
        let s2 = self.make_seed_call(k);
        let lhs = Expression::new_binary_expression(
            SPAN,
            Expression::new_parenthesized_expression(
                SPAN,
                Expression::new_binary_expression(
                    SPAN,
                    s1,
                    BinaryOperator::BitwiseOR,
                    self.make_hex_num(m),
                    &self.builder,
                ),
                &self.builder,
            ),
            BinaryOperator::Addition,
            Expression::new_parenthesized_expression(
                SPAN,
                Expression::new_binary_expression(
                    SPAN,
                    s2,
                    BinaryOperator::BitwiseAnd,
                    self.make_hex_num(m),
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
            self.make_hex_num(sv.wrapping_add(m)),
            &self.builder,
        )
    }

    fn make_dead_decoy_stmt(&mut self) -> Statement<'a> {
        let a = ((self.rng.next_u64() as u32) & 0x7fff) + 11;
        let b = ((self.rng.next_u64() as u32) & 0x7fff) + 23;
        let expr = if self.rng.chance(50) {
            let fake = self.rng.gen_nonce_hex(4);
            if let Some(vc) = self.make_vault_call_raw(&fake, false) {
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
            let slot = self.rng.next_usize(4);
            let s = self.make_seed_call(slot);
            Expression::new_unary_expression(
                SPAN,
                UnaryOperator::Void,
                Expression::new_binary_expression(
                    SPAN,
                    s,
                    BinaryOperator::BitwiseXOR,
                    self.make_hex_num(a ^ b),
                    &self.builder,
                ),
                &self.builder,
            )
        };
        Statement::new_expression_statement(SPAN, expr, &self.builder)
    }

    /// Route an eager binary expression through the active function's local proxy object `_0xp`
    /// (with variable-dependent MBA for bitwise ops!).
    fn maybe_proxy_binop(
        &mut self,
        op: BinaryOperator,
        left: Expression<'a>,
        right: Expression<'a>,
    ) -> Expression<'a> {
        let is_proxyable = matches!(
            op,
            BinaryOperator::Addition
                | BinaryOperator::Subtraction
                | BinaryOperator::Multiplication
                | BinaryOperator::Division
                | BinaryOperator::Remainder
                | BinaryOperator::Equality
                | BinaryOperator::Inequality
                | BinaryOperator::StrictEquality
                | BinaryOperator::StrictInequality
                | BinaryOperator::LessThan
                | BinaryOperator::LessEqualThan
                | BinaryOperator::GreaterThan
                | BinaryOperator::GreaterEqualThan
                | BinaryOperator::BitwiseXOR
                | BinaryOperator::BitwiseAnd
                | BinaryOperator::BitwiseOR
                | BinaryOperator::ShiftLeft
                | BinaryOperator::ShiftRight
                | BinaryOperator::ShiftRightZeroFill
        );
        let pct = match self.strength {
            DynamicStrength::Light => 0,
            DynamicStrength::Standard => 25,
            DynamicStrength::Aggressive => 55,
            DynamicStrength::Extreme => 80,
        };
        // Always proxy bitwise ops in Aggressive/Extreme so they receive variable-dependent MBA!
        let effective_pct = if matches!(
            op,
            BinaryOperator::BitwiseXOR | BinaryOperator::BitwiseAnd | BinaryOperator::BitwiseOR
        ) && matches!(
            self.strength,
            DynamicStrength::Aggressive | DynamicStrength::Extreme
        ) {
            95
        } else {
            pct
        };

        if is_proxyable
            && !self.suppress_proxy
            && effective_pct > 0
            && self.rng.chance(effective_pct)
            && let Some(Some(scope)) = self.proxy_stack.last_mut()
        {
            let proxy_var = scope.var_name.clone();
            let key_opt = if let Some(existing) = scope.binop_keys.get(&op) {
                Some(existing.clone())
            } else if scope.slots.len() < 16 {
                let k = self.rng.gen_alpha_key(5);
                scope.binop_keys.insert(op, k.clone());
                scope.slots.push((k.clone(), ProxySlotKind::BinOp(op)));
                Some(k)
            } else {
                None
            };

            if let Some(key_str) = key_opt
                && let Some(key_expr) = self.make_vault_call_raw(&key_str, false)
            {
                let callee = Expression::new_computed_member_expression(
                    SPAN,
                    Expression::new_identifier(SPAN, self.alloc_ident(&proxy_var), &self.builder),
                    key_expr,
                    false,
                    &self.builder,
                );
                let mut args = ArenaVec::with_capacity_in(2, &self.builder);
                args.push(Argument::from(left));
                args.push(Argument::from(right));
                return Expression::new_call_expression(
                    SPAN,
                    callee,
                    None,
                    args,
                    false,
                    &self.builder,
                );
            }
        }
        Expression::new_binary_expression(SPAN, left, op, right, &self.builder)
    }

    /// Build the AST statement `var _0xp = { [vault(k1)]: function(a, b){...}, ... };`
    fn build_proxy_declaration(&mut self, scope: LocalProxyScope) -> Option<Statement<'a>> {
        if scope.slots.is_empty() {
            return None;
        }
        let prev_suppress = self.suppress_proxy;
        self.suppress_proxy = true;

        let mut props = ArenaVec::with_capacity_in(scope.slots.len(), &self.builder);
        let st = self.vault.style;

        for (key_str, kind) in scope.slots {
            let Some(key_vault_expr) = self.make_vault_call_raw(&key_str, false) else {
                continue;
            };
            let fn_expr = match kind {
                ProxySlotKind::BinOp(op) => {
                    let p0 = self.rng.gen_ident(self.used_names, st);
                    let p1 = self.rng.gen_ident(self.used_names, st);
                    let body_expr = match op {
                        // Variable-dependent MBA identities (exact for both Number AND BigInt!)
                        BinaryOperator::BitwiseXOR => {
                            if self.rng.chance(50) {
                                // (a | b) & ~(a & b)
                                let a1 = Expression::new_identifier(SPAN, self.alloc_ident(&p0), &self.builder);
                                let b1 = Expression::new_identifier(SPAN, self.alloc_ident(&p1), &self.builder);
                                let a2 = Expression::new_identifier(SPAN, self.alloc_ident(&p0), &self.builder);
                                let b2 = Expression::new_identifier(SPAN, self.alloc_ident(&p1), &self.builder);
                                let or_ab = Expression::new_parenthesized_expression(
                                    SPAN,
                                    Expression::new_binary_expression(SPAN, a1, BinaryOperator::BitwiseOR, b1, &self.builder),
                                    &self.builder,
                                );
                                let not_and = Expression::new_unary_expression(
                                    SPAN,
                                    UnaryOperator::BitwiseNot,
                                    Expression::new_parenthesized_expression(
                                        SPAN,
                                        Expression::new_binary_expression(SPAN, a2, BinaryOperator::BitwiseAnd, b2, &self.builder),
                                        &self.builder,
                                    ),
                                    &self.builder,
                                );
                                Expression::new_binary_expression(SPAN, or_ab, BinaryOperator::BitwiseAnd, not_and, &self.builder)
                            } else {
                                // (a & ~b) | (~a & b)
                                let a1 = Expression::new_identifier(SPAN, self.alloc_ident(&p0), &self.builder);
                                let b1 = Expression::new_identifier(SPAN, self.alloc_ident(&p1), &self.builder);
                                let a2 = Expression::new_identifier(SPAN, self.alloc_ident(&p0), &self.builder);
                                let b2 = Expression::new_identifier(SPAN, self.alloc_ident(&p1), &self.builder);
                                let lhs = Expression::new_parenthesized_expression(
                                    SPAN,
                                    Expression::new_binary_expression(
                                        SPAN,
                                        a1,
                                        BinaryOperator::BitwiseAnd,
                                        Expression::new_unary_expression(SPAN, UnaryOperator::BitwiseNot, b1, &self.builder),
                                        &self.builder,
                                    ),
                                    &self.builder,
                                );
                                let rhs = Expression::new_parenthesized_expression(
                                    SPAN,
                                    Expression::new_binary_expression(
                                        SPAN,
                                        Expression::new_unary_expression(SPAN, UnaryOperator::BitwiseNot, a2, &self.builder),
                                        BinaryOperator::BitwiseAnd,
                                        b2,
                                        &self.builder,
                                    ),
                                    &self.builder,
                                );
                                Expression::new_binary_expression(SPAN, lhs, BinaryOperator::BitwiseOR, rhs, &self.builder)
                            }
                        }
                        BinaryOperator::BitwiseAnd => {
                            // ~(~a | ~b)
                            let a1 = Expression::new_identifier(SPAN, self.alloc_ident(&p0), &self.builder);
                            let b1 = Expression::new_identifier(SPAN, self.alloc_ident(&p1), &self.builder);
                            Expression::new_unary_expression(
                                SPAN,
                                UnaryOperator::BitwiseNot,
                                Expression::new_parenthesized_expression(
                                    SPAN,
                                    Expression::new_binary_expression(
                                        SPAN,
                                        Expression::new_unary_expression(SPAN, UnaryOperator::BitwiseNot, a1, &self.builder),
                                        BinaryOperator::BitwiseOR,
                                        Expression::new_unary_expression(SPAN, UnaryOperator::BitwiseNot, b1, &self.builder),
                                        &self.builder,
                                    ),
                                    &self.builder,
                                ),
                                &self.builder,
                            )
                        }
                        BinaryOperator::BitwiseOR => {
                            // ~(~a & ~b)
                            let a1 = Expression::new_identifier(SPAN, self.alloc_ident(&p0), &self.builder);
                            let b1 = Expression::new_identifier(SPAN, self.alloc_ident(&p1), &self.builder);
                            Expression::new_unary_expression(
                                SPAN,
                                UnaryOperator::BitwiseNot,
                                Expression::new_parenthesized_expression(
                                    SPAN,
                                    Expression::new_binary_expression(
                                        SPAN,
                                        Expression::new_unary_expression(SPAN, UnaryOperator::BitwiseNot, a1, &self.builder),
                                        BinaryOperator::BitwiseAnd,
                                        Expression::new_unary_expression(SPAN, UnaryOperator::BitwiseNot, b1, &self.builder),
                                        &self.builder,
                                    ),
                                    &self.builder,
                                ),
                                &self.builder,
                            )
                        }
                        _ => Expression::new_binary_expression(
                            SPAN,
                            Expression::new_identifier(SPAN, self.alloc_ident(&p0), &self.builder),
                            op,
                            Expression::new_identifier(SPAN, self.alloc_ident(&p1), &self.builder),
                            &self.builder,
                        ),
                    };
                    self.make_anon_fn(&[&p0, &p1], body_expr)
                }
                ProxySlotKind::Call(arity) => {
                    let f_param = self.rng.gen_ident(self.used_names, st);
                    let mut p_names: Vec<String> = Vec::with_capacity(arity as usize + 1);
                    p_names.push(f_param.clone());
                    let mut call_args = ArenaVec::with_capacity_in(arity as usize, &self.builder);
                    for _ in 0..arity {
                        let pn = self.rng.gen_ident(self.used_names, st);
                        call_args.push(Argument::from(Expression::new_identifier(
                            SPAN,
                            self.alloc_ident(&pn),
                            &self.builder,
                        )));
                        p_names.push(pn);
                    }
                    let call_expr = Expression::new_call_expression(
                        SPAN,
                        Expression::new_identifier(SPAN, self.alloc_ident(&f_param), &self.builder),
                        None,
                        call_args,
                        false,
                        &self.builder,
                    );
                    let refs: Vec<&str> = p_names.iter().map(|s| s.as_str()).collect();
                    self.make_anon_fn(&refs, call_expr)
                }
                ProxySlotKind::VaultForward {
                    wrapper_idx,
                    idx_mask,
                    key_mask,
                } => {
                    let p0 = self.rng.gen_ident(self.used_names, st);
                    let p1 = self.rng.gen_ident(self.used_names, st);
                    let w_name = self.vault.wrappers[wrapper_idx].name.clone();
                    let swap_args = self.vault.wrappers[wrapper_idx].swap_args;
                    let unmasked_idx = Expression::new_binary_expression(
                        SPAN,
                        Expression::new_identifier(SPAN, self.alloc_ident(&p0), &self.builder),
                        BinaryOperator::BitwiseXOR,
                        self.make_mba_int(idx_mask),
                        &self.builder,
                    );
                    let unmasked_key = Expression::new_binary_expression(
                        SPAN,
                        Expression::new_identifier(SPAN, self.alloc_ident(&p1), &self.builder),
                        BinaryOperator::BitwiseXOR,
                        self.make_seeded_mba_u32(key_mask),
                        &self.builder,
                    );
                    let mut args = ArenaVec::with_capacity_in(2, &self.builder);
                    if swap_args {
                        args.push(Argument::from(unmasked_key));
                        args.push(Argument::from(unmasked_idx));
                    } else {
                        args.push(Argument::from(unmasked_idx));
                        args.push(Argument::from(unmasked_key));
                    }
                    let call = Expression::new_call_expression(
                        SPAN,
                        Expression::new_identifier(SPAN, self.alloc_ident(&w_name), &self.builder),
                        None,
                        args,
                        false,
                        &self.builder,
                    );
                    self.make_anon_fn(&[&p0, &p1], call)
                }
            };

            props.push(ObjectPropertyKind::new_object_property(
                SPAN,
                PropertyKey::from(key_vault_expr),
                fn_expr,
                false,
                &self.builder,
            ));
        }

        self.suppress_proxy = prev_suppress;
        if props.is_empty() {
            return None;
        }

        let obj_expr = Expression::new_object_expression(SPAN, props, &self.builder);
        let mut decls = ArenaVec::with_capacity_in(1, &self.builder);
        decls.push(VariableDeclarator::new(
            SPAN,
            BindingPattern::new_binding_identifier(
                SPAN,
                self.alloc_ident(&scope.var_name),
                &self.builder,
            ),
            None,
            Some(obj_expr),
            false,
            &self.builder,
        ));
        Some(Statement::new_variable_declaration(
            SPAN,
            VariableDeclarationKind::Var,
            decls,
            false,
            &self.builder,
        ))
    }

    fn make_anon_fn(&self, param_names: &[&str], return_expr: Expression<'a>) -> Expression<'a> {
        let mut items = ArenaVec::with_capacity_in(param_names.len(), &self.builder);
        for name in param_names {
            items.push(FormalParameter::new(
                SPAN,
                ArenaVec::new_in(&self.builder),
                BindingPattern::new_binding_identifier(SPAN, self.alloc_ident(name), &self.builder),
                None,
                None,
                false,
                None,
                false,
                false,
                &self.builder,
            ));
        }
        let params = ArenaBox::new_in(
            FormalParameters::new(SPAN, FormalParameterKind::FormalParameter, items, None, &self.builder),
            &self.builder,
        );
        let mut stmts = ArenaVec::with_capacity_in(1, &self.builder);
        stmts.push(Statement::new_return_statement(SPAN, Some(return_expr), &self.builder));
        let body = ArenaBox::new_in(
            FunctionBody::new(SPAN, ArenaVec::new_in(&self.builder), stmts, &self.builder),
            &self.builder,
        );
        Expression::new_function_expression(
            SPAN,
            FunctionType::FunctionExpression,
            None,
            false,
            false,
            false,
            None,
            None,
            params,
            None,
            Some(body),
            &self.builder,
        )
    }

    /// Build a stateful transition expression `_st = ...` from `cur_id` to `next_id` (both 29-bit ints).
    fn make_state_transition_stmt(
        &mut self,
        st_var: &str,
        cur_id: u32,
        next_id: u32,
        decoy_id: Option<u32>,
    ) -> Statement<'a> {
        let choice = self.rng.next_usize(3);
        let rhs = match (decoy_id, choice) {
            (Some(did), 2) => {
                // Opaque-guarded fake CFG edge: `(_opaque_true) ? (_st ^ D_real) : (_st ^ D_decoy)`
                let cond = self.make_opaque_true();
                let real_mba = self.make_seeded_mba_u32(cur_id ^ next_id);
                let fake_mba = self.make_seeded_mba_u32(cur_id ^ did);
                let real_expr = Expression::new_binary_expression(
                    SPAN,
                    Expression::new_identifier(SPAN, self.alloc_ident(st_var), &self.builder),
                    BinaryOperator::BitwiseXOR,
                    real_mba,
                    &self.builder,
                );
                let fake_expr = Expression::new_binary_expression(
                    SPAN,
                    Expression::new_identifier(SPAN, self.alloc_ident(st_var), &self.builder),
                    BinaryOperator::BitwiseXOR,
                    fake_mba,
                    &self.builder,
                );
                Expression::new_conditional_expression(SPAN, cond, real_expr, fake_expr, &self.builder)
            }
            (_, 1) => {
                // Stateful additive delta: `_st + (next_id - cur_id)` (exact within 29-bit range!)
                let diff = (next_id as i32) - (cur_id as i32);
                let diff_mba = self.make_mba_int(diff);
                Expression::new_binary_expression(
                    SPAN,
                    Expression::new_identifier(SPAN, self.alloc_ident(st_var), &self.builder),
                    BinaryOperator::Addition,
                    diff_mba,
                    &self.builder,
                )
            }
            _ => {
                // Stateful XOR delta: `_st ^ (cur_id ^ next_id)`
                let delta_mba = self.make_seeded_mba_u32(cur_id ^ next_id);
                Expression::new_binary_expression(
                    SPAN,
                    Expression::new_identifier(SPAN, self.alloc_ident(st_var), &self.builder),
                    BinaryOperator::BitwiseXOR,
                    delta_mba,
                    &self.builder,
                )
            }
        };

        let target = AssignmentTarget::from(
            SimpleAssignmentTarget::new_assignment_target_identifier(
                SPAN,
                self.alloc_ident(st_var),
                &self.builder,
            ),
        );
        Statement::new_expression_statement(
            SPAN,
            Expression::new_assignment_expression(
                SPAN,
                AssignmentOperator::Assign,
                target,
                rhs,
                &self.builder,
            ),
            &self.builder,
        )
    }

    /// True Dynamic Branching State-Machine Control-Flow Flattening (`Aggressive` / `Extreme`):
    /// - 29-bit randomized state IDs + runtime-seeded `switch` discriminant & dynamic `case` labels
    /// - Splits eligible `if/else` statements directly into separate flattened CFG states
    /// - Injects 2–4 decoy states with opaque-guarded fake cycles into the CFG
    fn try_flatten_function_body(&mut self, stmts: &mut ArenaVec<'a, Statement<'a>>) {
        let (min_stmts, max_stmts) = match self.strength {
            DynamicStrength::Aggressive => (3usize, 28usize),
            DynamicStrength::Extreme => (2usize, 36usize),
            _ => return,
        };
        if self.cff_budget == 0 || stmts.len() < min_stmts || stmts.len() > max_stmts {
            return;
        }

        let mut hoisted_fn_count = 0usize;
        let mut flattenable_count = 0usize;
        for s in stmts.iter() {
            match s {
                Statement::FunctionDeclaration(_) => hoisted_fn_count += 1,
                Statement::VariableDeclaration(vd) => match vd.kind {
                    VariableDeclarationKind::Var => flattenable_count += 1,
                    VariableDeclarationKind::Let | VariableDeclarationKind::Const => {
                        if vd
                            .declarations
                            .iter()
                            .all(|d| matches!(d.id, BindingPattern::BindingIdentifier(_)))
                        {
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
                _ => flattenable_count += 1,
            }
        }
        if flattenable_count < min_stmts {
            return;
        }

        self.cff_budget -= 1;

        let taken = stmts.take_in(&self.builder);
        let mut hoisted_fns: Vec<Statement<'a>> = Vec::with_capacity(hoisted_fn_count);
        let mut pre_decls: Vec<String> = Vec::new();
        let mut step_stmts: Vec<Statement<'a>> = Vec::with_capacity(flattenable_count);

        for stmt in taken {
            match stmt {
                Statement::FunctionDeclaration(_) => hoisted_fns.push(stmt),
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
                other => step_stmts.push(other),
            }
        }

        // Allocate unique 29-bit random state IDs for every step + exit + decoys
        let mut used_ids: HashSet<u32> = HashSet::new();
        let entry_ids: Vec<u32> = (0..step_stmts.len())
            .map(|_| self.rng.next_state_id(&mut used_ids))
            .collect();
        let exit_id = self.rng.next_state_id(&mut used_ids);
        let switch_mask = 0x0010_0001 + ((self.rng.next_u64() as u32) & 0x1fef_fffe);

        let decoy_count = if self.strength == DynamicStrength::Extreme { 3 } else { 2 };
        let decoy_ids: Vec<u32> = (0..decoy_count)
            .map(|_| self.rng.next_state_id(&mut used_ids))
            .collect();

        enum CfgNode<'a> {
            Seq {
                id: u32,
                stmt: Statement<'a>,
                next: u32,
            },
            Branch {
                id: u32,
                test: Expression<'a>,
                then_id: u32,
                else_id: u32,
            },
            Decoy {
                id: u32,
                stmt: Statement<'a>,
                next: u32,
            },
        }

        let mut nodes: Vec<CfgNode<'a>> = Vec::with_capacity(step_stmts.len() * 2 + decoy_count);
        for (i, stmt) in step_stmts.into_iter().enumerate() {
            let my_id = entry_ids[i];
            let fallthrough_id = entry_ids.get(i + 1).copied().unwrap_or(exit_id);

            // Split eligible `IfStatement`s right into the flat state machine!
            let can_split_if = match &stmt {
                Statement::IfStatement(if_st) => {
                    !stmt_has_direct_fn_decl(&if_st.consequent)
                        && !if_st
                            .alternate
                            .as_ref()
                            .is_some_and(stmt_has_direct_fn_decl)
                }
                _ => false,
            };

            if can_split_if {
                if let Statement::IfStatement(if_box) = stmt {
                    let mut if_st = if_box.unbox();
                    let then_id = self.rng.next_state_id(&mut used_ids);
                    let else_id = if if_st.alternate.is_some() {
                        self.rng.next_state_id(&mut used_ids)
                    } else {
                        fallthrough_id
                    };
                    nodes.push(CfgNode::Branch {
                        id: my_id,
                        test: if_st.test,
                        then_id,
                        else_id,
                    });
                    // Wrap branch body in a BlockStatement so inner `let`/`const` stay scoped!
                    let cons_stmt = match if_st.consequent {
                        Statement::BlockStatement(_) => if_st.consequent,
                        other => {
                            let mut b = ArenaVec::with_capacity_in(1, &self.builder);
                            b.push(other);
                            Statement::new_block_statement(SPAN, b, &self.builder)
                        }
                    };
                    nodes.push(CfgNode::Seq {
                        id: then_id,
                        stmt: cons_stmt,
                        next: fallthrough_id,
                    });
                    if let Some(alt) = if_st.alternate.take() {
                        let alt_stmt = match alt {
                            Statement::BlockStatement(_) => alt,
                            other => {
                                let mut b = ArenaVec::with_capacity_in(1, &self.builder);
                                b.push(other);
                                Statement::new_block_statement(SPAN, b, &self.builder)
                            }
                        };
                        nodes.push(CfgNode::Seq {
                            id: else_id,
                            stmt: alt_stmt,
                            next: fallthrough_id,
                        });
                    }
                    continue;
                }
            }

            nodes.push(CfgNode::Seq {
                id: my_id,
                stmt,
                next: fallthrough_id,
            });
        }

        // Inject decoy states forming fake loops & cross-edges into the CFG
        for (di, &did) in decoy_ids.iter().enumerate() {
            let fake_target = if di + 1 < decoy_ids.len() {
                decoy_ids[di + 1]
            } else {
                entry_ids[self.rng.next_usize(entry_ids.len())]
            };
            let decoy_stmt = self.make_dead_decoy_stmt();
            nodes.push(CfgNode::Decoy {
                id: did,
                stmt: decoy_stmt,
                next: fake_target,
            });
        }

        // Fisher-Yates shuffle ALL real, branch, and decoy states!
        self.rng.shuffle(&mut nodes);

        let st_var = self.rng.gen_ident(self.used_names, self.vault.style);
        let mut cases: ArenaVec<'a, SwitchCase<'a>> =
            ArenaVec::with_capacity_in(nodes.len() + 1, &self.builder);

        for node in nodes {
            match node {
                CfgNode::Seq { id, stmt, next } => {
                    let case_test = self.make_seeded_mba_u32(id ^ switch_mask);
                    let decoy_pick = decoy_ids[self.rng.next_usize(decoy_ids.len())];
                    let trans = self.make_state_transition_stmt(&st_var, id, next, Some(decoy_pick));
                    let mut cons = ArenaVec::with_capacity_in(3, &self.builder);
                    cons.push(stmt);
                    cons.push(trans);
                    cons.push(Statement::new_break_statement(SPAN, None, &self.builder));
                    cases.push(SwitchCase::new(SPAN, Some(case_test), cons, &self.builder));
                }
                CfgNode::Branch {
                    id,
                    test,
                    then_id,
                    else_id,
                } => {
                    let case_test = self.make_seeded_mba_u32(id ^ switch_mask);
                    let st_r1 = Expression::new_identifier(SPAN, self.alloc_ident(&st_var), &self.builder);
                    let st_r2 = Expression::new_identifier(SPAN, self.alloc_ident(&st_var), &self.builder);
                    let then_expr = Expression::new_binary_expression(
                        SPAN,
                        st_r1,
                        BinaryOperator::BitwiseXOR,
                        self.make_seeded_mba_u32(id ^ then_id),
                        &self.builder,
                    );
                    let else_expr = Expression::new_binary_expression(
                        SPAN,
                        st_r2,
                        BinaryOperator::BitwiseXOR,
                        self.make_seeded_mba_u32(id ^ else_id),
                        &self.builder,
                    );
                    let cond_expr =
                        Expression::new_conditional_expression(SPAN, test, then_expr, else_expr, &self.builder);
                    let target = AssignmentTarget::from(
                        SimpleAssignmentTarget::new_assignment_target_identifier(
                            SPAN,
                            self.alloc_ident(&st_var),
                            &self.builder,
                        ),
                    );
                    let assign = Statement::new_expression_statement(
                        SPAN,
                        Expression::new_assignment_expression(
                            SPAN,
                            AssignmentOperator::Assign,
                            target,
                            cond_expr,
                            &self.builder,
                        ),
                        &self.builder,
                    );
                    let mut cons = ArenaVec::with_capacity_in(2, &self.builder);
                    cons.push(assign);
                    cons.push(Statement::new_break_statement(SPAN, None, &self.builder));
                    cases.push(SwitchCase::new(SPAN, Some(case_test), cons, &self.builder));
                }
                CfgNode::Decoy { id, stmt, next } => {
                    let case_test = self.make_seeded_mba_u32(id ^ switch_mask);
                    let trans = self.make_state_transition_stmt(&st_var, id, next, None);
                    let mut cons = ArenaVec::with_capacity_in(3, &self.builder);
                    cons.push(stmt);
                    cons.push(trans);
                    cons.push(Statement::new_break_statement(SPAN, None, &self.builder));
                    cases.push(SwitchCase::new(SPAN, Some(case_test), cons, &self.builder));
                }
            }
        }

        // Default safety exit (never hit during valid execution; prevents infinite hangs on tamper)
        let mut def_cons = ArenaVec::with_capacity_in(1, &self.builder);
        def_cons.push(Statement::new_return_statement(SPAN, None, &self.builder));
        cases.push(SwitchCase::new(SPAN, None, def_cons, &self.builder));

        // `var _st = <seeded_mba(entry_ids[0])>;`
        let mut var_decls = ArenaVec::with_capacity_in(1, &self.builder);
        let init_expr = self.make_seeded_mba_u32(entry_ids[0]);
        var_decls.push(VariableDeclarator::new(
            SPAN,
            BindingPattern::new_binding_identifier(SPAN, self.alloc_ident(&st_var), &self.builder),
            None,
            Some(init_expr),
            false,
            &self.builder,
        ));
        let st_init_stmt = Statement::new_variable_declaration(
            SPAN,
            VariableDeclarationKind::Var,
            var_decls,
            false,
            &self.builder,
        );

        // `while (_st !== <seeded_mba(exit_id)>) { switch (_st ^ <seeded_mba(switch_mask)>) { ... } }`
        let while_test = Expression::new_binary_expression(
            SPAN,
            Expression::new_identifier(SPAN, self.alloc_ident(&st_var), &self.builder),
            BinaryOperator::StrictInequality,
            self.make_seeded_mba_u32(exit_id),
            &self.builder,
        );
        let discriminant = Expression::new_binary_expression(
            SPAN,
            Expression::new_identifier(SPAN, self.alloc_ident(&st_var), &self.builder),
            BinaryOperator::BitwiseXOR,
            self.make_seeded_mba_u32(switch_mask),
            &self.builder,
        );
        let switch_stmt = Statement::new_switch_statement(SPAN, discriminant, cases, &self.builder);
        let mut loop_body = ArenaVec::with_capacity_in(1, &self.builder);
        loop_body.push(switch_stmt);
        let while_stmt = Statement::new_while_statement(
            SPAN,
            while_test,
            Statement::new_block_statement(SPAN, loop_body, &self.builder),
            &self.builder,
        );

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
        stmts.push(st_init_stmt);
        stmts.push(while_stmt);
    }

    fn inject_opaque_predicates(&mut self, stmts: &mut ArenaVec<'a, Statement<'a>>) {
        if self.opaque_budget == 0 || stmts.is_empty() {
            return;
        }
        let wrap_pct = match self.strength {
            DynamicStrength::Light => 0,
            DynamicStrength::Standard => 30,
            DynamicStrength::Aggressive => 45,
            DynamicStrength::Extreme => 60,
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
                    Some(Statement::new_block_statement(SPAN, else_body, &self.builder)),
                    &self.builder,
                );
                stmts.push(wrapped);
            } else {
                stmts.push(stmt);
            }
        }
    }
}

fn stmt_has_direct_fn_decl(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::FunctionDeclaration(_) => true,
        Statement::BlockStatement(blk) => blk
            .body
            .iter()
            .any(|s| matches!(s, Statement::FunctionDeclaration(_))),
        _ => false,
    }
}

impl<'a, 'b> VisitMut<'a> for ObfuscateVisitor<'a, 'b> {
    fn visit_formal_parameters(&mut self, it: &mut FormalParameters<'a>) {
        // Parameter default initializers evaluate BEFORE the function body starts, so push a
        // `None` sentinel to guarantee they never reference an uninitialized body proxy!
        self.proxy_stack.push(None);
        walk_mut::walk_formal_parameters(self, it);
        self.proxy_stack.pop();
    }

    fn visit_static_block(&mut self, it: &mut StaticBlock<'a>) {
        self.proxy_stack.push(None);
        walk_mut::walk_static_block(self, it);
        self.proxy_stack.pop();
    }

    fn visit_tagged_template_expression(&mut self, it: &mut TaggedTemplateExpression<'a>) {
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
                && name != "__proto__"
                && !name.is_empty()
                && let Some(call) = self.make_vault_call_raw(&name, true)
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
                && let Some(prop_expr) = self.make_vault_call_raw(&prop_name, true)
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
                && let Some(prop_expr) = self.make_vault_call_raw(&prop_name, true)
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
                let Some(concat_prop) = self.make_vault_call_raw("concat", true) else {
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
                    && let Some(prop_expr) = self.make_vault_call_raw(&prop_name, true)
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
            Expression::BinaryExpression(bin) => {
                let op = bin.operator;
                let left = bin.left.take_in(&self.builder);
                let right = bin.right.take_in(&self.builder);
                *it = self.maybe_proxy_binop(op, left, right);
            }
            Expression::CallExpression(call) => {
                // Standalone identifier function-call indirection (preserves `this` because callee
                // is NOT a member expression, and skips `eval` / `super` / spreads!)
                let call_pct = match self.strength {
                    DynamicStrength::Aggressive => 35,
                    DynamicStrength::Extreme => 65,
                    _ => 0,
                };
                if call_pct > 0
                    && !self.suppress_proxy
                    && !call.optional
                    && call.arguments.len() <= 3
                    && call
                        .arguments
                        .iter()
                        .all(|a| !matches!(a, Argument::SpreadElement(_)))
                    && let Expression::Identifier(ref id) = call.callee
                    && !matches!(id.name.as_str(), "eval" | "super" | "arguments")
                    && self.rng.chance(call_pct)
                    && let Some(Some(scope)) = self.proxy_stack.last_mut()
                {
                    let arity = call.arguments.len() as u8;
                    let proxy_var = scope.var_name.clone();
                    let key_opt = if let Some(existing) = scope.call_keys.get(&arity) {
                        Some(existing.clone())
                    } else if scope.slots.len() < 16 {
                        let k = self.rng.gen_alpha_key(5);
                        scope.call_keys.insert(arity, k.clone());
                        scope.slots.push((k.clone(), ProxySlotKind::Call(arity)));
                        Some(k)
                    } else {
                        None
                    };
                    if let Some(key_str) = key_opt
                        && let Some(key_expr) = self.make_vault_call_raw(&key_str, false)
                    {
                        let orig_callee = call.callee.take_in(&self.builder);
                        let orig_args = call.arguments.take_in(&self.builder);
                        let mut new_args = ArenaVec::with_capacity_in(orig_args.len() + 1, &self.builder);
                        new_args.push(Argument::from(orig_callee));
                        for a in orig_args {
                            new_args.push(a);
                        }
                        let proxy_callee = Expression::new_computed_member_expression(
                            SPAN,
                            Expression::new_identifier(SPAN, self.alloc_ident(&proxy_var), &self.builder),
                            key_expr,
                            false,
                            &self.builder,
                        );
                        *it = Expression::new_call_expression(
                            SPAN,
                            proxy_callee,
                            None,
                            new_args,
                            false,
                            &self.builder,
                        );
                    }
                }
            }
            Expression::NumericLiteral(num) => {
                let v = num.value;
                if v.is_finite()
                    && v >= 0.0
                    && v <= 0x3fff_ffff as f64
                    && v.fract() == 0.0
                {
                    *it = self.make_seeded_mba_u32(v as u32);
                }
            }
            Expression::BooleanLiteral(b) => {
                *it = self.make_obf_bool(b.value);
            }
            _ => {}
        }
    }

    fn visit_function_body(&mut self, it: &mut FunctionBody<'a>) {
        // Push a fresh local proxy scope for eligible function bodies!
        let min_for_proxy = if self.strength == DynamicStrength::Extreme { 1 } else { 2 };
        let use_proxy = self.proxy_budget > 0
            && self.strength != DynamicStrength::Light
            && it.statements.len() >= min_for_proxy;

        if use_proxy {
            self.proxy_budget -= 1;
            let pvar = self.rng.gen_ident(self.used_names, self.vault.style);
            self.proxy_stack.push(Some(LocalProxyScope::new(pvar)));
        } else {
            self.proxy_stack.push(None);
        }

        // Walk children first (transforms inner functions, strings, binops, calls)
        walk_mut::walk_function_body(self, it);

        let finished_proxy = self.proxy_stack.pop().flatten();

        // Flatten or inject opaque predicates on the function body statements
        if matches!(
            self.strength,
            DynamicStrength::Aggressive | DynamicStrength::Extreme
        ) {
            let before_len = it.statements.len();
            self.try_flatten_function_body(&mut it.statements);
            // If function was ineligible for CFF, still harden it with opaque predicates!
            if it.statements.len() == before_len && !matches!(it.statements.last(), Some(Statement::WhileStatement(_))) {
                self.inject_opaque_predicates(&mut it.statements);
            }
        } else if self.strength == DynamicStrength::Standard {
            self.inject_opaque_predicates(&mut it.statements);
        }

        // Prepend `var _0xp = { ... };` at the very top of the function body (BEFORE CFF `while`!)
        if let Some(scope) = finished_proxy
            && let Some(proxy_decl) = self.build_proxy_declaration(scope)
        {
            let existing = it.statements.take_in(&self.builder);
            it.statements.push(proxy_decl);
            for s in existing {
                it.statements.push(s);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Semantic Scope-Safe Identifier Mangler & Public JS Entrypoint
// ---------------------------------------------------------------------------

fn collect_binding_pattern_symbols(pattern: &BindingPattern<'_>, out: &mut HashSet<SymbolId>) {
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
    let mut vault = StringVault::new(&mut rng, &mut used_names, strength, anti_debug, source);
    let builder = AstBuilder::from_program(&allocator, &program);
    let mut visitor =
        ObfuscateVisitor::new(builder, &mut vault, &mut rng, &mut used_names, strength);
    visitor.visit_program(&mut program);

    // Run semantic analysis & scope-safe polymorphic identifier mangling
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
            collect_export_declaration_symbols(&program, &mut protected_syms);
        }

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

    // Append hoisted, self-obfuscated polymorphic runtime + cryptographic anti-beautify probe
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
// 5. Dual-Mode Dynamic HTML Protection (SSR-Safe Entity Mode + Encrypted Shell)
// ---------------------------------------------------------------------------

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
        || attr_lower.starts_with("data-")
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

fn randomize_tag_case(tag: &str, rng: &mut PolyRng) -> String {
    tag.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() && rng.chance(45) {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

fn rewrite_open_tag(
    tag_slice: &str,
    tag_name_lower: &str,
    rng: &mut PolyRng,
    attr_encode_pct: u8,
    strip_sri: bool,
    shuffle_attrs: bool,
    randomize_case: bool,
) -> (String, ScriptTagInfo) {
    let mut info = ScriptTagInfo::default();
    let bytes = tag_slice.as_bytes();
    let len = bytes.len();
    if len < 2 || bytes[0] != b'<' || bytes[len - 1] != b'>' {
        return (tag_slice.to_string(), info);
    }

    let mut pos = 1;
    while pos < len && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'>' && bytes[pos] != b'/'
    {
        pos += 1;
    }
    let tag_head_raw = &tag_slice[..pos];
    let self_closing = len >= 2
        && bytes[len - 2] == b'/'
        && !matches!(tag_name_lower, "a" | "form");
    let end_limit = if self_closing { len - 2 } else { len - 1 };

    struct Attr<'a> {
        name: &'a str,
        name_lower: String,
        value: Option<(Option<char>, &'a str)>,
    }
    let mut attrs: Vec<Attr<'_>> = Vec::new();
    while pos < end_limit {
        while pos < end_limit && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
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

    if shuffle_attrs && attrs.len() > 1 {
        rng.shuffle(&mut attrs);
    }

    let mut out = String::with_capacity(tag_slice.len() + 32);
    if randomize_case && !matches!(tag_name_lower, "script" | "style" | "svg" | "math") {
        out.push('<');
        out.push_str(&randomize_tag_case(&tag_head_raw[1..], rng));
    } else {
        out.push_str(tag_head_raw);
    }

    for attr in attrs {
        if should_drop_integrity && attr.name_lower == "integrity" {
            continue;
        }
        out.push(' ');
        if randomize_case && !attr.name_lower.starts_with("data-") {
            out.push_str(&randomize_tag_case(attr.name, rng));
        } else {
            out.push_str(attr.name);
        }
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

/// SSR-hydration-safe Entity + Inline-AST + Attribute/Tag Polymorphism HTML protection.
pub fn obfuscate_html_entity(html: &str, cfg: &SiteDynamicConfig) -> Option<String> {
    if html.trim().is_empty() {
        return None;
    }

    let mut rng = PolyRng::new_random();
    let nonce = rng.gen_nonce_hex(8);
    let (text_pct, attr_pct) = match cfg.strength {
        DynamicStrength::Light => (55u8, 45u8),
        DynamicStrength::Standard => (78u8, 70u8),
        DynamicStrength::Aggressive => (92u8, 88u8),
        DynamicStrength::Extreme => (100u8, 96u8),
    };
    let shuffle_attrs = cfg.strength != DynamicStrength::Light;
    let randomize_case = matches!(
        cfg.strength,
        DynamicStrength::Aggressive | DynamicStrength::Extreme
    );

    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len * 2 + 256);
    let mut pos = 0usize;
    let mut injected_meta = false;
    let mut preserve_text_depth: usize = 0;
    let mut foreign_ns_depth: usize = 0; // <svg>, <math> — preserve exact tag/attr case!

    while pos < len {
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

        if html[pos..].starts_with("<!--") {
            if let Some(end_rel) = html[pos + 4..].find("-->") {
                pos += 4 + end_rel + 3;
                continue;
            } else {
                break;
            }
        }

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

        let Some(tag_end) = find_tag_end(html, pos) else {
            out.push_str(&html[pos..]);
            break;
        };
        let tag_slice = &html[pos..=tag_end];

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
            if matches!(close_name.as_str(), "svg" | "math") {
                foreign_ns_depth = foreign_ns_depth.saturating_sub(1);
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

        if tag_name_lower == "body" && !injected_meta {
            out.push_str(&format!(r#"<meta name="nw-dyn" content="{nonce}">"#));
            if cfg.strength != DynamicStrength::Light {
                out.push_str(&format!("<!--{}-->", rng.gen_nonce_hex(6)));
            }
            injected_meta = true;
        }

        let (rewritten_tag, script_info) = rewrite_open_tag(
            tag_slice,
            &tag_name_lower,
            &mut rng,
            attr_pct,
            cfg.protect_js,
            shuffle_attrs,
            randomize_case && foreign_ns_depth == 0,
        );
        out.push_str(&rewritten_tag);
        pos = tag_end + 1;

        if tag_name_lower == "head" && !self_closing && !injected_meta {
            out.push_str(&format!(r#"<meta name="nw-dyn" content="{nonce}">"#));
            if cfg.strength != DynamicStrength::Light {
                out.push_str(&format!("<!--{}-->", rng.gen_nonce_hex(6)));
            }
            injected_meta = true;
        }

        if tag_name_lower == "script"
            && !self_closing
            && let Some(close_idx) = find_closing_tag_ci(html, pos, "script")
        {
            let raw_js = &html[pos..close_idx];
            if !script_info.has_src {
                let (is_js, is_mod) = is_js_script_type(script_info.script_type.as_deref());
                if is_js && !raw_js.trim().is_empty() {
                    if let Some(obf_js) = obfuscate_js(raw_js, cfg.strength, cfg.anti_debug, is_mod)
                    {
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

        if tag_name_lower == "style"
            && !self_closing
            && let Some(close_idx) = find_closing_tag_ci(html, pos, "style")
        {
            out.push_str(&html[pos..close_idx]);
            pos = close_idx;
            continue;
        }

        if !self_closing {
            if matches!(
                tag_name_lower.as_str(),
                "pre" | "code" | "textarea" | "noscript" | "template" | "svg"
            ) {
                preserve_text_depth += 1;
            }
            if matches!(tag_name_lower.as_str(), "svg" | "math") {
                foreign_ns_depth += 1;
            }
        }
    }

    if !injected_meta {
        out.push_str(&format!(r#"<!--nw:{nonce}-->"#));
    }

    Some(out)
}

/// Strip comments, strip same-origin SRI, and AST-obfuscate inline `<script>` tags inside HTML
/// BEFORE whole-page encryption (defense in depth: even after decrypting the HTML shell,
/// every inline `<script>` remains deeply AST-obfuscated!).
fn pre_protect_inner_html_for_shell(html: &str, cfg: &SiteDynamicConfig) -> String {
    let mut dummy_rng = PolyRng::new_random();
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 256);
    let mut pos = 0usize;

    while pos < len {
        if bytes[pos] != b'<' {
            let next_lt = html[pos..].find('<').map(|r| pos + r).unwrap_or(len);
            out.push_str(&html[pos..next_lt]);
            pos = next_lt;
            continue;
        }
        if html[pos..].starts_with("<!--") {
            if let Some(end_rel) = html[pos + 4..].find("-->") {
                pos += 4 + end_rel + 3;
                continue;
            } else {
                break;
            }
        }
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
        let Some(tag_end) = find_tag_end(html, pos) else {
            out.push_str(&html[pos..]);
            break;
        };
        let tag_slice = &html[pos..=tag_end];
        if bytes.get(pos + 1) == Some(&b'/') {
            out.push_str(tag_slice);
            pos = tag_end + 1;
            continue;
        }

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

        if tag_name_lower == "script" {
            let (rewritten_tag, script_info) =
                rewrite_open_tag(tag_slice, "script", &mut dummy_rng, 0, cfg.protect_js, false, false);
            out.push_str(&rewritten_tag);
            pos = tag_end + 1;
            if !self_closing
                && let Some(close_idx) = find_closing_tag_ci(html, pos, "script")
            {
                let raw_js = &html[pos..close_idx];
                if !script_info.has_src {
                    let (is_js, is_mod) = is_js_script_type(script_info.script_type.as_deref());
                    if is_js && !raw_js.trim().is_empty() {
                        if let Some(obf_js) =
                            obfuscate_js(raw_js, cfg.strength, cfg.anti_debug, is_mod)
                        {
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
            }
            continue;
        }

        out.push_str(tag_slice);
        pos = tag_end + 1;
    }

    out
}

/// Hardcore Full-Page Encrypted HTML Shell (`HtmlProtectMode::Shell` — surpasses SafeLine Chaos):
/// 1. Pre-obfuscates every inline `<script>` inside the HTML (defense in depth!)
/// 2. Encrypts the entire HTML payload using a fresh per-request dual-stage cipher
///    (Custom URL-safe Base64 + Rolling Stream Feedback + RC4-dropN)
/// 3. Splits ciphertext into 5–8 shuffled shards scattered across randomized `<meta>`, `<template>`,
///    and `<script type="application/octet-stream">` DOM nodes interleaved with fake decoy shards
/// 4. Generates an anti-hook (`Document.prototype.{open,write,close}.call`) & environment-key-bound
///    bootloader script and compiles IT through the full Extreme Oxc AST obfuscator!
/// Zero original HTML tags/text/URLs in wire response, zero `eval()`, zero WAF branding!
pub fn obfuscate_html_shell(html: &str, cfg: &SiteDynamicConfig) -> Option<String> {
    if html.trim().is_empty() {
        return None;
    }

    let inner_html = pre_protect_inner_html_for_shell(html, cfg);
    let mut rng = PolyRng::new_random();
    let cipher = DualCipherParams::new_random(&mut rng);
    let key_bytes: Vec<u8> = cipher.master_key.bytes().collect();
    let enc_payload = cipher.encrypt_bytes(inner_html.as_bytes(), &key_bytes);

    // Split ciphertext into 5..8 non-empty shards (fewer if payload is tiny)
    let shard_count = if enc_payload.len() < 40 {
        2usize
    } else {
        (5 + rng.next_usize(4)).min(enc_payload.len() / 8).max(2)
    };
    let mut shards: Vec<&str> = Vec::with_capacity(shard_count);
    let chunk_size = enc_payload.len().div_ceil(shard_count);
    let mut off = 0;
    while off < enc_payload.len() {
        let end = (off + chunk_size).min(enc_payload.len());
        shards.push(&enc_payload[off..end]);
        off = end;
    }

    // Assign each real shard a randomized carrier element (0=<meta>, 1=<template data-*>, 2=<script octet-stream>)
    struct ShardSpec {
        kind: u8,
        id: String,
        attr: String,
        html_tag: String,
    }
    let mut used_ids: HashSet<String> = HashSet::new();
    let mut next_dom_id = |rng: &mut PolyRng| -> String {
        loop {
            let id_len = 7 + rng.next_usize(4);
            let s = format!("_{}", rng.gen_alpha_key(id_len));
            if used_ids.insert(s.clone()) {
                return s;
            }
        }
    };

    let mut real_specs: Vec<ShardSpec> = Vec::with_capacity(shards.len());
    for shard in &shards {
        let kind = (rng.next_u64() % 3) as u8;
        let id = next_dom_id(&mut rng);
        let attr = format!("data-{}", rng.gen_alpha_key(5).to_ascii_lowercase());
        let html_tag = match kind {
            0 => format!(r#"<meta id="{id}" name="{attr}" content="{shard}">"#),
            1 => format!(r#"<template id="{id}" {attr}="{shard}"></template>"#),
            _ => format!(r#"<script type="application/octet-stream" id="{id}">{shard}</script>"#),
        };
        real_specs.push(ShardSpec {
            kind,
            id,
            attr,
            html_tag,
        });
    }

    // Generate 3..5 realistic fake decoy shards so blind scraping of all <meta>/<template> tags fails!
    let decoy_count = 3 + rng.next_usize(3);
    let mut all_tags: Vec<(bool, String)> = real_specs
        .iter()
        .map(|s| (s.kind == 0, s.html_tag.clone()))
        .collect();
    for _ in 0..decoy_count {
        let kind = (rng.next_u64() % 3) as u8;
        let id = next_dom_id(&mut rng);
        let attr = format!("data-{}", rng.gen_alpha_key(5).to_ascii_lowercase());
        let fake_len = 24 + rng.next_usize(48);
        let mut fake_bytes = vec![0u8; fake_len];
        for b in &mut fake_bytes {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        let fake_b64 = custom_b64_encode(&fake_bytes, &cipher.alphabet);
        let tag = match kind {
            0 => format!(r#"<meta id="{id}" name="{attr}" content="{fake_b64}">"#),
            1 => format!(r#"<template id="{id}" {attr}="{fake_b64}"></template>"#),
            _ => format!(r#"<script type="application/octet-stream" id="{id}">{fake_b64}</script>"#),
        };
        all_tags.push((kind == 0, tag));
    }

    // Shuffle all real + decoy DOM carriers!
    rng.shuffle(&mut all_tags);
    let head_carriers: String = all_tags
        .iter()
        .filter(|(in_head, _)| *in_head)
        .map(|(_, t)| t.as_str())
        .collect();
    let body_carriers: String = all_tags
        .iter()
        .filter(|(in_head, _)| !*in_head)
        .map(|(_, t)| t.as_str())
        .collect();

    // Build clean bootloader JS (then compile it through our Extreme AST obfuscator!)
    let mk_mask = 37 + (rng.next_u64() % 180) as u8;
    let masked_key: Vec<String> = key_bytes.iter().map(|b| (b ^ mk_mask).to_string()).collect();
    let alphabet_str = std::str::from_utf8(&cipher.alphabet).unwrap();
    let stream_inv_js = cipher.emit_js_stream_inverse("o", "\"length\"");

    let mut shard_collect_js = String::new();
    for spec in &real_specs {
        match spec.kind {
            0 => shard_collect_js.push_str(&format!(
                "raw += document.getElementById(\"{}\").getAttribute(\"content\");",
                spec.id
            )),
            1 => shard_collect_js.push_str(&format!(
                "raw += document.getElementById(\"{}\").getAttribute(\"{}\");",
                spec.id, spec.attr
            )),
            _ => shard_collect_js.push_str(&format!(
                "raw += document.getElementById(\"{}\").textContent;",
                spec.id
            )),
        }
    }

    // When `anti_debug` is true, bind decryption key to genuine non-webdriver browser + native
    // unhooked `Document.prototype.write` & `Function.prototype.toString` (silently corrupts key if hooked/automated!)
    let env_poison_js = if cfg.anti_debug {
        r#"
  var envMask = 0;
  if (typeof window !== "object" || typeof document !== "object") envMask ^= 0x5a;
  if (typeof navigator === "object" && navigator.webdriver === true) envMask ^= 0x3c;
  if (window.__nightmare || window._phantom || window.callPhantom || document.__selenium_unwrapped) envMask ^= 0x71;
  try {
    var nativeSig = Function.prototype.toString.call(Document.prototype.write);
    if (nativeSig.indexOf("native code") < 0) envMask ^= 0x69;
    var fnSig = Function.prototype.toString.call(Function.prototype.toString);
    if (fnSig.indexOf("native code") < 0) envMask ^= 0x27;
  } catch (_e) {
    envMask ^= 0x42;
  }
"#
    } else {
        "var envMask = 0;"
    };

    let boot_js = format!(
        r#"(function () {{
  var raw = "";
  {shard_collect_js}
  var ab = "{alphabet_str}";
  var o = [], b = 0, t = 0, i = 0, v;
  for (; i < raw.length; i++) {{
    v = ab.indexOf(raw.charAt(i));
    if (v < 0) continue;
    b = (b << 6) | v;
    t += 6;
    if (t >= 8) {{
      t -= 8;
      o.push((b >> t) & 255);
    }}
  }}
  {stream_inv_js}
  {env_poison_js}
  var mk = [{mk_list}];
  var kb = [];
  for (var ki = 0; ki < mk.length; ki++) {{
    kb.push((mk[ki] ^ {mk_mask}) ^ envMask);
  }}
  var kl = kb.length, s = [], j = 0, tmp, u = [], n = 0, p = 0, c, html = "";
  for (i = 0; i < 256; i++) s[i] = i;
  for (i = 0; i < 256; i++) {{
    j = (j + s[i] + kb[i % kl]) & 255;
    tmp = s[i]; s[i] = s[j]; s[j] = tmp;
  }}
  i = 0; j = 0;
  for (var q = 0; q < {drop_n}; q++) {{
    i = (i + 1) & 255;
    j = (j + s[i]) & 255;
    tmp = s[i]; s[i] = s[j]; s[j] = tmp;
  }}
  for (; n < o.length; n++) {{
    i = (i + 1) & 255;
    j = (j + s[i]) & 255;
    tmp = s[i]; s[i] = s[j]; s[j] = tmp;
    u.push(o[n] ^ s[(s[i] + s[j]) & 255]);
  }}
  while (p < u.length) {{
    c = u[p++];
    if (c < 128) html += String.fromCharCode(c);
    else if ((c & 224) === 192 && p < u.length) html += String.fromCharCode(((c & 31) << 6) | (u[p++] & 63));
    else if ((c & 240) === 224 && p + 1 < u.length) html += String.fromCharCode(((c & 15) << 12) | ((u[p++] & 63) << 6) | (u[p++] & 63));
    else if ((c & 248) === 240 && p + 2 < u.length) {{
      var cp = (((c & 7) << 18) | ((u[p++] & 63) << 12) | ((u[p++] & 63) << 6) | (u[p++] & 63)) - 65536;
      html += String.fromCharCode(55296 | (cp >> 10), 56320 | (cp & 1023));
    }}
  }}
  var dp = typeof Document !== "undefined" && Document.prototype ? Document.prototype : document;
  dp.open.call(document);
  dp.write.call(document, html);
  dp.close.call(document);
}})();"#,
        mk_list = masked_key.join(","),
        drop_n = cipher.drop_n,
    );

    // Compile the shell bootloader through our full Oxc AST obfuscator!
    let boot_strength = match cfg.strength {
        DynamicStrength::Light => DynamicStrength::Standard,
        DynamicStrength::Standard => DynamicStrength::Aggressive,
        DynamicStrength::Aggressive | DynamicStrength::Extreme => DynamicStrength::Extreme,
    };
    let obf_boot = obfuscate_js(&boot_js, boot_strength, cfg.anti_debug, false)?;
    let safe_boot = obf_boot
        .replace("</script", "<\\/script")
        .replace("</SCRIPT", "<\\/SCRIPT");

    Some(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">{head_carriers}</head><body>{body_carriers}<script>{safe_boot}</script></body></html>"
    ))
}

/// Public HTML dynamic obfuscation entrypoint (dispatches `Entity` vs `Shell` mode).
pub fn obfuscate_html(html: &str, cfg: &SiteDynamicConfig) -> Option<String> {
    match cfg.html_mode {
        HtmlProtectMode::Entity => obfuscate_html_entity(html, cfg),
        HtmlProtectMode::Shell => obfuscate_html_shell(html, cfg),
    }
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

pub fn gzip_compress_fast(data: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(data.len() / 2), Compression::fast());
    encoder.write_all(data).ok()?;
    encoder.finish().ok()
}

pub fn client_accepts_gzip(accept_encoding: Option<&str>) -> bool {
    let Some(ae) = accept_encoding else {
        return false;
    };
    for part in ae.split(',') {
        let mut iter = part.split(';');
        let coding = iter.next().unwrap_or("").trim().to_ascii_lowercase();
        if coding == "gzip" || coding == "x-gzip" {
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
// 7. Comprehensive Unit + Real Node/V8 Semantic Equivalence & Shell Tests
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
    fn test_dual_cipher_all_four_stream_modes_roundtrip() {
        let mut rng = PolyRng::new_random();
        for mode in 0..4u8 {
            let mut cipher = DualCipherParams::new_random(&mut rng);
            cipher.stream_mode = mode;
            let key = b"masterkey123456789_extra";
            for sample in [
                "",
                "a",
                "ab",
                "abc",
                "hello world",
                "你好，NanoWAF 极限动态混淆 🚀🔥!",
                "document.querySelectorAll('button')",
            ] {
                let enc = cipher.encrypt_bytes(sample.as_bytes(), key);
                assert!(!enc.contains('<') && !enc.contains('>') && !enc.contains('"'));
                let dec = cipher.decrypt_str(&enc, key);
                assert_eq!(
                    std::str::from_utf8(&dec).unwrap(),
                    sample,
                    "Failed roundtrip for stream_mode={mode}"
                );
            }
        }
    }

    #[test]
    fn test_js_polymorphic_obfuscation_all_strengths_and_v8_equivalence() {
        let complex_js = r#"
"use strict";
const SECRET_API = "/api/v2/admin/billing/super-secret";
let counter = 0;

function init() {
  var name = "Mozilla 中文 🚀";
  function displayName() {
    return "Hello: " + name;
  }
  return displayName();
}

function branchLogic(x, flag) {
  let acc = (x ^ 0x55) | (x & 0x0f);
  if (flag && x > 5) {
    const bonus = acc + 10;
    acc = bonus * 2;
  } else if (x === 3) {
    acc = acc - 7;
  } else {
    acc = acc ^ 0x33;
  }
  const big = (12345678901234567890n ^ 0xff00ffn) | (15n & 6n);
  return { acc, big: big.toString() };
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

const trickyObj = { valueOf() { return 999; }, toString() { return "CUSTOM_TOSTRING"; } };
const tplCheck = `val=${trickyObj}`;

function tag(strings, ...vals) {
  return strings.raw[0] + "|" + vals[0];
}
const taggedOut = tag`raw\nline${42}`;

const base = { inherited: 77 };
const child = { __proto__: base, own: 11 };

function destructureTest(input) {
  const { alpha, beta = 5 } = input;
  const result = { alpha, beta };
  return result.alpha + result.beta;
}

function defaultParamSafety(a = 10 + 20, b = a * 2) {
  return a + b;
}

const g = new Greeter("Hi");
const deepChain = { a: { b: { c: () => "CHAIN_OK" } } };
const nullChain = null;
const out = {
  init: init(),
  b1: branchLogic(10, true),
  b2: branchLogic(3, false),
  b3: branchLogic(2, false),
  total: computeTotal([{ price: 10 }, { price: 15 }, {}]),
  greet: g.greet("Alice"),
  tplCheck,
  taggedOut,
  proto: child.inherited + child.own,
  destr: destructureTest({ alpha: 12 }),
  defParam: defaultParamSafety(),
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
            DynamicStrength::Extreme,
        ] {
            let obf1 = obfuscate_js(complex_js, strength, false, false)
                .expect("obfuscate_js must succeed");
            let obf2 = obfuscate_js(complex_js, strength, false, false)
                .expect("obfuscate_js must succeed 2nd time");

            assert_ne!(obf1, obf2, "Must produce polymorphic output ({strength:?})");
            assert!(!obf1.contains("eval("), "Must NOT use eval()");
            assert!(!obf1.contains("atob("), "Must NOT use atob()");
            assert!(!obf1.contains("/api/v2/admin/billing"), "API path leaked in {strength:?}");
            assert!(!obf1.contains("Mozilla"), "String literal leaked in {strength:?}");
            assert!(!obf1.contains("stringify"), "Property name leaked in {strength:?}");
            // Runtime itself must NOT leak plain method names like indexOf / charCodeAt / shift!
            assert!(!obf1.contains(".indexOf("), "Runtime indexOf leaked in {strength:?}");
            assert!(!obf1.contains(".charCodeAt("), "Runtime charCodeAt leaked in {strength:?}");
            assert!(!obf1.contains(".shift("), "Runtime shift leaked in {strength:?}");
            // Static `"0|1|2"` CFF split order must be completely gone!
            assert!(!obf1.contains("0|1|2"), "Old static CFF order leaked in {strength:?}");

            let actual1 = run_node_script(&obf1).unwrap();
            let actual2 = run_node_script(&obf2).unwrap();
            assert_eq!(actual1, expected, "Runtime mismatch for {strength:?} run 1");
            assert_eq!(actual2, expected, "Runtime mismatch for {strength:?} run 2");
        }
    }

    #[test]
    fn test_js_es_module_obfuscation_and_node_v8_execution() {
        let esm_js = r#"
import{join}from"node:path";
const hiddenSecret = "ESM_TOP_SECRET_KEY_99";
function internalHelper(a, b) {
  const joined = join(a, b);
  return `${joined}::${hiddenSecret}`;
}
export function publicApi(x) {
  const localVal = x * 3 + 1;
  if (x > 5) {
    return { val: localVal, path: internalHelper("foo", "bar"), hasMeta: Boolean(import.meta.url) };
  }
  return { val: 0, path: "", hasMeta: false };
}
const exportedLater = 42;
export { exportedLater };
export default function () { return "default-ok"; }
console.log(JSON.stringify({ api: publicApi(7), later: exportedLater }));
"#;
        let expected = run_node_module(esm_js).expect("node ESM must work");

        for strength in [
            DynamicStrength::Standard,
            DynamicStrength::Aggressive,
            DynamicStrength::Extreme,
        ] {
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
        let js = r#"
function dynamicEvalScope() {
  const localSecretVar = 12345;
  return eval("localSecretVar + 1");
}
console.log(dynamicEvalScope());
"#;
        let expected = run_node_script(js).unwrap();
        let obf = obfuscate_js(js, DynamicStrength::Extreme, false, false).unwrap();
        let actual = run_node_script(&obf).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_cryptographic_anti_beautify_key_binding() {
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
console.log(new Sub().greet("NanoHardcore"));
"#;
        let expected = run_node_script(js).unwrap();
        let obf = obfuscate_js(js, DynamicStrength::Extreme, true, false).unwrap();
        assert!(!obf.contains("eval("));
        assert!(obf.contains("debugger"));
        // Normal minified execution succeeds identically!
        assert_eq!(run_node_script(&obf).unwrap(), expected);

        // Simulate an attacker beautifying the probe function at the end (inserting whitespace/newline):
        // Because the probe function's `.toString()` FNV-1a hash IS mixed into the RC4 key itself,
        // beautifying silently corrupts decryption (no `if` branch to patch out!).
        let last_fn = obf.rfind("function ").expect("probe function must be appended");
        let beautified = format!(
            "{}{}",
            &obf[..last_fn],
            obf[last_fn..].replace("{return ", " {\n  return ")
        );
        assert_ne!(beautified, obf);
        let out_after = Command::new("node").arg("-e").arg(&beautified).output().unwrap();
        let stdout_after = String::from_utf8_lossy(&out_after.stdout);
        assert_ne!(
            stdout_after, expected,
            "Cryptographic key-bound anti-beautify must corrupt beautified execution"
        );
    }

    #[test]
    fn test_html_entity_mode_inline_ast_and_sri() {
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
            html_mode: HtmlProtectMode::Entity,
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
        assert!(!out1.contains("document.write"));
        assert!(!out1.contains("Secret Product Page"));
        assert!(!out1.contains("secret developer comment"));
        assert!(!out1.contains("/admin/login"));
        assert!(!out1.contains("Hello World!"));
        assert!(!out1.contains("sha384-abc123"));
        assert!(out1.contains("sha384-keepme"));
        assert!(out1.contains(r#"{"untouched":true}"#));
        assert!(out1.contains("function displayAlert"));
    }

    #[test]
    fn test_html_encrypted_shell_mode_decryption_and_anti_webdriver_in_node() {
        let html = r#"<!doctype html>
<html>
<head>
  <title>Top Secret Financial Portal</title>
  <!-- internal debug note -->
  <script src="/assets/bundle.js" integrity="sha384-localonly"></script>
  <script src="https://cdn.example.com/sdk.js" integrity="sha384-keepcdn"></script>
</head>
<body>
  <h1>Confidential Q4 Revenue: $99,888,777 🚀</h1>
  <form action="/api/v9/internal/wire-transfer" method="POST">
    <input name="account" placeholder="IBAN">
  </form>
  <script>
    function calcBonus(x) { return "BONUS:" + (x * 7); }
    globalThis.__INLINE_RESULT = calcBonus(6);
  </script>
</body>
</html>"#;

        let cfg = SiteDynamicConfig {
            enabled: true,
            protect_html: true,
            protect_js: true,
            html_mode: HtmlProtectMode::Shell,
            strength: DynamicStrength::Extreme,
            anti_debug: false,
            ..Default::default()
        };

        let shell1 = obfuscate_html(html, &cfg).unwrap();
        let shell2 = obfuscate_html(html, &cfg).unwrap();
        assert_ne!(shell1, shell2, "Shell HTML must be polymorphic per request");

        // Wire response must contain ZERO original HTML tags, text, URLs, or plaintext `document.write`/`eval`!
        assert!(!shell1.contains("Top Secret Financial Portal"));
        assert!(!shell1.contains("Confidential Q4 Revenue"));
        assert!(!shell1.contains("/api/v9/internal/wire-transfer"));
        assert!(!shell1.contains("<form"));
        assert!(!shell1.contains("IBAN"));
        assert!(!shell1.contains("document.write"));
        assert!(!shell1.contains("eval("));
        assert!(!shell1.contains("SafeLine"));
        assert!(!shell1.contains("NanoWAF"));

        // Extract bootloader script & simulate a real browser DOM in Node V8 to verify bit-exact reconstruction!
        let harness = r#"
const html = process.env.SHELL_HTML;
const nodes = new Map();
for (const m of html.matchAll(/<meta id="([^"]+)" name="[^"]+" content="([^"]*)">/g)) {
  nodes.set(m[1], { getAttribute: (a) => a === "content" ? m[2] : null, textContent: "" });
}
for (const m of html.matchAll(/<template id="([^"]+)" (data-[^=]+)="([^"]*)"><\/template>/g)) {
  nodes.set(m[1], { getAttribute: (a) => a === m[2] ? m[3] : null, textContent: "" });
}
for (const m of html.matchAll(/<script type="application\/octet-stream" id="([^"]+)">([^<]*)<\/script>/g)) {
  nodes.set(m[1], { getAttribute: () => null, textContent: m[2] });
}
let captured = "";
let instanceHookHit = false;
function FakeDocument() {}
FakeDocument.prototype.open = function() { captured = ""; };
const rawWrite = function(s) { captured += s; };
// `.bind()` produces `[native code]` under `Function.prototype.toString.call(...)` just like real browser DOM methods!
FakeDocument.prototype.write = process.env.HOOK_PROTO === "1"
  ? function(s) { captured += s; }
  : rawWrite.bind(null);
FakeDocument.prototype.close = function() {};
FakeDocument.prototype.getElementById = function(id) { return nodes.get(id) || null; };
globalThis.Document = FakeDocument;
globalThis.document = new FakeDocument();
if (process.env.HOOK_INSTANCE === "1") {
  globalThis.document.write = function() { instanceHookHit = true; };
}
globalThis.window = globalThis;
Object.defineProperty(globalThis, "navigator", {
  value: { webdriver: process.env.WEBDRIVER === "1" },
  configurable: true,
  writable: true,
});

const bootMatch = html.match(/<script>([\s\S]+)<\/script><\/body>/);
if (!bootMatch) throw new Error("Bootloader script not found");
(new Function(bootMatch[1]))();
if (instanceHookHit) throw new Error("Naive document.write instance hook should have been bypassed!");
process.stdout.write(captured);
process.exit(0);
"#;

        let out = Command::new("node")
            .env("SHELL_HTML", &shell1)
            .env("WEBDRIVER", "0")
            .env("HOOK_INSTANCE", "1")
            .arg("-e")
            .arg(harness)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "Shell bootloader failed in Node DOM harness: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let decrypted_html = String::from_utf8(out.stdout).unwrap();
        assert!(decrypted_html.contains("Top Secret Financial Portal"));
        assert!(decrypted_html.contains("Confidential Q4 Revenue: $99,888,777 🚀"));
        assert!(decrypted_html.contains("/api/v9/internal/wire-transfer"));
        assert!(!decrypted_html.contains("internal debug note"), "Comments must be stripped");
        assert!(!decrypted_html.contains("sha384-localonly"), "Same-origin SRI must be stripped");
        assert!(decrypted_html.contains("sha384-keepcdn"), "CDN SRI must be preserved");
        // Defense in depth: EVEN AFTER decrypting the shell HTML, inline `<script>` is STILL obfuscated!
        assert!(
            !decrypted_html.contains("BONUS:"),
            "Inline <script> inside decrypted shell HTML must STILL be AST-obfuscated!"
        );

        // Execute the inline `<script>` extracted from the decrypted HTML and verify exact runtime result!
        let inline_start = decrypted_html.rfind("<script>").unwrap() + "<script>".len();
        let inline_end = decrypted_html[inline_start..].find("</script>").unwrap() + inline_start;
        let inline_js = &decrypted_html[inline_start..inline_end];
        let check_inline = format!("{inline_js};console.log(globalThis.__INLINE_RESULT);");
        assert_eq!(run_node_script(&check_inline).unwrap().trim(), "BONUS:42");

        // Now verify `anti_debug: true` shell:
        let cfg_ad = SiteDynamicConfig {
            anti_debug: true,
            ..cfg
        };
        let shell_ad = obfuscate_html(html, &cfg_ad).unwrap();

        // (a) Genuine unhooked non-webdriver browser succeeds cleanly!
        let out_clean = Command::new("node")
            .env("SHELL_HTML", &shell_ad)
            .env("WEBDRIVER", "0")
            .env("HOOK_PROTO", "0")
            .env("HOOK_INSTANCE", "1")
            .arg("-e")
            .arg(harness)
            .output()
            .unwrap();
        assert!(out_clean.status.success());
        assert!(
            String::from_utf8_lossy(&out_clean.stdout).contains("Confidential Q4 Revenue"),
            "Genuine non-webdriver unhooked browser must decrypt anti_debug shell cleanly"
        );

        // (b) Automated browser with `navigator.webdriver === true` gets silently poisoned key!
        let out_wd = Command::new("node")
            .env("SHELL_HTML", &shell_ad)
            .env("WEBDRIVER", "1")
            .env("HOOK_PROTO", "0")
            .arg("-e")
            .arg(harness)
            .output()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&out_wd.stdout).contains("Confidential Q4 Revenue"),
            "Shell with anti_debug must poison decryption under navigator.webdriver=true"
        );

        // (c) Attacker hooking `Document.prototype.write` gets silently poisoned key!
        let out_hook = Command::new("node")
            .env("SHELL_HTML", &shell_ad)
            .env("WEBDRIVER", "0")
            .env("HOOK_PROTO", "1")
            .arg("-e")
            .arg(harness)
            .output()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&out_hook.stdout).contains("Confidential Q4 Revenue"),
            "Shell with anti_debug must poison decryption when Document.prototype.write is hooked"
        );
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
    fn test_real_vite_react_production_bundles_obfuscation_and_v8_syntax() {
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
            if raw.len() > 350 * 1024 {
                continue;
            }
            for strength in [DynamicStrength::Standard, DynamicStrength::Extreme] {
                let t0 = std::time::Instant::now();
                let obf = obfuscate_js(&raw, strength, false, true).unwrap_or_else(|| {
                    panic!(
                        "Failed to obfuscate real Vite bundle {:?} ({strength:?})",
                        path.file_name()
                    )
                });
                let elapsed_ms = t0.elapsed().as_millis();

                let tmp = std::env::temp_dir().join(format!(
                    "nanowaf_obf_check_{}_{}_{:?}.mjs",
                    std::process::id(),
                    checked,
                    strength
                ));
                std::fs::write(&tmp, &obf).unwrap();
                let check = Command::new("node").arg("--check").arg(&tmp).output().unwrap();
                let _ = std::fs::remove_file(&tmp);
                assert!(
                    check.status.success(),
                    "V8 syntax check failed on {:?} ({strength:?}, {} bytes -> {} bytes, {}ms):\n{}",
                    path.file_name(),
                    raw.len(),
                    obf.len(),
                    elapsed_ms,
                    String::from_utf8_lossy(&check.stderr)
                );
            }
            checked += 1;
            if checked >= 5 {
                break;
            }
        }
        assert!(checked >= 3, "Expected to verify at least 3 real Vite JS bundles");
    }
}
