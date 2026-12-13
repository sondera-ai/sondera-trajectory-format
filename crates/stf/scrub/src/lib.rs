//! No-IO credential redaction for raw transcript bytes and decoded
//! text.
//!
//! Redaction runs before a raw unit is kept and before it is normalized, and
//! records which rules fired alongside exact output spans. A typed marker such
//! as `[REDACTED:aws-access-key-id]` still tells policy a credential was there.
//!
//! Rules match decoded text, never JSON escapes: each closed JSON string
//! literal is decoded (zero-copy when unescaped), scrubbed, disambiguated when
//! redacted object keys would collide, and re-encoded in place when changed.
//! Truncated payloads with an unclosed string tail containing escapes have that
//! tail best-effort unescaped before plain-byte scrubbing, and bytes that are
//! not valid JSON are also scrubbed as plain bytes.
//!
//! Coverage is only as good as the patterns.

use regex::{Regex, RegexSet};
use serde::Deserialize;
use sondera_trajectory_transcript::{RedactionDescriptor, RedactionSpan};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

/// The scrub rule set's version, recorded on [`RedactionDescriptor`] and part
/// of each rule id a capture records. Bump it when a pattern changes what it
/// matches.
pub const SCRUB_RULES_VERSION: u32 = 6;

const MAX_NESTED_JSON_DEPTH: u8 = 3;

struct RuleSpec {
    name: &'static str,
    bytes_pattern: &'static str,
    require_leading_boundary: bool,
    require_trailing_boundary: bool,
    has_keep_groups: bool,
}

/// Ordered secret rules. `url-credentials` takes the userinfo up to the last
/// `@` before the first `/`, whitespace, quote or angle bracket, so a password
/// that itself holds an `@` is redacted whole. More contextual envelopes (`pem-private-key`,
/// `pgp-private-key`, `url-credentials`, `aws-secret-access-key`) and specific
/// token formats precede generic `bearer-token` / `basic-auth-header` rules so
/// a credential is redacted once with its most specific marker.
const RULES: [RuleSpec; 18] = [
    RuleSpec {
        name: "pem-private-key",
        bytes_pattern: r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:(?s-u:.)*?-----END [A-Z0-9 ]*PRIVATE KEY-----|(?:\r?\n|[A-Za-z0-9+/=]){24,})",
        require_leading_boundary: false,
        require_trailing_boundary: false,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "pgp-private-key",
        bytes_pattern: r"-----BEGIN PGP PRIVATE KEY BLOCK-----(?:(?s-u:.)*?-----END PGP PRIVATE KEY BLOCK-----|(?:\r?\n|[A-Za-z0-9+/=: \t-]){24,})",
        require_leading_boundary: false,
        require_trailing_boundary: false,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "url-credentials",
        bytes_pattern: r#"(?P<keep>(?i:https?|postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?|amqps?|s?ftp)://)(?-u:[^\s/:@"'<>\[\]]*):(?-u:[^\s/"'<>]+)(?P<tail>@)"#,
        require_leading_boundary: true,
        require_trailing_boundary: false,
        has_keep_groups: true,
    },
    RuleSpec {
        name: "aws-secret-access-key",
        bytes_pattern: r#"(?P<keep>(?i:aws[_-]?secret[_-]?access[_-]?key)['"]?\s*[:=]\s*['"]?)[A-Za-z0-9/+=]{40}"#,
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: true,
    },
    RuleSpec {
        name: "aws-access-key-id",
        bytes_pattern: r"(?:AKIA|ASIA)[0-9A-Z]{16}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "github-token",
        bytes_pattern: r"gh[pousr]_[A-Za-z0-9]{36,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "github-fine-grained",
        bytes_pattern: r"github_pat_[A-Za-z0-9_]{60,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "gitlab-token",
        bytes_pattern: r"glpat-[A-Za-z0-9_\-]{20,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "slack-token",
        bytes_pattern: r"xox[abprs]-[A-Za-z0-9-]{10,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "api-secret-key",
        bytes_pattern: r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "gcp-api-key",
        bytes_pattern: r"AIza[0-9A-Za-z_\-]{35}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "gcp-oauth-token",
        bytes_pattern: r"ya29\.[0-9A-Za-z_\-]{20,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "huggingface-token",
        bytes_pattern: r"hf_[A-Za-z0-9]{30,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "npm-token",
        bytes_pattern: r"npm_[A-Za-z0-9]{36}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "pypi-token",
        bytes_pattern: r"pypi-[A-Za-z0-9_\-]{50,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "jwt-token",
        bytes_pattern: r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "bearer-token",
        bytes_pattern: r"(?i:bearer)\s+[A-Za-z0-9._\-+/=]{24,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
    RuleSpec {
        name: "basic-auth-header",
        bytes_pattern: r"(?i:basic)[ \t]+[A-Za-z0-9+/=]{8,}",
        require_leading_boundary: true,
        require_trailing_boundary: true,
        has_keep_groups: false,
    },
];

struct CompiledRule<R> {
    spec: &'static RuleSpec,
    regex: R,
}

/// One compiled rule set over a haystack type: `regex::Regex` for decoded
/// text and `regex::bytes::Regex` for bytes that may not be UTF-8.
struct CompiledRules<R, S> {
    each: Vec<CompiledRule<R>>,
    any: S,
}

static TEXT: LazyLock<CompiledRules<Regex, RegexSet>> = LazyLock::new(|| CompiledRules {
    each: RULES
        .iter()
        .map(|spec| CompiledRule {
            spec,
            regex: Regex::new(&text_pattern(spec.bytes_pattern)).expect("scrub rule compiles"),
        })
        .collect(),
    any: RegexSet::new(RULES.iter().map(|spec| text_pattern(spec.bytes_pattern)))
        .expect("scrub rules compile"),
});

static BYTES: LazyLock<CompiledRules<regex::bytes::Regex, regex::bytes::RegexSet>> =
    LazyLock::new(|| CompiledRules {
        each: RULES
            .iter()
            .map(|spec| CompiledRule {
                spec,
                regex: regex::bytes::Regex::new(spec.bytes_pattern).expect("scrub rule compiles"),
            })
            .collect(),
        any: regex::bytes::RegexSet::new(RULES.iter().map(|spec| spec.bytes_pattern))
            .expect("scrub rules compile"),
    });

static AWS_SECRET_KEY_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*aws[_-]?secret[_-]?access[_-]?key\s*$")
        .expect("aws secret key name regex compiles")
});

static AWS_SECRET_KEY_BYTES_HINT: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
    regex::bytes::Regex::new(r"(?i)aws[_-]?secret[_-]?access[_-]?key")
        .expect("aws secret key hint regex compiles")
});

static AWS_SECRET_VALUE_BYTES: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
    regex::bytes::Regex::new(r"[A-Za-z0-9/+=]{40}").expect("aws secret value regex compiles")
});

/// Convert byte-mode non-Unicode groups (`(?-u:...)`, `(?s-u:...)`) to their
/// Unicode-safe equivalents for `regex::Regex`.
fn text_pattern(pattern: &str) -> String {
    pattern.replace("(?s-u:", "(?s:").replace("(?-u:", "(?:")
}

fn empty_descriptor() -> RedactionDescriptor {
    RedactionDescriptor {
        redactor_version: Some(SCRUB_RULES_VERSION),
        ..RedactionDescriptor::default()
    }
}

fn rule_id(name: &str) -> String {
    format!("{name}@v{SCRUB_RULES_VERSION}")
}

fn marker_for(name: &str) -> String {
    format!("[REDACTED:{name}]")
}

/// Recompute `replacements` and deduplicated `rules` (preserving first-seen
/// order) directly from `fired.spans` so subsumed spans never leave stale
/// counts or rules behind.
fn sync_descriptor_from_spans(fired: &mut RedactionDescriptor) {
    fired.redactor_version = Some(SCRUB_RULES_VERSION);
    fired.replacements = u32::try_from(fired.spans.len()).unwrap_or(u32::MAX);
    fired.rules.clear();
    for span in &fired.spans {
        if !fired.rules.contains(&span.rule) {
            fired.rules.push(span.rule.clone());
        }
    }
}

fn contains_aws_secret_value(bytes: &[u8]) -> bool {
    let trimmed = bytes.trim_ascii();
    if trimmed.starts_with(b"[REDACTED:")
        && trimmed.ends_with(b"]")
        && !trimmed[10..trimmed.len() - 1].contains(&b']')
    {
        return false;
    }
    let mut search_pos = 0usize;
    while search_pos <= bytes.len() {
        let Some(m) = AWS_SECRET_VALUE_BYTES.find_at(bytes, search_pos) else {
            return false;
        };
        let leading_ok = m.start() == 0 || !bytes[m.start() - 1].is_ascii_alphanumeric();
        let trailing_ok = m.end() == bytes.len() || !bytes[m.end()].is_ascii_alphanumeric();
        if leading_ok && trailing_ok {
            return true;
        }
        search_pos = m.start() + 1;
    }
    false
}

fn decode_std_base64(token: &[u8]) -> Option<Vec<u8>> {
    if token.is_empty() || token.len() % 4 == 1 {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut trimmed = token;
    let mut pad = 0usize;
    while let Some(&b'=') = trimmed.last() {
        pad += 1;
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if pad > 2 || (pad > 0 && !token.len().is_multiple_of(4)) || trimmed.contains(&b'=') {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    let (chunks, rem) = trimmed.as_chunks::<4>();
    for chunk in chunks {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = val(chunk[2])?;
        let d = val(chunk[3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }
    match rem.len() {
        0 => {}
        2 => {
            let a = val(rem[0])?;
            let b = val(rem[1])?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = val(rem[0])?;
            let b = val(rem[1])?;
            let c = val(rem[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return None,
    }
    Some(out)
}

/// RFC 7617 §2 validation for `basic-auth-header`: require either an HTTP
/// `Authorization` / `Proxy-Authorization` header prefix on the same line, or
/// a Base64 payload that decodes to printable UTF-8 containing a `:` separator
/// (`user-id:password`), preventing false positives on prose like
/// `"basic misunderstanding"`.
fn valid_basic_auth(bytes: &[u8], start: usize, end: usize) -> bool {
    let prefix_window = &bytes[start.saturating_sub(48)..start];
    let same_line = match prefix_window
        .iter()
        .rposition(|&b| b == b'\n' || b == b'\r')
    {
        Some(nl) => &prefix_window[nl + 1..],
        None => prefix_window,
    };
    let trimmed = same_line.trim_ascii_end();
    let trimmed = trimmed
        .strip_suffix(b"\"")
        .or_else(|| trimmed.strip_suffix(b"'"))
        .unwrap_or(trimmed)
        .trim_ascii_end();
    let before_sep = trimmed
        .strip_suffix(b":")
        .or_else(|| trimmed.strip_suffix(b"="))
        .map(|s| s.trim_ascii_end());
    if let Some(hdr) = before_sep {
        let hdr = hdr
            .strip_suffix(b"\"")
            .or_else(|| hdr.strip_suffix(b"'"))
            .unwrap_or(hdr)
            .trim_ascii_end();
        let lower: Vec<u8> = hdr
            .iter()
            .rev()
            .take(20)
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|b| b.to_ascii_lowercase())
            .collect();
        if lower.ends_with(b"authorization") {
            return true;
        }
    }

    let matched = &bytes[start..end];
    let after_scheme = matched.get(5..).unwrap_or_default();
    let token = after_scheme.trim_ascii_start();
    let Some(decoded) = decode_std_base64(token) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return false;
    };
    text.contains(':') && text.len() >= 3 && text.chars().all(|ch| !ch.is_control() || ch == '\t')
}

#[inline]
fn boundaries_ok(bytes: &[u8], start: usize, end: usize, spec: &RuleSpec) -> bool {
    if spec.require_leading_boundary && start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
        return false;
    }
    if spec.require_trailing_boundary && end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
        return false;
    }
    if spec.name == "basic-auth-header" && !valid_basic_auth(bytes, start, end) {
        return false;
    }
    true
}

#[inline]
fn shift_offset(offset: usize, delta: isize) -> usize {
    offset
        .checked_add_signed(delta)
        .expect("redaction span offset stays within bounds")
}

#[inline]
fn signed_len_diff(new_len: usize, old_len: usize) -> isize {
    let new_i = isize::try_from(new_len).expect("replacement length fits in isize");
    let old_i = isize::try_from(old_len).expect("matched length fits in isize");
    new_i - old_i
}

/// One rule match: the whole match, and the part of it the marker replaces
/// (the match less any `keep` prefix and `tail` suffix group).
struct RuleMatch {
    whole: Range<usize>,
    replaced: Range<usize>,
}

impl RuleMatch {
    fn new(whole: Range<usize>, keep_end: Option<usize>, tail_start: Option<usize>) -> Self {
        let replaced = keep_end.unwrap_or(whole.start)..tail_start.unwrap_or(whole.end);
        Self { whole, replaced }
    }
}

/// The ranges of `bytes` one rule replaces, in order. A match that fails its
/// boundary check consumes nothing: the search resumes at `resume_after` of
/// the match's start.
fn accepted_replacements(
    bytes: &[u8],
    spec: &RuleSpec,
    next_match: impl Fn(usize) -> Option<RuleMatch>,
    resume_after: impl Fn(usize) -> usize,
) -> Vec<Range<usize>> {
    let mut accepted = Vec::new();
    let mut search_pos = 0usize;
    while search_pos <= bytes.len() {
        let Some(found) = next_match(search_pos) else {
            break;
        };
        if boundaries_ok(bytes, found.whole.start, found.whole.end, spec) {
            debug_assert!(found.whole.end > found.whole.start);
            search_pos = found.whole.end;
            accepted.push(found.replaced);
        } else {
            search_pos = resume_after(found.whole.start);
        }
    }
    accepted
}

/// Rewrite `fired.spans` for an output in which each of `replaced` (ordered
/// ranges of the input the spans index) became one `marker_len`-byte marker
/// of `spec`: spans before a replacement shift with it, spans it overlaps
/// are dropped, and the marker gets its own span.
fn record_replacements(
    fired: &mut RedactionDescriptor,
    replaced: &[Range<usize>],
    marker_len: usize,
    spec: &RuleSpec,
) {
    let id = rule_id(spec.name);
    let existing = std::mem::take(&mut fired.spans);
    let mut spans = Vec::with_capacity(existing.len() + replaced.len());
    let mut existing = existing.into_iter().peekable();
    let mut delta: isize = 0;
    let shifted = |span: RedactionSpan, delta: isize| RedactionSpan {
        start: shift_offset(span.start, delta),
        end: shift_offset(span.end, delta),
        rule: span.rule,
    };
    for range in replaced {
        while let Some(span) = existing.next_if(|span| span.end <= range.start) {
            spans.push(shifted(span, delta));
        }
        while existing.next_if(|span| span.start < range.end).is_some() {}
        let start = shift_offset(range.start, delta);
        spans.push(RedactionSpan {
            start,
            end: start + marker_len,
            rule: id.clone(),
        });
        delta += signed_len_diff(marker_len, range.len());
    }
    spans.extend(existing.map(|span| shifted(span, delta)));
    fired.spans = spans;
    sync_descriptor_from_spans(fired);
}

/// Apply one compiled text rule with non-consuming boundary checks, returning
/// the rewritten string when at least one match was accepted and updating
/// `fired` (including shifting any pre-existing spans).
fn apply_rule_text(
    current: &str,
    compiled: &CompiledRule<Regex>,
    fired: &mut RedactionDescriptor,
) -> Option<String> {
    let spec = compiled.spec;
    let next_match = |at| {
        if spec.has_keep_groups {
            compiled.regex.captures_at(current, at).map(|caps| {
                let whole = caps.get(0).expect("capture group 0 always exists");
                RuleMatch::new(
                    whole.range(),
                    caps.name("keep").map(|g| g.end()),
                    caps.name("tail").map(|g| g.start()),
                )
            })
        } else {
            let whole = compiled.regex.find_at(current, at)?;
            Some(RuleMatch::new(whole.range(), None, None))
        }
    };
    let next_char = |start: usize| {
        let width = current[start..].chars().next().map_or(1, char::len_utf8);
        start + width
    };
    let replaced = accepted_replacements(current.as_bytes(), spec, next_match, next_char);
    if replaced.is_empty() {
        return None;
    }
    let marker = marker_for(spec.name);
    let mut out = String::with_capacity(current.len());
    let mut copied = 0usize;
    for range in &replaced {
        out.push_str(&current[copied..range.start]);
        out.push_str(&marker);
        copied = range.end;
    }
    out.push_str(&current[copied..]);
    record_replacements(fired, &replaced, marker.len(), spec);
    Some(out)
}

/// Apply one compiled byte rule with non-consuming boundary checks, returning
/// the rewritten bytes when at least one match was accepted and updating
/// `fired` (including shifting any pre-existing spans).
fn apply_rule_bytes(
    current: &[u8],
    compiled: &CompiledRule<regex::bytes::Regex>,
    fired: &mut RedactionDescriptor,
) -> Option<Vec<u8>> {
    let spec = compiled.spec;
    let next_match = |at| {
        if spec.has_keep_groups {
            compiled.regex.captures_at(current, at).map(|caps| {
                let whole = caps.get(0).expect("capture group 0 always exists");
                RuleMatch::new(
                    whole.range(),
                    caps.name("keep").map(|g| g.end()),
                    caps.name("tail").map(|g| g.start()),
                )
            })
        } else {
            let whole = compiled.regex.find_at(current, at)?;
            Some(RuleMatch::new(whole.range(), None, None))
        }
    };
    let replaced = accepted_replacements(current, spec, next_match, |start| start + 1);
    if replaced.is_empty() {
        return None;
    }
    let marker = marker_for(spec.name);
    let mut out = Vec::with_capacity(current.len());
    let mut copied = 0usize;
    for range in &replaced {
        out.extend_from_slice(&current[copied..range.start]);
        out.extend_from_slice(marker.as_bytes());
        copied = range.end;
    }
    out.extend_from_slice(&current[copied..]);
    record_replacements(fired, &replaced, marker.len(), spec);
    Some(out)
}

fn scrub_text_into<'a>(text: &'a str, fired: &mut RedactionDescriptor) -> Cow<'a, str> {
    if !TEXT.any.is_match(text) {
        return Cow::Borrowed(text);
    }
    let matched = TEXT.any.matches(text);
    let mut out = Cow::Borrowed(text);
    for (index, compiled) in TEXT.each.iter().enumerate() {
        if !matched.matched(index) {
            continue;
        }
        if let Some(replaced) = apply_rule_text(&out, compiled, fired) {
            out = Cow::Owned(replaced);
        }
    }
    out
}

/// Scrub decoded text, returning it (borrowed when no rule fired) and the
/// redaction descriptor (including version, deduplicated rules, count, and
/// exact output spans). Use this for a string that is not JSON-encoded, such
/// as a parsed JSON string value.
#[must_use]
pub fn scrub_text(text: &str) -> (Cow<'_, str>, RedactionDescriptor) {
    let mut fired = empty_descriptor();
    let out = scrub_text_into(text, &mut fired);
    (out, fired)
}

/// Scrub bytes with no JSON reading at all, preserving and shifting any
/// pre-existing spans in `fired`.
fn scrub_plain_bytes(input: &[u8], fired: &mut RedactionDescriptor) -> Option<Vec<u8>> {
    let matched = BYTES.any.matches(input);
    if !matched.matched_any() {
        return None;
    }
    let mut out: Option<Vec<u8>> = None;
    for (index, compiled) in BYTES.each.iter().enumerate() {
        if !matched.matched(index) {
            continue;
        }
        let current = out.as_deref().unwrap_or(input);
        if let Some(replaced) = apply_rule_bytes(current, compiled, fired) {
            out = Some(replaced);
        }
    }
    out
}

/// Zero-copy JSON string decoder: borrows directly from the input slice when
/// the literal contains no escape sequences.
#[derive(Deserialize)]
struct BorrowedStr<'a>(#[serde(borrow)] Cow<'a, str>);

struct JsonStringSpan {
    start: usize,
    end: usize,
    scope_id: usize,
    is_key: bool,
}

struct JsonScan {
    spans: Vec<JsonStringSpan>,
    unclosed_start: Option<usize>,
}

fn is_json_object_key(bytes: &[u8], end: usize) -> bool {
    let mut i = end;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    bytes.get(i) == Some(&b':')
}

fn json_object_value_start(bytes: &[u8], key_end: usize) -> Option<usize> {
    let mut i = key_end;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if bytes.get(i) != Some(&b':') {
        return None;
    }
    i += 1;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    (i < bytes.len()).then_some(i)
}

/// Scan `bytes` for every closed JSON string literal (quotes included), its
/// surrounding brace scope and object-key role, plus any unclosed trailing
/// string literal. Does not require `bytes` to be valid JSON.
fn json_string_spans(bytes: &[u8]) -> JsonScan {
    let mut spans = Vec::new();
    let mut unclosed_start = None;
    let mut scope_stack = vec![0usize];
    let mut next_scope = 1usize;
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                scope_stack.push(next_scope);
                next_scope += 1;
                i += 1;
            }
            b'}' => {
                if scope_stack.len() > 1 {
                    scope_stack.pop();
                }
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                let mut escaped = false;
                let mut closed = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        let end = i + 1;
                        let scope_id = *scope_stack.last().expect("root scope exists");
                        spans.push(JsonStringSpan {
                            start,
                            end,
                            scope_id,
                            is_key: is_json_object_key(bytes, end),
                        });
                        i = end;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    unclosed_start = Some(start);
                    break;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    JsonScan {
        spans,
        unclosed_start,
    }
}

fn json_escaped_byte_len(b: u8) -> usize {
    match b {
        b'"' | b'\\' | 0x08 | 0x0C | b'\n' | b'\r' | b'\t' => 2,
        0x00..=0x1F => 6,
        _ => 1,
    }
}

/// Length of `bytes` when escaped as a JSON string body (excluding quotes).
fn json_escaped_bytes_len(bytes: &[u8]) -> usize {
    bytes.iter().copied().map(json_escaped_byte_len).sum()
}

/// Length of `s` when serialized inside a JSON string by `serde_json`
/// (excluding the surrounding quotes).
#[cfg(test)]
fn json_escaped_len(s: &str) -> usize {
    json_escaped_bytes_len(s.as_bytes())
}

/// Append `bytes` escaped for a JSON string body (without surrounding quotes),
/// preserving non-ASCII and arbitrary high bytes verbatim while keeping quotes,
/// backslashes, and control characters safely escaped.
fn push_json_escaped_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1F => {
                use std::fmt::Write as _;
                let mut hex = String::with_capacity(6);
                let _ = write!(hex, "\\u{b:04x}");
                out.extend_from_slice(hex.as_bytes());
            }
            _ => out.push(b),
        }
    }
}

fn append_escaped_spans(
    plain_bytes: &[u8],
    spans: Vec<RedactionSpan>,
    body_base: usize,
    fired: &mut RedactionDescriptor,
) {
    let mut dec_pos = 0usize;
    let mut enc_pos = 0usize;
    for s in spans {
        enc_pos += json_escaped_bytes_len(&plain_bytes[dec_pos..s.start]);
        let out_start = body_base + enc_pos;
        enc_pos += json_escaped_bytes_len(&plain_bytes[s.start..s.end]);
        let out_end = body_base + enc_pos;
        dec_pos = s.end;
        fired.spans.push(RedactionSpan {
            start: out_start,
            end: out_end,
            rule: s.rule,
        });
    }
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    let s = std::str::from_utf8(bytes).ok()?;
    u16::from_str_radix(s, 16).ok()
}

/// Best-effort unescape of a truncated, unclosed JSON string body so escaped
/// credentials (`\uXXXX`, `\/`, `\"`, `\n`, `\t`, `\r`, `\b`, `\f`, `\\`) are
/// visible to plain-byte scrubbing even when the closing quote was cut off.
fn best_effort_unescape_json_tail(tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tail.len());
    let mut i = 0;
    while i < tail.len() {
        if tail[i] != b'\\' {
            out.push(tail[i]);
            i += 1;
            continue;
        }
        if i + 1 >= tail.len() {
            out.push(b'\\');
            break;
        }
        match tail[i + 1] {
            b'"' => {
                out.push(b'"');
                i += 2;
            }
            b'\\' => {
                out.push(b'\\');
                i += 2;
            }
            b'/' => {
                out.push(b'/');
                i += 2;
            }
            b'b' => {
                out.push(0x08);
                i += 2;
            }
            b'f' => {
                out.push(0x0C);
                i += 2;
            }
            b'n' => {
                out.push(b'\n');
                i += 2;
            }
            b'r' => {
                out.push(b'\r');
                i += 2;
            }
            b't' => {
                out.push(b'\t');
                i += 2;
            }
            b'u' if i + 6 <= tail.len() => {
                if let Some(cu) = parse_hex4(&tail[i + 2..i + 6]) {
                    if (0xD800..=0xDBFF).contains(&cu)
                        && i + 12 <= tail.len()
                        && &tail[i + 6..i + 8] == b"\\u"
                        && let Some(lo) = parse_hex4(&tail[i + 8..i + 12])
                        && (0xDC00..=0xDFFF).contains(&lo)
                    {
                        let codepoint =
                            0x10000 + ((u32::from(cu - 0xD800) << 10) | u32::from(lo - 0xDC00));
                        if let Some(ch) = char::from_u32(codepoint) {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            i += 12;
                            continue;
                        }
                    }
                    if let Some(ch) = char::from_u32(u32::from(cu)) {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 6;
                        continue;
                    }
                    out.extend_from_slice(&tail[i..i + 6]);
                    i += 6;
                } else {
                    out.push(b'\\');
                    i += 1;
                }
            }
            _ => {
                out.push(b'\\');
                i += 1;
            }
        }
    }
    out
}

/// Disambiguate a redacted JSON object key so it never collides with another
/// key in the same object scope.
fn disambiguate_object_key(
    candidate: Cow<'_, str>,
    scope_id: usize,
    all_spans: &[JsonStringSpan],
    input: &[u8],
    used_keys: &mut HashMap<usize, HashSet<String>>,
) -> String {
    let scope_keys = used_keys.entry(scope_id).or_insert_with(|| {
        let mut keys = HashSet::new();
        for span in all_spans {
            if span.scope_id == scope_id
                && span.is_key
                && let Ok(BorrowedStr(decoded)) =
                    serde_json::from_slice::<BorrowedStr<'_>>(&input[span.start..span.end])
            {
                keys.insert(decoded.into_owned());
            }
        }
        keys
    });

    let candidate = candidate.into_owned();
    if scope_keys.insert(candidate.clone()) {
        return candidate;
    }

    let mut suffix = 2u32;
    loop {
        let unique = format!("{candidate}#{suffix}");
        if scope_keys.insert(unique.clone()) {
            return unique;
        }
        suffix = suffix.saturating_add(1);
    }
}

/// Append `unchanged` (the input up to and including a string literal's
/// opening quote) and the AWS secret marker in place of the literal's body,
/// closing the literal when `closed`, and record the marker's span.
fn push_aws_secret_marker(
    rebuilt: &mut Vec<u8>,
    unchanged: &[u8],
    closed: bool,
    fired: &mut RedactionDescriptor,
) {
    const RULE: &str = "aws-secret-access-key";
    rebuilt.extend_from_slice(unchanged);
    let start = rebuilt.len();
    rebuilt.extend_from_slice(marker_for(RULE).as_bytes());
    let end = rebuilt.len();
    if closed {
        rebuilt.push(b'"');
    }
    fired.spans.push(RedactionSpan {
        start,
        end,
        rule: rule_id(RULE),
    });
    sync_descriptor_from_spans(fired);
}

/// Scrub every string literal that decodes as a JSON string: decode zero-copy
/// when unescaped, scrub the text, disambiguate colliding object keys, and
/// re-encode the literal when it changed. Handles AWS secret access keys split
/// across a JSON object key/value pair, malformed closed strings with escapes,
/// and truncated unclosed string tails with escapes (re-escaping on write so
/// repeated passes stay idempotent).
fn scrub_json_strings(input: &[u8], fired: &mut RedactionDescriptor) -> Option<Vec<u8>> {
    scrub_json_strings_depth(input, fired, 0)
}

fn scrub_json_strings_depth(
    input: &[u8],
    fired: &mut RedactionDescriptor,
    depth: u8,
) -> Option<Vec<u8>> {
    let scan = json_string_spans(input);
    let mut out: Option<Vec<u8>> = None;
    let mut cursor = 0usize;
    let mut used_keys: HashMap<usize, HashSet<String>> = HashMap::new();
    let mut aws_secret_value_start: Option<usize> = None;

    for span in &scan.spans {
        let is_aws_secret_value = !span.is_key && aws_secret_value_start == Some(span.start);
        aws_secret_value_start = None;

        let literal = &input[span.start..span.end];
        match serde_json::from_slice::<BorrowedStr<'_>>(literal) {
            Ok(BorrowedStr(decoded)) => {
                if span.is_key && AWS_SECRET_KEY_NAME.is_match(&decoded) {
                    aws_secret_value_start = json_object_value_start(input, span.end);
                }

                if is_aws_secret_value && contains_aws_secret_value(decoded.as_bytes()) {
                    let rebuilt = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
                    push_aws_secret_marker(rebuilt, &input[cursor..=span.start], true, fired);
                    cursor = span.end;
                    continue;
                }

                let (clean, pass) = if !span.is_key
                    && depth < MAX_NESTED_JSON_DEPTH
                    && decoded.as_bytes().contains(&b'"')
                    && (decoded.as_bytes().contains(&b'\\')
                        || AWS_SECRET_KEY_BYTES_HINT.is_match(decoded.as_bytes()))
                {
                    let mut nested_fired = empty_descriptor();
                    if let Some(nested_bytes) =
                        scrub_json_strings_depth(decoded.as_bytes(), &mut nested_fired, depth + 1)
                        && let Ok(nested_str) = String::from_utf8(nested_bytes)
                    {
                        let final_nested =
                            scrub_text_into(&nested_str, &mut nested_fired).into_owned();
                        (Cow::Owned(final_nested), nested_fired)
                    } else {
                        scrub_text(&decoded)
                    }
                } else {
                    scrub_text(&decoded)
                };
                if pass.is_empty() {
                    continue;
                }

                let final_text: Cow<'_, str> = if span.is_key {
                    Cow::Owned(disambiguate_object_key(
                        clean,
                        span.scope_id,
                        &scan.spans,
                        input,
                        &mut used_keys,
                    ))
                } else {
                    clean
                };

                let encoded = serde_json::to_vec(final_text.as_ref())
                    .expect("a string serializes to a JSON string");
                let rebuilt = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
                rebuilt.extend_from_slice(&input[cursor..span.start]);
                let encoded_base = rebuilt.len();
                rebuilt.extend_from_slice(&encoded);
                cursor = span.end;

                append_escaped_spans(final_text.as_bytes(), pass.spans, encoded_base + 1, fired);
                sync_descriptor_from_spans(fired);
            }
            Err(_) => {
                let interior = &literal[1..literal.len() - 1];
                let has_backslash = interior.contains(&b'\\');
                if !has_backslash && !is_aws_secret_value && !span.is_key {
                    continue;
                }
                let candidate: Cow<'_, [u8]> = if has_backslash {
                    Cow::Owned(best_effort_unescape_json_tail(interior))
                } else {
                    Cow::Borrowed(interior)
                };
                if span.is_key
                    && let Ok(key_str) = std::str::from_utf8(&candidate)
                    && AWS_SECRET_KEY_NAME.is_match(key_str)
                {
                    aws_secret_value_start = json_object_value_start(input, span.end);
                }
                if is_aws_secret_value && contains_aws_secret_value(&candidate) {
                    let rebuilt = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
                    push_aws_secret_marker(rebuilt, &input[cursor..=span.start], true, fired);
                    cursor = span.end;
                    continue;
                }
                if !has_backslash {
                    continue;
                }
                let mut pass = empty_descriptor();
                if let Some(clean_bytes) = scrub_plain_bytes(&candidate, &mut pass) {
                    let final_bytes: Vec<u8> = if span.is_key
                        && let Ok(clean_str) = std::str::from_utf8(&clean_bytes)
                    {
                        disambiguate_object_key(
                            Cow::Borrowed(clean_str),
                            span.scope_id,
                            &scan.spans,
                            input,
                            &mut used_keys,
                        )
                        .into_bytes()
                    } else {
                        clean_bytes
                    };
                    let rebuilt = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
                    rebuilt.extend_from_slice(&input[cursor..span.start]);
                    rebuilt.push(b'"');
                    let body_base = rebuilt.len();
                    push_json_escaped_bytes(rebuilt, &final_bytes);
                    rebuilt.push(b'"');
                    cursor = span.end;
                    append_escaped_spans(&final_bytes, pass.spans, body_base, fired);
                    sync_descriptor_from_spans(fired);
                }
            }
        }
    }

    if let Some(u_start) = scan.unclosed_start {
        let is_aws_secret_value = aws_secret_value_start == Some(u_start);
        let tail_body = &input[u_start + 1..];
        let has_backslash = tail_body.contains(&b'\\');
        if has_backslash || is_aws_secret_value {
            let candidate: Cow<'_, [u8]> = if has_backslash {
                Cow::Owned(best_effort_unescape_json_tail(tail_body))
            } else {
                Cow::Borrowed(tail_body)
            };
            if is_aws_secret_value && contains_aws_secret_value(&candidate) {
                let rebuilt = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
                push_aws_secret_marker(rebuilt, &input[cursor..=u_start], false, fired);
                cursor = input.len();
            } else if has_backslash {
                let mut tail_fired = empty_descriptor();
                if let Some(clean_tail) = scrub_plain_bytes(&candidate, &mut tail_fired) {
                    let rebuilt = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
                    rebuilt.extend_from_slice(&input[cursor..=u_start]);
                    let tail_base = rebuilt.len();
                    push_json_escaped_bytes(rebuilt, &clean_tail);
                    cursor = input.len();
                    append_escaped_spans(&clean_tail, tail_fired.spans, tail_base, fired);
                    sync_descriptor_from_spans(fired);
                }
            }
        }
    }

    if let Some(rebuilt) = &mut out {
        rebuilt.extend_from_slice(&input[cursor..]);
    }
    out
}

/// Scrub `input`, returning the scrubbed bytes (borrowed when no rule
/// fired) and the redaction descriptor.
///
/// Every closed JSON string literal is scrubbed as its decoded text, so an
/// escape (`\u0067hp_…`, `\/` inside a token) hides nothing and valid JSON
/// stays valid with every other byte unchanged. Truncated unclosed JSON
/// strings with escapes are best-effort unescaped before plain-byte scrubbing,
/// and input that is not valid JSON is scrubbed again as plain bytes so a
/// malformed payload holds no credential either.
#[must_use]
pub fn scrub(input: &[u8]) -> (Cow<'_, [u8]>, RedactionDescriptor) {
    let mut fired = empty_descriptor();
    // Without a backslash every string literal is its own decoded text, so
    // one pass over the bytes proves there is nothing to find unless an
    // AWS secret key name appears in a JSON object pair.
    if !input.contains(&b'\\')
        && !BYTES.any.is_match(input)
        && !AWS_SECRET_KEY_BYTES_HINT.is_match(input)
    {
        return (Cow::Borrowed(input), fired);
    }
    let mut out = match scrub_json_strings(input, &mut fired) {
        Some(clean) => Cow::Owned(clean),
        None => Cow::Borrowed(input),
    };
    if BYTES.any.is_match(&out)
        && serde_json::from_slice::<serde::de::IgnoredAny>(&out).is_err()
        && let Some(clean) = scrub_plain_bytes(&out, &mut fired)
    {
        out = Cow::Owned(clean);
    }
    (out, fired)
}

/// Scrub a JSON value: [`scrub`] over its serialization, so string values,
/// object keys, the keyed AWS secret pair and colliding redacted keys get
/// exactly the bytes path's treatment. Borrowed when nothing was redacted.
/// The descriptor carries no spans, since a value has no byte offsets.
///
/// # Panics
/// Never for a value `serde_json` can serialize: scrubbing valid JSON keeps
/// it valid.
#[must_use]
pub fn scrub_json(value: &serde_json::Value) -> (Cow<'_, serde_json::Value>, RedactionDescriptor) {
    let bytes = serde_json::to_vec(value).expect("a JSON value serializes");
    let (clean, mut fired) = scrub(&bytes);
    fired.spans.clear();
    match clean {
        Cow::Borrowed(_) => (Cow::Borrowed(value), fired),
        Cow::Owned(clean) => (
            Cow::Owned(
                serde_json::from_slice(&clean).expect("scrubbing valid JSON keeps it valid JSON"),
            ),
            fired,
        ),
    }
}

/// Whether [`scrub`] would redact anything in `bytes`.
#[must_use]
pub fn contains_credential(bytes: &[u8]) -> bool {
    !scrub(bytes).1.is_empty()
}

/// Whether [`scrub_text`] would redact anything in `text`.
#[must_use]
pub fn contains_credential_text(text: &str) -> bool {
    !scrub_text(text).1.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_spans_match_markers(output: &[u8], descriptor: &RedactionDescriptor) {
        assert_eq!(descriptor.redactor_version, Some(SCRUB_RULES_VERSION));
        assert_eq!(
            descriptor.spans.len(),
            usize::try_from(descriptor.replacements).unwrap(),
            "span count must match replacement count"
        );
        let mut prev_end = 0usize;
        for span in &descriptor.spans {
            assert!(
                span.start >= prev_end,
                "spans must be sorted and non-overlapping: prev_end={prev_end}, span={span:?}"
            );
            assert!(
                span.end <= output.len(),
                "span out of bounds: {span:?} vs len {}",
                output.len()
            );
            let rule_name = span
                .rule
                .strip_suffix(&format!("@v{SCRUB_RULES_VERSION}"))
                .expect("span rule carries current version suffix");
            assert_eq!(
                &output[span.start..span.end],
                format!("[REDACTED:{rule_name}]").as_bytes(),
                "span bytes did not match marker for {span:?}"
            );
            assert!(descriptor.rules.contains(&span.rule));
            prev_end = span.end;
        }
        let mut expected_rules: Vec<String> = Vec::new();
        for span in &descriptor.spans {
            if !expected_rules.contains(&span.rule) {
                expected_rules.push(span.rule.clone());
            }
        }
        assert_eq!(
            descriptor.rules, expected_rules,
            "descriptor.rules must match deduplicated span rules in first-seen order"
        );
    }

    #[test]
    fn scrub_replaces_inside_json_and_keeps_it_valid() {
        let input = br#"{"cmd":"export AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP && ls"}"#;
        let (out, fired) = scrub(input);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["cmd"],
            "export AWS_ACCESS_KEY_ID=[REDACTED:aws-access-key-id] && ls"
        );
        assert_eq!(fired.replacements, 1);
        assert_spans_match_markers(&out, &fired);
        assert!(!contains_credential(&out));
    }

    #[test]
    fn a_second_pass_finds_nothing() {
        let (once, first) = scrub(b"token ghp_abcdefghijklmnopqrstuvwxyz0123456789AB");
        assert_spans_match_markers(&once, &first);
        let (twice, fired) = scrub(&once);
        assert_eq!(once, twice);
        assert!(fired.is_empty());
        assert_eq!(fired.redactor_version, Some(SCRUB_RULES_VERSION));
    }

    #[test]
    fn pem_does_not_span_json_fields_and_scrubs_within_one_string() {
        let split = br#"{"a":"-----BEGIN PRIVATE KEY-----","b":"-----END PRIVATE KEY-----"}"#;
        let (out, fired) = scrub(split);
        assert!(fired.is_empty());
        let _: serde_json::Value = serde_json::from_slice(&out).unwrap();

        let single = br#"{"key":"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----"}"#;
        let (out, fired) = scrub(single);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["key"], "[REDACTED:pem-private-key]");
        assert_eq!(fired.replacements, 1);
        assert_spans_match_markers(&out, &fired);
        assert!(!contains_credential(&out));
    }

    #[test]
    fn bearer_base64_and_underscore_prefixed_credentials_are_scrubbed_idempotently() {
        let aws = format!("MY_AKIA{}", "ABCDEFGHIJKLMNOP");
        let gh = format!("KEY_ghp_{}", "a".repeat(36));
        let sk = format!("TOKEN_sk-{}", "b".repeat(24));
        let bearer = "AUTH_Bearer YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo+/==";
        let input = format!("{aws} {gh} {sk} {bearer}");
        let (once, fired) = scrub(input.as_bytes());
        let text = std::str::from_utf8(&once).unwrap();
        assert_eq!(
            text,
            "MY_[REDACTED:aws-access-key-id] KEY_[REDACTED:github-token] TOKEN_[REDACTED:api-secret-key] AUTH_[REDACTED:bearer-token]"
        );
        assert_eq!(fired.replacements, 4);
        assert_spans_match_markers(&once, &fired);
        assert!(!contains_credential(&once));

        let (twice, second) = scrub(&once);
        assert_eq!(once, twice);
        assert!(second.is_empty());
    }

    #[test]
    fn json_backspace_escape_before_earer_does_not_corrupt_json() {
        let input = serde_json::json!({
            "text": format!("\u{0008}earer {}", "A".repeat(28))
        });
        let bytes = serde_json::to_vec(&input).unwrap();
        let (out, fired) = scrub(&bytes);
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed, input);
        assert!(fired.is_empty());
        assert!(!contains_credential(&out));
    }

    #[test]
    fn tokens_at_any_escaped_or_unicode_offset_never_survive_decode() {
        let gh = format!("ghp_{}", "a".repeat(36));
        let aws = "AKIAABCDEFGHIJKLMNOP";
        let sk = format!("sk-ant-{}", "b".repeat(24));
        let bearer = format!("Bearer {}", "C".repeat(30));
        let slack = "xoxb-1234567890-abcdef";
        let tokens = [gh.as_str(), aws, sk.as_str(), bearer.as_str(), slack];
        let prefixes = [
            "",
            " ",
            "\n",
            "\t",
            "\r",
            "\u{0008}",
            "\u{000C}",
            "\"",
            "\\",
            "line1\n",
            "key:\t",
            "a\r\n",
            "path\\to\\",
            "json=\"",
        ];
        let suffixes = ["", " ", "\n", "\t", "\"", "\\", "\nline2", "; done"];

        for token in tokens {
            for pre in prefixes {
                for suf in suffixes {
                    let s = format!("{pre}{token}{suf}");
                    let encoded = serde_json::to_vec(&serde_json::json!({ "out": s })).unwrap();
                    let (scrubbed, fired) = scrub(&encoded);
                    assert!(
                        fired.replacements >= 1,
                        "expected scrub to fire for pre={pre:?} token={token:?} suf={suf:?}"
                    );
                    assert_spans_match_markers(&scrubbed, &fired);
                    assert!(!contains_credential(&scrubbed));
                    let decoded: serde_json::Value = serde_json::from_slice(&scrubbed).unwrap();
                    let out_str = decoded["out"].as_str().unwrap();
                    assert!(
                        !out_str.contains(token),
                        "token survived decode for pre={pre:?} suf={suf:?}: {out_str:?}"
                    );
                    assert!(!contains_credential(out_str.as_bytes()));
                }
            }
        }

        // An escaped first byte (`\u0067hp_…`) hides nothing: the leaf is
        // scrubbed as its decoded text.
        let unicode_escaped = format!(r#"{{"out":"prefix \u0067hp_{}"}}"#, "a".repeat(36));
        assert!(contains_credential(unicode_escaped.as_bytes()));
        let (scrubbed, fired) = scrub(unicode_escaped.as_bytes());
        assert_spans_match_markers(&scrubbed, &fired);
        let decoded: serde_json::Value = serde_json::from_slice(&scrubbed).unwrap();
        assert_eq!(decoded["out"], "prefix [REDACTED:github-token]");
        assert!(!contains_credential(&scrubbed));
    }

    #[test]
    fn a_token_split_by_a_json_escape_is_redacted_whole() {
        let input = format!(r#"{{"h":"Bearer {}\/{}"}}"#, "A".repeat(24), "B".repeat(8));
        let (out, fired) = scrub(input.as_bytes());
        assert_spans_match_markers(&out, &fired);
        let decoded: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(decoded["h"], "[REDACTED:bearer-token]");
    }

    #[test]
    fn decoded_text_with_a_backslash_before_a_token_is_scrubbed() {
        let token = format!("ghp_{}", "a".repeat(36));
        let text = format!(r"C:\keys\{token}");
        let (clean, fired) = scrub_text(&text);
        assert_eq!(clean, r"C:\keys\[REDACTED:github-token]");
        assert_eq!(fired.replacements, 1);
        assert_spans_match_markers(clean.as_bytes(), &fired);
        // The same text as a raw, non-JSON payload.
        let (bytes, byte_fired) = scrub(text.as_bytes());
        assert_eq!(bytes.as_ref(), clean.as_bytes());
        assert_spans_match_markers(&bytes, &byte_fired);
    }

    #[test]
    fn non_ascii_neighbours_do_not_hide_a_token() {
        let token = format!("ghp_{}", "a".repeat(36));
        let text = format!("x {token}é");
        let (clean, fired) = scrub_text(&text);
        assert_eq!(clean, "x [REDACTED:github-token]é");
        assert_spans_match_markers(clean.as_bytes(), &fired);

        let invalid_utf8 = [b"\xFF".as_slice(), token.as_bytes(), b"\xFF"].concat();
        let (bytes, fired) = scrub(&invalid_utf8);
        assert_eq!(fired.replacements, 1);
        assert_eq!(bytes.as_ref(), b"\xFF[REDACTED:github-token]\xFF");
        assert_spans_match_markers(&bytes, &fired);
    }

    #[test]
    fn malformed_json_is_scrubbed_inside_and_outside_string_literals() {
        let token = format!("ghp_{}", "a".repeat(36));
        // Truncated: the object never closes.
        let escaped = format!(r#"{{"out":"x \u0067hp_{}","rest":"#, "a".repeat(36));
        let (out, fired) = scrub(escaped.as_bytes());
        assert_eq!(
            out.as_ref(),
            br#"{"out":"x [REDACTED:github-token]","rest":"#
        );
        assert_spans_match_markers(&out, &fired);
        // Truncated inside the string holding the token.
        let open = format!(r#"{{"out":"x {token}"#);
        let (out, fired) = scrub(open.as_bytes());
        assert_eq!(out.as_ref(), br#"{"out":"x [REDACTED:github-token]"#);
        assert_spans_match_markers(&out, &fired);
    }

    #[test]
    fn trailing_underscore_and_hyphen_boundaries_do_not_hide_tokens() {
        let aws = "AKIAABCDEFGHIJKLMNOP_prod";
        let (clean, fired) = scrub_text(aws);
        assert_eq!(clean, "[REDACTED:aws-access-key-id]_prod");
        assert_spans_match_markers(clean.as_bytes(), &fired);

        let gh = format!("ghp_{}_v2", "a".repeat(36));
        let (clean, fired) = scrub_text(&gh);
        assert_eq!(clean, "[REDACTED:github-token]_v2");
        assert_spans_match_markers(clean.as_bytes(), &fired);

        let slack_underscore = "xoxb-1234567890-abcdef_bot";
        let (clean, fired) = scrub_text(slack_underscore);
        assert_eq!(clean, "[REDACTED:slack-token]_bot");
        assert_spans_match_markers(clean.as_bytes(), &fired);

        let slack_hyphen = "xoxb-1234567890-";
        let (clean, fired) = scrub_text(slack_hyphen);
        assert_eq!(clean, "[REDACTED:slack-token]");
        assert_spans_match_markers(clean.as_bytes(), &fired);

        let sk_hyphen = format!("sk-proj-{}-", "x".repeat(20));
        let (clean, fired) = scrub_text(&sk_hyphen);
        assert_eq!(clean, "[REDACTED:api-secret-key]");
        assert_spans_match_markers(clean.as_bytes(), &fired);

        // Adjacent tokens separated by a single punctuation/underscore char
        // must both match without the first consuming the separator.
        let adjacent = "AKIAABCDEFGHIJKLMNOP_AKIA1234567890ABCDEF";
        let (clean, fired) = scrub_text(adjacent);
        assert_eq!(
            clean,
            "[REDACTED:aws-access-key-id]_[REDACTED:aws-access-key-id]"
        );
        assert_eq!(fired.replacements, 2);
        assert_spans_match_markers(clean.as_bytes(), &fired);

        // Longer alphanumeric identifier must not match fixed-length rules.
        let too_long = "AKIAABCDEFGHIJKLMNOPQ";
        assert!(!contains_credential_text(too_long));
        assert!(!contains_credential(too_long.as_bytes()));
    }

    #[test]
    fn expanded_secret_rules_redact_and_are_idempotent() {
        let cases: [(&str, String, &str); 13] = [
            (
                "pgp-private-key",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF...\n-----END PGP PRIVATE KEY BLOCK-----"
                    .to_owned(),
                "[REDACTED:pgp-private-key]",
            ),
            (
                "aws-secret-access-key",
                "aws_secret_access_key: \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"".to_owned(),
                "aws_secret_access_key: \"[REDACTED:aws-secret-access-key]\"",
            ),
            (
                "github-fine-grained",
                format!("github_pat_{}", "A".repeat(60)),
                "[REDACTED:github-fine-grained]",
            ),
            (
                "gitlab-token",
                format!("glpat-{}", "aB1_-".repeat(5)),
                "[REDACTED:gitlab-token]",
            ),
            (
                "gcp-api-key",
                format!("AIza{}", "A".repeat(35)),
                "[REDACTED:gcp-api-key]",
            ),
            (
                "gcp-oauth-token",
                format!("ya29.{}", "a0_-".repeat(8)),
                "[REDACTED:gcp-oauth-token]",
            ),
            (
                "huggingface-token",
                format!("hf_{}", "a".repeat(32)),
                "[REDACTED:huggingface-token]",
            ),
            (
                "npm-token",
                format!("npm_{}", "a".repeat(36)),
                "[REDACTED:npm-token]",
            ),
            (
                "pypi-token",
                format!("pypi-{}", "aB1_-".repeat(12)),
                "[REDACTED:pypi-token]",
            ),
            (
                "jwt-token",
                format!(
                    "eyJ{}.eyJ{}.{}",
                    "a".repeat(16),
                    "b".repeat(16),
                    "c".repeat(16)
                ),
                "[REDACTED:jwt-token]",
            ),
            (
                "basic-auth-header",
                "Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==".to_owned(),
                "Authorization: [REDACTED:basic-auth-header]",
            ),
            (
                "url-credentials",
                "https://alice:s3cr3t@example.com:8443/api".to_owned(),
                "https://[REDACTED:url-credentials]@example.com:8443/api",
            ),
            (
                "url-credentials",
                format!("https://x-access-token:ghp_{}@github.com/org/repo", "a".repeat(36)),
                "https://[REDACTED:url-credentials]@github.com/org/repo",
            ),
        ];

        for (rule, input, expected) in cases {
            assert!(
                contains_credential_text(&input),
                "expected contains_credential_text for {rule}"
            );
            assert!(
                contains_credential(input.as_bytes()),
                "expected contains_credential for {rule}"
            );

            let (text_once, text_fired) = scrub_text(&input);
            assert_eq!(text_once, expected, "text scrub mismatch for {rule}");
            assert_eq!(
                text_fired.rules,
                vec![format!("{rule}@v{SCRUB_RULES_VERSION}")]
            );
            assert_spans_match_markers(text_once.as_bytes(), &text_fired);

            let (text_twice, text_second) = scrub_text(&text_once);
            assert_eq!(
                text_once, text_twice,
                "text scrub not idempotent for {rule}"
            );
            assert!(text_second.is_empty(), "second text pass fired for {rule}");

            let (bytes_once, bytes_fired) = scrub(input.as_bytes());
            assert_eq!(
                std::str::from_utf8(&bytes_once).unwrap(),
                expected,
                "byte scrub mismatch for {rule}"
            );
            assert_spans_match_markers(&bytes_once, &bytes_fired);

            let (bytes_twice, bytes_second) = scrub(&bytes_once);
            assert_eq!(
                bytes_once, bytes_twice,
                "byte scrub not idempotent for {rule}"
            );
            assert!(bytes_second.is_empty(), "second byte pass fired for {rule}");

            // Also verify inside JSON string literals.
            let json_in = serde_json::to_vec(&serde_json::json!({ "v": input })).unwrap();
            let (json_once, json_fired) = scrub(&json_in);
            let parsed: serde_json::Value = serde_json::from_slice(&json_once).unwrap();
            assert_eq!(parsed["v"], expected, "json scrub mismatch for {rule}");
            assert_spans_match_markers(&json_once, &json_fired);

            let (json_twice, json_second) = scrub(&json_once);
            assert_eq!(json_once, json_twice);
            assert!(json_second.is_empty());
        }
    }

    #[test]
    fn ordinary_identifiers_and_urls_without_credentials_are_untouched() {
        let benign = [
            "550e8400-e29b-41d4-a716-446655440000",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "https://example.com:8080/path?email=alice@example.com",
            "https://example.com/users/bob@example.com",
            "FOOAKIAABCDEFGHIJKLMNOP",
            "npm_short",
            "eyJshort.eyJshort.short",
        ];
        for sample in benign {
            assert!(
                !contains_credential_text(sample),
                "false positive on {sample}"
            );
            let (out, fired) = scrub(sample.as_bytes());
            assert!(matches!(out, Cow::Borrowed(_)));
            assert!(fired.is_empty());
        }
    }

    #[test]
    fn borrowed_str_deserializes_unescaped_json_literals_zero_copy() {
        let BorrowedStr(plain) = serde_json::from_slice(br#""plain text""#).unwrap();
        assert!(matches!(plain, Cow::Borrowed("plain text")));

        let BorrowedStr(escaped) = serde_json::from_slice(br#""line1\nline2""#).unwrap();
        assert!(matches!(escaped, Cow::Owned(_)));
        assert_eq!(escaped, "line1\nline2");
    }

    #[test]
    fn duplicate_redacted_json_object_keys_are_disambiguated() {
        let input = br#"{"AKIAABCDEFGHIJKLMNOP":"first","AKIA1234567890ABCDEF":"second","AKIAZYXWVUTSRQPONMLK":"third"}"#;
        let (out, fired) = scrub(input);
        let parsed: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed.len(), 3, "no values may be silently overwritten");
        assert_eq!(parsed["[REDACTED:aws-access-key-id]"], "first");
        assert_eq!(parsed["[REDACTED:aws-access-key-id]#2"], "second");
        assert_eq!(parsed["[REDACTED:aws-access-key-id]#3"], "third");
        assert_eq!(fired.replacements, 3);
        assert_spans_match_markers(&out, &fired);

        // Idempotent on second pass.
        let (twice, second) = scrub(&out);
        assert_eq!(out, twice);
        assert!(second.is_empty());

        // Pre-existing literal marker key in the same object is not overwritten.
        let pre_existing =
            br#"{"AKIAABCDEFGHIJKLMNOP":"redacted","[REDACTED:aws-access-key-id]":"existing"}"#;
        let (out, fired) = scrub(pre_existing);
        let parsed: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed["[REDACTED:aws-access-key-id]"], "existing");
        assert_eq!(parsed["[REDACTED:aws-access-key-id]#2"], "redacted");
        assert_spans_match_markers(&out, &fired);

        // Separate objects keep their own independent scopes.
        let separate = br#"[{"AKIAABCDEFGHIJKLMNOP":1},{"AKIA1234567890ABCDEF":2}]"#;
        let (out, fired) = scrub(separate);
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed[0]["[REDACTED:aws-access-key-id]"], 1);
        assert_eq!(parsed[1]["[REDACTED:aws-access-key-id]"], 2);
        assert_spans_match_markers(&out, &fired);
    }

    #[test]
    fn truncated_unclosed_json_string_with_unicode_escapes_is_scrubbed() {
        let truncated_gh = format!(r#"{{"out":"prefix \u0067hp_{}"#, "a".repeat(36));
        assert!(contains_credential(truncated_gh.as_bytes()));
        let (out, fired) = scrub(truncated_gh.as_bytes());
        assert_eq!(out.as_ref(), br#"{"out":"prefix [REDACTED:github-token]"#);
        assert_eq!(fired.replacements, 1);
        assert_spans_match_markers(&out, &fired);
        assert!(!contains_credential(&out));

        let (twice, second) = scrub(&out);
        assert_eq!(out, twice);
        assert!(second.is_empty());

        // Slash escape splitting a bearer token inside a truncated unclosed string.
        let truncated_bearer = format!(r#"{{"h":"Bearer {}\/{}"#, "A".repeat(24), "B".repeat(8));
        let (out, fired) = scrub(truncated_bearer.as_bytes());
        assert_eq!(out.as_ref(), br#"{"h":"[REDACTED:bearer-token]"#);
        assert_spans_match_markers(&out, &fired);
        assert!(!contains_credential(&out));

        // Truncated unclosed string with escapes but no credential stays borrowed.
        let benign_truncated = br#"{"out":"hello \u0067ood morning\nline2"#;
        let (out, fired) = scrub(benign_truncated);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert!(fired.is_empty());
    }

    #[test]
    fn multi_rule_passes_keep_exact_spans_across_offset_shifts() {
        // Put later-rule token before earlier-rule token so the second rule
        // shifts the first rule's span backwards.
        let input = format!(
            "ghp_{} AKIAABCDEFGHIJKLMNOP https://u:p@host.test/x",
            "a".repeat(36)
        );
        let (out, fired) = scrub_text(&input);
        assert_eq!(
            out,
            "[REDACTED:github-token] [REDACTED:aws-access-key-id] https://[REDACTED:url-credentials]@host.test/x"
        );
        assert_eq!(fired.replacements, 3);
        assert_spans_match_markers(out.as_bytes(), &fired);

        // Also combine closed JSON string redaction with trailing plain-byte redaction.
        let mixed = format!(
            r#"AKIAABCDEFGHIJKLMNOP {{"out":"line1\n\u0067hp_{}"}}"#,
            "a".repeat(36)
        );
        let (out, fired) = scrub(mixed.as_bytes());
        assert_eq!(fired.replacements, 2);
        assert_spans_match_markers(&out, &fired);
        assert!(!contains_credential(&out));
    }

    #[test]
    fn json_escaped_len_matches_serde_json_for_all_ascii_and_utf8() {
        for byte in 0u8..=127 {
            let buf = [byte];
            let s = std::str::from_utf8(&buf).unwrap();
            let encoded = serde_json::to_vec(s).unwrap();
            assert_eq!(
                json_escaped_len(s),
                encoded.len() - 2,
                "mismatch for ASCII byte 0x{byte:02X}"
            );
        }
        let multi = "café 日本語 🚀\n\t\r\u{0001}\"\\/";
        let encoded = serde_json::to_vec(multi).unwrap();
        assert_eq!(json_escaped_len(multi), encoded.len() - 2);
    }

    #[test]
    fn aws_secret_access_key_in_json_object_pair_is_redacted_idempotently() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let cases = [
            format!(r#"{{"AWS_SECRET_ACCESS_KEY":"{secret}"}}"#),
            format!(r#"{{"aws-secret-access-key": "{secret}"}}"#),
            format!(r#"{{"aws_secret_access_key" : "{secret}"}}"#),
            format!(r#"{{"awsSecretAccessKey":"\t{secret}\n"}}"#),
            r#"{"\u0061ws_secret_access_key":"wJalrXUtnFEMI\/K7MDENG\/bPxRfiCYEXAMPLEKEY"}"#
                .to_owned(),
            format!(r#"{{" AWS_SECRET_ACCESS_KEY ":"{secret}"}}"#),
            format!(r#"{{"aws_secret_access_key":"prefix {secret} suffix"}}"#),
        ];
        for raw in cases {
            assert!(
                contains_credential(raw.as_bytes()),
                "expected contains_credential for {raw}"
            );
            let (once, fired) = scrub(raw.as_bytes());
            assert_eq!(fired.replacements, 1);
            assert_eq!(fired.rules, vec![rule_id("aws-secret-access-key")]);
            assert_spans_match_markers(&once, &fired);
            assert!(!contains_credential(&once));
            let parsed: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&once).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(
                parsed.values().next().and_then(serde_json::Value::as_str),
                Some("[REDACTED:aws-secret-access-key]")
            );

            let (twice, second) = scrub(&once);
            assert_eq!(once, twice);
            assert!(second.is_empty());
        }

        // Benign / already-redacted values under the same key remain untouched.
        let benign = br#"{"AWS_SECRET_ACCESS_KEY":"not-a-40-char-secret","aws-secret-access-key":"[REDACTED:aws-secret-access-key]"}"#;
        assert!(!contains_credential(benign));
        let (out, fired) = scrub(benign);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert!(fired.is_empty());

        // Truncated unclosed JSON value under AWS_SECRET_ACCESS_KEY is also redacted.
        let truncated = format!(r#"{{"AWS_SECRET_ACCESS_KEY":"{secret}"#);
        assert!(contains_credential(truncated.as_bytes()));
        let (once, fired) = scrub(truncated.as_bytes());
        assert_eq!(
            once.as_ref(),
            br#"{"AWS_SECRET_ACCESS_KEY":"[REDACTED:aws-secret-access-key]"#
        );
        assert_spans_match_markers(&once, &fired);
        assert!(!contains_credential(&once));
    }

    #[test]
    fn scrub_json_applies_the_bytes_rules_to_a_value() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let token_a = format!("ghp_{}", "a".repeat(36));
        let token_b = format!("ghp_{}", "b".repeat(36));
        let value = serde_json::json!({
            "env": { "aws_secret_access_key": secret, "n": 1.5, "big": 18446744073709551616u128 },
            "list": [format!("token {token_a}"), null, true],
            token_a: "first",
            token_b: "second",
        });
        let (clean, fired) = scrub_json(&value);
        assert_eq!(
            *clean,
            serde_json::json!({
                "env": {
                    "aws_secret_access_key": "[REDACTED:aws-secret-access-key]",
                    "n": 1.5,
                    "big": 18446744073709551616u128
                },
                "list": ["token [REDACTED:github-token]", null, true],
                "[REDACTED:github-token]": "first",
                "[REDACTED:github-token]#2": "second",
            })
        );
        assert_eq!(fired.replacements, 4);
        assert_eq!(
            fired.rules,
            vec![rule_id("aws-secret-access-key"), rule_id("github-token")]
        );
        assert!(fired.spans.is_empty());

        let serialized = serde_json::to_vec(&value).unwrap();
        let (bytes, _) = scrub(&serialized);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            *clean
        );

        let (again, second) = scrub_json(&clean);
        assert!(matches!(again, Cow::Borrowed(_)));
        assert!(second.is_empty());

        let plain = serde_json::json!({ "aws_secret_access_key": "unset", "n": [1, "two"] });
        let (same, none) = scrub_json(&plain);
        assert!(matches!(same, Cow::Borrowed(_)));
        assert_eq!(*same, plain);
        assert!(none.is_empty());
    }

    #[test]
    fn closed_malformed_json_strings_with_escapes_are_scrubbed_idempotently() {
        let invalid_escape = format!(r#"{{"a":"bad\x \u0067hp_{}"}}"#, "a".repeat(36));
        assert!(contains_credential(invalid_escape.as_bytes()));
        let (once, fired) = scrub(invalid_escape.as_bytes());
        assert_eq!(fired.replacements, 1);
        assert_eq!(fired.rules, vec![rule_id("github-token")]);
        assert_spans_match_markers(&once, &fired);
        assert!(!contains_credential(&once));
        assert_eq!(once.as_ref(), br#"{"a":"bad\\x [REDACTED:github-token]"}"#);
        let (twice, second) = scrub(&once);
        assert_eq!(once, twice);
        assert!(second.is_empty());

        // Raw 0x0A control byte inside a closed string alongside an escaped secret.
        let raw_newline = format!("{{\"a\":\"line1\n\\u0067hp_{}\"}}", "b".repeat(36));
        assert!(contains_credential(raw_newline.as_bytes()));
        let (once, fired) = scrub(raw_newline.as_bytes());
        assert_eq!(fired.replacements, 1);
        assert_spans_match_markers(&once, &fired);
        assert!(!contains_credential(&once));
        let parsed: serde_json::Value = serde_json::from_slice(&once).unwrap();
        assert_eq!(parsed["a"], "line1\n[REDACTED:github-token]");

        // Lone surrogate \uD800 alongside an escaped secret.
        let lone_surrogate = format!(r#"{{"a":"\uD800 \u0067hp_{}"}}"#, "c".repeat(36));
        assert!(contains_credential(lone_surrogate.as_bytes()));
        let (once, fired) = scrub(lone_surrogate.as_bytes());
        assert_eq!(fired.replacements, 1);
        assert_spans_match_markers(&once, &fired);
        assert!(!contains_credential(&once));
        let (twice, second) = scrub(&once);
        assert_eq!(once, twice);
        assert!(second.is_empty());

        // Invalid UTF-8 byte alongside an escaped secret.
        let invalid_utf8 = [
            br#"{"a":""#.as_slice(),
            &[0xFF],
            format!(r#" \u0067hp_{}"}}"#, "d".repeat(36)).as_bytes(),
        ]
        .concat();
        assert!(contains_credential(&invalid_utf8));
        let (once, fired) = scrub(&invalid_utf8);
        assert_eq!(fired.replacements, 1);
        assert_spans_match_markers(&once, &fired);
        assert!(!contains_credential(&once));
        let (twice, second) = scrub(&once);
        assert_eq!(once, twice);
        assert!(second.is_empty());
    }

    #[test]
    fn truncated_unclosed_json_string_with_escaped_backslash_is_idempotent() {
        let input = format!(
            r#"{{"out":"\\u0067hp_{} \u0067hp_{}"#,
            "a".repeat(36),
            "b".repeat(36)
        );
        assert!(contains_credential(input.as_bytes()));
        let (once, first) = scrub(input.as_bytes());
        assert_eq!(first.replacements, 1);
        assert_eq!(first.rules, vec![rule_id("github-token")]);
        assert_spans_match_markers(&once, &first);
        assert!(!contains_credential(&once));

        let (twice, second) = scrub(&once);
        assert_eq!(once, twice);
        assert_eq!(second.replacements, 0);
        assert!(second.is_empty());

        // Escaped quotes inside an unclosed tail stay escaped so outer quotes stay balanced.
        let with_quotes = format!(r#"{{"out":"say \"hi\" \u0067hp_{}"#, "e".repeat(36));
        let (once, first) = scrub(with_quotes.as_bytes());
        assert_eq!(
            once.as_ref(),
            br#"{"out":"say \"hi\" [REDACTED:github-token]"#
        );
        assert_spans_match_markers(&once, &first);
        assert!(!contains_credential(&once));
        let (twice, second) = scrub(&once);
        assert_eq!(once, twice);
        assert!(second.is_empty());
    }

    #[test]
    fn subsumed_nested_private_key_blocks_keep_replacements_and_rules_in_sync() {
        let nested = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\
            -----BEGIN PRIVATE KEY-----\n\
            MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n\
            -----END PRIVATE KEY-----\n\
            -----END PGP PRIVATE KEY BLOCK-----";

        let (text_out, text_desc) = scrub_text(nested);
        assert_eq!(text_out, "[REDACTED:pgp-private-key]");
        assert_eq!(text_desc.replacements as usize, text_desc.spans.len());
        assert_eq!(text_desc.replacements, 1);
        assert_eq!(text_desc.rules, vec![rule_id("pgp-private-key")]);
        assert_spans_match_markers(text_out.as_bytes(), &text_desc);

        // Malformed JSON where a closed JSON string inside a PGP block is scrubbed
        // first, then subsumed by the outer plain-byte PGP rule.
        let malformed_json = format!(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\
             {{\"inner\":\"ghp_{}\"}}\n\
             -----END PGP PRIVATE KEY BLOCK-----",
            "a".repeat(36)
        );
        let (bytes_out, bytes_desc) = scrub(malformed_json.as_bytes());
        assert_eq!(bytes_out.as_ref(), b"[REDACTED:pgp-private-key]");
        assert_eq!(bytes_desc.replacements as usize, bytes_desc.spans.len());
        assert_eq!(bytes_desc.replacements, 1);
        assert_eq!(bytes_desc.rules, vec![rule_id("pgp-private-key")]);
        assert_spans_match_markers(&bytes_out, &bytes_desc);
        assert!(!contains_credential(&bytes_out));
    }

    #[test]
    fn url_credentials_covers_database_broker_ftp_and_password_only_uris() {
        let cases = [
            (
                "postgres://user:pass@host/db",
                "postgres://[REDACTED:url-credentials]@host/db",
            ),
            (
                "postgresql://admin:s3cr3t@db.internal:5432/prod?sslmode=require",
                "postgresql://[REDACTED:url-credentials]@db.internal:5432/prod?sslmode=require",
            ),
            (
                "mysql://root:pw123@127.0.0.1:3306/app",
                "mysql://[REDACTED:url-credentials]@127.0.0.1:3306/app",
            ),
            (
                "redis://:pass@host:6379/0",
                "redis://[REDACTED:url-credentials]@host:6379/0",
            ),
            (
                "rediss://default:tok@cache.example.com:6380",
                "rediss://[REDACTED:url-credentials]@cache.example.com:6380",
            ),
            (
                "mongodb://u:p@mongo.local:27017/db",
                "mongodb://[REDACTED:url-credentials]@mongo.local:27017/db",
            ),
            (
                "mongodb+srv://u:p@cluster0.example.net/db",
                "mongodb+srv://[REDACTED:url-credentials]@cluster0.example.net/db",
            ),
            (
                "amqp://guest:guest@broker:5672/",
                "amqp://[REDACTED:url-credentials]@broker:5672/",
            ),
            (
                "amqps://svc:secret@broker:5671/vhost",
                "amqps://[REDACTED:url-credentials]@broker:5671/vhost",
            ),
            (
                "ftp://user:pass@files.example.com/pub",
                "ftp://[REDACTED:url-credentials]@files.example.com/pub",
            ),
            (
                "sftp://user:pass@files.example.com/pub",
                "sftp://[REDACTED:url-credentials]@files.example.com/pub",
            ),
            (
                "https://:token@example.com/api",
                "https://[REDACTED:url-credentials]@example.com/api",
            ),
            (
                "postgres://app:p@ssw0rd@db.internal/prod",
                "postgres://[REDACTED:url-credentials]@db.internal/prod",
            ),
            (
                "mysql://root:a@b@c@@127.0.0.1:3306/app?owner=x@y.test",
                "mysql://[REDACTED:url-credentials]@127.0.0.1:3306/app?owner=x@y.test",
            ),
            (
                "see \"redis://svc:p@ss@cache.internal\" and ops@example.com",
                "see \"redis://[REDACTED:url-credentials]@cache.internal\" and ops@example.com",
            ),
        ];

        for (input, expected) in cases {
            assert!(contains_credential_text(input), "missed {input}");
            let (out, desc) = scrub_text(input);
            assert_eq!(out, expected, "mismatch for {input}");
            assert_eq!(desc.rules, vec![rule_id("url-credentials")]);
            assert_spans_match_markers(out.as_bytes(), &desc);
            assert!(!contains_credential_text(&out));
            let (again, second) = scrub_text(&out);
            assert_eq!(again, out);
            assert!(second.is_empty());

            let (bytes, bytes_desc) = scrub(input.as_bytes());
            assert_eq!(
                bytes.as_ref(),
                expected.as_bytes(),
                "bytes mismatch for {input}"
            );
            assert_spans_match_markers(&bytes, &bytes_desc);
            assert!(!contains_credential(&bytes));
        }

        for benign in [
            "mailto:a@b",
            "https://example.com/users/alice@example.com",
            "https://example.com:8080/path?notify=a@b.test",
            "https://example.com:8080/path",
            "postgres://db.internal:5432/prod",
            "redis://cache.internal:6379/0",
            "mongodb+srv://cluster0.example.net/db",
            "https://alice@example.com/profile",
            "https://:@example.com/empty",
        ] {
            assert!(
                !contains_credential_text(benign),
                "false positive on {benign}"
            );
            let (out, desc) = scrub(benign.as_bytes());
            assert!(matches!(out, Cow::Borrowed(_)));
            assert!(desc.is_empty());
        }
    }

    #[test]
    fn basic_auth_requires_rfc7617_header_or_userid_password_base64() {
        for benign in [
            "Banning Mythos represents a basic misunderstanding of AI cybersecurity",
            "share/terminfo/6c/linux-basic\n/tmp/miniforge/pkgs/ncurses-6.5",
            "# Test basic encoding/decoding\nprint('ok')",
            "basic implementation/tests/unit_suite",
        ] {
            assert!(
                !contains_credential_text(benign),
                "false positive on {benign:?}"
            );
            let (out, desc) = scrub(benign.as_bytes());
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "should not rewrite {benign:?}"
            );
            assert!(desc.is_empty());
        }

        // Valid bare RFC 7617 base64 (`admin:s3cr3t` -> `YWRtaW46czNjcjN0`) and header-prefixed basic auth.
        for secret in [
            "Basic YWRtaW46czNjcjN0",
            "Authorization: Basic dXNlcjpwYXNz",
            "Proxy-Authorization: Basic AAAAAAAAAAAAAAAA",
        ] {
            assert!(contains_credential_text(secret), "missed {secret:?}");
            let (out, desc) = scrub_text(secret);
            assert!(out.contains("[REDACTED:basic-auth-header]"), "got {out}");
            assert_eq!(desc.rules, vec![rule_id("basic-auth-header")]);
            assert_spans_match_markers(out.as_bytes(), &desc);
            let (again, second) = scrub_text(&out);
            assert_eq!(again, out);
            assert!(second.is_empty());
        }
    }

    #[test]
    fn double_encoded_json_arguments_and_truncated_pem_are_scrubbed() {
        // Double-encoded JSON string carrying a Unicode-escaped GitHub token.
        let inner = format!(r#"{{"token":"\u0067hp_{}"}}"#, "A".repeat(36));
        let outer = serde_json::json!({
            "name": "http_request",
            "arguments": inner,
        })
        .to_string();
        let (clean, desc) = scrub(outer.as_bytes());
        let clean_str = std::str::from_utf8(&clean).unwrap();
        assert!(
            clean_str.contains("[REDACTED:github-token]"),
            "got {clean_str}"
        );
        assert!(!clean_str.contains(&"A".repeat(36)));
        assert_eq!(desc.rules, vec![rule_id("github-token")]);
        assert_spans_match_markers(&clean, &desc);
        let parsed: serde_json::Value = serde_json::from_slice(&clean).unwrap();
        let inner_parsed: serde_json::Value =
            serde_json::from_str(parsed["arguments"].as_str().unwrap()).unwrap();
        assert_eq!(inner_parsed["token"], "[REDACTED:github-token]");
        let (again, second) = scrub(&clean);
        assert_eq!(again.as_ref(), clean.as_ref());
        assert!(second.is_empty());

        // Truncated PEM private key missing its END footer.
        let truncated_pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA{}\n",
            "A".repeat(48)
        );
        let (pem_clean, pem_desc) = scrub_text(&truncated_pem);
        assert!(
            pem_clean.contains("[REDACTED:pem-private-key]"),
            "got {pem_clean}"
        );
        assert!(!pem_clean.contains("MIIEpAIBAAKCAQEA"));
        assert_eq!(pem_desc.rules, vec![rule_id("pem-private-key")]);
        assert_spans_match_markers(pem_clean.as_bytes(), &pem_desc);
        let (again, second) = scrub_text(&pem_clean);
        assert_eq!(again, pem_clean);
        assert!(second.is_empty());
    }
}
