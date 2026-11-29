//! Lex matching — a faithful port of gun's `String.match`.
//!
//! Gun writes write-policies as *lex* terms: either a bare string (an exact
//! match) or an object using `=`, `*`, `>`, `<`. The authoritative
//! implementation is `gun/src/shim.js:11-27`, which is the copy that
//! actually runs: `src/shim.js` assigns `String.match` at bundle scope, so
//! `sea/index.js:105`'s `String.match = String.match || Gun.text.match` never
//! evaluates its right-hand side, and `Gun.text` is `undefined` in Node.
//!
//! Three copies exist in the tree and two of them disagree. `gun.js:2119+`
//! (`Type.text.match`, the legacy `h.text.match`) includes `o['<']` in its
//! prefix chain; the live shim copy does not. This port follows the live copy.
//!
//! # The two traps that break a naive port
//!
//! **A slot present as `""` is present for the guards and absent for the `||`
//! chains.** `{'*':''}` matches *nothing*: the `||` chain treats `""` as
//! falsy, so the prefix is `undefined`, and the subsequent guard sees
//! `"" !== undefined` and returns `false`. Modelling a slot as
//! `Option<String>` — where `Some("")` is real — and then applying
//! `.filter(|s| !s.is_empty())` to the `||` chains while using plain
//! `.is_some()` for the guards reproduces this exactly.
//!
//! **The prefix comparison is against `tmp`, not `(tmp || '')`.** In the shim,
//! `(tmp||'').length` computes only the *length* of the slice; the comparison
//! is `t.slice(0, len) === tmp`. When `tmp` is `undefined` that is
//! `'' === undefined` → `false`, so an absent prefix does not match
//! everything. Using `unwrap_or("")` here would match every string, which is
//! the permissive direction — the dangerous one.

use super::certify::CertError;
use serde_json::Value as JsonValue;

/// One lex term, modelled from the live shim.
///
/// `Some("")` is a REAL, PRESENT, JS-falsy value. Never normalise it to `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lex {
    /// `=` — exact match, and EXCLUSIVE: if present, nothing else applies.
    pub exact: Option<String>,
    /// `*` — prefix.
    pub star: Option<String>,
    /// `>` — lexicographic greater-or-equal, and the prefix chain's fallback.
    pub gt: Option<String>,
    /// `<` — lexicographic less-or-equal.
    pub lt: Option<String>,
    /// `+` — ignored by `lex_match`; read by `policy_allows`'s `+` rule.
    pub plus: Option<String>,
    /// `#` — consumed by the CALLER (`policy_allows`), never by `lex_match`.
    pub predicate: Option<String>,
    /// `.` — consumed by the CALLER, never by `lex_match`.
    pub relation: Option<String>,
}

impl Lex {
    /// Parse a lex term from a certificate's `w` entry.
    ///
    /// A bare string becomes `{'=': s}` — exact only. `*` inside a string is a
    /// literal, so `"shared/*"` matches only the literal text `shared/*`.
    ///
    /// Unknown keys are ignored, matching gun (`String.match` reads only
    /// `= * > <`, and `check.pub` reads only `# . +`). A *known* key whose
    /// value is not a string is rejected as [`CertError::MalformedLex`]:
    /// gun would coerce it through JS comparison, and reproducing that
    /// coercion faithfully would mean emulating JS truthiness for numbers,
    /// `null` and arrays. A non-string lex value is an attack signal or a
    /// bug; silently coercing it is a second bug layered on the first.
    pub fn from_json(v: &JsonValue) -> Result<Self, CertError> {
        match v {
            JsonValue::String(s) => Ok(Lex {
                exact: Some(s.clone()),
                ..Lex::default()
            }),
            JsonValue::Object(obj) => {
                let mut lex = Lex::default();
                for (k, val) in obj.iter() {
                    let slot = match k.as_str() {
                        "=" => &mut lex.exact,
                        "*" => &mut lex.star,
                        ">" => &mut lex.gt,
                        "<" => &mut lex.lt,
                        "+" => &mut lex.plus,
                        "#" => &mut lex.predicate,
                        "." => &mut lex.relation,
                        _ => continue, // unknown key — gun ignores it
                    };
                    let s = val.as_str().ok_or(CertError::MalformedLex)?;
                    *slot = Some(s.to_string());
                }
                Ok(lex)
            }
            _ => Err(CertError::MalformedLex),
        }
    }
}

/// Exact-match semantics of `String.match(t, "p")`, i.e. `{'=': p}`.
///
/// Returns `false` when the pattern is empty, because the shim computes
/// `tmp = (o['='] || …)` and `""` is falsy, leaving `tmp` undefined; the
/// subsequent `t === undefined` comparison then fails and the `=` guard
/// returns `false`.
pub fn match_exact(candidate: &str, pattern: &str) -> bool {
    !pattern.is_empty() && candidate == pattern
}

/// Faithful port of `String.match`. Total: never fails, only answers.
pub fn lex_match(candidate: &str, lex: &Lex) -> bool {
    // `tmp = (o['='] || o['*'] || o['>'] || o['<'])` — a JS `||` chain, so a
    // slot present as `""` is skipped rather than selected.
    let tmp = lex
        .exact
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| lex.star.as_deref().filter(|s| !s.is_empty()))
        .or_else(|| lex.gt.as_deref().filter(|s| !s.is_empty()))
        .or_else(|| lex.lt.as_deref().filter(|s| !s.is_empty()));

    // `if (t === tmp) return true`
    if tmp == Some(candidate) {
        return true;
    }

    // `if (u !== o['=']) return false` — `=` is EXCLUSIVE. Plain `is_some()`,
    // so a `=` present as `""` still terminates the match here.
    if lex.exact.is_some() {
        return false;
    }

    // `tmp = (o['*'] || o['>']); if (t.slice(0, (tmp||'').length) === tmp)`
    //
    // ⚠️ The comparison is against `tmp`, NOT `(tmp||'')`. `(tmp||'')` only
    // computes the LENGTH. An absent prefix therefore yields `'' === undefined`
    // → false, while a prefix present as `""` yields `'' === ''` → true. That
    // asymmetry is unreachable here because the `||` chain already skipped an
    // empty string, but `starts_with("")` would be `true` and must not be
    // reached by an absent slot.
    let prefix = lex
        .star
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| lex.gt.as_deref().filter(|s| !s.is_empty()));
    if let Some(p) = prefix {
        if candidate.starts_with(p) {
            return true;
        }
    }

    // `if (u !== o['*']) return false` — plain `is_some()`, so `{'*':""}`
    // matches nothing.
    if lex.star.is_some() {
        return false;
    }

    // Both `>` and `<` present: a closed range.
    if lex.gt.is_some() && lex.lt.is_some() {
        return candidate >= lex.gt.as_deref().unwrap_or("")
            && candidate <= lex.lt.as_deref().unwrap_or("");
    }

    // `if (u !== o['>'] && t >= o['>']) return true`
    if let Some(gt) = lex.gt.as_deref() {
        if candidate >= gt {
            return true;
        }
    }

    // `if (u !== o['<'] && t <= o['<']) return true`
    //
    // ⚠️ A lone `<` IS a range, not an exact match: `u` is `undefined`, so
    // `u !== o['<']` is TRUE for any present slot, including `{'<':""}`.
    // Measured against the live shim: `("a", {"<":"c"})` → true,
    // `("", {"<":"c"})` → true, `("mary", {"<":"m"})` → false.
    if let Some(lt) = lex.lt.as_deref() {
        if candidate <= lt {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn lex(v: JsonValue) -> Lex {
        Lex::from_json(&v).expect("well-formed lex")
    }

    // ── Measured, not read ────────────────────────────────────────────────
    //
    // Every expectation below was produced by EXECUTING `String.match` from
    // `gun/src/shim.js` under node (v0.2020.1239). The measured table:
    //
    //   TRUE   (""             , {'<':'c'})
    //   false  ("mary"         , {'<':'m'})
    //   TRUE   ("m"            , {'<':'m'})
    //   TRUE   ("a"            , {'<':'c'})
    //   false  ("z"            , {'<':'c'})
    //   false  (""             , {'=':''})
    //   false  (""             , {'*':''})
    //   false  ("anything"     , {'*':''})
    //   TRUE   ("a/b/c"        , {'*':'a/'})
    //   TRUE   ("shared/thing" , "shared/thing")
    //   false  ("shared/thing/x", "shared/thing")
    //   TRUE   ("shared/*"     , "shared/*")
    //   false  ("shared/other" , "shared/*")
    //   TRUE   ("sid"          , {'*':'s'})
    //   false  ("x"            , {})

    #[test]
    fn lex_bare_string_exact_only() {
        let l = lex(json!("shared/thing"));
        assert!(lex_match("shared/thing", &l), "exact hit must match");
        assert!(
            !lex_match("shared/thing/x", &l),
            "a bare string must never prefix-match"
        );
    }

    #[test]
    fn lex_star_in_a_bare_string_is_literal() {
        let l = lex(json!("shared/*"));
        assert!(lex_match("shared/*", &l), "the literal text must match");
        assert!(
            !lex_match("shared/other", &l),
            "'*' inside a string is a literal, not a wildcard"
        );
    }

    #[test]
    fn lex_prefix_crosses_slash() {
        let l = lex(json!({"*": "a/"}));
        assert!(
            lex_match("a/b/c", &l),
            "a prefix must cross '/' — it is a string prefix, not a path segment"
        );
        assert!(lex_match("a/", &l), "the prefix itself must match");
        assert!(!lex_match("b/a/", &l), "a non-prefix must not match");
        assert!(lex_match("sid", &lex(json!({"*": "s"}))));
    }

    #[test]
    fn lex_empty_star_matches_nothing() {
        let l = lex(json!({"*": ""}));
        assert!(
            !lex_match("", &l),
            "empty star must not match the empty string"
        );
        assert!(
            !lex_match("anything", &l),
            "empty star must not match everything either"
        );
    }

    #[test]
    fn lex_empty_exact_matches_nothing() {
        // `tmp = (o['='] || ...)` skips the falsy "", then the '=' guard fires.
        let l = lex(json!({"= ": ""})); // deliberately NOT the '=' key
        let _ = l;
        let real = Lex {
            exact: Some(String::new()),
            ..Lex::default()
        };
        assert!(
            !lex_match("", &real),
            "'=' present as '' must match nothing"
        );
        assert!(!lex_match("x", &real));
    }

    #[test]
    fn lex_lone_lt_is_a_less_or_equal_bound() {
        let l = lex(json!({"<": "c"}));
        assert!(lex_match("", &l), "measured: '' <= 'c' is TRUE");
        assert!(lex_match("a", &l), "measured: 'a' <= 'c' is TRUE");
        assert!(!lex_match("m", &l), "'m' <= 'c' is FALSE");
        assert!(!lex_match("mary", &l), "measured: 'mary' <= 'c' is FALSE");
        assert!(!lex_match("z", &l), "measured: 'z' <= 'c' is FALSE");

        // And the equality edge, on a bound that admits it.
        let m = lex(json!({"<": "m"}));
        assert!(lex_match("m", &m), "measured: 'm' <= 'm' is TRUE");
    }

    #[test]
    fn lex_exact_is_exclusive() {
        // '=' present and non-matching, while '*' would have matched.
        let l = Lex {
            exact: Some("nope".into()),
            star: Some("a".into()),
            ..Lex::default()
        };
        assert!(
            !lex_match("abc", &l),
            "'=' is exclusive: a present '=' terminates the match"
        );
        assert!(lex_match("nope", &l));
    }

    #[test]
    fn lex_no_question_wildcard() {
        let l = lex(json!({"*": "a?c"}));
        assert!(!lex_match("abc", &l), "'?' is literal, not a char wildcard");
        assert!(
            lex_match("a?cdef", &l),
            "the literal 'a?c' is a valid prefix"
        );
        assert!(
            !lex_match("a/b", &lex(json!({"*": "A/"}))),
            "matching is case sensitive"
        );
    }

    #[test]
    fn lex_empty_matches_nothing() {
        assert!(!lex_match("x", &Lex::default()));
        assert!(!lex_match("", &Lex::default()));
        let unknown = lex(json!({"zzz": "x"}));
        assert!(
            !lex_match("x", &unknown),
            "unknown keys are ignored, not matched"
        );
    }

    #[test]
    fn lex_ignores_caller_keys() {
        let l = lex(json!({"#": "path", ".": "key"}));
        assert!(
            !lex_match("path", &l),
            "'#' is not in lex_match's key set — the caller handles it"
        );
        assert!(!lex_match("key", &l));
    }

    #[test]
    fn lex_gt_is_greater_or_equal() {
        let l = lex(json!({">": "m"}));
        assert!(lex_match("m", &l), "equal must match");
        assert!(lex_match("n", &l), "greater must match");
        assert!(!lex_match("a", &l), "less must not match");
        // '>' also serves as a PREFIX in the shim's second chain.
        assert!(lex_match("mango", &l), "'>' doubles as a prefix probe");
    }

    #[test]
    fn lex_rejects_non_strings() {
        assert_eq!(Lex::from_json(&json!(42)), Err(CertError::MalformedLex));
        assert_eq!(Lex::from_json(&json!(null)), Err(CertError::MalformedLex));
        assert_eq!(
            Lex::from_json(&json!({"*": 42})),
            Err(CertError::MalformedLex),
            "a non-string value on a key gun reads is malformed, not coerced"
        );
        assert_eq!(Lex::from_json(&json!(["a"])), Err(CertError::MalformedLex));
    }

    #[test]
    fn match_exact_empty_pattern_never_matches() {
        assert!(!match_exact("", ""));
        assert!(!match_exact("x", ""));
        assert!(match_exact("x", "x"));
        assert!(!match_exact("xy", "x"));
    }
}
