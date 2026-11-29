//! Write-policy evaluation — gun's four disjuncts, ported exactly.
//!
//! A certificate's `w` claim is a list of *lexes*. A write is permitted when
//! **any** lex admits the `(path, key)` pair; when no lex admits it, the
//! certificate does not authorise the write and gun answers
//! `"Certificate verification fail."`
//!
//! The authoritative logic is `gun/sea/index.js:108`:
//!
//! ```js
//! if ((String.match(path, lex['#']) && String.match(key, lex['.']))
//!  || (!lex['.'] && String.match(path, lex['#']))
//!  || (!lex['#'] && String.match(key, lex['.']))
//!  || String.match((path ? path + '/' + key : key), lex['#'] || lex))
//! ```
//!
//! # `#` and `.` belong to the CALLER, not to `String.match`
//!
//! `String.match` only understands `= * > <`. `#` (a path predicate) and `.`
//! (a key predicate) are split out here, by the caller, exactly as gun does.
//! Passing a lex containing only `#` to [`lex_match`] would match nothing,
//! because `#` is not in its key set.
//!
//! # The sharp trap: the same policy, opposite verdicts
//!
//! Disjunct 4 tests `path + '/' + key`, or `key` alone when the soul has no
//! `/`. So a bare-string policy `"shared/thing"` — which parses to
//! `{'=': "shared/thing"}` — admits:
//!
//! - soul `~pub/shared`, key `thing` → path `shared` → candidate `shared/thing` → **allowed**
//! - soul `~pub/shared/thing`, key `thing` → path `shared/thing` → candidate `shared/thing/thing` → **denied**
//!
//! Same certificate, same policy string, opposite verdicts, decided purely by
//! how many segments the soul has. That is gun's behaviour and it is reproduced
//! here rather than corrected, because a policy author's intent is not ours to
//! infer.

use super::certify::CertError;
use super::lex::{Lex, lex_match, match_exact};

/// The `w` claim of a certificate, normalised into lexes.
///
/// Normalisation mirrors `gun/sea/index.js:106`:
/// an array is used as-is, an object or a bare string becomes a one-element
/// list, and **anything else becomes an empty list** — which admits nothing,
/// because the evaluation loop never runs. A `w` of `null`, a number or a
/// boolean therefore denies every write rather than being ignored.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    pub lexes: Vec<Lex>,
}

impl Policy {
    /// Parse a certificate's `w` claim.
    ///
    /// Returns a [`Policy`] with an empty `lexes` for a `w` of any type other
    /// than array / object / string, matching gun's `[]` fallback. That is not
    /// an error at parse time — it becomes [`CertError::NoMatchingPolicy`] when
    /// evaluated, which is the same verdict with a reason attached at the point
    /// it is known.
    pub fn from_json(v: &serde_json::Value) -> Result<Self, CertError> {
        use serde_json::Value as JsonValue;
        let raw: Vec<&JsonValue> = match v {
            JsonValue::Array(items) => items.iter().collect(),
            JsonValue::Object(_) | JsonValue::String(_) => vec![v],
            _ => Vec::new(),
        };

        let mut lexes = Vec::with_capacity(raw.len());
        for item in raw {
            lexes.push(Lex::from_json(item)?);
        }
        Ok(Policy { lexes })
    }
}

/// The `path` of a soul: everything after the first `/`, or `""`.
///
/// Mirrors `gun/sea/index.js:104`:
/// `soul.indexOf('/') > -1 ? soul.replace(soul.substring(0, soul.indexOf('/') + 1), '') : ''`.
pub fn path_of(soul: &str) -> &str {
    match soul.find('/') {
        Some(idx) => &soul[idx + 1..],
        None => "",
    }
}

/// JS truthiness for an optional string slot: absent or empty is falsy.
fn js_truthy(slot: &Option<String>) -> bool {
    matches!(slot, Some(s) if !s.is_empty())
}

/// Evaluate a policy against a `(soul, key)` write by a given putter.
///
/// `path` must come from [`path_of`].
///
/// # Errors
///
/// - [`CertError::NoMatchingPolicy`] — no lex admitted the pair.
/// - [`CertError::PlusRuleViolated`] — a lex admitted the pair, but its `+`
///   rule required the putter's key to appear in `path` or `key` and it does
///   not.
pub fn policy_allows(
    policy: &Policy,
    path: &str,
    key: &str,
    putter: &str,
) -> Result<(), CertError> {
    for lex in &policy.lexes {
        if !lex_matches_pair(lex, path, key) {
            continue;
        }

        // `lex['+'] && lex['+'].indexOf('*') > -1 && path && path.indexOf(certificant) == -1 && key.indexOf(certificant) == -1`
        //
        // Note `path` in that conjunction is JS truthiness: an EMPTY path makes
        // the whole rule vacuous, so a soul with no `/` bypasses the
        // puts-must-contain-the-putter check entirely. Faithful, and asserted in
        // `cert_plus_rule_vacuous_empty_path`.
        if let Some(plus) = lex.plus.as_deref() {
            if !plus.is_empty()
                && plus.contains('*')
                && !path.is_empty()
                && !path.contains(putter)
                && !key.contains(putter)
            {
                return Err(CertError::PlusRuleViolated);
            }
        }

        return Ok(());
    }

    Err(CertError::NoMatchingPolicy)
}

/// The four disjuncts of `gun/sea/index.js:108` for one lex.
fn lex_matches_pair(lex: &Lex, path: &str, key: &str) -> bool {
    // D1 — `#` AND `.` both present, and both match their target.
    if js_truthy(&lex.predicate)
        && js_truthy(&lex.relation)
        && match_exact(path, lex.predicate.as_deref().unwrap_or(""))
        && match_exact(key, lex.relation.as_deref().unwrap_or(""))
    {
        return true;
    }

    // D2 — `.` absent/empty, and `#` matches the path.
    if !js_truthy(&lex.relation) && match_exact(path, lex.predicate.as_deref().unwrap_or("")) {
        return true;
    }

    // D3 — `#` absent/empty, and `.` matches the key.
    if !js_truthy(&lex.predicate) && match_exact(key, lex.relation.as_deref().unwrap_or("")) {
        return true;
    }

    // D4 — the whole `(path / key)` candidate against `lex['#'] || lex`.
    //
    // `path` is recomputed from the SOUL by gun, but this function only
    // receives the derived path, so the `path ? path + '/' + key : key`
    // ternary is reproduced by testing the path's emptiness. The joined form
    // is only allocated on the branch that needs it.
    let joined;
    let candidate: &str = if path.is_empty() {
        key
    } else {
        joined = joint(path, key);
        &joined
    };

    match lex.predicate.as_deref().filter(|s| !s.is_empty()) {
        // `#` present and truthy ⇒ `lex['#']` is a bare string, which gun turns
        // into `{'=': s}` ⇒ EXACT only. It does NOT become a prefix.
        Some(p) => match_exact(candidate, p),
        // `#` absent/falsy ⇒ the whole lex object is the pattern.
        None => lex_match(candidate, lex),
    }
}

/// `path + "/" + key`, on the stack for the common short case.
fn joint(path: &str, key: &str) -> String {
    let mut s = String::with_capacity(path.len() + 1 + key.len());
    s.push_str(path);
    s.push('/');
    s.push_str(key);
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(w: serde_json::Value) -> Policy {
        Policy::from_json(&w).expect("well-formed w")
    }

    // ── path_of ───────────────────────────────────────────────────────────

    #[test]
    fn path_is_everything_after_the_first_slash() {
        assert_eq!(path_of("~pub/shared"), "shared");
        assert_eq!(path_of("~pub/shared/thing"), "shared/thing");
        assert_eq!(path_of("~pub"), "", "no '/' means an empty path");
        assert_eq!(path_of("~pub/"), "", "a trailing slash means an empty path");
        assert_eq!(path_of(""), "");
    }

    // ── The four disjuncts ────────────────────────────────────────────────

    /// D4 with a bare string: exact match on `path + '/' + key`.
    #[test]
    fn d4_bare_string_matches_the_joint_form() {
        let p = policy(json!("shared/thing"));
        assert!(policy_allows(&p, "shared", "thing", "putter").is_ok());
        assert!(policy_allows(&p, "shared", "other", "putter").is_err());
    }

    /// ⚠️ The sharp trap: the SAME policy gives OPPOSITE verdicts depending
    /// purely on how many segments the soul has.
    ///
    /// `~owner/shared` + key `thing` → path `shared` → candidate `shared/thing` → ALLOW.
    /// `~owner/shared/thing` + key `thing` → path `shared/thing` → candidate
    /// `shared/thing/thing` → DENY.
    ///
    /// Faithful to gun; not corrected, because inferring the policy author's
    /// intent is not ours to do.
    #[test]
    fn d4_bare_string_verdict_depends_on_soul_depth() {
        let p = policy(json!("shared/thing"));
        assert!(
            policy_allows(&p, path_of("~owner/shared"), "thing", "putter").is_ok(),
            "a two-segment soul admits it"
        );
        assert!(
            policy_allows(&p, path_of("~owner/shared/thing"), "thing", "putter").is_err(),
            "a three-segment soul does not — same policy, opposite verdict"
        );
    }

    /// D2: `#` alone is an EXACT path match (gun passes `lex['#']` as a bare
    /// string, which String.match treats as `{'=': s}`).
    #[test]
    fn d2_hash_is_an_exact_path_match() {
        let p = policy(json!({"#": "shared"}));
        assert!(policy_allows(&p, "shared", "anything", "putter").is_ok());
        assert!(
            policy_allows(&p, "shared/deeper", "anything", "putter").is_err(),
            "'#' is exact, not a prefix"
        );
    }

    /// D3: `.` alone is an EXACT key match.
    #[test]
    fn d3_dot_is_an_exact_key_match() {
        let p = policy(json!({".": "thing"}));
        assert!(policy_allows(&p, "anypath", "thing", "putter").is_ok());
        assert!(policy_allows(&p, "anypath", "other", "putter").is_err());
    }

    /// D1: `#` AND `.` together must BOTH match.
    #[test]
    fn d1_hash_and_dot_must_both_match() {
        let p = policy(json!({"#": "shared", ".": "thing"}));
        assert!(policy_allows(&p, "shared", "thing", "putter").is_ok());
        assert!(policy_allows(&p, "shared", "other", "putter").is_err());
        assert!(policy_allows(&p, "other", "thing", "putter").is_err());
    }

    /// A `*` prefix lex admits a prefix of the joint form.
    #[test]
    fn star_prefix_admits_the_joint_form() {
        let p = policy(json!({"*": "shared/"}));
        assert!(policy_allows(&p, "shared", "thing", "putter").is_ok());
        assert!(policy_allows(&p, "shared", "deeper/thing", "putter").is_ok());
        assert!(policy_allows(&p, "other", "thing", "putter").is_err());
    }

    /// A `w` of any type other than array/object/string normalises to an empty
    /// list, so the loop never runs and nothing is admitted.
    #[test]
    fn w_wrong_type_admits_nothing() {
        for w in [json!(null), json!(42), json!(true)] {
            let p = policy(w.clone());
            assert!(p.lexes.is_empty(), "w={} must normalise to no lexes", w);
            assert_eq!(
                policy_allows(&p, "shared", "thing", "putter"),
                Err(CertError::NoMatchingPolicy),
                "w={} must admit nothing",
                w
            );
        }
    }

    /// An empty array admits nothing, and an empty object lex admits nothing.
    #[test]
    fn empty_w_admits_nothing() {
        assert_eq!(
            policy_allows(&policy(json!([])), "p", "k", "u"),
            Err(CertError::NoMatchingPolicy)
        );
        assert_eq!(
            policy_allows(&policy(json!({})), "p", "k", "u"),
            Err(CertError::NoMatchingPolicy)
        );
    }

    /// A malformed lex inside `w` fails at PARSE time, not at evaluation —
    /// which is what lets an audit log distinguish "badly formed certificate"
    /// from "policy did not admit this path".
    #[test]
    fn malformed_lex_fails_at_parse() {
        assert_eq!(
            Policy::from_json(&json!([42])),
            Err(CertError::MalformedLex)
        );
        assert_eq!(
            Policy::from_json(&json!({"*": 42})),
            Err(CertError::MalformedLex)
        );
    }

    // ── The `+` rule ──────────────────────────────────────────────────────

    /// `+` containing `*` requires the putter's key to appear in the path or
    /// the key, when the path is non-empty.
    #[test]
    fn cert_plus_rule_violated() {
        let p = policy(json!({"*": "shared/", "+": "*"}));
        assert!(
            policy_allows(&p, "shared/alice", "thing", "alice").is_ok(),
            "the putter appears in the path"
        );
        assert!(
            policy_allows(&p, "shared", "alice-thing", "alice").is_ok(),
            "the putter appears in the key"
        );
        assert_eq!(
            policy_allows(&p, "shared", "thing", "alice"),
            Err(CertError::PlusRuleViolated),
            "the putter appears in neither"
        );
    }

    /// ⚠️ AN EMPTY PATH MAKES THE `+` RULE VACUOUS — gun's `&& path` guard is
    /// JS truthiness, so a soul with no `/` skips the containment check
    /// entirely. This test asserts ALLOW, deliberately, because it is what gun
    /// does. Do not "fix" it into a denial without changing the parity record.
    #[test]
    fn cert_plus_rule_vacuous_empty_path() {
        // Both lexes must be able to MATCH, or the `+` rule is never reached.
        // D4 tests `path + '/' + key` when a path exists and `key` alone when
        // it does not, so the two shapes need two prefixes to reach the rule.
        let p = policy(json!([
            {"*": "shared/", "+": "*"},
            {"*": "t", "+": "*"}
        ]));

        // Control: the same lex on a NON-empty path reaches the rule and denies.
        assert_eq!(
            policy_allows(&p, "shared", "thing", "alice"),
            Err(CertError::PlusRuleViolated),
            "with a path present the '+' rule bites"
        );

        // And on an empty path gun's `&& path` skips it entirely.
        assert_eq!(
            policy_allows(&p, "", "thing", "alice"),
            Ok(()),
            "gun's `&& path` makes the '+' rule vacuous on an empty path"
        );
    }

    /// A `+` that does not contain `*` is inert.
    #[test]
    fn plus_without_star_is_inert() {
        let p = policy(json!({"*": "shared/", "+": "literal"}));
        assert!(
            policy_allows(&p, "shared", "thing", "nobody").is_ok(),
            "a '+' without '*' imposes no containment requirement"
        );
    }
}
