# BEAM × Gun.js SEA — Divergences from Reference Behaviour

**Status:** live document · authored 2026-11-27 · repo `/home/guan/src/beam` · branch `master` · **§8 re-verified against HEAD `65d5425` on 2026-11-28; §1–§7 against `a89680f`** · crate `beamdb` v0.19.2 · lib name `beam`.

⚠️ **A commit hash in this header is a timestamp, not a fact.** §8 is the section that rots fastest, because a closure changes it and nothing announces the change. Re-read the section you are about to rely on before relying on it.

⚠️ **The gate was landing while this document was written.** Authored against `886a22e`; re-verified section by section against `61231a2` (policy engine) and `a89680f` (wiring). Every BEAM citation below was read at `a89680f`.

**Reference copies measured this session** — see §9. Every Gun citation below is `gun-js/sea/index.js:LINE` at **v0.2020.1239**, except where a line is explicitly attributed to the vendored **v0.2020.1241** copy.

---

## §1 Why this document exists

BEAM targets **byte-level interoperability** with Gun.js SEA, not merely behavioural similarity. A signature BEAM produces must verify under `SEA.verify`; a certificate `SEA.certify` mints must be enforceable by BEAM; a write Gun accepts must be accepted and one Gun rejects must be rejected.

That goal has a consequence: every place BEAM does something *different* is either **a deliberate exception with a stated reason** or **a defect**. There is no third category, and the two are indistinguishable to a reader who arrives later and finds the code doing the odd thing.

This file is the register. If you are about to make BEAM match Gun somewhere listed here, read the entry first — several of these are places where matching Gun would reintroduce a security hole or a silent data loss. Conversely, if you find a divergence that is **not** in this file, that is evidence of a defect, not evidence of a decision.

> **⚠️ STATUS — READ THIS BEFORE ANYTHING ELSE.** **The full T2 gate is SHIPPED, both halves.** The policy engine landed in `61231a2`; the wiring landed in `a89680f feat(message): the write-certificate gate at the graph-owner boundary`.
>
> **Engine:** `src/sea/lex.rs:38` `struct Lex` · `:108` `fn lex_match` · `src/sea/policy.rs:49` `struct Policy` · `:103` `fn policy_allows` · `src/sea/certify.rs:225` `enum Certificants` · `:335` `fn check_cert`. Test attributes: `lex.rs` 13 · `policy.rs` 13 · `certify.rs` 27.
>
> **Wiring:** `src/message.rs:794-829` — the cert branch, reachable only when `*` is present. It verifies the cert under **`key`** (the graph owner) and **not** under the putter (`:808`), parses it (`:810`), then calls `check_cert` with the put's own timestamp as `put_state` (`:816-824`). **The gate sits BEFORE the new-format arm** (`:835`), closing the bypass hazard a gate placed inside the old-format arm would have left open — a hostile top-level `{m,s,"+":…,"*":…}` cannot reach `:836` without passing `:808-824` first.
>
> **⇒ §4, §5, §6 and §7 describe SHIPPED BEHAVIOUR.** They were drafted as ruled intent and are now actual; where a test is named it exists. **Only §8 lists what is still unfixed.**

> **⚠️ CORRECTION LOG.** An earlier revision of this document said the enforcement layer was *"NOT BUILT"* and that §4–§7 were intent only. That was true at `886a22e`, false at `61231a2`, and false again at `a89680f`. **Every claim below was re-verified against the tree at `a89680f`.** The revision is left visible rather than silently rewritten, because a document whose subject is *"don't let a stale claim stand"* should not itself hide one.
>
> **Two further claims of mine were wrong, corrected in place:** the T2 blueprint's ruling R1 (`String.match("", {'<':'c'})` is `false`) is contradicted by measurement and by the landed code — see §5.4; and the brief's assertion that *"the new `check_cert` adopts put-state expiry"* was false when written (the function did not exist) and is true now.

---

## §2 The calibration law

Freeman, verbatim:

> *"if it works for gunjs it must work for beam... the same tests that work for gun must work for beam, verbatim"*
> *"remember we don't want to alter the test criteria if it worked for gun."*

**The default is to match.** Every divergence below is an exception that requires a stated reason, and a reader is entitled to demand that reason of any entry here.

**The method is calibration, not assertion.** Before a test's criteria are relaxed because BEAM fails it, the identical test is run against Gun.js: find the level Gun passes, confirm Gun green, then require BEAM to pass *that* test verbatim. Criteria are never bent for BEAM alone. Failures above Gun's ceiling become documented **BEAM ≥ Gun** data, not test changes.

**Where a divergence is deliberate, both behaviours are pinned.** Gun's actual behaviour gets a test beside BEAM's chosen behaviour, so the divergence cannot drift unrecorded and a future reader cannot "fix" one into the other by accident.

**A divergence is only a guarantee if a test asserts it.** Where an entry below says *not yet pinned*, that entry is a **documented intention**, not a promise the code keeps.

---

## §3 Breaking changes — wire-incompatible with pre-existing BEAM data

These two are shipped, and an operator must know them before upgrading.

### §3.1 Double-hash (commit `4265723`)

**What Gun does.** `gun-js/sea/sign.js:28` computes `var hash = await sha(json)`, then hands that digest to WebCrypto's `sign({name:'ECDSA', hash:{name:'SHA-256'}}, …)`, which hashes it **again**. The covered bytes are therefore `SHA256(SHA256(json))`. `gun-js/sea/verify.js:20` mirrors it: `var hash = await sha(json.m)` then the same call.

**What BEAM did.** `sea::sign` and `sea::verify` passed `message.as_bytes()` straight to `p256`, which implements ES256 and hashes internally — a **single** SHA-256. Neither side could verify the other.

**What BEAM does now.** `src/sea/sign.rs:104-105`:

```rust
let digest = Sha256::digest(message.as_bytes());
let signature: Signature = signing_key.sign(&digest);
```

and `src/sea/verify.rs:142-144` mirrors it on the verify side. Both are pre-hashing and letting `p256` apply the second hash.

**Why.** Full parity, per §2. A "try both" fallback would accept signatures we cannot attribute and would poison the test criteria — the exact thing the calibration law forbids.

**Breaking.** Any artefact signed by BEAM **before** `4265723` no longer verifies under BEAM, and was never Gun-verifiable. CHANGELOG entry required. The break is correct: those artefacts were never interoperable, so nothing that worked has stopped working.

**Pinned.** `sea_sign_matches_gun_double_hash` (`src/sea/verify.rs:558`) · `verify_sync_raw_rejects_single_hash_signature` (`src/sea/verify.rs:445`) — the latter is the adversarial half: it proves single-hash signatures are *refused*, so we did not silently accept both.

### §3.2 Signature base64 alphabet (commit `8fe9a44`)

**What Gun does.** `gun-js/sea/sign.js:31` — `shim.Buffer.from(sig,'binary').toString(opt.encode || 'base64')`. Default is **standard, padded** base64.

**What BEAM did.** `BASE64_URL_SAFE_NO_PAD` on both sign and verify, so it could not decode any real Gun signature. Proven end-to-end, not inferred: a genuine Gun signature in an existing fixture contains `+`, `/` and `==`, every one of which the url-safe decoder rejects.

**What BEAM does now.**
- `src/sea/sign.rs:121` — `BASE64_STANDARD.encode(&sig_bytes[..])`.
- `src/sea/verify.rs:82-95` — one private `decode_signature` that tries `BASE64_STANDARD` first, falls back to `BASE64_URL_SAFE_NO_PAD`, then **asserts exactly 64 bytes**.

**Why standard-first, and why the fallback is not sloppiness.** Signatures written before the fix live in user graph nodes and grant payloads; rejecting url-safe would strand every account and grant on disk. Standard-first is unambiguous rather than lenient: a 64-byte signature is 88 chars padded, so strict-padding STANDARD rejects unpadded url-safe input and the fallback fires deterministically. The length assertion is load-bearing — a permissive decoder returning empty or short bytes pushes malformed input into a misleading crypto error.

**⚠️ Public keys are deliberately UNCHANGED and must stay base64url.** `gun-js/sea/pair.js:29-31` exports the key as a JWK and sets `key.pub = pub.x + '.' + pub.y`, and JWK coordinates **are** base64url-no-pad. BEAM mirrors that at `src/sea/verify.rs:117-120` and `src/message.rs:777-782`. **Two encodings, two reasons.** A signature is a raw 64-byte value Gun chose to spell with standard base64; a public key is a pair of JWK coordinates that happen to be base64url. Do not "unify" them — doing so breaks either every signature or every key.

**Pinned.** `decode_signature_accepts_a_real_gun_signature` (`src/sea/verify.rs:611`) · `verify_bytes_accepts_a_real_gun_signature` (`:632`) · `verify_sync_raw_accepts_both_signature_alphabets` (`:669`, asserts both spellings decode to identical bytes *and* that the spellings differ) · `sign_emits_standard_base64_alphabet` (`:695`, asserts the charset contains no `-`/`_`).

---

## §4 Where BEAM is deliberately CORRECT and Gun is buggy

Each entry names what Gun does with its line, what BEAM does, why, and whether a test pins it. **These behaviours landed in `61231a2` and are wired at `src/message.rs:794-829` by `a89680f`**, pinned by tests in `src/sea/certify.rs` and `src/sea/policy.rs`. Each entry names the test.

### §4.1 Multi-certificant certificates certify NOBODY in Gun

**What Gun does.** `gun-js/sea/index.js:102`:

```js
if (u !== data && data.c && data.w && (data.c === certificant || data.c.indexOf('*' || certificant) > -1)) {
```

`'*' || certificant` evaluates to `'*'` — a non-empty string is truthy, so `||` short-circuits. The expression is **always** `data.c.indexOf('*')`. On an **array**, `indexOf('*')` is `-1`, so the whole condition is false, the verify callback is never invoked, `eve.to.next` never fires, and **the put is silently dropped with no error to the caller.**

Measured end-to-end, both orderings, against Gun v0.2020.1241:

| `c` shape | certificants | result |
|---|---|---|
| string | `"[del.pub]"` | **accepted** |
| `ARRAY[2]` | `[owner.pub, del.pub]` | **rejected** |
| `ARRAY[2]` | `[del.pub, owner.pub]` | **rejected** |
| string | `"*"` | **accepted** |

**What BEAM does.** Membership = exact match, wildcard match, or array containment (`Certificants::certifies`, `src/sea/certify.rs:242`):

```
c == putter   ||   c == "*"   ||   (is_array(c) && (c.contains(putter) || c.contains("*")))
```

**Why.** A user who mints a cert for two delegates and finds that *neither* can write has no error to inspect and no path to diagnosis. Writing that into BEAM means a legitimate delegation fails silently **on the security-critical path**. Per §2 the calibration law exists to stop BEAM bending criteria for itself — it does not require BEAM to reproduce a bug the reference fails, and here Gun does not pass the test of its own authored contract ("these certificants may write").

**Divergence is real and must stay visible.** Gun's actual behaviour is pinned beside BEAM's, so a future reader comparing logs knows why the same cert behaves differently.

**Pinned.** `cert_multi_certificant_allowed` and `cert_multi_certificant_gun_denies_all` (`src/sea/certify.rs`) — **both behaviours pinned side by side**, exactly as §2 requires: one asserts BEAM certifies a two-element `c`, the other asserts Gun denies it. `Certificants` (`src/sea/certify.rs:225`) has `One`/`Many`; `certifies()` (`:242`) implements the exact-or-wildcard rule.

✅ **The array-only half of this is FIXED** (`2963034`): `is_certified` now parses through `Certificants::from_json`, the same parser `parse_certificate` uses, so the two cannot drift on string-vs-array handling. **§8.3 WAS THE OTHER HALF, IT WAS REAL, AND IT IS NOW FIXED** (`a059e56`) — see that section. `verify_trust` called the lossy `verify_certificate`, which re-serialises through `serde_json`'s alphabetical `BTreeMap` and therefore reproduced only the Node/yson byte order; a browser-origin gun certificate is signed in **insertion** order and was rejected outright. `verify_trust` now parses with a `RawValue` borrow and calls `verify_certificate_raw`. **The intermediate 2026-11-28 note in this paragraph — that gun "deep-sorts its signed bytes" and the lossy path was therefore harmless — was itself wrong: it measured the Node configuration only, and the browser bundle `gun.js` ships no yson sort.** (This paragraph has now been wrong twice for two different reasons: it once called `is_certified` array-only and cited `certify.rs:136-142`, where the function had already been replaced and the line number was a timestamp.)

### §4.2 Wildcard certificants match on a SUBSTRING in Gun

**What Gun does.** Same line, `gun-js/sea/index.js:102`. For a **string** `c`, `indexOf('*')` is a substring search, not an equality test. A certificant value of `"abc*def"` therefore waves **everyone** through, because `indexOf('*')` finds the asterisk anywhere.

**What BEAM does.** Wildcard requires **exact** `"*"`. No substring semantics.

**Why.** A cert containing `*` as part of a longer string is almost certainly not the author's intent — it is far more likely a malformed or hostile cert. `indexOf` makes it a universal key.

**Pinned.** `cert_wildcard_string_substring` (`src/sea/certify.rs`), and the rule is stated in the `certifies()` doc comment at `src/sea/certify.rs:233-240`.

### §4.3 `*` without `+` — Gun lets any peer self-sign into any owner graph

**What Gun does.** `gun-js/sea/index.js:180-190`. The receiver requires the certificate only when **all three** of `raw['+']`, `raw['+']['m']`, `raw['+']['s']` and `raw['*']` are present. The `else` branch at `:186-188` is:

```js
} else {
  msg.put['='] = data;
  return eve.to.next(msg);
}
```

⇒ **A put that sets `*: putterPub` and carries no certificate is accepted.** `SEA.verify(packed, raw['*'] || pub, …)` at `:174` then verifies the payload signature under the **putter's own key**, and the put sails through. A hostile peer can therefore sign its own write into **any** `~owner` graph by claiming a putter key it controls.

**What BEAM does.** Reject: `*` present without `+` returns `Err("delegated write ('*' present) without a certificate ('+')")` — `src/message.rs:800-803`, a hard rejection.

**Why.** This defeats the entire ACL. It is the same reasoning as §4.1 — never reproduce Gun's own bug on a security path. It is also strictly *more* restrictive than Gun, so a legitimate deployment loses nothing: any correct client sends both fields.

**⚠️ This was read from source, never observed on a live peer-to-peer wire.** See §8.4 — peer-side enforcement has never been measured.

**Pinned.** `cert_missing_plus_gun_accepts` (`src/message.rs`) — the doc comment at `src/message.rs:795-799` names it as the test pinning **Gun's** accepting behaviour, which is the §2 requirement satisfied in the harder direction.

### §4.4 A failed certificate is a SILENT DROP in Gun, a loud rejection in BEAM

**What Gun does.** `gun-js/sea/index.js:95-127`. The `verify` closure's final line is a bare `return` at `:126`, with **no `no()` call and no `cb`**. A failed cert signature, or a missing `w`, reaches that line and returns. The put is **never rejected, never acknowledged, and never propagated** — it simply disappears.

**What BEAM does.** Returns `Err` from `verify_sig`, which propagates out of `from_put_obj` (`src/message.rs:880-882`) and rejects the entire put.

**Why.** A silent drop is undiagnosable. But the divergence matters most for **comparison work**: when you are reading Gun and BEAM logs side by side, Gun's absence of an error is not evidence of acceptance. This entry exists so that a difference in *logging* is not mistaken for a difference in *verdict*.

**Pinned.** Partially: `src/message.rs:880-882` already returns `Err(e)` on signature failure, so the loud path predates this document. **The cert-specific silent-drop-vs-reject contrast is not asserted** — Gun's silence cannot be observed from a BEAM test.

---

## §5 Faithful to the letter, including the odd parts

These BEAM reproduces **exactly**, even where the semantics are surprising — implemented in `src/sea/lex.rs` and `src/sea/policy.rs` (`61231a2`). They are here because each one is something a well-meaning reader would "improve" into a divergence. **The measured tables below are the fixtures for those tests.**

### §5.0 ⚠️ THE LIVE FUNCTION IS `src/shim.js`, NOT THE ONE IN `sea/index.js`

**`Gun.text` does not exist in Node.** Measured: `typeof require('gun').text === 'undefined'`. Gun's compat IIFE in `gun.js` opens with a browser-global guard (`if(''+u == typeof Gun){ return }`) which returns early in module scope, so `Type.text` is never attached.

The function that actually runs is installed by **`gun-js/src/shim.js:11-27`**, a plain top-level assignment executed on `require('gun')`. `gun-js/sea/index.js:105` reads `String.match = String.match || Gun.text.match` — the `||` **short-circuits** because `shim.js` already assigned it, so the RHS is never evaluated. **That is why the writer/enforcer path works at all despite `Gun.text` being undefined.**

**⇒ Model the `shim.js` copy.** Its `tmp` chain at `:18` is `(o['*'] || o['>'])` — **two terms, no `'<'`** — whereas the legacy `Type.text.match` in `gun.js` carries three. The tree I read has both variants in one package; for `<`-only lexes I measured the live one (below) and it behaves as a genuine `<=` range.

### §5.1 A bare-string write policy is EXACT-ONLY

`shim.js:13` — `if('string' == typeof o){ o = {'=': o} }`. A bare string becomes an exact term, and `'='` is **exclusive** (`:17` — `if(u !== o['=']){ return false }` fires before any prefix or range test).

Measured: `String.match('shared/thing','shared/thing')` → **true** · `String.match('shared/thing','shared')` → **false** · `String.match('shared/thing','shared/*')` → **false**.

**⇒ `*` inside a string is a literal character.** A policy of `'shared/*'` matches a candidate literally beginning `shared/*`, which no real path does. It is not a glob and it authorises nothing.

### §5.2 `*` is a PREFIX operator, object-key only, and it crosses `/`

`shim.js:18-19` — `tmp = (o['*'] || o['>'])`, then `if(t.slice(0, (tmp||'').length) === tmp){ return true }`.

Measured: `String.match('a/b/c', {'*':'a/'})` → **true** (prefix crosses the separator, no path-segment awareness exists) · `String.match('ab', {'*':'*b'})` → **false** (no suffix match) · `String.match('shared/thing', {'*':'shared/*'})` → **false** (the `*` is a literal inside the value).

**⚠️ One trap the Rust port must not fall into:** the comparison at `:19` is against `tmp`, **not** `(tmp||'')`. `(tmp||'')` computes only the *length*. So when `tmp` is `undefined` the comparison is `'' === undefined` → false, and an absent prefix does **not** match everything. Model as `Option<&str>`: `Some(p) => candidate.starts_with(p)`, `None => false`. **Never** `unwrap_or("")`.

### §5.3 No `?` wildcard, no suffix match, case sensitive

Measured: `String.match('abc','a?c')` → **false** (a `?` is a literal; `'a?c'` matches only the literal `'a?c'`) · `String.match('Abc', {'=':'abc'})` → **false**.

There is no regex engine here. The only modes are exact, prefix, and lexical range.

### §5.4 🔴 A lone `<` is a genuine `<=` RANGE — not allow-nothing

**Measured on Gun v0.2020.1241 with the live `String.match`:**

| candidate | lex | result |
|---|---|---|
| `""` | `{'<':'c'}` | **true** |
| `"a"` | `{'<':'m'}` | **true** |
| `"m"` | `{'<':'m'}` | **true** |
| `"z"` | `{'<':'m'}` | **false** |
| `"mary"` | `{'<':'m'}` | **false** |
| `""` | `{'<':''}` | **true** |
| `"x"` | `{'<':''}` | **false** |

**The mechanism**, traced against the live source: with `o = {'<':'c'}` and `t = ""` — `tmp` at `:15` is `'c'`; `t === tmp` false; `'='` absent so `:17` does not fire; `tmp` at `:18` is `undefined` so the prefix test at `:19` is `'' === undefined` → false; `'*'` absent so `:20` does not fire; `:21` requires **both** `'>'` and `'<'` absent, and `'<'` is present, so it is skipped; `:24` requires `'>'` present, skipped; **`:25` is `if(u !== o['<'] && t <= o['<'])` → `undefined !== 'c'` is TRUE, and `"" <= "c"` is TRUE → returns true.**

⇒ **`{'<':X}` alone means `candidate <= X`.** It is a real upper-bound operator, not an equality test and not allow-nothing.

**🔴 THIS CONTRADICTED A RECORDED RULING — and the tree has since resolved it in favour of the measurement.**
- **Position A — the brief for this document, and the measurement above:** `String.match("", {'<':'c'})` is **TRUE**.
- **Position B — the T2 blueprint and ruling R1** (`drawer_wing_beam_acl-parity-recon_a1942a7d6abef4725a3a7f8d` §5; `…_0ffbb5f8ae458dc3d53ade51`, R1): the source trace concluded **FALSE**, gun's `test/common.js:141/144` was cited as corroboration, and R1 ruled that *"a lone-`<` write policy is allow-nothing... faithful AND fail-closed, so no extra machinery is needed."*

**The trace's error is identifiable:** it holds that at `:25`, `u !== '<'` is false. It is false only when `o['<']` is **absent**; here `o['<'] === 'c'`, so `undefined !== 'c'` is **true** and the branch fires.

**And the corroboration did not corroborate.** `test/common.js:141` asserts `String.match("mary", {'<':'m'})` is NOT ok — measured **false**, consistent with both readings, because `"mary" > "m"`. `:144` asserts `String.match("m", {'<':'m'})` IS ok — measured **true**, also consistent with both, because that is exact equality. **Neither line tests the `""` case, so neither distinguishes `<=` from `===`.**

**⇒ RESOLVED IN CODE, NOT BY ME.** The T2 shard that landed `61231a2` implemented the measured semantics: `src/sea/lex.rs` carries `lex_lone_lt_is_a_less_or_equal_bound`, and the `::25` equivalent is commented verbatim *"A lone `<` IS a range, not an exact match: `u` is `undefined`, so `u !== o['<']` is TRUE for any present slot"* with the measured triples cited. **R1 is therefore stale and must not be cited as authority.** The code and the measurement agree.

**⚠️ AND NOTE WHICH WAY THE ERROR RAN.** R1 concluded allow-nothing and called it *"fail-closed."* The measurement shows a lone-`<` policy **allows every candidate at or below the bound — including `""`**. Since `path === ''` for any soul with no `/`, a `{'<':X}`-only write policy **permits any write to a soul whose path is empty**. **A fail-open conclusion was reached while believing it was fail-closed**, which is the most dangerous direction a mistake can take on a security path, and it was caught by execution rather than by re-reading the trace.

### §5.5 `path === ''` makes the `+` rule vacuous

`gun-js/sea/index.js:110` — `if (lex['+'] && lex['+'].indexOf('*') > -1 && path && path.indexOf(certificant) == -1 && key.indexOf(certificant) == -1) return no(...)`.

The `path &&` term means: **when the soul has no `/`, the rule is skipped entirely and the write is allowed.** BEAM reproduces this — `src/sea/policy.rs:118` is `!path.is_empty()` in the conjunction, with the JS-truthiness reasoning in the comment above it.

**Pinned.** `cert_plus_rule_vacuous_empty_path` (`src/sea/policy.rs`). Per §2, faithful is the default, and a silent "fix" here would be an unrecorded divergence.

### §5.6 A `w` that is neither array, object, nor string normalises to `[]` ⇒ REJECT

`gun-js/sea/index.js:106` — `const w = Array.isArray(data.w) ? data.w : typeof data.w === 'object' || typeof data.w === 'string' ? [data.w] : []`.

Anything else yields `[]`, the `for` loop never runs, control falls through to `return no("Certificate verification fail.")` at `:123`. **⇒ Rejection, not acceptance.** BEAM does not default a malformed policy to permissive: malformed input is `Err`, never `Ok`.

**Pinned.** `malformed_lex_fails_at_parse` (`src/sea/policy.rs`) and `cert_malformed_lex_reaches_the_caller_as_malformed` (`src/sea/certify.rs`).

### §5.7 🔴 THE SHARP TRAP — the same policy gives opposite verdicts by soul depth

Disjunct D4 at `gun-js/sea/index.js:108` tests `String.match((path ? path + '/' + key : key), lex['#'] || lex)`. With a bare-string policy, `lex['#']` is undefined so the candidate is matched against `lex` itself, i.e. against `path + '/' + key`.

**Worked example, measured end-to-end against Gun v0.2020.1241** with policy `{write:'shared/thing'}` and a single certificant:

| soul | key | `path` | candidate `path+'/'+key` | verdict |
|---|---|---|---|---|
| `~owner/shared` | `thing` | `shared` | `shared/thing` | **ACCEPTED** |
| `~owner/shared/thing` | `thing` | `shared/thing` | `shared/thing/thing` | **`Certificate verification fail.`** |

The second write produced a real error frame (`err: 'Certificate verification fail.'`), confirming rejection rather than a silent drop.

**⇒ The same policy string, the same key, opposite verdicts — decided purely by how many segments the soul has.** The rule is `candidate == path + '/' + key`, not "reject when the soul contains a `/`". BEAM reproduces this exactly (`src/sea/policy.rs:158-167`, the D4 branch with the `path.is_empty()` ternary); there is nothing here to fix, and the surprise is Gun's, not ours.

**Pinned.** `d4_bare_string_verdict_depends_on_soul_depth` and `d4_bare_string_matches_the_joint_form` (`src/sea/policy.rs`).

### §5.8 `#` and `.` are ignored by `String.match`

Measured: `String.match('a/b', {'#':'a/b'})` → **false** · `String.match('thing', {'.':'thing'})` → **false**.

`String.match` reads only `=`, `*`, `>`, `<`. The `#`/`.` split is the **caller's** job — `check.pub` at `:108` passes `path` and `key` separately. A lex carrying only `#` therefore matches through D4's `lex['#'] || lex` fallback, not through `String.match` itself. Any Rust port that teaches `lex_match` about `#`/`.` will disagree with Gun on every soul that has a path.

---

## §6 Not implemented, on purpose

### §6.1 `wb` — the write-block map

**What Gun does.** `gun-js/sea/index.js:112-119`. When `data.wb` is present it reaches into the graph for a live answer:

```js
var root = eve.as.root.$.back(-1)
if (typeof data.wb === 'string' && '~' !== data.wb.slice(0, 1)) root = root.get('~' + pub)
return root.get(data.wb).get(certificant).once(value => { // TODO: INTENT TO DEPRECATE.
  if (value && (value === 1 || value === true)) return no(`Certificant ${certificant} blocked.`)
  return cb(data)
})
```

Gun marks it `// TODO: INTENT TO DEPRECATE` at `:115`.

**What BEAM does.** Parses `wb` into `Policy` and **ignores** it — `src/sea/policy.rs` recognises the key, `policy_allows` never reads a write-block map.

**Why.** Three reasons, and the first is decisive on its own:
1. **It is the only I/O in the entire check.** Every other decision is a pure function of the signed envelope. Honouring `wb` makes the verdict depend on the receiving peer's local store, which means two honest peers can reach different verdicts on the same put.
2. **Gun itself intends to remove it.**
3. It breaks the envelope-only determinism that §7's expiry ruling depends on.

**Pinned.** *Not yet pinned.* `wb` is only documented (`src/sea/certify.rs:14`); nothing asserts that it is parsed-and-ignored.

### §6.2 `r` — read policies

**What Gun does.** Documents it as future work. `gun-js/sea/index.js:101`:

```js
// "data.w" = lex WRITE permission, in the future, there will be "data.r" which means lex READ permission
```

Gun **parses `r` into the certificate** (`certify.js` injects it when `policy.read` is set) but **never enforces it**, because enforcement of read access cannot happen at the ingest boundary — a peer that may not read still must be able to store and forward the data.

**What BEAM does.** `src/sea/certify.rs:12` declares `"r": ".*", // read policy (optional)` in the documented cert shape, and `src/sea/certify.rs:40-47` passes `r` through into the signed payload. **BEAM parses and preserves `r`; it does not enforce it.**

**Why.** Enforcing read policy at the write gate would reject writes that Gun accepts, producing a divergence in the *wrong* direction — BEAM stricter than the reference on a field the reference explicitly declines to enforce. Read control belongs at the transport/decryption layer, not at ingest.

**⚠️ Note the asymmetry this creates with §4:** BEAM is deliberately **stricter** than Gun on `*`-without-`+` (a security hole), and deliberately **matching** on `r` (a documented non-feature). The rule separating them: fix what Gun gets *wrong on a security path*; do not implement what Gun has not *built*.

**Pinned.** *Not yet pinned* — but `certify` already round-trips `r`, which is the property that matters here.

---

## §7 Expiry semantics differ by entry point — deliberately

> **⚠️ COORDINATES RE-READ 2026-11-28 at HEAD `718c01a`.** Every line number in this section had drifted (the `check_cert` anchor was 335, now 512; `check_expiry` 57, now 95; the call site 816, now 1130). **The substance is unchanged and was re-verified this pass** — `check_cert` exists, the call site exists, and all three pinned tests exist by name. Only the addresses moved, which is exactly what §8.15 warns about: a line number is a timestamp, not a fact.

**What Gun does.** `gun-js/sea/index.js:99`:

```js
if (u !== data && u !== data.e && msg.put['>'] && msg.put['>'] > parseFloat(data.e)) return no("Certificate expired.")
```

The comparison is `msg.put['>'] > e` — the **put's own write state**, not the wall clock. This is CRDT-deterministic: every peer reaches the same verdict on the same put, because the comparison uses only data carried in the put. It also rejects on `>` while BEAM's existing check rejects on `<`, which is the same boundary expressed from the other side.

**What BEAM does — TWO semantics, both live.**

| entry point | file:line | clock | semantics |
|---|---|---|---|
| `check_expiry` (shared private fn) | `src/sea/certify.rs:95` | **wall clock** | `expiry < now` ⇒ reject |
| `verify_certificate` | `src/sea/certify.rs:92-99` | wall clock, via `check_expiry` | lossy path |
| `verify_certificate_raw` | `src/sea/certify.rs:125-133` | wall clock, via `check_expiry` | faithful path |

The wall clock is read at `src/sea/certify.rs:97-100`:

```rust
let now = web_time::SystemTime::now()
    .duration_since(web_time::UNIX_EPOCH)
    .unwrap_or_default()
    .as_millis() as f64;
if expiry < now {
    return Err(SeaError::VerificationFailed);
}
```

**Why they differ, and why that is deliberate rather than sloppy.** `check_expiry` is shared by both entry points so they **cannot drift** — that was a deliberate extraction. But it uses the wall clock because both entry points pre-date the Gun comparison and are load-bearing for certificates already written to disk. Adopting `put_state` inside `check_expiry` would silently change the meaning of every stored certificate's validity.

**⇒ The ruled design is a third function.** `check_cert(cert, putter, path, key, put_state)` takes `put_state: f64` and compares `put_state > e` — Gun's semantics — leaving `check_expiry` untouched for backward compatibility. **Two semantics, both live, and a caller must know which one it is getting:**

| you want | call |
|---|---|
| Gun-compatible, CRDT-deterministic verdict on a received put | `check_cert` (`src/sea/certify.rs:512`) |
| backward-compatible verdict on a certificate this crate produced or already stored | `verify_certificate` / `verify_certificate_raw` |

**✅ `check_cert` NOW EXISTS** — `src/sea/certify.rs:512`, signature `check_cert(cert, putter, path, key, put_state)`, and it compares `put_state > expiry` (Gun's semantics, not the wall clock). **The ruled design landed in `61231a2`.**

⚠️ **But note the signature is one parameter narrower than the blueprint proposed:** it takes `putter`, `path`, `key`, `put_state` — **not `owner`**. That is correct: the owner is only needed to verify the cert's *signature*, which `check_cert` deliberately does not do (it takes an already-authenticated `&Certificate`). The crypto stays in `verify_certificate_raw`; `check_cert` is policy only. The divergence from the blueprint is a simplification, not a gap.

**⇒ The two semantics are now both live and both named**, and a third test pins their disagreement explicitly: `cert_expiry_semantics_differ_between_check_cert_and_verify` (`src/sea/certify.rs`) asserts that the same cert reaches **different verdicts** under the two paths. `cert_expired_uses_put_state_not_wall_clock` pins the Gun-compatible side.

**Pinned.** `verify_certificate_raw_rejects_expired_certificate` (wall-clock path, with a GREEN control arm and a parsed-path cross-check proving the shared fn is reached from both sides) · `cert_expired_uses_put_state_not_wall_clock` · `cert_expiry_semantics_differ_between_check_cert_and_verify`.

**✅ THE CALL SITE SHIPPED TOO** — `src/message.rs:1130-1137` passes the put's own timestamp as `put_state`:

```rust
let put_state = timestamp.as_f64().unwrap_or(0.0);
crate::sea::check_cert(&cert, putter, crate::sea::path_of(node_id), child_key, put_state)
```

**⚠️ The doc comment at `src/message.rs:1118-1128` records the reasoning and is worth reading before touching it:** the cert's *signature* is verified with `verify_sync_raw` and **deliberately not** with `verify_certificate_raw`, because the latter also enforces `e` against the wall clock — which would reintroduce the very non-determinism that taking `put_state` removes. Signature in one function, expiry in another, one clock. **`unwrap_or(0.0)` on a missing timestamp means expiry never fires for a put with no numeric `>`** — named here as behaviour, not endorsed as a choice.

---

## §8 KNOWN UNFIXED GAPS — the honest list

Each entry states what breaks, and **its own current status** — several on this list have since been fixed and are kept because the *mechanism* is the durable part.

⚠️ **Read the status line on the section, never this sentence.** An earlier revision of this paragraph read *"None is fixed"* while five of the entries below were closed, which made a trust-anchor document assert the opposite of the tree. That is the failure mode this list is most prone to: a closure edits one section and reaches the index paragraph never.

### §8.1 `encrypt`/`decrypt` — CLOSED (2026-11-28). It was five defects, and the alphabet was the smallest

**Originally recorded as one gap: the wrong base64 alphabet.** Measuring it against a real Gun.js peer found five, and the two that mattered were not alphabet bugs. All are fixed; `tests/sea_cross_impl_parity.rs` now proves both directions against the vendored Gun.

**§8.1a — the alphabet (fixed).** Gun emits `ct`/`iv`/`s` as STANDARD base64 (`encrypt.js:24-26`); BEAM used `BASE64_URL_SAFE_NO_PAD`. **Measured, and this narrowed the fix:** `SEA.decrypt` accepts standard **padded AND unpadded**, and rejects both url-safe forms. ⇒ **the defect is the alphabet, not the padding.** Had the brief's "standard padded" framing been trusted, padding would have been treated as load-bearing when it is irrelevant to Gun's decoder.

**§8.1b — the KDF salt encoding. This was the real blocker.** Gun does `SeaArray.toString('utf8')`, which for a raw byte array is **Latin-1 per byte**, then SHA-256. BEAM did `String::from_utf8_lossy`. Measured:

```
salt 007f80ff4142434445
gun   (latin1): 007f c280 c3bf 4142434445
BEAM  (lossy) : 007f efbfbd efbfbd 4142434445
keys: 859412bd…  vs  8a32b171…      ← different AES key
```

A random 9-byte salt contains a byte ≥ 0x80 with **probability 511/512**. **So essentially no BEAM ciphertext ever opened in Gun, and the alphabet was not the reason.** Fixed. The legacy derivation is retained as a decrypt **fallback** — safe because the AES-GCM tag makes a wrong key a hard failure, never plausible garbage.

**§8.1c — a remote panic on peer-supplied input.** `aes-gcm`'s `Nonce::<U12>::from_slice()` **panics** (it is not a `Result`) on any length other than 12, and **Gun sends 15-byte IVs by default** (`encrypt.js:19`, `iv: shim.random(15)`). **Any genuine Gun envelope reaching BEAM's decrypt path crashed the process** — a one-message remote DoS requiring no forgery. Fixed by length dispatch (`AesGcm<Aes256,U15>` / `U12`, typed error otherwise). **BEAM keeps writing 12** (NIST-recommended, measured working with Gun) rather than matching Gun byte-for-byte.

**Why this survived:** every BEAM↔BEAM round-trip used BEAM's own nonce length, so the panic branch was structurally unreachable. **The generalizable rule: for any crypto parameter that is a LENGTH, a COUNT, or an ALPHABET, the only test that means anything is one where the OTHER implementation chooses the value.**

**§8.1d / §8.1e — `SEA.work`.** Same two families, on different inputs: the passphrase proof was url-safe (now standard padded), and its salt was `TextEncoder`-encoded over a *binary string*, so bytes ≥ 0x80 become **two-byte UTF-8**. **§8.1e was found only after §8.1d was fixed, by a falsifier failing** — the two must be corrected together, which is also why the legacy fallback has to pair them: mixing halves yields a third wrong key.

**⚠️ NOT a signature.** `encrypt.js:19` is `s: shim.random(9)` — **a 9-byte salt**, unrelated to the `s` in `SEA.sign`. Gun reuses the name. Applying signature validation here would be wrong.

**⚠️ Do not "unify" the alphabets.** `pair.rs`/`secret.rs` using base64url no-pad is **correct** — Gun's `keyToJwk` produces exactly that. A sweep that standardised everything would break key derivation.

**Pinned** (`tests/sea_cross_impl_parity.rs`, all `#[ignore]`d — they need Node and the vendored Gun, so run them with `--ignored`): `direction_f1_beam_encrypts_gun_decrypts` · `direction_f2_gun_encrypts_beam_decrypts` (**the 15-byte nonce that used to panic**) · `direction_f3_shared_secret_interops_both_ways` (**asserts the deterministic alphabet, not just round-trip equality** — the earlier version passed under mutation by luck) · `direction_f4_old_url_safe_envelope_still_decrypts` (regression: no data loss) · `direction_f5_tampered_envelope_rejected_by_both` · `direction_f6_work_kdf_matches_gun`.

### §8.2 `grant()` / `accept_grant()` KDF mismatch — CLOSED (2026-11-28, `171694f`)

**Measured, not inferred.**

`grant()` writes the owner's backup using **self-encryption**: `src/sea/user.rs:408` calls `encrypt(&json!(sec), pair, None)`, and the self-encryption branch at `src/sea/encrypt.rs:55-61` derives the AES key from `SHA256(epriv + salt)`.

`accept_grant()` opens **every** copy — including the owner's — with the **ECDH** key: `src/sea/user.rs:548` calls `secret(owner_epub, pair)`.

**Two different KDFs ⇒ the owner could never decrypt their own backup through `accept_grant`.** The signature now verifies cleanly first (that was T3.1), so the failure surfaces at decryption, which makes it look like tampering. It is not — it is a key-derivation mismatch.

**FIXED `171694f` by correcting the WRITER, not by migrating the data.** `grant()` now seals the owner copy with `decrypt_symmetric(secret(owner_epub, pair))`, the same ECDH key the reader derives and the same one the sibling `secret()` path already used. Two writers and one reader now agree by construction rather than by convention.

**⚠️ Backups written before that commit are permanently unrecoverable**, because no code path derives the key they were sealed under. That is deliberate: the alternative — keeping the old KDF alive as a decrypt fallback — would leave a second key-derivation path in the tree forever, and an ECDH failure and an old-format failure would then be indistinguishable. **Pinned by a test that asserts the refusal**, so the loss is a stated property rather than an accident.

**Scope note from the lap that found it:** asserting this in the T3.1 commit would have made that commit fail for a reason unrelated to the signature gate, and skipping it silently would have hidden it. The test was therefore rewritten to assert only what its own commit owns — that the owner backup's *signature* verifies against the owner's pubkey and not a third party's — with a comment naming this defect in full.

**Pinned** by `owner_backup_roundtrips_through_accept_grant` and `owner_backup_written_by_old_writer_is_unrecoverable` (`src/sea/user.rs`).

### §8.3 `verify_trust` called the LOSSY verifier — **REAL, and FIXED at the call site**

> ⚠️ **THIS SECTION HAS NOW BEEN WRONG IN BOTH DIRECTIONS. Read the whole thing before citing any sentence in it.** It was first a false caution, then a false all-clear. Both errors had the same root: a measurement of one gun configuration generalised to "gun".

`src/sea/user.rs` — `verify_trust` read the stored certificate text, parsed it into a `serde_json::Value`, and called `verify_certificate` on the parsed value. That is the lossy path, and it was **wrong** for real peer certificates.

#### The mechanism

Gun has **two** `JSON.stringifyAsync` implementations, and which one is installed at `SEA.sign` time decides the byte order of the signed certificate:

| implementation | installed by | order it emits |
|---|---|---|
| plain `JSON.stringify` | `gun/sea/shim.js`, as a `\|\|=` fallback | **insertion order** |
| deep key sort, `Object.keys(data).sort()` (`lib/yson.js:199`) | `gun/lib/yson.js`, an **override** | **alphabetical** |

`gun/index.js` (Node) pulls yson in. The browser bundle `gun.js` does **not** — measured: `grep -c 'Object.keys(data).sort' gun.js` → **0**, and both `JSON.stringifyAsync` assignments inside it are the plain `||` fallback.

So a Node peer signs **alphabetical** bytes and a browser peer signs **insertion-ordered** bytes. Both are genuine gun.

#### The measurement

Over the identical `{c,e,r,w,rb,wb}` certificate shape, captured from real gun (`tests/wire-live/gen_cert_sign_order.mjs`):

```
yson  (Node)    {"c":"*","e":4102444800000,"r":"r1","rb":"b1","w":"w1","wb":"b2"}
plain (browser) {"c":"*","e":4102444800000,"r":"r1","w":"w1","rb":"b1","wb":"b2"}
bytes_differ: true
```

`serde_json` has no `preserve_order` (`grep -c preserve_order Cargo.toml` → **0**), so its `BTreeMap` always emits alphabetical. Therefore:

- `verify_certificate` (lossy) reproduces the **yson** order exactly, and **cannot** reproduce the browser order.
- `verify_certificate_raw` verifies the text as received and reproduces **both**.

⇒ A browser-origin certificate was rejected outright by `verify_trust`. The defect was real, and it was a **rejection** defect on a legitimate peer, not a permissive one.

#### The fix

`verify_trust` now parses with a `RawValue` borrow and calls `verify_certificate_raw`:

```rust
#[derive(serde::Deserialize)]
struct TrustEnv<'a> {
    m: &'a serde_json::value::RawValue,
    s: &'a str,
}
let env: TrustEnv = serde_json::from_str(&cert_text).map_err(|_| SeaError::VerificationFailed)?;
let payload = verify_certificate_raw(env.m.get(), env.s, authority_pubkey)
    .map_err(|_| SeaError::VerificationFailed)?;
```

This mirrors `src/message.rs`'s wire-ingest gate, which already used exactly this shape (`CertEnv { m: &RawValue, s: &str }`), and `src/sea/mod.rs` already documented the distinction — *"it is NOT faithful for a real Gun.js certificate … For that shape use `verify_certificate_raw`."* **The trust path was the one call site that had not been converted, and the docstring above it said so.**

#### Why this took three laps to get right

The first claim (*"`verify_trust` rejects any cert with two or more of `r`/`w`/`rb`*"*) had the **right conclusion by accident** — object-`m` certs *were* being rejected — but it attributed them to a signature-algorithm mismatch when the cause was key order on one path. It was then rewritten to a false all-clear on the strength of one measured gun configuration.

**The instrument that hid the second error is worth naming:** `tests/wire-live/sea_parity_probe.mjs`'s `envelopeText()` hashes via `shim.stringify`, which is the **sorted** variant. Every `m_text` the probe has ever produced is therefore alphabetical, regardless of which gun configuration emitted the certificate. Direction H could only exercise the yson branch, and passed.

`direction_i_lossy_verifier_is_alphabetical_only_raw_is_faithful` (`tests/sea_cross_impl_parity.rs`) fixes the instrument: it consumes a **committed fixture carrying one certificate under each stringify mode** and asserts the four verdicts — raw accepts both; lossy accepts only the yson one.

#### What remains true

- The lossy path is **alphabetical-only**, not order-insensitive. Any future use of `verify_certificate` on a peer-supplied object-`m` envelope is a bug for the same reason.
- Because the lossy path re-serialises, it *also* silently normalises any third key order into alphabetical — so it can accept a certificate whose wire order was never signed. `verify_certificate_raw` cannot: it verifies exactly what arrived. That is why raw is correct for peer input **on faithfulness grounds**, not merely because it happens to pass.

#### Bounded residual divergence: number formatting

Unrelated to key order, one divergence was found and bounded. Measured matrix (`shim.stringify` vs `JSON.stringify`):

| value | gun | serde |
|---|---|---|
| `4102444800000` | `4102444800000` | `4102444800000` |
| `4102444800000.5` | `4102444800000.5` | `4102444800000.5` |
| `9007199254740993` | `9007199254740992` | `9007199254740992` |
| `1e21` | `1e+21` | `1e21` | **DIFFERS** |
| `1e-7` | `1e-7` | `1e-7` |

`1e21` is the only measured divergence and is unreachable for a certificate: `e` is a ms-epoch expiry (~4.1e12 today) which serde renders as plain digits. **A bounded, named limit — not an assertion that no divergence exists anywhere.**

**⚠️ A SEPARATE, REAL HAZARD ON THIS PATH — a fixture bug, not an implementation one.** `>` (the put state) is a float inside the signed bytes. `1795861042600` and `1795861042600.0` serialise differently, so reading a fixture's state through `as_f64()` re-introduces the `.0` and the signature check fails with *"could not verify signature"* — indistinguishable from an ACL defect. Any golden frame built from gun output must carry the state as a raw `serde_json::Value`. Pinned by the comment in `tests/wire_live.rs`.

### §8.4 Peer-side enforcement has never been observed

Every measurement in this document — and every measurement in the source recon — was taken on the **writer's own** `check.pub` path. No genuine second peer was ever stood up to receive an over-permissive certificate.

Gun's receiver runs *the same function* (`gun-js/sea/index.js:174-190`), so the mechanism is believed identical. **It has never been seen rejecting.** Anything asserted about peer-side behaviour in this document is inference from source, not observation.

### §8.5 No global write rejection — the ceiling IS the target

**⚠️ A PHRASE THIS DOCUMENT PREVIOUSLY ATTRIBUTED TO GUN CANNOT BE FOUND.** An earlier revision quoted *"rejected from being synchronized"* as Gun's own words. `grep -rn --exclude-dir=node_modules` across the whole `gun-js` checkout returns **zero hits**. **The phrase is withdrawn — do not cite it.**

**What the source does support:** a hostile write lands on the hostile peer's own disk, and every correct peer declines to merge it. That is the model, and it is visible in `sea/index.js:123` rejecting the put locally rather than broadcasting a correction.

**Kleppmann & Howard (arXiv 2012.00472, Thm 3.1)** prove the stronger form — global rejection — requires an ordering authority Gun does not have and BEAM is not adding.

**⇒ For Gun compatibility this ceiling is not a shortfall, it is the specification.** Stated here so nobody reads the ACL as providing more than it does.

### §8.6 Gun's silent-drop divergence

Covered as a designed difference in §4.4. Repeated here because it belongs on the *comparison* list too: when reading Gun logs, **the absence of an error is not evidence of acceptance.** A failed cert signature or a missing `w` reaches `gun-js/sea/index.js:126` and returns without `no()` and without `cb`.

### §8.7 `~`-prefix divergence — **BOTH CASES FIXED**, and it was worse than "unmeasured"

Both cases came from `SEA.opt.pub` (`gun-js/sea/index.js:206-216`) vs BEAM's key extraction. The defect was recorded as two unmeasured divergences; measurement turned them into **two independent bypasses**, plus a third defect underneath.

**Case A — a `~` that is not the first character: `abc~def.ghi`.** Gun's rule is `s.split('~')[1]` — **any** `~` with a pubkey-shaped second segment, not a first-character test. BEAM tested `node_id.chars().next() == '~'`, so for `abc~def.ghi` `verify_sig` was never called at all.
- **Bypass 1:** a content-`~` soul was classified as public space and accepted **unsigned**, where Gun treats it as an owner-graph write.
- **Bypass 2, and this one is the sharper:** even after correct classification, `verify_sig` `continue`d on a non-string / unparseable / non-object value — so a **plain string put into a genuinely signed `~<realpub>` soul passed, with `allow_public_space = false`.**
- **Defect 3:** the graph-owner key was `&first_seg[1..]` — "drop the first byte" — so `abc~def.ghi` yielded `bc~def.ghi`. **Every write-certificate comparison downstream compared against a key no peer would ever issue a cert under.**
- **Fixed across TWO commits, and the split matters if anyone goes looking:**
  - **`dfb4353`** (263+/28−) is where the *classification* landed: it introduces `claimed_pubkey`, `soul_space`, the `SoulSpace` enum, and removes `&first_seg[1..]`. That single commit is Case A, Bypass 1, and Defect 3.
  - **`2db5004`** (88+/10−) is where the `~@` early return stopped aborting the remaining child keys, and where `owner_key` became `Option`-returning so the per-child loop could `continue` instead of `return`. **Its own message says it "changes nothing today" and "should not be read as closing a live hole" — that is accurate, and citing it for the classification would be wrong.**
  - ⇒ **`SoulSpace` now serves both the gate and the graph-owner key** (`src/message.rs:674`), so classification and key derivation cannot drift. Gun's one legitimate exception — the `pub` child whose value is the node's own key — is preserved.
  - **An earlier revision of this section cited `2db5004` alone**, which is the one commit of the two that explicitly disclaims closing anything.
- **Pinned:** `unsigned_put_into_content_tilde_soul_is_rejected` · `unsigned_plain_value_into_tilde_soul_is_rejected` · `unsigned_link_into_tilde_soul_is_rejected` · `unsigned_number_into_tilde_soul_is_rejected` · `bare_pub_child_in_non_owner_signed_soul_is_rejected` · `claimed_pubkey_matches_gun_opt_pub`.

**Case B — three segments: `~abc.def.ghi`.** Gun's `split(pubcut).slice(0,2)` truncates to `abc.def`; BEAM's `claimed_pubkey` (`src/message.rs:607`) splits and `.take(2)`s, so it too yields `abc.def` and discards `ghi`. **These now agree** — `claimed_pubkey_matches_gun_opt_pub` pins `("abc~def.ghi.jkl", Some("def.ghi"))` directly.

**⚠️ What is still NOT measured on a wire:** the peer-side receiver. Every one of these was measured by executing Gun's own `check.pub` in-process, not by standing up a second peer. See §8.4.

### §8.8 `encode_path` was not injective — **BOUNDARY REJECT ADDED** (`4387879`)

The encoding is unchanged and still not injective:

```rust
fn encode_path(path: &str) -> Result<String, SeaError> {
    if path.contains("__") {
        return Err(SeaError::InvalidPath(format!(
            "path must not contain `__` (it is the encoded form of `/`): {:?}", path)));
    }
    Ok(path.replace('/', "__"))
}
```

`a__b` and `a/b` still map to the same string, so the collision is **still representable in the soul format**. What changed is that it is now **unreachable from the API**: `Path` values containing a literal `__` are refused with `SeaError::InvalidPath` before a node is written.

**Why the encoding itself was not changed — and the condition under which that flips.** Re-encoding (escape-the-escape, or length-prefix) changes the key of **every stored grant and secret node**, which is a migration, not a fix. The boundary reject buys the safety without it. **⚠️ If paths ever become PEER-SUPPLIED rather than caller-supplied, this option disappears**: a hostile peer can emit `a__b` directly in a soul, and the boundary reject protects only our own writer. At that point the encoding must become injective, and the migration becomes mandatory.

**Pinned:** `encode_path_rejects_literal_double_underscore` · `encode_path_accepts_nested_path` · `encode_path_boundary_cases` · `encode_path_would_collide_without_the_guard` (which spells the collision out explicitly rather than implying it) · `encode_path_is_one_way_by_design`.

### §8.9 `src/sea/user.rs` has thin test coverage relative to its risk

**Measured at HEAD `65d5425`: 1,745 lines, 27 test attributes.** The recorded figures have been stale twice — the plan said 536 LOC / 0 attributes (true at `b52e1fc`), the first measurement said 866 / 5 (true at `886a22e`) — and **both were left in place as current text**, which is how a coverage claim rots downward.

That ratio is the reason §8.2 lived undetected, and the reason §8.3 was trusted without a measurement for four laps, which is how a false caution survived. **§8.3 then went wrong in the opposite direction when it was finally measured, and was corrected and fixed for real on a third lap** (see that section: the defect was genuine, the all-clear was not).

**`encode_path` now has five direct unit tests** (§8.8). **`grant()` and `verify_trust()` also have direct tests** — an earlier revision of this paragraph claimed they did not, and that was false: `grant_rejects_unauthenticated_user` and five `verify_trust_*` tests call them straight, not through `accept_grant`.

⚠️ **That false claim is worth recording rather than quietly deleting, because it is the same class this section exists to warn about**: the LOC/test-count was re-measured and corrected, and the prose beside it was not. A stale caution rots downward and reads as diligence.

**⚠️ EVERY NUMBER IN THIS SECTION IS A MEASUREMENT WITH A TIMESTAMP. Re-count before quoting it.** The instrument is `wc -l < src/sea/user.rs` and `grep -cE '^\s*#\[(tokio::)?test' src/sea/user.rs` — both one line, both cheap, and neither is a memory.

### §8.10 A subtle one — `certify()` emits `m` as a serialised STRING

`src/sea/certify.rs:51` builds a `cert` object and signs it via `super::sign::sign(&cert, authority)`, which serialises `m` to a JSON **string** (`src/sea/sign.rs` → `{m: json, s: …}`).

Gun's `SEA.certify` also produces a string `m`. **So this is faithful, not divergent** — but it is why `verify_certificate` (the parsed path) is adequate for *our own* certs and inadequate for a peer's, and the two facts are the same fact. Recorded because a reader who sees "string `m`" and "object `m`" both mentioned will otherwise assume one is wrong.

### §8.11 `+` is an OBJECT in the blob but a STRING in `msg.opt.cert`

Measured: `BLOB_PLUS_IS_OBJECT=true` and `HAS_OPT_CERT=true`, `OPT_CERT_EQUALS_BLOB_PLUS=true`. **Both forms exist in one frame.**

**BEAM reads the BLOB form only** — `src/message.rs:777-782` parses the wire text into `BlobEnv { star, plus, colon, tilde }` and takes `star` (putter) and `plus` (cert) from there. `msg.opt.cert` is **not** consulted, and does not need to be: the two are equal in every frame measured, so reading one is sufficient — but a reader must know *which* one, because a frame where they disagree would be a divergence BEAM cannot see.

**⚠️ THE BRIEF'S CLAIM WAS WRONG, AND SO WAS THE PLAN'S.** The plan card (§2.6) asserts the cert object is *dropped* by `Value::from_json_ref`. **The blueprint falsified this and I confirm it from source:** `src/types.rs:242` maps `SerdeJsonValue::String(s) => Ok(Value::Text(s.clone()))`, and the wire blob **is a JSON string**, so the whole envelope — cert included — is stored verbatim as `Value::Text`. The drop path at `src/types.rs:247-253` applies only to *objects without a `#`*, which this wire shape never takes. **⇒ The cert is preserved and never inspected.** That is better news than the plan assumed: the gate can read what is already there.

### §8.12 ⚠️ METADATA-LESS FRAMES WERE ACCEPTED INTO SIGNED SPACE — **FIXED 2026-11-28**

**This was a real authentication bypass, pre-existing since before the current arc, and it survived every prior pass on this path.** It was found by attacking the artifact rather than by reading it, and the finding is recorded in full because the mechanism is the durable part.

**The defect.** `verify_sig` opened with:

```rust
let timestamps = match node_data.get("_").and_then(|m| m.get(">")).and_then(|t| t.as_object()) {
    Some(t) => t,
    None => return Ok(()),          // ← "nothing to verify"
};
```

The comment above it read: *"Gun.js tolerates missing metadata in relay messages."* **That claim is false**, and it was the whole justification.

**Gun's actual behaviour** — `gun.js` v0.2020.1241, at the graph layer that runs *before* SEA sees a put:

```
:335  if(!(tmp = node._)){ err = ...+"no meta." }
:337  if(!(states = tmp['>'])){ err = ...+"no state." }
:350  if(u === state){ err = ...+"no state."; break }
```

Gun errors the entire message on a missing `_`, errors it again on a missing `>`, and errors **per key** when a child has no state of its own. It tolerates none of it.

**Why the permissive return was a bypass and not a leniency.** `Ok(())` left `is_public_space = false`, so the only rejection arm (`is_public_space && !allow_public_space`) could not fire — while nothing had been verified. The unsigned child was then:

1. inserted at `updated_at: 0.0` (`updated_at_times.get(&k)…unwrap_or(0.0)`);
2. passed through `ham_filter`, where an absent cache entry reads `None ⇒ not stale ⇒ New`;
3. inserted by `memory_storage` at `None ⇒ true`.

**MEASURED end-to-end before the fix**, against `Message::try_from(..., allow_public_space = false)`:

```
{"put":{"~abc.def":{"evil":"plain-unsigned"}}}                              -> ACCEPTED
{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{}},"evil":"plain-unsigned"}}} -> ACCEPTED
```

**Damage was bounded to CREATE-ONLY** — a `0.0` state cannot overwrite an existing child (`LwwOutcome::Keep` on `Ordering::Less`). It could still **forge any child key that did not yet exist in a victim's graph**, which is exactly what the write-certificate ACL exists to prevent.

**Also fixed in the same change — the per-child form.** A child present in the node but *absent from `>`* was likewise never visited by the verification loop (which walks `timestamps`) while `from_put_obj` inserted it regardless. Gun refuses this per key at `:350`. BEAM now refuses it too, in one sweep before the value loop, so the rejection is attributable to verification rather than to value conversion.

**Why it was invisible.** Every fixture in `src/message.rs` carried `_` and `>`. `grep -c '"put": {"[^"]*": {"[^_]'` returned **zero** — the shape that bypassed everything was the one shape nobody had typed. Four tests now cover it, including a **public-space control** so a blanket rejection cannot pass in their place:

- `node_without_metadata_is_rejected_in_signed_space` (both `allow_public_space` values)
- `node_with_empty_state_map_is_rejected_in_signed_space` (both values)
- `unstated_sibling_beside_a_stated_child_is_rejected`
- `metadata_less_public_write_is_still_accepted` — **the direction that matters**: Gun's `check.any` imposes no metadata requirement on a soul that claims no pubkey, so a fix that rejected everything would pass the first three and break every legitimate public write.

⚠️ **What is still NOT measured:** the peer side. Every Gun result above is a source read plus an in-process check; no second peer was stood up. See §8.4.


---

## §9 Where to read the primary sources — TWO DIFFERENT COPIES

**This is not a footnote. Nothing measured on one copy transfers to the other without re-measurement.**

| path | version | what it is |
|---|---|---|
| `/home/guan/src/gun-js` | **v0.2020.1239** | the reference checkout, read for source citations |
| `/home/guan/src/beam/tests/wire-live/node_modules/gun` | **v0.2020.1241** | what the wire-live relay subprocess actually loads, and what every RUN measurement in this document was taken against |

Measured divergence between them: `sea/index.js` is **250 lines** in 1239 and **248 lines** in 1241. Every `sea/index.js` line cited in this document as a Gun citation is the **1239** numbering, verified line by line. The same constructs sit one line earlier in 1241 — verified: `data.c.indexOf` is `:102` in 1239 and `:101` in 1241; `TODO: INTENT TO DEPRECATE` is `:115` and `:114`.

**⇒ Practical rule for anyone re-measuring:** run against `tests/wire-live/node_modules/gun` if you want to match the numbers in this document, and against `/home/guan/src/gun-js` if you want to read the source. **Say which one you used.** A citation without its copy is half a citation.

**⚠️ And the two copies disagree internally on `String.match` as well** — see §5.0. The live function is installed by `src/shim.js`, whose `tmp` chain carries two terms (`o['*'] || o['>']`) where the legacy `Type.text.match` in `gun.js` carries three. Both variants ship in one package. The live one is what enforces, and the live one is what §5 was measured against.

---

## REPORTED

Everything below was verified **this session** against the named artifact. Nothing here is carried from a prior report without re-reading.

**BEAM — every line read from the tree at `a89680f`, branch `master`, crate `beamdb` v0.19.2.** Lines whose numbers shifted when the gate landed were re-read after it; where an anchor below is from `message.rs`, it is the post-gate numbering.

- `src/sea/sign.rs:104-105` — pre-hash then sign (double hash). `:121` — `BASE64_STANDARD.encode`.
- `src/sea/verify.rs:82-95` — `decode_signature`, standard-first with url-safe fallback and a 64-byte assertion. `:117-120` — public key decoded as `BASE64_URL_SAFE_NO_PAD`. `:142-144` — double-hash verify.
- `src/sea/certify.rs:40-47` — `certify` copies `e`,`r`,`w`,`rb`,`wb` from the policy object. `:57-68` — `check_expiry` uses the **wall clock**. `:92-99` — `verify_certificate` (lossy). `:125-133` — `verify_certificate_raw` (faithful). `:136-142` — `is_certified`, **array-only** via `as_array()` — ⚠️ **STALE AT HEAD: fixed in `2963034`; `is_certified` now parses through `Certificants::from_json`.** The row is left as-read at `a89680f` because this table is a dated snapshot, not a current-state claim.
- `src/sea/encrypt.rs:142-144` and `:228-229` — `BASE64_STANDARD` for `ct`/`iv`/`s` (was `BASE64_URL_SAFE_NO_PAD` before §8.1). `:54-82` — nonce length dispatch `U12`/`U15`.
- `src/sea/decrypt.rs:230-232` — the test-side envelope builder, also standard.
- `src/sea/user.rs:296-298` — `encode_path` = `path.replace('/', "__")`, no inverse. `:408` — owner backup via `encrypt(&json!(sec), pair, None)`. `:486` — `verify_trust` calls the lossy `verify_certificate`. `:548` — `accept_grant` derives the ECDH key. **866 lines, 5 test attributes.**
- `src/message.rs:681` — `fn verify_sig`. `:723-729` — `first_seg` / `~@` fail-open / `&first_seg[1..]`. `:769-775` — `x.y` split taking the first two segments. `:794` — `BASE64_STANDARD` on the old-format path. `:876-882` — `verify_sig` called only when the first char is `~`, `return Err(e)` on failure. ⚠️ **STALE AT HEAD, AND THIS ONE IS SECURITY-RELEVANT: the first-char test is GONE.** Dispatch is now `soul_space(node_id)` (commit `2db5004`), because Gun's rule is *any* `~` with a pubkey-shaped second segment (`sea/index.js:206-216`), not `~` in position 0 — `abc~def.ghi` is signed space. A reader who greps the sentence above would conclude the old, bypassable rule is live. Current coordinate: `fn verify_sig` at `src/message.rs:835`, the metadata gate at `:875-882`, and the `soul_space` dispatch at `:1335-1357`. This row is left in place as the dated snapshot it is.
- `src/types.rs:242` — `String(s) => Ok(Value::Text(s.clone()))`; `:247-253` — object-without-`#` is the only drop path.
- `src/node.rs:1447-1465` — `PutOptions`, documented *"Currently a no-op; reserved for future enforcement"*, `_options` unused.
- `Cargo.toml:27` — `serde_json = { version = "1.0.64", features = ["raw_value"] }`. **`preserve_order` is absent** (`grep -c` → 0).
- **The policy engine EXISTS** (landed `61231a2`): `src/sea/lex.rs:38` `struct Lex` · `:108` `fn lex_match` · `src/sea/policy.rs:49` `struct Policy` · `:103` `fn policy_allows` · `:133` `fn lex_matches_pair` · `src/sea/certify.rs:225` `enum Certificants` · `:335` `fn check_cert`. Test attributes: `lex.rs` 13 · `policy.rs` 13 · `certify.rs` 27.
- **The WIRING (landed `a89680f`):** `src/message.rs:777-782` `BlobEnv { star, plus, colon, tilde }` deserialised from the wire text · `:785-790` verify-key selection (putter when delegated, else the graph owner) · `:794-803` the `*`-without-`+` hard rejection · `:805-813` cert verified via `verify_sync_raw` under **`key`**, deliberately not `verify_certificate_raw` · `:810` `parse_certificate` · `:816-824` `check_cert` with `put_state` from the put's own timestamp · `:835` the gate sits **before** the new-format arm.

**Gun.js — read from `/home/guan/src/gun-js` v0.2020.1239:**
`sea/index.js:99` (expiry vs `msg.put['>']`), `:101` (`r` is future work), `:102` (`indexOf('*' || certificant)`), `:104-110` (path derivation, `w` normalisation, four disjuncts, `+` rule), `:112-119` (`wb`, `TODO: INTENT TO DEPRECATE` at `:115`), `:123` (verification fail), `:126` (bare `return`, no `no()`, no `cb`), `:158-159` (`+`/`*` injection), `:174` (`SEA.verify(packed, raw['*'] || pub, …)`), `:180-188` (cert required only if all three present; `else` accepts), `:207-216` (`SEA.opt.pub`). `sea/sign.js:28,31`. `sea/verify.js:20,22`. `sea/pair.js:29-31`. `sea/encrypt.js:24-26`. `sea/certify.js:20-27` (certificant normalisation, single-element collapse at `:23`), `:49-56` (insertion order `c,e,r,w,rb,wb`). `src/shim.js:11-27` (the live `String.match`).

**Measured on Gun v0.2020.1241 by execution this session:**
`typeof require('gun').text === 'undefined'` · the live `String.match` source dumped and read · 20-case lex table (§5.1–§5.4, §5.8) · the lone-`<` table (§5.4) · the layer of `+`/`*` (§8.11, from the prior shard's capture, re-confirmed as consistent) · the same-policy/different-soul-depth pair producing ACCEPT then `Certificate verification fail.` (§5.7).

**Contradictions found and left UNRESOLVED:**
1. **`String.match("", {'<':'c'})` — brief says TRUE, measurement says TRUE, the T2 blueprint and ruling R1 say FALSE.** Measured TRUE, and **the landed code implements TRUE** (`lex_lone_lt_is_a_less_or_equal_bound`). The trace's error is identified at §5.4. **R1 is stale; it is recorded here rather than edited, because superseding a ruling is not mine to do.**
2. **`Value::from_json_ref` drops the cert — the plan card says yes, the source says no.** Source governs: the cert is preserved as `Value::Text`. §8.11.
3. **`user.rs` LOC/test count — the plan says 536/0, HEAD measures 866/5.** Both stated; the measured one governs. §8.9.
4. **Which `String.match` runs — `sea/index.js` says `Gun.text.match`, the runtime says `shim.js`.** Runtime governs; §5.0.
5. **`m` insertion order — source implies `: → ~ → + → *`; the prior RUN captured `["*","+",":","~"]`.** Unresolved. Moot for the inner cert under `raw_value`, not moot for diagnosing captured frames.

---

## NAMED UNKNOWNS

1. **§5.4 is resolved in code but no longer has a ruling behind it.** `lex_lone_lt_is_a_less_or_equal_bound` implements the measured `<=` semantics; **ruling R1 says the opposite and is now stale.** Somebody should record that R1 is superseded, or the next reader will find a test and a ruling that disagree and have no way to order them. **Highest-priority documentation question in this document.**
2. **Peer-side enforcement has never been observed** (§8.4). Every verdict in this document is the writer's own `check.pub`.
3. **`abc~def.ghi` has no two-peer wire test** (§8.7 Case A) — but it is no longer accepted unsigned. `unsigned_put_into_content_tilde_soul_is_rejected` loops `for aps in [true, false]` and asserts rejection on both, so `allow_public_space` no longer opens it. **Rejected in-process against Gun's own `check.pub`; still not observed on a live second peer.**
4. **`wb` behaviour is entirely unmeasured** — read-only from source, never driven end-to-end.
5. **`e` expiry enforcement was never driven end-to-end against a real Gun peer.** The `msg.put['>'] > parseFloat(data.e)` comparison is read as plausible, not run.
6. **The `+`-must-contain-certificant rule was tested only in a reimplementation** (returning `PATH_MUST_CONTAIN_CERTIFICANT`), never end-to-end.
7. **`gun.min.js` vs `src/shim.js` vs `Type.text.match` — three bodies, two variants, one package.** The `<`-only behaviour was measured against the live one; whether the min build agrees is untested.
8. **No source evidence that Gun collapses a single-element `c` array to a bare string** — `certify.js:23` *does* collapse (`certificants.length === 1` ⇒ return the element), so the collapse is real at the writer, but the blueprint's claim that this is unsupported is itself contradicted by that line. **Both sides stated; `certify.js:23` is the artifact.**
9. **Whether a BEAM-emitted `+`/`*` blob placed on the wire is accepted by a real Gun receiver** — untested. BEAM now **reads** both fields (`src/message.rs:777-782`) and **emits** neither; `certify()` mints a cert but nothing injects it into an outbound blob.
10. **The performance cost of a P-256 verification per cert-bearing put** is unmeasured, and this document does not measure it.
11. **`tests/panic/` (18 scenarios) was not read this session**; its SEA coverage is unknown.

---

### §8.15 ⚠️ READ THIS BEFORE TRUSTING ANY LINE NUMBER IN THIS DOCUMENT — TWO GUN VERSIONS ARE CITED

**Measured 2026-11-28.** Two Gun checkouts exist on this box and **this document cites both without marking which line numbers came from which**:

| path | version | what it is for | line numbering |
|---|---|---|---|
| `tests/wire-live/node_modules/gun` | **v0.2020.1241** | **every runtime measurement** | — |
| `/home/guan/src/gun-js` | **v0.2020.1239** | source reading at rest | **1239's numbering** |

Citation census over `src/` + `docs/`: **22 occurrences of `1241`, 5 of `1239`.** The `1241` set is concentrated in the SEA crypto/envelope comments (`message.rs:573,598,846,975,993,2425,2666,2691`; `sea/b64.rs:14,128`; `sea/encrypt.rs:17,358`; `sea/work.rs:118,163,197`). The `1239` set is `router.rs:1351` (HAM mirror) and `sea/lex.rs:195`.

**⇒ A line number in this document is a coordinate in a particular checkout, and which checkout is not stated at the citation site.** Thirty-four versions apart is small; `sea/index.js` line drift has already been observed within this arc (§8.14 records `:111-114` → actual `:112-118`). **When a line number matters, re-grep it in the checkout you are about to act on, and say which one you used.**

⚠️ **This is a documentation hazard, not a code defect, and it is recorded rather than fixed because fixing it means re-deriving every citation against one pinned version — a task worth doing deliberately, not as a side effect of another lap.**

### §8.14 ⚠️ `~@` ALIAS WIRE FORMAT — **BEAM-TO-GUN ALIAS INTEROP IS BROKEN, AND IT IS REACHABLE**

**Severity raised 2026-11-28 on a corrected reachability measurement.** An earlier note in this register, and in the memory bank, recorded `User::create`/`User::auth` as having *"46 call sites, ALL in `src/sea/mod.rs` (the test module) — zero production callers."* **That was wrong.** `src/sea/user.rs:297` is `pub fn user(&mut self) -> UserBuilder<'_>` on `Node`, and `UserBuilder::create` / `UserBuilder::auth` (`:303`, `:309`) are both `pub`. `lib.rs:44-45` exposes `pub mod sea` and `pub use node::{..., Node}`; `sea/mod.rs:15` is `pub mod user`. **Any downstream consumer of `beamdb` can call `db.user().create(alias, pass)` and write an alias today.** Measured split: **2 production call sites** (`src/sea/user.rs:305`, `:310`), 44 test/doc.

**Two structural divergences, not one.** An earlier record named only the value shape; the soul shape differs too:

| | soul | child key | value |
|---|---|---|---|
| **Gun** (`sea/create.js:74`) | `~@<alias>` | `~<pub>` | `{'#': '~<pub>'}` — a **link** |
| **BEAM** (`src/sea/user.rs:52-56`) | `~@` | `<alias>` | `{"pub","epub","auth","salt"}` — a **JSON text blob** |

**Consequence: every alias BEAM writes is refused by every Gun peer.** `sea/index.js:83-87`:

```js
check.alias = function(eve, msg, val, key, soul, at, no){
  if(!val){ return no("Data must exist!") }
  if('~@'+key === link_is(val)){ return eve.to.next(msg) }
  no("Alias not same!");
};
```

`link_is` returns a string only when `valid(d)` yields one (`:204`); a JSON text blob is falsy ⇒ `"Alias not same!"`. **The inverse direction is equally broken:** a BEAM `User::auth` reads `BeamValue::Text` (`:79`) where Gun wrote a link object.

**Why it is NOT fixed in this pass, stated as a scope decision rather than a deferral:** the fix is a coupled three-part feature, not a guard. It needs (a) a Gun-shaped WRITER, (b) a reader that accepts both shapes, and (c) an inbound gate — **and `Node::put` does not sign** (`src/node.rs:1039` builds `Put::new(updated_nodes, None, my_addr)`), so publishing a Gun-shaped alias needs a signed-put path that does not exist in this tree. **Closing only the inbound gate would make BEAM refuse to relay its own aliases: it would break BEAM↔BEAM, which works today.** A partial fix is strictly worse than the documented divergence, so the divergence stays documented and the feature is scoped separately.

**Reachability from the WIRE: none.** `grep -rn "encode_path" src/message.rs src/router.rs src/adapters/` → zero. The alias path is reached only through the public API, never through an incoming put.

### §8.13 ⚠️ A STRING ENCODING AN OBJECT WAS ACCEPTED UNVERIFIED IN SIGNED SPACE — **FIXED 2026-11-28**

**The fourth half of the same bypass class as §8.12**, and the one every earlier pass walked past. Fixed in the same day as §8.12, one value shape over.

**The defect.** The old-format branch of `verify_sig`:

```rust
// OLD FORMAT: {: signed_data, ~: signature}
// If the value doesn't have old-format fields, skip it —
// it's not a signed envelope, just relay data.
if !signature_obj.contains_key(":") && !signature_obj.contains_key("~") {
    continue;
}
```

**The comment is true in public space and false here.** Everything in that loop is a child that `>` claims was written in a signed soul. A `continue` means *accept without verifying*.

**The shape that survives every guard above it.** A child value which:

1. **is a string** — so `value.as_str()` succeeds;
2. **parses as JSON** — so `serde_json::from_str` succeeds;
3. **is an object** — so `json.as_object()` succeeds;
4. **carries neither `{m,s}` nor `{: ,~}`** — so both format arms are false and execution reaches the `continue`.

```json
{"put":{"~<owner>":{"_":{"#":"~<owner>",">":{"k":1000}},
                    "k":"{\"pwned\":true,\"admin\":true}"}}}
```

**MEASURED, not reasoned.** Two probe tests asserted `.is_err()`; **both FAILED — `Message::try_from` returned `Ok`.** The probes were removed after serving their purpose; the permanent tests are their descendants.

**Gun rejects this shape** — ⚠️ **DERIVED BY READING, not executed.** `SEA.pack` (`sea/index.js:220-229`) finds no `~` in the parsed metadata and calls `cb(d)` with the raw put; `SEA.verify` (`sea/verify.js:9-33`) then hashes `json.m` (undefined) and throws, surfacing as `no("Unverified data.")` at `sea/index.js:176`. **The BEAM side WAS measured; Gun's side was not run.**

**Why every earlier fix missed it.** The fail-closed block directly above enumerates what was measured as closed — plain string, link `{#:…}`, number, key != `pub`, unparseable, not-an-object. **It reads as a complete account of the class and is a complete account of six MEMBERS of it.** A class is never exhausted by an enumeration of its members; that is the durable lesson, not the bug.

**Fix:** the `continue` became a `return Err("signed-space value parsed as an object with no envelope fields (neither {m,s} nor {: ,~})")`.

**Tests:** `string_encoded_object_in_signed_space_is_rejected` (the literal fixture) · `attacker_controlled_string_object_is_rejected` (arbitrary payload — the rejection is on the SHAPE, not the content) · **`genuine_signed_envelope_is_still_accepted` (the positive control — without it a reject-every-string patch would pass both).**

### §8.16 THE CLOSURE AUDIT OF `verify_sig` — every `continue` in the loop, named

**Written because §8.13's lesson was that an enumeration is not a closure.** So the enumeration was extended to the whole loop rather than to one more member. Four `continue`s exist inside `verify_sig`'s per-child loop; each is listed with why it is not a bypass. **If a fifth appears, it needs the same treatment before it merges.**

| # | the `continue` | why it is safe |
|---|---|---|
| 1 | `if child_key == "_" { continue }` inside the sibling sweep | `_` is the metadata child itself, not a data child. It has no `>` entry by construction (it *is* `>`'s parent), so the sweep would otherwise reject every frame. |
| 2 | `None => continue` — child named in `>`, absent from the node | There is nothing to verify **and nothing to insert**. `from_put_obj` iterates `node_data`, so an unstated child never reaches storage. Verified by reading the insertion loop, not assumed. |
| 3 | `let Some(owner_key) = … else { continue }` — the `~@` / public-key-list family | Deliberate, and pinned: §8.14. There is no graph owner to verify against; the alias VALUE is genuinely unchecked, and `alias_soul_accepts_a_non_self_link_value` pins that as an open permissive divergence rather than an accident. |
| 4 | `if value.as_str() == Some(owner_key) { continue }` — a bare `pub` child | Gun's one legitimate non-envelope value (`sea/index.js:128-131`), **measured** at v0.2020.1241, and the soul-shape condition is load-bearing: `abc~def.ghi/pub` is rejected by Gun and by BEAM (`bare_pub_child_in_non_owner_signed_soul_is_rejected`). |

**The `return` audit, run immediately rather than deferred.** `continue` was the shape that bit, so the sibling shape was measured in the same pass instead of being named as future work:

```
grep -n 'return Ok' src/message.rs   ->  4 hits, ALL inside `//` comments
```

**`verify_sig` contains ZERO `return Ok`.** All eight `return`s in the function body are `return Err`, each rejecting a specific shape (`:901`, `:1020`, `:1095`, `:1146`, `:1181`, `:1236`, `:1252`, `:1275`). The function has exactly one success path — reaching the end of the loop — and no early acceptance. **That is the property the two bypasses violated, and it now holds by measurement rather than by reading.**

**The `?` sweep, also run in the same pass.** Every `?` inside the loop was read. All of them are rejections — `.ok_or(...)?`, `.map_err(...)?`, `.or(Err(...))?` — and **there is no `let _ =` binding a `Result` anywhere in the function** (`grep -nE 'let _ ='` over the loop range → zero). The one pattern that could have hidden an acceptance is `?` on a `Result<_, E>` whose `Ok` is silently discarded; that shape does not occur.

The only `Ok` consumption in the loop is `Ok(_) => continue` at `:1249`, which continues **after a successful signature verification** — the opposite of the defect.

**⇒ The loop has no early acceptance of any syntactic shape: no `return Ok`, no `continue` that skips verification (all four accounted for above), no discarded `Ok`, and one exit that is `Ok(())` after the loop completes.**

⚠️ **A doc comment at `:2686` predicts this exact future defect** — *"It would fail if the skip ever became conditional on the current child while still `return`ing — e.g. someone adding `if child_key == "pub" { return Ok(()) }` in this loop."* **The prediction is now backed by a measurement that zero such returns exist**, rather than by a comment asserting it.

### §8.17 ✅ THE NEW-FORMAT `{m,s}` SIGNATURE BINDS THE PAYLOAD ONLY — **CLOSED BY REFUSAL 2026-11-28**

**Status: ✅ CLOSED.** The `{m,s}` arm in `src/message.rs` now **refuses** new-format in signed
space. `c10` and `c13` were the bypass register and now **pass and are un-ignored as regression
guards**; `c1b` asserts the post-fix property (new-format is refused at *any* key, so the
legitimate case cannot be less rejected than the transplant). **`c6` — a separate `#`-soul
classification defect, never part of this bypass — is also CLOSED and RUNNING: it asserts the
post-fix property and passes, with zero `#[ignore]`s remaining in
`tests/adversarial_shard_probe.rs`.**
**`wire_live` 8/8, cross-impl parity 17/17 and cross-backend mesh all stay green with the
refusal in place**, which is the measured answer to "does this break compat".

**The defect.** BEAM verifies the new-format arm at `src/message.rs:1142` with:

```rust
if signature_obj.contains_key("m") && signature_obj.contains_key("s") {
    match crate::sea::verify_sync(&json, verify_key) {   // `json` is the attacker-supplied {m,s}
        Ok(_) => continue,
```

`verify_sync` reads `m` and `s` and verifies the signature over **`m`** — which, on the
new-format path, is the payload text alone. **Soul, child key and state are NOT in it.**

**⚠️ CORRECTED 2026-11-28 ~11:28 ET — the first version of this section was WRONG about Gun.**
It claimed `SEA.opt.pack` rebuilds `{m:{'#','.',':','>'}, s}` from the frame and verifies that,
so that Gun binds soul/key/state for new-format values. **That was a source read and it is
FALSE.** Executed against a live Gun v0.2020.1241 peer: `pack` passes a new-format value
through **unchanged**. The rebuild is guarded three lines above it (`sea/index.js:223`):

```js
var sig = ((u !== (meta||'')[':']) && (meta||'')['~']);
if(!sig){ cb(d); return }        // ← new-format has no `~` ⇒ frame returned untouched
cb({m: {'#':s||d['#'], '.':k||d['.'], ':':(meta||'')[':'], '>':d['>']||Gun.state.is(n, k)}, s: sig});
```

**So Gun's new-format path falls through to `SEA.opt.fall_verify`, which verifies the payload
only — the same weakness BEAM has.** The old-format `{"~",":"}` path IS the one that binds
all four fields, which is exactly why the old-format transplant was **rejected** and the
new-format transplant was **accepted** in the same probe run.

**What the divergence actually is, measured.** Behaviour splits on the shape of `m`:

| `m` shape | Gun | BEAM |
|---|---|---|
| scalar text (`"hello"`, `"42"`, base64) | **ACCEPTED** and transplantable at another key / soul / root | ACCEPTED |
| JSON text of an object (`{"ct":…,"iv":…}` — **BEAM's grant/secret shape**) | **REJECTED** at every location | ACCEPTED |

Gun rejects the object-`m` case **by accident, not by policy**: `fall_verify` hashes
`TextEncoder().encode(S.parse(json.m))`, and for an object `S.parse` returns an object which
`TextEncoder` coerces to the literal string `"[object Object]"` — so the hash never matches.
Measured directly and confirmed by re-running the coercion in isolation.

**⇒ The consequence is bigger than the ACL, and it was hiding behind it: BEAM's grant and
secret writes never reach a Gun peer at all.** Their `m` is object-JSON-text, so a real Gun
node refuses them. BEAM's interop gap with Gun is therefore *upstream* of signature binding.

#### ⭐ NEWLY MEASURED 2026-11-28 12:25 ET — GUN'S OWN WRITER EMITS OLD-FORMAT, so `{m,s}` is not a Gun wire format

**This answers the question §8.17 left open** (“what does a real authenticated Gun writer emit on the wire?”) and it **narrows the finding's scope**. Measured by tapping the raw WebSocket ingress (`mesh.hear`, `gun.js:1399`) on a live Gun v0.2020.1241 relay, with a real authenticated `gun.user()` writing to its own graph:

```
[GUN-HEAR-PUT] {"put":{"~<pub>":{"_":{"#":"~<pub>",">":{"wireprobe":1795886383462}},
               "wireprobe":"{\":\":\"SCALAR-WIRE-TEST-2\",\"~\":\"2dulGb...==\"}"}}}
```

**The value on the wire is the OLD format `{':','~'}`, serialised as a JSON string.** Gun's writer path
(`sea/index.js:137`, `msg.put[':'] = {':': …, '~': data.s}`) converts before transmitting, and the frame
was **executed, not read** — the earlier source read of that line is now confirmed by observation.

`<CONTROL>` **FINAL RE-MEASUREMENT 2026-11-28 18:15 ET — on PRISTINE gun and a STOCK relay.**
⚠️ **Two provenance corrections first, both found by adversarial review:** (1) the local
`tests/wire-live/node_modules/gun/gun.js` had been carrying two `console.error` taps I added for logging,
so it was NOT pristine — it has been restored to the published tarball, **md5
`db548064752ad5bfad44fc698c0f5fbb`**, verified. (2) the earlier relay carried a `root.on('get')` handler
so read-backs worked; the final run uses a **stock relay** (`Gun({web: <plain http.Server>, …,
axe:false, multicast:false})`) with **storage read directly from `gun._.root.graph[soul][key]`
in-process** — not a wire read-back, so it cannot be satisfied by a value that was already there.
Artifact: `/tmp/wp/final3.out`. Every probe writes to a **freshly-minted soul**.

| # | payload | stored at a fresh location | wire error |
|---|---|---|---|
| T1 | old-format `{':','~'}`, replayed as-is | **NO** | `"Unverified data."` |
| T2 | old-format, same value, different key | **NO** | `"Unverified data."` |
| T3 | old-format, `>` forced to `9e15` | **NO** | **NONE** |
| T4a | `{m,s}` scalar `m` | **YES** | none |
| T4b | same `{m,s}` blob, different key | **YES** | none |
| T4c | same `{m,s}` blob, different owner-soul path | **YES** | none |
| T5 | same `{m,s}` blob, at `~<pub>` root | **YES** | none |
| T6 | control: unsigned plaintext | **NO** | `"Unverified data."` |
| T7 | control: blob signed by a different keypair | **NO** | `"Unverified data."` |

**Both controls refuse ⇒ the instrument discriminates.** And the **closing control** that makes T1/T2
mean *"relocation refused"* rather than *"invalid value"*: the genuine old-format frame replayed at its
**exact original location is ACCEPTED with no error** (`C1`), while the same frame replayed there with
`>` advanced by 1000 ms is **REFUSED** with `"Unverified data."` (`C2`) — which also proves `>` is among
the signed bytes.

**ISOLATION MATRIX — what the old-format signature actually binds (measured 18:15 ET).** Starting from the
genuine frame, change ONE thing at a time and replay at its own location:

| change | stored | wire error |
|---|---|---|
| nothing (identical replay) | present | none |
| `>` advanced by 1000 ms | present (from the prior replay) | **`"Unverified data."`** |
| key changed, soul unchanged | **ABSENT** | **`"Unverified data."`** |
| soul changed, key unchanged | **ABSENT** | **`"Unverified data."`** |

⇒ **The old-format envelope binds soul, key AND state.** ⚠️ **The state-shift row's read-back is
NON-INFORMATIVE** — the identical replay immediately before it had already stored that value at that
location — **so for that row the ERROR is the signal, not the stored state.** Stated explicitly because
this is exactly the non-discriminating-read-back class this document exists to catch.

**THE SHAPE OF `m` DECIDES WHETHER IT VERIFIES AT ALL (measured with an accepted control, artifact
`/tmp/wp/objm2.out`).** ⚠️ **A first attempt at this probe was VOID — all three cases failed, including the
control, because the `m` presented was not the content that had been signed. The control is what caught
it; a failing control means no result.**

| `m` signed as | result |
|---|---|
| a scalar string | **ACCEPTED** (control, same run) |
| a JS object | **REFUSED** `"Unverified data."` |
| the JSON **text** of an object | **REFUSED** `"Unverified data."` |

⇒ **`fall_verify` hashes `TextEncoder().encode(await S.parse(json.m))`; an object coerces to the literal
string `"[object Object]` and the hash can never match.** That is why object-`m` is refused — **and it is
why BEAM's `{ct,iv,s}`-stringified-as-`m` writes are invisible to Gun peers entirely.** This is the
mechanism behind consequence ② below, now measured rather than inferred.

**What this means for the report, stated at its measured size and no larger.**

1. **Gun's location-binding works on the path Gun actually emits.** The old-format envelope carries a
   signature over `{#, ., :, >}` and a transplant of it is rejected. **This is not a Gun ACL hole for
   Gun-native writes.**
2. **`{m,s}` is a format BEAM invented, not one Gun produces.** BEAM's fifth bypass was reachable
   *because* BEAM chose a shape whose signature covers only `m`. **The defect is real, and it is BEAM's.**
3. **⚠️ The residual Gun-side observation, labelled as observation.** A hostile peer writing raw frames CAN
   plant a scalar-`m` `{m,s}` value at any location and the relay **accepts and stores it** (T4a–T5 above).
   Exploiting that requires a victim to have signed a *scalar* payload and the attacker to
   have seen the blob; Gun's own writer emits old-format, so such a blob does not arise from ordinary Gun
   use. **MEASURED 2026-11-28 17:19 ET — the relay STORES it and SERVES it on read; it is NOT broadcast.**
   ⚠️ **Corrected — an earlier version of this paragraph claimed it was "pushed to already-connected
   peers". That probe used `.get().on()`, which is a SUBSCRIPTION, so it measured ordinary pub/sub and
   could not falsify the claim it was drawing.** The discriminating probe: a raw WebSocket peer connected
   to the relay which **never sent a get** for the soul received **zero** frames containing the token,
   while the value was independently confirmed stored (`STORED`, no wire error). **⇒ What is established
   is that acceptance is RELAY-MEDIATED, not local — a planted blob becomes available to anyone who later
   reads that location. It is not pushed to peers that did not ask.**
   ⚠️ **STILL UNMEASURED: whether the relay re-serves a planted blob to a peer that was OFFLINE at write
   time and reads later.** Expected yes (it is stored), but not probed.
4. **The `9e15` LWW-hijack: Gun NEVER STORES such a write — and BEAM applies it at once.** ⚠️ **Corrected
   2026-11-28: the earlier text here said "Gun is slow" and gave a 24.86-day fire time. BOTH WERE WRONG.**
   `gun.js:369-372` defers by `MD` and **re-invokes `ham` on expiry with `state` still `> now`**, so it
   defers again: one hop is `MD / 86400000` ≈ 24.85 days, and the total is `9e15 / 2147483647` ≈ **4.19
   million hops ≈ 285,000 years** — 24.86 days was ONE HOP presented as the total, and a maintainer checks
   that against their own constant in one line.
   **And the `return;` at `:372` exits `ham` BEFORE the `root.on('put', …)` emit at `:382`**, which is what
   SEA hooks (`sea/index.js:10`) and any storage adapter. The frame is therefore **never stored at all** — it survives only as a
   pending `setTimeout` closure, re-armed each hop, and is lost on process restart.
   **Measured (T3):** a `9e15` write at a fresh soul produced **no error and no stored value** — neither
   persisted nor propagated, and silently so. **⇒ THE ACCURATE DIVERGENCE IS IN OPPOSITE DIRECTIONS from
   where this document first placed it: Gun silently NEVER APPLIES the write; BEAM applies it immediately
   because nothing bounds `>` in BEAM.** The BEAM-side defect is unchanged and real; the Gun-side
   characterisation ("slow") was wrong and is retracted. ⚠️ **Do not read this as "Gun reports an error" —
   it does not. A silent non-store is its own observation.**

**Why Gun never reaches the `{m,s}` path at all — measured, and it is structural.**
`SEA.encrypt('…', pair, null, {raw:true})` returns **`{ct, iv, s}`** — there is **no `m` key**. The default
(storeable) form is the same object inside a `SEA{…}` string. So a Gun secret is never wrapped as
`{m, s}`; the `s` field is the ciphertext's own proof and the *envelope* is signed by the put frame's
`{':','~'}` wrapper. **BEAM imitates the encrypt output shape (`{"ct","iv","s"}`) but then signs that
object's JSON text as `m`, producing a `{m,s}` whose `m` is object-text — a shape Gun's `fall_verify`
cannot hash.** The divergence is a *composition* error in BEAM, not a lax check in Gun.

**Instrument note for whoever re-runs this.** The first attempt reported all three replays *rejected*,
including the control — which is how you know the harness is wrong rather than the world: Gun's duplicate
detector (`dam:"?"`) silently swallows a replayed message id before any signature check. **A falsifier whose
CONTROL fails is measuring the harness.** Fresh `#` per replay is mandatory.

**Measured consequence (`c1b`, `c10`, `c13`).** Any owner-signed `{m,s}` blob an attacker has
SEEN can be re-planted as a child value at:

- **a different child key** (`c1b`: legitimate `k` → attacker's `victimkey`), and
- **any soul under the same owner**, including `~<owner>/grant/pathA/…` → `…/pathB/…` → the
  root (`c13`), and
- **with any state**, e.g. `9e15`, which wins last-write-wins **permanently**
  (`lww::resolve_values` → `Replace` on `Greater`).

**Reachability is not theoretical.** A grant ciphertext is exactly such a blob
(`sign_value(&enc, pair)` at `src/sea/user.rs:460/475/520/571`), and so is every certificate —
it travels in plaintext inside `+` on every delegated write. `c10` re-plants a captured cert as
a child value and it is **ACCEPTED**.

**⚠️ What is NOT possible, measured — do not overstate this.** `c14` shows a blob signed by
owner A is **REJECTED** in owner B's graph. The verify key genuinely is the graph owner.
**This is a binding gap inside one owner's own graph, never a forgery of another owner's data.**
It lets an attacker who has seen one signed blob choose *where inside the victim's own graph*
that blob's content appears, and at what state. Severity is bounded by that, and the bound is
what keeps this from being a full impersonation break.

**Why fifteen adversarial shapes could not see it.** `adversarial_value_shapes_never_reach_the_signed_graph`
covers new-format *shapes* (A6/A7/A10/A11) — but **every one carries an invalid or absent
signature** (`s:"y"`, `s:123`, no `s`). Those reject on *verification*. **A VALID signature over
the WRONG CLAIMS was never tested.** The same lesson as §8.13, one level up: an enumeration is
not a closure, and a shape census is not a semantics census.

**⚠️ AND THE SECOND-ORDER LESSON, which cost this document a false claim.** The first version of
this section asserted a Gun mechanism **from reading Gun's source**. Executing the reference
falsified it in one probe. `beam_parity_gun_calibration_principle` exists for exactly this: any
claim of the form *"the reference does X and we do Y"* requires **running** the reference.
A quoted code block is not an execution, and the guard that defeats it was three lines above the
branch being quoted.

**The fix, restated correctly.** ⚠️ **"Reconstruct the pack shape from the frame and verify
that" is WITHDRAWN** — it would implement a mechanism Gun does not run for `{m,s}`, so it would
create a divergence rather than close a shared hole. The correct move, measured:

1. **Emit the format Gun actually binds.** The old-format `{':', '~'}` envelope carries a
   signature over `{#, ., :, >}` — proven binding, rejected-on-transplant in the probe. `cert_put`
   (`src/message.rs:2045-2080`) already signs exactly that shape. `sign_value` must gain the
   location it is signing for, which is the real cost: 4 production call sites.
2. **Then binding soul/key/state is nearly free**, because that path already binds all four.
3. **`m` must stop being object-JSON-text** if these writes are ever to be visible to Gun at all.

**✅ DONE 2026-11-29 — `5f9bd05` wired the write side.** All five production write sites in
`src/sea/user.rs` (`trust` · `secret` create · `grant` recipient · `grant` owner backup · `secret`
write) now route through `Node::put_signed_json(local, wire, pair)`, which signs
`{#: soul, .: key, :: payload, >: state}` — the location AND the state, which is the whole point.

**Proven at the WIRING layer, not by compile.** A spy storage adapter drives the REAL
`User::grant()`, captures the REAL `Put` the router emits, serialises it with the production
`Put::to_string`, and feeds those bytes to the production `Message::try_from`. All three grant
frames PASS and zero bare ancestor links appear; the test also asserts at least one child is a
`{':','~'}` envelope, so a vacuous pass cannot masquerade as success. **Falsified:** reverting the
recipient-grant writer to `sign_value` produced the boundary's own refusal —
`unsigned non-envelope value in signed space (link or scalar)`.

**Also incidentally answered: step 3 above.** Because these five paths now emit `{':','~'}`, the
object-`m` JSON-text leak that made BEAM's writes invisible to a real Gun peer is no longer on
them. It remains live only on the orphaned `sign_value` path (below).

⚠️ **What IS still owed, and it is narrower than this paragraph used to claim:**
`sign_value` (`src/sea/mod.rs:460`) is now an **orphan** — zero production callers, and its
`{m,s}` output is refused in signed space. Making it sign the location is a **BEAM↔BEAM
wire-format change** carrying its own compat question, and it is **not on this release path**.
Full measured record: `drawer_wing_beam_acl-parity-recon_9ff0b5e7e22cf49a4b4897a7`.

**Pinned as REGRESSION GUARDS (all now RUN and PASS, none `#[ignore]`d):**
`c1b_new_format_state_and_key_transplant` · `c10_owner_signed_cert_blob_replanted_as_child_value` ·
`c13_soul_is_unbound_too` · `c6_hash_soul`.

**✅ SUPERSEDED — `c6` IS FIXED. See §8.18 below.** This paragraph used to read: *"a soul of exactly
`#` is accepted at `allow_public_space=false` (`c6`) … Undocumented in BEAM; reported, not fixed."*
Measured against gun and closed 2026-11-28; the content-addressed gate now enforces both the
hash preimage and `allow_public_space`.

---

### §8.18 ✅ CONTENT-ADDRESSED (`#`) SOULS — HASH VERIFIED AND PUBLIC-SPACE GATED — **FIXED 2026-11-28**

**Status: CLOSED.** This closes the `c6` item §8.17 left open, and replaces a comment in the
code that asserted a gun behaviour which is measurably false.

#### What BEAM did wrong

`from_put_obj` opened the child loop with:

```rust
if node_id == "#" {
    // Content-hash addressed data. Gun.js relays these without verification at
    // the transport layer -- hash verification belongs at the storage layer. We
    // skip the check here so relay nodes can forward content-addressed data they
    // don't need to validate.
    // (Previous code compared BASE64_STANDARD.encode(hash) against a hex-encoded
    // child key -- a format mismatch that rejected all client audit log entries.)
} else if is_public_space && !allow_public_space {
    return Err("public space writes not allowed ...");
}
```

Two defects in one branch:

1. **A FALSE CLAIM ABOUT THE REFERENCE.** *"Gun.js relays these without verification at the
   transport layer"* is measurably wrong — see the table below.
2. **A BYPASS OF `allow_public_space`.** A `#`-bearing soul classified as `SoulSpace::Public`, but
   the `if` arm skipped the public-space rejection entirely, so an **unsigned** write landed in a
   node configured to refuse **all** public-space writes, provided the writer computed any
   well-formed hash.

The parenthetical is itself evidence the gate was never right: an earlier attempt was **abandoned**
over a base64-vs-hex mismatch rather than fixed, and the mismatch was recorded as a reason to skip
rather than a bug to close.

#### What gun actually does — MEASURED, not read

Pristine `gun@0.2020.1241` npm tarball (`gun.js` md5 `db548064752ad5bfad44fc698c0f5fbb`), stock
relay (plain `http.Server`, `file:null`, `radisk:false`, no `root.on('get')`, no taps), raw
WebSocket put frames, storage read from `gun._.root.graph[soul][key]` (not a wire read-back, so a
result cannot be satisfied by a value that was already there). Every probe uses a fresh soul.

**The instrument is committed and reproducible:**
```
cd tests/wire-live && node _content_hash_parity.mjs
```
It asserts the gun tarball's md5 before running, prints `PRISTINE: yes`, and re-derives every row
below — hash verification, both encodings, dispatch precedence, and the per-type preimage. A doc
citing a probe that does not exist is a citation to nothing, which is why the script ships.

| Probe | Result |
|---|---|
| `#` soul, key carries the **correct** digest | **ACCEPTED** |
| `#` soul, key carries a **wrong** digest | **REJECTED** `"Data hash not same as hash!"` |
| `#` soul, key has **no** `#` at all | **REJECTED** `"Data hash not same as hash!"` |
| key suffix as **base64** | ACCEPTED (`check.hash` primary comparison) |
| key suffix as **hex** | ACCEPTED (`hexToBase64` fallback branch) |
| mid-soul `abc#<hash>` | ACCEPTED — routed by `soul.indexOf('#')`, not equality |
| soul that is BOTH signed and hash-bearing (`~pub#x`) | `"Unverified data."` — **`SEA.opt.pub` runs FIRST** |
| plain public soul, unsigned (control) | ACCEPTED — public space is unsigned by design |

**Dispatch order confirmed** (`sea/index.js:51-66`): `~@` → `~@*` → `SEA.opt.pub` →
`indexOf('#')` → `check.any`. Hash-bearing is the **fifth** branch, evaluated **after** the
signature branch.

#### The hash preimage — measured per type

`check.hash` calls `SEA.work(val, null, cb, {name:'SHA-256'})`. What it hashes, by value type:

| Wire value | Preimage |
|---|---|
| string | the **raw content**, no surrounding quotes |
| number / boolean / null | `String(val)` |
| object (soul relation) | `JSON.stringify(val)` → `{"#":"soul"}` |

Confirmed by construction: a key built from `sha256("hello-content")` is ACCEPTED while
`sha256("\"hello-content\"")` is REFUSED.

**⚠️ THE NUMBER FORMATTER IS LOAD-BEARING.** Gun hashes `String(n)` — ECMAScript's
Number::toString. Rust's `f64::to_string` agrees for ordinary magnitudes and **diverges at the
extremes**:

| value | Rust `to_string` | JS `String` |
|---|---|---|
| `1e21` | `1000000000000000000000` | `1e+21` |
| `1e-7` | `0.0000001` | `1e-7` |

Using `to_string` would compute a different digest than the sender for those values and
**false-reject legitimate gun traffic — strictly worse than the hole being closed.** BEAM
therefore carries `js_number_string`, implementing ECMA-262 §7.1.12.1, verified against node
22.22.2 on 18 boundary values including `1e21`, `5e-324`, `-0`, and `f64::MAX`
(`js_number_string_matches_ecmascript`).

#### The fix

- New `SoulSpace::ContentAddressed` variant, reached in `soul_space()` **after** the signed test,
  mirroring gun's dispatch order.
- New `verify_content_hash` — SHA-256 over `content_hash_input`, compared against the last
  `#`-delimited key segment in **base64**, with a strict **hex** fallback (gun's `hexToBase64`).
  A hash-less or empty-suffix key is refused, matching gun.
- The `node_id == "#"` special case is **gone**. `ContentAddressed` leaves `is_public_space = true`,
  so `allow_public_space` now governs it like any other unsigned public write.

#### Why BOTH gates — and why they are not the same gate

**Integrity ≠ authorisation.** Any peer can compute a valid SHA-256 of arbitrary content, so a
passing hash proves only *the bytes are what the key claims* — it grants no write authority.
`allow_public_space` answers a different question (*may unsigned public-space writes land here at
all?*). The two are orthogonal and both apply; collapsing them either way would be wrong —
hash-only would reopen the authorisation hole, public-only would accept forged content.

**Divergence from gun, deliberate and in the strict direction:** gun has no
`allow_public_space` concept, so it accepts content-addressed writes unconditionally. BEAM refuses
them when a node disallows public space. This is the same class as §8.12's metadata rejection —
strict, documented, and pinned by a control asserting legitimate writes still land.

#### Test coverage (`src/message.rs`, `tests/adversarial_shard_probe.rs`)

| Test | Class | Covers |
|---|---|---|
| `js_number_string_matches_ecmascript` | unit | 18 node-verified values + non-finite |
| `content_hash_input_matches_measured_gun_preimage` | unit | one case per `Value` variant |
| `verify_content_hash_accepts_both_gun_encodings` | unit | base64 **and** hex; quoted-preimage refusal |
| `verify_content_hash_refuses_forgeries` | adversarial | 8 forgery shapes **plus an accepted control in the same run** |
| `soul_space_routes_hash_after_signed` | regression | gun's dispatch precedence |
| `content_addressed_soul_is_gated_by_allow_public_space` | e2e | refused at `false`, accepted at `true`, tampered hash refused at both |
| `valid_content_addressed_data` | regression | re-aimed: real hash accepted (flag now `true`, premise stated) |
| `invalid_content_addressed_data` | regression | **re-aimed**: was `is_ok()` with a false "matches Gun.js" comment, now `is_err()` |
| `c6_hash_soul` | adversarial | **un-ignored**, was the red register entry |
| `c11_hash_soul_partial` | adversarial | **gained assertions** — it printed and could not fail |

`invalid_content_addressed_data` is worth naming: the fixture's value says `invalid test post` while
its key is the hash of `test post`, so **gun rejects it and BEAM now agrees**. The test's own NAME
was right the whole time; only its assertion and its justification were wrong.

---

### §8.19 ✅ `>` RENDERED AS `.0` — LOCATION SIGNATURES WERE UNVERIFIABLE BY GUN — **FIXED 2026-11-29**

**Status: CLOSED.** Found by a shard briefed to **attack** the location-binding change rather than
review it — the same framing that found the fifth bypass. It is the first defect in this arc that
**BEAM's own suite could not see**, because BEAM agreed with itself on both sides of the hash.

**The defect.** `sign_value_at` (`src/sea/mod.rs`) built the signature preimage with
`serde_json::json!({"#": soul, ".": key, ":": payload, ">": state})` where `state: f64`.
`utils::next_state()` returns an **integral** `f64` on the first write in any millisecond
(`clock.last = now_ms as f64`, `n = 0`), and serde_json 1.0.151 renders that as
`1764331200000.0`. Gun's `SEA.opt.pack` (`sea.js:1507`) rebuilds `>` from
`d['>'] || Gun.state.is(n,k)` — a JS **number** — and `JSON.stringify`s it, yielding
`1764331200000` with **no `.0`**. Different bytes, different SHA-256, and Gun's `SEA.verify`
throws `Signature did not match.`

**Bounded to one class, measured on both sides.** Fractional states agree exactly
(`…000.001`, `…000.5`), negatives agree, and the wire format is untouched. The divergence is
integral ms-epochs only — which is, however, **exactly what a first write produces**, i.e. the
common case.

**Measured, executing Gun v0.2020.1241 with a passing control:**
```
CONTROL (Gun signs, Gun verifies, integral)   -> ACCEPTED
BEAM integral   (signed ">":1764331200000.0)  -> REFUSED  (Signature did not match)
BEAM fractional (signed ">":1764331200000.001)-> ACCEPTED
```
⚠️ **Two earlier probes of this produced all-refused tables and were VOID** — both passed the state
into `SEA.opt.pack`'s **fifth** parameter, which is the SOUL default, silently producing `m` with
`"#":<state>`. `pack(d, cb, k, n)` takes four. **The failing control is what caught it both times;
an all-refused table with no passing control is not a result.**

**Why the suite was blind.** Writer and verifier were canonicalised *together*, so BEAM verified
its own `.0` spelling perfectly. This is the "green on both sides of an undefined contract" shape.
A pre-existing golden frame from a real Gun peer (`valid_user_signed_data`, `>` = `1653463165115`
with no `.0`) is the only in-tree witness, and it only turns red when the canonicalisation is
removed.

**The fix.** One byte-builder, `sea::located_preimage`, used by the writer and the verifier:
`>` renders through `Message::js_number_string` (ECMA-262 §7.1.12.1, already in-tree and verified
against node on 18 boundary values). `sea::sign_bytes` hashes the preimage once, shared with
`sign()`. `to_writer` still emits `.0` on the wire, so there is **no wire change and no interop
risk with peers already emitting it**.

**Two consequences, both deliberate:**
1. **A signature cut over the old `.0` spelling no longer verifies.** Only affects BEAM builds
   between `c3bb520` and `1f18367`, and BEAM is unpublished. The alternative — accepting both
   spellings — would have widened the accepted-preimage set to keep a defect alive.
2. **BEAM's verifier is now STRICTER than Gun** on a non-numeric `>`: it fails closed, where
   Gun's `d['>'] || Gun.state.is(n,k)` uses any truthy value. A deliberate divergence.

**Test coverage:** one unit class, one regression class, one roundtrip through the real write path,
two adversarial cases, and an executed-Gun interop test that **asserts its own control first and
names the fact that a control-free version of it would be worthless**.

### §8.20 ⚠️ A FRAME COULD CARRY TWO PAYLOAD FIELDS — THE GATE AUTHENTICATED ONE AND THE READER DELIVERED THE OTHER — **FIXED 2026-11-29**

**Found by a hostile review shard briefed to attack the new tests, then confirmed by reading both sides. It is a production defect, not a test gap.**

`Message::verify_sig` selects its branch on **field presence**: the new-format arm
requires `m` **and** `s`; anything else falls through to the old-format arm, which
verifies `~` over the preimage built from `:`. `sea::unwrap_envelope` selected on
**arm order**, checking `m` before `:`.

A frame carrying `{":", "~", "m"}` — with **no `s`** — therefore satisfied the gate:
the signature over `:` verified, the frame was accepted, and the reader then
returned `m`.

```
gate authenticated: {"ct":"LEGITIMATE-CIPHERTEXT", …}
reader delivered:   {"ct":"ATTACKER-CIPHERTEXT", …}
```

The shard measured that splice end to end in-process. The concrete exposure is a
**relay serving the envelope to a reader with nothing to compare against** — a
fresh subscriber, or one holding an older value. A same-location replay at the
same `>` is dropped by LWW (`Ordering::Less`/`Equal` → Keep), so this is not a
universal overwrite. **Remote exploitability was not measured**; the local split
was, and it is decisive about the two surfaces disagreeing.

**Why every prior adversarial pass missed it:** all fifteen enumerated shapes carry
an **invalid or absent signature**, so they reject at *verification*. Nobody tried
a **VALID signature over the WRONG CLAIMS**. A shape census is not a semantics
census — the fifth firing of that lesson on this file.

**Both surfaces now refuse ambiguity, independently:**

| surface | change |
|---|---|
| `sea::unwrap_envelope` | `m` + `:` together → `Err("ambiguous envelope…")`, checked before either arm. The `:` arm now also **requires `~`**, because a lone `:` is legal user data that was being silently unwrapped to one of its own members. |
| `Message::verify_sig` | `m` + `:` together → `Err("ambiguous envelope…")`, checked before the new-format branch, so the frame never enters the store even if a reader bug is introduced later. |

**Two further self-contradictions found in the same helper and fixed:**
- `{"~":"SIG"}` with no payload fell through to `Ok(outer)` and **returned the
  envelope itself** — precisely the outcome the doc comment says the helper exists
  to prevent. A signature with no payload is now `Err`.
- A scan of the pass-through arm showed it was eager: any object with a `:`
  key had that key's value returned instead of the object. Now gated on `~` as
  well, with a control proving ordinary user data still flows through unchanged.

**Test coverage:** three unit tests on the helper (ambiguous refused, payloadless
envelope refused + plain-data control, colon-key data not unwrapped) and one
adversarial ingest test with its own **accepted control**. The falsifier is
recorded: with the gate guard removed, the test fails and the panic output prints
the accepted value carrying **both** payloads in one field.

⚠️ **FIXTURE NOTE, measured, because it cost a lap:** a depth-2 frame is refused by
the ancestor-link arm *before* the ambiguity check is reached, so a depth-2
fixture cannot test this arm at all. The first version of the test failed with
`unsigned non-envelope value in signed space (link or scalar)` — a correct refusal
for a different reason. The test now puts the child on the root soul so exactly
one arm is under test.

**§8.20 addendum — THE CLASS WAS NOT CLOSED BY THE FIRST FIX (2026-11-29, second hostile review).**

The fix above closed the `unwrap_envelope` + `verify_sig` pair. A second hostile shard, briefed to attack *that fix*, correctly found that the DEFECT SHAPE survived elsewhere: **three surfaces independently decide which field is the payload**, and only one of them had been hardened.

| surface | rule after the first fix | on `{":", "~", "m"}` |
|---|---|---|
| `sea::unwrap_envelope` | ambiguity → `Err`; `:` arm requires `~` | `Err` |
| `Message::verify_sig` | ambiguity → `Err` before any arm | `Err` |
| `sea::user::verify_trust` | `(Some(:), None)` unwraps, else pass-through | **whole outer object** — silently ignored `:` |
| `sea::user::accept_grant` | `:`&&`~` first | returned `:` (agreed by coincidence) |

`verify_trust` was the live gap. It hands the whole outer object to `TrustEnv`, which reads `m` — so a frame carrying both fields would be verified against one and read from the other. **Unreachable today because the ingest gate refuses the shape**, which is consistency-by-gate rather than consistency-by-construction. The ingest guard exists precisely so that a narrowed gate tomorrow does not turn that inconsistency into a data loss, so the two readers are now guarded too.

**Why `verify_trust` cannot simply call the shared helper, and the duplication is therefore load-bearing:** `unwrap_envelope` PARSES the payload into a `JsonValue`; `verify_trust` needs the inner bytes to reach `verify_certificate_raw` exactly as signed, and re-serialising reorders keys (`serde_json` uses a `BTreeMap` without `preserve_order`) and would invalidate every existing certificate. **Three surfaces exist because three callers need three different payload representations** — parse, verbatim bytes, and raw. Consolidation is not available; agreement must be tested instead.

**The test gap that mattered more than any single surface:** there was no test holding the gate and a reader to the SAME INPUT. Each surface was proven self-consistent against its own fixture — the builder/parser failure mode, both halves green. `tests/envelope_pair_agreement.rs` closes it with a match over all four (gate, reader) outcome pairs, so a gate that accepts what the reader rejects fails, and a reader that accepts what the gate rejects fails. **Falsified in both directions, separately:** removing the reader guard → `SPLIT: the gate refused … but the reader delivered {"ct":"ATTACKER"} · removing the gate guard → `SPLIT: the gate ACCEPTED … but the reader refused it`. A one-directional test would have been half a test.

**One honest limitation recorded rather than smoothed:** `verify_trust`'s new guard is **unreachable from ingest** (the gate refuses first), so the existing behavioural tests cannot exercise it. It is guarded for the future, not proven by an attack today.
