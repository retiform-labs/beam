//! Lenient base64 decoding, shared by the SEA crypto surfaces.
//!
//! # Why this module exists
//!
//! Gun.js emits **standard padded** base64 for every field it writes into an
//! encrypted envelope: `ct`, `iv` and `s` all come from
//! `Buffer.from(..).toString('base64')` / `btoa` in `sea/encrypt.js`, and a
//! signature comes from `sig.toString('base64')`. BEAM historically emitted
//! **URL-safe unpadded** base64 (`BASE64_URL_SAFE_NO_PAD`) for the same fields.
//!
//! The two alphabets agree on the 62 alphanumeric characters and disagree on
//! everything else: `+/` versus `-_`, plus the trailing `=` padding. A string in
//! one alphabet therefore routinely fails to decode in the other, and this is
//! not a cosmetic difference — measured against gun v0.2020.1241, a ciphertext
//! in BEAM's old alphabet is rejected by `SEA.decrypt` with "Could not decrypt"
//! while the identical bytes in the standard alphabet decrypt cleanly.
//!
//! # The rule this crate now follows
//!
//! **Encode standard padded; decode leniently.**
//!
//! New ciphertext is readable by a real Gun peer. Every record BEAM already
//! wrote in the old alphabet stays readable, because the decoder tries the
//! standard alphabet first and falls back to URL-safe. There is no migration
//! step and nothing becomes unrecoverable. The asymmetry is deliberate: it is
//! the only shape that is both forward-interoperable and backwards-lossless.
//!
//! Decoding two alphabets does not weaken anything, because base64 is not the
//! security boundary here — the AES-GCM authentication tag is. A wrong
//! interpretation of the alphabet produces different bytes, and those bytes
//! fail the tag.

use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::prelude::*;

/// The standard (`+/`) alphabet, indifferent about padding on decode.
///
/// `DecodePaddingMode::Indifferent` is what makes this "lenient": the default
/// `BASE64_STANDARD` engine requires *canonical* padding, so it would reject an
/// unpadded standard-alphabet string. Accepting both padded and unpadded
/// standard input costs nothing and removes a whole class of interop failure.
pub(crate) const B64_STANDARD_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Decode base64 that may be in either alphabet, padded or not.
///
/// Tries the standard alphabet first (what Gun writes), then URL-safe unpadded
/// (what BEAM used to write). A string made only of alphanumerics decodes
/// identically under both, so the ordering is not semantically significant —
/// it is chosen so the common case takes one lookup.
pub(crate) fn decode_lenient(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    B64_STANDARD_LENIENT
        .decode(s)
        .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(s))
}

/// Append `bytes`, decoded as Latin-1, to `out` re-encoded as UTF-8.
///
/// This reproduces exactly what Gun's `SeaArray.prototype.toString('utf8')`
/// followed by `TextEncoder().encode(..)` produces: each byte becomes the code
/// point U+0000..U+00FF (that is `String.fromCharCode`, i.e. Latin-1), and the
/// resulting JS string is then UTF-8 encoded. Bytes below `0x80` pass through
/// unchanged; bytes at or above `0x80` expand to a two-byte UTF-8 sequence.
///
/// # Why not `String::from_utf8_lossy`
///
/// `from_utf8_lossy` treats the input as UTF-8 and replaces invalid sequences
/// with U+FFFD. On random salt bytes that is a *different string* from Latin-1,
/// so it produces a different SHA-256 and therefore a different AES key.
/// Measured on a 9-byte salt containing one high byte: gun's key and the old
/// BEAM key disagree, and a real gun ciphertext decrypts under the Latin-1 key
/// only. See [`crate::sea::encrypt::derive_aes_key_legacy`] for the retained
/// old derivation.
pub(crate) fn push_latin1_as_utf8(out: &mut Vec<u8>, bytes: &[u8]) {
    out.reserve(bytes.len());
    for &b in bytes {
        if b < 0x80 {
            out.push(b);
        } else {
            out.push(0xC0 | (b >> 6));
            out.push(0x80 | (b & 0x3F));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_standard_padded() {
        // "+/8=" style: both the `+` and the padding are standard-only.
        let bytes = decode_lenient("+/8=").expect("standard padded must decode");
        assert_eq!(bytes, vec![0xFB, 0xFF]);
    }

    #[test]
    fn decodes_standard_unpadded() {
        // Same value without padding — canonical-padding engines reject this.
        let bytes = decode_lenient("+/8").expect("standard unpadded must decode");
        assert_eq!(bytes, vec![0xFB, 0xFF]);
    }

    #[test]
    fn decodes_url_safe_unpadded() {
        // The alphabet BEAM used to emit.
        let bytes = decode_lenient("-_8").expect("url-safe unpadded must decode");
        assert_eq!(bytes, vec![0xFB, 0xFF]);
    }

    #[test]
    fn decodes_plain_alphanumeric_identically() {
        let std_ = decode_lenient("ABCD").unwrap();
        assert_eq!(std_, vec![0x00, 0x10, 0x83]);
    }

    #[test]
    fn rejects_genuinely_invalid() {
        assert!(decode_lenient("not base64 !!").is_err());
    }

    #[test]
    fn latin1_expansion_matches_measured_gun_bytes() {
        // Measured against gun v0.2020.1241: a salt of
        // 00 7f 80 ff 41 42 43 44 45 becomes, after `SeaArray.toString('utf8')`
        // and `TextEncoder().encode(..)`, the byte string 00 7f c2 80 c3 bf
        // 41 42 43 44 45. This test pins that exact expansion.
        let mut out = Vec::new();
        push_latin1_as_utf8(
            &mut out,
            &[0x00, 0x7f, 0x80, 0xff, 0x41, 0x42, 0x43, 0x44, 0x45],
        );
        assert_eq!(
            out,
            vec![
                0x00, 0x7f, 0xc2, 0x80, 0xc3, 0xbf, 0x41, 0x42, 0x43, 0x44, 0x45
            ]
        );
    }

    #[test]
    fn latin1_is_identity_on_ascii() {
        let ascii: Vec<u8> = (0u8..0x80).collect();
        let mut out = Vec::new();
        push_latin1_as_utf8(&mut out, &ascii);
        assert_eq!(out, ascii, "ASCII must pass through unchanged");
    }
}
