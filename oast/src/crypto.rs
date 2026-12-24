//! Client-side encryption for OAST interactions (zero-knowledge store).
//!
//! Each interaction is sealed to the correlation's registered RSA public key: a
//! random AES-256-GCM data key encrypts the interaction, and that data key is
//! wrapped with RSA-OAEP(SHA-256) to the client's public key. The server stores
//! only ciphertext it cannot read; only the poller, holding the private key, can
//! decrypt. That is what makes a shared managed OAST domain safe for sensitive
//! out-of-band data. Only the RSA-OAEP(SHA-256) wrap matches interactsh: it encrypts
//! the interaction with AES-CFB where this uses AES-256-GCM, so the format is not
//! interactsh's.
//!
//! Wire format of a sealed interaction is a JSON object `{"k","n","c"}`:
//!   k = base64(RSA-OAEP(aes_key))   n = base64(nonce[12])   c = base64(AES-GCM ct)

use aes_gcm::aead::{Aead, AeadCore, Nonce};
use aes_gcm::{Aes256Gcm, Key, KeyInit};
use base64::Engine as _;
use getrandom::SysRng;
use rand::rngs::OsRng;
use rsa::PublicKey;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::rand_core::TryCryptoRng;
use rsa::sha2::Sha256;
use rsa::traits::PublicKeyParts;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Seal `plaintext` to a base64 PKCS#1-DER RSA public key. Returns the JSON blob
/// string, or None if the key is malformed.
pub fn seal_to_pubkey(pubkey_der_b64: &str, plaintext: &[u8]) -> Option<String> {
    let der = base64::engine::general_purpose::STANDARD
        .decode(pubkey_der_b64.trim())
        .ok()?;
    let pubkey = PublicKey::from_pkcs1_der(&der).ok()?;

    // Random AES-256 data key + 96-bit nonce.
    let aes_key = Aes256Gcm::generate_key(OsRng);
    let nonce = Aes256Gcm::generate_nonce(OsRng);
    seal(&pubkey, &aes_key, &nonce, &mut SysRng, plaintext)
}

/// [`seal_to_pubkey`] with its randomness handed in: the data key, the nonce, and what
/// RSA-OAEP draws its seed from. A test fixes all three to compare a seal with one an
/// earlier build made.
fn seal<R: TryCryptoRng + ?Sized>(
    pubkey: &PublicKey,
    aes_key: &Key<Aes256Gcm>,
    nonce: &Nonce<Aes256Gcm>,
    oaep_rng: &mut R,
    plaintext: &[u8],
) -> Option<String> {
    let cipher = Aes256Gcm::new(aes_key);
    let ct = cipher.encrypt(nonce, plaintext).ok()?;

    // Wrap the data key with RSA-OAEP(SHA-256).
    let enc_key = pubkey
        .oaep_encrypt_with_rng::<Sha256, _>(oaep_rng, aes_key)
        .ok()?;

    Some(
        serde_json::json!({
            "k": b64(&enc_key),
            "n": b64(nonce),
            "c": b64(&ct),
        })
        .to_string(),
    )
}

/// The longest registered key, in base64. A 4096-bit key, the largest this server
/// seals to, is about 700 characters.
pub const MAX_PUBKEY_B64: usize = 1024;

/// The widest modulus this server seals to, in bytes. rsa 0.9 parsed nothing wider
/// than 4096 bits and 0.10 parses up to 8192, so the bound that used to come with the
/// crate is kept here.
const MAX_MODULUS_BYTES: usize = 4096 / 8;

/// Whether a base64 PKCS#1-DER string is a public key this server will seal to
/// (used to reject junk registrations early).
///
/// The key is kept as sent for the life of the registration, so its length is
/// bounded before anything else. Its exponent must be 65537, what every RSA key
/// generator uses, and its modulus no wider than 4096 bits: each callback is sealed
/// to the key on the DNS responder's own time, and a large exponent or modulus is a
/// key that makes every seal slow.
pub fn valid_pubkey(pubkey_der_b64: &str) -> bool {
    if pubkey_der_b64.len() > MAX_PUBKEY_B64 {
        return false;
    }
    base64::engine::general_purpose::STANDARD
        .decode(pubkey_der_b64.trim())
        .ok()
        .and_then(|der| PublicKey::from_pkcs1_der(&der).ok())
        .is_some_and(|key| {
            key.size() <= MAX_MODULUS_BYTES && *key.e_bytes() == 65_537u32.to_be_bytes()[1..]
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::{BoxedUint, PrivateKey};

    fn unb64(v: &serde_json::Value) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(v.as_str().expect("a string"))
            .expect("base64")
    }

    /// The public half of a 2048-bit key made by a client built on rsa 0.9, as it
    /// registered it. plessor's tests hold the private half.
    const PUBKEY_09: &str = concat!(
        "MIIBCgKCAQEA0qvwFsyMXFlYAqnDtHSfICMSY37JagBwt9u0KFMcy9V1zrDKd3oG3VCXgVZwHEKl",
        "WNzOrGzokpkbwxLBrpFB0eJ0mEcLFY58YH2E5YiK8XKCC+HVfSVC8WWahl6ChSju5srGF3KFSHnB",
        "LmzBPQduqSDcbA7g2YGwdNIYTaKOE7XquVy8L2gQReV5BNY5JM8wx10mfz3sMr2xUMBl/YM8Wn9D",
        "3sXYNR+eEKzTUM2rGoGENgA5JU0hp0eLmdElPlkF9r8pWG8pgXJEn52MpSvqDczFfL4R2aHRzQy9",
        "rSEvh7LC9sjGUKrM+Wg2pww1mqrKB0gHaOq/HieYpDfcO6xBwQIDAQAB",
    );

    /// What a server built on rsa 0.9 sealed to that key, with the data key 0..32, the
    /// nonce 0xa0..0xac and the OAEP seed 0x40..0x60. plessor's tests open the same seal.
    const K_09: &str = concat!(
        "bjXSZs6DOKYGhKDY4PKPXOkFl4HTjCk3K1b9nYCTenwIEgG0RM8pkwdcaOqECkZygyiCpRoHMq7x",
        "A96WTgLuKBF4VZNLVFEJrm78pREQR8EmRhslzYVCK2x+Lx4tzIVwqUvd/RTRAulSMKCFNsBOVUTr",
        "TCpglNWIrn2Vxvtrpf416wC1mYXmo6zwnJBeabe70nw3PAQUF2bshxX0AaDqP630+wriWWgpmG5/",
        "8aJOXzcpbFAiOYwOVrP9+ajNuxuZz/iYJ+TymDhe2sGAvNXA4uD0DbuVHhwFvpDtkbeTvK82ci+6",
        "Vqlsm/RICYuBJyLqyTE+fL2S8ugOEBKmLZIjyw==",
    );
    const N_09: &str = "oKGio6Slpqeoqaqr";
    const C_09: &str = concat!(
        "nToMXyq/bdwNCaXpJR6urVKAe3bn2y4z9GFV8l2RV2CwFSOayUU7VDWsNfo6TrbPcCN/OVqnLht2",
        "LDoqkQm3xZrT5BxEi4GYlY+PdOrs4Ji/bsbLsaTGG4oRTLiLuHytvaobhTGAuLmy+Wck2v2DQVxy",
        "W5/pA64JH//ulIR50CmgZdEWv2C6NXZ70qlgK+b0svuPFl3Eg5O+97DHl4rBE0hAw2k=",
    );

    /// Hands out the bytes it holds, in order, for a seed that is the same every run.
    struct Fixed(Vec<u8>);

    impl rsa::rand_core::TryRng for Fixed {
        type Error = std::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!("OAEP draws its seed as bytes")
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!("OAEP draws its seed as bytes")
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            let rest = self.0.split_off(dst.len());
            dst.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }

    impl TryCryptoRng for Fixed {}

    /// Released clients open seals with rsa 0.9, and released servers seal with it. Given
    /// the data key, nonce and OAEP seed a 0.9 server used, a seal made now is the same
    /// bytes, so a 0.9 client opens it as it opened that one; and the key a 0.9 client
    /// registered is still taken.
    #[test]
    fn a_seal_is_the_one_rsa_0_9_made() {
        assert!(valid_pubkey(PUBKEY_09));
        let der = base64::engine::general_purpose::STANDARD
            .decode(PUBKEY_09)
            .unwrap();
        let pubkey = PublicKey::from_pkcs1_der(&der).expect("the key parses");
        let interaction = serde_json::to_vec(&crate::store::Interaction {
            protocol: "dns".into(),
            full_host: "abcdefghij0123456789q8w4e7r1t5y2u.oast.example".into(),
            remote_addr: "192.0.2.7".into(),
            at_unix: 1_765_500_000,
            detail: "A".into(),
            raw: String::new(),
        })
        .unwrap();
        let aes_key: Vec<u8> = (0..32).collect();
        let nonce: Vec<u8> = (0xa0..0xac).collect();
        let sealed = seal(
            &pubkey,
            Key::<Aes256Gcm>::from_slice(&aes_key),
            Nonce::<Aes256Gcm>::from_slice(&nonce),
            &mut Fixed((0x40..0x60).collect()),
            &interaction,
        )
        .expect("sealed");
        let sealed: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        assert_eq!(
            sealed,
            serde_json::json!({ "k": K_09, "n": N_09, "c": C_09 })
        );
    }

    /// rsa 0.9 parsed no key wider than 4096 bits, and 0.10 parses up to 8192. A wider
    /// key is still refused, though its base64 is well within MAX_PUBKEY_B64.
    #[test]
    fn a_key_wider_than_4096_bits_is_refused() {
        let key = |bytes: usize| {
            let n = BoxedUint::from_be_slice(&vec![0xff; bytes], bytes as u32 * 8).unwrap();
            let der = PublicKey::new(n, BoxedUint::from(65_537u32))
                .unwrap()
                .to_pkcs1_der()
                .unwrap();
            b64(der.as_bytes())
        };
        assert!(valid_pubkey(&key(512)));
        let wide = key(513);
        assert!(wide.len() < MAX_PUBKEY_B64);
        assert!(!valid_pubkey(&wide));
    }

    /// The poller opens a sealed interaction with its private key: a 32 byte data key
    /// under RSA-OAEP(SHA-256), a 12 byte nonce, and the AES-256-GCM ciphertext. Two
    /// seals of the same text share neither key nor nonce.
    #[test]
    fn a_sealed_interaction_opens_with_the_private_key() {
        let private = PrivateKey::new(&mut SysRng, 1024).expect("a key");
        let der = private.to_public_key().to_pkcs1_der().expect("der");
        let pubkey = b64(der.as_bytes());
        assert!(valid_pubkey(&pubkey));

        let seal = |text: &[u8]| -> serde_json::Value {
            serde_json::from_str(&seal_to_pubkey(&pubkey, text).expect("sealed")).unwrap()
        };
        let sealed = seal(b"GET /x HTTP/1.1");
        let key = private
            .oaep_decrypt::<Sha256>(&unb64(&sealed["k"]))
            .expect("the data key opens");
        assert_eq!(key.len(), 32);
        let nonce = unb64(&sealed["n"]);
        assert_eq!(nonce.len(), 12);
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let plain = cipher
            .decrypt(
                aes_gcm::Nonce::from_slice(&nonce),
                unb64(&sealed["c"]).as_slice(),
            )
            .expect("the interaction opens");
        assert_eq!(plain, b"GET /x HTTP/1.1");

        let again = seal(b"GET /x HTTP/1.1");
        assert_ne!(again["n"], sealed["n"]);
        let key_again = private.oaep_decrypt::<Sha256>(&unb64(&again["k"])).unwrap();
        assert_ne!(key_again, key);
    }
}
