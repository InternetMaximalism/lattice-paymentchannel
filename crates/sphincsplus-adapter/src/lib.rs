use std::os::raw::{c_int, c_uchar};

use thiserror::Error;

pub const PARAMETER_SET: &str = "sphincs-poseidon-128s";
pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SECRET_KEY_BYTES: usize = 64;
pub const SIGNATURE_BYTES: usize = 7_856;
pub const SEED_BYTES: usize = 48;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(pub [u8; PUBLIC_KEY_BYTES]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretKey(pub [u8; SECRET_KEY_BYTES]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keypair {
    pub public_key: PublicKey,
    pub secret_key: SecretKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature(pub [u8; SIGNATURE_BYTES]);

#[derive(Debug, Error)]
pub enum SphincsPlusError {
    #[error("invalid public key length: expected {expected}, got {actual}")]
    InvalidPublicKeyLength { expected: usize, actual: usize },
    #[error("invalid secret key length: expected {expected}, got {actual}")]
    InvalidSecretKeyLength { expected: usize, actual: usize },
    #[error("invalid signature length: expected {expected}, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },
    #[error("sphincsplus key generation failed")]
    KeyGenerationFailed,
    #[error("sphincsplus signing failed")]
    SigningFailed,
    #[error("signature verification failed")]
    VerificationFailed,
}

unsafe extern "C" {
    fn crypto_sign_seed_keypair(pk: *mut c_uchar, sk: *mut c_uchar, seed: *const c_uchar) -> c_int;
    fn crypto_sign_keypair(pk: *mut c_uchar, sk: *mut c_uchar) -> c_int;
    fn crypto_sign_signature(
        sig: *mut c_uchar,
        siglen: *mut usize,
        m: *const c_uchar,
        mlen: usize,
        sk: *const c_uchar,
    ) -> c_int;
    fn crypto_sign_verify(
        sig: *const c_uchar,
        siglen: usize,
        m: *const c_uchar,
        mlen: usize,
        pk: *const c_uchar,
    ) -> c_int;
}

impl PublicKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SphincsPlusError> {
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(SphincsPlusError::InvalidPublicKeyLength {
                expected: PUBLIC_KEY_BYTES,
                actual: bytes.len(),
            });
        }
        let mut public_key = [0_u8; PUBLIC_KEY_BYTES];
        public_key.copy_from_slice(bytes);
        Ok(Self(public_key))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }
}

impl SecretKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SphincsPlusError> {
        if bytes.len() != SECRET_KEY_BYTES {
            return Err(SphincsPlusError::InvalidSecretKeyLength {
                expected: SECRET_KEY_BYTES,
                actual: bytes.len(),
            });
        }
        let mut secret_key = [0_u8; SECRET_KEY_BYTES];
        secret_key.copy_from_slice(bytes);
        Ok(Self(secret_key))
    }

    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_BYTES] {
        &self.0
    }
}

impl Signature {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SphincsPlusError> {
        if bytes.len() != SIGNATURE_BYTES {
            return Err(SphincsPlusError::InvalidSignatureLength {
                expected: SIGNATURE_BYTES,
                actual: bytes.len(),
            });
        }
        let mut signature = [0_u8; SIGNATURE_BYTES];
        signature.copy_from_slice(bytes);
        Ok(Self(signature))
    }

    pub fn as_bytes(&self) -> &[u8; SIGNATURE_BYTES] {
        &self.0
    }
}

pub fn generate_keypair() -> Result<Keypair, SphincsPlusError> {
    let mut public_key = [0_u8; PUBLIC_KEY_BYTES];
    let mut secret_key = [0_u8; SECRET_KEY_BYTES];
    let result = unsafe { crypto_sign_keypair(public_key.as_mut_ptr(), secret_key.as_mut_ptr()) };
    if result != 0 {
        return Err(SphincsPlusError::KeyGenerationFailed);
    }

    Ok(Keypair {
        public_key: PublicKey(public_key),
        secret_key: SecretKey(secret_key),
    })
}

pub fn generate_keypair_from_seed(seed: &[u8; SEED_BYTES]) -> Result<Keypair, SphincsPlusError> {
    let mut public_key = [0_u8; PUBLIC_KEY_BYTES];
    let mut secret_key = [0_u8; SECRET_KEY_BYTES];
    let result = unsafe {
        crypto_sign_seed_keypair(
            public_key.as_mut_ptr(),
            secret_key.as_mut_ptr(),
            seed.as_ptr(),
        )
    };
    if result != 0 {
        return Err(SphincsPlusError::KeyGenerationFailed);
    }

    Ok(Keypair {
        public_key: PublicKey(public_key),
        secret_key: SecretKey(secret_key),
    })
}

pub fn sign_detached(
    secret_key: &SecretKey,
    message: &[u8],
) -> Result<Signature, SphincsPlusError> {
    let mut signature = [0_u8; SIGNATURE_BYTES];
    let mut signature_len = 0_usize;
    let result = unsafe {
        crypto_sign_signature(
            signature.as_mut_ptr(),
            &mut signature_len,
            message.as_ptr(),
            message.len(),
            secret_key.0.as_ptr(),
        )
    };
    if result != 0 || signature_len != SIGNATURE_BYTES {
        return Err(SphincsPlusError::SigningFailed);
    }

    Ok(Signature(signature))
}

pub fn verify_detached(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), SphincsPlusError> {
    let result = unsafe {
        crypto_sign_verify(
            signature.0.as_ptr(),
            SIGNATURE_BYTES,
            message.as_ptr(),
            message.len(),
            public_key.0.as_ptr(),
        )
    };
    if result != 0 {
        return Err(SphincsPlusError::VerificationFailed);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_keypair_is_stable() {
        let seed = [7_u8; SEED_BYTES];
        let keypair_a = generate_keypair_from_seed(&seed).expect("seeded keypair");
        let keypair_b = generate_keypair_from_seed(&seed).expect("seeded keypair");

        assert_eq!(keypair_a, keypair_b);
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let keypair = generate_keypair().expect("keypair should generate");
        let message = b"channel-state-hash";
        let signature = sign_detached(&keypair.secret_key, message).expect("sign");

        verify_detached(&keypair.public_key, message, &signature).expect("verify");
    }

    #[test]
    fn tampered_message_fails_verification() {
        let keypair = generate_keypair().expect("keypair should generate");
        let signature = sign_detached(&keypair.secret_key, b"alpha").expect("sign");

        let error = verify_detached(&keypair.public_key, b"beta", &signature)
            .expect_err("verification should fail");
        assert!(matches!(error, SphincsPlusError::VerificationFailed));
    }
}
