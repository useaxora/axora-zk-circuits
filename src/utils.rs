//! Cryptographic utilities and helper functions

use ark_bn254::{Bn254, Fr};
use ark_ec::pairing::Pairing;
use ark_ff::PrimeField;
use sha2::{Digest, Sha256};

/// Hash data using SHA-256
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Convert bytes to field element
pub fn bytes_to_field(bytes: &[u8]) -> Result<Fr, crate::error::AxoraError> {
    // Take first 32 bytes and convert to field element
    let mut field_bytes = [0u8; 32];
    let len = bytes.len().min(32);
    field_bytes[..len].copy_from_slice(&bytes[..len]);
    
    Fr::from_random_bytes(&field_bytes)
        .ok_or_else(|| crate::error::AxoraError::Cryptographic(
            "Failed to convert bytes to field element".to_string()
        ))
}

/// Convert field element to bytes
pub fn field_to_bytes(field: &Fr) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    field.write_be(&mut bytes[..]).unwrap();
    bytes
}

/// Hash multiple field elements together
pub fn hash_fields(fields: &[Fr]) -> Fr {
    let mut hasher = Sha256::new();
    for field in fields {
        let bytes = field_to_bytes(field);
        hasher.update(&bytes);
    }
    let hash_bytes = hasher.finalize();
    bytes_to_field(&hash_bytes).unwrap()
}

/// Generate random field element
pub fn random_field() -> Fr {
    use rand::RngCore;
    let mut rng = rand::thread_rng();
    let mut bytes = [0u8; 32];
    rng.fill_bytes(&mut bytes);
    Fr::from_random_bytes(&bytes).unwrap_or_else(|| Fr::from(0u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256() {
        let data = b"test data";
        let hash = sha256(data);
        assert_eq!(hash.len(), 32);
        
        // Hash should be deterministic
        let hash2 = sha256(data);
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_bytes_to_field() {
        let bytes = b"test bytes for field conversion";
        let field = bytes_to_field(bytes);
        assert!(field.is_ok());
    }

    #[test]
    fn test_field_roundtrip() {
        let original = random_field();
        let bytes = field_to_bytes(&original);
        let recovered = bytes_to_field(&bytes).unwrap();
        assert_eq!(original, recovered);
    }

    #[test]
    fn test_hash_fields() {
        let field1 = random_field();
        let field2 = random_field();
        let hash = hash_fields(&[field1, field2]);
        assert_ne!(hash, field1);
        assert_ne!(hash, field2);
        
        // Should be deterministic
        let hash2 = hash_fields(&[field1, field2]);
        assert_eq!(hash, hash2);
    }
}
