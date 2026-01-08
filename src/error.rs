//! Error types for AxoraAI ZK circuits

use thiserror::Error;

/// Result type alias for AxoraAI operations
pub type Result<T> = std::result::Result<T, AxoraError>;

/// Error types for the AxoraAI ZK circuits library
#[derive(Error, Debug, Clone, PartialEq)]
pub enum AxoraError {
    /// Circuit constraint violation
    #[error("Circuit constraint violation: {0}")]
    ConstraintViolation(String),

    /// Invalid signal format or content
    #[error("Invalid signal: {0}")]
    InvalidSignal(String),

    /// Proof generation failure
    #[error("Proof generation failed: {0}")]
    ProofGeneration(String),

    /// Proof verification failure
    #[error("Proof verification failed: {0}")]
    ProofVerification(String),

    /// Invalid witness data
    #[error("Invalid witness: {0}")]
    InvalidWitness(String),

    /// Cryptographic operation failure
    #[error("Cryptographic error: {0}")]
    Cryptographic(String),

    /// Serialization/deserialization error
    #[error("Serialization error: {0}")]
    Serialization(String),

    /// Invalid parameters
    #[error("Invalid parameters: {0}")]
    InvalidParameters(String),

    /// Internal error
    #[error("Internal error: {0}")]
    Internal(String),
}

impl From<ark_relations::r1cs::SynthesisError> for AxoraError {
    fn from(err: ark_relations::r1cs::SynthesisError) -> Self {
        AxoraError::ConstraintViolation(format!("R1CS synthesis error: {}", err))
    }
}

impl From<ark_groth16::Proof<ark_bn254::Bn254>> for AxoraError {
    fn from(_: ark_groth16::Proof<ark_bn254::Bn254>) -> Self {
        // This is a placeholder - actual conversion would be more complex
        AxoraError::Internal("Proof conversion error".to_string())
    }
}
