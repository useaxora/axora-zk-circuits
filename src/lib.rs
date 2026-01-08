//! # AxoraAI Zero-Knowledge Circuits
//!
//! This library provides zero-knowledge proof circuits for AxoraAI's core privacy-preserving
//! protocols:
//!
//! - **Anonymous Signal Submission**: Submit market intuition signals without revealing identity
//! - **Proof-of-Contribution**: Prove contribution to alpha generation without attribution
//! - **ZK Signal Weighting**: Weight signals based on historical accuracy without exposing contributors
//!
//! ## Architecture
//!
//! The library is organized into modular components:
//!
//! - `circuits`: Core ZK circuit implementations
//! - `signal`: Signal types and validation
//! - `proof`: Proof generation and verification
//! - `utils`: Cryptographic utilities and helpers
//!
//! ## Example
//!
//! ```rust
//! use axora_zk_circuits::{
//!     signal::Signal,
//!     circuits::SignalSubmissionCircuit,
//!     proof::generate_proof,
//! };
//!
//! // Create a signal
//! let signal = Signal::new(
//!     DirectionalBias::Bullish,
//!     VolatilityRegime::High,
//!     None,
//! );
//!
//! // Generate ZK proof
//! let proof = generate_proof(signal)?;
//!
//! // Verify proof
//! assert!(proof.verify()?);
//! ```

pub mod circuits;
pub mod error;
pub mod proof;
pub mod signal;
pub mod utils;

pub use circuits::*;
pub use error::{AxoraError, Result};
pub use proof::*;
pub use signal::*;
pub use utils::*;
