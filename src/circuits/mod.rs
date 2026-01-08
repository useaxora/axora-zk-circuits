//! Zero-knowledge circuit implementations for AxoraAI
//!
//! This module contains the core ZK circuits:
//! - Signal submission circuit
//! - Proof-of-contribution circuit
//! - Signal weighting circuit

pub mod signal_submission;
pub mod proof_of_contribution;
pub mod signal_weighting;

pub use signal_submission::{SignalSubmissionCircuit, SignalSubmissionCircuitImpl};
pub use proof_of_contribution::{ProofOfContributionCircuit, ProofOfContributionCircuitImpl};
pub use signal_weighting::{SignalWeightingCircuit, SignalWeightingCircuitImpl};
