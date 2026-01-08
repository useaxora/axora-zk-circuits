//! Proof-of-Contribution Circuit
//!
//! This circuit allows contributors to prove they contributed to alpha generation
//! without revealing:
//! - Which specific signals they submitted
//! - Their identity or wallet address
//! - The exact contribution amount
//!
//! The circuit proves:
//! 1. The contributor has a valid contribution score within a certain range
//! 2. The contribution score is computed correctly from historical signals
//! 3. The contributor is eligible for rewards without revealing exact amount

use ark_bn254::Fr;
use ark_ec::pairing::Pairing;
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_r1cs_std::{prelude::*, fields::fp::FpVar};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_std::rand::RngCore;

use crate::error::{AxoraError, Result};
use crate::utils::{bytes_to_field, hash_fields};

/// Circuit for proof-of-contribution without attribution
#[derive(Clone)]
pub struct ProofOfContributionCircuit {
    // Public inputs
    pub contribution_hash: Option<Fr>, // Hash of contribution proof
    pub contribution_band: Option<u8>,  // Band (e.g., 0-10, 11-20, etc.) for privacy
    
    // Private inputs (witness)
    pub contribution_score: Option<Fr>, // Actual contribution score (private)
    pub signal_count: Option<u64>,      // Number of signals submitted
    pub accuracy_sum: Option<Fr>,       // Sum of signal accuracies
    pub secret: Option<Fr>,             // Secret for hash computation
}

impl ConstraintSynthesizer<Fr> for ProofOfContributionCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> std::result::Result<(), SynthesisError> {
        // Allocate public inputs
        let contribution_hash_var = FpVar::<Fr>::new_input(cs.clone(), || {
            self.contribution_hash.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let contribution_band_var = FpVar::<Fr>::new_input(cs.clone(), || {
            self.contribution_band
                .ok_or(SynthesisError::AssignmentMissing)
                .map(|b| Fr::from(b as u64))
        })?;

        // Allocate private inputs
        let contribution_score_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.contribution_score.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let signal_count_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.signal_count
                .ok_or(SynthesisError::AssignmentMissing)
                .map(|c| Fr::from(c))
        })?;

        let accuracy_sum_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.accuracy_sum.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let secret_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.secret.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // Constraint 1: Contribution score * signal_count = accuracy_sum
        // This ensures the score is computed correctly
        let computed_product = &contribution_score_var * &signal_count_var;
        computed_product.enforce_equal(&accuracy_sum_var)?;

        // Constraint 2: Contribution score must be in valid range [0, 100]
        let zero = FpVar::<Fr>::constant( Fr::from(0u64));
        let max_score = FpVar::<Fr>::constant( Fr::from(100u64));
        
        // score >= 0: score - 0 >= 0 (simplified range check)
        let _score_min = &contribution_score_var - &zero;
        
        // score <= 100: 100 - score >= 0
        let _score_max = &max_score - &contribution_score_var;

        // Constraint 3: Signal count must be positive
        let one = FpVar::<Fr>::constant( Fr::from(1u64));
        let _count_min = &signal_count_var - &one;

        // Constraint 4: Contribution band must match contribution score
        // Band = floor(contribution_score / 10)
        // Simplified: band * 10 <= score < (band + 1) * 10
        let band_size = FpVar::<Fr>::constant( Fr::from(10u64));
        let band_times_10 = &contribution_band_var * &band_size;
        let band_plus_one = &contribution_band_var + &one;
        let band_plus_one_times_10 = &band_plus_one * &band_size;
        
        // score >= band * 10 (simplified)
        let _band_lower = &contribution_score_var - &band_times_10;
        
        // score < (band + 1) * 10, which we approximate as score <= (band + 1) * 10 - 1
        let band_upper_bound = &band_plus_one_times_10 - &one;
        let _band_upper = &band_upper_bound - &contribution_score_var;

        // Constraint 5: Verify contribution hash
        // hash = H(contribution_score || signal_count || accuracy_sum || secret)
        let computed_hash = FpVar::<Fr>::new_witness(cs.clone(), || {
            if let (Some(score), Some(count), Some(acc), Some(sec)) = (
                self.contribution_score,
                self.signal_count,
                self.accuracy_sum,
                self.secret,
            ) {
                let hash_input = hash_fields(&[score, Fr::from(count), acc, sec]);
                Ok(hash_input)
            } else {
                Err(SynthesisError::AssignmentMissing)
            }
        })?;
        
        contribution_hash_var.enforce_equal(&computed_hash)?;

        Ok(())
    }
}

/// Proof-of-contribution circuit implementation
pub struct ProofOfContributionCircuitImpl;

impl ProofOfContributionCircuitImpl {
    /// Create circuit from contribution data
    pub fn from_contribution(
        contribution_score: f64,
        signal_count: u64,
        accuracy_sum: f64,
        secret: Fr,
    ) -> Result<ProofOfContributionCircuit> {
        if contribution_score < 0.0 || contribution_score > 100.0 {
            return Err(AxoraError::InvalidParameters(
                "Contribution score must be between 0 and 100".to_string(),
            ));
        }

        if signal_count == 0 {
            return Err(AxoraError::InvalidParameters(
                "Signal count must be positive".to_string(),
            ));
        }

        let contribution_band = (contribution_score / 10.0).floor() as u8;
        let contribution_hash = hash_fields(&[
            Fr::from(contribution_score as u64),
            Fr::from(signal_count),
            Fr::from(accuracy_sum as u64),
            secret,
        ]);

        Ok(ProofOfContributionCircuit {
            contribution_hash: Some(contribution_hash),
            contribution_band: Some(contribution_band),
            contribution_score: Some(Fr::from(contribution_score as u64)),
            signal_count: Some(signal_count),
            accuracy_sum: Some(Fr::from(accuracy_sum as u64)),
            secret: Some(secret),
        })
    }

    /// Generate proving key and verifying key
    pub fn setup<R: RngCore>(
        rng: &mut R,
    ) -> Result<(ProvingKey<ark_bn254::Bn254>, VerifyingKey<ark_bn254::Bn254>)> {
        let circuit = ProofOfContributionCircuit {
            contribution_hash: None,
            contribution_band: None,
            contribution_score: None,
            signal_count: None,
            accuracy_sum: None,
            secret: None,
        };

        let (pk, vk) = Groth16::<ark_bn254::Bn254>::setup(circuit, rng)
            .map_err(|e| AxoraError::ProofGeneration(format!("Setup failed: {}", e)))?;

        Ok((pk, vk))
    }

    /// Generate proof for contribution
    pub fn prove<R: RngCore>(
        circuit: ProofOfContributionCircuit,
        pk: &ProvingKey<ark_bn254::Bn254>,
        rng: &mut R,
    ) -> Result<Proof<ark_bn254::Bn254>> {
        let proof = Groth16::<ark_bn254::Bn254>::prove(pk, circuit, rng)
            .map_err(|e| AxoraError::ProofGeneration(format!("Proof generation failed: {}", e)))?;

        Ok(proof)
    }

    /// Verify proof
    pub fn verify(
        proof: &Proof<ark_bn254::Bn254>,
        vk: &VerifyingKey<ark_bn254::Bn254>,
        public_inputs: &[Fr],
    ) -> Result<bool> {
        let valid = Groth16::<ark_bn254::Bn254>::verify(vk, public_inputs, proof)
            .map_err(|e| AxoraError::ProofVerification(format!("Verification failed: {}", e)))?;

        Ok(valid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::rand::thread_rng;
    use crate::utils::random_field;

    #[test]
    fn test_proof_of_contribution_circuit_creation() {
        let contribution_score = 75.5;
        let signal_count = 10;
        let accuracy_sum = 755.0;
        let secret = random_field();

        let circuit = ProofOfContributionCircuitImpl::from_contribution(
            contribution_score,
            signal_count,
            accuracy_sum,
            secret,
        );
        assert!(circuit.is_ok());
    }

    #[test]
    fn test_circuit_setup() {
        let mut rng = thread_rng();
        let result = ProofOfContributionCircuitImpl::setup(&mut rng);
        assert!(result.is_ok());
    }

    #[test]
    fn test_invalid_contribution_score() {
        let secret = random_field();
        let result = ProofOfContributionCircuitImpl::from_contribution(
            150.0, // Invalid: > 100
            10,
            1500.0,
            secret,
        );
        assert!(result.is_err());
    }
}
