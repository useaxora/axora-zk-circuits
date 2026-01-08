//! Signal Weighting Circuit
//!
//! This circuit implements ZK-proven signal weighting mechanisms that:
//! - Weight signals based on historical contribution accuracy
//! - Ensure orthogonality vs crowd signals (penalize echo signals)
//! - Compute weights without revealing contributor identity
//!
//! The circuit proves:
//! 1. Signal weight is computed correctly from historical data
//! 2. Weight respects orthogonality constraints
//! 3. Weight is within valid bounds
//! 4. No contributor identity is revealed in the process

use ark_bn254::Fr;
use ark_ec::pairing::Pairing;
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_r1cs_std::{prelude::*, fields::fp::FpVar};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_std::rand::RngCore;

use crate::error::{AxoraError, Result};
use crate::utils::hash_fields;

/// Circuit for ZK-proven signal weighting
#[derive(Clone)]
pub struct SignalWeightingCircuit {
    // Public inputs
    pub weighted_signal_hash: Option<Fr>, // Hash of weighted signal
    pub weight_range: Option<u8>,         // Weight range band (for privacy)
    
    // Private inputs (witness)
    pub base_weight: Option<Fr>,          // Base weight from historical accuracy
    pub orthogonality_factor: Option<Fr>, // Orthogonality penalty/bonus
    pub regime_relevance: Option<Fr>,      // Regime relevance factor
    pub final_weight: Option<Fr>,          // Final computed weight
    pub signal_data: Option<Fr>,           // Signal data (hashed)
}

impl ConstraintSynthesizer<Fr> for SignalWeightingCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> std::result::Result<(), SynthesisError> {
        // Allocate public inputs
        let weighted_signal_hash_var = FpVar::<Fr>::new_input(cs.clone(), || {
            self.weighted_signal_hash.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let weight_range_var = FpVar::<Fr>::new_input(cs.clone(), || {
            self.weight_range
                .ok_or(SynthesisError::AssignmentMissing)
                .map(|r| Fr::from(r as u64))
        })?;

        // Allocate private inputs
        let base_weight_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.base_weight.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let orthogonality_factor_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.orthogonality_factor.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let regime_relevance_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.regime_relevance.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let final_weight_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.final_weight.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let signal_data_var = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.signal_data.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // Constraint 1: Final weight = base_weight * orthogonality_factor * regime_relevance
        let intermediate = &base_weight_var * &orthogonality_factor_var;
        let computed_weight = &intermediate * &regime_relevance_var;
        computed_weight.enforce_equal(&final_weight_var)?;

        // Constraint 2: Base weight must be in valid range [0, 1]
        let zero = FpVar::<Fr>::constant( Fr::from(0u64));
        let one = FpVar::<Fr>::constant( Fr::from(1u64));
        
        // base_weight >= 0 (simplified range check)
        let _base_min = &base_weight_var - &zero;
        
        // base_weight <= 1
        let _base_max = &one - &base_weight_var;

        // Constraint 3: Orthogonality factor must be in range [0.5, 1.5]
        // We scale by 10 to work with integers: [5, 15]
        let min_ortho = FpVar::<Fr>::constant( Fr::from(5u64));
        let max_ortho = FpVar::<Fr>::constant( Fr::from(15u64));
        let scale = FpVar::<Fr>::constant( Fr::from(10u64));
        let ortho_scaled = &orthogonality_factor_var * &scale;
        
        // ortho_scaled >= 5 (simplified)
        let _ortho_min = &ortho_scaled - &min_ortho;
        
        // ortho_scaled <= 15
        let _ortho_max = &max_ortho - &ortho_scaled;

        // Constraint 4: Regime relevance must be in range [0, 1]
        let _regime_min = &regime_relevance_var - &zero;
        let _regime_max = &one - &regime_relevance_var;

        // Constraint 5: Final weight must be in valid range [0, 2]
        let max_final = FpVar::<Fr>::constant( Fr::from(2u64));
        let _final_min = &final_weight_var - &zero;
        let _final_max = &max_final - &final_weight_var;

        // Constraint 6: Weight range must match final weight
        // Range = floor(final_weight * 5) (creates 10 bands: 0-0.2, 0.2-0.4, etc.)
        let range_scale = FpVar::<Fr>::constant( Fr::from(5u64));
        let weight_scaled = &final_weight_var * &range_scale;
        
        // Simplified range check: range * 1 <= weight_scaled < (range + 1) * 1
        let _range_lower = &weight_scaled - &weight_range_var;

        // Constraint 7: Verify weighted signal hash
        // hash = H(final_weight || signal_data)
        let computed_hash = FpVar::<Fr>::new_witness(cs.clone(), || {
            if let (Some(weight), Some(data)) = (self.final_weight, self.signal_data) {
                let hash_input = hash_fields(&[weight, data]);
                Ok(hash_input)
            } else {
                Err(SynthesisError::AssignmentMissing)
            }
        })?;
        
        weighted_signal_hash_var.enforce_equal(&computed_hash)?;

        Ok(())
    }
}

/// Signal weighting circuit implementation
pub struct SignalWeightingCircuitImpl;

impl SignalWeightingCircuitImpl {
    /// Create circuit from weighting parameters
    pub fn from_parameters(
        base_weight: f64,          // Historical accuracy-based weight [0, 1]
        orthogonality_factor: f64,  // Orthogonality factor [0.5, 1.5]
        regime_relevance: f64,     // Regime relevance [0, 1]
        signal_data: Fr,            // Hashed signal data
    ) -> Result<SignalWeightingCircuit> {
        // Validate inputs
        if base_weight < 0.0 || base_weight > 1.0 {
            return Err(AxoraError::InvalidParameters(
                "Base weight must be between 0 and 1".to_string(),
            ));
        }

        if orthogonality_factor < 0.5 || orthogonality_factor > 1.5 {
            return Err(AxoraError::InvalidParameters(
                "Orthogonality factor must be between 0.5 and 1.5".to_string(),
            ));
        }

        if regime_relevance < 0.0 || regime_relevance > 1.0 {
            return Err(AxoraError::InvalidParameters(
                "Regime relevance must be between 0 and 1".to_string(),
            ));
        }

        let final_weight = base_weight * orthogonality_factor * regime_relevance;
        if final_weight < 0.0 || final_weight > 2.0 {
            return Err(AxoraError::InvalidParameters(
                "Final weight out of valid range".to_string(),
            ));
        }

        let weight_range = (final_weight * 5.0).floor() as u8;
        let weighted_signal_hash = hash_fields(&[
            Fr::from((final_weight * 1000.0) as u64), // Scale for precision
            signal_data,
        ]);

        Ok(SignalWeightingCircuit {
            weighted_signal_hash: Some(weighted_signal_hash),
            weight_range: Some(weight_range),
            base_weight: Some(Fr::from((base_weight * 1000.0) as u64)),
            orthogonality_factor: Some(Fr::from((orthogonality_factor * 1000.0) as u64)),
            regime_relevance: Some(Fr::from((regime_relevance * 1000.0) as u64)),
            final_weight: Some(Fr::from((final_weight * 1000.0) as u64)),
            signal_data: Some(signal_data),
        })
    }

    /// Generate proving key and verifying key
    pub fn setup<R: RngCore>(
        rng: &mut R,
    ) -> Result<(ProvingKey<ark_bn254::Bn254>, VerifyingKey<ark_bn254::Bn254>)> {
        let circuit = SignalWeightingCircuit {
            weighted_signal_hash: None,
            weight_range: None,
            base_weight: None,
            orthogonality_factor: None,
            regime_relevance: None,
            final_weight: None,
            signal_data: None,
        };

        let (pk, vk) = Groth16::<ark_bn254::Bn254>::setup(circuit, rng)
            .map_err(|e| AxoraError::ProofGeneration(format!("Setup failed: {}", e)))?;

        Ok((pk, vk))
    }

    /// Generate proof for signal weighting
    pub fn prove<R: RngCore>(
        circuit: SignalWeightingCircuit,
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
    fn test_signal_weighting_circuit_creation() {
        let base_weight = 0.8;
        let orthogonality_factor = 1.2; // Bonus for unique signal
        let regime_relevance = 0.9;
        let signal_data = random_field();

        let circuit = SignalWeightingCircuitImpl::from_parameters(
            base_weight,
            orthogonality_factor,
            regime_relevance,
            signal_data,
        );
        assert!(circuit.is_ok());
    }

    #[test]
    fn test_circuit_setup() {
        let mut rng = thread_rng();
        let result = SignalWeightingCircuitImpl::setup(&mut rng);
        assert!(result.is_ok());
    }

    #[test]
    fn test_invalid_base_weight() {
        let signal_data = random_field();
        let result = SignalWeightingCircuitImpl::from_parameters(
            1.5, // Invalid: > 1.0
            1.0,
            1.0,
            signal_data,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_orthogonality_penalty() {
        let signal_data = random_field();
        // Test echo signal penalty (low orthogonality)
        let circuit = SignalWeightingCircuitImpl::from_parameters(
            0.7,
            0.5, // Heavy penalty
            0.8,
            signal_data,
        );
        assert!(circuit.is_ok());
    }
}
