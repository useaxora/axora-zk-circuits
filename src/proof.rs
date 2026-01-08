//! Proof generation and verification utilities

use ark_bn254::{Bn254, Fr};
use ark_ec::pairing::Pairing;
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_std::rand::RngCore;

use crate::circuits::*;
use crate::error::{AxoraError, Result};
use crate::signal::Signal;
use crate::utils::random_field;

/// High-level proof generation and verification API
pub struct ProofSystem;

impl ProofSystem {
    /// Generate proof for signal submission
    pub fn prove_signal_submission<R: RngCore>(
        signal: &Signal,
        staking_proof: Fr,
        pk: &ProvingKey<Bn254>,
        rng: &mut R,
    ) -> Result<(Proof<Bn254>, Vec<Fr>)> {
        let circuit = SignalSubmissionCircuitImpl::from_signal(signal, staking_proof)?;
        
        let proof = SignalSubmissionCircuitImpl::prove(circuit.clone(), pk, rng)?;
        
        // Public inputs: signal_hash, timestamp
        let signal_hash = crate::utils::bytes_to_field(&signal.hash())?;
        let timestamp = Fr::from(signal.timestamp);
        let public_inputs = vec![signal_hash, timestamp];
        
        Ok((proof, public_inputs))
    }

    /// Verify signal submission proof
    pub fn verify_signal_submission(
        proof: &Proof<Bn254>,
        vk: &VerifyingKey<Bn254>,
        signal_hash: &[u8; 32],
        timestamp: u64,
    ) -> Result<bool> {
        let signal_hash_field = crate::utils::bytes_to_field(signal_hash)?;
        let timestamp_field = Fr::from(timestamp);
        let public_inputs = vec![signal_hash_field, timestamp_field];
        
        SignalSubmissionCircuitImpl::verify(proof, vk, &public_inputs)
    }

    /// Generate proof of contribution
    pub fn prove_contribution<R: RngCore>(
        contribution_score: f64,
        signal_count: u64,
        accuracy_sum: f64,
        secret: Fr,
        pk: &ProvingKey<Bn254>,
        rng: &mut R,
    ) -> Result<(Proof<Bn254>, Vec<Fr>)> {
        let circuit = ProofOfContributionCircuitImpl::from_contribution(
            contribution_score,
            signal_count,
            accuracy_sum,
            secret,
        )?;
        
        let proof = ProofOfContributionCircuitImpl::prove(circuit.clone(), pk, rng)?;
        
        // Public inputs: contribution_hash, contribution_band
        let contribution_band = (contribution_score / 10.0).floor() as u8;
        let contribution_hash = crate::utils::hash_fields(&[
            Fr::from(contribution_score as u64),
            Fr::from(signal_count),
            Fr::from(accuracy_sum as u64),
            secret,
        ]);
        
        let public_inputs = vec![contribution_hash, Fr::from(contribution_band as u64)];
        
        Ok((proof, public_inputs))
    }

    /// Verify contribution proof
    pub fn verify_contribution(
        proof: &Proof<Bn254>,
        vk: &VerifyingKey<Bn254>,
        contribution_hash: Fr,
        contribution_band: u8,
    ) -> Result<bool> {
        let public_inputs = vec![contribution_hash, Fr::from(contribution_band as u64)];
        ProofOfContributionCircuitImpl::verify(proof, vk, &public_inputs)
    }

    /// Generate signal weighting proof
    pub fn prove_signal_weighting<R: RngCore>(
        base_weight: f64,
        orthogonality_factor: f64,
        regime_relevance: f64,
        signal_data: Fr,
        pk: &ProvingKey<Bn254>,
        rng: &mut R,
    ) -> Result<(Proof<Bn254>, Vec<Fr>)> {
        let circuit = SignalWeightingCircuitImpl::from_parameters(
            base_weight,
            orthogonality_factor,
            regime_relevance,
            signal_data,
        )?;
        
        let proof = SignalWeightingCircuitImpl::prove(circuit.clone(), pk, rng)?;
        
        // Public inputs: weighted_signal_hash, weight_range
        let final_weight = base_weight * orthogonality_factor * regime_relevance;
        let weight_range = (final_weight * 5.0).floor() as u8;
        let weighted_signal_hash = crate::utils::hash_fields(&[
            Fr::from((final_weight * 1000.0) as u64),
            signal_data,
        ]);
        
        let public_inputs = vec![weighted_signal_hash, Fr::from(weight_range as u64)];
        
        Ok((proof, public_inputs))
    }

    /// Verify signal weighting proof
    pub fn verify_signal_weighting(
        proof: &Proof<Bn254>,
        vk: &VerifyingKey<Bn254>,
        weighted_signal_hash: Fr,
        weight_range: u8,
    ) -> Result<bool> {
        let public_inputs = vec![weighted_signal_hash, Fr::from(weight_range as u64)];
        SignalWeightingCircuitImpl::verify(proof, vk, &public_inputs)
    }
}

/// Convenience function for generating signal submission proof
pub fn generate_proof(signal: &Signal) -> Result<(Proof<Bn254>, Vec<Fr>)> {
    use ark_std::rand::thread_rng;
    let mut rng = thread_rng();
    
    // Setup (in production, this would be done once and stored)
    let (pk, _vk) = SignalSubmissionCircuitImpl::setup(&mut rng)?;
    
    // Mock staking proof (in production, this would come from a staking contract)
    let staking_proof = random_field();
    
    ProofSystem::prove_signal_submission(signal, staking_proof, &pk, &mut rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::{AnomalyFlag, DirectionalBias, VolatilityRegime};
    use ark_std::rand::thread_rng;

    #[test]
    fn test_proof_system_signal_submission() {
        let signal = Signal::new(
            DirectionalBias::Bullish,
            VolatilityRegime::High,
            Some(AnomalyFlag::Detected),
        );
        
        let mut rng = thread_rng();
        let (pk, vk) = SignalSubmissionCircuitImpl::setup(&mut rng).unwrap();
        let staking_proof = random_field();
        
        let (proof, public_inputs) = ProofSystem::prove_signal_submission(
            &signal,
            staking_proof,
            &pk,
            &mut rng,
        ).unwrap();
        
        let valid = SignalSubmissionCircuitImpl::verify(&proof, &vk, &public_inputs).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_proof_system_contribution() {
        let mut rng = thread_rng();
        let (pk, vk) = ProofOfContributionCircuitImpl::setup(&mut rng).unwrap();
        let secret = random_field();
        
        let (proof, public_inputs) = ProofSystem::prove_contribution(
            75.5,
            10,
            755.0,
            secret,
            &pk,
            &mut rng,
        ).unwrap();
        
        let valid = ProofOfContributionCircuitImpl::verify(&proof, &vk, &public_inputs).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_proof_system_weighting() {
        let mut rng = thread_rng();
        let (pk, vk) = SignalWeightingCircuitImpl::setup(&mut rng).unwrap();
        let signal_data = random_field();
        
        let (proof, public_inputs) = ProofSystem::prove_signal_weighting(
            0.8,
            1.2,
            0.9,
            signal_data,
            &pk,
            &mut rng,
        ).unwrap();
        
        let valid = SignalWeightingCircuitImpl::verify(&proof, &vk, &public_inputs).unwrap();
        assert!(valid);
    }
}
