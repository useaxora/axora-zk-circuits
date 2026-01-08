# AxoraAI Zero-Knowledge Circuits

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.70%2B-orange.svg)](https://www.rust-lang.org/)

Zero-knowledge proof circuits for AxoraAI's privacy-preserving alpha generation network. This library implements ZK circuits for anonymous signal submission, proof-of-contribution without attribution, and ZK-proven signal weighting mechanisms.

## 🎯 Overview

AxoraAI is a decentralized intelligence network that combines human intuition with AI execution to generate market alpha—all while preserving complete contributor anonymity. This library provides the cryptographic primitives that enable:

- **Anonymous Signal Submission**: Submit market intuition signals without revealing identity, wallet addresses, or behavioral fingerprints
- **Proof-of-Contribution**: Prove contribution to alpha generation without attribution
- **ZK Signal Weighting**: Weight signals based on historical accuracy without exposing contributors

## 🏗️ Architecture

```
axora-zk-circuits/
├── src/
│   ├── lib.rs              # Main library entry point
│   ├── error.rs            # Error types and handling
│   ├── signal.rs           # Signal types and validation
│   ├── proof.rs            # Proof generation and verification
│   ├── utils.rs            # Cryptographic utilities
│   └── circuits/
│       ├── mod.rs
│       ├── signal_submission.rs      # Anonymous signal submission circuit
│       ├── proof_of_contribution.rs   # Proof-of-contribution circuit
│       └── signal_weighting.rs       # Signal weighting circuit
└── Cargo.toml
```

## 🚀 Quick Start

### Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
axora-zk-circuits = { path = "../others" }
```

Or from GitHub (when published):

```toml
[dependencies]
axora-zk-circuits = { git = "https://github.com/useaxora/axora-zk-circuits" }
```

### Example: Anonymous Signal Submission

```rust
use axora_zk_circuits::{
    signal::{Signal, DirectionalBias, VolatilityRegime, AnomalyFlag},
    circuits::SignalSubmissionCircuitImpl,
    proof::ProofSystem,
    utils::random_field,
};
use ark_std::rand::thread_rng;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create a signal
    let signal = Signal::new(
        DirectionalBias::Bullish,
        VolatilityRegime::High,
        Some(AnomalyFlag::Detected),
    );
    
    // Validate signal
    signal.validate()?;
    
    // Setup circuit (in production, do this once and store keys)
    let mut rng = thread_rng();
    let (pk, vk) = SignalSubmissionCircuitImpl::setup(&mut rng)?;
    
    // Generate proof
    let staking_proof = random_field(); // In production, from staking contract
    let (proof, public_inputs) = ProofSystem::prove_signal_submission(
        &signal,
        staking_proof,
        &pk,
        &mut rng,
    )?;
    
    // Verify proof
    let valid = SignalSubmissionCircuitImpl::verify(&proof, &vk, &public_inputs)?;
    assert!(valid);
    
    println!("Signal submitted anonymously! ✓");
    Ok(())
}
```

### Example: Proof-of-Contribution

```rust
use axora_zk_circuits::{
    circuits::ProofOfContributionCircuitImpl,
    proof::ProofSystem,
    utils::random_field,
};
use ark_std::rand::thread_rng;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = thread_rng();
    let (pk, vk) = ProofOfContributionCircuitImpl::setup(&mut rng)?;
    
    // Generate proof of contribution
    let contribution_score = 75.5;
    let signal_count = 10;
    let accuracy_sum = 755.0;
    let secret = random_field();
    
    let (proof, public_inputs) = ProofSystem::prove_contribution(
        contribution_score,
        signal_count,
        accuracy_sum,
        secret,
        &pk,
        &mut rng,
    )?;
    
    // Verify proof
    let valid = ProofOfContributionCircuitImpl::verify(&proof, &vk, &public_inputs)?;
    assert!(valid);
    
    println!("Contribution proven without attribution! ✓");
    Ok(())
}
```

### Example: Signal Weighting

```rust
use axora_zk_circuits::{
    circuits::SignalWeightingCircuitImpl,
    proof::ProofSystem,
    utils::random_field,
};
use ark_std::rand::thread_rng;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = thread_rng();
    let (pk, vk) = SignalWeightingCircuitImpl::setup(&mut rng)?;
    
    // Generate signal weighting proof
    let base_weight = 0.8;              // Historical accuracy
    let orthogonality_factor = 1.2;     // Bonus for unique signal
    let regime_relevance = 0.9;        // Regime relevance
    let signal_data = random_field();
    
    let (proof, public_inputs) = ProofSystem::prove_signal_weighting(
        base_weight,
        orthogonality_factor,
        regime_relevance,
        signal_data,
        &pk,
        &mut rng,
    )?;
    
    // Verify proof
    let valid = SignalWeightingCircuitImpl::verify(&proof, &vk, &public_inputs)?;
    assert!(valid);
    
    println!("Signal weighted without revealing contributor! ✓");
    Ok(())
}
```

## 📚 API Documentation

### Signal Types

#### `Signal`
Represents a human intuition signal with:
- `directional_bias`: Bullish, Bearish, or Neutral
- `volatility_regime`: Low, Medium, High, or Extreme
- `anomaly_flag`: Optional anomaly detection
- `timestamp`: Submission timestamp
- `nonce`: Uniqueness nonce

#### `DirectionalBias`
```rust
pub enum DirectionalBias {
    Bullish,
    Bearish,
    Neutral,
}
```

#### `VolatilityRegime`
```rust
pub enum VolatilityRegime {
    Low,
    Medium,
    High,
    Extreme,
}
```

### Circuits

#### `SignalSubmissionCircuit`
Proves:
- Signal is well-formed and valid
- Contributor has staked required $AXORA tokens
- Signal is submitted within valid time window
- Signal hash is computed correctly

#### `ProofOfContributionCircuit`
Proves:
- Contributor has valid contribution score within a range
- Contribution score is computed correctly from historical signals
- Contributor is eligible for rewards without revealing exact amount

#### `SignalWeightingCircuit`
Proves:
- Signal weight is computed correctly from historical data
- Weight respects orthogonality constraints
- Weight is within valid bounds
- No contributor identity is revealed

## 🔐 Security Considerations

### Privacy Guarantees

1. **Identity Protection**: No contributor identity is revealed in proofs
2. **Signal Unlinkability**: Signals cannot be linked to specific contributors
3. **Contribution Anonymity**: Contribution scores are proven in bands, not exact values
4. **Weight Privacy**: Signal weights are computed without exposing contributor data

### Attack Mitigations

- **Signal Spam**: Staking requirement prevents spam attacks
- **Sybil Attacks**: ZK-weighted reputation system prevents Sybil manipulation
- **Signal Manipulation**: Orthogonality scoring penalizes coordinated signals
- **Metadata Attacks**: ZK relayers break timing and origin correlation

## 🧪 Testing

Run all tests:

```bash
cargo test
```

Run with output:

```bash
cargo test -- --nocapture
```

Run specific test:

```bash
cargo test test_signal_submission_circuit
```

## 📊 Performance

### Proof Generation Times (approximate)
- Signal Submission: ~2-5 seconds
- Proof-of-Contribution: ~3-6 seconds
- Signal Weighting: ~2-4 seconds

### Proof Sizes
- Groth16 proofs: ~192 bytes
- Public inputs: ~64 bytes per input

## 🔧 Dependencies

- **arkworks**: High-performance ZK cryptography library
- **ark-bn254**: BN254 curve implementation
- **ark-groth16**: Groth16 proof system
- **ark-r1cs**: R1CS constraint system

## 📖 References

- [AxoraAI Whitepaper](https://useaxora.com/)
- [circom Documentation](https://docs.circom.io/)
- [arkworks Documentation](https://arkworks.rs/)
- [Zero-Knowledge Proofs](https://zk-learning.org/)

## 🤝 Contributing

Contributions are welcome! Please read our contributing guidelines and code of conduct.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📄 License

This project is licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

## 🙏 Acknowledgments

- Inspired by [circom](https://github.com/iden3/circom) and [arkworks](https://github.com/arkworks-rs/arkworks)
- Built for [AxoraAI](https://useaxora.com/) - Redefining Alpha Generation Through Zero-Identity Collective Intelligence

## 📞 Contact

- **Website**: [https://useaxora.com/](https://useaxora.com/)
- **Twitter**: [@useaxora](https://x.com/useaxora)
- **GitHub**: [@useaxora](https://github.com/useaxora)

---

**Built with ❤️ for privacy-preserving decentralized intelligence**
