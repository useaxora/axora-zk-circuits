//! Signal types and validation for AxoraAI
//!
//! Signals represent human intuition about market conditions without exposing
//! executable trading instructions or contributor identity.

use serde::{Deserialize, Serialize};
use std::hash::{Hash, Hasher};

/// Directional bias signal (bullish or bearish)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DirectionalBias {
    /// Bullish sentiment
    Bullish,
    /// Bearish sentiment
    Bearish,
    /// Neutral/no strong directional bias
    Neutral,
}

impl DirectionalBias {
    /// Convert to numeric representation for circuit constraints
    pub fn to_u8(self) -> u8 {
        match self {
            DirectionalBias::Bullish => 1,
            DirectionalBias::Bearish => 2,
            DirectionalBias::Neutral => 0,
        }
    }

    /// Create from numeric representation
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(DirectionalBias::Neutral),
            1 => Some(DirectionalBias::Bullish),
            2 => Some(DirectionalBias::Bearish),
            _ => None,
        }
    }
}

/// Volatility regime expectation
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VolatilityRegime {
    /// Low volatility expected
    Low,
    /// Medium/normal volatility
    Medium,
    /// High volatility expected
    High,
    /// Extreme volatility expected
    Extreme,
}

impl VolatilityRegime {
    /// Convert to numeric representation
    pub fn to_u8(self) -> u8 {
        match self {
            VolatilityRegime::Low => 1,
            VolatilityRegime::Medium => 2,
            VolatilityRegime::High => 3,
            VolatilityRegime::Extreme => 4,
        }
    }

    /// Create from numeric representation
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(VolatilityRegime::Low),
            2 => Some(VolatilityRegime::Medium),
            3 => Some(VolatilityRegime::High),
            4 => Some(VolatilityRegime::Extreme),
            _ => None,
        }
    }
}

/// Anomaly detection flag
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AnomalyFlag {
    /// No anomaly detected
    None,
    /// Potential anomaly detected
    Detected,
    /// Strong anomaly signal
    Strong,
}

impl AnomalyFlag {
    /// Convert to numeric representation
    pub fn to_u8(self) -> u8 {
        match self {
            AnomalyFlag::None => 0,
            AnomalyFlag::Detected => 1,
            AnomalyFlag::Strong => 2,
        }
    }

    /// Create from numeric representation
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(AnomalyFlag::None),
            1 => Some(AnomalyFlag::Detected),
            2 => Some(AnomalyFlag::Strong),
            _ => None,
        }
    }
}

/// Human Intuition Signal
///
/// Represents a non-executable, low-dimensional signal from a human contributor.
/// Signals are designed to be resistant to reverse engineering and do not contain
/// executable trading instructions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signal {
    /// Directional bias (bullish/bearish/neutral)
    pub directional_bias: DirectionalBias,
    /// Volatility regime expectation
    pub volatility_regime: VolatilityRegime,
    /// Optional anomaly detection flag
    pub anomaly_flag: Option<AnomalyFlag>,
    /// Timestamp (for circuit constraints, not for attribution)
    pub timestamp: u64,
    /// Nonce for uniqueness (prevents signal replay)
    pub nonce: [u8; 32],
}

impl Signal {
    /// Create a new signal
    pub fn new(
        directional_bias: DirectionalBias,
        volatility_regime: VolatilityRegime,
        anomaly_flag: Option<AnomalyFlag>,
    ) -> Self {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);

        Self {
            directional_bias,
            volatility_regime,
            anomaly_flag,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            nonce,
        }
    }

    /// Validate signal format
    pub fn validate(&self) -> Result<(), crate::error::AxoraError> {
        // Validate timestamp is reasonable (not too far in future/past)
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        if self.timestamp > now + 3600 {
            return Err(crate::error::AxoraError::InvalidSignal(
                "Timestamp too far in future".to_string(),
            ));
        }

        if now.saturating_sub(self.timestamp) > 86400 * 7 {
            return Err(crate::error::AxoraError::InvalidSignal(
                "Timestamp too old".to_string(),
            ));
        }

        Ok(())
    }

    /// Serialize signal to bytes for hashing
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.push(self.directional_bias.to_u8());
        bytes.push(self.volatility_regime.to_u8());
        bytes.push(self.anomaly_flag.map(|f| f.to_u8()).unwrap_or(0));
        bytes.extend_from_slice(&self.timestamp.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes
    }

    /// Compute signal hash
    pub fn hash(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(self.to_bytes());
        hasher.finalize().into()
    }
}

impl Hash for Signal {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.hash().hash(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signal_creation() {
        let signal = Signal::new(
            DirectionalBias::Bullish,
            VolatilityRegime::High,
            Some(AnomalyFlag::Detected),
        );
        
        assert_eq!(signal.directional_bias, DirectionalBias::Bullish);
        assert_eq!(signal.volatility_regime, VolatilityRegime::High);
        assert!(signal.validate().is_ok());
    }

    #[test]
    fn test_signal_validation() {
        let mut signal = Signal::new(
            DirectionalBias::Neutral,
            VolatilityRegime::Medium,
            None,
        );
        
        // Valid signal should pass
        assert!(signal.validate().is_ok());
        
        // Invalid timestamp (too far in future)
        signal.timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() + 10000;
        assert!(signal.validate().is_err());
    }

    #[test]
    fn test_signal_serialization() {
        let signal = Signal::new(
            DirectionalBias::Bearish,
            VolatilityRegime::Low,
            Some(AnomalyFlag::Strong),
        );
        
        let bytes = signal.to_bytes();
        assert!(!bytes.is_empty());
        
        let hash = signal.hash();
        assert_eq!(hash.len(), 32);
    }
}
