// Security module for constant-time implementations and side-channel resistance
// Implements comprehensive security framework for sumcheck protocols

pub mod constant_time;
pub mod side_channel_detection;
pub mod security_assessment;
pub mod timing_analysis;
pub mod vulnerability_detection;

pub use constant_time::*;
pub use side_channel_detection::*;
pub use security_assessment::*;
pub use timing_analysis::*;
pub use vulnerability_detection::*;

use crate::core::{SumcheckError, SumcheckResult};

/// Security levels for cryptographic operations
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecurityLevel {
    /// 80-bit security level
    Low,
    /// 128-bit security level (recommended minimum)
    Standard,
    /// 192-bit security level
    High,
    /// 256-bit security level (maximum)
    Critical,
}

impl SecurityLevel {
    /// Get bit strength for security level
    pub fn bit_strength(&self) -> usize {
        match self {
            SecurityLevel::Low => 80,
            SecurityLevel::Standard => 128,
            SecurityLevel::High => 192,
            SecurityLevel::Critical => 256,
        }
    }
    
    /// Check if level meets minimum requirements
    pub fn meets_minimum(&self, minimum: &SecurityLevel) -> bool {
        self >= minimum
    }
}

/// Security configuration for protocols
#[derive(Clone, Debug)]
pub struct SecurityConfig {
    /// Required security level
    pub security_level: SecurityLevel,
    /// Enable constant-time operations
    pub constant_time_required: bool,
    /// Enable side-channel resistance
    pub side_channel_resistance: bool,
    /// Enable timing attack protection
    pub timing_protection: bool,
    /// Enable memory access pattern protection
    pub memory_protection: bool,
    /// Enable statistical timing analysis
    pub timing_analysis: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            security_level: SecurityLevel::Standard,
            constant_time_required: true,
            side_channel_resistance: true,
            timing_protection: true,
            memory_protection: true,
            timing_analysis: false, // Expensive, only enable when needed
        }
    }
}

impl SecurityConfig {
    /// Create configuration for specific security level
    pub fn for_level(level: SecurityLevel) -> Self {
        Self {
            security_level: level.clone(),
            constant_time_required: matches!(level, SecurityLevel::High | SecurityLevel::Critical),
            side_channel_resistance: matches!(level, SecurityLevel::Standard | SecurityLevel::High | SecurityLevel::Critical),
            timing_protection: matches!(level, SecurityLevel::High | SecurityLevel::Critical),
            memory_protection: matches!(level, SecurityLevel::High | SecurityLevel::Critical),
            timing_analysis: matches!(level, SecurityLevel::Critical),
        }
    }
    
    /// Validate configuration consistency
    pub fn validate(&self) -> SumcheckResult<()> {
        if self.constant_time_required && !self.timing_protection {
            return Err(SumcheckError::InvalidInput(
                "Constant-time operations require timing protection".to_string()
            ));
        }
        
        if self.side_channel_resistance && !self.memory_protection {
            return Err(SumcheckError::InvalidInput(
                "Side-channel resistance requires memory protection".to_string()
            ));
        }
        
        Ok(())
    }
}