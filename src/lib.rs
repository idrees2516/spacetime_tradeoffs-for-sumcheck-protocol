// Time-Space Trade-Offs for Sumcheck Protocol Implementation
// Based on "Time-Space Trade-Offs for Sumcheck" by Baweja et al. (2025)

pub mod core;
pub mod protocols;
pub mod lower_bounds;
pub mod commitments;
pub mod benchmarks;
pub mod security;
pub mod complexity;
pub mod testing;

// Re-export commonly used types from core
pub use core::{
    SumcheckError, SumcheckResult, SumcheckField, SumcheckFieldElement, FieldMetadata, SecurityContext,
    MultilinearPolynomial, PolynomialMetadata, PolynomialCache, DegreeViolation, ViolationType
};

// Re-export security types
pub use security::{
    SecurityLevel, SecurityConfig, ConstantTimeField, ConstantTimeElement,
    SideChannelDetector, SecureRandomGenerator, RandomnessConfig
};

// Re-export complexity analysis types
pub use complexity::{
    ComplexityBound, ComplexityProfile, TimeComplexityAnalyzer, ComplexityMeasurement
};

// Re-export testing framework
pub use testing::{
    ComprehensiveTestFramework, TestConfig, TestResult, TestSuiteResult
};