// Sumcheck protocol implementations
// All protocol variants from the paper

pub mod classical;
pub mod multilinear;

// Re-export commonly used types
pub use classical::{
    SumcheckLanguage, ClassicalSumcheckProver, ClassicalSumcheckVerifier,
    ProtocolResult, SumcheckProtocol, ProtocolTranscript, SecurityAnalysisFramework,
    EnhancedPerformanceTracker
};
pub use multilinear::{
    MultilinearSumcheckProver, MultilinearConfig, MultilinearState, MultilinearResult,
    MultilinearPerformance, MultilinearComplexityVerifier, UnivariatePolynomial
};