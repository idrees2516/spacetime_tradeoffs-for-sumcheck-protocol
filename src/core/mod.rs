// Core mathematical infrastructure for sumcheck protocols
// Implements all fundamental mathematical operations from the paper

pub mod fields;
pub mod error;
pub mod polynomials;
pub mod lagrange;

// Re-export commonly used types
pub use fields::{SumcheckField, SumcheckFieldElement, FieldMetadata, SecurityContext};
pub use error::{SumcheckError, SumcheckResult};
pub use polynomials::{
    MultilinearPolynomial, PolynomialMetadata, PolynomialCache, DegreeViolation, ViolationType,
    PolynomialAccess, AccessPattern, StreamingOracle, AccessStatistics
};
pub use lagrange::{LagrangeBasisPolynomial, StreamingLagrangeComputation, LagrangeEvaluationStats, LagrangeComputationStats};