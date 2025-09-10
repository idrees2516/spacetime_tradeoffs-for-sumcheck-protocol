// Polynomial commitment schemes for sumcheck protocols
// Implements extended KZG commitments for mixed polynomials (Appendix B)

pub mod kzg_base;
pub mod mixed_poly_kzg;
pub mod evaluation_proofs;
pub mod streaming_commitment;
pub mod pairing_verification;
pub mod srs_generation;

// Re-export commonly used types
pub use kzg_base::{KZGCommitment, KZGParams, KZGError, KZGResult};
pub use mixed_poly_kzg::{
    MixedPolynomialKZG, MixedKZGCommitment, MixedKZGProof, SubgroupStructure,
    MixedPolynomialCommitmentScheme
};
pub use evaluation_proofs::{
    EvaluationProof, AuxiliaryPolynomial, ProofGeneration, ProofVerification,
    EvaluationProofError, EvaluationProofResult
};
pub use streaming_commitment::{
    StreamingCommitment, StreamingCommitmentConfig, MemoryOptimizedCommitment,
    StreamingCommitmentError, StreamingCommitmentResult
};
pub use pairing_verification::{
    PairingVerifier, BatchVerification, PairingEquation, PairingVerificationError,
    PairingVerificationResult, SecurityAnalysis
};
pub use srs_generation::{
    StructuredReferenceString, SRSGenerator, TrustedSetup, SRSValidation,
    SRSError, SRSResult
};