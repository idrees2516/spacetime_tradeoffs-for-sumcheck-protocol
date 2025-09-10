// Pairing-based verification for mixed polynomial KZG commitments
// Implements commitment opening and verification using pairing equations

use crate::core::{SumcheckField, SumcheckError, SumcheckResult};
use crate::commitments::{
    kzg_base::{KZGError, KZGResult},
    mixed_poly_kzg::{MixedKZGCommitment, MixedKZGProof, SubgroupStructure},
    srs_generation::StructuredReferenceString,
    evaluation_proofs::{EvaluationProofError, EvaluationProofResult}
};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::collections::HashMap;

/// Pairing verification error types
#[derive(Debug, Clone, PartialEq)]
pub enum PairingVerificationError {
    /// Invalid pairing equation
    InvalidPairingEquation(String),
    /// Verification failed
    VerificationFailed(String),
    /// Invalid proof structure
    InvalidProofStructure(String),
    /// Pairing computation error
    PairingComputationError(String),
    /// Batch verification error
    BatchVerificationError(String),
    /// Security analysis failure
    SecurityAnalysisFailure(String),
}

impl std::fmt::Display for PairingVerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PairingVerificationError::InvalidPairingEquation(msg) => {
                write!(f, "Invalid pairing equation: {}", msg)
            },
            PairingVerificationError::VerificationFailed(msg) => {
                write!(f, "Verification failed: {}", msg)
            },
            PairingVerificationError::InvalidProofStructure(msg) => {
                write!(f, "Invalid proof structure: {}", msg)
            },
            PairingVerificationError::PairingComputationError(msg) => {
                write!(f, "Pairing computation error: {}", msg)
            },
            PairingVerificationError::BatchVerificationError(msg) => {
                write!(f, "Batch verification error: {}", msg)
            },
            PairingVerificationError::SecurityAnalysisFailure(msg) => {
                write!(f, "Security analysis failure: {}", msg)
            },
        }
    }
}

impl std::error::Error for PairingVerificationError {}

pub type PairingVerificationResult<T> = Result<T, PairingVerificationError>;

/// Pairing equation for verification
/// Represents equations of the form e(A, B) = e(C, D)
#[derive(Clone, Debug)]
pub struct PairingEquation<E: Pairing> {
    /// Left side first element (G1)
    pub left_g1: E::G1Affine,
    /// Left side second element (G2)
    pub left_g2: E::G2Affine,
    /// Right side first element (G1)
    pub right_g1: E::G1Affine,
    /// Right side second element (G2)
    pub right_g2: E::G2Affine,
    /// Equation description for debugging
    pub description: String,
}

impl<E: Pairing> PairingEquation<E> {
    /// Create new pairing equation
    pub fn new(
        left_g1: E::G1Affine,
        left_g2: E::G2Affine,
        right_g1: E::G1Affine,
        right_g2: E::G2Affine,
        description: String,
    ) -> Self {
        Self {
            left_g1,
            left_g2,
            right_g1,
            right_g2,
            description,
        }
    }
    
    /// Verify the pairing equation
    pub fn verify(&self) -> PairingVerificationResult<bool> {
        let left_pairing = E::pairing(self.left_g1, self.left_g2);
        let right_pairing = E::pairing(self.right_g1, self.right_g2);
        
        Ok(left_pairing == right_pairing)
    }
    
    /// Verify with detailed error information
    pub fn verify_detailed(&self) -> PairingVerificationResult<VerificationResult> {
        let start_time = std::time::Instant::now();
        
        let left_pairing = E::pairing(self.left_g1, self.left_g2);
        let right_pairing = E::pairing(self.right_g1, self.right_g2);
        
        let verification_time = start_time.elapsed();
        let is_valid = left_pairing == right_pairing;
        
        Ok(VerificationResult {
            is_valid,
            verification_time,
            equation_description: self.description.clone(),
            left_pairing_result: format!("{:?}", left_pairing),
            right_pairing_result: format!("{:?}", right_pairing),
        })
    }
}

/// Detailed verification result
#[derive(Clone, Debug)]
pub struct VerificationResult {
    /// Whether verification passed
    pub is_valid: bool,
    /// Time taken for verification
    pub verification_time: std::time::Duration,
    /// Description of the equation verified
    pub equation_description: String,
    /// Left pairing result (for debugging)
    pub left_pairing_result: String,
    /// Right pairing result (for debugging)
    pub right_pairing_result: String,
}

/// Pairing verifier for mixed polynomial KZG
pub struct PairingVerifier<E: Pairing, F: SumcheckField> {
    /// SRS for verification
    pub srs: StructuredReferenceString<E>,
    /// Subgroup structure
    pub subgroup_structure: SubgroupStructure<E::ScalarField>,
    /// Verification configuration
    pub config: VerificationConfig,
    /// Cached precomputed values
    precomputed_values: HashMap<String, E::TargetField>,
}

/// Configuration for pairing verification
#[derive(Clone, Debug)]
pub struct VerificationConfig {
    /// Enable batch verification
    pub enable_batch_verification: bool,
    /// Maximum batch size
    pub max_batch_size: usize,
    /// Enable precomputation of common values
    pub enable_precomputation: bool,
    /// Security level for verification
    pub security_level: SecurityLevel,
    /// Enable timing attack resistance
    pub constant_time_verification: bool,
}

impl Default for VerificationConfig {
    fn default() -> Self {
        Self {
            enable_batch_verification: true,
            max_batch_size: 100,
            enable_precomputation: true,
            security_level: SecurityLevel::Standard,
            constant_time_verification: false,
        }
    }
}

/// Security level for verification
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecurityLevel {
    Low,
    Standard,
    High,
    Critical,
}

impl<E: Pairing, F: SumcheckField> PairingVerifier<E, F>
where
    E::ScalarField: From<F> + Into<F>,
{
    /// Create new pairing verifier
    pub fn new(
        srs: StructuredReferenceString<E>,
        subgroup_structure: SubgroupStructure<E::ScalarField>,
        config: VerificationConfig,
    ) -> Self {
        Self {
            srs,
            subgroup_structure,
            config,
            precomputed_values: HashMap::new(),
        }
    }
    
    /// Verify evaluation proof using pairing equations
    /// Implements the verification from Appendix B
    pub fn verify_evaluation_proof(
        &mut self,
        commitment: &MixedKZGCommitment<E>,
        proof: &MixedKZGProof<E>,
        evaluation_point: &[F],
        evaluation_result: F,
    ) -> PairingVerificationResult<bool> {
        // Validate inputs
        self.validate_verification_inputs(commitment, proof, evaluation_point, evaluation_result)?;
        
        // Convert to scalar field
        let z: Vec<E::ScalarField> = evaluation_point.iter().map(|&x| x.into()).collect();
        let y: E::ScalarField = evaluation_result.into();
        
        // Verify main pairing equation: e(cm(f0) - H1·y, H2) = e(Π1, H2·(s1-z1))
        let main_equation_valid = self.verify_main_pairing_equation(commitment, proof, &z, y)?;
        
        if !main_equation_valid {
            return Ok(false);
        }
        
        // Verify auxiliary pairing equations for each level j ∈ {2,...,t}
        let auxiliary_equations_valid = self.verify_auxiliary_pairing_equations(proof, &z)?;
        
        Ok(auxiliary_equations_valid)
    }
    
    /// Validate verification inputs
    fn validate_verification_inputs(
        &self,
        commitment: &MixedKZGCommitment<E>,
        proof: &MixedKZGProof<E>,
        evaluation_point: &[F],
        evaluation_result: F,
    ) -> PairingVerificationResult<()> {
        if evaluation_point.len() != self.subgroup_structure.num_subgroups {
            return Err(PairingVerificationError::InvalidProofStructure(
                "Evaluation point dimension mismatch".to_string()
            ));
        }
        
        if proof.evaluation_point.len() != self.subgroup_structure.num_subgroups {
            return Err(PairingVerificationError::InvalidProofStructure(
                "Proof evaluation point dimension mismatch".to_string()
            ));
        }
        
        // Check that proof evaluation point matches input
        let z_as_scalars: Vec<E::ScalarField> = evaluation_point.iter().map(|&x| x.into()).collect();
        if proof.evaluation_point != z_as_scalars {
            return Err(PairingVerificationError::InvalidProofStructure(
                "Evaluation point mismatch between proof and input".to_string()
            ));
        }
        
        let y_as_scalar: E::ScalarField = evaluation_result.into();
        if proof.evaluation_result != y_as_scalar {
            return Err(PairingVerificationError::InvalidProofStructure(
                "Evaluation result mismatch between proof and input".to_string()
            ));
        }
        
        Ok(())
    }
    
    /// Verify main pairing equation: e(cm(f0) - H1·y, H2) = e(Π1, H2·(s1-z1))
    fn verify_main_pairing_equation(
        &mut self,
        commitment: &MixedKZGCommitment<E>,
        proof: &MixedKZGProof<E>,
        z: &[E::ScalarField],
        y: E::ScalarField,
    ) -> PairingVerificationResult<bool> {
        if proof.auxiliary_commitments.is_empty() {
            return Err(PairingVerificationError::InvalidProofStructure(
                "No auxiliary commitments in proof".to_string()
            ));
        }
        
        // Compute cm(f0) - H1·y
        let g1_generator = E::G1Affine::generator();
        let left_g1 = (commitment.commitment - (g1_generator * y)).into_affine();
        
        // Get H2 generator
        let g2_generator = E::G2Affine::generator();
        let left_g2 = g2_generator;
        
        // Get first auxiliary commitment Π1
        let right_g1 = proof.auxiliary_commitments[0];
        
        // Compute H2·(s1-z1)
        if self.srs.setup_parameters.is_empty() {
            return Err(PairingVerificationError::PairingComputationError(
                "No setup parameters in SRS".to_string()
            ));
        }
        
        let s1_minus_z1 = self.srs.setup_parameters[0] - z[0];
        let right_g2 = (g2_generator * s1_minus_z1).into_affine();
        
        let equation = PairingEquation::new(
            left_g1,
            left_g2,
            right_g1,
            right_g2,
            "Main evaluation equation".to_string(),
        );
        
        equation.verify()
    }
    
    /// Verify auxiliary pairing equations: ∀j ∈ {2,...,t}: e(Πj+t-1 - Πj+t, H2) = e(Πj, H2·(sj-zj))
    fn verify_auxiliary_pairing_equations(
        &mut self,
        proof: &MixedKZGProof<E>,
        z: &[E::ScalarField],
    ) -> PairingVerificationResult<bool> {
        let t = self.subgroup_structure.num_subgroups;
        
        if proof.quotient_commitments.len() != t.saturating_sub(1) {
            return Err(PairingVerificationError::InvalidProofStructure(
                format!("Expected {} quotient commitments, got {}", 
                       t.saturating_sub(1), proof.quotient_commitments.len())
            ));
        }
        
        let g2_generator = E::G2Affine::generator();
        
        for j in 1..t {
            // Get quotient commitments: Πj+t-1 and Πj+t (if exists)
            let pi_j_plus_t_minus_1 = if j + t - 1 < proof.quotient_commitments.len() {
                proof.quotient_commitments[j + t - 1]
            } else {
                // For the last level, use zero commitment
                E::G1Affine::zero()
            };
            
            let pi_j_plus_t = if j + t < proof.quotient_commitments.len() {
                proof.quotient_commitments[j + t]
            } else {
                E::G1Affine::zero()
            };
            
            // Compute Πj+t-1 - Πj+t
            let left_g1 = (pi_j_plus_t_minus_1 - pi_j_plus_t).into_affine();
            let left_g2 = g2_generator;
            
            // Get Πj
            let right_g1 = if j < proof.auxiliary_commitments.len() {
                proof.auxiliary_commitments[j]
            } else {
                return Err(PairingVerificationError::InvalidProofStructure(
                    format!("Missing auxiliary commitment for level {}", j)
                ));
            };
            
            // Compute H2·(sj-zj)
            if j >= self.srs.setup_parameters.len() || j >= z.len() {
                return Err(PairingVerificationError::PairingComputationError(
                    format!("Index {} out of bounds for setup parameters or evaluation point", j)
                ));
            }
            
            let sj_minus_zj = self.srs.setup_parameters[j] - z[j];
            let right_g2 = (g2_generator * sj_minus_zj).into_affine();
            
            let equation = PairingEquation::new(
                left_g1,
                left_g2,
                right_g1,
                right_g2,
                format!("Auxiliary equation for level {}", j),
            );
            
            if !equation.verify()? {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Precompute common values for efficiency
    pub fn precompute_values(&mut self) -> PairingVerificationResult<()> {
        if !self.config.enable_precomputation {
            return Ok(());
        }
        
        // Precompute generator pairings
        let g1_gen = E::G1Affine::generator();
        let g2_gen = E::G2Affine::generator();
        let gen_pairing = E::pairing(g1_gen, g2_gen);
        
        self.precomputed_values.insert("generator_pairing".to_string(), gen_pairing);
        
        // Precompute setup parameter related values
        for (i, &si) in self.srs.setup_parameters.iter().enumerate() {
            let si_g2 = (g2_gen * si).into_affine();
            let si_pairing = E::pairing(g1_gen, si_g2);
            self.precomputed_values.insert(format!("s{}_pairing", i), si_pairing);
        }
        
        Ok(())
    }
}

/// Batch verification for multiple proofs
pub struct BatchVerification<E: Pairing, F: SumcheckField> {
    /// Base verifier
    verifier: PairingVerifier<E, F>,
    /// Batch of proofs to verify
    proof_batch: Vec<BatchProofItem<E, F>>,
}

/// Single item in batch verification
#[derive(Clone, Debug)]
pub struct BatchProofItem<E: Pairing, F: SumcheckField> {
    /// Commitment
    pub commitment: MixedKZGCommitment<E>,
    /// Proof
    pub proof: MixedKZGProof<E>,
    /// Evaluation point
    pub evaluation_point: Vec<F>,
    /// Evaluation result
    pub evaluation_result: F,
    /// Random coefficient for batch verification
    pub random_coefficient: E::ScalarField,
}

impl<E: Pairing, F: SumcheckField> BatchVerification<E, F>
where
    E::ScalarField: From<F> + Into<F>,
{
    /// Create new batch verifier
    pub fn new(verifier: PairingVerifier<E, F>) -> Self {
        Self {
            verifier,
            proof_batch: Vec::new(),
        }
    }
    
    /// Add proof to batch
    pub fn add_proof(
        &mut self,
        commitment: MixedKZGCommitment<E>,
        proof: MixedKZGProof<E>,
        evaluation_point: Vec<F>,
        evaluation_result: F,
    ) -> PairingVerificationResult<()> {
        use ark_std::{test_rng, UniformRand};
        let mut rng = test_rng();
        
        let random_coefficient = E::ScalarField::rand(&mut rng);
        
        let item = BatchProofItem {
            commitment,
            proof,
            evaluation_point,
            evaluation_result,
            random_coefficient,
        };
        
        self.proof_batch.push(item);
        
        if self.proof_batch.len() > self.verifier.config.max_batch_size {
            return Err(PairingVerificationError::BatchVerificationError(
                "Batch size exceeds maximum".to_string()
            ));
        }
        
        Ok(())
    }
    
    /// Verify entire batch using random linear combination
    pub fn verify_batch(&mut self) -> PairingVerificationResult<bool> {
        if self.proof_batch.is_empty() {
            return Ok(true);
        }
        
        // For simplicity, verify each proof individually
        // In practice, you would use random linear combinations for efficiency
        for item in &self.proof_batch {
            let is_valid = self.verifier.verify_evaluation_proof(
                &item.commitment,
                &item.proof,
                &item.evaluation_point,
                item.evaluation_result,
            )?;
            
            if !is_valid {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Clear batch
    pub fn clear_batch(&mut self) {
        self.proof_batch.clear();
    }
}

/// Security analysis for pairing verification
pub struct SecurityAnalysis<E: Pairing> {
    /// Security parameters
    pub security_parameters: SecurityParameters,
    /// Analysis results
    pub analysis_results: HashMap<String, SecurityMetric>,
}

/// Security parameters for analysis
#[derive(Clone, Debug)]
pub struct SecurityParameters {
    /// Field size in bits
    pub field_size_bits: usize,
    /// Group order size in bits
    pub group_order_bits: usize,
    /// Embedding degree
    pub embedding_degree: usize,
    /// Security level target
    pub target_security_level: usize,
}

/// Security metric result
#[derive(Clone, Debug)]
pub struct SecurityMetric {
    /// Metric name
    pub name: String,
    /// Metric value
    pub value: f64,
    /// Whether metric meets security requirements
    pub meets_requirements: bool,
    /// Additional notes
    pub notes: String,
}

impl<E: Pairing> SecurityAnalysis<E> {
    /// Perform security analysis
    pub fn analyze_security(
        security_params: SecurityParameters,
    ) -> PairingVerificationResult<Self> {
        let mut analysis_results = HashMap::new();
        
        // Analyze discrete logarithm security
        let dl_security = SecurityMetric {
            name: "Discrete Logarithm".to_string(),
            value: security_params.field_size_bits as f64,
            meets_requirements: security_params.field_size_bits >= security_params.target_security_level,
            notes: "Security against discrete logarithm attacks".to_string(),
        };
        analysis_results.insert("discrete_log".to_string(), dl_security);
        
        // Analyze pairing security
        let pairing_security = SecurityMetric {
            name: "Pairing Security".to_string(),
            value: (security_params.field_size_bits as f64) / (security_params.embedding_degree as f64),
            meets_requirements: security_params.field_size_bits / security_params.embedding_degree >= security_params.target_security_level,
            notes: "Security against pairing-based attacks".to_string(),
        };
        analysis_results.insert("pairing".to_string(), pairing_security);
        
        Ok(Self {
            security_parameters: security_params,
            analysis_results,
        })
    }
    
    /// Check if all security requirements are met
    pub fn meets_security_requirements(&self) -> bool {
        self.analysis_results.values().all(|metric| metric.meets_requirements)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
    use ark_std::{test_rng, UniformRand};
    use crate::commitments::srs_generation::{SRSGenerator, TrustedSetupConfig};
    use std::collections::HashMap;
    
    type TestPairing = Bls12_381;
    type TestField = Fr;
    
    #[test]
    fn test_pairing_equation_creation() {
        let g1_gen = G1Affine::generator();
        let g2_gen = G2Affine::generator();
        
        let equation = PairingEquation::<TestPairing>::new(
            g1_gen,
            g2_gen,
            g1_gen,
            g2_gen,
            "Test equation".to_string(),
        );
        
        assert_eq!(equation.description, "Test equation");
    }
    
    #[test]
    fn test_pairing_equation_verification() {
        let g1_gen = G1Affine::generator();
        let g2_gen = G2Affine::generator();
        
        // Create equation that should be true: e(g1, g2) = e(g1, g2)
        let equation = PairingEquation::<TestPairing>::new(
            g1_gen,
            g2_gen,
            g1_gen,
            g2_gen,
            "Identity equation".to_string(),
        );
        
        let result = equation.verify().unwrap();
        assert!(result);
    }
    
    #[test]
    fn test_pairing_verifier_creation() {
        let mut rng = test_rng();
        let config = TrustedSetupConfig::default();
        let mut srs_generator = SRSGenerator::<TestPairing>::new(config.clone(), Box::new(rng));
        let srs = srs_generator.generate_trusted_setup().unwrap();
        
        let verification_config = VerificationConfig::default();
        let verifier = PairingVerifier::<TestPairing, TestField>::new(
            srs,
            config.subgroup_structure,
            verification_config,
        );
        
        assert_eq!(verifier.subgroup_structure.num_subgroups, 2);
    }
    
    #[test]
    fn test_security_analysis() {
        let security_params = SecurityParameters {
            field_size_bits: 256,
            group_order_bits: 256,
            embedding_degree: 12,
            target_security_level: 128,
        };
        
        let analysis = SecurityAnalysis::<TestPairing>::analyze_security(security_params).unwrap();
        
        assert!(analysis.analysis_results.contains_key("discrete_log"));
        assert!(analysis.analysis_results.contains_key("pairing"));
    }
}