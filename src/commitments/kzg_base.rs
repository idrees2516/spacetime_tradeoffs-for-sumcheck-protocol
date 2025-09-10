// Base KZG commitment scheme implementation
// Foundation for extended KZG commitments for mixed polynomials

use crate::core::{SumcheckField, SumcheckError, SumcheckResult};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::marker::PhantomData;

/// KZG commitment scheme errors
#[derive(Debug, Clone, PartialEq)]
pub enum KZGError {
    /// Invalid polynomial degree
    InvalidDegree { max_degree: usize, actual: usize },
    /// Invalid evaluation point
    InvalidEvaluationPoint,
    /// Pairing verification failed
    PairingVerificationFailed,
    /// Invalid structured reference string
    InvalidSRS,
    /// Insufficient SRS size
    InsufficientSRSSize { required: usize, available: usize },
    /// Serialization error
    SerializationError(String),
    /// Field operation error
    FieldError(SumcheckError),
}

pub type KZGResult<T> = Result<T, KZGError>;

impl From<SumcheckError> for KZGError {
    fn from(err: SumcheckError) -> Self {
        KZGError::FieldError(err)
    }
}

/// KZG commitment parameters
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct KZGParams<E: Pairing> {
    /// Generator in G1
    pub g1_generator: E::G1Affine,
    /// Generator in G2  
    pub g2_generator: E::G2Affine,
    /// Powers of tau in G1: [g1^1, g1^tau, g1^tau^2, ..., g1^tau^max_degree]
    pub powers_of_g1: Vec<E::G1Affine>,
    /// Powers of tau in G2: [g2^1, g2^tau, g2^tau^2, ..., g2^tau^max_degree]
    pub powers_of_g2: Vec<E::G2Affine>,
    /// Maximum polynomial degree supported
    pub max_degree: usize,
    /// Security parameter
    pub security_parameter: usize,
}

impl<E: Pairing> KZGParams<E> {
    /// Create new KZG parameters with validation
    pub fn new(
        g1_generator: E::G1Affine,
        g2_generator: E::G2Affine,
        powers_of_g1: Vec<E::G1Affine>,
        powers_of_g2: Vec<E::G2Affine>,
        max_degree: usize,
        security_parameter: usize,
    ) -> KZGResult<Self> {
        if powers_of_g1.len() != max_degree + 1 {
            return Err(KZGError::InvalidSRS);
        }
        if powers_of_g2.len() != max_degree + 1 {
            return Err(KZGError::InvalidSRS);
        }
        
        let params = Self {
            g1_generator,
            g2_generator,
            powers_of_g1,
            powers_of_g2,
            max_degree,
            security_parameter,
        };
        
        // Validate SRS consistency
        params.validate()?;
        
        Ok(params)
    }
    
    /// Validate SRS consistency using pairing checks
    pub fn validate(&self) -> KZGResult<()> {
        // Check that e(g1, g2) = e(g1^tau, g2) for consistency
        // This is a simplified check - full validation would check all powers
        if self.powers_of_g1.len() < 2 || self.powers_of_g2.len() < 2 {
            return Err(KZGError::InvalidSRS);
        }
        
        let lhs = E::pairing(self.powers_of_g1[0], self.powers_of_g2[1]);
        let rhs = E::pairing(self.powers_of_g1[1], self.powers_of_g2[0]);
        
        if lhs != rhs {
            return Err(KZGError::InvalidSRS);
        }
        
        Ok(())
    }
    
    /// Get G1 power for given degree
    pub fn get_g1_power(&self, degree: usize) -> KZGResult<E::G1Affine> {
        if degree > self.max_degree {
            return Err(KZGError::InvalidDegree {
                max_degree: self.max_degree,
                actual: degree,
            });
        }
        Ok(self.powers_of_g1[degree])
    }
    
    /// Get G2 power for given degree
    pub fn get_g2_power(&self, degree: usize) -> KZGResult<E::G2Affine> {
        if degree > self.max_degree {
            return Err(KZGError::InvalidDegree {
                max_degree: self.max_degree,
                actual: degree,
            });
        }
        Ok(self.powers_of_g2[degree])
    }
}

/// KZG commitment
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct KZGCommitment<E: Pairing> {
    /// Commitment value in G1
    pub commitment: E::G1Affine,
    /// Metadata for analysis
    pub metadata: CommitmentMetadata,
}

impl<E: Pairing> KZGCommitment<E> {
    /// Create new commitment
    pub fn new(commitment: E::G1Affine) -> Self {
        Self {
            commitment,
            metadata: CommitmentMetadata::default(),
        }
    }
    
    /// Create commitment with metadata
    pub fn with_metadata(commitment: E::G1Affine, metadata: CommitmentMetadata) -> Self {
        Self {
            commitment,
            metadata,
        }
    }
}

/// Commitment metadata for analysis and optimization
#[derive(Clone, Debug, Default, CanonicalSerialize, CanonicalDeserialize)]
pub struct CommitmentMetadata {
    /// Polynomial degree
    pub degree: usize,
    /// Number of variables (for multivariate polynomials)
    pub num_variables: usize,
    /// Commitment computation time
    pub computation_time: Option<std::time::Duration>,
    /// Memory usage during commitment
    pub memory_usage: Option<usize>,
    /// Security level
    pub security_level: usize,
    /// Whether streaming computation was used
    pub streaming_used: bool,
}

/// KZG proof for polynomial evaluation
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct KZGProof<E: Pairing> {
    /// Proof value in G1
    pub proof: E::G1Affine,
    /// Evaluation point
    pub evaluation_point: E::ScalarField,
    /// Evaluation result
    pub evaluation_result: E::ScalarField,
    /// Proof metadata
    pub metadata: ProofMetadata,
}

/// Proof metadata for analysis
#[derive(Clone, Debug, Default, CanonicalSerialize, CanonicalDeserialize)]
pub struct ProofMetadata {
    /// Proof generation time
    pub generation_time: Option<std::time::Duration>,
    /// Verification time
    pub verification_time: Option<std::time::Duration>,
    /// Proof size in bytes
    pub proof_size: usize,
    /// Whether batch verification was used
    pub batch_verified: bool,
}

/// Base KZG commitment scheme
pub struct BaseKZG<E: Pairing, F: SumcheckField> {
    /// KZG parameters
    pub params: KZGParams<E>,
    /// Field phantom
    _field: PhantomData<F>,
}

impl<E: Pairing, F: SumcheckField> BaseKZG<E, F> 
where
    E::ScalarField: From<F> + Into<F>,
{
    /// Create new KZG scheme
    pub fn new(params: KZGParams<E>) -> Self {
        Self {
            params,
            _field: PhantomData,
        }
    }
    
    /// Commit to polynomial with coefficients
    pub fn commit(&self, coefficients: &[F]) -> KZGResult<KZGCommitment<E>> {
        if coefficients.len() > self.params.max_degree + 1 {
            return Err(KZGError::InvalidDegree {
                max_degree: self.params.max_degree,
                actual: coefficients.len() - 1,
            });
        }
        
        let start_time = std::time::Instant::now();
        
        // Compute commitment: sum(coeff_i * g1^tau^i)
        let mut commitment = E::G1::zero();
        for (i, coeff) in coefficients.iter().enumerate() {
            let scalar: E::ScalarField = (*coeff).into();
            let power = self.params.get_g1_power(i)?;
            commitment += power * scalar;
        }
        
        let computation_time = start_time.elapsed();
        
        let metadata = CommitmentMetadata {
            degree: coefficients.len().saturating_sub(1),
            num_variables: 1, // Univariate for base KZG
            computation_time: Some(computation_time),
            memory_usage: Some(coefficients.len() * std::mem::size_of::<F>()),
            security_level: self.params.security_parameter,
            streaming_used: false,
        };
        
        Ok(KZGCommitment::with_metadata(commitment.into_affine(), metadata))
    }
    
    /// Generate evaluation proof
    pub fn prove_evaluation(
        &self,
        coefficients: &[F],
        evaluation_point: F,
        evaluation_result: F,
    ) -> KZGResult<KZGProof<E>> {
        let start_time = std::time::Instant::now();
        
        // Compute quotient polynomial q(x) = (p(x) - p(z)) / (x - z)
        let quotient_coeffs = self.compute_quotient_polynomial(
            coefficients,
            evaluation_point,
            evaluation_result,
        )?;
        
        // Commit to quotient polynomial
        let quotient_commitment = self.commit(&quotient_coeffs)?;
        
        let generation_time = start_time.elapsed();
        
        let metadata = ProofMetadata {
            generation_time: Some(generation_time),
            verification_time: None,
            proof_size: std::mem::size_of::<E::G1Affine>(),
            batch_verified: false,
        };
        
        Ok(KZGProof {
            proof: quotient_commitment.commitment,
            evaluation_point: evaluation_point.into(),
            evaluation_result: evaluation_result.into(),
            metadata,
        })
    }
    
    /// Verify evaluation proof
    pub fn verify_evaluation(
        &self,
        commitment: &KZGCommitment<E>,
        proof: &KZGProof<E>,
    ) -> KZGResult<bool> {
        let start_time = std::time::Instant::now();
        
        // Verify: e(commitment - g1^evaluation_result, g2) = e(proof, g2^tau - g2^evaluation_point)
        let g1_eval = self.params.g1_generator * proof.evaluation_result;
        let lhs_g1 = (commitment.commitment - g1_eval).into_group();
        
        let g2_tau = self.params.get_g2_power(1)?;
        let g2_eval = self.params.g2_generator * proof.evaluation_point;
        let rhs_g2 = (g2_tau - g2_eval).into_group();
        
        let lhs = E::pairing(lhs_g1, self.params.g2_generator);
        let rhs = E::pairing(proof.proof, rhs_g2);
        
        let verification_time = start_time.elapsed();
        let verified = lhs == rhs;
        
        // Update proof metadata (if mutable)
        // Note: In practice, you might want to return verification metadata separately
        
        Ok(verified)
    }
    
    /// Compute quotient polynomial coefficients
    fn compute_quotient_polynomial(
        &self,
        coefficients: &[F],
        evaluation_point: F,
        evaluation_result: F,
    ) -> KZGResult<Vec<F>> {
        if coefficients.is_empty() {
            return Ok(vec![]);
        }
        
        // Evaluate polynomial at the point
        let mut computed_result = F::zero();
        let mut power = F::one();
        for coeff in coefficients {
            computed_result += *coeff * power;
            power *= evaluation_point;
        }
        
        // Verify evaluation is correct
        if computed_result != evaluation_result {
            return Err(KZGError::InvalidEvaluationPoint);
        }
        
        // Compute (p(x) - p(z)) / (x - z) using polynomial long division
        let mut quotient = vec![F::zero(); coefficients.len().saturating_sub(1)];
        let mut remainder = coefficients.to_vec();
        
        // Subtract p(z) from constant term
        if !remainder.is_empty() {
            remainder[0] -= evaluation_result;
        }
        
        // Perform polynomial division by (x - z)
        for i in (1..remainder.len()).rev() {
            quotient[i - 1] = remainder[i];
            remainder[i - 1] += quotient[i - 1] * evaluation_point;
        }
        
        // The remainder should be zero (within numerical precision)
        if !remainder.is_empty() && remainder[0] != F::zero() {
            return Err(KZGError::InvalidEvaluationPoint);
        }
        
        Ok(quotient)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
    use ark_std::{test_rng, UniformRand};
    
    type TestField = Fr;
    type TestPairing = Bls12_381;
    
    fn setup_test_params() -> KZGParams<TestPairing> {
        let mut rng = test_rng();
        let tau = Fr::rand(&mut rng);
        
        let g1_gen = G1Affine::generator();
        let g2_gen = G2Affine::generator();
        
        let max_degree = 10;
        let mut powers_of_g1 = Vec::with_capacity(max_degree + 1);
        let mut powers_of_g2 = Vec::with_capacity(max_degree + 1);
        
        let mut tau_power = Fr::one();
        for _ in 0..=max_degree {
            powers_of_g1.push((g1_gen * tau_power).into_affine());
            powers_of_g2.push((g2_gen * tau_power).into_affine());
            tau_power *= tau;
        }
        
        KZGParams::new(g1_gen, g2_gen, powers_of_g1, powers_of_g2, max_degree, 128).unwrap()
    }
    
    #[test]
    fn test_kzg_params_validation() {
        let params = setup_test_params();
        assert!(params.validate().is_ok());
    }
    
    #[test]
    fn test_basic_commitment_and_proof() {
        let params = setup_test_params();
        let kzg = BaseKZG::<TestPairing, TestField>::new(params);
        
        // Create a simple polynomial: 3x^2 + 2x + 1
        let coefficients = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
        ];
        
        let commitment = kzg.commit(&coefficients).unwrap();
        
        // Evaluate at x = 5: 3*25 + 2*5 + 1 = 86
        let eval_point = TestField::from(5u64);
        let eval_result = TestField::from(86u64);
        
        let proof = kzg.prove_evaluation(&coefficients, eval_point, eval_result).unwrap();
        let verified = kzg.verify_evaluation(&commitment, &proof).unwrap();
        
        assert!(verified);
    }
    
    #[test]
    fn test_invalid_evaluation() {
        let params = setup_test_params();
        let kzg = BaseKZG::<TestPairing, TestField>::new(params);
        
        let coefficients = vec![TestField::from(1u64), TestField::from(2u64)];
        let eval_point = TestField::from(3u64);
        let wrong_result = TestField::from(999u64); // Should be 1 + 2*3 = 7
        
        let result = kzg.prove_evaluation(&coefficients, eval_point, wrong_result);
        assert!(result.is_err());
    }
}