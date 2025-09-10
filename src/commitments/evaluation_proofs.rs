// Evaluation proof generation for mixed polynomial KZG (Equation 17)
// Implements auxiliary polynomial computation and proof construction

use crate::core::{SumcheckField, SumcheckError, SumcheckResult};
use crate::commitments::{
    kzg_base::{KZGError, KZGResult},
    mixed_poly_kzg::{MixedKZGCommitment, MixedKZGProof, MixedProofMetadata, SubgroupStructure},
    srs_generation::StructuredReferenceString
};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::collections::HashMap;

/// Evaluation proof error types
#[derive(Debug, Clone, PartialEq)]
pub enum EvaluationProofError {
    /// Invalid evaluation point
    InvalidEvaluationPoint,
    /// Polynomial evaluation mismatch
    EvaluationMismatch { expected: String, actual: String },
    /// Auxiliary polynomial computation failed
    AuxiliaryPolynomialError(String),
    /// Insufficient memory for computation
    InsufficientMemory(String),
    /// Polynomial division error
    PolynomialDivisionError(String),
    /// Invalid polynomial structure
    InvalidPolynomialStructure(String),
}
impl st
d::fmt::Display for EvaluationProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EvaluationProofError::InvalidEvaluationPoint => write!(f, "Invalid evaluation point"),
            EvaluationProofError::EvaluationMismatch { expected, actual } => {
                write!(f, "Evaluation mismatch: expected {}, got {}", expected, actual)
            },
            EvaluationProofError::AuxiliaryPolynomialError(msg) => {
                write!(f, "Auxiliary polynomial error: {}", msg)
            },
            EvaluationProofError::InsufficientMemory(msg) => {
                write!(f, "Insufficient memory: {}", msg)
            },
            EvaluationProofError::PolynomialDivisionError(msg) => {
                write!(f, "Polynomial division error: {}", msg)
            },
            EvaluationProofError::InvalidPolynomialStructure(msg) => {
                write!(f, "Invalid polynomial structure: {}", msg)
            },
        }
    }
}

impl std::error::Error for EvaluationProofError {}

pub type EvaluationProofResult<T> = Result<T, EvaluationProofError>;

/// Auxiliary polynomial for evaluation proofs
/// Represents fj and hj polynomials from Equation (17)
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct AuxiliaryPolynomial<F: Field> {
    /// Polynomial coefficients
    pub coefficients: Vec<F>,
    /// Number of variables
    pub num_variables: usize,
    /// Variable index j (for fj and hj)
    pub variable_index: usize,
    /// Polynomial type (f or h)
    pub polynomial_type: AuxiliaryPolynomialType,
    /// Evaluation domain
    pub evaluation_domain: Vec<F>,
}

/// Type of auxiliary polynomial
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub enum AuxiliaryPolynomialType {
    /// f-type polynomial: fj(Xj,...,Xt)
    FPolynomial,
    /// h-type polynomial: hj(Xj,...,Xt)
    HPolynomial,
}

impl<F: Field> AuxiliaryPolynomial<F> {
    /// Create new auxiliary polynomial
    pub fn new(
        coefficients: Vec<F>,
        num_variables: usize,
        variable_index: usize,
        polynomial_type: AuxiliaryPolynomialType,
        evaluation_domain: Vec<F>,
    ) -> EvaluationProofResult<Self> {
        if variable_index >= num_variables {
            return Err(EvaluationProofError::InvalidPolynomialStructure(
                format!("Variable index {} exceeds number of variables {}", 
                       variable_index, num_variables)
            ));
        }
        
        Ok(Self {
            coefficients,
            num_variables,
            variable_index,
            polynomial_type,
            evaluation_domain,
        })
    }
    
    /// Evaluate polynomial at given point
    pub fn evaluate(&self, point: &[F]) -> EvaluationProofResult<F> {
        if point.len() != self.num_variables - self.variable_index {
            return Err(EvaluationProofError::InvalidEvaluationPoint);
        }
        
        // Simple evaluation using Horner's method
        let mut result = F::zero();
        let mut power = F::one();
        
        for &coeff in &self.coefficients {
            result += coeff * power;
            if !point.is_empty() {
                // For multivariate polynomials, multiply by all point coordinates
                for &coord in point {
                    power *= coord;
                }
            }
        }
        
        Ok(result)
    }
    
    /// Compute polynomial division for quotient computation
    pub fn divide_by_linear(&self, root: F) -> EvaluationProofResult<Self> {
        if self.coefficients.is_empty() {
            return Err(EvaluationProofError::PolynomialDivisionError(
                "Cannot divide empty polynomial".to_string()
            ));
        }
        
        // Synthetic division by (X - root)
        let mut quotient_coeffs = Vec::with_capacity(self.coefficients.len().saturating_sub(1));
        let mut remainder = F::zero();
        
        for &coeff in self.coefficients.iter().rev() {
            let new_coeff = remainder;
            remainder = coeff + remainder * root;
            if !quotient_coeffs.is_empty() || !new_coeff.is_zero() {
                quotient_coeffs.push(new_coeff);
            }
        }
        
        quotient_coeffs.reverse();
        
        // Check if division is exact (remainder should be zero for valid proofs)
        if !remainder.is_zero() {
            return Err(EvaluationProofError::PolynomialDivisionError(
                "Division not exact - non-zero remainder".to_string()
            ));
        }
        
        Ok(Self {
            coefficients: quotient_coeffs,
            num_variables: self.num_variables,
            variable_index: self.variable_index,
            polynomial_type: AuxiliaryPolynomialType::HPolynomial, // Quotient is h-type
            evaluation_domain: self.evaluation_domain.clone(),
        })
    }
}

/// Evaluation proof generator implementing Equation (17)
/// hj(Xj,...,Xt) = (Xj - zj)·fj(Xj,...,Xt) + hj+1(Xj+1,...,Xt)
pub struct EvaluationProofGenerator<E: Pairing, F: SumcheckField> {
    /// SRS for proof generation
    pub srs: StructuredReferenceString<E>,
    /// Subgroup structure
    pub subgroup_structure: SubgroupStructure<E::ScalarField>,
    /// Cached auxiliary polynomials
    auxiliary_cache: HashMap<(usize, AuxiliaryPolynomialType), AuxiliaryPolynomial<E::ScalarField>>,
}

impl<E: Pairing, F: SumcheckField> EvaluationProofGenerator<E, F>
where
    E::ScalarField: From<F> + Into<F>,
{
    /// Create new evaluation proof generator
    pub fn new(
        srs: StructuredReferenceString<E>,
        subgroup_structure: SubgroupStructure<E::ScalarField>,
    ) -> Self {
        Self {
            srs,
            subgroup_structure,
            auxiliary_cache: HashMap::new(),
        }
    }
    
    /// Generate evaluation proof for f0(z) = y
    /// Implements complete Equation (17) construction
    pub fn generate_evaluation_proof(
        &mut self,
        polynomial_evaluations: &HashMap<Vec<F>, F>,
        evaluation_point: &[F],
        evaluation_result: F,
    ) -> EvaluationProofResult<MixedKZGProof<E>> {
        let start_time = std::time::Instant::now();
        
        // Validate inputs
        self.validate_evaluation_inputs(polynomial_evaluations, evaluation_point, evaluation_result)?;
        
        // Convert evaluation point to scalar field
        let z: Vec<E::ScalarField> = evaluation_point.iter()
            .map(|&x| x.into())
            .collect();
        let y: E::ScalarField = evaluation_result.into();
        
        // Compute auxiliary polynomials fj for each level j ∈ [t]
        let f_polynomials = self.compute_f_polynomials(polynomial_evaluations, &z)?;
        
        // Compute quotient polynomials hj using Equation (17)
        let h_polynomials = self.compute_h_polynomials(&f_polynomials, &z, y)?;
        
        // Generate commitments to auxiliary polynomials
        let auxiliary_commitments = self.commit_auxiliary_polynomials(&f_polynomials)?;
        
        // Generate commitments to quotient polynomials
        let quotient_commitments = self.commit_quotient_polynomials(&h_polynomials)?;
        
        let generation_time = start_time.elapsed();
        
        let metadata = MixedProofMetadata {
            generation_time: Some(generation_time),
            verification_time: None,
            proof_size: self.estimate_proof_size(&auxiliary_commitments, &quotient_commitments),
            num_auxiliary: f_polynomials.len(),
            streaming_used: false,
        };
        
        Ok(MixedKZGProof {
            auxiliary_commitments,
            quotient_commitments,
            evaluation_point: z,
            evaluation_result: y,
            metadata,
        })
    }
    
    /// Validate evaluation proof inputs
    fn validate_evaluation_inputs(
        &self,
        polynomial_evaluations: &HashMap<Vec<F>, F>,
        evaluation_point: &[F],
        evaluation_result: F,
    ) -> EvaluationProofResult<()> {
        if evaluation_point.len() != self.subgroup_structure.num_subgroups {
            return Err(EvaluationProofError::InvalidEvaluationPoint);
        }
        
        // Verify that the claimed evaluation is correct
        if let Some(&actual_value) = polynomial_evaluations.get(evaluation_point) {
            if actual_value != evaluation_result {
                return Err(EvaluationProofError::EvaluationMismatch {
                    expected: format!("{:?}", evaluation_result),
                    actual: format!("{:?}", actual_value),
                });
            }
        }
        
        Ok(())
    }
    
    /// Compute auxiliary polynomials fj for each level j ∈ [t]
    fn compute_f_polynomials(
        &mut self,
        polynomial_evaluations: &HashMap<Vec<F>, F>,
        evaluation_point: &[E::ScalarField],
    ) -> EvaluationProofResult<Vec<AuxiliaryPolynomial<E::ScalarField>>> {
        let t = self.subgroup_structure.num_subgroups;
        let mut f_polynomials = Vec::with_capacity(t);
        
        for j in 0..t {
            let f_poly = self.compute_single_f_polynomial(
                polynomial_evaluations,
                evaluation_point,
                j,
            )?;
            f_polynomials.push(f_poly);
        }
        
        Ok(f_polynomials)
    }
    
    /// Compute single auxiliary polynomial fj(Xj,...,Xt)
    fn compute_single_f_polynomial(
        &self,
        polynomial_evaluations: &HashMap<Vec<F>, F>,
        evaluation_point: &[E::ScalarField],
        j: usize,
    ) -> EvaluationProofResult<AuxiliaryPolynomial<E::ScalarField>> {
        // For each fj, we need to compute the polynomial in variables Xj,...,Xt
        // that represents the partial evaluation of f0 at (z1,...,zj-1,Xj,...,Xt)
        
        let remaining_vars = self.subgroup_structure.num_subgroups - j;
        let domain_size = self.subgroup_structure.sizes[j..].iter().product::<usize>();
        
        let mut coefficients = Vec::with_capacity(domain_size);
        
        // Compute coefficients by evaluating at subgroup points
        for indices in self.enumerate_remaining_subgroup_indices(j) {
            let mut evaluation_point_extended = evaluation_point[..j].to_vec();
            
            // Add subgroup elements for remaining variables
            for (var_idx, &subgroup_idx) in indices.iter().enumerate() {
                let subgroup_element = self.subgroup_structure.subgroups[j + var_idx][subgroup_idx];
                evaluation_point_extended.push(subgroup_element);
            }
            
            // Convert to F and look up polynomial evaluation
            let point_as_f: Vec<F> = evaluation_point_extended.iter()
                .map(|&x| x.into())
                .collect();
            
            let coeff = if let Some(&value) = polynomial_evaluations.get(&point_as_f) {
                value.into()
            } else {
                E::ScalarField::zero()
            };
            
            coefficients.push(coeff);
        }
        
        let evaluation_domain = self.subgroup_structure.subgroups[j..].concat();
        
        AuxiliaryPolynomial::new(
            coefficients,
            remaining_vars,
            j,
            AuxiliaryPolynomialType::FPolynomial,
            evaluation_domain,
        )
    }
    
    /// Compute quotient polynomials hj using Equation (17)
    /// hj(Xj,...,Xt) = (Xj - zj)·fj(Xj,...,Xt) + hj+1(Xj+1,...,Xt)
    fn compute_h_polynomials(
        &self,
        f_polynomials: &[AuxiliaryPolynomial<E::ScalarField>],
        evaluation_point: &[E::ScalarField],
        evaluation_result: E::ScalarField,
    ) -> EvaluationProofResult<Vec<AuxiliaryPolynomial<E::ScalarField>>> {
        let t = f_polynomials.len();
        let mut h_polynomials = Vec::with_capacity(t.saturating_sub(1));
        
        // Start from the last polynomial and work backwards
        let mut current_h = self.create_constant_polynomial(evaluation_result, t - 1)?;
        
        for j in (0..t.saturating_sub(1)).rev() {
            // Compute hj(Xj,...,Xt) = (Xj - zj)·fj(Xj,...,Xt) + hj+1(Xj+1,...,Xt)
            let linear_term = self.multiply_by_linear(&f_polynomials[j], evaluation_point[j])?;
            let new_h = self.add_polynomials(&linear_term, &current_h)?;
            
            h_polynomials.push(new_h.clone());
            current_h = new_h;
        }
        
        h_polynomials.reverse(); // Return in order h1, h2, ..., ht-1
        Ok(h_polynomials)
    }
    
    /// Create constant polynomial
    fn create_constant_polynomial(
        &self,
        constant: E::ScalarField,
        variable_index: usize,
    ) -> EvaluationProofResult<AuxiliaryPolynomial<E::ScalarField>> {
        AuxiliaryPolynomial::new(
            vec![constant],
            1,
            variable_index,
            AuxiliaryPolynomialType::HPolynomial,
            vec![constant],
        )
    }
    
    /// Multiply polynomial by (X - z)
    fn multiply_by_linear(
        &self,
        poly: &AuxiliaryPolynomial<E::ScalarField>,
        z: E::ScalarField,
    ) -> EvaluationProofResult<AuxiliaryPolynomial<E::ScalarField>> {
        let mut new_coeffs = vec![E::ScalarField::zero(); poly.coefficients.len() + 1];
        
        // Multiply by X
        for (i, &coeff) in poly.coefficients.iter().enumerate() {
            new_coeffs[i + 1] += coeff;
        }
        
        // Subtract z * poly
        for (i, &coeff) in poly.coefficients.iter().enumerate() {
            new_coeffs[i] -= z * coeff;
        }
        
        AuxiliaryPolynomial::new(
            new_coeffs,
            poly.num_variables,
            poly.variable_index,
            AuxiliaryPolynomialType::HPolynomial,
            poly.evaluation_domain.clone(),
        )
    }
    
    /// Add two polynomials
    fn add_polynomials(
        &self,
        poly1: &AuxiliaryPolynomial<E::ScalarField>,
        poly2: &AuxiliaryPolynomial<E::ScalarField>,
    ) -> EvaluationProofResult<AuxiliaryPolynomial<E::ScalarField>> {
        let max_len = std::cmp::max(poly1.coefficients.len(), poly2.coefficients.len());
        let mut result_coeffs = vec![E::ScalarField::zero(); max_len];
        
        for (i, &coeff) in poly1.coefficients.iter().enumerate() {
            result_coeffs[i] += coeff;
        }
        
        for (i, &coeff) in poly2.coefficients.iter().enumerate() {
            result_coeffs[i] += coeff;
        }
        
        AuxiliaryPolynomial::new(
            result_coeffs,
            std::cmp::max(poly1.num_variables, poly2.num_variables),
            std::cmp::min(poly1.variable_index, poly2.variable_index),
            AuxiliaryPolynomialType::HPolynomial,
            poly1.evaluation_domain.clone(),
        )
    }
    
    /// Generate commitments to auxiliary polynomials
    fn commit_auxiliary_polynomials(
        &self,
        f_polynomials: &[AuxiliaryPolynomial<E::ScalarField>],
    ) -> EvaluationProofResult<Vec<E::G1Affine>> {
        let mut commitments = Vec::with_capacity(f_polynomials.len());
        
        for f_poly in f_polynomials {
            let commitment = self.commit_single_polynomial(f_poly)?;
            commitments.push(commitment);
        }
        
        Ok(commitments)
    }
    
    /// Generate commitments to quotient polynomials
    fn commit_quotient_polynomials(
        &self,
        h_polynomials: &[AuxiliaryPolynomial<E::ScalarField>],
    ) -> EvaluationProofResult<Vec<E::G1Affine>> {
        let mut commitments = Vec::with_capacity(h_polynomials.len());
        
        for h_poly in h_polynomials {
            let commitment = self.commit_single_polynomial(h_poly)?;
            commitments.push(commitment);
        }
        
        Ok(commitments)
    }
    
    /// Commit to a single polynomial using SRS
    fn commit_single_polynomial(
        &self,
        poly: &AuxiliaryPolynomial<E::ScalarField>,
    ) -> EvaluationProofResult<E::G1Affine> {
        let mut commitment = E::G1::zero();
        
        // Simple commitment: sum of coefficients times SRS elements
        // In practice, this would use the appropriate SRS elements for the polynomial structure
        let g1_generator = E::G1Affine::generator();
        
        for &coeff in &poly.coefficients {
            commitment += g1_generator * coeff;
        }
        
        Ok(commitment.into_affine())
    }
    
    /// Enumerate remaining subgroup indices for variable j onwards
    fn enumerate_remaining_subgroup_indices(&self, j: usize) -> Vec<Vec<usize>> {
        let mut indices = Vec::new();
        self.enumerate_indices_recursive(&mut indices, &mut Vec::new(), j);
        indices
    }
    
    fn enumerate_indices_recursive(
        &self,
        indices: &mut Vec<Vec<usize>>,
        current: &mut Vec<usize>,
        depth: usize,
    ) {
        if depth == self.subgroup_structure.num_subgroups {
            indices.push(current.clone());
            return;
        }
        
        for i in 0..self.subgroup_structure.sizes[depth] {
            current.push(i);
            self.enumerate_indices_recursive(indices, current, depth + 1);
            current.pop();
        }
    }
    
    /// Estimate proof size in bytes
    fn estimate_proof_size(
        &self,
        auxiliary_commitments: &[E::G1Affine],
        quotient_commitments: &[E::G1Affine],
    ) -> usize {
        let g1_size = 48; // Approximate size of G1 element in bytes
        let scalar_size = 32; // Approximate size of scalar field element
        
        let aux_size = auxiliary_commitments.len() * g1_size;
        let quot_size = quotient_commitments.len() * g1_size;
        let point_size = self.subgroup_structure.num_subgroups * scalar_size;
        let result_size = scalar_size;
        
        aux_size + quot_size + point_size + result_size
    }
}

/// Proof generation trait for different polynomial types
pub trait ProofGeneration<E: Pairing, F: SumcheckField> {
    type Proof;
    type Error;
    
    /// Generate evaluation proof
    fn generate_proof(
        &mut self,
        polynomial: &HashMap<Vec<F>, F>,
        point: &[F],
        value: F,
    ) -> Result<Self::Proof, Self::Error>;
}

impl<E: Pairing, F: SumcheckField> ProofGeneration<E, F> for EvaluationProofGenerator<E, F>
where
    E::ScalarField: From<F> + Into<F>,
{
    type Proof = MixedKZGProof<E>;
    type Error = EvaluationProofError;
    
    fn generate_proof(
        &mut self,
        polynomial: &HashMap<Vec<F>, F>,
        point: &[F],
        value: F,
    ) -> Result<Self::Proof, Self::Error> {
        self.generate_evaluation_proof(polynomial, point, value)
    }
}

/// Proof verification trait
pub trait ProofVerification<E: Pairing, F: SumcheckField> {
    type Commitment;
    type Proof;
    type Error;
    
    /// Verify evaluation proof
    fn verify_proof(
        &self,
        commitment: &Self::Commitment,
        proof: &Self::Proof,
        point: &[F],
        value: F,
    ) -> Result<bool, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::{Bls12_381, Fr};
    use ark_std::{test_rng, UniformRand};
    use crate::commitments::srs_generation::{SRSGenerator, TrustedSetupConfig};
    use std::collections::HashMap;
    
    type TestPairing = Bls12_381;
    type TestField = Fr;
    
    #[test]
    fn test_auxiliary_polynomial_creation() {
        let coeffs = vec![Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];
        let domain = vec![Fr::from(0u64), Fr::from(1u64)];
        
        let aux_poly = AuxiliaryPolynomial::new(
            coeffs,
            2,
            0,
            AuxiliaryPolynomialType::FPolynomial,
            domain,
        ).unwrap();
        
        assert_eq!(aux_poly.coefficients.len(), 3);
        assert_eq!(aux_poly.polynomial_type, AuxiliaryPolynomialType::FPolynomial);
    }
    
    #[test]
    fn test_auxiliary_polynomial_evaluation() {
        let coeffs = vec![Fr::from(1u64), Fr::from(2u64)]; // 1 + 2X
        let domain = vec![Fr::from(0u64), Fr::from(1u64)];
        
        let aux_poly = AuxiliaryPolynomial::new(
            coeffs,
            1,
            0,
            AuxiliaryPolynomialType::FPolynomial,
            domain,
        ).unwrap();
        
        let result = aux_poly.evaluate(&[Fr::from(3u64)]).unwrap();
        assert_eq!(result, Fr::from(7u64)); // 1 + 2*3 = 7
    }
    
    #[test]
    fn test_polynomial_division() {
        let coeffs = vec![Fr::from(0u64), Fr::from(1u64), Fr::from(1u64)]; // X + X^2 = X(1 + X)
        let domain = vec![Fr::from(0u64), Fr::from(1u64)];
        
        let aux_poly = AuxiliaryPolynomial::new(
            coeffs,
            1,
            0,
            AuxiliaryPolynomialType::FPolynomial,
            domain,
        ).unwrap();
        
        // Divide by (X - 0) = X, should get (1 + X)
        let quotient = aux_poly.divide_by_linear(Fr::from(0u64)).unwrap();
        assert_eq!(quotient.coefficients, vec![Fr::from(1u64), Fr::from(1u64)]);
    }
    
    #[test]
    fn test_evaluation_proof_generator_creation() {
        let mut rng = test_rng();
        let config = TrustedSetupConfig::default();
        let mut srs_generator = SRSGenerator::<TestPairing>::new(config.clone(), Box::new(rng));
        let srs = srs_generator.generate_trusted_setup().unwrap();
        
        let proof_generator = EvaluationProofGenerator::<TestPairing, TestField>::new(
            srs,
            config.subgroup_structure,
        );
        
        assert_eq!(proof_generator.subgroup_structure.num_subgroups, 2);
    }
}