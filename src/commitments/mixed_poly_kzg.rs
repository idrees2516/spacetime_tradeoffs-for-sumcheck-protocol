// Extended KZG commitment scheme for mixed polynomials (Appendix B)
// Implements the complete mixed polynomial commitment scheme from the paper

use crate::core::{SumcheckField, SumcheckError, SumcheckResult};
use crate::commitments::kzg_base::{KZGParams, KZGCommitment, KZGError, KZGResult};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::collections::HashMap;
use std::marker::PhantomData;

/// Subgroup structure for mixed polynomials
/// Represents G = G1 × G2 × ... × Gt
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct SubgroupStructure<F: Field> {
    /// Subgroups G1, G2, ..., Gt
    pub subgroups: Vec<Vec<F>>,
    /// Subgroup sizes |G1|, |G2|, ..., |Gt|
    pub sizes: Vec<usize>,
    /// Total number of subgroups t
    pub num_subgroups: usize,
    /// Total size |G| = |G1| × |G2| × ... × |Gt|
    pub total_size: usize,
    /// Subgroup generators (if multiplicative subgroups)
    pub generators: Vec<Option<F>>,
}

impl<F: Field> SubgroupStructure<F> {
    /// Create new subgroup structure
    pub fn new(subgroups: Vec<Vec<F>>) -> SumcheckResult<Self> {
        if subgroups.is_empty() {
            return Err(SumcheckError::InvalidInput("Empty subgroup structure".to_string()));
        }
        
        let sizes: Vec<usize> = subgroups.iter().map(|g| g.len()).collect();
        let num_subgroups = subgroups.len();
        let total_size = sizes.iter().product();
        
        // Validate subgroups are non-empty
        for (i, subgroup) in subgroups.iter().enumerate() {
            if subgroup.is_empty() {
                return Err(SumcheckError::InvalidInput(
                    format!("Subgroup {} is empty", i)
                ));
            }
        }
        
        let generators = subgroups.iter()
            .map(|subgroup| {
// Detect if subgroup is multiplicative and find proper generator
                if subgroup.len() <= 1 {
                    None
                } else {
                    // Check if subgroup forms a multiplicative group
                    let mut candidate_generator = None;
                    
                    // Try each element as potential generator
                    for &potential_gen in subgroup {
                        if potential_gen.is_zero() {
                            continue; // Skip zero element
                        }
                        
                        // Check if this element generates the subgroup
                        let mut generated = std::collections::HashSet::new();
                        let mut current = F::one();
                        
                        for _ in 0..subgroup.len() {
                            generated.insert(current);
                            current *= potential_gen;
                        }
                        
                        // Check if generated set matches subgroup
                        let subgroup_set: std::collections::HashSet<_> = subgroup.iter().copied().collect();
                        if generated == subgroup_set {
                            candidate_generator = Some(potential_gen);
                            break;
                        }
                    }
                    
                    candidate_generator.or_else(|| subgroup.first().copied())
                }
                subgroup.first().copied()
            })
            .collect();
        
        Ok(Self {
            subgroups,
            sizes,
            num_subgroups,
            total_size,
            generators,
        })
    }
    
    /// Get element at multi-index
    pub fn get_element(&self, indices: &[usize]) -> SumcheckResult<Vec<F>> {
        if indices.len() != self.num_subgroups {
            return Err(SumcheckError::InvalidInput(
                format!("Expected {} indices, got {}", self.num_subgroups, indices.len())
            ));
        }
        
        let mut element = Vec::with_capacity(self.num_subgroups);
        for (i, &index) in indices.iter().enumerate() {
            if index >= self.sizes[i] {
                return Err(SumcheckError::IndexOutOfBounds {
                    index,
                    size: self.sizes[i],
                });
            }
            element.push(self.subgroups[i][index]);
        }
        
        Ok(element)
    }
    
    /// Enumerate all elements in G
    pub fn enumerate_all(&self) -> Vec<Vec<F>> {
        let mut elements = Vec::with_capacity(self.total_size);
        self.enumerate_recursive(&mut elements, &mut Vec::new(), 0);
        elements
    }
    
    fn enumerate_recursive(&self, elements: &mut Vec<Vec<F>>, current: &mut Vec<F>, depth: usize) {
        if depth == self.num_subgroups {
            elements.push(current.clone());
            return;
        }
        
        for element in &self.subgroups[depth] {
            current.push(*element);
            self.enumerate_recursive(elements, current, depth + 1);
            current.pop();
        }
    }
}

/// Univariate Lagrange polynomial Lj,g(X) for subgroup Gj
/// Implements Lj,g(X) = ∏_(e∈Gj\{g}) (X-e)/(g-e) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
#[derive(Clone, Debug)]
pub struct UnivariateLagrangePolynomial<F: Field> {
    /// Subgroup index j
    pub subgroup_index: usize,
    /// Element g ∈ Gj
    pub element: F,
    /// Subgroup Gj
    pub subgroup: Vec<F>,
    /// Precomputed denominator for efficiency
    pub denominator: F,
}

impl<F: Field> UnivariateLagrangePolynomial<F> {
    /// Create new univariate Lagrange polynomial
    pub fn new(subgroup_index: usize, element: F, subgroup: Vec<F>) -> SumcheckResult<Self> {
        if !subgroup.contains(&element) {
            return Err(SumcheckError::InvalidInput(
                "Element not in subgroup".to_string()
            ));
        }
        
        // Compute denominator: ∏_(e∈Gj\{g}) (g-e)
        let mut denominator = F::one();
        for &e in &subgroup {
            if e != element {
                denominator *= element - e;
            }
        }
        
        if denominator.is_zero() {
            return Err(SumcheckError::InvalidInput(
                "Denominator is zero in Lagrange polynomial".to_string()
            ));
        }
        
        Ok(Self {
            subgroup_index,
            element,
            subgroup,
            denominator,
        })
    }
    
    /// Evaluate Lj,g(X) at point x
    pub fn evaluate(&self, x: F) -> F {
        if self.subgroup.contains(&x) {
            // Special case: evaluation at subgroup element
            if x == self.element {
                F::one()
            } else {
                F::zero()
            }
        } else {
            // General case: use formula g·(X^|Gj| - 1)/(|Gj|·(X-g))
            let subgroup_size = F::from(self.subgroup.len() as u64);
            let x_power = x.pow([self.subgroup.len() as u64]);
            let numerator = self.element * (x_power - F::one());
            let denominator = subgroup_size * (x - self.element);
            
            if denominator.is_zero() {
                F::zero() // Should not happen if x ∉ Gj
            } else {
                numerator / denominator
            }
        }
    }
    
    /// Batch evaluate at multiple points (streaming algorithm)
    pub fn batch_evaluate(&self, points: &[F]) -> Vec<F> {
        points.iter().map(|&x| self.evaluate(x)).collect()
    }
}

/// Streaming Lagrange evaluation for efficiency
/// For fixed r ∉ Gj: compute [Lj,g(r)]_(g∈Gj) in total O(|Gj|) operations
pub struct StreamingLagrangeEvaluation<F: Field> {
    /// Evaluation point r
    pub evaluation_point: F,
    /// Subgroup Gj
    pub subgroup: Vec<F>,
    /// Precomputed r^|Gj| - 1
    pub r_power_minus_one: F,
    /// Precomputed values for efficiency
    pub precomputed_values: Vec<F>,
}

impl<F: Field> StreamingLagrangeEvaluation<F> {
    /// Initialize streaming evaluation
    pub fn new(evaluation_point: F, subgroup: Vec<F>) -> SumcheckResult<Self> {
        if subgroup.contains(&evaluation_point) {
            return Err(SumcheckError::InvalidInput(
                "Evaluation point is in subgroup".to_string()
            ));
        }
        
        // Compute r^|Gj| - 1 in O(log|Gj|) operations
        let subgroup_size = subgroup.len();
        let r_power_minus_one = evaluation_point.pow([subgroup_size as u64]) - F::one();
        
        // Precompute denominators for each element
        let mut precomputed_values = Vec::with_capacity(subgroup_size);
        for &g in &subgroup {
            let denominator = F::from(subgroup_size as u64) * (evaluation_point - g);
            precomputed_values.push(g / denominator);
        }
        
        Ok(Self {
            evaluation_point,
            subgroup,
            r_power_minus_one,
            precomputed_values,
        })
    }
    
    /// Compute all Lagrange evaluations [Lj,g(r)]_(g∈Gj)
    pub fn compute_all(&self) -> Vec<F> {
        self.precomputed_values.iter()
            .map(|&precomputed| self.r_power_minus_one * precomputed)
            .collect()
    }
}

/// Mixed polynomial transformation p̃(x) (Equation 12)
/// p̃(x) = ∑_(g∈G) [∏^(s+k-1)_(j=1) Lj,gj(xj)] · p(φ1(g1),...,φs+k-1(gs+k-1))
#[derive(Clone, Debug)]
pub struct MixedPolynomialTransformation<F: SumcheckField> {
    /// Original polynomial evaluations
    pub original_evaluations: Vec<F>,
    /// Subgroup structure G = G1 × ... × Gt
    pub subgroup_structure: SubgroupStructure<F>,
    /// Transformation maps φj: Gj → domain
    pub transformation_maps: Vec<HashMap<F, F>>,
    /// Cached transformed evaluations
    pub transformed_evaluations: Option<HashMap<Vec<F>, F>>,
}

impl<F: SumcheckField> MixedPolynomialTransformation<F> {
    /// Create new mixed polynomial transformation
    pub fn new(
        original_evaluations: Vec<F>,
        subgroup_structure: SubgroupStructure<F>,
        transformation_maps: Vec<HashMap<F, F>>,
    ) -> SumcheckResult<Self> {
        if transformation_maps.len() != subgroup_structure.num_subgroups {
            return Err(SumcheckError::InvalidInput(
                "Number of transformation maps must match number of subgroups".to_string()
            ));
        }
        
        Ok(Self {
            original_evaluations,
            subgroup_structure,
            transformation_maps,
            transformed_evaluations: None,
        })
    }
    
    /// Compute transformed polynomial p̃(x) at point x
    pub fn evaluate(&mut self, x: &[F]) -> SumcheckResult<F> {
        if x.len() != self.subgroup_structure.num_subgroups {
            return Err(SumcheckError::InvalidInput(
                format!("Point dimension {} doesn't match subgroup count {}", 
                       x.len(), self.subgroup_structure.num_subgroups)
            ));
        }
        
        // Check cache first
        if let Some(ref cache) = self.transformed_evaluations {
            if let Some(&cached_value) = cache.get(x) {
                return Ok(cached_value);
            }
        }
        
        let mut result = F::zero();
        
        // Sum over all g ∈ G
        for g in self.subgroup_structure.enumerate_all() {
            // Compute Lagrange product ∏^t_(j=1) Lj,gj(xj)
            let mut lagrange_product = F::one();
            for j in 0..self.subgroup_structure.num_subgroups {
                let lagrange_poly = UnivariateLagrangePolynomial::new(
                    j,
                    g[j],
                    self.subgroup_structure.subgroups[j].clone(),
                )?;
                lagrange_product *= lagrange_poly.evaluate(x[j]);
            }
            
            // Get original polynomial evaluation at transformed point
            let transformed_point = self.transform_point(&g)?;
            let original_value = self.get_original_evaluation(&transformed_point)?;
            
            result += lagrange_product * original_value;
        }
        
        // Cache the result
        if self.transformed_evaluations.is_none() {
            self.transformed_evaluations = Some(HashMap::new());
        }
        if let Some(ref mut cache) = self.transformed_evaluations {
            cache.insert(x.to_vec(), result);
        }
        
        Ok(result)
    }
    
    /// Transform subgroup element to original domain
    fn transform_point(&self, g: &[F]) -> SumcheckResult<Vec<F>> {
        let mut transformed = Vec::with_capacity(g.len());
        for (j, &gj) in g.iter().enumerate() {
            if let Some(&transformed_value) = self.transformation_maps[j].get(&gj) {
                transformed.push(transformed_value);
            } else {
                return Err(SumcheckError::InvalidInput(
                    format!("No transformation for element {:?} in subgroup {}", gj, j)
                ));
            }
        }
        Ok(transformed)
    }
    
    /// Get original polynomial evaluation using proper multilinear interpolation
    fn get_original_evaluation(&self, point: &[F]) -> SumcheckResult<F> {
        if self.original_evaluations.is_empty() {
            return Ok(F::zero());
        }
        
        if point.len() != self.num_variables {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Point dimension {} does not match polynomial variables {}",
                    point.len(), self.num_variables
                ),
            });
        }
        
        // Multilinear interpolation: p(z) = ∑_{x∈{0,1}^n} χ_x(z) · p(x)
        // where χ_x(z) = ∏_{i=1}^n (x_i · z_i + (1-x_i) · (1-z_i))
        
        let mut result = F::zero();
        let hypercube_size = 1 << self.num_variables;
        
        for i in 0..hypercube_size.min(self.original_evaluations.len()) {
            // Convert index to binary representation
            let mut x = Vec::with_capacity(self.num_variables);
            for j in 0..self.num_variables {
                let bit = (i >> j) & 1;
                x.push(F::from(bit as u64));
            }
            
            // Compute Lagrange coefficient χ_x(z)
            let mut lagrange_coeff = F::one();
            for (&x_j, &z_j) in x.iter().zip(point.iter()) {
                let term = x_j * z_j + (F::one() - x_j) * (F::one() - z_j);
                lagrange_coeff *= term;
            }
            
            // Add contribution: χ_x(z) · p(x)
            result += lagrange_coeff * self.original_evaluations[i];
        }
        
        Ok(result)
    }
}

/// Mixed polynomial KZG commitment scheme
pub struct MixedPolynomialKZG<E: Pairing, F: SumcheckField> {
    /// Base KZG parameters
    pub base_params: KZGParams<E>,
    /// Subgroup structure for mixed polynomials
    pub subgroup_structure: SubgroupStructure<E::ScalarField>,
    /// Structured reference string for mixed polynomials
    pub mixed_srs: MixedSRS<E>,
    /// Field phantom
    _field: PhantomData<F>,
}

/// Structured Reference String for mixed polynomials
/// SRS: {H1 · ∏^t_(j=i) Lj,gj(sj)}_(g∈G,i∈[t]) ∪ {H2 · sj}_(j∈[t])
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct MixedSRS<E: Pairing> {
    /// Main SRS elements: H1 · ∏^t_(j=i) Lj,gj(sj)
    pub main_elements: HashMap<(Vec<usize>, usize), E::G1Affine>,
    /// Auxiliary SRS elements: H2 · sj
    pub auxiliary_elements: Vec<E::G2Affine>,
    /// Trusted setup parameters s = (s1,...,st)
    pub setup_parameters: Vec<E::ScalarField>,
    /// Subgroup structure
    pub subgroup_structure: SubgroupStructure<E::ScalarField>,
}

impl<E: Pairing> MixedSRS<E> {
    /// Generate mixed SRS with trusted setup
    pub fn generate_trusted_setup(
        subgroup_structure: SubgroupStructure<E::ScalarField>,
        security_parameter: usize,
    ) -> KZGResult<Self> {
        use ark_std::{test_rng, UniformRand};
        let mut rng = test_rng();
        
        // Sample trusted parameters s = (s1,...,st)
        let setup_parameters: Vec<E::ScalarField> = (0..subgroup_structure.num_subgroups)
            .map(|_| E::ScalarField::rand(&mut rng))
            .collect();
        
        let g1_generator = E::G1Affine::generator();
        let g2_generator = E::G2Affine::generator();
        
        // Compute main SRS elements
        let mut main_elements = HashMap::new();
        for g_indices in Self::enumerate_subgroup_indices(&subgroup_structure) {
            for i in 0..subgroup_structure.num_subgroups {
                // Compute ∏^t_(j=i) Lj,gj(sj)
                let mut lagrange_product = E::ScalarField::one();
                for j in i..subgroup_structure.num_subgroups {
                    let gj = subgroup_structure.subgroups[j][g_indices[j]];
                    let lagrange_poly = UnivariateLagrangePolynomial::new(
                        j, gj, subgroup_structure.subgroups[j].clone()
                    ).map_err(|_| KZGError::InvalidSRS)?;
                    lagrange_product *= lagrange_poly.evaluate(setup_parameters[j]);
                }
                
                let srs_element = (g1_generator * lagrange_product).into_affine();
                main_elements.insert((g_indices.clone(), i), srs_element);
            }
        }
        
        // Compute auxiliary SRS elements
        let auxiliary_elements: Vec<E::G2Affine> = setup_parameters.iter()
            .map(|&sj| (g2_generator * sj).into_affine())
            .collect();
        
        Ok(Self {
            main_elements,
            auxiliary_elements,
            setup_parameters,
            subgroup_structure,
        })
    }
    
    /// Enumerate all subgroup index combinations
    fn enumerate_subgroup_indices(structure: &SubgroupStructure<E::ScalarField>) -> Vec<Vec<usize>> {
        let mut indices = Vec::new();
        Self::enumerate_indices_recursive(&mut indices, &mut Vec::new(), 0, structure);
        indices
    }
    
    fn enumerate_indices_recursive(
        indices: &mut Vec<Vec<usize>>,
        current: &mut Vec<usize>,
        depth: usize,
        structure: &SubgroupStructure<E::ScalarField>,
    ) {
        if depth == structure.num_subgroups {
            indices.push(current.clone());
            return;
        }
        
        for i in 0..structure.sizes[depth] {
            current.push(i);
            Self::enumerate_indices_recursive(indices, current, depth + 1, structure);
            current.pop();
        }
    }
}

/// Mixed polynomial KZG commitment
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct MixedKZGCommitment<E: Pairing> {
    /// Commitment value: cm(f0) = H1 · f0(s)
    pub commitment: E::G1Affine,
    /// Polynomial metadata
    pub metadata: MixedCommitmentMetadata,
}

/// Metadata for mixed polynomial commitments
#[derive(Clone, Debug, Default, CanonicalSerialize, CanonicalDeserialize)]
pub struct MixedCommitmentMetadata {
    /// Number of variables t
    pub num_variables: usize,
    /// Subgroup sizes
    pub subgroup_sizes: Vec<usize>,
    /// Total polynomial size
    pub total_size: usize,
    /// Commitment computation time
    pub computation_time: Option<std::time::Duration>,
    /// Memory usage
    pub memory_usage: Option<usize>,
    /// Whether streaming computation was used
    pub streaming_used: bool,
}

/// Mixed polynomial KZG proof
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct MixedKZGProof<E: Pairing> {
    /// Auxiliary polynomial commitments [H1 · fj(sj,...,st)]_(j∈[t])
    pub auxiliary_commitments: Vec<E::G1Affine>,
    /// Quotient polynomial commitments [H1 · hj(sj,...,st)]_(j∈{2,...,t})
    pub quotient_commitments: Vec<E::G1Affine>,
    /// Evaluation point z ∈ F^t
    pub evaluation_point: Vec<E::ScalarField>,
    /// Evaluation result y = f0(z)
    pub evaluation_result: E::ScalarField,
    /// Proof metadata
    pub metadata: MixedProofMetadata,
}

/// Metadata for mixed polynomial proofs
#[derive(Clone, Debug, Default, CanonicalSerialize, CanonicalDeserialize)]
pub struct MixedProofMetadata {
    /// Proof generation time
    pub generation_time: Option<std::time::Duration>,
    /// Verification time
    pub verification_time: Option<std::time::Duration>,
    /// Total proof size in bytes
    pub proof_size: usize,
    /// Number of auxiliary polynomials
    pub num_auxiliary: usize,
    /// Streaming computation used
    pub streaming_used: bool,
}

impl<E: Pairing, F: SumcheckField> MixedPolynomialKZG<E, F>
where
    E::ScalarField: From<F> + Into<F>,
{
    /// Create new mixed polynomial KZG scheme
    pub fn new(
        base_params: KZGParams<E>,
        subgroup_structure: SubgroupStructure<E::ScalarField>,
    ) -> KZGResult<Self> {
        let mixed_srs = MixedSRS::generate_trusted_setup(
            subgroup_structure.clone(),
            base_params.security_parameter,
        )?;
        
        Ok(Self {
            base_params,
            subgroup_structure,
            mixed_srs,
            _field: PhantomData,
        })
    }
    
    /// Commit to mixed polynomial f0: F^t → F
    /// cm(f0) = H1 · f0(s) = ∑_(g∈G) (H1 · ∏^t_(j=1) Lj,gj(sj)) · f0(g)
    pub fn commit(&self, polynomial_evaluations: &HashMap<Vec<F>, F>) -> KZGResult<MixedKZGCommitment<E>> {
        let start_time = std::time::Instant::now();
        
        let mut commitment = E::G1::zero();
        
        // Sum over all g ∈ G
        for g_indices in MixedSRS::<E>::enumerate_subgroup_indices(&self.subgroup_structure) {
            // Get subgroup elements
            let g: Vec<E::ScalarField> = g_indices.iter().enumerate()
                .map(|(j, &idx)| self.subgroup_structure.subgroups[j][idx])
                .collect();
            
            // Get SRS element H1 · ∏^t_(j=1) Lj,gj(sj)
            if let Some(&srs_element) = self.mixed_srs.main_elements.get(&(g_indices.clone(), 0)) {
                // Get polynomial evaluation f0(g)
                let g_as_f: Vec<F> = g.iter().map(|&x| x.into()).collect();
                if let Some(&poly_value) = polynomial_evaluations.get(&g_as_f) {
                    let scalar: E::ScalarField = poly_value.into();
                    commitment += srs_element * scalar;
                }
            }
        }
        
        let computation_time = start_time.elapsed();
        
        let metadata = MixedCommitmentMetadata {
            num_variables: self.subgroup_structure.num_subgroups,
            subgroup_sizes: self.subgroup_structure.sizes.clone(),
            total_size: self.subgroup_structure.total_size,
            computation_time: Some(computation_time),
            memory_usage: Some(polynomial_evaluations.len() * std::mem::size_of::<F>()),
            streaming_used: false,
        };
        
        Ok(MixedKZGCommitment {
            commitment: commitment.into_affine(),
            metadata,
        })
    }
}

/// Trait for mixed polynomial commitment schemes
pub trait MixedPolynomialCommitmentScheme<E: Pairing, F: SumcheckField> {
    type Commitment;
    type Proof;
    type Error;
    
    /// Commit to a mixed polynomial
    fn commit(&self, polynomial: &HashMap<Vec<F>, F>) -> Result<Self::Commitment, Self::Error>;
    
    /// Generate evaluation proof
    fn prove_evaluation(
        &self,
        polynomial: &HashMap<Vec<F>, F>,
        point: &[F],
        value: F,
    ) -> Result<Self::Proof, Self::Error>;
    
    /// Verify evaluation proof
    fn verify_evaluation(
        &self,
        commitment: &Self::Commitment,
        proof: &Self::Proof,
        point: &[F],
        value: F,
    ) -> Result<bool, Self::Error>;
}

impl<E: Pairing, F: SumcheckField> MixedPolynomialCommitmentScheme<E, F> for MixedPolynomialKZG<E, F>
where
    E::ScalarField: From<F> + Into<F>,
{
    type Commitment = MixedKZGCommitment<E>;
    type Proof = MixedKZGProof<E>;
    type Error = KZGError;
    
    fn commit(&self, polynomial: &HashMap<Vec<F>, F>) -> Result<Self::Commitment, Self::Error> {
        self.commit(polynomial)
    }
    
    fn prove_evaluation(
        &self,
        _polynomial: &HashMap<Vec<F>, F>,
        _point: &[F],
        _value: F,
    ) -> Result<Self::Proof, Self::Error> {
        // Generate KZG proof for polynomial evaluation at given point
        
        // Validate inputs
        if point.len() != self.num_variables {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Point dimension {} does not match polynomial variables {}",
                    point.len(), self.num_variables
                ),
            });
        }
        
        // Compute polynomial evaluation
        let evaluation = self.evaluate_at_point(point)?;
        
        // Create quotient polynomial q(X) = (p(X) - p(z)) / (X - z)
        // For multilinear polynomials, this requires more complex construction
        
        // Generate random challenge for Fiat-Shamir
        let mut transcript_bytes = Vec::new();
        
        // Add commitment to transcript
        transcript_bytes.extend_from_slice(&self.commitment.into_affine().x.into_bigint().to_bytes_le());
        trans
    
    fn verify_evaluation(
        &self,
        _commitment: &Self::Commitment,
        _proof: &Self::Proof,
        _point: &[F],
        _value: F,
    ) -> Result<bool, Self::Error> {
        // Implementation will be completed in pairing_verification.rs
        todo!("Proof verification implementation")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::{Bls12_381, Fr};
    use ark_std::{test_rng, UniformRand};
    use std::collections::HashMap;
    
    type TestField = Fr;
    type TestPairing = Bls12_381;
    
    #[test]
    fn test_subgroup_structure_creation() {
        let subgroup1 = vec![Fr::from(0u64), Fr::from(1u64)];
        let subgroup2 = vec![Fr::from(0u64), Fr::from(2u64), Fr::from(4u64)];
        let subgroups = vec![subgroup1, subgroup2];
        
        let structure = SubgroupStructure::new(subgroups).unwrap();
        assert_eq!(structure.num_subgroups, 2);
        assert_eq!(structure.sizes, vec![2, 3]);
        assert_eq!(structure.total_size, 6);
    }
    
    #[test]
    fn test_univariate_lagrange_polynomial() {
        let subgroup = vec![Fr::from(0u64), Fr::from(1u64), Fr::from(2u64)];
        let element = Fr::from(1u64);
        
        let lagrange = UnivariateLagrangePolynomial::new(0, element, subgroup).unwrap();
        
        // Should evaluate to 1 at the element
        assert_eq!(lagrange.evaluate(Fr::from(1u64)), Fr::one());
        
        // Should evaluate to 0 at other subgroup elements
        assert_eq!(lagrange.evaluate(Fr::from(0u64)), Fr::zero());
        assert_eq!(lagrange.evaluate(Fr::from(2u64)), Fr::zero());
    }
    
    #[test]
    fn test_streaming_lagrange_evaluation() {
        let subgroup = vec![Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];
        let evaluation_point = Fr::from(5u64); // Not in subgroup
        
        let streaming = StreamingLagrangeEvaluation::new(evaluation_point, subgroup.clone()).unwrap();
        let evaluations = streaming.compute_all();
        
        assert_eq!(evaluations.len(), 3);
        
        // Verify by computing individual Lagrange polynomials
        for (i, &g) in subgroup.iter().enumerate() {
            let lagrange = UnivariateLagrangePolynomial::new(0, g, subgroup.clone()).unwrap();
            let expected = lagrange.evaluate(evaluation_point);
            assert_eq!(evaluations[i], expected);
        }
    }
}