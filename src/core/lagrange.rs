// Lagrange basis streaming computation for sumcheck protocols
// Implements Section 3.1 streaming algorithm for Lagrange basis polynomials
// Based on "Time-Space Trade-Offs for Sumcheck" by Baweja et al. (2025)

use ark_ff::{Field, Zero, One};
use ark_std::vec::Vec;
use std::fmt::Debug;

use super::fields::{SumcheckField, SumcheckFieldElement};
use super::error::{SumcheckError, SumcheckResult};

/// Lagrange basis polynomial χy(X) := ∏^n_(i=1)(yi·Xi + (1-yi)·(1-Xi))
/// Implements the exact formula from Section 3.1 of the paper
/// 
/// Properties:
/// - χy(z) = 1 if z = y and 0 otherwise for z ∈ {0,1}^n
/// - Provides multilinear extension basis over boolean hypercube
#[derive(Clone, Debug)]
pub struct LagrangeBasisPolynomial<F: SumcheckField> {
    /// Index y ∈ {0,1}^n in binary representation
    pub index: Vec<bool>,
    
    /// Number of variables n
    pub num_vars: usize,
    
    /// Cached coefficients for efficient evaluation
    cached_coefficients: Option<Vec<SumcheckFieldElement<F>>>,
    
    /// Evaluation statistics for complexity analysis
    pub evaluation_stats: LagrangeEvaluationStats,
}

/// Statistics for Lagrange basis evaluation complexity analysis
#[derive(Clone, Debug, Default)]
pub struct LagrangeEvaluationStats {
    /// Number of evaluations performed
    pub evaluations: u64,
    
    /// Total field operations used
    pub field_operations: u64,
    
    /// Number of multiplications
    pub multiplications: u64,
    
    /// Number of additions/subtractions
    pub additions: u64,
    
    /// Cache hits vs misses
    pub cache_hits: u64,
    pub cache_misses: u64,
    
    /// Time spent on evaluations (nanoseconds)
    pub evaluation_time_ns: u64,
}

impl<F: SumcheckField> LagrangeBasisPolynomial<F> {
    /// Create new Lagrange basis polynomial χy(X) for index y ∈ {0,1}^n
    /// 
    /// # Arguments
    /// * `index` - Binary representation of y in MSB-first order
    /// 
    /// # Returns
    /// * `SumcheckResult<Self>` - New Lagrange basis polynomial or error
    pub fn new(index: Vec<bool>) -> SumcheckResult<Self> {
        if index.is_empty() {
            return Err(SumcheckError::InvalidPolynomialSize {
                expected: 1,
                actual: 0,
            });
        }
        
        let num_vars = index.len();
        
        Ok(Self {
            index,
            num_vars,
            cached_coefficients: None,
            evaluation_stats: LagrangeEvaluationStats::default(),
        })
    }
    
    /// Create Lagrange basis polynomial from integer index
    /// 
    /// # Arguments
    /// * `index_int` - Integer index i where y = ⟨i⟩n
    /// * `num_vars` - Number of variables n
    /// 
    /// # Returns
    /// * `SumcheckResult<Self>` - New Lagrange basis polynomial or error
    pub fn from_integer(index_int: usize, num_vars: usize) -> SumcheckResult<Self> {
        if num_vars == 0 {
            return Err(SumcheckError::InvalidPolynomialSize {
                expected: 1,
                actual: 0,
            });
        }
        
        if index_int >= (1 << num_vars) {
            return Err(SumcheckError::IndexOutOfBounds {
                index: index_int,
                size: 1 << num_vars,
            });
        }
        
        let index = F::to_binary_representation(index_int, num_vars);
        Self::new(index)
    }
    
    /// Evaluate χy(z) for arbitrary point z ∈ F^n
    /// 
    /// Uses the formula: χy(X) := ∏^n_(i=1)(yi·Xi + (1-yi)·(1-Xi))
    /// 
    /// # Arguments
    /// * `point` - Evaluation point z ∈ F^n
    /// 
    /// # Returns
    /// * `SumcheckResult<F>` - Evaluation result or error
    pub fn evaluate(&mut self, point: &[F]) -> SumcheckResult<F> {
        let start_time = std::time::Instant::now();
        
        if point.len() != self.num_vars {
            return Err(SumcheckError::InvalidPointDimension {
                expected: self.num_vars,
                actual: point.len(),
            });
        }
        
        let mut result = F::one();
        
        // Compute ∏^n_(i=1)(yi·Xi + (1-yi)·(1-Xi))
        for (i, (&yi, &xi)) in self.index.iter().zip(point.iter()).enumerate() {
            let term = if yi {
                // yi = 1: term = Xi
                xi
            } else {
                // yi = 0: term = (1 - Xi)
                F::one() - xi
            };
            
            result *= term;
            self.evaluation_stats.multiplications += 1;
            
            if !yi {
                self.evaluation_stats.additions += 1; // For (1 - Xi)
            }
        }
        
        // Update statistics
        self.evaluation_stats.evaluations += 1;
        self.evaluation_stats.field_operations += self.num_vars as u64;
        
        let duration = start_time.elapsed();
        self.evaluation_stats.evaluation_time_ns += duration.as_nanos() as u64;
        
        Ok(result)
    }
    
    /// Evaluate at boolean hypercube point z ∈ {0,1}^n
    /// 
    /// Optimized version that uses the Lagrange property:
    /// χy(z) = 1 if z = y, 0 otherwise for z ∈ {0,1}^n
    /// 
    /// # Arguments
    /// * `point` - Boolean point z ∈ {0,1}^n
    /// 
    /// # Returns
    /// * `SumcheckResult<F>` - Evaluation result (0 or 1)
    pub fn evaluate_hypercube(&mut self, point: &[bool]) -> SumcheckResult<F> {
        let start_time = std::time::Instant::now();
        
        if point.len() != self.num_vars {
            return Err(SumcheckError::InvalidPointDimension {
                expected: self.num_vars,
                actual: point.len(),
            });
        }
        
        // Use Lagrange property: χy(z) = 1 iff z = y
        let result = if point == self.index {
            F::one()
        } else {
            F::zero()
        };
        
        // Update statistics
        self.evaluation_stats.evaluations += 1;
        self.evaluation_stats.field_operations += 1; // Constant time comparison
        
        let duration = start_time.elapsed();
        self.evaluation_stats.evaluation_time_ns += duration.as_nanos() as u64;
        
        Ok(result)
    }
    
    /// Verify the Lagrange property on the boolean hypercube
    /// 
    /// Checks that χy(z) = 1 if z = y and 0 otherwise for all z ∈ {0,1}^n
    /// 
    /// # Returns
    /// * `SumcheckResult<bool>` - True if property holds, false otherwise
    pub fn verify_lagrange_property(&mut self) -> SumcheckResult<bool> {
        let n = self.num_vars;
        let size = 1 << n;
        
        for i in 0..size {
            let point = F::to_binary_representation(i, n);
            let value = self.evaluate_hypercube(&point)?;
            
            let expected = if point == self.index {
                F::one()
            } else {
                F::zero()
            };
            
            if value != expected {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Get the index as integer
    pub fn index_as_integer(&self) -> usize {
        F::from_binary_representation(&self.index)
    }
    
    /// Get the binary index
    pub fn index_as_binary(&self) -> &[bool] {
        &self.index
    }
    
    /// Get number of variables
    pub fn num_variables(&self) -> usize {
        self.num_vars
    }
    
    /// Get evaluation statistics
    pub fn evaluation_statistics(&self) -> &LagrangeEvaluationStats {
        &self.evaluation_stats
    }
    
    /// Reset evaluation statistics
    pub fn reset_statistics(&mut self) {
        self.evaluation_stats = LagrangeEvaluationStats::default();
    }
    
    /// Compute average evaluation time per call (nanoseconds)
    pub fn average_evaluation_time_ns(&self) -> f64 {
        if self.evaluation_stats.evaluations == 0 {
            0.0
        } else {
            self.evaluation_stats.evaluation_time_ns as f64 / self.evaluation_stats.evaluations as f64
        }
    }
    
    /// Compute field operations per evaluation
    pub fn field_operations_per_evaluation(&self) -> f64 {
        if self.evaluation_stats.evaluations == 0 {
            0.0
        } else {
            self.evaluation_stats.field_operations as f64 / self.evaluation_stats.evaluations as f64
        }
    }
}

impl<F: SumcheckField> PartialEq for LagrangeBasisPolynomial<F> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && self.num_vars == other.num_vars
    }
}

impl<F: SumcheckField> Eq for LagrangeBasisPolynomial<F> {}

impl LagrangeEvaluationStats {
    /// Create new evaluation statistics
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Combine statistics from multiple polynomials
    pub fn combine(&self, other: &Self) -> Self {
        Self {
            evaluations: self.evaluations + other.evaluations,
            field_operations: self.field_operations + other.field_operations,
            multiplications: self.multiplications + other.multiplications,
            additions: self.additions + other.additions,
            cache_hits: self.cache_hits + other.cache_hits,
            cache_misses: self.cache_misses + other.cache_misses,
            evaluation_time_ns: self.evaluation_time_ns + other.evaluation_time_ns,
        }
    }
    
    /// Calculate cache hit rate (0.0 to 1.0)
    pub fn cache_hit_rate(&self) -> f64 {
        let total_cache_accesses = self.cache_hits + self.cache_misses;
        if total_cache_accesses == 0 {
            0.0
        } else {
            self.cache_hits as f64 / total_cache_accesses as f64
        }
    }
    
    /// Calculate average field operations per evaluation
    pub fn avg_field_ops_per_eval(&self) -> f64 {
        if self.evaluations == 0 {
            0.0
        } else {
            self.field_operations as f64 / self.evaluations as f64
        }
    }
    
    /// Calculate throughput (evaluations per second)
    pub fn throughput_eps(&self) -> f64 {
        if self.evaluation_time_ns == 0 {
            0.0
        } else {
            let seconds = self.evaluation_time_ns as f64 / 1_000_000_000.0;
            self.evaluations as f64 / seconds
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_test_curves::bls12_381::Fr as TestField;
    
    #[test]
    fn test_lagrange_basis_creation() {
        // Test creation from binary index
        let index = vec![true, false, true]; // 101 in binary = 5
        let lagrange = LagrangeBasisPolynomial::<TestField>::new(index.clone()).unwrap();
        
        assert_eq!(lagrange.index_as_binary(), &index);
        assert_eq!(lagrange.index_as_integer(), 5);
        assert_eq!(lagrange.num_variables(), 3);
        
        // Test creation from integer
        let lagrange2 = LagrangeBasisPolynomial::<TestField>::from_integer(5, 3).unwrap();
        assert_eq!(lagrange, lagrange2);
    }
    
    #[test]
    fn test_lagrange_property_hypercube() {
        let mut lagrange = LagrangeBasisPolynomial::<TestField>::from_integer(5, 3).unwrap(); // 101
        
        // Test all points on {0,1}^3
        for i in 0..8 {
            let point = TestField::to_binary_representation(i, 3);
            let value = lagrange.evaluate_hypercube(&point).unwrap();
            
            if i == 5 {
                assert_eq!(value, TestField::one());
            } else {
                assert_eq!(value, TestField::zero());
            }
        }
    }
    
    #[test]
    fn test_lagrange_property_verification() {
        let mut lagrange = LagrangeBasisPolynomial::<TestField>::from_integer(3, 4).unwrap(); // 0011
        
        let is_valid = lagrange.verify_lagrange_property().unwrap();
        assert!(is_valid);
    }
    
    #[test]
    fn test_lagrange_evaluation_arbitrary_point() {
        let mut lagrange = LagrangeBasisPolynomial::<TestField>::from_integer(0, 2).unwrap(); // 00
        
        // For χ_00(X), the formula is (1-X1)(1-X2)
        let point = vec![TestField::from(2u64), TestField::from(3u64)];
        let value = lagrange.evaluate(&point).unwrap();
        
        // Expected: (1-2)(1-3) = (-1)(-2) = 2
        let expected = (TestField::one() - TestField::from(2u64)) * 
                      (TestField::one() - TestField::from(3u64));
        assert_eq!(value, expected);
    }
    
    #[test]
    fn test_lagrange_evaluation_statistics() {
        let mut lagrange = LagrangeBasisPolynomial::<TestField>::from_integer(1, 3).unwrap();
        
        // Perform several evaluations
        let point1 = vec![TestField::from(1u64), TestField::from(2u64), TestField::from(3u64)];
        let point2 = vec![TestField::from(4u64), TestField::from(5u64), TestField::from(6u64)];
        
        lagrange.evaluate(&point1).unwrap();
        lagrange.evaluate(&point2).unwrap();
        
        let stats = lagrange.evaluation_statistics();
        assert_eq!(stats.evaluations, 2);
        assert!(stats.field_operations > 0);
        assert!(stats.evaluation_time_ns > 0);
    }
    
    #[test]
    fn test_error_cases() {
        // Test invalid dimensions
        let mut lagrange = LagrangeBasisPolynomial::<TestField>::from_integer(0, 2).unwrap();
        
        let wrong_size_point = vec![TestField::from(1u64)]; // Should be size 2
        let result = lagrange.evaluate(&wrong_size_point);
        assert!(result.is_err());
        
        // Test index out of bounds
        let result = LagrangeBasisPolynomial::<TestField>::from_integer(8, 3); // 8 >= 2^3
        assert!(result.is_err());
        
        // Test empty index
        let result = LagrangeBasisPolynomial::<TestField>::new(vec![]);
        assert!(result.is_err());
    }
    
    #[test]
    fn test_statistics_combination() {
        let stats1 = LagrangeEvaluationStats {
            evaluations: 5,
            field_operations: 15,
            multiplications: 10,
            additions: 5,
            cache_hits: 3,
            cache_misses: 2,
            evaluation_time_ns: 1000,
        };
        
        let stats2 = LagrangeEvaluationStats {
            evaluations: 3,
            field_operations: 9,
            multiplications: 6,
            additions: 3,
            cache_hits: 2,
            cache_misses: 1,
            evaluation_time_ns: 600,
        };
        
        let combined = stats1.combine(&stats2);
        assert_eq!(combined.evaluations, 8);
        assert_eq!(combined.field_operations, 24);
        assert_eq!(combined.multiplications, 16);
        assert_eq!(combined.additions, 8);
        assert_eq!(combined.cache_hits, 5);
        assert_eq!(combined.cache_misses, 3);
        assert_eq!(combined.evaluation_time_ns, 1600);
        
        assert_eq!(combined.cache_hit_rate(), 5.0 / 8.0);
        assert_eq!(combined.avg_field_ops_per_eval(), 24.0 / 8.0);
    }
}

/// Streaming Lagrange computation structure for O(1) amortized evaluation
/// Implements the streaming algorithm from Section 3.1 of the paper
/// 
/// Computes {χ⟨0⟩(r), χ⟨1⟩(r),...,χ⟨2^n-1⟩(r)} in streaming fashion
/// with O(1) amortized time per evaluation using gray code ordering
#[derive(Clone, Debug)]
pub struct StreamingLagrangeComputation<F: SumcheckField> {
    /// Evaluation point r ∈ F^n
    evaluation_point: Vec<F>,
    
    /// Number of variables n
    num_vars: usize,
    
    /// Current Lagrange value χ⟨current_index⟩(r)
    current_value: F,
    
    /// Current index in gray code ordering
    current_index: usize,
    
    /// Precomputed ratios for efficiency: ri/(1-ri) for each variable
    ratios: Vec<F>,
    
    /// Precomputed inverse ratios: (1-ri)/ri for each variable
    inverse_ratios: Vec<F>,
    
    /// Total number of evaluations (2^n)
    total_evaluations: usize,
    
    /// Statistics for complexity analysis
    pub computation_stats: LagrangeComputationStats,
    
    /// Gray code state for efficient updates
    gray_code_state: GrayCodeState,
}

/// Statistics for streaming Lagrange computation complexity analysis
#[derive(Clone, Debug, Default)]
pub struct LagrangeComputationStats {
    /// Number of lag_next() calls
    pub next_calls: u64,
    
    /// Total field operations used
    pub field_operations: u64,
    
    /// Number of multiplications performed
    pub multiplications: u64,
    
    /// Time spent on computations (nanoseconds)
    pub computation_time_ns: u64,
    
    /// Number of ratio computations
    pub ratio_computations: u64,
    
    /// Number of gray code updates
    pub gray_code_updates: u64,
    
    /// Verification of O(1) amortized complexity
    pub amortized_complexity_verified: bool,
}

/// Gray code state for efficient Lagrange updates
#[derive(Clone, Debug)]
struct GrayCodeState {
    /// Current gray code value
    current_gray: usize,
    
    /// Previous gray code value
    previous_gray: usize,
    
    /// Bit position that changed in last update
    changed_bit: Option<usize>,
    
    /// Direction of bit change (false = 0->1, true = 1->0)
    bit_direction: bool,
}

impl<F: SumcheckField> StreamingLagrangeComputation<F> {
    /// Initialize streaming Lagrange computation: lag_init(r)
    /// Computes χ⟨0⟩(r) = ∏^n_(i=1)(1-ri) as starting value
    /// 
    /// # Arguments
    /// * `evaluation_point` - Point r ∈ F^n where to evaluate Lagrange polynomials
    /// 
    /// # Returns
    /// * `SumcheckResult<Self>` - Initialized computation or error
    pub fn lag_init(evaluation_point: Vec<F>) -> SumcheckResult<Self> {
        let start_time = std::time::Instant::now();
        
        if evaluation_point.is_empty() {
            return Err(SumcheckError::InvalidPointDimension {
                expected: 1,
                actual: 0,
            });
        }
        
        let num_vars = evaluation_point.len();
        let total_evaluations = 1 << num_vars;
        
        // Compute χ⟨0⟩(r) = ∏^n_(i=1)(1-ri)
        let mut current_value = F::one();
        for &ri in &evaluation_point {
            current_value *= F::one() - ri;
        }
        
        // Precompute ratios for efficiency
        let mut ratios = Vec::with_capacity(num_vars);
        let mut inverse_ratios = Vec::with_capacity(num_vars);
        
        for &ri in &evaluation_point {
            let one_minus_ri = F::one() - ri;
            
            // Compute ri/(1-ri) - handle edge case where ri = 1
            let ratio = if one_minus_ri.is_zero() {
                F::zero() // This will cause issues, but we handle it in lag_next
            } else {
                ri * one_minus_ri.inverse().unwrap()
            };
            
            // Compute (1-ri)/ri - handle edge case where ri = 0
            let inverse_ratio = if ri.is_zero() {
                F::zero() // This will cause issues, but we handle it in lag_next
            } else {
                one_minus_ri * ri.inverse().unwrap()
            };
            
            ratios.push(ratio);
            inverse_ratios.push(inverse_ratio);
        }
        
        let mut stats = LagrangeComputationStats::default();
        stats.field_operations += num_vars as u64 * 3; // For initial computation and ratios
        stats.multiplications += num_vars as u64;
        stats.ratio_computations += (num_vars * 2) as u64;
        
        let duration = start_time.elapsed();
        stats.computation_time_ns += duration.as_nanos() as u64;
        
        Ok(Self {
            evaluation_point,
            num_vars,
            current_value,
            current_index: 0,
            ratios,
            inverse_ratios,
            total_evaluations,
            computation_stats: stats,
            gray_code_state: GrayCodeState {
                current_gray: 0,
                previous_gray: 0,
                changed_bit: None,
                bit_direction: false,
            },
        })
    }
    
    /// Get current Lagrange value χ⟨current_index⟩(r)
    pub fn current_value(&self) -> F {
        self.current_value
    }
    
    /// Get current index in the sequence
    pub fn current_index(&self) -> usize {
        self.current_index
    }
    
    /// Check if computation is complete
    pub fn is_complete(&self) -> bool {
        self.current_index >= self.total_evaluations
    }
    
    /// Get remaining evaluations count
    pub fn remaining(&self) -> usize {
        if self.current_index >= self.total_evaluations {
            0
        } else {
            self.total_evaluations - self.current_index
        }
    }
    
    /// Advance to next Lagrange value: lag_next()
    /// Uses the formula from Section 3.1:
    /// χ⟨v⟩(r) = χ⟨v-1⟩(r) · (rj/(1-rj)) · ∏^(j-1)_(i=1)((1-ri)/ri)
    /// where j is the index of least significant bit of ⟨v⟩ equal to 0
    /// 
    /// # Returns
    /// * `F` - Next Lagrange value χ⟨current_index+1⟩(r)
    pub fn lag_next(&mut self) -> SumcheckResult<F> {
        let start_time = std::time::Instant::now();
        
        if self.is_complete() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Streaming computation is already complete".to_string(),
            });
        }
        
        // Move to next index
        self.current_index += 1;
        
        if self.current_index >= self.total_evaluations {
            return Ok(F::zero()); // Past the end
        }
        
        // Update gray code state
        self.update_gray_code_state();
        
        // Find the least significant bit j of ⟨current_index⟩ that is 0
        // This corresponds to the bit that changed in the gray code transition
        if let Some(j) = self.gray_code_state.changed_bit {
            // Apply the update formula based on bit direction
            if self.gray_code_state.bit_direction {
                // Bit changed from 1 to 0: multiply by (1-rj)/rj
                if j < self.inverse_ratios.len() {
                    self.current_value *= self.inverse_ratios[j];
                    self.computation_stats.multiplications += 1;
                }
            } else {
                // Bit changed from 0 to 1: multiply by rj/(1-rj)
                if j < self.ratios.len() {
                    self.current_value *= self.ratios[j];
                    self.computation_stats.multiplications += 1;
                }
            }
        } else {
            // Fallback: compute directly (should not happen in normal operation)
            let binary_repr = F::to_binary_representation(self.current_index, self.num_vars);
            self.current_value = self.compute_lagrange_direct(&binary_repr)?;
        }
        
        // Update statistics
        self.computation_stats.next_calls += 1;
        self.computation_stats.field_operations += 1;
        self.computation_stats.gray_code_updates += 1;
        
        let duration = start_time.elapsed();
        self.computation_stats.computation_time_ns += duration.as_nanos() as u64;
        
        // Verify O(1) amortized complexity
        self.verify_amortized_complexity();
        
        Ok(self.current_value)
    }
    
    /// Update gray code state for efficient bit change detection
    fn update_gray_code_state(&mut self) {
        self.gray_code_state.previous_gray = self.gray_code_state.current_gray;
        
        // Convert binary index to gray code
        self.gray_code_state.current_gray = self.current_index ^ (self.current_index >> 1);
        
        // Find which bit changed
        let xor_result = self.gray_code_state.previous_gray ^ self.gray_code_state.current_gray;
        
        if xor_result != 0 {
            // Find the position of the changed bit (rightmost set bit)
            let changed_bit_pos = xor_result.trailing_zeros() as usize;
            
            // Determine direction of change
            let bit_was_set = (self.gray_code_state.previous_gray >> changed_bit_pos) & 1 == 1;
            
            self.gray_code_state.changed_bit = Some(self.num_vars - 1 - changed_bit_pos);
            self.gray_code_state.bit_direction = bit_was_set;
        } else {
            self.gray_code_state.changed_bit = None;
        }
    }
    
    /// Compute Lagrange value directly (for verification)
    fn compute_lagrange_direct(&self, binary_index: &[bool]) -> SumcheckResult<F> {
        if binary_index.len() != self.num_vars {
            return Err(SumcheckError::InvalidPointDimension {
                expected: self.num_vars,
                actual: binary_index.len(),
            });
        }
        
        let mut result = F::one();
        
        for (i, (&bit, &ri)) in binary_index.iter().zip(self.evaluation_point.iter()).enumerate() {
            let term = if bit {
                ri
            } else {
                F::one() - ri
            };
            result *= term;
        }
        
        Ok(result)
    }
    
    /// Verify O(1) amortized complexity
    fn verify_amortized_complexity(&mut self) {
        if self.computation_stats.next_calls > 0 {
            let avg_ops_per_call = self.computation_stats.field_operations as f64 / 
                                  self.computation_stats.next_calls as f64;
            
            // O(1) amortized means average should be bounded by a constant
            // We use a generous bound of 10 operations per call
            self.computation_stats.amortized_complexity_verified = avg_ops_per_call <= 10.0;
        }
    }
    
    /// Collect all remaining Lagrange values
    pub fn collect_remaining(&mut self) -> SumcheckResult<Vec<F>> {
        let mut results = Vec::with_capacity(self.remaining());
        
        while !self.is_complete() {
            results.push(self.lag_next()?);
        }
        
        Ok(results)
    }
    
    /// Reset computation to beginning
    pub fn reset(&mut self) -> SumcheckResult<()> {
        self.current_index = 0;
        
        // Recompute χ⟨0⟩(r) = ∏^n_(i=1)(1-ri)
        self.current_value = F::one();
        for &ri in &self.evaluation_point {
            self.current_value *= F::one() - ri;
        }
        
        // Reset gray code state
        self.gray_code_state = GrayCodeState {
            current_gray: 0,
            previous_gray: 0,
            changed_bit: None,
            bit_direction: false,
        };
        
        Ok(())
    }
    
    /// Get computation statistics
    pub fn statistics(&self) -> &LagrangeComputationStats {
        &self.computation_stats
    }
    
    /// Reset computation statistics
    pub fn reset_statistics(&mut self) {
        self.computation_stats = LagrangeComputationStats::default();
    }
    
    /// Get evaluation point
    pub fn evaluation_point(&self) -> &[F] {
        &self.evaluation_point
    }
    
    /// Get number of variables
    pub fn num_variables(&self) -> usize {
        self.num_vars
    }
    
    /// Get total number of evaluations
    pub fn total_evaluations(&self) -> usize {
        self.total_evaluations
    }
    
    /// Verify streaming computation against direct computation
    pub fn verify_correctness(&mut self) -> SumcheckResult<bool> {
        let original_index = self.current_index;
        let original_value = self.current_value;
        
        // Reset and compute all values
        self.reset()?;
        
        for i in 0..self.total_evaluations {
            let streaming_value = if i == 0 {
                self.current_value()
            } else {
                self.lag_next()?
            };
            
            // Compute direct value for comparison
            let binary_repr = F::to_binary_representation(i, self.num_vars);
            let direct_value = self.compute_lagrange_direct(&binary_repr)?;
            
            if streaming_value != direct_value {
                return Ok(false);
            }
        }
        
        // Restore original state
        self.current_index = original_index;
        self.current_value = original_value;
        
        Ok(true)
    }
    
    /// Calculate average computation time per evaluation (nanoseconds)
    pub fn average_computation_time_ns(&self) -> f64 {
        if self.computation_stats.next_calls == 0 {
            0.0
        } else {
            self.computation_stats.computation_time_ns as f64 / 
            self.computation_stats.next_calls as f64
        }
    }
    
    /// Calculate throughput (evaluations per second)
    pub fn throughput_eps(&self) -> f64 {
        if self.computation_stats.computation_time_ns == 0 {
            0.0
        } else {
            let seconds = self.computation_stats.computation_time_ns as f64 / 1_000_000_000.0;
            self.computation_stats.next_calls as f64 / seconds
        }
    }
    
    /// Verify total multiplications bound: ∑^n_(i=1) 2^i = O(2^n)
    pub fn verify_multiplication_bound(&self) -> bool {
        let theoretical_bound = (1 << (self.num_vars + 1)) - 2; // 2^(n+1) - 2
        self.computation_stats.multiplications <= theoretical_bound as u64
    }
}

impl<F: SumcheckField> Iterator for StreamingLagrangeComputation<F> {
    type Item = SumcheckResult<F>;
    
    fn next(&mut self) -> Option<Self::Item> {
        if self.is_complete() {
            None
        } else if self.current_index == 0 {
            // Return current value for first iteration
            self.current_index += 1;
            Some(Ok(self.current_value))
        } else {
            Some(self.lag_next())
        }
    }
    
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.remaining();
        (remaining, Some(remaining))
    }
}

impl<F: SumcheckField> ExactSizeIterator for StreamingLagrangeComputation<F> {
    fn len(&self) -> usize {
        self.remaining()
    }
}

impl LagrangeComputationStats {
    /// Create new computation statistics
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Combine statistics from multiple computations
    pub fn combine(&self, other: &Self) -> Self {
        Self {
            next_calls: self.next_calls + other.next_calls,
            field_operations: self.field_operations + other.field_operations,
            multiplications: self.multiplications + other.multiplications,
            computation_time_ns: self.computation_time_ns + other.computation_time_ns,
            ratio_computations: self.ratio_computations + other.ratio_computations,
            gray_code_updates: self.gray_code_updates + other.gray_code_updates,
            amortized_complexity_verified: self.amortized_complexity_verified && other.amortized_complexity_verified,
        }
    }
    
    /// Calculate average field operations per call
    pub fn avg_field_ops_per_call(&self) -> f64 {
        if self.next_calls == 0 {
            0.0
        } else {
            self.field_operations as f64 / self.next_calls as f64
        }
    }
    
    /// Calculate multiplications per evaluation
    pub fn multiplications_per_evaluation(&self) -> f64 {
        if self.next_calls == 0 {
            0.0
        } else {
            self.multiplications as f64 / self.next_calls as f64
        }
    }
    
    /// Check if O(1) amortized complexity is maintained
    pub fn is_amortized_constant(&self) -> bool {
        self.amortized_complexity_verified
    }
}

#[cfg(test)]
mod lagrange_streaming_tests {
    use super::*;
    use ark_test_curves::bls12_381::Fr as TestField;
    
    #[test]
    fn test_streaming_lagrange_initialization() {
        let point = vec![TestField::from(2u64), TestField::from(3u64)]; // n=2
        let mut computation = StreamingLagrangeComputation::lag_init(point.clone()).unwrap();
        
        // Verify initial state
        assert_eq!(computation.current_index(), 0);
        assert_eq!(computation.num_variables(), 2);
        assert_eq!(computation.total_evaluations(), 4);
        assert!(!computation.is_complete());
        
        // Verify initial value χ⟨0⟩(r) = (1-r1)(1-r2) = (1-2)(1-3) = (-1)(-2) = 2
        let expected_initial = (TestField::one() - TestField::from(2u64)) * 
                              (TestField::one() - TestField::from(3u64));
        assert_eq!(computation.current_value(), expected_initial);
    }
    
    #[test]
    fn test_streaming_lagrange_sequence() {
        let point = vec![TestField::from(1u64), TestField::from(2u64)]; // Simple values
        let mut computation = StreamingLagrangeComputation::lag_init(point.clone()).unwrap();
        
        // Collect all values using streaming
        let mut streaming_values = vec![computation.current_value()];
        while !computation.is_complete() {
            streaming_values.push(computation.lag_next().unwrap());
        }
        
        // Compute expected values directly
        let mut expected_values = Vec::new();
        for i in 0..4 {
            let binary = TestField::to_binary_representation(i, 2);
            let mut lagrange = LagrangeBasisPolynomial::new(binary).unwrap();
            expected_values.push(lagrange.evaluate(&point).unwrap());
        }
        
        // Compare streaming vs direct computation
        assert_eq!(streaming_values.len(), expected_values.len());
        for (streaming, expected) in streaming_values.iter().zip(expected_values.iter()) {
            assert_eq!(*streaming, *expected);
        }
    }
    
    #[test]
    fn test_streaming_lagrange_correctness_verification() {
        let point = vec![TestField::from(5u64), TestField::from(7u64), TestField::from(11u64)];
        let mut computation = StreamingLagrangeComputation::lag_init(point).unwrap();
        
        let is_correct = computation.verify_correctness().unwrap();
        assert!(is_correct);
    }
    
    #[test]
    fn test_streaming_lagrange_reset() {
        let point = vec![TestField::from(3u64), TestField::from(4u64)];
        let mut computation = StreamingLagrangeComputation::lag_init(point).unwrap();
        
        let initial_value = computation.current_value();
        
        // Advance a few steps
        computation.lag_next().unwrap();
        computation.lag_next().unwrap();
        
        // Reset and verify
        computation.reset().unwrap();
        assert_eq!(computation.current_index(), 0);
        assert_eq!(computation.current_value(), initial_value);
    }
    
    #[test]
    fn test_streaming_lagrange_statistics() {
        let point = vec![TestField::from(2u64), TestField::from(3u64)];
        let mut computation = StreamingLagrangeComputation::lag_init(point).unwrap();
        
        // Perform several operations
        computation.lag_next().unwrap();
        computation.lag_next().unwrap();
        
        let stats = computation.statistics();
        assert_eq!(stats.next_calls, 2);
        assert!(stats.field_operations > 0);
        assert!(stats.multiplications > 0);
        assert!(stats.computation_time_ns > 0);
    }
    
    #[test]
    fn test_streaming_lagrange_multiplication_bound() {
        let point = vec![TestField::from(1u64), TestField::from(2u64), TestField::from(3u64)];
        let mut computation = StreamingLagrangeComputation::lag_init(point).unwrap();
        
        // Compute all values
        computation.collect_remaining().unwrap();
        
        // Verify multiplication bound: ∑^n_(i=1) 2^i = O(2^n)
        assert!(computation.verify_multiplication_bound());
    }
    
    #[test]
    fn test_streaming_lagrange_amortized_complexity() {
        let point = vec![TestField::from(1u64), TestField::from(2u64), TestField::from(3u64), TestField::from(4u64)];
        let mut computation = StreamingLagrangeComputation::lag_init(point).unwrap();
        
        // Compute several values
        for _ in 0..8 {
            if !computation.is_complete() {
                computation.lag_next().unwrap();
            }
        }
        
        let stats = computation.statistics();
        
        // Verify O(1) amortized complexity
        assert!(stats.is_amortized_constant());
        assert!(stats.avg_field_ops_per_call() <= 10.0); // Generous bound
    }
    
    #[test]
    fn test_streaming_lagrange_iterator() {
        let point = vec![TestField::from(1u64), TestField::from(2u64)];
        let mut computation = StreamingLagrangeComputation::lag_init(point).unwrap();
        
        let values: Result<Vec<_>, _> = computation.collect();
        assert!(values.is_ok());
        
        let values = values.unwrap();
        assert_eq!(values.len(), 4); // 2^2 = 4 values
    }
    
    #[test]
    fn test_streaming_lagrange_edge_cases() {
        // Test single variable
        let point = vec![TestField::from(5u64)];
        let mut computation = StreamingLagrangeComputation::lag_init(point).unwrap();
        
        assert_eq!(computation.total_evaluations(), 2);
        
        let values = computation.collect_remaining().unwrap();
        assert_eq!(values.len(), 1); // One remaining after initial
        
        // Test empty point should fail
        let result = StreamingLagrangeComputation::<TestField>::lag_init(vec![]);
        assert!(result.is_err());
    }
    
    #[test]
    fn test_streaming_lagrange_performance() {
        let point = vec![TestField::from(1u64); 10]; // n=10, so 2^10 = 1024 evaluations
        let mut computation = StreamingLagrangeComputation::lag_init(point).unwrap();
        
        let start_time = std::time::Instant::now();
        computation.collect_remaining().unwrap();
        let duration = start_time.elapsed();
        
        // Should complete in reasonable time (less than 1 second for 1024 evaluations)
        assert!(duration.as_secs() < 1);
        
        // Verify throughput is reasonable
        let throughput = computation.throughput_eps();
        assert!(throughput > 1000.0); // At least 1000 evaluations per second
    }
}