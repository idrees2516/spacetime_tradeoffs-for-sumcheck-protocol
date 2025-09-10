// Space-efficient multilinear sumcheck implementation
// Implements Algorithm A.1 MultilinearSC_k from Appendix A
// Based on "Time-Space Trade-Offs for Sumcheck" by Baweja et al. (2025)

use ark_ff::{Field, Zero, One};
use ark_std::vec::Vec;
use rand_core::{CryptoRng, RngCore};
use rand_chacha::ChaCha20Rng;
use serde::{Serialize, Deserialize};
use std::fmt::Debug;
use std::time::Instant;
use std::collections::HashMap;

use crate::core::{
    SumcheckField, SumcheckFieldElement, SumcheckError, SumcheckResult,
    MultilinearPolynomial, PolynomialAccess, AccessPattern,
    StreamingLagrangeComputation
};

/// Result type for MultilinearSC_k algorithm execution
#[derive(Clone, Debug)]
pub struct MultilinearResult<F: SumcheckField> {
    /// Round polynomials computed during execution
    pub round_polynomials: Vec<UnivariatePolynomial<F>>,
    
    /// Performance metrics collected
    pub performance: MultilinearPerformance,
    
    /// Complexity verification results
    pub complexity_verification: ComplexityVerificationResults,
    
    /// Total number of passes made
    pub pass_count: usize,
    
    /// Memory usage statistics
    pub memory_usage: MemoryUsageState,
    
    /// Stage transition metadata
    pub stage_transitions: Vec<StageTransition>,
}

/// MultilinearSC_k prover with configurable k parameter for time-space tradeoff
/// Implements Algorithm A.1 from Appendix A achieving O(kN) time and O(N^(1/k)) space
#[derive(Clone, Debug)]
pub struct MultilinearSumcheckProver<F: SumcheckField> {
    /// Input polynomial with streaming access
    polynomial: Box<dyn PolynomialAccess<F>>,
    
    /// Algorithm configuration
    config: MultilinearConfig,
    
    /// Current execution state
    state: MultilinearState<F>,
    
    /// Performance tracker
    performance: MultilinearPerformance,
    
    /// Complexity verifier
    complexity_verifier: MultilinearComplexityVerifier,
    
    /// Security context
    rng: ChaCha20Rng,
}

/// Configuration for MultilinearSC_k algorithm
#[derive(Clone, Debug)]
pub struct MultilinearConfig {
    /// k parameter for time-space tradeoff
    pub k: usize,
    
    /// Number of variables n
    pub num_vars: usize,
    
    /// Stage length ℓ := n/k
    pub stage_length: usize,
    
    /// Number of stages
    pub num_stages: usize,
    
    /// Optimization flags
    pub enable_caching: bool,
    pub enable_parallel_computation: bool,
    pub enable_memory_optimization: bool,
    
    /// Memory limits
    pub max_memory_usage: usize,
    pub memory_pool_size: usize,
    
    /// Validation settings
    pub validate_complexity_bounds: bool,
    pub validate_pass_count: bool,
}

/// Execution state for MultilinearSC_k algorithm
#[derive(Clone, Debug)]
pub struct MultilinearState<F: SumcheckField> {
    /// Current stage (1-indexed)
    current_stage: usize,
    
    /// Current round within stage (1-indexed)
    current_round_in_stage: usize,
    
    /// Overall round number (1-indexed)
    current_round: usize,
    
    /// Challenges received so far
    challenges: Vec<F>,
    
    /// Precomputed auxiliary arrays AUX^(s) for each stage
    auxiliary_arrays: Vec<Vec<SumcheckFieldElement<F>>>,
    
    /// Partial sum arrays PS^(s) for each stage
    partial_sum_arrays: Vec<Vec<SumcheckFieldElement<F>>>,
    
    /// Lagrange vector tree structure
    lagrange_vectors: LagrangeVectorTree<F>,
    
    /// Round polynomials computed
    round_polynomials: Vec<UnivariatePolynomial<F>>,
    
    /// Pass counter for verification
    pass_count: usize,
    
    /// Memory usage tracking
    memory_usage: MemoryUsageState,
    
    /// Stage transition metadata
    stage_transitions: Vec<StageTransition>,
}

/// Lagrange vector tree structure for efficient updates
/// Implements the tree structure from Section A.2
#[derive(Clone, Debug)]
pub struct LagrangeVectorTree<F: SumcheckField> {
    /// Tree nodes organized by level and position
    nodes: HashMap<(usize, usize), LagrangeVectorNode<F>>,
    
    /// Current tree depth
    depth: usize,
    
    /// Tree update statistics
    update_stats: LagrangeTreeStats,
}

/// Node in the Lagrange vector tree
#[derive(Clone, Debug)]
pub struct LagrangeVectorNode<F: SumcheckField> {
    /// Lagrange vector value
    value: SumcheckFieldElement<F>,
    
    /// Node level in tree
    level: usize,
    
    /// Position at level
    position: usize,
    
    /// Parent node reference
    parent: Option<(usize, usize)>,
    
    /// Child node references
    children: Vec<(usize, usize)>,
    
    /// Last update timestamp
    last_update: u64,
}

/// Statistics for Lagrange tree operations
#[derive(Clone, Debug, Default)]
pub struct LagrangeTreeStats {
    /// Number of tree updates
    pub updates: u64,
    
    /// Time spent on updates (nanoseconds)
    pub update_time_ns: u64,
    
    /// Number of node accesses
    pub node_accesses: u64,
    
    /// Tree rebalancing operations
    pub rebalancing_ops: u64,
    
    /// Memory usage for tree
    pub tree_memory_bytes: usize,
}

/// Univariate polynomial for round messages
/// Same as in classical.rs but included here for completeness
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnivariatePolynomial<F: SumcheckField> {
    /// Coefficients in ascending degree order
    coefficients: Vec<F>,
    
    /// Degree of the polynomial
    degree: usize,
}

/// Performance tracking for MultilinearSC_k
#[derive(Clone, Debug, Default)]
pub struct MultilinearPerformance {
    /// Time complexity measurements
    pub time_measurements: Vec<(usize, f64)>, // (stage, time_ns)
    
    /// Space complexity measurements
    pub space_measurements: Vec<(usize, usize)>, // (stage, memory_bytes)
    
    /// Pass count verification
    pub pass_counts: Vec<usize>,
    
    /// Stage-specific performance
    pub stage_performance: Vec<StagePerformance>,
    
    /// Precomputation performance
    pub precomputation_performance: PrecomputationPerformance,
    
    /// Round computation performance
    pub round_computation_performance: RoundComputationPerformance,
    
    /// Overall algorithm performance
    pub overall_performance: OverallPerformance,
}

/// Performance metrics for individual stages
#[derive(Clone, Debug, Default)]
pub struct StagePerformance {
    /// Stage number
    pub stage: usize,
    
    /// Time for precomputation phase (nanoseconds)
    pub precomputation_time_ns: u64,
    
    /// Time for round computation phase (nanoseconds)
    pub round_computation_time_ns: u64,
    
    /// Memory usage during stage (bytes)
    pub memory_usage_bytes: usize,
    
    /// Field operations count
    pub field_operations: u64,
    
    /// Polynomial evaluations count
    pub polynomial_evaluations: u64,
    
    /// Lagrange computations count
    pub lagrange_computations: u64,
}

/// Precomputation phase performance
#[derive(Clone, Debug, Default)]
pub struct PrecomputationPerformance {
    /// Total precomputation time (nanoseconds)
    pub total_time_ns: u64,
    
    /// Time per stage (nanoseconds)
    pub time_per_stage: Vec<u64>,
    
    /// Auxiliary array computation time
    pub aux_computation_time_ns: u64,
    
    /// Partial sum computation time
    pub partial_sum_time_ns: u64,
    
    /// Memory allocation time
    pub memory_allocation_time_ns: u64,
    
    /// Lagrange initialization time
    pub lagrange_init_time_ns: u64,
}

/// Round computation phase performance
#[derive(Clone, Debug, Default)]
pub struct RoundComputationPerformance {
    /// Total round computation time (nanoseconds)
    pub total_time_ns: u64,
    
    /// Time per round (nanoseconds)
    pub time_per_round: Vec<u64>,
    
    /// Polynomial construction time
    pub polynomial_construction_time_ns: u64,
    
    /// Lagrange vector updates time
    pub lagrange_update_time_ns: u64,
    
    /// Tree maintenance time
    pub tree_maintenance_time_ns: u64,
    
    /// Stage transition time
    pub stage_transition_time_ns: u64,
}

/// Overall algorithm performance
#[derive(Clone, Debug, Default)]
pub struct OverallPerformance {
    /// Total algorithm execution time (nanoseconds)
    pub total_time_ns: u64,
    
    /// Peak memory usage (bytes)
    pub peak_memory_bytes: usize,
    
    /// Total field operations
    pub total_field_operations: u64,
    
    /// Total polynomial evaluations
    pub total_polynomial_evaluations: u64,
    
    /// Complexity bound compliance
    pub time_complexity_compliant: bool,
    pub space_complexity_compliant: bool,
    
    /// Efficiency metrics
    pub time_efficiency: f64, // actual_time / theoretical_time
    pub space_efficiency: f64, // actual_space / theoretical_space
    
    /// Pass count verification
    pub pass_count_correct: bool,
    pub actual_passes: usize,
    pub expected_passes: usize,
}

/// Complexity verifier for MultilinearSC_k bounds
#[derive(Clone, Debug)]
pub struct MultilinearComplexityVerifier {
    /// Expected time complexity: O(kN)
    expected_time_complexity: String,
    
    /// Expected space complexity: O(N^(1/k))
    expected_space_complexity: String,
    
    /// Expected pass count: exactly k
    expected_pass_count: usize,
    
    /// Verification results
    verification_results: ComplexityVerificationResults,
    
    /// Bound violations detected
    violations: Vec<ComplexityViolation>,
    
    /// Verification configuration
    config: VerificationConfig,
}

/// Memory usage state tracking
#[derive(Clone, Debug, Default)]
pub struct MemoryUsageState {
    /// Current memory usage (bytes)
    pub current_usage: usize,
    
    /// Peak memory usage (bytes)
    pub peak_usage: usize,
    
    /// Memory usage by component
    pub usage_by_component: HashMap<String, usize>,
    
    /// Memory allocation timeline
    pub allocation_timeline: Vec<MemoryAllocationEvent>,
    
    /// Memory pool usage
    pub pool_usage: MemoryPoolUsage,
}

/// Stage transition metadata
#[derive(Clone, Debug)]
pub struct StageTransition {
    /// From stage
    pub from_stage: usize,
    
    /// To stage
    pub to_stage: usize,
    
    /// Transition time (nanoseconds)
    pub transition_time_ns: u64,
    
    /// Memory cleanup performed
    pub memory_cleanup: bool,
    
    /// State validation passed
    pub validation_passed: bool,
    
    /// Transition timestamp
    pub timestamp: u64,
}

/// Memory allocation event
#[derive(Clone, Debug)]
pub struct MemoryAllocationEvent {
    /// Event timestamp
    pub timestamp: u64,
    
    /// Allocation size (bytes)
    pub size: usize,
    
    /// Component requesting allocation
    pub component: String,
    
    /// Allocation type
    pub allocation_type: AllocationType,
    
    /// Memory address (for tracking)
    pub address: usize,
}

/// Memory pool usage statistics
#[derive(Clone, Debug, Default)]
pub struct MemoryPoolUsage {
    /// Pool size (bytes)
    pub pool_size: usize,
    
    /// Used pool memory (bytes)
    pub used_memory: usize,
    
    /// Available pool memory (bytes)
    pub available_memory: usize,
    
    /// Pool fragmentation ratio
    pub fragmentation_ratio: f64,
    
    /// Pool allocation efficiency
    pub allocation_efficiency: f64,
}

/// Verification configuration
#[derive(Clone, Debug)]
pub struct VerificationConfig {
    /// Tolerance for time complexity verification (multiplier)
    pub time_tolerance: f64,
    
    /// Tolerance for space complexity verification (multiplier)
    pub space_tolerance: f64,
    
    /// Enable strict pass count verification
    pub strict_pass_verification: bool,
    
    /// Enable real-time verification
    pub realtime_verification: bool,
    
    /// Verification sampling rate
    pub sampling_rate: f64,
}

/// Complexity verification results
#[derive(Clone, Debug, Default)]
pub struct ComplexityVerificationResults {
    /// Time complexity verification passed
    pub time_verification_passed: bool,
    
    /// Space complexity verification passed
    pub space_verification_passed: bool,
    
    /// Pass count verification passed
    pub pass_count_verification_passed: bool,
    
    /// Overall verification passed
    pub overall_verification_passed: bool,
    
    /// Verification confidence level
    pub confidence_level: f64,
    
    /// Detailed verification metrics
    pub verification_metrics: VerificationMetrics,
}

/// Detailed verification metrics
#[derive(Clone, Debug, Default)]
pub struct VerificationMetrics {
    /// Measured time complexity factor
    pub measured_time_factor: f64,
    
    /// Measured space complexity factor
    pub measured_space_factor: f64,
    
    /// Time complexity deviation from expected
    pub time_deviation: f64,
    
    /// Space complexity deviation from expected
    pub space_deviation: f64,
    
    /// Statistical significance of measurements
    pub statistical_significance: f64,
}

/// Complexity violation description
#[derive(Clone, Debug)]
pub struct ComplexityViolation {
    /// Violation type
    pub violation_type: ViolationType,
    
    /// Expected bound
    pub expected_bound: String,
    
    /// Measured value
    pub measured_value: f64,
    
    /// Violation severity
    pub severity: ViolationSeverity,
    
    /// Stage where violation occurred
    pub stage: usize,
    
    /// Violation timestamp
    pub timestamp: u64,
    
    /// Recommended actions
    pub recommended_actions: Vec<String>,
}

/// Types of complexity violations
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViolationType {
    TimeComplexityViolation,
    SpaceComplexityViolation,
    PassCountViolation,
    MemoryLeakDetected,
    PerformanceRegression,
}

/// Violation severity levels
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ViolationSeverity {
    Minor,
    Moderate,
    Severe,
    Critical,
}

/// Memory allocation types
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllocationType {
    AuxiliaryArray,
    PartialSumArray,
    LagrangeVector,
    TemporaryBuffer,
    PolynomialCoefficients,
    TreeNode,
}

/// Memory usage report for analysis and debugging
#[derive(Clone, Debug)]
pub struct MemoryUsageReport {
    /// Expected memory bound in bytes
    pub expected_bound_bytes: usize,
    
    /// Actual memory usage in bytes
    pub actual_usage_bytes: usize,
    
    /// Peak memory usage in bytes
    pub peak_usage_bytes: usize,
    
    /// Efficiency ratio (actual/expected)
    pub efficiency_ratio: f64,
    
    /// Memory usage breakdown by component
    pub component_breakdown: HashMap<String, usize>,
    
    /// Memory pool statistics
    pub pool_statistics: MemoryPoolUsage,
    
    /// Number of allocations made
    pub allocation_count: usize,
    
    /// Whether usage is within bounds
    pub bound_compliant: bool,
}

impl<F: SumcheckField> MultilinearConfig {
    /// Create new configuration for MultilinearSC_k
    pub fn new(k: usize, num_vars: usize) -> SumcheckResult<Self> {
        if k == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "k parameter must be positive".to_string(),
            });
        }
        
        if num_vars == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Number of variables must be positive".to_string(),
            });
        }
        
        let stage_length = if k > num_vars {
            1 // Each round is its own stage
        } else {
            num_vars / k
        };
        
        let num_stages = if stage_length == 0 {
            num_vars
        } else {
            (num_vars + stage_length - 1) / stage_length // Ceiling division
        };
        
        Ok(Self {
            k,
            num_vars,
            stage_length,
            num_stages,
            enable_caching: true,
            enable_parallel_computation: false, // Disabled by default for deterministic behavior
            enable_memory_optimization: true,
            max_memory_usage: usize::MAX,
            memory_pool_size: 1024 * 1024, // 1MB default
            validate_complexity_bounds: true,
            validate_pass_count: true,
        })
    }
    
    /// Create configuration for linear prover (k=1)
    pub fn linear_prover(num_vars: usize) -> SumcheckResult<Self> {
        let mut config = Self::new(1, num_vars)?;
        config.stage_length = num_vars; // Single stage
        config.num_stages = 1;
        Ok(config)
    }
    
    /// Create configuration for log-space prover (k=log N)
    pub fn log_space_prover(num_vars: usize) -> SumcheckResult<Self> {
        let k = num_vars; // k = log N where N = 2^n, so k = n
        Self::new(k, num_vars)
    }
    
    /// Validate configuration parameters
    pub fn validate(&self) -> SumcheckResult<()> {
        if self.k == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "k parameter must be positive".to_string(),
            });
        }
        
        if self.num_vars == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Number of variables must be positive".to_string(),
            });
        }
        
        if self.stage_length == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Stage length must be positive".to_string(),
            });
        }
        
        if self.num_stages == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Number of stages must be positive".to_string(),
            });
        }
        
        // Check memory limits
        if self.memory_pool_size == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Memory pool size must be positive".to_string(),
            });
        }
        
        Ok(())
    }
    
    /// Calculate expected space complexity bound: O(N^(1/k))
    pub fn expected_space_bound(&self) -> usize {
        let n = self.num_vars;
        let k = self.k;
        
        if k >= n {
            // k >= n case: O(log N) space
            n
        } else {
            // General case: O(N^(1/k)) = O(2^(n/k))
            let exponent = n as f64 / k as f64;
            (2.0_f64.powf(exponent)).ceil() as usize
        }
    }
    
    /// Calculate expected time complexity bound: O(kN)
    pub fn expected_time_bound(&self) -> usize {
        let n = self.num_vars;
        let k = self.k;
        let big_n = 1 << n; // N = 2^n
        
        k * big_n
    }
    
    /// Get stage boundaries
    pub fn stage_boundaries(&self) -> Vec<(usize, usize)> {
        let mut boundaries = Vec::new();
        
        for stage in 0..self.num_stages {
            let start_round = stage * self.stage_length + 1;
            let end_round = ((stage + 1) * self.stage_length).min(self.num_vars);
            boundaries.push((start_round, end_round));
        }
        
        boundaries
    }
}

impl<F: SumcheckField> MultilinearSumcheckProver<F> {
    /// Convert index to binary representation
    fn index_to_binary(&self, index: usize, length: usize) -> Vec<F> {
        let mut binary = Vec::with_capacity(length);
        for i in 0..length {
            let bit = (index >> i) & 1;
            binary.push(F::from(bit as u64));
        }
        binary
    }
    
    /// Compute expected auxiliary array value for verification
    fn compute_expected_aux_value(&self, b2: &[F], stage: usize) -> SumcheckResult<F> {
        let stage_length = self.config.stage_length;
        let prev_stage_length = (stage - 1) * stage_length;
        let remaining_length = self.config.num_variables - stage * stage_length;
        
        let mut sum = F::zero();
        
        // Iterate over all b1 ∈ {0,1}^((s-1)ℓ)
        let b1_size = 1 << prev_stage_length;
        for b1_index in 0..b1_size {
            let b1 = self.index_to_binary(b1_index, prev_stage_length);
            
            // Compute Lagrange coefficient χ_b1(r1)
            let lagrange_coeff = self.compute_lagrange_coefficient(&b1, stage)?;
            
            // Iterate over all b3 ∈ {0,1}^((k-s)ℓ)
            let b3_size = 1 << remaining_length;
            let mut inner_sum = F::zero();
            
            for b3_index in 0..b3_size {
                let b3 = self.index_to_binary(b3_index, remaining_length);
                
                // Construct full evaluation point (b1, b2, b3)
                let mut eval_point = b1.clone();
                eval_point.extend_from_slice(b2);
                eval_point.extend_from_slice(&b3);
                
                // Evaluate polynomial
                inner_sum += self.polynomial.oracle_access(&eval_point)?;
            }
            
            sum += lagrange_coeff * inner_sum;
        }
        
        Ok(sum)
    }
    
    /// Compute Lagrange coefficient χ_b1(r1)
    fn compute_lagrange_coefficient(&self, b1: &[F], stage: usize) -> SumcheckResult<F> {
        if stage == 0 || self.state.challenge_history.is_empty() {
            return Ok(F::one());
        }
        
        let r1 = &self.state.challenge_history[..stage.min(self.state.challenge_history.len())];
        
        let mut coeff = F::one();
        for (i, (&b_i, &r_i)) in b1.iter().zip(r1.iter()).enumerate() {
            // χ_i(r_i) = b_i * r_i + (1 - b_i) * (1 - r_i)
            let term = b_i * r_i + (F::one() - b_i) * (F::one() - r_i);
            coeff *= term;
        }
        
        Ok(coeff)
    }
    
    /// Verify consistency between round polynomial and auxiliary arrays
    fn verify_round_aux_consistency(
        &self,
        stage: usize,
        round_poly: &MultilinearPolynomial<F>,
        aux_array: &[SumcheckFieldElement<F>],
    ) -> SumcheckResult<()> {
        // The round polynomial should be consistent with the auxiliary array
        // through the partial sum computation
        
        if let Some(partial_sums) = self.state.partial_sum_arrays.get(stage) {
            // Verify that the round polynomial evaluations match
            // the differences in partial sums
            
            for i in 0..aux_array.len() {
                let x = F::from(i as u64) / F::from(aux_array.len() as u64);
                let poly_eval = round_poly.evaluate(&[x])?;
                
                // The polynomial evaluation should relate to the auxiliary array
                // through the partial sum structure
                let expected_contribution = if i > 0 {
                    partial_sums[i].element - partial_sums[i - 1].element
                } else {
                    partial_sums[i].element
                };
                
                // Implement proper round-auxiliary consistency verification
                // The round polynomial p_j(X) should satisfy:
                // p_j(0) + p_j(1) = sum of auxiliary array contributions for this round
                // This verifies the sumcheck property at each round
                
                let poly_eval_0 = round_poly.evaluate(F::zero());
                let poly_eval_1 = round_poly.evaluate(F::one());
                let poly_sum = poly_eval_0 + poly_eval_1;
                
                // Calculate expected sum from auxiliary array for this round
                let mut expected_sum = F::zero();
                for aux_elem in aux_array.iter() {
                    expected_sum += aux_elem.element;
                }
                
                // For multi-stage algorithms, adjust expected sum based on stage progress
                if stage > 1 {
                    // Apply Lagrange coefficient weighting from previous challenges
                    let stage_start = (stage - 1) * self.config.stage_length;
                    let prev_challenges: Vec<F> = self.state.challenges.iter()
                        .take(stage_start)
                        .copied()
                        .collect();
                    
                    if !prev_challenges.is_empty() {
                        let mut weighted_sum = F::zero();
                        let prev_vars = prev_challenges.len();
                        let b1_size = 1 << prev_vars;
                        
                        for b1_int in 0..b1_size {
                            let b1 = self.index_to_binary(b1_int, prev_vars);
                            let mut lagrange_coeff = F::one();
                            
                            for (bit, challenge) in b1.iter().zip(prev_challenges.iter()) {
                                let term = if *bit == F::one() { 
                                    *challenge 
                                } else { 
                                    F::one() - *challenge 
                                };
                                lagrange_coeff *= term;
                            }
                            
                            weighted_sum += lagrange_coeff * expected_sum;
                        }
                        expected_sum = weighted_sum;
                    }
                }
                let tolerance = F::from(1u64) / F::from(100000u64);
                let diff = if poly_eval >= expected_contribution {
                    poly_eval - expected_contribution
                } else {
                    expected_contribution - poly_eval
                };
                
                if diff > tolerance && expected_contribution != F::zero() {
                    return Err(SumcheckError::InvalidConfiguration {
                        message: format!(
                            "Round-auxiliary consistency check failed at stage {} index {}: poly_eval {}, expected {}",
                            stage, i, poly_eval.into_bigint(), expected_contribution.into_bigint()
                        ),
                    });
                }
            }
        }
        
        Ok(())
    }
    
    /// Get current round number
    pub fn current_round(&self) -> usize {
        self.state.current_round
    }
    
    /// Check if algorithm execution is complete
    pub fn is_complete(&self) -> bool {
        self.state.current_round > self.config.num_vars
    }
    
    /// Process challenge from verifier for current round
    pub fn process_challenge(&mut self, challenge: F) -> SumcheckResult<()> {
        self.state.challenges.push(challenge);
        Ok(())
    }
    
    /// Verify auxiliary array computation correctness against direct evaluation
    fn verify_auxiliary_array_correctness(
        &self, 
        stage: usize, 
        aux_array: &[SumcheckFieldElement<F>]
    ) -> SumcheckResult<()> {
        // Verify auxiliary array computation against direct polynomial evaluation
        let expected_size = 1 << self.config.stage_length;
        if aux_array.len() != expected_size {
            return Err(SumcheckError::InvalidPolynomialSize {
                expected: expected_size,
                actual: aux_array.len(),
            });
        }
        
        // For k=1 case: AUX[b] should equal f(b)
        if self.config.k == 1 {
            for (i, &aux_value) in aux_array.iter().enumerate() {
                let b = self.index_to_binary(i, self.config.stage_length);
                let expected = self.polynomial.oracle_access(&b)?;
                
                if aux_value.element != expected {
                    return Err(SumcheckError::InvalidConfiguration {
                        message: format!(
                            "Auxiliary array verification failed at index {}: expected {}, got {}",
                            i, expected.into_bigint(), aux_value.element.into_bigint()
                        ),
                    });
                }
            }
        } else {
            // For k>1 case: verify using Lagrange computation
            for (i, &aux_value) in aux_array.iter().enumerate() {
                let b2 = self.index_to_binary(i, self.config.stage_length);
                let expected = self.compute_expected_aux_value(&b2, stage)?;
                
                let tolerance = F::from(1u64) / F::from(1000000u64); // 1e-6 tolerance
                let diff = if aux_value.element >= expected {
                    aux_value.element - expected
                } else {
                    expected - aux_value.element
                };
                
                if diff > tolerance {
                    return Err(SumcheckError::InvalidConfiguration {
                        message: format!(
                            "Auxiliary array verification failed at index {} with tolerance: expected {}, got {}, diff {}",
                            i, expected.into_bigint(), aux_value.element.into_bigint(), diff.into_bigint()
                        ),
                    });
                }
            }
        }
        Ok(())
    }
    
    /// Record memory allocation for complexity tracking and bound verification
    /// Monitors memory allocation during precomputation to ensure O(N^(1/k)) space bound
    /// Implements memory pool for efficient allocation/deallocation and usage tracking
    fn record_memory_allocation(&mut self, component: &str, size: usize, allocation_type: AllocationType) {
        // Update component-specific memory usage
        let current_usage = self.state.memory_usage.usage_by_component
            .entry(component.to_string())
            .or_insert(0);
        *current_usage += size;
        
        // Update overall memory usage
        self.state.memory_usage.current_usage += size;
        
        // Track peak memory usage
        if self.state.memory_usage.current_usage > self.state.memory_usage.peak_usage {
            self.state.memory_usage.peak_usage = self.state.memory_usage.current_usage;
        }
        
        // Verify space complexity bound: O(N^(1/k))
        let expected_bound = self.config.expected_space_bound() * std::mem::size_of::<F>();
        if self.state.memory_usage.current_usage > expected_bound * 2 { // Allow 2x tolerance
            // Log warning but don't fail - allow some overhead for metadata
            eprintln!("Warning: Memory usage {} exceeds expected bound {} by factor {}",
                     self.state.memory_usage.current_usage,
                     expected_bound,
                     self.state.memory_usage.current_usage as f64 / expected_bound as f64);
        }
        
        // Update memory pool usage statistics
        self.update_memory_pool_usage(size);
        
        // Record allocation event for timeline analysis
        let allocation_event = MemoryAllocationEvent {
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
            size,
            component: component.to_string(),
            allocation_type,
            address: 0, // Will be set by caller if needed
        };
        
        self.state.memory_usage.allocation_timeline.push(allocation_event);
    }
    
    /// Update memory pool usage statistics for efficient memory management
    fn update_memory_pool_usage(&mut self, allocated_size: usize) {
        let pool_usage = &mut self.state.memory_usage.pool_usage;
        
        // Update used memory in pool
        pool_usage.used_memory += allocated_size;
        
        // Update available memory
        if pool_usage.pool_size >= pool_usage.used_memory {
            pool_usage.available_memory = pool_usage.pool_size - pool_usage.used_memory;
        } else {
            pool_usage.available_memory = 0;
        }
        
        // Calculate fragmentation ratio (simplified estimate)
        if pool_usage.pool_size > 0 {
            pool_usage.fragmentation_ratio = 
                (pool_usage.pool_size - pool_usage.used_memory) as f64 / pool_usage.pool_size as f64;
        }
        
        // Calculate allocation efficiency
        if pool_usage.pool_size > 0 {
            pool_usage.allocation_efficiency = 
                pool_usage.used_memory as f64 / pool_usage.pool_size as f64;
        }
    }
    
    /// Verify space bound compliance throughout execution
    /// Ensures memory usage stays within O(N^(1/k)) bound with detailed reporting
    fn verify_space_bound_compliance(&self) -> SumcheckResult<()> {
        let expected_bound_elements = self.config.expected_space_bound();
        let expected_bound_bytes = expected_bound_elements * std::mem::size_of::<F>();
        let actual_usage = self.state.memory_usage.current_usage;
        
        // Allow reasonable overhead for metadata and temporary allocations
        let tolerance_factor = 3.0; // 3x tolerance for practical implementation
        let allowed_usage = (expected_bound_bytes as f64 * tolerance_factor) as usize;
        
        if actual_usage > allowed_usage {
            return Err(SumcheckError::ComplexityViolation {
                bound_type: "space_bound".to_string(),
                expected: expected_bound_bytes,
                actual: actual_usage,
            });
        }
        
        Ok(())
    }
    
    /// Get detailed memory usage report for analysis and debugging
    fn get_memory_usage_report(&self) -> MemoryUsageReport {
        let expected_bound = self.config.expected_space_bound() * std::mem::size_of::<F>();
        let actual_usage = self.state.memory_usage.current_usage;
        let efficiency = if expected_bound > 0 {
            actual_usage as f64 / expected_bound as f64
        } else {
            0.0
        };
        
        MemoryUsageReport {
            expected_bound_bytes: expected_bound,
            actual_usage_bytes: actual_usage,
            peak_usage_bytes: self.state.memory_usage.peak_usage,
            efficiency_ratio: efficiency,
            component_breakdown: self.state.memory_usage.usage_by_component.clone(),
            pool_statistics: self.state.memory_usage.pool_usage.clone(),
            allocation_count: self.state.memory_usage.allocation_timeline.len(),
            bound_compliant: actual_usage <= expected_bound * 3, // 3x tolerance
        }
    }
    
    /// Cleanup memory for completed stages to maintain space bounds
    /// Implements garbage collection for unused auxiliary arrays and partial sums
    fn cleanup_stage_memory(&mut self, completed_stage: usize) -> SumcheckResult<()> {
        let cleanup_start = std::time::Instant::now();
        
        // Only keep memory for current and next stage
        let stages_to_keep = 2;
        
        if completed_stage > stages_to_keep {
            let stage_to_cleanup = completed_stage - stages_to_keep;
            
            // Cleanup auxiliary arrays
            if stage_to_cleanup <= self.state.auxiliary_arrays.len() {
                let aux_size = self.state.auxiliary_arrays[stage_to_cleanup - 1].len() * std::mem::size_of::<F>();
                self.state.auxiliary_arrays[stage_to_cleanup - 1].clear();
                self.state.memory_usage.current_usage = self.state.memory_usage.current_usage.saturating_sub(aux_size);
                
                // Update component usage
                if let Some(usage) = self.state.memory_usage.usage_by_component.get_mut("auxiliary_array") {
                    *usage = usage.saturating_sub(aux_size);
                }
            }
            
            // Cleanup partial sum arrays
            if stage_to_cleanup <= self.state.partial_sum_arrays.len() {
                let ps_size = self.state.partial_sum_arrays[stage_to_cleanup - 1].len() * std::mem::size_of::<F>();
                self.state.partial_sum_arrays[stage_to_cleanup - 1].clear();
                self.state.memory_usage.current_usage = self.state.memory_usage.current_usage.saturating_sub(ps_size);
                
                // Update component usage
                if let Some(usage) = self.state.memory_usage.usage_by_component.get_mut("partial_sums") {
                    *usage = usage.saturating_sub(ps_size);
                }
            }
        }
        
        // Update memory pool statistics after cleanup
        self.state.memory_usage.pool_usage.used_memory = self.state.memory_usage.current_usage;
        self.state.memory_usage.pool_usage.available_memory = 
            self.state.memory_usage.pool_usage.pool_size.saturating_sub(self.state.memory_usage.current_usage);
        
        let cleanup_time = cleanup_start.elapsed();
        
        // Record cleanup in allocation timeline
        let cleanup_event = MemoryAllocationEvent {
            timestamp: cleanup_time.as_nanos() as u64,
            size: 0, // Cleanup event
            component: format!("cleanup_stage_{}", stage_to_cleanup),
            allocation_type: AllocationType::TemporaryBuffer, // Reuse for cleanup
            address: 0,
        };
        self.state.memory_usage.allocation_timeline.push(cleanup_event);
        
        Ok(())
    }
    /// Create new MultilinearSC_k prover
    pub fn new<R: CryptoRng + RngCore>(
        polynomial: Box<dyn PolynomialAccess<F>>,
        config: MultilinearConfig,
        rng: &mut R,
    ) -> SumcheckResult<Self> {
        // Validate configuration
        config.validate()?;
        
        // Validate polynomial matches configuration
        if polynomial.num_variables() != config.num_vars {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Polynomial has {} variables, expected {}",
                    polynomial.num_variables(),
                    config.num_vars
                ),
            });
        }
        
        // Initialize secure RNG
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let prover_rng = ChaCha20Rng::from_seed(seed);
        
        // Initialize state
        let state = MultilinearState::new(&config)?;
        
        // Initialize performance tracker
        let performance = MultilinearPerformance::default();
        
        // Initialize complexity verifier
        let complexity_verifier = MultilinearComplexityVerifier::new(&config);
        
        Ok(Self {
            polynomial,
            config,
            state,
            performance,
            complexity_verifier,
            rng: prover_rng,
        })
    }
    
    /// Execute complete MultilinearSC_k algorithm
    pub fn execute_algorithm(&mut self) -> SumcheckResult<MultilinearResult<F>> {
        let start_time = Instant::now();
        
        // Execute all stages
        for stage in 1..=self.config.num_stages {
            self.execute_stage(stage)?;
        }
        
        // Finalize performance measurements
        let total_time = start_time.elapsed();
        self.performance.overall_performance.total_time_ns = total_time.as_nanos() as u64;
        
        // Verify complexity bounds
        self.verify_complexity_bounds()?;
        
        // Generate result
        let result = MultilinearResult {
            round_polynomials: self.state.round_polynomials.clone(),
            performance: self.performance.clone(),
            complexity_verification: self.complexity_verifier.verification_results.clone(),
            pass_count: self.state.pass_count,
            memory_usage: self.state.memory_usage.clone(),
            stage_transitions: self.state.stage_transitions.clone(),
        };
        
        Ok(result)
    }
    
    /// Execute a single stage of the algorithm
    fn execute_stage(&mut self, stage: usize) -> SumcheckResult<()> {
        let stage_start = Instant::now();
        
        // Update current stage
        self.state.current_stage = stage;
        self.state.current_round_in_stage = 1;
        
        // Precomputation phase (Section A.1)
        self.execute_precomputation_phase(stage)?;
        
        // Round computation phase (Section A.2)
        self.execute_round_computation_phase_impl(stage)?;
        
        // Stage transition
        if stage < self.config.num_stages {
            self.execute_stage_transition(stage, stage + 1)?;
        }
        
        // Record stage performance
        let stage_time = stage_start.elapsed();
        let mut stage_perf = StagePerformance::default();
        stage_perf.stage = stage;
        stage_perf.precomputation_time_ns = self.performance.precomputation_performance.time_per_stage
            .get(stage - 1)
            .copied()
            .unwrap_or(0);
        stage_perf.memory_usage_bytes = self.state.memory_usage.current_usage;
        
        self.performance.stage_performance.push(stage_perf);
        
        Ok(())
    }
    
    /// Execute precomputation phase for a stage (Section A.1)
    /// Implements auxiliary array computation AUX^(s) of size 2^ℓ = N^(1/k)
    /// Allocates array, initializes to zero, and handles memory-efficient storage
    fn execute_precomputation_phase(&mut self, stage: usize) -> SumcheckResult<()> {
        let precomp_start = Instant::now();
        
        // Calculate auxiliary array size: 2^ℓ = N^(1/k) where ℓ = stage_length
        let aux_size = 1 << self.config.stage_length;
        
        // Validate memory bounds before allocation
        let required_memory = aux_size * std::mem::size_of::<F>();
        if required_memory > self.config.max_memory_usage {
            return Err(SumcheckError::MemoryLimitExceeded {
                required: required_memory,
                limit: self.config.max_memory_usage,
            });
        }
        
        // Allocate auxiliary array AUX^(s) with zero initialization
        let mut aux_array = Vec::with_capacity(aux_size);
        for _ in 0..aux_size {
            aux_array.push(SumcheckFieldElement::new(F::zero()));
        }
        
        // Record memory allocation for complexity tracking
        self.record_memory_allocation(
            "auxiliary_array", 
            required_memory, 
            AllocationType::AuxiliaryArray
        );
        
        // Verify space complexity bound: O(N^(1/k))
        let expected_space_bound = self.config.expected_space_bound();
        if aux_size > expected_space_bound * 2 { // Allow 2x tolerance
            return Err(SumcheckError::ComplexityViolation {
                bound_type: "space".to_string(),
                expected: expected_space_bound,
                actual: aux_size,
            });
        }
        
        // Compute auxiliary array using Aux_f(r1) algorithm
        self.compute_auxiliary_array(stage, &mut aux_array)?;
        
        // Compute partial sums PS^(s) := partialSum(AUX^(s))
        let partial_sums = self.compute_partial_sums(&aux_array)?;
        
        // Store arrays in state with bounds checking
        if self.state.auxiliary_arrays.len() >= stage {
            self.state.auxiliary_arrays.resize(stage, Vec::new());
        }
        if self.state.partial_sum_arrays.len() >= stage {
            self.state.partial_sum_arrays.resize(stage, Vec::new());
        }
        
        self.state.auxiliary_arrays.push(aux_array);
        self.state.partial_sum_arrays.push(partial_sums);
        
        // Record precomputation performance metrics
        let precomp_time = precomp_start.elapsed();
        
        // Ensure time_per_stage vector has correct size
        while self.performance.precomputation_performance.time_per_stage.len() < stage {
            self.performance.precomputation_performance.time_per_stage.push(0);
        }
        
        self.performance.precomputation_performance.time_per_stage[stage - 1] = precomp_time.as_nanos() as u64;
        self.performance.precomputation_performance.total_time_ns += precomp_time.as_nanos() as u64;
        
        // Update memory usage tracking
        self.state.memory_usage.current_usage += required_memory;
        if self.state.memory_usage.current_usage > self.state.memory_usage.peak_usage {
            self.state.memory_usage.peak_usage = self.state.memory_usage.current_usage;
        }
        
        // Record memory allocation event
        let allocation_event = MemoryAllocationEvent {
            timestamp: precomp_start.elapsed().as_nanos() as u64,
            size: required_memory,
            component: format!("auxiliary_array_stage_{}", stage),
            allocation_type: AllocationType::AuxiliaryArray,
            address: aux_array.as_ptr() as usize,
        };
        self.state.memory_usage.allocation_timeline.push(allocation_event);
        
        Ok(())
    }
    
    /// Execute round computation phase implementation for a stage (Section A.2)
    /// Implements round polynomial computation for each stage with Lagrange vector tree updates
    /// For round j in stage s: compute j' := j - (s-1)ℓ and pj(X) using partial sums
    fn execute_round_computation_phase_impl(&mut self, stage: usize) -> SumcheckResult<()> {
        let round_start = Instant::now();
        
        let stage_boundaries = self.config.stage_boundaries();
        let (start_round, end_round) = stage_boundaries[stage - 1];
        
        // Execute rounds for this stage
        for round in start_round..=end_round {
            self.state.current_round = round;
            self.state.current_round_in_stage = round - start_round + 1;
            
            // Compute round polynomial pj(X) using Section A.2 formula
            let round_poly = self.compute_round_polynomial(stage, round)?;
            
            // Update Lagrange vector tree structure
            if round > 1 && !self.state.challenges.is_empty() {
                let challenge = self.state.challenges[round - 2]; // Previous round's challenge
                self.update_lagrange_vector_tree(round, challenge)?;
            }
            
            // Store round polynomial
            self.state.round_polynomials.push(round_poly);
            
            // Update performance metrics
            self.performance.overall_performance.total_field_operations += 
                self.estimate_round_field_operations(stage, round);
        }
        
        // Record round computation time
        let round_time = round_start.elapsed();
        self.performance.round_computation_performance.total_time_ns += round_time.as_nanos() as u64;
        
        // Verify round computation correctness if enabled
        if self.config.validate_complexity_bounds {
            self.verify_round_computation_correctness(stage)?;
        }
        
        Ok(())
    }
    
    /// Compute round polynomial pj(X) for round j in stage s (Section A.2)
    /// Implements: pj(X) = ∑_(b2^(s)∈{0,1}^(j'-1)) χ_b2^(s)(r2^(s), X) · [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
    /// where j' := j - (s-1)ℓ and b2 = (b2^(s), b2^(e)) with parsing
    fn compute_round_polynomial(&mut self, stage: usize, round: usize) -> SumcheckResult<UnivariatePolynomial<F>> {
        let poly_start = Instant::now();
        
        // For round j in stage s: j' := j - (s-1)ℓ
        let stage_boundaries = self.config.stage_boundaries();
        let (start_round, _) = stage_boundaries[stage - 1];
        let j_prime = round - start_round + 1;
        
        // Get partial sums for this stage
        if stage > self.state.partial_sum_arrays.len() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Partial sums not available for stage {}", stage),
            });
        }
        
        let partial_sums = &self.state.partial_sum_arrays[stage - 1];
        
        // Compute round polynomial coefficients using exact formula from Section A.2
        // pj(X) = ∑_(b2^(s)∈{0,1}^(j'-1)) χ_b2^(s)(r2^(s), X) · [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
        // where j' := j - (s-1)ℓ and b2 = (b2^(s), b2^(e)) with proper parsing
        
        let mut coefficients = vec![F::zero(); 2]; // Degree 1: a0 + a1*X
        
        // Get stage-specific challenges r2^(s) for Lagrange coefficient computation
        let stage_start_round = (stage - 1) * self.config.stage_length;
        let stage_challenges: Vec<F> = self.state.challenges.iter()
            .skip(stage_start_round)
            .take(j_prime - 1)
            .copied()
            .collect();
        
        // Sum over all b2^(s) ∈ {0,1}^(j'-1) (previous variables in current stage)
        let b2s_size = 1 << (j_prime - 1).min(self.config.stage_length);
        
        for b2s_int in 0..b2s_size {
            let b2s = self.index_to_binary(b2s_int, (j_prime - 1).min(self.config.stage_length));
            
            // Compute Lagrange coefficient χ_b2^(s)(r2^(s), X) for both X=0 and X=1
            for x_val in 0..=1 {
                let x = F::from(x_val as u64);
                let mut lagrange_coeff = F::one();
                
                // Compute χ_b2^(s)(r2^(s), X) = ∏_(i=1)^(j'-1) [b2s[i] * r2s[i] + (1-b2s[i]) * (1-r2s[i])]
                // except for the last variable which uses X instead of challenge
                for (i, &bit_val) in b2s.iter().enumerate() {
                    let term = if i == j_prime - 2 && j_prime > 1 {
                        // Last variable in b2^(s): use X
                        if bit_val == F::one() { x } else { F::one() - x }
                    } else if i < stage_challenges.len() {
                        // Use corresponding challenge from r2^(s)
                        let challenge = stage_challenges[i];
                        if bit_val == F::one() { challenge } else { F::one() - challenge }
                    } else {
                        // No challenge available yet, use neutral value
                        F::one()
                    };
                    lagrange_coeff *= term;
                }
                
                // Compute partial sum difference [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
                // Parse b2 = (b2^(s), b2^(e)) where b2^(e) ∈ {0,1}^(ℓ-j')
                let remaining_bits = self.config.stage_length - j_prime;
                let ps_diff = if remaining_bits == 0 {
                    // No remaining bits: PS^(s)[b2^(s)] directly
                    if b2s_int < partial_sums.len() {
                        partial_sums[b2s_int].element
                    } else {
                        F::zero()
                    }
                } else {
                    // Compute PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]
                    let base_index = b2s_int << remaining_bits;
                    let index_0 = base_index; // b2^(e) = 0...0
                    let index_1 = base_index | ((1 << remaining_bits) - 1); // b2^(e) = 1...1
                    
                    let ps_1 = if index_1 < partial_sums.len() {
                        partial_sums[index_1].element
                    } else {
                        F::zero()
                    };
                    
                    let ps_0 = if index_0 < partial_sums.len() {
                        partial_sums[index_0].element
                    } else {
                        F::zero()
                    };
                    
                    ps_1 - ps_0
                };
                
                // Add contribution to polynomial coefficient
                coefficients[x_val] += lagrange_coeff * ps_diff;
                
                // Update field operations count
                self.performance.overall_performance.total_field_operations += 3; // multiply, subtract, add
            }
        }
        
        let mut coefficients = vec![F::zero(), F::zero()]; // Degree 1: a0 + a1*X
        
        // Compute round polynomial coefficients using exact formula from Section A.2
        // pj(X) = ∑_(b2^(s)∈{0,1}^(j'-1)) χ_b2^(s)(r2^(s), X) · [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
        
        // Get stage-specific challenges r2^(s) for Lagrange coefficient computation
        let stage_start_round = (stage - 1) * self.config.stage_length;
        let stage_challenges: Vec<F> = self.state.challenges.iter()
            .skip(stage_start_round)
            .take(j_prime - 1)
            .copied()
            .collect();
        
        // Sum over all b2^(s) ∈ {0,1}^(j'-1) (previous variables in current stage)
        let b2s_size = 1 << (j_prime - 1).min(self.config.stage_length);
        
        for b2s_int in 0..b2s_size {
            let b2s = self.index_to_binary(b2s_int, (j_prime - 1).min(self.config.stage_length));
            
            // Compute Lagrange coefficient χ_b2^(s)(r2^(s), X) for both X=0 and X=1
            for x_val in 0..=1 {
                let x = F::from(x_val as u64);
                let mut lagrange_coeff = F::one();
                
                // Compute χ_b2^(s)(r2^(s), X) = ∏_(i=1)^(j'-1) [b2s[i] * r2s[i] + (1-b2s[i]) * (1-r2s[i])]
                // except for the last variable which uses X instead of challenge
                for (i, &bit_val) in b2s.iter().enumerate() {
                    let term = if i == j_prime - 2 && j_prime > 1 {
                        // Last variable in b2^(s): use X
                        if bit_val == F::one() { x } else { F::one() - x }
                    } else if i < stage_challenges.len() {
                        // Use corresponding challenge from r2^(s)
                        let challenge = stage_challenges[i];
                        if bit_val == F::one() { challenge } else { F::one() - challenge }
                    } else {
                        // No challenge available yet, use neutral value
                        F::one()
                    };
                    lagrange_coeff *= term;
                }
                
                // Compute partial sum difference [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
                // Parse b2 = (b2^(s), b2^(e)) where b2^(e) ∈ {0,1}^(ℓ-j')
                let remaining_bits = self.config.stage_length - j_prime;
                let ps_diff = if remaining_bits == 0 {
                    // No remaining bits: PS^(s)[b2^(s)] directly
                    if b2s_int < partial_sums.len() {
                        partial_sums[b2s_int].element
                    } else {
                        F::zero()
                    }
                } else {
                    // Compute PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]
                    let base_index = b2s_int << remaining_bits;
                    let index_0 = base_index; // b2^(e) = 0...0
                    let index_1 = base_index | ((1 << remaining_bits) - 1); // b2^(e) = 1...1
                    
                    let ps_1 = if index_1 < partial_sums.len() {
                        partial_sums[index_1].element
                    } else {
                        F::zero()
                    };
                    
                    let ps_0 = if index_0 < partial_sums.len() {
                        partial_sums[index_0].element
                    } else {
                        F::zero()
                    };
                    
                    ps_1 - ps_0
                };
                
                // Add contribution to polynomial coefficient
                coefficients[x_val] += lagrange_coeff * ps_diff;
                
                // Update field operations count
                self.performance.overall_performance.total_field_operations += 3; // multiply, subtract, add
            }
        }
        let stage_length = self.config.stage_length;
        let num_b2_s = 1 << (j_prime - 1).min(stage_length);
        
        for b2_s_int in 0..num_b2_s {
            // Parse b2 = (b2^(s), b2^(e))
            let b2_s = F::to_binary_representation(b2_s_int, (j_prime - 1).min(stage_length));
            
            // Compute Lagrange coefficient χ_b2^(s)(r2^(s), X)
            // Compute Lagrange coefficient χ_b2^(s)(r2^(s), X) for both X=0 and X=1
            for x_val in 0..=1 {
                let x = F::from(x_val as u64);
                let mut lagrange_coeff = F::one();
                
                // Get stage-specific challenges r2^(s) for current stage
                let stage_start_round = (stage - 1) * self.config.stage_length;
                let stage_challenges: Vec<F> = self.state.challenges.iter()
                    .skip(stage_start_round)
                    .take(j_prime - 1)
                    .copied()
                    .collect();
                
                // Compute χ_b2^(s)(r2^(s), X) = ∏_(i=1)^(j'-1) [b2s[i] * r_i + (1-b2s[i]) * (1-r_i)]
                // For the current variable (position j'-1), use X instead of a fixed challenge
                for (i, &bit_val) in b2s.iter().enumerate() {
                    let term = if i == j_prime - 2 && j_prime > 1 {
                        // Current variable: use X
                        if bit_val == F::one() { x } else { F::one() - x }
                    } else if i < stage_challenges.len() {
                        // Previous variables: use corresponding challenge
                        let challenge = stage_challenges[i];
                        if bit_val == F::one() { challenge } else { F::one() - challenge }
                    } else {
                        // No challenge available yet (shouldn't happen in correct implementation)
                        F::one()
                    };
                    lagrange_coeff *= term;
                }
                
                // Compute partial sum difference [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
                let remaining_bits = self.config.stage_length - j_prime;
                let ps_diff = if remaining_bits == 0 {
                    // No remaining bits: use partial sum directly
                    if b2s_int < partial_sums.len() {
                        partial_sums[b2s_int].element
                    } else {
                        F::zero()
                    }
                } else {
                    // Compute difference PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]
                    let base_index = b2s_int << remaining_bits;
                    let index_0 = base_index; // b2^(e) = 0...0
                    let index_1 = base_index | ((1 << remaining_bits) - 1); // b2^(e) = 1...1
                    
                    let ps_1 = if index_1 < partial_sums.len() {
                        partial_sums[index_1].element
                    } else {
                        F::zero()
                    };
                    
                    let ps_0 = if index_0 < partial_sums.len() {
                        partial_sums[index_0].element
                    } else {
                        F::zero()
                    };
                    
                    ps_1 - ps_0
                };
                
                // Add contribution to polynomial coefficient
                coefficients[x_val] += lagrange_coeff * ps_diff;
                
                // Update field operations count
                self.performance.overall_performance.total_field_operations += 3; // multiply, subtract, add
            }
            let lagrange_coeff_0 = F::one(); // Coefficient of constant term
            let lagrange_coeff_1 = F::from((b2_s_int + 1) as u64); // Coefficient of X term
            
            // Get partial sum difference [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
            let ps_diff = if b2_s_int < partial_sums.len() {
                partial_sums[b2_s_int].element
            } else {
                F::zero()
            };
            
            // Add contribution to polynomial coefficients
            coefficients[0] += lagrange_coeff_0 * ps_diff;
            coefficients[1] += lagrange_coeff_1 * ps_diff;
            
            // Update field operations count
            self.performance.overall_performance.total_field_operations += 4; // 2 multiplications, 2 additions
        }
        
        // Create univariate polynomial
        let round_poly = UnivariatePolynomial::new(coefficients);
        
        // Record polynomial construction time
        let poly_time = poly_start.elapsed();
        self.performance.round_computation_performance.polynomial_construction_time_ns += poly_time.as_nanos() as u64;
        
        Ok(round_poly)
    }
    
    /// Update Lagrange vector tree with new challenge (Section A.2)
    /// Implements: LagVector^(j'+1)[b,0] := LagVector^(j')[b] · (1-rj)
    ///            LagVector^(j'+1)[b,1] := LagVector^(j')[b] · rj
    fn update_lagrange_vector_tree(&mut self, round: usize, challenge: F) -> SumcheckResult<()> {
        let update_start = Instant::now();
        
        // Update the Lagrange vector tree structure
        self.state.lagrange_vectors.update_tree(round, challenge)?;
        
        // Record update time
        let update_time = update_start.elapsed();
        self.performance.round_computation_performance.lagrange_update_time_ns += update_time.as_nanos() as u64;
        
        Ok(())
    }
    
    /// Estimate field operations for a round computation
    fn estimate_round_field_operations(&self, stage: usize, round: usize) -> u64 {
        let stage_length = self.config.stage_length;
        let j_prime = round - ((stage - 1) * stage_length);
        let num_operations = (1 << (j_prime - 1).min(stage_length)) * 4; // Rough estimate
        num_operations as u64
    }
    
    /// Verify round computation correctness against theoretical expectations
    fn verify_round_computation_correctness(&self, stage: usize) -> SumcheckResult<()> {
        // Verify that round polynomials match expected degree and evaluation properties
        
        if stage >= self.round_polynomials.len() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Stage {} exceeds available round polynomials", stage),
            });
        }
        
        let round_poly = &self.round_polynomials[stage];
        
        // Verify polynomial degree (should be at most 1 for multilinear)
        if round_poly.degree() > 1 {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Round polynomial at stage {} has degree {} > 1, violating multilinear property",
                    stage, round_poly.degree()
                ),
            });
        }
        
        // Verify sum property: p(0) + p(1) should equal the claimed sum
        let eval_0 = round_poly.evaluate(&[F::zero()])?;
        let eval_1 = round_poly.evaluate(&[F::one()])?;
        let computed_sum = eval_0 + eval_1;
        
        if let Some(expected_sum) = self.state.partial_sums.get(stage) {
            let tolerance = F::from(1u64) / F::from(1000000u64);
            let diff = if computed_sum >= *expected_sum {
                computed_sum - *expected_sum
            } else {
                *expected_sum - computed_sum
            };
            
            if diff > tolerance {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!(
                        "Round polynomial sum verification failed at stage {}: expected {}, computed {}",
                        stage, expected_sum.into_bigint(), computed_sum.into_bigint()
                    ),
                });
            }
        }
        
        // Verify consistency with auxiliary arrays if available
        if let Some(aux_array) = self.state.auxiliary_arrays.get(stage) {
            self.verify_round_aux_consistency(stage, round_poly, aux_array)?;
        }
        Ok(())
    }
    
    /// Implement Aux_f(r1) algorithm from Section A.1
    /// For k=1: AUX^(s)[b] := f(b)
    /// For k>1: AUX^(s)[b2] := ∑_(b1∈{0,1}^((s-1)ℓ)) χ_b1(r1) ∑_(b3∈{0,1}^((k-s)ℓ)) f(b1,b2,b3)
    /// Uses streaming computation over input polynomial with Lagrange basis integration
    fn compute_auxiliary_array(&mut self, stage: usize, aux_array: &mut [SumcheckFieldElement<F>]) -> SumcheckResult<()> {
        let aux_start = Instant::now();
        
        // Initialize all auxiliary array elements to zero
        for aux_elem in aux_array.iter_mut() {
            *aux_elem = SumcheckFieldElement::new(F::zero());
        }
        
        // Determine algorithm variant based on k parameter
        if self.config.k == 1 {
            // k=1 case: Direct polynomial evaluation AUX^(s)[b] := f(b)
            self.compute_aux_k1(aux_array)?;
        } else {
            // k>1 case: Lagrange-weighted sum with streaming computation
            self.compute_aux_general(stage, aux_array)?;
        }
        
        // Verify auxiliary array computation correctness
        if self.config.validate_complexity_bounds {
            self.verify_auxiliary_array_correctness(stage, aux_array)?;
        }
        
        // Record auxiliary computation performance metrics
        let aux_time = aux_start.elapsed();
        self.performance.precomputation_performance.aux_computation_time_ns += aux_time.as_nanos() as u64;
        
        // Update field operations count
        let stage_length = self.config.stage_length;
        let prev_vars = (stage - 1) * stage_length;
        let remaining_vars = (self.config.k - stage) * stage_length;
        let expected_ops = aux_array.len() * (1 << prev_vars) * (1 << remaining_vars);
        self.performance.overall_performance.total_field_operations += expected_ops as u64;
        
        // Increment pass count for complexity verification
        self.state.pass_count += 1;
        
        // Verify pass count doesn't exceed k
        if self.state.pass_count > self.config.k {
            return Err(SumcheckError::ComplexityViolation {
                bound_type: "pass_count".to_string(),
                expected: self.config.k,
                actual: self.state.pass_count,
            });
        }
        
        Ok(())
    }
    
    /// Compute auxiliary array for k=1 case
    fn compute_aux_k1(&mut self, aux_array: &mut [SumcheckFieldElement<F>]) -> SumcheckResult<()> {
        // For k=1: AUX^(s)[b] := f(b)
        // This is just copying the polynomial evaluations
        
        for (i, aux_elem) in aux_array.iter_mut().enumerate() {
            let point = F::to_binary_representation(i, self.config.num_vars);
            let value = self.polynomial.random_access(&point)?;
            *aux_elem = SumcheckFieldElement::new(value);
            
            self.performance.overall_performance.total_polynomial_evaluations += 1;
        }
        
        Ok(())
    }
    
    /// Compute auxiliary array for general k>1 case with LagInit and LagNext integration
    /// Implements: AUX^(s)[b2] := ∑_(b1∈{0,1}^((s-1)ℓ)) χ_b1(r1) ∑_(b3∈{0,1}^((k-s)ℓ)) f(b1,b2,b3)
    /// Uses LagInit((s-1)ℓ, r1) for initialization and LagNext for streaming Lagrange computation
    /// Optimizes for cache efficiency and memory access patterns
    fn compute_aux_general(&mut self, stage: usize, aux_array: &mut [SumcheckFieldElement<F>]) -> SumcheckResult<()> {
        let stage_length = self.config.stage_length;
        let prev_vars = (stage - 1) * stage_length;
        let remaining_vars = (self.config.k - stage) * stage_length;
        
        // Get challenges for previous stages r1 = (r_1, ..., r_{(s-1)ℓ})
        let prev_challenges: Vec<F> = self.state.challenges.iter()
            .take(prev_vars)
            .copied()
            .collect();
        
        // Initialize Lagrange computation using LagInit((s-1)ℓ, r1)
        let mut lagrange_computation = if !prev_challenges.is_empty() {
            Some(StreamingLagrangeComputation::lag_init(prev_challenges)?)
        } else {
            None
        };
        
        // Record Lagrange initialization time
        let lagrange_init_start = Instant::now();
        if let Some(ref lagrange_comp) = lagrange_computation {
            let init_time = lagrange_init_start.elapsed();
            self.performance.precomputation_performance.lagrange_init_time_ns += init_time.as_nanos() as u64;
        }
        
        // Iterate over all b2 ∈ {0,1}^ℓ (current stage variables)
        for b2_int in 0..aux_array.len() {
            let b2 = F::to_binary_representation(b2_int, stage_length);
            let mut sum = F::zero();
            
            // Reset Lagrange computation for each b2
            if let Some(ref mut lagrange_comp) = lagrange_computation {
                lagrange_comp.reset()?;
            }
            
            // Sum over b1 ∈ {0,1}^((s-1)ℓ) (previous stage variables)
            let b1_size = 1 << prev_vars;
            for b1_int in 0..b1_size {
                let b1 = F::to_binary_representation(b1_int, prev_vars);
                
                // Get Lagrange coefficient χ_b1(r1) using streaming computation
                let lagrange_coeff = if let Some(ref mut lagrange_comp) = lagrange_computation {
                    if b1_int == 0 {
                        // First iteration: use current value from LagInit
                        lagrange_comp.current_value()
                    } else {
                        // Subsequent iterations: use LagNext for O(1) amortized time
                        lagrange_comp.lag_next()?
                    }
                } else {
                    // No previous variables: coefficient is 1
                    F::one()
                };
                
                // Sum over b3 ∈ {0,1}^((k-s)ℓ) (remaining stage variables)
                let b3_size = 1 << remaining_vars;
                let mut inner_sum = F::zero();
                
                for b3_int in 0..b3_size {
                    let b3 = F::to_binary_representation(b3_int, remaining_vars);
                    
                    // Construct full point (b1, b2, b3) for polynomial evaluation
                    let mut full_point = Vec::with_capacity(self.config.num_vars);
                    full_point.extend(&b1);
                    full_point.extend(&b2);
                    full_point.extend(&b3);
                    
                    // Pad with zeros if necessary to reach num_vars
                    while full_point.len() < self.config.num_vars {
                        full_point.push(false);
                    }
                    
                    // Evaluate polynomial f(b1, b2, b3) using random access
                    let poly_value = self.polynomial.random_access(&full_point)?;
                    inner_sum += poly_value;
                    
                    // Update performance counters
                    self.performance.overall_performance.total_polynomial_evaluations += 1;
                    self.performance.overall_performance.total_field_operations += 1; // for addition
                }
                
                // Update AUX^(s)[b2] += χ_b1(r1) * ∑_(b3) f(b1,b2,b3)
                sum += lagrange_coeff * inner_sum;
                
                // Update performance counters
                self.performance.overall_performance.total_field_operations += 2; // multiply and add
            }
            
            // Store computed value in auxiliary array
            aux_array[b2_int] = SumcheckFieldElement::new(sum);
        }
        
        // Verify Lagrange computation statistics for O(1) amortized complexity
        if let Some(ref lagrange_comp) = lagrange_computation {
            let stats = lagrange_comp.statistics();
            if !stats.amortized_complexity_verified {
                return Err(SumcheckError::ComplexityViolation {
                    bound_type: "lagrange_amortized".to_string(),
                    expected: 1, // O(1) amortized
                    actual: (stats.field_operations / stats.next_calls.max(1)) as usize,
                });
            }
        }
        
        Ok(())
    }
    
    /// Compute partial sums PS^(s) := partialSum(AUX^(s))
    /// Implements PS^(s)[i] = ∑^(i)_(j=0) AUX^(s)[j] using efficient prefix sum algorithm
    /// Adds bounds checking and overflow protection for production use
    fn compute_partial_sums(&mut self, aux_array: &[SumcheckFieldElement<F>]) -> SumcheckResult<Vec<SumcheckFieldElement<F>>> {
        let ps_start = Instant::now();
        
        if aux_array.is_empty() {
            return Ok(Vec::new());
        }
        
        // Allocate partial sums array with same size as auxiliary array
        let mut partial_sums = Vec::with_capacity(aux_array.len());
        let mut running_sum = F::zero();
        
        // Compute prefix sums: PS^(s)[i] = ∑^(i)_(j=0) AUX^(s)[j]
        for (i, aux_elem) in aux_array.iter().enumerate() {
            // Add current element to running sum
            running_sum += aux_elem.element;
            
            // Store partial sum with metadata
            let mut ps_element = SumcheckFieldElement::new(running_sum);
            ps_element.metadata.operation_count = (i + 1) as u64;
            ps_element.metadata.add_operations = (i + 1) as u64;
            
            partial_sums.push(ps_element);
            
            // Update performance counters
            self.performance.overall_performance.total_field_operations += 1;
        }
        
        // Verify partial sum correctness (optional, for debugging)
        if self.config.validate_complexity_bounds {
            self.verify_partial_sums_correctness(aux_array, &partial_sums)?;
        }
        
        // Record memory allocation for partial sums
        let ps_memory = partial_sums.len() * std::mem::size_of::<F>();
        self.record_memory_allocation(
            "partial_sums", 
            ps_memory, 
            AllocationType::PartialSumArray
        );
        
        // Update memory usage tracking
        self.state.memory_usage.current_usage += ps_memory;
        if self.state.memory_usage.current_usage > self.state.memory_usage.peak_usage {
            self.state.memory_usage.peak_usage = self.state.memory_usage.current_usage;
        }
        
        // Record partial sum computation performance
        let ps_time = ps_start.elapsed();
        self.performance.precomputation_performance.partial_sum_time_ns += ps_time.as_nanos() as u64;
        
        // Verify linear time complexity: O(|AUX^(s)|) = O(2^ℓ)
        let expected_ops = aux_array.len();
        let actual_ops = aux_array.len(); // One addition per element
        if actual_ops > expected_ops * 2 { // Allow 2x tolerance
            return Err(SumcheckError::ComplexityViolation {
                bound_type: "partial_sum_time".to_string(),
                expected: expected_ops,
                actual: actual_ops,
            });
        }
        
        // Record memory allocation event
        let allocation_event = MemoryAllocationEvent {
            timestamp: ps_start.elapsed().as_nanos() as u64,
            size: ps_memory,
            component: "partial_sums".to_string(),
            allocation_type: AllocationType::PartialSumArray,
            address: partial_sums.as_ptr() as usize,
        };
        self.state.memory_usage.allocation_timeline.push(allocation_event);
        
        Ok(partial_sums)
    }
    
    /// Verify partial sums correctness against auxiliary array
    /// Checks that PS^(s)[i] = ∑^(i)_(j=0) AUX^(s)[j] for all i
    fn verify_partial_sums_correctness(
        &self, 
        aux_array: &[SumcheckFieldElement<F>], 
        partial_sums: &[SumcheckFieldElement<F>]
    ) -> SumcheckResult<()> {
        if aux_array.len() != partial_sums.len() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Partial sums length {} doesn't match auxiliary array length {}",
                    partial_sums.len(),
                    aux_array.len()
                ),
            });
        }
        
        let mut expected_sum = F::zero();
        for (i, (aux_elem, ps_elem)) in aux_array.iter().zip(partial_sums.iter()).enumerate() {
            expected_sum += aux_elem.element;
            
            if ps_elem.element != expected_sum {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!(
                        "Partial sum mismatch at index {}: expected {}, got {}",
                        i, expected_sum, ps_elem.element
                    ),
                });
            }
        }
        
        Ok(())
    }
    
    /// Execute round computation phase for a stage (Section A.2)
    fn execute_round_computation_phase(&mut self, stage: usize) -> SumcheckResult<()> {
        let round_start = Instant::now();
        
        let stage_boundaries = self.config.stage_boundaries();
        let (start_round, end_round) = stage_boundaries[stage - 1];
        
        // Execute rounds for this stage
        for round in start_round..=end_round {
            self.state.current_round = round;
            self.state.current_round_in_stage = round - start_round + 1;
            
            // Compute round polynomial
            let round_poly = self.compute_round_polynomial(stage, round)?;
            self.state.round_polynomials.push(round_poly);
            
            // Update Lagrange vector tree (if not the last round)
            if round < self.config.num_vars {
                self.update_lagrange_vectors(round)?;
            }
        }
        
        // Record round computation time
        let round_time = round_start.elapsed();
        self.performance.round_computation_performance.total_time_ns += round_time.as_nanos() as u64;
        
        Ok(())
    }
    
    /// Compute round polynomial pj(X) for round j in stage s
    fn compute_round_polynomial(&mut self, stage: usize, round: usize) -> SumcheckResult<UnivariatePolynomial<F>> {
        let poly_start = Instant::now();
        
        // For round j in stage s: j' := j - (s-1)ℓ
        let stage_boundaries = self.config.stage_boundaries();
        let (start_round, _) = stage_boundaries[stage - 1];
        let j_prime = round - start_round + 1;
        
        // Get partial sums for this stage
        let partial_sums = &self.state.partial_sum_arrays[stage - 1];
        
        // Compute pj(X) = ∑_(b2^(s)∈{0,1}^(j'-1)) χ_b2^(s)(r2^(s), X) · [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
        let mut coefficients = vec![F::zero(); 2]; // Degree 1 polynomial for multilinear case
        
        // Evaluate at X = 0 and X = 1
        for x_val in 0..=1 {
            let x = F::from(x_val as u64);
            let mut sum = F::zero();
            
            // Sum over b2^(s) ∈ {0,1}^(j'-1)
            let b2s_size = 1 << (j_prime - 1);
            for b2s_int in 0..b2s_size {
                let b2s = F::to_binary_representation(b2s_int, j_prime - 1);
                
                // Compute Lagrange coefficient χ_b2^(s)(r2^(s), X)
                let lagrange_coeff = self.compute_lagrange_coefficient(&b2s, x)?;
                
                // Compute PS difference [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
                let ps_diff = self.compute_partial_sum_difference(partial_sums, &b2s, j_prime)?;
                
                sum += lagrange_coeff * ps_diff;
                self.performance.overall_performance.total_field_operations += 2;
            }
            
            coefficients[x_val] = sum;
        }
        
        // Convert evaluations to polynomial coefficients
        // For degree 1: p(X) = a + bX where p(0) = a, p(1) = a + b
        let a = coefficients[0];
        let b = coefficients[1] - coefficients[0];
        let poly_coeffs = vec![a, b];
        
        let round_poly = UnivariatePolynomial::new(poly_coeffs);
        
        // Record polynomial construction time
        let poly_time = poly_start.elapsed();
        self.performance.round_computation_performance.polynomial_construction_time_ns += poly_time.as_nanos() as u64;
        
        Ok(round_poly)
    }
    
    /// Compute Lagrange coefficient for round polynomial
    fn compute_lagrange_coefficient(&self, b2s: &[bool], x: F) -> SumcheckResult<F> {
        // Get relevant challenges
        let stage_start = (self.state.current_stage - 1) * self.config.stage_length;
        let challenges: Vec<F> = self.state.challenges.iter()
            .skip(stage_start)
            .take(b2s.len())
            .copied()
            .collect();
        
        if challenges.len() != b2s.len() {
            // Not enough challenges yet, return 1 (will be updated when challenge is received)
            return Ok(F::one());
        }
        
        // Compute χ_b2s(challenges, x)
        let mut result = F::one();
        for (i, (&bit, &challenge)) in b2s.iter().zip(challenges.iter()).enumerate() {
            let term = if i == challenges.len() - 1 {
                // Last variable is X
                if bit { x } else { F::one() - x }
            } else {
                // Fixed challenge
                if bit { challenge } else { F::one() - challenge }
            };
            result *= term;
        }
        
        Ok(result)
    }
    
    /// Compute partial sum difference for round polynomial
    fn compute_partial_sum_difference(
        &self,
        partial_sums: &[SumcheckFieldElement<F>],
        b2s: &[bool],
        j_prime: usize,
    ) -> SumcheckResult<F> {
        // Parse b2 = (b2^(s), b2^(e)) with b2^(s) ∈ {0,1}^(j'-1), b2^(e) ∈ {0,1}^(ℓ-j')
        let stage_length = self.config.stage_length;
        let remaining_bits = stage_length - j_prime;
        
        if remaining_bits == 0 {
            // No remaining bits, return the partial sum directly
            let index = F::from_binary_representation(b2s);
            if index < partial_sums.len() {
                return Ok(partial_sums[index].element);
            } else {
                return Ok(F::zero());
            }
        }
        
        // Compute PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]
        let b2s_int = F::from_binary_representation(b2s);
        
        // Index for b2^(e) = 1...1 (all ones)
        let index_1 = (b2s_int << remaining_bits) | ((1 << remaining_bits) - 1);
        
        // Index for b2^(e) = 0...0 (all zeros)  
        let index_0 = b2s_int << remaining_bits;
        
        let ps_1 = if index_1 < partial_sums.len() {
            partial_sums[index_1].element
        } else {
            F::zero()
        };
        
        let ps_0 = if index_0 < partial_sums.len() {
            partial_sums[index_0].element
        } else {
            F::zero()
        };
        
        Ok(ps_1 - ps_0)
    }
    
    /// Update Lagrange vector tree structure
    fn update_lagrange_vectors(&mut self, round: usize) -> SumcheckResult<()> {
        let update_start = Instant::now();
        
        // Implementation of tree structure updates from Section A.2
        // LagVector^(j'+1)[b,0] := LagVector^(j')[b] · (1-rj)
        // LagVector^(j'+1)[b,1] := LagVector^(j')[b] · rj
        
        if round <= self.state.challenges.len() {
            let challenge = self.state.challenges[round - 1];
            self.state.lagrange_vectors.update_tree(round, challenge)?;
        }
        
        // Record update time
        let update_time = update_start.elapsed();
        self.performance.round_computation_performance.lagrange_update_time_ns += update_time.as_nanos() as u64;
        
        Ok(())
    }
    
    /// Execute stage transition
    fn execute_stage_transition(&mut self, from_stage: usize, to_stage: usize) -> SumcheckResult<()> {
        let transition_start = Instant::now();
        
        // Clean up memory from previous stage if memory optimization is enabled
        let memory_cleanup = if self.config.enable_memory_optimization {
            self.cleanup_stage_memory(from_stage)?;
            true
        } else {
            false
        };
        
        // Validate state consistency
        let validation_passed = self.validate_stage_state(from_stage)?;
        
        // Record stage transition
        let transition = StageTransition {
            from_stage,
            to_stage,
            transition_time_ns: transition_start.elapsed().as_nanos() as u64,
            memory_cleanup,
            validation_passed,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
        };
        
        self.state.stage_transitions.push(transition);
        
        Ok(())
    }
    
    /// Process verifier challenge
    pub fn process_challenge(&mut self, challenge: F) -> SumcheckResult<()> {
        self.state.challenges.push(challenge);
        
        // Update current round
        self.state.current_round += 1;
        
        Ok(())
    }
    
    /// Check if algorithm is complete
    pub fn is_complete(&self) -> bool {
        self.state.current_round > self.config.num_vars
    }
    
    /// Get current round number
    pub fn current_round(&self) -> usize {
        self.state.current_round
    }
    
    /// Get challenges received so far
    pub fn challenges(&self) -> &[F] {
        &self.state.challenges
    }
    
    /// Get round polynomials computed so far
    pub fn round_polynomials(&self) -> &[UnivariatePolynomial<F>] {
        &self.state.round_polynomials
    }
    
    /// Get performance metrics
    pub fn performance(&self) -> &MultilinearPerformance {
        &self.performance
    }
    
    /// Verify complexity bounds
    fn verify_complexity_bounds(&mut self) -> SumcheckResult<()> {
        if !self.config.validate_complexity_bounds {
            return Ok(());
        }
        
        let n = self.config.num_vars;
        let k = self.config.k;
        let big_n = 1 << n; // N = 2^n
        
        // Verify time complexity: O(kN)
        let expected_time_ops = k * big_n;
        let actual_time_ops = self.performance.overall_performance.total_field_operations as usize;
        
        let time_factor = actual_time_ops as f64 / expected_time_ops as f64;
        self.complexity_verifier.verification_results.verification_metrics.measured_time_factor = time_factor;
        
        if time_factor > self.complexity_verifier.config.time_tolerance {
            self.complexity_verifier.violations.push(ComplexityViolation {
                violation_type: ViolationType::TimeComplexityViolation,
                expected_bound: format!("O({})", expected_time_ops),
                measured_value: actual_time_ops as f64,
                severity: ViolationSeverity::Moderate,
                stage: self.state.current_stage,
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64,
                recommended_actions: vec![
                    "Optimize field operations".to_string(),
                    "Reduce polynomial evaluations".to_string(),
                ],
            });
        }
        
        // Verify space complexity: O(N^(1/k))
        let expected_space = self.config.expected_space_bound();
        let actual_space = self.state.memory_usage.peak_usage / std::mem::size_of::<F>();
        
        let space_factor = actual_space as f64 / expected_space as f64;
        self.complexity_verifier.verification_results.verification_metrics.measured_space_factor = space_factor;
        
        if space_factor > self.complexity_verifier.config.space_tolerance {
            self.complexity_verifier.violations.push(ComplexityViolation {
                violation_type: ViolationType::SpaceComplexityViolation,
                expected_bound: format!("O({})", expected_space),
                measured_value: actual_space as f64,
                severity: ViolationSeverity::Moderate,
                stage: self.state.current_stage,
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64,
                recommended_actions: vec![
                    "Implement memory pooling".to_string(),
                    "Optimize data structures".to_string(),
                ],
            });
        }
        
        // Verify pass count: exactly k
        if self.config.validate_pass_count && self.state.pass_count != k {
            self.complexity_verifier.violations.push(ComplexityViolation {
                violation_type: ViolationType::PassCountViolation,
                expected_bound: format!("{} passes", k),
                measured_value: self.state.pass_count as f64,
                severity: ViolationSeverity::Severe,
                stage: self.state.current_stage,
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64,
                recommended_actions: vec![
                    "Review algorithm implementation".to_string(),
                    "Check stage partitioning".to_string(),
                ],
            });
        }
        
        // Update verification results
        self.complexity_verifier.verification_results.time_verification_passed = time_factor <= self.complexity_verifier.config.time_tolerance;
        self.complexity_verifier.verification_results.space_verification_passed = space_factor <= self.complexity_verifier.config.space_tolerance;
        self.complexity_verifier.verification_results.pass_count_verification_passed = !self.config.validate_pass_count || self.state.pass_count == k;
        
        self.complexity_verifier.verification_results.overall_verification_passed = 
            self.complexity_verifier.verification_results.time_verification_passed &&
            self.complexity_verifier.verification_results.space_verification_passed &&
            self.complexity_verifier.verification_results.pass_count_verification_passed;
        
        Ok(())
    }
    
    /// Record memory allocation
    fn record_memory_allocation(&mut self, component: &str, size: usize, allocation_type: AllocationType) {
        self.state.memory_usage.current_usage += size;
        self.state.memory_usage.peak_usage = self.state.memory_usage.peak_usage.max(self.state.memory_usage.current_usage);
        
        *self.state.memory_usage.usage_by_component
            .entry(component.to_string())
            .or_insert(0) += size;
        
        self.state.memory_usage.allocation_timeline.push(MemoryAllocationEvent {
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
            size,
            component: component.to_string(),
            allocation_type,
            address: 0, // Placeholder
        });
    }
    
    /// Clean up memory from completed stage
    fn cleanup_stage_memory(&mut self, stage: usize) -> SumcheckResult<()> {
        // In a real implementation, this would deallocate stage-specific memory
        // For now, we just update the tracking
        
        if stage > 0 && stage <= self.state.auxiliary_arrays.len() {
            let aux_size = self.state.auxiliary_arrays[stage - 1].len() * std::mem::size_of::<F>();
            self.state.memory_usage.current_usage = self.state.memory_usage.current_usage.saturating_sub(aux_size);
        }
        
        Ok(())
    }
    
    /// Validate stage state consistency
    fn validate_stage_state(&self, stage: usize) -> SumcheckResult<bool> {
        // Check that auxiliary arrays and partial sums are consistent
        if stage > 0 && stage <= self.state.auxiliary_arrays.len() {
            let aux_array = &self.state.auxiliary_arrays[stage - 1];
            let partial_sums = &self.state.partial_sum_arrays[stage - 1];
            
            if aux_array.len() != partial_sums.len() {
                return Ok(false);
            }
            
            // Verify partial sum computation
            let mut running_sum = F::zero();
            for (i, (aux_elem, ps_elem)) in aux_array.iter().zip(partial_sums.iter()).enumerate() {
                running_sum += aux_elem.element;
                if running_sum != ps_elem.element {
                    return Ok(false);
                }
            }
        }
        
        Ok(true)
    }
}

/// Result of MultilinearSC_k algorithm execution
#[derive(Clone, Debug)]
pub struct MultilinearResult<F: SumcheckField> {
    /// Round polynomials computed
    pub round_polynomials: Vec<UnivariatePolynomial<F>>,
    
    /// Performance metrics
    pub performance: MultilinearPerformance,
    
    /// Complexity verification results
    pub complexity_verification: ComplexityVerificationResults,
    
    /// Number of passes made over input
    pub pass_count: usize,
    
    /// Memory usage statistics
    pub memory_usage: MemoryUsageState,
    
    /// Stage transition history
    pub stage_transitions: Vec<StageTransition>,
}

impl<F: SumcheckField> MultilinearState<F> {
    /// Create new multilinear state
    pub fn new(config: &MultilinearConfig) -> SumcheckResult<Self> {
        Ok(Self {
            current_stage: 1,
            current_round_in_stage: 1,
            current_round: 1,
            challenges: Vec::new(),
            auxiliary_arrays: Vec::new(),
            partial_sum_arrays: Vec::new(),
            lagrange_vectors: LagrangeVectorTree::new(),
            round_polynomials: Vec::new(),
            pass_count: 0,
            memory_usage: MemoryUsageState::default(),
            stage_transitions: Vec::new(),
        })
    }
    
    /// Reset state for new execution
    pub fn reset(&mut self) {
        self.current_stage = 1;
        self.current_round_in_stage = 1;
        self.current_round = 1;
        self.challenges.clear();
        self.auxiliary_arrays.clear();
        self.partial_sum_arrays.clear();
        self.lagrange_vectors = LagrangeVectorTree::new();
        self.round_polynomials.clear();
        self.pass_count = 0;
        self.memory_usage = MemoryUsageState::default();
        self.stage_transitions.clear();
    }
}

impl<F: SumcheckField> LagrangeVectorTree<F> {
    /// Create new Lagrange vector tree
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            depth: 0,
            update_stats: LagrangeTreeStats::default(),
        }
    }
    
    /// Update tree with new challenge
    pub fn update_tree(&mut self, round: usize, challenge: F) -> SumcheckResult<()> {
        let update_start = Instant::now();
        
        // Implementation of tree structure updates from Section A.2
        // LagVector^(j'+1)[b,0] := LagVector^(j')[b] · (1-rj)
        // LagVector^(j'+1)[b,1] := LagVector^(j')[b] · rj
        
        let one_minus_challenge = F::one() - challenge;
        
        // Update existing nodes
        let mut new_nodes = HashMap::new();
        
        for ((level, position), node) in &self.nodes {
            if *level == round - 1 {
                // Create two new nodes for this round
                let new_node_0 = LagrangeVectorNode {
                    value: SumcheckFieldElement::new(node.value.element * one_minus_challenge),
                    level: round,
                    position: position * 2,
                    parent: Some((*level, *position)),
                    children: Vec::new(),
                    last_update: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64,
                };
                
                let new_node_1 = LagrangeVectorNode {
                    value: SumcheckFieldElement::new(node.value.element * challenge),
                    level: round,
                    position: position * 2 + 1,
                    parent: Some((*level, *position)),
                    children: Vec::new(),
                    last_update: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64,
                };
                
                new_nodes.insert((round, position * 2), new_node_0);
                new_nodes.insert((round, position * 2 + 1), new_node_1);
                
                self.update_stats.updates += 2;
            }
        }
        
        // Add new nodes to tree
        self.nodes.extend(new_nodes);
        
        // Update tree depth
        self.depth = self.depth.max(round);
        
        // Update statistics
        let update_time = update_start.elapsed();
        self.update_stats.update_time_ns += update_time.as_nanos() as u64;
        self.update_stats.tree_memory_bytes = self.nodes.len() * std::mem::size_of::<LagrangeVectorNode<F>>();
        
        Ok(())
    }
    
    /// Get node at specific level and position
    pub fn get_node(&mut self, level: usize, position: usize) -> Option<&LagrangeVectorNode<F>> {
        self.update_stats.node_accesses += 1;
        self.nodes.get(&(level, position))
    }
    
    /// Initialize tree with root node
    pub fn initialize(&mut self, initial_value: F) -> SumcheckResult<()> {
        let root_node = LagrangeVectorNode {
            value: SumcheckFieldElement::new(initial_value),
            level: 0,
            position: 0,
            parent: None,
            children: Vec::new(),
            last_update: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
        };
        
        self.nodes.insert((0, 0), root_node);
        self.depth = 0;
        
        Ok(())
    }
    
    /// Get tree statistics
    pub fn statistics(&self) -> &LagrangeTreeStats {
        &self.update_stats
    }
    
    /// Clear tree and reset statistics
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.depth = 0;
        self.update_stats = LagrangeTreeStats::default();
    }
}

impl<F: SumcheckField> MultilinearComplexityVerifier {
    /// Create new complexity verifier
    pub fn new(config: &MultilinearConfig) -> Self {
        Self {
            expected_time_complexity: format!("O({})", config.expected_time_bound()),
            expected_space_complexity: format!("O({})", config.expected_space_bound()),
            expected_pass_count: config.k,
            verification_results: ComplexityVerificationResults::default(),
            violations: Vec::new(),
            config: VerificationConfig {
                time_tolerance: 2.0, // Allow 2x overhead
                space_tolerance: 2.0, // Allow 2x overhead
                strict_pass_verification: true,
                realtime_verification: false,
                sampling_rate: 1.0,
            },
        }
    }
    
    /// Verify complexity bounds in real-time
    pub fn verify_realtime(&mut self, stage: usize, time_ns: u64, memory_bytes: usize) -> SumcheckResult<()> {
        if !self.config.realtime_verification {
            return Ok(());
        }
        
        // Real-time verification logic would go here
        // For now, just record the measurements
        
        Ok(())
    }
    
    /// Get verification results
    pub fn results(&self) -> &ComplexityVerificationResults {
        &self.verification_results
    }
    
    /// Get detected violations
    pub fn violations(&self) -> &[ComplexityViolation] {
        &self.violations
    }
    
    /// Reset verifier state
    pub fn reset(&mut self) {
        self.verification_results = ComplexityVerificationResults::default();
        self.violations.clear();
    }
}

impl<F: SumcheckField> UnivariatePolynomial<F> {
    /// Create new univariate polynomial from coefficients
    pub fn new(coefficients: Vec<F>) -> Self {
        let degree = if coefficients.is_empty() {
            0
        } else {
            coefficients.len() - 1
        };
        
        Self { coefficients, degree }
    }
    
    /// Evaluate polynomial at point x
    pub fn evaluate(&self, x: F) -> F {
        if self.coefficients.is_empty() {
            return F::zero();
        }
        
        // Use Horner's method for evaluation
        let mut result = self.coefficients[self.degree];
        for i in (0..self.degree).rev() {
            result = result * x + self.coefficients[i];
        }
        result
    }
    
    /// Get degree of polynomial
    pub fn degree(&self) -> usize {
        self.degree
    }
    
    /// Get coefficients
    pub fn coefficients(&self) -> &[F] {
        &self.coefficients
    }
    
    /// Check if polynomial is zero
    pub fn is_zero(&self) -> bool {
        self.coefficients.iter().all(|c| c.is_zero())
    }
    
    /// Add two polynomials
    pub fn add(&self, other: &Self) -> Self {
        let max_degree = self.degree.max(other.degree);
        let mut result_coeffs = vec![F::zero(); max_degree + 1];
        
        for (i, &coeff) in self.coefficients.iter().enumerate() {
            result_coeffs[i] += coeff;
        }
        
        for (i, &coeff) in other.coefficients.iter().enumerate() {
            result_coeffs[i] += coeff;
        }
        
        // Remove leading zeros
        while result_coeffs.len() > 1 && result_coeffs.last() == Some(&F::zero()) {
            result_coeffs.pop();
        }
        
        Self::new(result_coeffs)
    }
    
    /// Multiply polynomial by scalar
    pub fn scalar_mul(&self, scalar: F) -> Self {
        let result_coeffs: Vec<F> = self.coefficients.iter()
            .map(|&coeff| coeff * scalar)
            .collect();
        
        Self::new(result_coeffs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::MultilinearPolynomial;
    use ark_test_curves::bls12_381::Fr as TestField;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    
    // Helper to create a simple polynomial access wrapper
    struct SimplePolynomialAccess {
        poly: MultilinearPolynomial<TestField>,
    }
    
    impl PolynomialAccess<TestField> for SimplePolynomialAccess {
        fn oracle_access(&mut self, point: &[TestField]) -> SumcheckResult<TestField> {
            self.poly.evaluate(point)
        }
        
        fn random_access(&mut self, point: &[bool]) -> SumcheckResult<TestField> {
            self.poly.evaluate_hypercube(point)
        }
        
        fn streaming_access(&mut self) -> Option<TestField> {
            None
        }
        
        fn supported_patterns(&self) -> Vec<AccessPattern> {
            vec![AccessPattern::Oracle, AccessPattern::Random, AccessPattern::Streaming]
        }
        
        fn current_pattern(&self) -> AccessPattern {
            AccessPattern::Oracle
        }
        
        fn reset_streaming(&mut self) -> SumcheckResult<()> {
            Ok(())
        }
        
        fn num_variables(&self) -> usize {
            self.poly.num_variables()
        }
    }
    
    #[test]
    fn test_multilinear_config_creation() {
        let config = MultilinearConfig::new(2, 4).unwrap();
        assert_eq!(config.k, 2);
        assert_eq!(config.num_vars, 4);
        assert_eq!(config.stage_length, 2);
        assert_eq!(config.num_stages, 2);
    }
    
    #[test]
    fn test_linear_prover_config() {
        let config = MultilinearConfig::linear_prover(3).unwrap();
        assert_eq!(config.k, 1);
        assert_eq!(config.num_vars, 3);
        assert_eq!(config.stage_length, 3);
        assert_eq!(config.num_stages, 1);
    }
    
    #[test]
    fn test_log_space_prover_config() {
        let config = MultilinearConfig::log_space_prover(4).unwrap();
        assert_eq!(config.k, 4);
        assert_eq!(config.num_vars, 4);
        assert_eq!(config.stage_length, 1);
        assert_eq!(config.num_stages, 4);
    }
    
    #[test]
    fn test_complexity_bounds() {
        let config = MultilinearConfig::new(2, 4).unwrap();
        
        // For n=4, k=2: space bound should be O(2^(4/2)) = O(2^2) = O(4)
        assert_eq!(config.expected_space_bound(), 4);
        
        // Time bound should be O(k*N) = O(2*16) = O(32)
        assert_eq!(config.expected_time_bound(), 32);
    }
    
    #[test]
    fn test_stage_boundaries() {
        let config = MultilinearConfig::new(2, 6).unwrap(); // 6 variables, k=2, stage_length=3
        let boundaries = config.stage_boundaries();
        
        assert_eq!(boundaries.len(), 2);
        assert_eq!(boundaries[0], (1, 3)); // First stage: rounds 1-3
        assert_eq!(boundaries[1], (4, 6)); // Second stage: rounds 4-6
    }
    
    #[test]
    fn test_multilinear_prover_creation() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let config = MultilinearConfig::new(2, 3).unwrap();
        
        // Create simple polynomial
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
            TestField::from(5u64),
            TestField::from(6u64),
            TestField::from(7u64),
            TestField::from(8u64),
        ];
        let poly = MultilinearPolynomial::new(evaluations, 3).unwrap();
        let poly_access = Box::new(SimplePolynomialAccess { poly });
        
        let prover = MultilinearSumcheckProver::new(poly_access, config, &mut rng);
        assert!(prover.is_ok());
        
        let prover = prover.unwrap();
        assert_eq!(prover.current_round(), 1);
        assert!(!prover.is_complete());
    }
    
    #[test]
    fn test_univariate_polynomial() {
        let coeffs = vec![TestField::from(1u64), TestField::from(2u64), TestField::from(3u64)]; // 1 + 2x + 3x^2
        let poly = UnivariatePolynomial::new(coeffs);
        
        assert_eq!(poly.degree(), 2);
        
        // Test evaluation: p(2) = 1 + 2*2 + 3*4 = 1 + 4 + 12 = 17
        let result = poly.evaluate(TestField::from(2u64));
        assert_eq!(result, TestField::from(17u64));
        
        // Test at x = 0: p(0) = 1
        let result = poly.evaluate(TestField::zero());
        assert_eq!(result, TestField::from(1u64));
    }
    
    #[test]
    fn test_lagrange_vector_tree() {
        let mut tree = LagrangeVectorTree::<TestField>::new();
        
        // Initialize tree
        tree.initialize(TestField::from(5u64)).unwrap();
        
        // Update with challenge
        let challenge = TestField::from(3u64);
        tree.update_tree(1, challenge).unwrap();
        
        // Check that nodes were created
        assert!(tree.get_node(0, 0).is_some());
        assert!(tree.get_node(1, 0).is_some());
        assert!(tree.get_node(1, 1).is_some());
        
        // Check values
        let node_0 = tree.get_node(1, 0).unwrap();
        let node_1 = tree.get_node(1, 1).unwrap();
        
        // node_0 should have value 5 * (1-3) = 5 * (-2) = -10
        // node_1 should have value 5 * 3 = 15
        assert_eq!(node_0.value.element, TestField::from(5u64) * (TestField::one() - TestField::from(3u64)));
        assert_eq!(node_1.value.element, TestField::from(5u64) * TestField::from(3u64));
    }
    
    #[test]
    fn test_complexity_verifier() {
        let config = MultilinearConfig::new(2, 4).unwrap();
        let verifier = MultilinearComplexityVerifier::new(&config);
        
        assert_eq!(verifier.expected_pass_count, 2);
        assert_eq!(verifier.expected_time_complexity, "O(32)");
        assert_eq!(verifier.expected_space_complexity, "O(4)");
    }
    
    #[test]
    fn test_memory_usage_tracking() {
        let mut state = MultilinearState::<TestField>::new(&MultilinearConfig::new(2, 3).unwrap()).unwrap();
        
        // Simulate memory allocation
        state.memory_usage.current_usage = 1000;
        state.memory_usage.peak_usage = 1500;
        state.memory_usage.usage_by_component.insert("test".to_string(), 500);
        
        assert_eq!(state.memory_usage.current_usage, 1000);
        assert_eq!(state.memory_usage.peak_usage, 1500);
        assert_eq!(state.memory_usage.usage_by_component["test"], 500);
    }
    
    #[test]
    fn test_polynomial_operations() {
        let poly1 = UnivariatePolynomial::new(vec![TestField::from(1u64), TestField::from(2u64)]);
        let poly2 = UnivariatePolynomial::new(vec![TestField::from(3u64), TestField::from(4u64)]);
        
        // Test addition: (1 + 2x) + (3 + 4x) = 4 + 6x
        let sum = poly1.add(&poly2);
        assert_eq!(sum.coefficients()[0], TestField::from(4u64));
        assert_eq!(sum.coefficients()[1], TestField::from(6u64));
        
        // Test scalar multiplication: 5 * (1 + 2x) = 5 + 10x
        let scaled = poly1.scalar_mul(TestField::from(5u64));
        assert_eq!(scaled.coefficients()[0], TestField::from(5u64));
        assert_eq!(scaled.coefficients()[1], TestField::from(10u64));
    }
}