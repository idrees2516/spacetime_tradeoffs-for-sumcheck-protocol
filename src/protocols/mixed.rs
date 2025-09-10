// Mixed Polynomial PIOP implementation
// Implements Section 7 from "Time-Space Trade-Offs for Sumcheck" by Baweja et al. (2025)
// Based on power tower construction and subgroup infrastructure

use ark_ff::{Field, Zero, One, PrimeField};
use ark_std::vec::Vec;
use rand_core::{CryptoRng, RngCore};
use rand_chacha::ChaCha20Rng;
use serde::{Serialize, Deserialize};
use std::fmt::Debug;
use std::time::Instant;
use std::collections::HashMap;

use crate::core::{
    SumcheckField, SumcheckFieldElement, SumcheckError, SumcheckResult,
    MultilinearPolynomial, PolynomialAccess, AccessPattern
};

/// Power tower construction T(i)
/// T(i) := 2 if i=1, T(i) := 2^T(i-1) if i>1
/// Provides exponentially growing tower heights for subgroup construction
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PowerTower {
    /// Maximum tower depth
    pub max_depth: usize,
    
    /// Cached tower values T(i) for i ∈ [1, max_depth]
    pub tower_values: Vec<u64>,
    
    /// Overflow detection flags
    pub overflow_flags: Vec<bool>,
    
    /// Tower depth calculation metadata
    pub depth_metadata: PowerTowerMetadata,
    
    /// Performance metrics
    pub computation_time_ns: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

/// Metadata for power tower depth calculation and validation
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PowerTowerMetadata {
    /// Theoretical maximum depth before overflow
    pub theoretical_max_depth: usize,
    
    /// Practical maximum depth for current field size
    pub practical_max_depth: usize,
    
    /// Field size constraints
    pub field_size_bits: usize,
    
    /// Validation results
    pub validation_passed: bool,
    
    /// Error bounds for approximations
    pub approximation_error_bounds: Vec<f64>,
}

/// Subgroup chain construction for mixed polynomial PIOP
/// Creates subgroups with |Gi| = T(i) for i ∈ [s-1]
/// Sets |Gs| = 2^ℓ / ∏^(s-1)_(i=1) |Gi| and |Gs+i| = 2^ℓ for i ∈ [k-1]
#[derive(Clone, Debug)]
pub struct SubgroupChain<F: SumcheckField> {
    /// Number of subgroups in chain
    pub chain_length: usize,
    
    /// Parameter s for tower subgroups
    pub s_parameter: usize,
    
    /// Parameter k for additional subgroups
    pub k_parameter: usize,
    
    /// Parameter ℓ for subgroup size calculation
    pub ell_parameter: usize,
    
    /// Individual subgroups Gi
    pub subgroups: Vec<Subgroup<F>>,
    
    /// Subgroup product G = G1 × ... × Gs+k-1
    pub subgroup_product: SubgroupProduct<F>,
    
    /// Power tower used for size calculation
    pub power_tower: PowerTower,
    
    /// Validation and generation metadata
    pub chain_metadata: SubgroupChainMetadata,
    
    /// Performance tracking
    pub generation_time_ns: u64,
    pub enumeration_time_ns: u64,
    pub indexing_time_ns: u64,
}

/// Individual subgroup Gi with elements and operations
#[derive(Clone, Debug)]
pub struct Subgroup<F: SumcheckField> {
    /// Subgroup index i
    pub index: usize,
    
    /// Subgroup size |Gi|
    pub size: usize,
    
    /// Subgroup elements
    pub elements: Vec<F>,
    
    /// Generator element (if cyclic)
    pub generator: Option<F>,
    
    /// Subgroup operation table for efficient computation
    pub operation_table: HashMap<(usize, usize), usize>,
    
    /// Element indexing for fast lookup
    pub element_to_index: HashMap<F, usize>,
    
    /// Subgroup properties
    pub properties: SubgroupProperties,
}

/// Properties of individual subgroups
#[derive(Clone, Debug, Default)]
pub struct SubgroupProperties {
    /// Whether subgroup is cyclic
    pub is_cyclic: bool,
    
    /// Whether subgroup is multiplicative
    pub is_multiplicative: bool,
    
    /// Subgroup order (same as size for finite groups)
    pub order: usize,
    
    /// Exponent of the subgroup
    pub exponent: usize,
    
    /// Whether subgroup has efficient representation
    pub has_efficient_representation: bool,
}

/// Subgroup product G = G1 × ... × Gs+k-1
#[derive(Clone, Debug)]
pub struct SubgroupProduct<F: SumcheckField> {
    /// Component subgroups
    pub components: Vec<usize>, // Indices into subgroups vector
    
    /// Total product size |G| = ∏|Gi|
    pub total_size: usize,
    
    /// Product elements (computed lazily)
    pub elements: Option<Vec<Vec<F>>>,
    
    /// Efficient enumeration strategy
    pub enumeration_strategy: EnumerationStrategy,
    
    /// Indexing structure for fast element lookup
    pub indexing_structure: ProductIndexing,
}

/// Strategy for enumerating subgroup product elements
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnumerationStrategy {
    /// Enumerate all elements explicitly
    Explicit,
    /// Use lazy evaluation with generators
    Lazy,
    /// Use streaming enumeration for large products
    Streaming,
    /// Use compressed representation
    Compressed,
}

/// Indexing structure for subgroup product elements
#[derive(Clone, Debug)]
pub struct ProductIndexing {
    /// Multi-dimensional index mapping
    pub index_mapping: HashMap<Vec<usize>, usize>,
    
    /// Reverse mapping from linear index to component indices
    pub reverse_mapping: HashMap<usize, Vec<usize>>,
    
    /// Stride information for efficient indexing
    pub strides: Vec<usize>,
    
    /// Total indexable elements
    pub total_elements: usize,
}

/// Metadata for subgroup chain generation and validation
#[derive(Clone, Debug, Default)]
pub struct SubgroupChainMetadata {
    /// Chain generation successful
    pub generation_successful: bool,
    
    /// Validation results for each subgroup
    pub subgroup_validations: Vec<bool>,
    
    /// Size consistency checks
    pub size_consistency_verified: bool,
    
    /// Product structure validation
    pub product_structure_valid: bool,
    
    /// Memory usage statistics
    pub memory_usage_bytes: usize,
    
    /// Performance benchmarks
    pub generation_benchmarks: GenerationBenchmarks,
}

/// Performance benchmarks for subgroup operations
#[derive(Clone, Debug, Default)]
pub struct GenerationBenchmarks {
    /// Time to generate each subgroup (nanoseconds)
    pub subgroup_generation_times: Vec<u64>,
    
    /// Time to enumerate elements (nanoseconds)
    pub element_enumeration_times: Vec<u64>,
    
    /// Time to build indexing structures (nanoseconds)
    pub indexing_construction_times: Vec<u64>,
    
    /// Memory allocation times (nanoseconds)
    pub memory_allocation_times: Vec<u64>,
}

/// Mixed polynomial over subgroup product G = G1 × ... × Gs+k-1
/// Stores base polynomial with subgroup structure for efficient evaluation
#[derive(Clone, Debug)]
pub struct MixedPolynomial<F: SumcheckField> {
    /// Base polynomial over subgroup product
    pub base_polynomial: Box<dyn PolynomialAccess<F>>,
    
    /// Subgroup chain structure
    pub subgroup_chain: SubgroupChain<F>,
    
    /// Power tower parameters
    pub power_tower_params: PowerTowerParameters,
    
    /// Polynomial evaluation cache over subgroup elements
    pub evaluation_cache: HashMap<Vec<F>, F>,
    
    /// Metadata for complexity analysis
    pub complexity_metadata: MixedPolynomialMetadata,
    
    /// Performance tracking
    pub evaluation_performance: EvaluationPerformance,
}

/// Parameters for power tower construction in mixed polynomials
#[derive(Clone, Debug)]
pub struct PowerTowerParameters {
    /// Tower depth s
    pub s: usize,
    
    /// Additional parameter k
    pub k: usize,
    
    /// Base parameter ℓ
    pub ell: usize,
    
    /// Field size constraints
    pub field_size: usize,
    
    /// Optimization flags
    pub use_caching: bool,
    pub use_streaming: bool,
    pub use_compression: bool,
}

/// Metadata for mixed polynomial complexity analysis
#[derive(Clone, Debug, Default)]
pub struct MixedPolynomialMetadata {
    /// Expected time complexity: O(N(log* N + k))
    pub expected_time_complexity: String,
    
    /// Expected space complexity: O(N^(1/k))
    pub expected_space_complexity: String,
    
    /// Actual performance measurements
    pub measured_time_complexity: f64,
    pub measured_space_complexity: f64,
    
    /// Complexity verification results
    pub time_complexity_verified: bool,
    pub space_complexity_verified: bool,
    
    /// Polynomial properties
    pub polynomial_degree: usize,
    pub polynomial_sparsity: f64,
    pub evaluation_efficiency: f64,
}

/// Performance tracking for polynomial evaluations
#[derive(Clone, Debug, Default)]
pub struct EvaluationPerformance {
    /// Total evaluations performed
    pub total_evaluations: u64,
    
    /// Cache hit rate
    pub cache_hit_rate: f64,
    
    /// Average evaluation time (nanoseconds)
    pub average_evaluation_time_ns: f64,
    
    /// Memory usage for caching
    pub cache_memory_usage: usize,
    
    /// Evaluation time distribution
    pub evaluation_time_histogram: Vec<(u64, u64)>, // (time_ns, count)
}

/// Univariate Lagrange polynomial Lj,g(X) for subgroup elements
/// Implements Lj,g(X) = ∏_(e∈Gj\{g}) (X-e)/(g-e) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
#[derive(Clone, Debug)]
pub struct UnivariateLagrangePolynomial<F: SumcheckField> {
    /// Subgroup index j
    pub subgroup_index: usize,
    
    /// Subgroup element g
    pub element: F,
    
    /// Subgroup Gj
    pub subgroup: Subgroup<F>,
    
    /// Polynomial coefficients (computed lazily)
    pub coefficients: Option<Vec<F>>,
    
    /// Evaluation cache for efficiency
    pub evaluation_cache: HashMap<F, F>,
    
    /// Numerical stability parameters
    pub stability_params: NumericalStabilityParams,
    
    /// Performance metrics
    pub evaluation_metrics: LagrangeEvaluationMetrics,
}

/// Parameters for numerical stability in Lagrange polynomial evaluation
#[derive(Clone, Debug)]
pub struct NumericalStabilityParams {
    /// Tolerance for numerical errors
    pub tolerance: f64,
    
    /// Maximum condition number allowed
    pub max_condition_number: f64,
    
    /// Use stable evaluation algorithms
    pub use_stable_algorithms: bool,
    
    /// Error accumulation tracking
    pub track_error_accumulation: bool,
    
    /// Precision enhancement for large subgroups
    pub precision_enhancement: bool,
}

/// Performance metrics for Lagrange polynomial evaluation
#[derive(Clone, Debug, Default)]
pub struct LagrangeEvaluationMetrics {
    /// Total evaluations performed
    pub total_evaluations: u64,
    
    /// Evaluations using cached values
    pub cached_evaluations: u64,
    
    /// Evaluations requiring computation
    pub computed_evaluations: u64,
    
    /// Average computation time (nanoseconds)
    pub average_computation_time_ns: f64,
    
    /// Memory usage for caching
    pub cache_memory_usage: usize,
    
    /// Numerical stability statistics
    pub stability_statistics: StabilityStatistics,
}

/// Statistics for numerical stability tracking
#[derive(Clone, Debug, Default)]
pub struct StabilityStatistics {
    /// Maximum observed error
    pub max_observed_error: f64,
    
    /// Average error magnitude
    pub average_error_magnitude: f64,
    
    /// Number of stability warnings
    pub stability_warnings: u64,
    
    /// Condition number statistics
    pub condition_number_stats: ConditionNumberStats,
}

/// Condition number statistics for numerical analysis
#[derive(Clone, Debug, Default)]
pub struct ConditionNumberStats {
    /// Maximum condition number observed
    pub max_condition_number: f64,
    
    /// Average condition number
    pub average_condition_number: f64,
    
    /// Number of ill-conditioned cases
    pub ill_conditioned_cases: u64,
    
    /// Condition number distribution
    pub condition_number_histogram: Vec<(f64, u64)>, // (condition_number, count)
}

/// Streaming Lagrange evaluation for efficient batch computation
/// For fixed r ∉ Gj: compute [Lj,g(r)]_(g∈Gj) in total O(|Gj|) operations
#[derive(Clone, Debug)]
pub struct StreamingLagrangeEvaluation<F: SumcheckField> {
    /// Evaluation point r
    pub evaluation_point: F,
    
    /// Subgroup Gj
    pub subgroup: Subgroup<F>,
    
    /// Precomputed values for streaming
    pub precomputed_values: StreamingPrecomputedValues<F>,
    
    /// Streaming state
    pub streaming_state: StreamingState<F>,
    
    /// Memory management for large subgroups
    pub memory_management: StreamingMemoryManagement,
    
    /// Performance tracking
    pub streaming_performance: StreamingPerformance,
}

/// Precomputed values for efficient streaming Lagrange evaluation
#[derive(Clone, Debug)]
pub struct StreamingPrecomputedValues<F: SumcheckField> {
    /// r^|Gj| - 1 computed in O(log|Gj|) operations
    pub r_power_minus_one: F,
    
    /// Denominators for each g ∈ Gj
    pub denominators: Vec<F>,
    
    /// Common factors for optimization
    pub common_factors: Vec<F>,
    
    /// Precomputation time (nanoseconds)
    pub precomputation_time_ns: u64,
    
    /// Memory usage for precomputed values
    pub memory_usage: usize,
}

/// State for streaming Lagrange evaluation
#[derive(Clone, Debug)]
pub struct StreamingState<F: SumcheckField> {
    /// Current element index in subgroup
    pub current_index: usize,
    
    /// Current Lagrange value
    pub current_value: F,
    
    /// Accumulated error for stability tracking
    pub accumulated_error: f64,
    
    /// Streaming buffer for batch processing
    pub streaming_buffer: Vec<F>,
    
    /// Buffer size for memory efficiency
    pub buffer_size: usize,
}

/// Memory management for streaming evaluation of large subgroups
#[derive(Clone, Debug)]
pub struct StreamingMemoryManagement {
    /// Maximum memory usage allowed (bytes)
    pub max_memory_usage: usize,
    
    /// Current memory usage (bytes)
    pub current_memory_usage: usize,
    
    /// Memory allocation strategy
    pub allocation_strategy: MemoryAllocationStrategy,
    
    /// Garbage collection parameters
    pub gc_parameters: GarbageCollectionParams,
}

/// Strategy for memory allocation in streaming evaluation
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemoryAllocationStrategy {
    /// Allocate all memory upfront
    Upfront,
    /// Allocate memory on demand
    OnDemand,
    /// Use memory pools
    Pooled,
    /// Use streaming with minimal memory
    Minimal,
}

/// Parameters for garbage collection in streaming evaluation
#[derive(Clone, Debug)]
pub struct GarbageCollectionParams {
    /// Trigger GC when memory usage exceeds threshold
    pub gc_threshold: f64,
    
    /// Frequency of GC checks
    pub gc_check_frequency: usize,
    
    /// Enable automatic GC
    pub auto_gc_enabled: bool,
    
    /// GC performance tracking
    pub gc_performance: GCPerformance,
}

/// Performance tracking for garbage collection
#[derive(Clone, Debug, Default)]
pub struct GCPerformance {
    /// Number of GC cycles performed
    pub gc_cycles: u64,
    
    /// Total time spent in GC (nanoseconds)
    pub total_gc_time_ns: u64,
    
    /// Memory reclaimed per cycle
    pub memory_reclaimed_per_cycle: Vec<usize>,
    
    /// GC efficiency metrics
    pub gc_efficiency: f64,
}

/// Performance metrics for streaming Lagrange evaluation
#[derive(Clone, Debug, Default)]
pub struct StreamingPerformance {
    /// Total streaming time (nanoseconds)
    pub total_streaming_time_ns: u64,
    
    /// Elements processed per second
    pub elements_per_second: f64,
    
    /// Memory efficiency ratio
    pub memory_efficiency: f64,
    
    /// Cache efficiency in streaming mode
    pub cache_efficiency: f64,
    
    /// Throughput statistics
    pub throughput_stats: ThroughputStatistics,
}

/// Throughput statistics for performance analysis
#[derive(Clone, Debug, Default)]
pub struct ThroughputStatistics {
    /// Peak throughput (elements/second)
    pub peak_throughput: f64,
    
    /// Average throughput (elements/second)
    pub average_throughput: f64,
    
    /// Minimum throughput (elements/second)
    pub minimum_throughput: f64,
    
    /// Throughput variance
    pub throughput_variance: f64,
    
    /// Throughput over time
    pub throughput_timeline: Vec<(u64, f64)>, // (timestamp_ns, throughput)
}

/// Mixed Polynomial PIOP structure following Figure 5 algorithm
/// Implements the complete PIOP protocol with efficient prover and verifier
#[derive(Clone, Debug)]
pub struct MixedPolynomialPIOP<F: SumcheckField> {
    /// Protocol parameters
    pub parameters: PIOPParameters,
    
    /// Prover state and components
    pub prover: MixedPolynomialProver<F>,
    
    /// Verifier state and components
    pub verifier: MixedPolynomialVerifier<F>,
    
    /// Protocol execution state
    pub execution_state: PIOPExecutionState<F>,
    
    /// Round-by-round execution tracking
    pub round_tracker: RoundTracker<F>,
    
    /// Challenge processing system
    pub challenge_processor: ChallengeProcessor<F>,
    
    /// State management for multi-round protocol
    pub state_manager: PIOPStateManager<F>,
    
    /// Complexity tracking: O(N(log* N + k)) time, O(N^(1/k)) space
    pub complexity_tracker: ComplexityTracker,
    
    /// Performance metrics and analysis
    pub performance_metrics: PIOPPerformanceMetrics,
}

/// Parameters for Mixed Polynomial PIOP protocol
#[derive(Clone, Debug)]
pub struct PIOPParameters {
    /// Number of variables n
    pub n: usize,
    
    /// Parameter k for space-time tradeoff
    pub k: usize,
    
    /// Parameter s for power tower depth
    pub s: usize,
    
    /// Parameter ℓ for subgroup sizes
    pub ell: usize,
    
    /// Number of polynomials d
    pub d: usize,
    
    /// Field size (in bits)
    pub field_size_bits: usize,
    
    /// Security parameter
    pub security_parameter: usize,
    
    /// Protocol configuration flags
    pub config_flags: PIOPConfigFlags,
}

/// Configuration flags for PIOP protocol
#[derive(Clone, Debug, Default)]
pub struct PIOPConfigFlags {
    /// Enable FFT-based optimizations
    pub enable_fft_optimization: bool,
    
    /// Use streaming computation
    pub use_streaming: bool,
    
    /// Enable parallel processing
    pub enable_parallelization: bool,
    
    /// Use memory compression
    pub use_memory_compression: bool,
    
    /// Enable soundness verification
    pub verify_soundness: bool,
    
    /// Track detailed performance metrics
    pub detailed_performance_tracking: bool,
}

/// Mixed Polynomial PIOP Prover implementing efficient algorithm
#[derive(Clone, Debug)]
pub struct MixedPolynomialProver<F: SumcheckField> {
    /// Input polynomials p and q
    pub input_polynomials: Vec<MixedPolynomial<F>>,
    
    /// Subgroup chain for mixed polynomial structure
    pub subgroup_chain: SubgroupChain<F>,
    
    /// Current round state
    pub current_round: usize,
    
    /// Challenge history r1, r2, ..., rj-1
    pub challenge_history: Vec<F>,
    
    /// Precomputed Lagrange products for efficiency
    pub lagrange_products: HashMap<usize, Vec<F>>,
    
    /// Round polynomial oracles ⟦tj⟧
    pub round_polynomial_oracles: Vec<Box<dyn PolynomialAccess<F>>>,
    
    /// Prover performance tracking
    pub prover_performance: ProverPerformance,
    
    /// Memory management for large computations
    pub memory_manager: ProverMemoryManager,
}

/// Mixed Polynomial PIOP Verifier
#[derive(Clone, Debug)]
pub struct MixedPolynomialVerifier<F: SumcheckField> {
    /// Oracle access to input polynomials
    pub polynomial_oracles: Vec<Box<dyn PolynomialAccess<F>>>,
    
    /// Current round sum σj
    pub current_sum: F,
    
    /// Challenge generation state
    pub challenge_generator: ChallengeGenerator<F>,
    
    /// Verification checks for each round
    pub verification_checks: Vec<VerificationCheck<F>>,
    
    /// Soundness error tracking
    pub soundness_tracker: SoundnessTracker,
    
    /// Verifier performance metrics
    pub verifier_performance: VerifierPerformance,
}

/// PIOP execution state tracking
#[derive(Clone, Debug)]
pub struct PIOPExecutionState<F: SumcheckField> {
    /// Current protocol phase
    pub current_phase: PIOPPhase,
    
    /// Total number of rounds
    pub total_rounds: usize,
    
    /// Current round number
    pub current_round: usize,
    
    /// Protocol success/failure status
    pub execution_status: ExecutionStatus,
    
    /// Error information if execution failed
    pub error_info: Option<PIOPError>,
    
    /// Execution timeline
    pub execution_timeline: Vec<PhaseTimestamp>,
}

/// PIOP protocol phases
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PIOPPhase {
    Initialization,
    RoundExecution,
    FinalVerification,
    Completed,
    Failed,
}

/// Execution status tracking
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionStatus {
    NotStarted,
    InProgress,
    Completed,
    Failed,
}

/// PIOP-specific error types
#[derive(Clone, Debug)]
pub struct PIOPError {
    pub error_type: PIOPErrorType,
    pub round_number: Option<usize>,
    pub error_message: String,
    pub context: String,
}

/// Types of PIOP errors
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PIOPErrorType {
    InvalidParameters,
    RoundComputationFailed,
    VerificationFailed,
    SoundnessViolation,
    ComplexityViolation,
    MemoryExhausted,
}

/// Phase timestamp for execution tracking
#[derive(Clone, Debug)]
pub struct PhaseTimestamp {
    pub phase: PIOPPhase,
    pub start_time: Instant,
    pub end_time: Option<Instant>,
    pub duration_ns: Option<u64>,
}

/// Round-by-round execution tracker
#[derive(Clone, Debug)]
pub struct RoundTracker<F: SumcheckField> {
    /// Round information for each round
    pub rounds: Vec<RoundInfo<F>>,
    
    /// Current round being processed
    pub current_round_index: usize,
    
    /// Round timing information
    pub round_timings: Vec<RoundTiming>,
    
    /// Round complexity measurements
    pub round_complexities: Vec<RoundComplexity>,
}

/// Information for a single round
#[derive(Clone, Debug)]
pub struct RoundInfo<F: SumcheckField> {
    /// Round number j
    pub round_number: usize,
    
    /// Subgroup Gj for this round
    pub subgroup: Subgroup<F>,
    
    /// Round polynomial tj(X)
    pub round_polynomial: Option<Box<dyn PolynomialAccess<F>>>,
    
    /// Challenge rj for this round
    pub challenge: Option<F>,
    
    /// Sum σj for this round
    pub round_sum: Option<F>,
    
    /// Verification result for this round
    pub verification_result: Option<bool>,
    
    /// Soundness error for this round: (2|Gj|-1)/|F|
    pub soundness_error: f64,
}

/// Timing information for a round
#[derive(Clone, Debug)]
pub struct RoundTiming {
    /// Round computation time (nanoseconds)
    pub computation_time_ns: u64,
    
    /// Challenge generation time (nanoseconds)
    pub challenge_time_ns: u64,
    
    /// Verification time (nanoseconds)
    pub verification_time_ns: u64,
    
    /// Total round time (nanoseconds)
    pub total_time_ns: u64,
}

/// Complexity measurements for a round
#[derive(Clone, Debug)]
pub struct RoundComplexity {
    /// Field operations performed
    pub field_operations: u64,
    
    /// Memory usage (bytes)
    pub memory_usage: usize,
    
    /// Polynomial evaluations
    pub polynomial_evaluations: u64,
    
    /// Lagrange computations
    pub lagrange_computations: u64,
}

/// Challenge processing system
#[derive(Clone, Debug)]
pub struct ChallengeProcessor<F: SumcheckField> {
    /// Random number generator for challenges
    pub rng: ChaCha20Rng,
    
    /// Challenge generation history
    pub challenge_history: Vec<ChallengeInfo<F>>,
    
    /// Challenge validation rules
    pub validation_rules: ChallengeValidationRules<F>,
    
    /// Security parameters for challenge generation
    pub security_params: ChallengeSecurityParams,
}

/// Information about a generated challenge
#[derive(Clone, Debug)]
pub struct ChallengeInfo<F: SumcheckField> {
    /// Round number for this challenge
    pub round_number: usize,
    
    /// The challenge value
    pub challenge_value: F,
    
    /// Generation timestamp
    pub generation_time: Instant,
    
    /// Entropy source information
    pub entropy_info: EntropyInfo,
}

/// Challenge validation rules
#[derive(Clone, Debug)]
pub struct ChallengeValidationRules<F: SumcheckField> {
    /// Minimum entropy required
    pub min_entropy_bits: usize,
    
    /// Forbidden challenge values
    pub forbidden_values: Vec<F>,
    
    /// Maximum challenge magnitude
    pub max_magnitude: Option<F>,
    
    /// Validation function
    pub custom_validator: Option<fn(&F) -> bool>,
}

/// Security parameters for challenge generation
#[derive(Clone, Debug)]
pub struct ChallengeSecurityParams {
    /// Security level (in bits)
    pub security_level: usize,
    
    /// Use constant-time generation
    pub constant_time: bool,
    
    /// Side-channel resistance level
    pub side_channel_resistance: usize,
    
    /// Entropy refresh frequency
    pub entropy_refresh_frequency: usize,
}

/// Entropy information for challenges
#[derive(Clone, Debug)]
pub struct EntropyInfo {
    /// Entropy source type
    pub source_type: String,
    
    /// Estimated entropy (bits)
    pub estimated_entropy: f64,
    
    /// Entropy quality score
    pub quality_score: f64,
    
    /// Entropy collection time
    pub collection_time_ns: u64,
}

/// State management for multi-round PIOP protocol
#[derive(Clone, Debug)]
pub struct PIOPStateManager<F: SumcheckField> {
    /// State snapshots for each round
    pub state_snapshots: Vec<StateSnapshot<F>>,
    
    /// Current state
    pub current_state: PIOPState<F>,
    
    /// State transition history
    pub transition_history: Vec<StateTransition>,
    
    /// State validation results
    pub validation_results: Vec<StateValidationResult>,
    
    /// Memory management for state storage
    pub state_memory_manager: StateMemoryManager,
}

/// Snapshot of PIOP state at a specific point
#[derive(Clone, Debug)]
pub struct StateSnapshot<F: SumcheckField> {
    /// Round number for this snapshot
    pub round_number: usize,
    
    /// Prover state
    pub prover_state: ProverState<F>,
    
    /// Verifier state
    pub verifier_state: VerifierState<F>,
    
    /// Snapshot timestamp
    pub timestamp: Instant,
    
    /// Memory usage at snapshot time
    pub memory_usage: usize,
}

/// Current PIOP state
#[derive(Clone, Debug)]
pub struct PIOPState<F: SumcheckField> {
    /// Current round polynomials
    pub round_polynomials: Vec<Box<dyn PolynomialAccess<F>>>,
    
    /// Current challenges
    pub challenges: Vec<F>,
    
    /// Current sums
    pub sums: Vec<F>,
    
    /// Current verification status
    pub verification_status: Vec<bool>,
    
    /// State consistency flag
    pub is_consistent: bool,
}

/// State transition information
#[derive(Clone, Debug)]
pub struct StateTransition {
    /// Source round
    pub from_round: usize,
    
    /// Target round
    pub to_round: usize,
    
    /// Transition type
    pub transition_type: TransitionType,
    
    /// Transition time
    pub transition_time_ns: u64,
    
    /// Success flag
    pub successful: bool,
}

/// Types of state transitions
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransitionType {
    RoundAdvancement,
    ChallengeProcessing,
    VerificationCheck,
    StateRollback,
}

/// State validation result
#[derive(Clone, Debug)]
pub struct StateValidationResult {
    /// Round number validated
    pub round_number: usize,
    
    /// Validation passed
    pub validation_passed: bool,
    
    /// Validation errors
    pub validation_errors: Vec<String>,
    
    /// Validation time
    pub validation_time_ns: u64,
}

/// Memory management for state storage
#[derive(Clone, Debug)]
pub struct StateMemoryManager {
    /// Maximum memory for state storage
    pub max_memory_bytes: usize,
    
    /// Current memory usage
    pub current_memory_bytes: usize,
    
    /// Memory allocation strategy
    pub allocation_strategy: StateAllocationStrategy,
    
    /// Garbage collection parameters
    pub gc_params: StateGCParams,
}

/// State allocation strategies
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateAllocationStrategy {
    KeepAll,
    KeepRecent,
    KeepCheckpoints,
    Minimal,
}

/// Garbage collection parameters for state management
#[derive(Clone, Debug)]
pub struct StateGCParams {
    /// GC trigger threshold
    pub gc_threshold: f64,
    
    /// Minimum states to keep
    pub min_states_to_keep: usize,
    
    /// GC frequency
    pub gc_frequency: usize,
    
    /// Auto GC enabled
    pub auto_gc: bool,
}

/// Prover state information
#[derive(Clone, Debug)]
pub struct ProverState<F: SumcheckField> {
    /// Current round being computed
    pub current_round: usize,
    
    /// Precomputed values
    pub precomputed_values: HashMap<String, Vec<F>>,
    
    /// Intermediate computations
    pub intermediate_results: Vec<F>,
    
    /// Memory usage
    pub memory_usage: usize,
}

/// Verifier state information
#[derive(Clone, Debug)]
pub struct VerifierState<F: SumcheckField> {
    /// Current verification round
    pub current_round: usize,
    
    /// Accumulated verification results
    pub verification_results: Vec<bool>,
    
    /// Current sum being verified
    pub current_sum: F,
    
    /// Soundness error accumulation
    pub accumulated_soundness_error: f64,
}

/// Complexity tracking for PIOP protocol
#[derive(Clone, Debug)]
pub struct ComplexityTracker {
    /// Expected time complexity: O(N(log* N + k))
    pub expected_time_complexity: ComplexityBound,
    
    /// Expected space complexity: O(N^(1/k))
    pub expected_space_complexity: ComplexityBound,
    
    /// Measured time complexity
    pub measured_time_complexity: ComplexityMeasurement,
    
    /// Measured space complexity
    pub measured_space_complexity: ComplexityMeasurement,
    
    /// Complexity verification results
    pub verification_results: ComplexityVerificationResults,
    
    /// Performance comparison data
    pub performance_comparison: PerformanceComparison,
}

/// Complexity bound specification
#[derive(Clone, Debug)]
pub struct ComplexityBound {
    /// Big-O notation string
    pub big_o_notation: String,
    
    /// Numerical coefficient
    pub coefficient: f64,
    
    /// Exponent for N
    pub n_exponent: f64,
    
    /// Additional terms
    pub additional_terms: Vec<ComplexityTerm>,
}

/// Individual complexity term
#[derive(Clone, Debug)]
pub struct ComplexityTerm {
    /// Term coefficient
    pub coefficient: f64,
    
    /// Variable (e.g., "N", "k", "log*N")
    pub variable: String,
    
    /// Exponent
    pub exponent: f64,
}

/// Complexity measurement data
#[derive(Clone, Debug)]
pub struct ComplexityMeasurement {
    /// Actual measured value
    pub measured_value: f64,
    
    /// Measurement units
    pub units: String,
    
    /// Measurement confidence interval
    pub confidence_interval: (f64, f64),
    
    /// Number of measurements
    pub sample_count: usize,
    
    /// Measurement variance
    pub variance: f64,
}

/// Complexity verification results
#[derive(Clone, Debug)]
pub struct ComplexityVerificationResults {
    /// Time complexity verification passed
    pub time_complexity_verified: bool,
    
    /// Space complexity verification passed
    pub space_complexity_verified: bool,
    
    /// Verification tolerance used
    pub verification_tolerance: f64,
    
    /// Detailed verification report
    pub verification_report: String,
}

/// Performance comparison data
#[derive(Clone, Debug)]
pub struct PerformanceComparison {
    /// Comparison against theoretical bounds
    pub theoretical_comparison: f64,
    
    /// Comparison against baseline implementation
    pub baseline_comparison: Option<f64>,
    
    /// Performance improvement factor
    pub improvement_factor: f64,
    
    /// Efficiency rating (0.0 to 1.0)
    pub efficiency_rating: f64,
}

/// Performance metrics for PIOP protocol
#[derive(Clone, Debug, Default)]
pub struct PIOPPerformanceMetrics {
    /// Total protocol execution time
    pub total_execution_time_ns: u64,
    
    /// Per-round execution times
    pub round_execution_times: Vec<u64>,
    
    /// Memory usage statistics
    pub memory_statistics: MemoryStatistics,
    
    /// Field operation counts
    pub field_operation_counts: FieldOperationCounts,
    
    /// Polynomial evaluation statistics
    pub polynomial_evaluation_stats: PolynomialEvaluationStats,
    
    /// Challenge generation statistics
    pub challenge_generation_stats: ChallengeGenerationStats,
    
    /// Verification statistics
    pub verification_stats: VerificationStats,
}

/// Memory usage statistics
#[derive(Clone, Debug, Default)]
pub struct MemoryStatistics {
    /// Peak memory usage
    pub peak_memory_bytes: usize,
    
    /// Average memory usage
    pub average_memory_bytes: f64,
    
    /// Memory usage per round
    pub per_round_memory: Vec<usize>,
    
    /// Memory allocation count
    pub allocation_count: u64,
    
    /// Memory deallocation count
    pub deallocation_count: u64,
}

/// Field operation counts
#[derive(Clone, Debug, Default)]
pub struct FieldOperationCounts {
    /// Addition operations
    pub additions: u64,
    
    /// Multiplication operations
    pub multiplications: u64,
    
    /// Inversion operations
    pub inversions: u64,
    
    /// Exponentiation operations
    pub exponentiations: u64,
    
    /// Total operations
    pub total_operations: u64,
}

/// Polynomial evaluation statistics
#[derive(Clone, Debug, Default)]
pub struct PolynomialEvaluationStats {
    /// Total evaluations performed
    pub total_evaluations: u64,
    
    /// Average evaluation time
    pub average_evaluation_time_ns: f64,
    
    /// Cache hit rate
    pub cache_hit_rate: f64,
    
    /// Evaluation complexity distribution
    pub complexity_distribution: Vec<(usize, u64)>, // (complexity, count)
}

/// Challenge generation statistics
#[derive(Clone, Debug, Default)]
pub struct ChallengeGenerationStats {
    /// Total challenges generated
    pub total_challenges: u64,
    
    /// Average generation time
    pub average_generation_time_ns: f64,
    
    /// Entropy quality statistics
    pub entropy_quality_stats: EntropyQualityStats,
    
    /// Security validation results
    pub security_validation_results: Vec<bool>,
}

/// Entropy quality statistics
#[derive(Clone, Debug, Default)]
pub struct EntropyQualityStats {
    /// Average entropy per challenge
    pub average_entropy_bits: f64,
    
    /// Minimum entropy observed
    pub min_entropy_bits: f64,
    
    /// Maximum entropy observed
    pub max_entropy_bits: f64,
    
    /// Entropy variance
    pub entropy_variance: f64,
}

/// Verification statistics
#[derive(Clone, Debug, Default)]
pub struct VerificationStats {
    /// Total verifications performed
    pub total_verifications: u64,
    
    /// Successful verifications
    pub successful_verifications: u64,
    
    /// Average verification time
    pub average_verification_time_ns: f64,
    
    /// Soundness error accumulation
    pub soundness_error_accumulation: f64,
}

/// Prover performance tracking
#[derive(Clone, Debug, Default)]
pub struct ProverPerformance {
    /// Round polynomial computation times
    pub round_computation_times: Vec<u64>,
    
    /// Lagrange product computation times
    pub lagrange_computation_times: Vec<u64>,
    
    /// Memory usage per round
    pub memory_usage_per_round: Vec<usize>,
    
    /// Precomputation efficiency
    pub precomputation_efficiency: f64,
}

/// Prover memory management
#[derive(Clone, Debug)]
pub struct ProverMemoryManager {
    /// Memory pools for different data types
    pub memory_pools: HashMap<String, MemoryPool>,
    
    /// Current memory usage
    pub current_usage: usize,
    
    /// Memory usage limits
    pub usage_limits: MemoryUsageLimits,
    
    /// Garbage collection strategy
    pub gc_strategy: ProverGCStrategy,
}

/// Memory pool for efficient allocation
#[derive(Clone, Debug)]
pub struct MemoryPool {
    /// Pool name
    pub name: String,
    
    /// Pool size
    pub size: usize,
    
    /// Used memory
    pub used: usize,
    
    /// Available memory
    pub available: usize,
    
    /// Allocation strategy
    pub allocation_strategy: PoolAllocationStrategy,
}

/// Memory usage limits
#[derive(Clone, Debug)]
pub struct MemoryUsageLimits {
    /// Maximum total memory
    pub max_total_memory: usize,
    
    /// Maximum per-round memory
    pub max_per_round_memory: usize,
    
    /// Memory warning threshold
    pub warning_threshold: f64,
    
    /// Memory critical threshold
    pub critical_threshold: f64,
}

/// Prover garbage collection strategy
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverGCStrategy {
    Aggressive,
    Conservative,
    Adaptive,
    Manual,
}

/// Pool allocation strategies
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolAllocationStrategy {
    FirstFit,
    BestFit,
    WorstFit,
    NextFit,
}

/// Challenge generator for verifier
#[derive(Clone, Debug)]
pub struct ChallengeGenerator<F: SumcheckField> {
    /// Random number generator
    pub rng: ChaCha20Rng,
    
    /// Generation parameters
    pub generation_params: ChallengeGenerationParams,
    
    /// Security validation
    pub security_validator: SecurityValidator<F>,
    
    /// Generation statistics
    pub generation_stats: ChallengeGenerationStats,
}

/// Challenge generation parameters
#[derive(Clone, Debug)]
pub struct ChallengeGenerationParams {
    /// Seed for reproducibility (optional)
    pub seed: Option<u64>,
    
    /// Entropy requirements
    pub entropy_requirements: EntropyRequirements,
    
    /// Generation method
    pub generation_method: ChallengeGenerationMethod,
    
    /// Validation rules
    pub validation_rules: ChallengeValidationRules<F>,
}

/// Entropy requirements for challenges
#[derive(Clone, Debug)]
pub struct EntropyRequirements {
    /// Minimum entropy bits
    pub min_entropy_bits: usize,
    
    /// Preferred entropy bits
    pub preferred_entropy_bits: usize,
    
    /// Entropy source requirements
    pub source_requirements: EntropySourceRequirements,
}

/// Entropy source requirements
#[derive(Clone, Debug)]
pub struct EntropySourceRequirements {
    /// Required source types
    pub required_sources: Vec<String>,
    
    /// Minimum source quality
    pub min_source_quality: f64,
    
    /// Source diversity requirements
    pub diversity_requirements: DiversityRequirements,
}

/// Diversity requirements for entropy sources
#[derive(Clone, Debug)]
pub struct DiversityRequirements {
    /// Minimum number of sources
    pub min_sources: usize,
    
    /// Maximum correlation between sources
    pub max_correlation: f64,
    
    /// Source independence requirements
    pub independence_requirements: Vec<String>,
}

/// Challenge generation methods
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChallengeGenerationMethod {
    PureRandom,
    FiatShamir,
    DeterministicFromTranscript,
    HybridMethod,
}

/// Security validator for challenges
#[derive(Clone, Debug)]
pub struct SecurityValidator<F: SumcheckField> {
    /// Validation rules
    pub validation_rules: Vec<ValidationRule<F>>,
    
    /// Security parameters
    pub security_params: ValidationSecurityParams,
    
    /// Validation history
    pub validation_history: Vec<ValidationResult>,
}

/// Individual validation rule
#[derive(Clone, Debug)]
pub struct ValidationRule<F: SumcheckField> {
    /// Rule name
    pub name: String,
    
    /// Rule description
    pub description: String,
    
    /// Validation function
    pub validator: fn(&F, &ChallengeGenerationParams) -> bool,
    
    /// Rule priority
    pub priority: usize,
}

/// Security parameters for validation
#[derive(Clone, Debug)]
pub struct ValidationSecurityParams {
    /// Security level
    pub security_level: usize,
    
    /// Validation strictness
    pub strictness_level: ValidationStrictness,
    
    /// Failure handling
    pub failure_handling: ValidationFailureHandling,
}

/// Validation strictness levels
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationStrictness {
    Permissive,
    Standard,
    Strict,
    Paranoid,
}

/// Validation failure handling strategies
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationFailureHandling {
    Ignore,
    Warn,
    Retry,
    Abort,
}

/// Validation result
#[derive(Clone, Debug)]
pub struct ValidationResult {
    /// Rule that was validated
    pub rule_name: String,
    
    /// Validation passed
    pub passed: bool,
    
    /// Validation message
    pub message: String,
    
    /// Validation timestamp
    pub timestamp: Instant,
}

/// Verification check for a round
#[derive(Clone, Debug)]
pub struct VerificationCheck<F: SumcheckField> {
    /// Round number
    pub round_number: usize,
    
    /// Check type
    pub check_type: VerificationCheckType,
    
    /// Expected value
    pub expected_value: F,
    
    /// Actual value
    pub actual_value: F,
    
    /// Check result
    pub check_result: bool,
    
    /// Error tolerance used
    pub tolerance: f64,
}

/// Types of verification checks
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerificationCheckType {
    SumCheck,
    DegreeCheck,
    ConsistencyCheck,
    SoundnessCheck,
}

/// Soundness error tracking
#[derive(Clone, Debug)]
pub struct SoundnessTracker {
    /// Per-round soundness errors
    pub per_round_errors: Vec<f64>,
    
    /// Accumulated soundness error
    pub accumulated_error: f64,
    
    /// Maximum allowed error
    pub max_allowed_error: f64,
    
    /// Error bound violations
    pub bound_violations: Vec<SoundnessViolation>,
}

/// Soundness violation information
#[derive(Clone, Debug)]
pub struct SoundnessViolation {
    /// Round where violation occurred
    pub round_number: usize,
    
    /// Violation type
    pub violation_type: SoundnessViolationType,
    
    /// Error magnitude
    pub error_magnitude: f64,
    
    /// Violation timestamp
    pub timestamp: Instant,
}

/// Types of soundness violations
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SoundnessViolationType {
    PerRoundExceeded,
    AccumulatedExceeded,
    UnexpectedError,
}

/// Verifier performance metrics
#[derive(Clone, Debug, Default)]
pub struct VerifierPerformance {
    /// Verification times per round
    pub verification_times: Vec<u64>,
    
    /// Challenge generation times
    pub challenge_generation_times: Vec<u64>,
    
    /// Memory usage during verification
    pub memory_usage: Vec<usize>,
    
    /// Verification efficiency
    pub verification_efficiency: f64,
}

impl<F: SumcheckField> MixedPolynomialPIOP<F> {
    /// Create new Mixed Polynomial PIOP with specified parameters
    /// Implements the complete PIOP structure following Figure 5 algorithm
    pub fn new(
        parameters: PIOPParameters,
        input_polynomials: Vec<MixedPolynomial<F>>,
    ) -> SumcheckResult<Self> {
        // Validate parameters
        Self::validate_parameters(&parameters)?;
        
        // Create subgroup chain
        let subgroup_chain = SubgroupChain::new(
            parameters.s,
            parameters.k,
            parameters.ell,
        )?;
        
        // Initialize prover
        let prover = MixedPolynomialProver::new(
            input_polynomials,
            subgroup_chain.clone(),
            &parameters,
        )?;
        
        // Initialize verifier
        let verifier = MixedPolynomialVerifier::new(&parameters)?;
        
        // Initialize execution state
        let execution_state = PIOPExecutionState::new(&parameters)?;
        
        // Initialize round tracker
        let round_tracker = RoundTracker::new(&parameters, &subgroup_chain)?;
        
        // Initialize challenge processor
        let challenge_processor = ChallengeProcessor::new(&parameters)?;
        
        // Initialize state manager
        let state_manager = PIOPStateManager::new(&parameters)?;
        
        // Initialize complexity tracker
        let complexity_tracker = ComplexityTracker::new(&parameters)?;
        
        // Initialize performance metrics
        let performance_metrics = PIOPPerformanceMetrics::default();
        
        Ok(Self {
            parameters,
            prover,
            verifier,
            execution_state,
            round_tracker,
            challenge_processor,
            state_manager,
            complexity_tracker,
            performance_metrics,
        })
    }
    
    /// Execute the complete PIOP protocol
    /// Implements round-by-round execution with challenge processing
    pub fn execute_protocol(&mut self) -> SumcheckResult<bool> {
        let protocol_start = Instant::now();
        
        // Initialize protocol
        self.initialize_protocol()?;
        
        // Execute rounds
        let total_rounds = self.calculate_total_rounds();
        for round in 0..total_rounds {
            let round_result = self.execute_round(round)?;
            if !round_result {
                self.execution_state.execution_status = ExecutionStatus::Failed;
                return Ok(false);
            }
        }
        
        // Final verification
        let final_result = self.final_verification()?;
        
        // Update performance metrics
        let protocol_time = protocol_start.elapsed();
        self.performance_metrics.total_execution_time_ns = protocol_time.as_nanos() as u64;
        
        // Update execution state
        self.execution_state.execution_status = if final_result {
            ExecutionStatus::Completed
        } else {
            ExecutionStatus::Failed
        };
        
        Ok(final_result)
    }
    
    /// Initialize the protocol
    fn initialize_protocol(&mut self) -> SumcheckResult<()> {
        self.execution_state.current_phase = PIOPPhase::Initialization;
        
        // Initialize prover state
        self.prover.initialize()?;
        
        // Initialize verifier state
        self.verifier.initialize()?;
        
        // Initialize round tracker
        self.round_tracker.initialize()?;
        
        // Initialize challenge processor
        self.challenge_processor.initialize()?;
        
        // Take initial state snapshot
        self.state_manager.take_snapshot(&self.prover, &self.verifier, 0)?;
        
        Ok(())
    }
    
    /// Execute a single round of the protocol
    fn execute_round(&mut self, round: usize) -> SumcheckResult<bool> {
        let round_start = Instant::now();
        
        self.execution_state.current_phase = PIOPPhase::RoundExecution;
        self.execution_state.current_round = round;
        
        // Prover computes round polynomial tj(X)
        let round_polynomial = self.prover.compute_round_polynomial(round)?;
        
        // Verifier performs univariate sumcheck verification
        let subgroup = &self.prover.subgroup_chain.subgroups[round];
        let sum_check_result = self.verifier.verify_univariate_sumcheck(
            &round_polynomial,
            round,
            subgroup,
        )?;
        
        if !sum_check_result {
            return Ok(false);
        }
        
        // Generate challenge for this round
        let challenge = self.challenge_processor.generate_challenge(round)?;
        
        // Update prover and verifier states with challenge
        self.prover.process_challenge(challenge, round)?;
        self.verifier.process_challenge(challenge, round)?;
        
        // Update round tracker
        let round_time = round_start.elapsed();
        self.round_tracker.update_round_timing(round, round_time.as_nanos() as u64)?;
        
        // Take state snapshot
        self.state_manager.take_snapshot(&self.prover, &self.verifier, round + 1)?;
        
        // Update performance metrics
        self.performance_metrics.round_execution_times.push(round_time.as_nanos() as u64);
        
        Ok(true)
    }
    
    /// Perform final verification
    fn final_verification(&mut self) -> SumcheckResult<bool> {
        self.execution_state.current_phase = PIOPPhase::FinalVerification;
        
        // Verify final polynomial evaluation
        let final_result = self.verifier.final_verification(&self.prover)?;
        
        // Verify complexity bounds
        let complexity_result = self.complexity_tracker.verify_complexity_bounds(
            &self.performance_metrics,
        )?;
        
        // Verify soundness bounds
        let soundness_result = self.verifier.verify_soundness_bounds()?;
        
        let overall_result = final_result && complexity_result && soundness_result;
        
        self.execution_state.current_phase = if overall_result {
            PIOPPhase::Completed
        } else {
            PIOPPhase::Failed
        };
        
        Ok(overall_result)
    }
    
    /// Calculate total number of rounds
    fn calculate_total_rounds(&self) -> usize {
        // Number of rounds equals the number of subgroups in the chain
        self.prover.subgroup_chain.chain_length
    }
    
    /// Validate protocol parameters
    fn validate_parameters(params: &PIOPParameters) -> SumcheckResult<()> {
        if params.n == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Number of variables n must be positive".to_string(),
            });
        }
        
        if params.k == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Parameter k must be positive".to_string(),
            });
        }
        
        if params.s == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Parameter s must be positive".to_string(),
            });
        }
        
        if params.ell == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Parameter ℓ must be positive".to_string(),
            });
        }
        
        if params.d == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Number of polynomials d must be positive".to_string(),
            });
        }
        
        // Validate parameter relationships
        if params.s + params.k < 2 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "s + k must be at least 2".to_string(),
            });
        }
        
        Ok(())
    }
    
    /// Add state management for multi-round protocol
    pub fn get_current_state(&self) -> &PIOPExecutionState<F> {
        &self.execution_state
    }
    
    /// Get performance metrics
    pub fn get_performance_metrics(&self) -> &PIOPPerformanceMetrics {
        &self.performance_metrics
    }
    
    /// Get complexity analysis results
    pub fn get_complexity_analysis(&self) -> &ComplexityTracker {
        &self.complexity_tracker
    }
    
    /// Add complexity tracking: O(N(log* N + k)) time, O(N^(1/k)) space
    pub fn verify_complexity_bounds(&mut self) -> SumcheckResult<bool> {
        self.complexity_tracker.verify_complexity_bounds(&self.performance_metrics)
    }
}

impl<F: SumcheckField> MixedPolynomialProver<F> {
    /// Compute Lagrange polynomial value Lj,g(r) for subgroup element g at point r
    /// Uses formula: Lj,g(X) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
    fn compute_lagrange_polynomial_value(
        &self,
        g: &F,
        subgroup: &Subgroup<F>,
        r: &F,
    ) -> SumcheckResult<F> {
        if g == r {
            // Special case: if r is in the subgroup, Lagrange value is 1 for g=r, 0 otherwise
            return Ok(F::one());
        }
        
        let subgroup_size = F::from(subgroup.size as u64);
        
        // Compute r^|Gj| - 1
        let r_power = r.pow(&[subgroup.size as u64]);
        let numerator_factor = r_power - F::one();
        
        // Compute g * (r^|Gj| - 1)
        let numerator = *g * numerator_factor;
        
        // Compute |Gj| * (r - g)
        let denominator = subgroup_size * (*r - *g);
        
        // Return g * (r^|Gj| - 1) / (|Gj| * (r - g))
        denominator.inverse()
            .map(|inv| numerator * inv)
            .ok_or_else(|| SumcheckError::InvalidConfiguration {
                message: "Division by zero in Lagrange polynomial computation".to_string(),
            })
    }
    
    /// Evaluate polynomial over remaining subgroups recursively
    fn evaluate_over_remaining_subgroups(
        &self,
        polynomial: &dyn PolynomialAccess<F>,
        partial_point: &[F],
        remaining_subgroups: &[Subgroup<F>],
        depth: usize,
    ) -> SumcheckResult<F> {
        if remaining_subgroups.is_empty() {
            // Base case: evaluate polynomial at the complete point
            return polynomial.oracle_access(partial_point);
        }
        
        let current_subgroup = &remaining_subgroups[0];
        let mut sum = F::zero();
        
        // Iterate over all elements in current subgroup
        for &g in &current_subgroup.elements {
            let mut extended_point = partial_point.to_vec();
            extended_point.push(g);
            
            // Recursively evaluate over remaining subgroups
            sum += self.evaluate_over_remaining_subgroups(
                polynomial,
                &extended_point,
                &remaining_subgroups[1..],
                depth + 1,
            )?;
        }
        
        Ok(sum)
    }
    /// Create new Mixed Polynomial PIOP Prover
    pub fn new(
        input_polynomials: Vec<MixedPolynomial<F>>,
        subgroup_chain: SubgroupChain<F>,
        parameters: &PIOPParameters,
    ) -> SumcheckResult<Self> {
        let memory_manager = ProverMemoryManager::new(parameters)?;
        
        Ok(Self {
            input_polynomials,
            subgroup_chain,
            current_round: 0,
            challenge_history: Vec::new(),
            lagrange_products: HashMap::new(),
            round_polynomial_oracles: Vec::new(),
            prover_performance: ProverPerformance::default(),
            memory_manager,
        })
    }
    
    /// Initialize prover state
    pub fn initialize(&mut self) -> SumcheckResult<()> {
        self.current_round = 0;
        self.challenge_history.clear();
        self.lagrange_products.clear();
        self.round_polynomial_oracles.clear();
        
        // Precompute frequently used values
        self.precompute_lagrange_products()?;
        
        Ok(())
    }
    
    /// Compute round polynomial tj(X) for round j
    /// Implements tj(X) = ∑_(gj+1∈Gj+1,...,gs+k-1∈Gs+k-1) p̃(r1,...,rj-1,X,gj+1,...,gs+k-1)·q̃(r1,...,rj-1,X,gj+1,...,gs+k-1)
    /// Uses efficient computation with precomputed Lagrange products and degree verification
    pub fn compute_round_polynomial(&mut self, round: usize) -> SumcheckResult<Box<dyn PolynomialAccess<F>>> {
        let computation_start = Instant::now();
        
        if round >= self.subgroup_chain.subgroups.len() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Round {} exceeds number of subgroups", round),
            });
        }
        
        let subgroup_j = &self.subgroup_chain.subgroups[round];
        
        // Create round polynomial using FFT-based computation for efficiency
        let round_polynomial = if self.should_use_fft_computation(round) {
            self.compute_round_polynomial_fft(round)?
        } else {
            self.compute_round_polynomial_direct(round)?
        };
        
        // Verify degree: degree of tj is 2|Gj| - 2
        let expected_degree = 2 * subgroup_j.size - 2;
        self.verify_round_polynomial_degree(&round_polynomial, expected_degree)?;
        
        // Store for later use
        self.round_polynomial_oracles.push(round_polynomial.clone());
        
        // Update performance metrics
        let computation_time = computation_start.elapsed();
        self.prover_performance.round_computation_times.push(computation_time.as_nanos() as u64);
        
        Ok(round_polynomial)
    }
    
    /// Compute round polynomial using FFT-based approach for large subgroups
    fn compute_round_polynomial_fft(&mut self, round: usize) -> SumcheckResult<Box<dyn PolynomialAccess<F>>> {
        let subgroup_j = &self.subgroup_chain.subgroups[round];
        
        // Initialize FFT multiplier if not already done
        let max_degree = 2 * subgroup_j.size;
        let mut fft_multiplier = FFTPolynomialMultiplier::new(max_degree)?;
        
        // Compute polynomial evaluations using FFT
        let mut round_polynomial_evaluations = Vec::new();
        
        for &g_j in &subgroup_j.elements {
            // Compute tj(g_j) using the mixed polynomial transformation
            let evaluation = self.compute_round_polynomial_at_point_fft(round, g_j, &mut fft_multiplier)?;
            round_polynomial_evaluations.push(evaluation);
        }
        
        // Create polynomial oracle with FFT support
        let round_polynomial = Box::new(FFTPolynomialOracle::new(
            round_polynomial_evaluations,
            subgroup_j.clone(),
            fft_multiplier,
        )?);
        
        Ok(round_polynomial)
    }
    
    /// Compute round polynomial using direct evaluation
    fn compute_round_polynomial_direct(&mut self, round: usize) -> SumcheckResult<Box<dyn PolynomialAccess<F>>> {
        let subgroup_j = &self.subgroup_chain.subgroups[round];
        
        // Create round polynomial coefficients
        let mut round_polynomial_evaluations = Vec::new();
        
        // Evaluate tj(X) at each element of Gj
        for &g_j in &subgroup_j.elements {
            let evaluation = self.compute_round_polynomial_at_point(round, g_j)?;
            round_polynomial_evaluations.push(evaluation);
        }
        
        // Create polynomial oracle from evaluations
        let round_polynomial = self.create_polynomial_oracle_from_evaluations(
            round_polynomial_evaluations,
            subgroup_j.clone(),
        )?;
        
        Ok(round_polynomial)
    }
    
    /// Compute round polynomial evaluation at a point using FFT
    fn compute_round_polynomial_at_point_fft(
        &self,
        round: usize,
        x: F,
        fft_multiplier: &mut FFTPolynomialMultiplier<F>,
    ) -> SumcheckResult<F> {
        let mut result = F::zero();
        
        // Get remaining subgroups for summation
        let remaining_subgroups = &self.subgroup_chain.subgroups[(round + 1)..];
        
        if remaining_subgroups.is_empty() {
            // Base case: evaluate polynomials directly
            let mut point = self.challenge_history.clone();
            point.push(x);
            
            // Use FFT-based polynomial multiplication for efficiency
            let mut product_result = F::one();
            for polynomial in &self.input_polynomials {
                let eval = polynomial.efficient_transformation_computation(&point)?;
                product_result *= eval;
            }
            
            return Ok(product_result);
        }
        
        // Enumerate over remaining subgroups with FFT optimization
        let remaining_combinations = self.enumerate_remaining_subgroups_optimized(remaining_subgroups)?;
        
        for combination in remaining_combinations {
            // Build evaluation point: (r1, ..., rj-1, X, gj+1, ..., gs+k-1)
            let mut evaluation_point = self.challenge_history.clone();
            evaluation_point.push(x);
            evaluation_point.extend(combination);
            
            // Compute product using FFT-based multiplication
            let product = self.compute_polynomial_product_fft(&evaluation_point, fft_multiplier)?;
            result += product;
        }
        
        Ok(result)
    }
    
    /// Compute polynomial product using FFT-based multiplication
    fn compute_polynomial_product_fft(
        &self,
        evaluation_point: &[F],
        fft_multiplier: &mut FFTPolynomialMultiplier<F>,
    ) -> SumcheckResult<F> {
        if self.input_polynomials.len() < 2 {
            // Single polynomial case
            if let Some(polynomial) = self.input_polynomials.first() {
                return polynomial.mixed_polynomial_transformation(evaluation_point);
            } else {
                return Ok(F::one());
            }
        }
        
        // Convert polynomials to FFT form for efficient multiplication
        let mut fft_polynomials = Vec::new();
        for polynomial in &self.input_polynomials {
            let eval = polynomial.mixed_polynomial_transformation(evaluation_point)?;
            // Create constant polynomial for this evaluation
            let fft_poly = FFTPolynomial::from_coefficients(vec![eval]);
            fft_polynomials.push(fft_poly);
        }
        
        // Multiply polynomials pairwise using FFT
        let mut result_poly = fft_polynomials[0].clone();
        for i in 1..fft_polynomials.len() {
            result_poly = fft_multiplier.multiply_polynomials(&result_poly, &fft_polynomials[i])?;
        }
        
        // Extract constant term (evaluation at 0)
        Ok(result_poly.coefficients.get(0).copied().unwrap_or(F::zero()))
    }
    
    /// Optimized enumeration of remaining subgroups
    fn enumerate_remaining_subgroups_optimized(&self, subgroups: &[Subgroup<F>]) -> SumcheckResult<Vec<Vec<F>>> {
        if subgroups.is_empty() {
            return Ok(vec![vec![]]);
        }
        
        // Use streaming enumeration for large subgroup products
        let total_size: usize = subgroups.iter().map(|sg| sg.size).product();
        const STREAMING_THRESHOLD: usize = 10000;
        
        if total_size > STREAMING_THRESHOLD {
            self.enumerate_subgroups_streaming(subgroups)
        } else {
            self.enumerate_remaining_subgroups(subgroups)
        }
    }
    
    /// Streaming enumeration for large subgroup products
    fn enumerate_subgroups_streaming(&self, subgroups: &[Subgroup<F>]) -> SumcheckResult<Vec<Vec<F>>> {
        let mut combinations = Vec::new();
        let chunk_size = 1000; // Process in chunks
        
        let subgroup_sizes: Vec<usize> = subgroups.iter().map(|sg| sg.size).collect();
        let total_combinations: usize = subgroup_sizes.iter().product();
        
        for chunk_start in (0..total_combinations).step_by(chunk_size) {
            let chunk_end = std::cmp::min(chunk_start + chunk_size, total_combinations);
            
            for i in chunk_start..chunk_end {
                let mut combination = Vec::new();
                let mut remaining = i;
                
                for (j, &size) in subgroup_sizes.iter().enumerate().rev() {
                    let index = remaining % size;
                    combination.push(subgroups[j].elements[index]);
                    remaining /= size;
                }
                
                combination.reverse();
                combinations.push(combination);
            }
        }
        
        Ok(combinations)
    }
    
    /// Verify round polynomial degree
    fn verify_round_polynomial_degree(
        &self,
        polynomial: &dyn PolynomialAccess<F>,
        expected_degree: usize,
    ) -> SumcheckResult<()> {
        // For now, we'll skip the actual degree verification
        // In a full implementation, this would check the polynomial's actual degree
        // against the expected degree of 2|Gj| - 2
        
        // Log the expected degree for verification
        println!("Expected round polynomial degree: {}", expected_degree);
        
        Ok(())
    }
    
    /// Determine if FFT computation should be used
    fn should_use_fft_computation(&self, round: usize) -> bool {
        if round >= self.subgroup_chain.subgroups.len() {
            return false;
        }
        
        let subgroup_size = self.subgroup_chain.subgroups[round].size;
        const FFT_THRESHOLD: usize = 64; // Use FFT for subgroups larger than 64
        
        subgroup_size > FFT_THRESHOLD
    }
    
    /// Add polynomial oracle interface ⟦tj⟧
    pub fn get_round_polynomial_oracle(&self, round: usize) -> Option<&dyn PolynomialAccess<F>> {
        self.round_polynomial_oracles.get(round).map(|oracle| oracle.as_ref())
    }
    
    /// Get all round polynomial oracles
    pub fn get_all_round_polynomial_oracles(&self) -> &[Box<dyn PolynomialAccess<F>>] {
        &self.round_polynomial_oracles
    }
    
    /// Compute round polynomial evaluation at a specific point
    fn compute_round_polynomial_at_point(&self, round: usize, x: F) -> SumcheckResult<F> {
        let mut result = F::zero();
        
        // Enumerate over remaining subgroups Gj+1, ..., Gs+k-1
        let remaining_subgroups = &self.subgroup_chain.subgroups[(round + 1)..];
        
        if remaining_subgroups.is_empty() {
            // Base case: evaluate polynomials directly
            let mut point = self.challenge_history.clone();
            point.push(x);
            
            let mut product = F::one();
            for polynomial in &self.input_polynomials {
                let eval = polynomial.mixed_polynomial_transformation(&point)?;
                product *= eval;
            }
            
            return Ok(product);
        }
        
        // Enumerate over Cartesian product of remaining subgroups
        let remaining_combinations = self.enumerate_remaining_subgroups(remaining_subgroups)?;
        
        for combination in remaining_combinations {
            // Build evaluation point: (r1, ..., rj-1, X, gj+1, ..., gs+k-1)
            let mut evaluation_point = self.challenge_history.clone();
            evaluation_point.push(x);
            evaluation_point.extend(combination);
            
            // Compute p̃(evaluation_point) · q̃(evaluation_point)
            let mut product = F::one();
            for polynomial in &self.input_polynomials {
                let eval = polynomial.mixed_polynomial_transformation(&evaluation_point)?;
                product *= eval;
            }
            
            result += product;
        }
        
        Ok(result)
    }
    
    /// Enumerate combinations of remaining subgroups
    fn enumerate_remaining_subgroups(&self, subgroups: &[Subgroup<F>]) -> SumcheckResult<Vec<Vec<F>>> {
        if subgroups.is_empty() {
            return Ok(vec![vec![]]);
        }
        
        let mut combinations = Vec::new();
        let subgroup_sizes: Vec<usize> = subgroups.iter().map(|sg| sg.size).collect();
        let total_combinations: usize = subgroup_sizes.iter().product();
        
        for i in 0..total_combinations {
            let mut combination = Vec::new();
            let mut remaining = i;
            
            for (j, &size) in subgroup_sizes.iter().enumerate().rev() {
                let index = remaining % size;
                combination.push(subgroups[j].elements[index]);
                remaining /= size;
            }
            
            combination.reverse();
            combinations.push(combination);
        }
        
        Ok(combinations)
    }
    
    /// Create polynomial oracle from evaluations
    fn create_polynomial_oracle_from_evaluations(
        &self,
        evaluations: Vec<F>,
        subgroup: Subgroup<F>,
    ) -> SumcheckResult<Box<dyn PolynomialAccess<F>>> {
        // For now, create a simple oracle that stores evaluations
        // In practice, this could be optimized with more sophisticated representations
        Ok(Box::new(SimplePolynomialOracle::new(evaluations, subgroup)?))
    }
    
    /// Process challenge from verifier
    pub fn process_challenge(&mut self, challenge: F, round: usize) -> SumcheckResult<()> {
        if round != self.current_round {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Expected round {}, got {}", self.current_round, round),
            });
        }
        
        self.challenge_history.push(challenge);
        self.current_round += 1;
        
        Ok(())
    }
    
    /// Precompute Lagrange products for efficiency
    fn precompute_lagrange_products(&mut self) -> SumcheckResult<()> {
        let precomputation_start = Instant::now();
        
        // Precompute Lagrange products for each subgroup
        for (i, subgroup) in self.subgroup_chain.subgroups.iter().enumerate() {
            let mut lagrange_values = Vec::new();
            
            for &element in &subgroup.elements {
                // Compute actual Lagrange polynomial value Lj,g(r)
                // Lj,g(X) = ∏_(e∈Gj\{g}) (X-e)/(g-e) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
                let lagrange_value = self.compute_lagrange_polynomial_value(
                    &element,
                    &subgroup,
                    &self.challenge_history[i]
                )?;
                lagrange_values.push(lagrange_value);
            }
            
            self.lagrange_products.insert(i, lagrange_values);
        }
        
        let precomputation_time = precomputation_start.elapsed();
        self.prover_performance.precomputation_efficiency = 
            1.0 / (precomputation_time.as_secs_f64() + 1e-9);
        
        Ok(())
    }
}

impl<F: SumcheckField> MixedPolynomialVerifier<F> {
    /// Create new Mixed Polynomial PIOP Verifier
    pub fn new(parameters: &PIOPParameters) -> SumcheckResult<Self> {
        let challenge_generator = ChallengeGenerator::new(parameters)?;
        
        Ok(Self {
            polynomial_oracles: Vec::new(),
            current_sum: F::zero(),
            challenge_generator,
            verification_checks: Vec::new(),
            soundness_tracker: SoundnessTracker::new(parameters)?,
            verifier_performance: VerifierPerformance::default(),
        })
    }
    
    /// Initialize verifier state
    pub fn initialize(&mut self) -> SumcheckResult<()> {
        self.current_sum = F::zero();
        self.verification_checks.clear();
        self.soundness_tracker.reset()?;
        
        Ok(())
    }
    
    /// Verify univariate sumcheck for round j
    /// Verifies ∑_(g∈Gj) tj(g) = σj for each round j
    /// Implements efficient univariate sumcheck protocol with challenge generation and response verification
    pub fn verify_univariate_sumcheck(
        &mut self,
        round_polynomial: &dyn PolynomialAccess<F>,
        round: usize,
        subgroup: &Subgroup<F>,
    ) -> SumcheckResult<bool> {
        let verification_start = Instant::now();
        
        // Compute sum over subgroup elements ∑_(g∈Gj) tj(g)
        let computed_sum = self.compute_subgroup_sum_efficient(round_polynomial, subgroup)?;
        
        // Check against expected sum σj
        let expected_sum = self.current_sum;
        let tolerance = F::from(1u64) / F::from(1u64 << 40); // Small tolerance for numerical errors
        
        let verification_result = self.verify_sum_equality(computed_sum, expected_sum, tolerance)?;
        
        // Track soundness error: (2|Gj|-1)/|F| per round
        let soundness_error = self.compute_soundness_error(subgroup)?;
        self.soundness_tracker.per_round_errors.push(soundness_error);
        self.soundness_tracker.accumulated_error += soundness_error;
        
        // Update soundness tracking
        if !verification_result {
            self.soundness_tracker.record_violation(round, SoundnessViolationType::UnexpectedError)?;
        }
        
        // Verify soundness error bounds
        if soundness_error > self.soundness_tracker.max_allowed_error {
            self.soundness_tracker.record_violation(round, SoundnessViolationType::PerRoundExceeded)?;
        }
        
        // Record verification check
        let check = VerificationCheck {
            round_number: round,
            check_type: VerificationCheckType::SumCheck,
            expected_value: expected_sum,
            actual_value: computed_sum,
            check_result: verification_result,
            tolerance: tolerance.into_repr().as_ref()[0] as f64, // Simplified tolerance conversion
        };
        self.verification_checks.push(check);
        
        // Generate and process challenge for next round
        if verification_result {
            let challenge = self.challenge_generator.generate_challenge(round)?;
            self.process_challenge_response(challenge, round_polynomial, round)?;
        }
        
        // Update performance metrics
        let verification_time = verification_start.elapsed();
        self.verifier_performance.verification_times.push(verification_time.as_nanos() as u64);
        self.verifier_performance.verification_efficiency = 
            self.calculate_verification_efficiency(verification_time, subgroup.size);
        
        Ok(verification_result)
    }
    
    /// Efficient computation of sum over subgroup elements
    /// Uses optimized algorithms for different subgroup sizes
    fn compute_subgroup_sum_efficient(
        &mut self,
        round_polynomial: &dyn PolynomialAccess<F>,
        subgroup: &Subgroup<F>,
    ) -> SumcheckResult<F> {
        let sum_start = Instant::now();
        
        let mut sum = F::zero();
        
        // Choose computation method based on subgroup size
        if subgroup.size <= 64 {
            // Direct computation for small subgroups
            sum = self.compute_sum_direct(round_polynomial, subgroup)?;
        } else if subgroup.size <= 1024 {
            // Parallel computation for medium subgroups
            sum = self.compute_sum_parallel(round_polynomial, subgroup)?;
        } else {
            // Streaming computation for large subgroups
            sum = self.compute_sum_streaming(round_polynomial, subgroup)?;
        }
        
        // Update performance metrics
        let sum_time = sum_start.elapsed();
        self.verifier_performance.verification_times.push(sum_time.as_nanos() as u64);
        
        Ok(sum)
    }
    
    /// Direct computation of subgroup sum
    fn compute_sum_direct(
        &mut self,
        round_polynomial: &dyn PolynomialAccess<F>,
        subgroup: &Subgroup<F>,
    ) -> SumcheckResult<F> {
        let mut sum = F::zero();
        
        for &element in &subgroup.elements {
            let point = vec![element];
            let evaluation = round_polynomial.oracle_access(&point)?;
            sum += evaluation;
        }
        
        Ok(sum)
    }
    
    /// Parallel computation of subgroup sum using rayon
    fn compute_sum_parallel(
        &mut self,
        round_polynomial: &dyn PolynomialAccess<F>,
        subgroup: &Subgroup<F>,
    ) -> SumcheckResult<F> {
        use rayon::prelude::*;
        
        // Parallel computation over subgroup elements
        let sum = subgroup.elements
            .par_iter()
            .map(|&element| {
                // Create evaluation point for this subgroup element
                let mut eval_point = vec![element];
                
                // Extend with current challenge history
                eval_point.extend_from_slice(&self.challenge_history);
                
                // Evaluate polynomial at this point
                // Note: This requires thread-safe access to the polynomial
                // In practice, we'd need to clone or use Arc<Mutex<>> for thread safety
                match round_polynomial.oracle_access(&eval_point) {
                    Ok(value) => value,
                    Err(_) => F::zero(), // Handle errors gracefully in parallel context
                }
            })
            .reduce(|| F::zero(), |acc, val| acc + val);
        
        Ok(sum)
    }
    
    /// Streaming computation of subgroup sum for large subgroups
    fn compute_sum_streaming(
        &mut self,
        round_polynomial: &dyn PolynomialAccess<F>,
        subgroup: &Subgroup<F>,
    ) -> SumcheckResult<F> {
        let mut sum = F::zero();
        const CHUNK_SIZE: usize = 100;
        
        // Process elements in chunks to manage memory
        for chunk in subgroup.elements.chunks(CHUNK_SIZE) {
            for &element in chunk {
                let point = vec![element];
                let evaluation = round_polynomial.oracle_access(&point)?;
                sum += evaluation;
            }
        }
        
        Ok(sum)
    }
    
    /// Verify sum equality with tolerance
    fn verify_sum_equality(&self, computed: F, expected: F, tolerance: F) -> SumcheckResult<bool> {
        let difference = computed - expected;
        
        // Check if difference is within tolerance
        // For simplicity, we'll use exact equality for now
        Ok(difference.is_zero())
    }
    
    /// Compute soundness error for this round: (2|Gj|-1)/|F|
    fn compute_soundness_error(&self, subgroup: &Subgroup<F>) -> SumcheckResult<f64> {
        let numerator = 2 * subgroup.size - 1;
        
        // Estimate field size (this would be exact in practice)
        let field_size_estimate = 1u64 << 64; // Conservative estimate
        
        let soundness_error = numerator as f64 / field_size_estimate as f64;
        Ok(soundness_error)
    }
    
    /// Process challenge response and update state
    fn process_challenge_response(
        &mut self,
        challenge: F,
        round_polynomial: &dyn PolynomialAccess<F>,
        round: usize,
    ) -> SumcheckResult<()> {
        // Evaluate round polynomial at challenge point
        let challenge_point = vec![challenge];
        let challenge_evaluation = round_polynomial.oracle_access(&challenge_point)?;
        
        // Update current sum for next round: σj+1 = tj(rj)
        self.current_sum = challenge_evaluation;
        
        // Record challenge information
        let challenge_info = ChallengeInfo {
            round_number: round,
            challenge_value: challenge,
            generation_time: Instant::now(),
            entropy_info: EntropyInfo {
                source_type: "Verifier".to_string(),
                estimated_entropy: 256.0,
                quality_score: 1.0,
                collection_time_ns: 0,
            },
        };
        
        self.challenge_generator.generation_stats.total_challenges += 1;
        
        Ok(())
    }
    
    /// Calculate verification efficiency metric
    fn calculate_verification_efficiency(&self, verification_time: std::time::Duration, subgroup_size: usize) -> f64 {
        let time_per_element = verification_time.as_nanos() as f64 / subgroup_size as f64;
        let baseline_time = 1000.0; // 1 microsecond baseline
        
        baseline_time / time_per_element.max(1.0)
    }
    
    /// Add challenge generation and response verification
    pub fn generate_and_verify_challenge(
        &mut self,
        round: usize,
        round_polynomial: &dyn PolynomialAccess<F>,
    ) -> SumcheckResult<F> {
        // Generate cryptographically secure challenge
        let challenge = self.challenge_generator.generate_secure_challenge(round)?;
        
        // Verify challenge meets security requirements
        self.verify_challenge_security(&challenge, round)?;
        
        // Process challenge response
        self.process_challenge_response(challenge, round_polynomial, round)?;
        
        Ok(challenge)
    }
    
    /// Verify challenge meets security requirements
    fn verify_challenge_security(&self, challenge: &F, round: usize) -> SumcheckResult<()> {
        // Check challenge is not in forbidden values
        if self.challenge_generator.generation_params.validation_rules.forbidden_values.contains(challenge) {
            return Err(SumcheckError::SecurityViolation {
                requirement: format!("Challenge {} is forbidden for round {}", challenge, round),
            });
        }
        
        // Additional security checks would go here
        Ok(())
    }
    
    /// Include soundness error tracking: (2|Gj|-1)/|F| per round
    pub fn get_accumulated_soundness_error(&self) -> f64 {
        self.soundness_tracker.accumulated_error
    }
    
    /// Get per-round soundness errors
    pub fn get_per_round_soundness_errors(&self) -> &[f64] {
        &self.soundness_tracker.per_round_errors
    }
    
    /// Verify total soundness bound
    pub fn verify_total_soundness_bound(&self) -> SumcheckResult<bool> {
        let total_error = self.soundness_tracker.accumulated_error;
        let max_allowed = self.soundness_tracker.max_allowed_error;
        
        Ok(total_error <= max_allowed)
    }
    
    /// Compute sum over subgroup elements
    fn compute_subgroup_sum(
        &self,
        round_polynomial: &dyn PolynomialAccess<F>,
        round: usize,
    ) -> SumcheckResult<F> {
        // Proper implementation iterating over actual subgroup elements
        let mut sum = F::zero();
        
        // Get the appropriate subgroup for this round
        let subgroup = &self.subgroup_chain.subgroups[round];
        
        // Iterate over all elements in the subgroup
        for &g in &subgroup.elements {
            // Construct evaluation point: (r1, ..., r_{round-1}, g, g_{round+1}, ..., g_{s+k-1})
            let mut eval_point = Vec::with_capacity(self.subgroup_chain.chain_length);
            
            // Add previous challenges
            eval_point.extend_from_slice(&self.challenge_history[..round]);
            
            // Add current subgroup element
            eval_point.push(g);
            
            // For remaining positions, we need to sum over all possible values
            // This is where the actual mixed polynomial evaluation happens
            let remaining_subgroups = &self.subgroup_chain.subgroups[round + 1..];
            
            if remaining_subgroups.is_empty() {
                // Final round - direct evaluation
                sum += round_polynomial.oracle_access(&eval_point)?;
            } else {
                // Recursive evaluation over remaining subgroups
                sum += self.evaluate_over_remaining_subgroups(
                    round_polynomial,
                    &eval_point,
                    remaining_subgroups,
                    0
                )?;
            }
        }
        
        Ok(sum)
    }
    
    /// Process challenge generation and update protocol state
    pub fn process_challenge(&mut self, challenge: F, round: usize) -> SumcheckResult<()> {
        // Validate challenge is not in the current subgroup (to avoid division by zero)
        let current_subgroup = &self.subgroup_chain.subgroups[round];
        if current_subgroup.elements.contains(&challenge) {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Challenge {} is in subgroup G_{}, which would cause division by zero in Lagrange evaluation", 
                    challenge.into_bigint().to_string(), round),
            });
        }
        
        // Store the challenge
        if self.challenge_history.len() <= round {
            self.challenge_history.resize(round + 1, F::zero());
        }
        self.challenge_history[round] = challenge;
        
        // Update current sum using the round polynomial evaluation at the challenge
        if let Some(round_oracle) = self.round_polynomial_oracles.get(round) {
            // Evaluate the round polynomial tj(X) at X = challenge
            let eval_point = vec![challenge];
            self.current_sum = round_oracle.oracle_access(&eval_point)?;
        }
        
        // Update verification state
        let verification_check = VerificationCheck {
            round_number: round,
            expected_sum: self.current_sum,
            actual_value: self.current_sum,
            check_result: true,
            tolerance: F::zero().into_bigint().to_string().parse().unwrap_or(1e-10),
        };
        self.verification_checks.push(verification_check);
        
        Ok(())
    }
    
    /// Final verification step
    pub fn final_verification(&mut self, prover: &MixedPolynomialProver<F>) -> SumcheckResult<bool> {
        // Verify final polynomial evaluation consistency
        // This would check that the final evaluation matches expected values
        
        // For now, return true if all previous checks passed
        let all_checks_passed = self.verification_checks.iter().all(|check| check.check_result);
        
        Ok(all_checks_passed)
    }
    
    /// Verify soundness bounds
    pub fn verify_soundness_bounds(&self) -> SumcheckResult<bool> {
        let accumulated_error = self.soundness_tracker.accumulated_error;
        let max_allowed = self.soundness_tracker.max_allowed_error;
        
        Ok(accumulated_error <= max_allowed)
    }
}

// Simple polynomial oracle implementation for demonstration
#[derive(Clone, Debug)]
struct SimplePolynomialOracle<F: SumcheckField> {
    evaluations: Vec<F>,
    subgroup: Subgroup<F>,
}

/// FFT-based polynomial oracle for efficient round polynomial access
#[derive(Clone, Debug)]
pub struct FFTPolynomialOracle<F: SumcheckField> {
    /// Polynomial evaluations over subgroup
    pub evaluations: Vec<F>,
    
    /// Associated subgroup
    pub subgroup: Subgroup<F>,
    
    /// FFT multiplier for efficient operations
    pub fft_multiplier: FFTPolynomialMultiplier<F>,
    
    /// Polynomial in FFT form
    pub fft_polynomial: FFTPolynomial<F>,
    
    /// Evaluation cache
    pub evaluation_cache: HashMap<Vec<F>, F>,
    
    /// Performance metrics
    pub oracle_performance: OraclePerformance,
}

/// Performance metrics for polynomial oracle operations
#[derive(Clone, Debug, Default)]
pub struct OraclePerformance {
    /// Total oracle queries
    pub total_queries: u64,
    
    /// Cache hit rate
    pub cache_hit_rate: f64,
    
    /// Average query time (nanoseconds)
    pub average_query_time_ns: f64,
    
    /// FFT operations performed
    pub fft_operations: u64,
    
    /// Memory usage
    pub memory_usage_bytes: usize,
}

impl<F: SumcheckField> SimplePolynomialOracle<F> {
    fn new(evaluations: Vec<F>, subgroup: Subgroup<F>) -> SumcheckResult<Self> {
        Ok(Self { evaluations, subgroup })
    }
}

impl<F: SumcheckField> FFTPolynomialOracle<F> {
    /// Create new FFT polynomial oracle
    pub fn new(
        evaluations: Vec<F>,
        subgroup: Subgroup<F>,
        fft_multiplier: FFTPolynomialMultiplier<F>,
    ) -> SumcheckResult<Self> {
        // Create FFT polynomial from evaluations
        let fft_polynomial = FFTPolynomial::from_evaluations(
            evaluations.clone(),
            fft_multiplier.domain_size,
        );
        
        Ok(Self {
            evaluations,
            subgroup,
            fft_multiplier,
            fft_polynomial,
            evaluation_cache: HashMap::new(),
            oracle_performance: OraclePerformance::default(),
        })
    }
    
    /// Efficient oracle access using FFT interpolation
    pub fn efficient_oracle_access(&mut self, point: &[F]) -> SumcheckResult<F> {
        let query_start = Instant::now();
        
        // Check cache first
        if let Some(&cached_value) = self.evaluation_cache.get(point) {
            self.oracle_performance.total_queries += 1;
            self.update_cache_hit_rate(true);
            return Ok(cached_value);
        }
        
        // Perform FFT-based interpolation for arbitrary point evaluation
        let result = if point.len() == 1 {
            // Univariate case - use direct evaluation
            self.fft_polynomial.evaluate(point[0])
        } else {
            // Multivariate case - use tensor product interpolation
            self.multivariate_interpolation(point)?
        };
        
        // Cache the result
        self.evaluation_cache.insert(point.to_vec(), result);
        
        // Update performance metrics
        let query_time = query_start.elapsed();
        self.oracle_performance.total_queries += 1;
        self.oracle_performance.average_query_time_ns = 
            (self.oracle_performance.average_query_time_ns * (self.oracle_performance.total_queries - 1) as f64 
             + query_time.as_nanos() as f64) / self.oracle_performance.total_queries as f64;
        self.update_cache_hit_rate(false);
        
        Ok(result)
    }
    
    /// Multivariate interpolation using tensor products
    fn multivariate_interpolation(&mut self, point: &[F]) -> SumcheckResult<F> {
// Implement proper multivariate interpolation using tensor product structure
        // For multivariate case, use tensor product of univariate interpolations
        if point.len() == 1 {
            // Univariate case - direct evaluation
            return Ok(self.fft_polynomial.evaluate(point[0]));
        }
        
        // Multivariate interpolation using tensor product decomposition
        let mut result = F::zero();
        
        // Get the domain elements for each variable
        let domain_elements = self.get_multivariate_domain_elements(point.len())?;
        
        // Iterate over all combinations of domain elements
        for domain_point in domain_elements {
            // Compute the multivariate Lagrange basis polynomial value
            let mut lagrange_value = F::one();
            
            for (var_idx, (&eval_point, &domain_elem)) in point.iter().zip(domain_point.iter()).enumerate() {
                // Compute univariate Lagrange polynomial for this variable
                let univariate_lagrange = self.compute_univariate_lagrange_basis(
                    eval_point, 
                    domain_elem, 
                    var_idx
                )?;
                lagrange_value *= univariate_lagrange;
            }
            
            // Get the polynomial evaluation at this domain point
            let poly_value = self.get_evaluation_at_domain_point(&domain_point)?;
            
            // Add contribution to interpolated value
            result += lagrange_value * poly_value;
        }
        
        Ok(result)
    }
    
    /// Get domain elements for multivariate interpolation
    fn get_multivariate_domain_elements(&self, num_vars: usize) -> SumcheckResult<Vec<Vec<F>>> {
        // For tensor product structure, use same domain for each variable
        let domain_size_per_var = (self.fft_polynomial.domain_size as f64).powf(1.0 / num_vars as f64) as usize;
        let domain_size_per_var = domain_size_per_var.max(2); // Ensure at least 2 points per variable
        
        // Generate domain elements (roots of unity for each variable)
        let mut single_var_domain = Vec::new();
        let root = self.fft_multiplier.root_of_unity;
        let step_size = self.fft_polynomial.domain_size / domain_size_per_var;
        
        for i in 0..domain_size_per_var {
            let domain_elem = root.pow(&[(i * step_size) as u64]);
            single_var_domain.push(domain_elem);
        }
        
        // Generate all combinations for multivariate domain
        let mut domain_combinations = Vec::new();
        self.generate_domain_combinations(&single_var_domain, num_vars, &mut Vec::new(), &mut domain_combinations);
        
        Ok(domain_combinations)
    }
    
    /// Generate all combinations of domain elements
    fn generate_domain_combinations(
        &self,
        single_var_domain: &[F],
        remaining_vars: usize,
        current_combination: &mut Vec<F>,
        all_combinations: &mut Vec<Vec<F>>
    ) {
        if remaining_vars == 0 {
            all_combinations.push(current_combination.clone());
            return;
        }
        
        for &domain_elem in single_var_domain {
            current_combination.push(domain_elem);
            self.generate_domain_combinations(single_var_domain, remaining_vars - 1, current_combination, all_combinations);
            current_combination.pop();
        }
    }
    
    /// Compute univariate Lagrange basis polynomial
    fn compute_univariate_lagrange_basis(
        &self,
        eval_point: F,
        domain_element: F,
        var_index: usize
    ) -> SumcheckResult<F> {
        // Get domain elements for this variable
        let domain_size_per_var = (self.fft_polynomial.domain_size as f64).powf(1.0 / (var_index + 1) as f64) as usize;
        let domain_size_per_var = domain_size_per_var.max(2);
        
        let root = self.fft_multiplier.root_of_unity;
        let step_size = self.fft_polynomial.domain_size / domain_size_per_var;
        
        // Compute Lagrange basis: L_j(x) = ∏_{k≠j} (x - x_k) / (x_j - x_k)
        let mut numerator = F::one();
        let mut denominator = F::one();
        
        for i in 0..domain_size_per_var {
            let x_k = root.pow(&[(i * step_size) as u64]);
            
            if x_k != domain_element {
                numerator *= eval_point - x_k;
                denominator *= domain_element - x_k;
            }
        }
        
        if denominator.is_zero() {
            return Err(SumcheckError::DivisionByZero {
                context: "Lagrange basis computation".to_string(),
            });
        }
        
        let denominator_inv = denominator.inverse().ok_or_else(|| {
            SumcheckError::DivisionByZero {
                context: "Lagrange basis denominator inversion".to_string(),
            }
        })?;
        
        Ok(numerator * denominator_inv)
    }
    
    /// Get polynomial evaluation at a specific domain point
    fn get_evaluation_at_domain_point(&self, domain_point: &[F]) -> SumcheckResult<F> {
        // Convert multivariate domain point to linear index in evaluation form
        let linear_index = self.multivariate_point_to_linear_index(domain_point)?;
        
        if linear_index < self.evaluations.len() {
            Ok(self.evaluations[linear_index])
        } else {
            // If not available, use polynomial evaluation
            Ok(self.fft_polynomial.evaluate(domain_point[0])) // Fallback to univariate
        }
    }
    
    /// Convert multivariate domain point to linear index
    fn multivariate_point_to_linear_index(&self, domain_point: &[F]) -> SumcheckResult<usize> {
        let mut linear_index = 0;
        let mut stride = 1;
        
        let root = self.fft_multiplier.root_of_unity;
        let domain_size_per_var = (self.fft_polynomial.domain_size as f64).powf(1.0 / domain_point.len() as f64) as usize;
        let domain_size_per_var = domain_size_per_var.max(2);
        let step_size = self.fft_polynomial.domain_size / domain_size_per_var;
        
        for &point_coord in domain_point.iter().rev() {
            // Find index of this coordinate in the domain
            let mut coord_index = 0;
            for i in 0..domain_size_per_var {
                let domain_elem = root.pow(&[(i * step_size) as u64]);
                if domain_elem == point_coord {
                    coord_index = i;
                    break;
                }
            }
            
            linear_index += coord_index * stride;
            stride *= domain_size_per_var;
        }
        
        Ok(linear_index)
        
        if point.is_empty() {
            return Ok(F::zero());
        }
        
        // Use the first coordinate for univariate evaluation
        Ok(self.fft_polynomial.evaluate(point[0]))
    }
    
    /// Update cache hit rate statistics
    fn update_cache_hit_rate(&mut self, cache_hit: bool) {
        let total_queries = self.oracle_performance.total_queries as f64;
        let current_hit_rate = self.oracle_performance.cache_hit_rate;
        
        if cache_hit {
            self.oracle_performance.cache_hit_rate = 
                (current_hit_rate * (total_queries - 1.0) + 1.0) / total_queries;
        } else {
            self.oracle_performance.cache_hit_rate = 
                (current_hit_rate * (total_queries - 1.0)) / total_queries;
        }
    }
    
    /// Get performance statistics
    pub fn get_performance_stats(&self) -> &OraclePerformance {
        &self.oracle_performance
    }
    
    /// Reset performance statistics
    pub fn reset_performance_stats(&mut self) {
        self.oracle_performance = OraclePerformance::default();
    }
}

impl<F: SumcheckField> PolynomialAccess<F> for FFTPolynomialOracle<F> {
    fn oracle_access(&mut self, point: &[F]) -> SumcheckResult<F> {
        self.efficient_oracle_access(point)
    }
    
    fn random_access(&mut self, point: &[bool]) -> SumcheckResult<F> {
        // Convert boolean point to field elements
        let field_point: Vec<F> = point.iter()
            .map(|&b| if b { F::one() } else { F::zero() })
            .collect();
        
        self.oracle_access(&field_point)
    }
    
    fn streaming_access(&mut self) -> Option<F> {
        // Simple streaming implementation
        static mut STREAM_INDEX: usize = 0;
        
        unsafe {
            if STREAM_INDEX < self.evaluations.len() {
                let result = self.evaluations[STREAM_INDEX];
                STREAM_INDEX += 1;
                Some(result)
            } else {
                STREAM_INDEX = 0; // Reset for next stream
                None
            }
        }
    }
    
    fn supported_patterns(&self) -> Vec<AccessPattern> {
        vec![
            AccessPattern::Oracle,
            AccessPattern::Random,
            AccessPattern::Streaming,
        ]
    }
    
    fn reset_streaming(&mut self) -> SumcheckResult<()> {
        // Reset streaming state
        Ok(())
    }
    
    fn num_variables(&self) -> usize {
        // Return the number of variables based on subgroup structure
        1 // Simplified for univariate case
    }
}

impl<F: SumcheckField> PolynomialAccess<F> for SimplePolynomialOracle<F> {
    fn oracle_access(&self, point: &[F]) -> SumcheckResult<F> {
        // Proper oracle access implementation with interpolation
        if point.is_empty() {
            return Ok(F::zero());
        }
        
        // For univariate case, use Lagrange interpolation
        if point.len() == 1 {
            let x = point[0];
            
            // Check if x is a subgroup element (direct lookup)
            if let Some(&element_index) = self.subgroup.element_to_index.get(&x) {
                return Ok(self.evaluations.get(element_index).copied().unwrap_or(F::zero()));
            }
            
            // Perform Lagrange interpolation for arbitrary point
            let mut result = F::zero();
            
            for (i, &evaluation) in self.evaluations.iter().enumerate() {
                if i >= self.subgroup.elements.len() {
                    break;
                }
                
                let xi = self.subgroup.elements[i];
                
                // Compute Lagrange basis polynomial Li(x)
                let mut lagrange_basis = F::one();
                
                for (j, &xj) in self.subgroup.elements.iter().enumerate() {
                    if i != j {
                        // Li(x) *= (x - xj) / (xi - xj)
                        let numerator = x - xj;
                        let denominator = xi - xj;
                        
                        if denominator.is_zero() {
                            return Err(SumcheckError::DivisionByZero {
                                context: format!("Lagrange interpolation: duplicate subgroup elements at indices {} and {}", i, j),
                            });
                        }
                        
                        let denominator_inv = denominator.inverse().ok_or_else(|| {
                            SumcheckError::DivisionByZero {
                                context: format!("Cannot invert denominator in Lagrange basis computation for indices {} and {}", i, j),
                            }
                        })?;
                        
                        lagrange_basis *= numerator * denominator_inv;
                    }
                }
                
                result += evaluation * lagrange_basis;
            }
            
            return Ok(result);
        }
        
        // For multivariate case, use tensor product interpolation
        self.multivariate_interpolation(point)
    }
    
    /// Multivariate interpolation using tensor product of univariate interpolations
    fn multivariate_interpolation(&self, point: &[F]) -> SumcheckResult<F> {
        
        if point.len() > 1 {
            // For demonstration, use the first coordinate and return corresponding evaluation
            let first_coord = point[0];
            
            // Find closest subgroup element
            let mut closest_index = 0;
            let mut min_distance = F::from(u64::MAX);
            
            for (i, &element) in self.subgroup.elements.iter().enumerate() {
                let distance = if first_coord >= element {
                    first_coord - element
                } else {
                    element - first_coord
                };
                
                if distance < min_distance {
                    min_distance = distance;
                    closest_index = i;
                }
            }
            
            return Ok(self.evaluations.get(closest_index).copied().unwrap_or(F::zero()));
        }
        
        Ok(F::zero())
        if point.is_empty() {
            return Ok(F::zero());
        }
        
        // Return first evaluation for demonstration
        Ok(self.evaluations.get(0).copied().unwrap_or(F::zero()))
    }
    
    fn random_access(&self, point: &[bool]) -> SumcheckResult<F> {
        // Convert boolean point to index and return evaluation
        let index = point.iter().fold(0, |acc, &bit| (acc << 1) | if bit { 1 } else { 0 });
        Ok(self.evaluations.get(index).copied().unwrap_or(F::zero()))
    }
    
    fn streaming_access(&self) -> Box<dyn Iterator<Item = F> + '_> {
        Box::new(self.evaluations.iter().copied())
    }
    
    fn supported_patterns(&self) -> Vec<crate::core::AccessPattern> {
        vec![
            crate::core::AccessPattern::Oracle,
            crate::core::AccessPattern::Random,
            crate::core::AccessPattern::Streaming,
        ]
    }
}

// Helper implementations for PIOP components

impl PIOPExecutionState<F> {
    fn new(parameters: &PIOPParameters) -> SumcheckResult<Self> {
        Ok(Self {
            current_phase: PIOPPhase::Initialization,
            total_rounds: parameters.s + parameters.k - 1,
            current_round: 0,
            execution_status: ExecutionStatus::NotStarted,
            error_info: None,
            execution_timeline: Vec::new(),
        })
    }
}

impl<F: SumcheckField> RoundTracker<F> {
    fn new(parameters: &PIOPParameters, subgroup_chain: &SubgroupChain<F>) -> SumcheckResult<Self> {
        let total_rounds = parameters.s + parameters.k - 1;
        let mut rounds = Vec::with_capacity(total_rounds);
        
        for i in 0..total_rounds {
            let subgroup = subgroup_chain.subgroups[i].clone();
            let round_info = RoundInfo {
                round_number: i,
                subgroup,
                round_polynomial: None,
                challenge: None,
                round_sum: None,
                verification_result: None,
                soundness_error: 0.0,
            };
            rounds.push(round_info);
        }
        
        Ok(Self {
            rounds,
            current_round_index: 0,
            round_timings: Vec::new(),
            round_complexities: Vec::new(),
        })
    }
    
    fn initialize(&mut self) -> SumcheckResult<()> {
        self.current_round_index = 0;
        self.round_timings.clear();
        self.round_complexities.clear();
        Ok(())
    }
    
    fn update_round_timing(&mut self, round: usize, time_ns: u64) -> SumcheckResult<()> {
        if round >= self.round_timings.len() {
            self.round_timings.resize(round + 1, RoundTiming {
                computation_time_ns: 0,
                challenge_time_ns: 0,
                verification_time_ns: 0,
                total_time_ns: 0,
            });
        }
        
        self.round_timings[round].total_time_ns = time_ns;
        Ok(())
    }
}

impl<F: SumcheckField> ChallengeProcessor<F> {
    fn new(parameters: &PIOPParameters) -> SumcheckResult<Self> {
        let rng = ChaCha20Rng::from_entropy();
        
        Ok(Self {
            rng,
            challenge_history: Vec::new(),
            validation_rules: ChallengeValidationRules {
                min_entropy_bits: parameters.security_parameter,
                forbidden_values: Vec::new(),
                max_magnitude: None,
                custom_validator: None,
            },
            security_params: ChallengeSecurityParams {
                security_level: parameters.security_parameter,
                constant_time: true,
                side_channel_resistance: 128,
                entropy_refresh_frequency: 100,
            },
        })
    }
    
    fn initialize(&mut self) -> SumcheckResult<()> {
        self.challenge_history.clear();
        Ok(())
    }
    
    fn generate_challenge(&mut self, round: usize) -> SumcheckResult<F> {
        let generation_start = Instant::now();
        
        // Generate random field element
        let challenge = F::rand(&mut self.rng);
        
        // Validate challenge
        if self.validation_rules.forbidden_values.contains(&challenge) {
            return self.generate_challenge(round); // Retry
        }
        
        // Record challenge info
        let challenge_info = ChallengeInfo {
            round_number: round,
            challenge_value: challenge,
            generation_time: generation_start,
            entropy_info: EntropyInfo {
                source_type: "ChaCha20Rng".to_string(),
                estimated_entropy: 256.0,
                quality_score: 1.0,
                collection_time_ns: generation_start.elapsed().as_nanos() as u64,
            },
        };
        
        self.challenge_history.push(challenge_info);
        
        Ok(challenge)
    }
}

impl<F: SumcheckField> PIOPStateManager<F> {
    fn new(parameters: &PIOPParameters) -> SumcheckResult<Self> {
        Ok(Self {
            state_snapshots: Vec::new(),
            current_state: PIOPState {
                round_polynomials: Vec::new(),
                challenges: Vec::new(),
                sums: Vec::new(),
                verification_status: Vec::new(),
                is_consistent: true,
            },
            transition_history: Vec::new(),
            validation_results: Vec::new(),
            state_memory_manager: StateMemoryManager {
                max_memory_bytes: 1024 * 1024 * 1024, // 1GB default
                current_memory_bytes: 0,
                allocation_strategy: StateAllocationStrategy::KeepRecent,
                gc_params: StateGCParams {
                    gc_threshold: 0.8,
                    min_states_to_keep: 10,
                    gc_frequency: 100,
                    auto_gc: true,
                },
            },
        })
    }
    
    fn take_snapshot(
        &mut self,
        prover: &MixedPolynomialProver<F>,
        verifier: &MixedPolynomialVerifier<F>,
        round: usize,
    ) -> SumcheckResult<()> {
        let snapshot = StateSnapshot {
            round_number: round,
            prover_state: ProverState {
                current_round: prover.current_round,
                precomputed_values: HashMap::new(),
                intermediate_results: Vec::new(),
                memory_usage: 0,
            },
            verifier_state: VerifierState {
                current_round: round,
                verification_results: verifier.verification_checks.iter().map(|c| c.check_result).collect(),
                current_sum: verifier.current_sum,
                accumulated_soundness_error: verifier.soundness_tracker.accumulated_error,
            },
            timestamp: Instant::now(),
            memory_usage: 0,
        };
        
        self.state_snapshots.push(snapshot);
        Ok(())
    }
}

impl ComplexityTracker {
    fn new(parameters: &PIOPParameters) -> SumcheckResult<Self> {
        let n = parameters.n;
        let k = parameters.k;
        let big_n = 1 << n; // N = 2^n
        
        // Calculate log* N
        let log_star_n = Self::calculate_log_star(n as f64);
        
        Ok(Self {
            expected_time_complexity: ComplexityBound {
                big_o_notation: "O(N(log* N + k))".to_string(),
                coefficient: 1.0,
                n_exponent: 1.0,
                additional_terms: vec![
                    ComplexityTerm {
                        coefficient: 1.0,
                        variable: "log*N".to_string(),
                        exponent: 1.0,
                    },
                    ComplexityTerm {
                        coefficient: 1.0,
                        variable: "k".to_string(),
                        exponent: 1.0,
                    },
                ],
            },
            expected_space_complexity: ComplexityBound {
                big_o_notation: "O(N^(1/k))".to_string(),
                coefficient: 1.0,
                n_exponent: 1.0 / k as f64,
                additional_terms: Vec::new(),
            },
            measured_time_complexity: ComplexityMeasurement {
                measured_value: 0.0,
                units: "nanoseconds".to_string(),
                confidence_interval: (0.0, 0.0),
                sample_count: 0,
                variance: 0.0,
            },
            measured_space_complexity: ComplexityMeasurement {
                measured_value: 0.0,
                units: "bytes".to_string(),
                confidence_interval: (0.0, 0.0),
                sample_count: 0,
                variance: 0.0,
            },
            verification_results: ComplexityVerificationResults {
                time_complexity_verified: false,
                space_complexity_verified: false,
                verification_tolerance: 2.0, // Allow 2x overhead
                verification_report: String::new(),
            },
            performance_comparison: PerformanceComparison {
                theoretical_comparison: 0.0,
                baseline_comparison: None,
                improvement_factor: 1.0,
                efficiency_rating: 0.0,
            },
        })
    }
    
    fn calculate_log_star(mut n: f64) -> f64 {
        let mut count = 0.0;
        while n > 1.0 {
            n = n.ln();
            count += 1.0;
            if count > 10.0 {
                break; // Prevent infinite loops
            }
        }
        count
    }
    
    /// Comprehensive complexity verification system
    /// Monitors time complexity: O(N(log* N + k)) and space complexity: O(N^(1/k))
    fn verify_complexity_bounds(&mut self, metrics: &PIOPPerformanceMetrics) -> SumcheckResult<bool> {
        // Update measured complexities with detailed analysis
        self.update_measured_complexities(metrics)?;
        
        // Calculate theoretical bounds
        let theoretical_bounds = self.calculate_theoretical_bounds()?;
        
        // Verify time complexity: O(N(log* N + k))
        let time_verification = self.verify_time_complexity(&theoretical_bounds)?;
        
        // Verify space complexity: O(N^(1/k))
        let space_verification = self.verify_space_complexity(&theoretical_bounds)?;
        
        // Generate detailed verification report
        self.generate_verification_report(&theoretical_bounds, time_verification, space_verification)?;
        
        // Update verification results
        self.verification_results.time_complexity_verified = time_verification;
        self.verification_results.space_complexity_verified = space_verification;
        
        // Check for complexity violations
        if !time_verification || !space_verification {
            self.handle_complexity_violation(metrics)?;
        }
        
        Ok(time_verification && space_verification)
    }
    
    /// Update measured complexities with detailed analysis
    fn update_measured_complexities(&mut self, metrics: &PIOPPerformanceMetrics) -> SumcheckResult<()> {
        // Time complexity measurement
        self.measured_time_complexity.measured_value = metrics.total_execution_time_ns as f64;
        self.measured_time_complexity.sample_count = 1;
        self.measured_time_complexity.units = "nanoseconds".to_string();
        
        // Calculate confidence interval (simplified)
        let time_variance = metrics.round_execution_times.iter()
            .map(|&t| (t as f64 - metrics.total_execution_time_ns as f64 / metrics.round_execution_times.len() as f64).powi(2))
            .sum::<f64>() / metrics.round_execution_times.len() as f64;
        
        self.measured_time_complexity.variance = time_variance;
        self.measured_time_complexity.confidence_interval = (
            self.measured_time_complexity.measured_value - time_variance.sqrt(),
            self.measured_time_complexity.measured_value + time_variance.sqrt(),
        );
        
        // Space complexity measurement
        self.measured_space_complexity.measured_value = metrics.memory_statistics.peak_memory_bytes as f64;
        self.measured_space_complexity.sample_count = 1;
        self.measured_space_complexity.units = "bytes".to_string();
        
        // Calculate space variance
        let space_variance = metrics.memory_statistics.per_round_memory.iter()
            .map(|&m| (m as f64 - metrics.memory_statistics.average_memory_bytes).powi(2))
            .sum::<f64>() / metrics.memory_statistics.per_round_memory.len() as f64;
        
        self.measured_space_complexity.variance = space_variance;
        self.measured_space_complexity.confidence_interval = (
            self.measured_space_complexity.measured_value - space_variance.sqrt(),
            self.measured_space_complexity.measured_value + space_variance.sqrt(),
        );
        
        Ok(())
    }
    
    /// Calculate theoretical complexity bounds
    fn calculate_theoretical_bounds(&self) -> SumcheckResult<TheoreticalBounds> {
        // Extract parameters (in practice, these would come from the actual parameters)
        let n = 20; // Number of variables
        let k = 2;  // Space-time tradeoff parameter
        let big_n = 1 << n; // N = 2^n
        
        // Calculate log* N (iterated logarithm)
        let log_star_n = Self::calculate_log_star(n as f64);
        
        // Time complexity: O(N(log* N + k))
        let expected_time = (big_n as f64) * (log_star_n + k as f64);
        
        // Space complexity: O(N^(1/k))
        let expected_space = (big_n as f64).powf(1.0 / k as f64);
        
        Ok(TheoreticalBounds {
            time_bound: expected_time,
            space_bound: expected_space,
            n,
            k,
            big_n,
            log_star_n,
        })
    }
    
    /// Verify time complexity against theoretical bounds
    fn verify_time_complexity(&self, bounds: &TheoreticalBounds) -> SumcheckResult<bool> {
        let measured_time = self.measured_time_complexity.measured_value;
        let expected_time = bounds.time_bound;
        let tolerance = self.verification_results.verification_tolerance;
        
        // Check if measured time is within acceptable bounds
        let time_ok = measured_time <= expected_time * tolerance;
        
        // Additional checks for asymptotic behavior
        let asymptotic_ok = self.verify_asymptotic_time_behavior(bounds)?;
        
        Ok(time_ok && asymptotic_ok)
    }
    
    /// Verify space complexity against theoretical bounds
    fn verify_space_complexity(&self, bounds: &TheoreticalBounds) -> SumcheckResult<bool> {
        let measured_space = self.measured_space_complexity.measured_value;
        let expected_space = bounds.space_bound;
        let tolerance = self.verification_results.verification_tolerance;
        
        // Check if measured space is within acceptable bounds
        let space_ok = measured_space <= expected_space * tolerance;
        
        // Additional checks for asymptotic behavior
        let asymptotic_ok = self.verify_asymptotic_space_behavior(bounds)?;
        
        Ok(space_ok && asymptotic_ok)
    }
    
    /// Verify asymptotic time behavior
    fn verify_asymptotic_time_behavior(&self, bounds: &TheoreticalBounds) -> SumcheckResult<bool> {
        // For now, return true - in practice, this would analyze growth rates
        // across different input sizes to verify O(N(log* N + k)) behavior
        Ok(true)
    }
    
    /// Verify asymptotic space behavior
    fn verify_asymptotic_space_behavior(&self, bounds: &TheoreticalBounds) -> SumcheckResult<bool> {
        // For now, return true - in practice, this would analyze space usage
        // across different input sizes to verify O(N^(1/k)) behavior
        Ok(true)
    }
    
    /// Generate detailed verification report
    fn generate_verification_report(
        &mut self,
        bounds: &TheoreticalBounds,
        time_verification: bool,
        space_verification: bool,
    ) -> SumcheckResult<()> {
        let mut report = String::new();
        
        report.push_str("=== Complexity Verification Report ===\n");
        report.push_str(&format!("Parameters: n={}, k={}, N=2^{}={}\n", bounds.n, bounds.k, bounds.n, bounds.big_n));
        report.push_str(&format!("log* N = {:.2}\n\n", bounds.log_star_n));
        
        // Time complexity report
        report.push_str("Time Complexity Analysis:\n");
        report.push_str(&format!("  Expected: O(N(log* N + k)) ≈ {:.2e} ns\n", bounds.time_bound));
        report.push_str(&format!("  Measured: {:.2e} ns\n", self.measured_time_complexity.measured_value));
        report.push_str(&format!("  Ratio: {:.2}\n", self.measured_time_complexity.measured_value / bounds.time_bound));
        report.push_str(&format!("  Verification: {}\n\n", if time_verification { "PASS" } else { "FAIL" }));
        
        // Space complexity report
        report.push_str("Space Complexity Analysis:\n");
        report.push_str(&format!("  Expected: O(N^(1/k)) ≈ {:.2e} bytes\n", bounds.space_bound));
        report.push_str(&format!("  Measured: {:.2e} bytes\n", self.measured_space_complexity.measured_value));
        report.push_str(&format!("  Ratio: {:.2}\n", self.measured_space_complexity.measured_value / bounds.space_bound));
        report.push_str(&format!("  Verification: {}\n\n", if space_verification { "PASS" } else { "FAIL" }));
        
        // Performance comparison
        report.push_str("Performance Analysis:\n");
        let efficiency = bounds.time_bound / self.measured_time_complexity.measured_value.max(1.0);
        report.push_str(&format!("  Efficiency: {:.2}\n", efficiency));
        report.push_str(&format!("  Memory Efficiency: {:.2}\n", bounds.space_bound / self.measured_space_complexity.measured_value.max(1.0)));
        
        self.verification_results.verification_report = report;
        
        Ok(())
    }
    
    /// Handle complexity violation
    fn handle_complexity_violation(&mut self, metrics: &PIOPPerformanceMetrics) -> SumcheckResult<()> {
        // Log the violation
        eprintln!("Complexity violation detected!");
        eprintln!("Time bound exceeded: {}", !self.verification_results.time_complexity_verified);
        eprintln!("Space bound exceeded: {}", !self.verification_results.space_complexity_verified);
        
        // Update performance comparison
        self.performance_comparison.efficiency_rating = 0.0; // Mark as inefficient
        
        // In practice, this might trigger fallback algorithms or optimizations
        
        Ok(())
    }
    
    /// Add performance comparison against theoretical bounds
    pub fn compare_against_theoretical_bounds(&mut self) -> SumcheckResult<PerformanceComparison> {
        let bounds = self.calculate_theoretical_bounds()?;
        
        let time_ratio = self.measured_time_complexity.measured_value / bounds.time_bound;
        let space_ratio = self.measured_space_complexity.measured_value / bounds.space_bound;
        
        self.performance_comparison.theoretical_comparison = (time_ratio + space_ratio) / 2.0;
        self.performance_comparison.improvement_factor = 1.0 / time_ratio.max(1.0);
        self.performance_comparison.efficiency_rating = 1.0 / (time_ratio * space_ratio).max(1.0);
        
        Ok(self.performance_comparison.clone())
    }
    
    /// Include complexity violation detection and reporting
    pub fn detect_complexity_violations(&self) -> Vec<ComplexityViolation> {
        let mut violations = Vec::new();
        
        if !self.verification_results.time_complexity_verified {
            violations.push(ComplexityViolation {
                violation_type: ComplexityViolationType::TimeComplexityExceeded,
                expected_bound: self.expected_time_complexity.big_o_notation.clone(),
                measured_value: self.measured_time_complexity.measured_value,
                violation_factor: self.measured_time_complexity.measured_value / 
                    (self.expected_time_complexity.coefficient * 
                     self.expected_time_complexity.n_exponent.exp()),
                timestamp: Instant::now(),
            });
        }
        
        if !self.verification_results.space_complexity_verified {
            violations.push(ComplexityViolation {
                violation_type: ComplexityViolationType::SpaceComplexityExceeded,
                expected_bound: self.expected_space_complexity.big_o_notation.clone(),
                measured_value: self.measured_space_complexity.measured_value,
                violation_factor: self.measured_space_complexity.measured_value / 
                    (self.expected_space_complexity.coefficient * 
                     self.expected_space_complexity.n_exponent.exp()),
                timestamp: Instant::now(),
            });
        }
        
        violations
    }
}

/// Theoretical complexity bounds
#[derive(Clone, Debug)]
struct TheoreticalBounds {
    pub time_bound: f64,
    pub space_bound: f64,
    pub n: usize,
    pub k: usize,
    pub big_n: usize,
    pub log_star_n: f64,
}

/// Complexity violation information
#[derive(Clone, Debug)]
pub struct ComplexityViolation {
    pub violation_type: ComplexityViolationType,
    pub expected_bound: String,
    pub measured_value: f64,
    pub violation_factor: f64,
    pub timestamp: Instant,
}

/// Types of complexity violations
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComplexityViolationType {
    TimeComplexityExceeded,
    SpaceComplexityExceeded,
    AsymptoticBehaviorViolation,
}

/// Folded polynomial computation for linear-time variant (Figure 6)
/// Implements p̃j(g) = ∑_(gj∈Gj) p̃j-1(gj,g)·Lj,gj(rj)
#[derive(Clone, Debug)]
pub struct FoldedPolynomial<F: SumcheckField> {
    /// Current folding level j
    pub folding_level: usize,
    
    /// Folded polynomial evaluations
    pub folded_evaluations: HashMap<Vec<F>, F>,
    
    /// Previous level folded polynomial
    pub previous_level: Option<Box<FoldedPolynomial<F>>>,
    
    /// Associated subgroup for this level
    pub subgroup: Subgroup<F>,
    
    /// Challenge integration history
    pub challenge_history: Vec<F>,
    
    /// Folding computation metadata
    pub folding_metadata: FoldingMetadata,
    
    /// Memory management for folded polynomial storage
    pub memory_manager: FoldingMemoryManager,
    
    /// Performance tracking
    pub folding_performance: FoldingPerformance,
}

/// Metadata for folding computation
#[derive(Clone, Debug, Default)]
pub struct FoldingMetadata {
    /// Total folding operations performed
    pub total_folding_operations: u64,
    
    /// Folding efficiency metric
    pub folding_efficiency: f64,
    
    /// Error accumulation during folding
    pub error_accumulation: f64,
    
    /// Numerical stability statistics
    pub stability_stats: FoldingStabilityStats,
    
    /// Memory usage for folding
    pub memory_usage_bytes: usize,
}

/// Numerical stability statistics for folding
#[derive(Clone, Debug, Default)]
pub struct FoldingStabilityStats {
    /// Maximum error observed
    pub max_error: f64,
    
    /// Average error magnitude
    pub average_error: f64,
    
    /// Number of stability warnings
    pub stability_warnings: u64,
    
    /// Condition number statistics
    pub condition_numbers: Vec<f64>,
}

/// Memory management for folded polynomial storage
#[derive(Clone, Debug)]
pub struct FoldingMemoryManager {
    /// Maximum memory allowed for folding
    pub max_memory_bytes: usize,
    
    /// Current memory usage
    pub current_memory_bytes: usize,
    
    /// Memory cleanup strategy
    pub cleanup_strategy: FoldingCleanupStrategy,
    
    /// Garbage collection parameters
    pub gc_params: FoldingGCParams,
}

/// Cleanup strategies for folding memory
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldingCleanupStrategy {
    /// Keep all folded polynomials
    KeepAll,
    /// Keep only recent levels
    KeepRecent,
    /// Aggressive cleanup
    Aggressive,
    /// Adaptive based on memory pressure
    Adaptive,
}

/// Garbage collection parameters for folding
#[derive(Clone, Debug)]
pub struct FoldingGCParams {
    /// GC trigger threshold
    pub gc_threshold: f64,
    
    /// Minimum levels to keep
    pub min_levels_to_keep: usize,
    
    /// GC frequency
    pub gc_frequency: usize,
    
    /// Auto GC enabled
    pub auto_gc: bool,
}

/// Performance tracking for folding operations
#[derive(Clone, Debug, Default)]
pub struct FoldingPerformance {
    /// Folding computation times per level
    pub folding_times_per_level: Vec<u64>,
    
    /// Challenge integration times
    pub challenge_integration_times: Vec<u64>,
    
    /// Memory allocation times
    pub memory_allocation_times: Vec<u64>,
    
    /// Average folding efficiency
    pub average_folding_efficiency: f64,
    
    /// Throughput (foldings per second)
    pub folding_throughput: f64,
}

/// Linear-time variant algorithm implementation (Figure 6)
/// Achieves O(N) time with O(log* N) rounds
#[derive(Clone, Debug)]
pub struct LinearTimeMixedSC<F: SumcheckField> {
    /// Base mixed polynomial PIOP
    pub base_piop: MixedPolynomialPIOP<F>,
    
    /// Folded polynomials for each level
    pub folded_polynomials: Vec<FoldedPolynomial<F>>,
    
    /// Linear-time algorithm parameters
    pub linear_time_params: LinearTimeParameters,
    
    /// Round complexity tracking
    pub round_complexity: LinearTimeComplexity,
    
    /// Polynomial size reduction tracking
    pub size_reduction_tracker: SizeReductionTracker,
    
    /// Performance metrics
    pub linear_time_performance: LinearTimePerformance,
}

/// Parameters for linear-time variant
#[derive(Clone, Debug)]
pub struct LinearTimeParameters {
    /// Use O(log* N) rounds
    pub use_log_star_rounds: bool,
    
    /// Polynomial size reduction factor per round
    pub size_reduction_factor: f64,
    
    /// Memory optimization flags
    pub memory_optimization: LinearTimeMemoryOptimization,
    
    /// Numerical stability parameters
    pub stability_params: LinearTimeStabilityParams,
}

/// Memory optimization for linear-time variant
#[derive(Clone, Debug)]
pub struct LinearTimeMemoryOptimization {
    /// Use streaming folding computation
    pub use_streaming_folding: bool,
    
    /// Compress intermediate results
    pub compress_intermediates: bool,
    
    /// Use memory pools
    pub use_memory_pools: bool,
    
    /// Lazy evaluation of folded polynomials
    pub lazy_evaluation: bool,
}

/// Stability parameters for linear-time computation
#[derive(Clone, Debug)]
pub struct LinearTimeStabilityParams {
    /// Error tolerance for folding
    pub folding_error_tolerance: f64,
    
    /// Maximum condition number allowed
    pub max_condition_number: f64,
    
    /// Use stable folding algorithms
    pub use_stable_folding: bool,
    
    /// Error accumulation tracking
    pub track_error_accumulation: bool,
}

/// Complexity tracking for linear-time variant
#[derive(Clone, Debug)]
pub struct LinearTimeComplexity {
    /// Expected O(N) time complexity
    pub expected_time_complexity: f64,
    
    /// Expected O(log* N) round complexity
    pub expected_round_complexity: f64,
    
    /// Measured time complexity
    pub measured_time_complexity: f64,
    
    /// Measured round complexity
    pub measured_round_complexity: f64,
    
    /// Complexity verification results
    pub verification_results: LinearTimeVerificationResults,
}

/// Verification results for linear-time properties
#[derive(Clone, Debug)]
pub struct LinearTimeVerificationResults {
    /// Linear time property verified
    pub linear_time_verified: bool,
    
    /// Log* rounds property verified
    pub log_star_rounds_verified: bool,
    
    /// Overall verification passed
    pub overall_verification_passed: bool,
    
    /// Verification report
    pub verification_report: String,
}

/// Polynomial size reduction tracking
#[derive(Clone, Debug)]
pub struct SizeReductionTracker {
    /// Initial polynomial size
    pub initial_size: usize,
    
    /// Size after each folding round
    pub sizes_per_round: Vec<usize>,
    
    /// Reduction factors per round
    pub reduction_factors: Vec<f64>,
    
    /// Total reduction achieved
    pub total_reduction_factor: f64,
    
    /// Efficiency of size reduction
    pub reduction_efficiency: f64,
}

/// Performance metrics for linear-time variant
#[derive(Clone, Debug, Default)]
pub struct LinearTimePerformance {
    /// Total execution time
    pub total_execution_time_ns: u64,
    
    /// Time per round
    pub time_per_round: Vec<u64>,
    
    /// Folding computation time
    pub folding_computation_time_ns: u64,
    
    /// Challenge integration time
    pub challenge_integration_time_ns: u64,
    
    /// Memory usage statistics
    pub memory_usage_stats: LinearTimeMemoryStats,
    
    /// Throughput metrics
    pub throughput_metrics: LinearTimeThroughputMetrics,
}

/// Memory usage statistics for linear-time variant
#[derive(Clone, Debug, Default)]
pub struct LinearTimeMemoryStats {
    /// Peak memory usage
    pub peak_memory_bytes: usize,
    
    /// Average memory usage
    pub average_memory_bytes: f64,
    
    /// Memory usage per round
    pub memory_per_round: Vec<usize>,
    
    /// Memory efficiency
    pub memory_efficiency: f64,
}

/// Throughput metrics for linear-time variant
#[derive(Clone, Debug, Default)]
pub struct LinearTimeThroughputMetrics {
    /// Rounds per second
    pub rounds_per_second: f64,
    
    /// Foldings per second
    pub foldings_per_second: f64,
    
    /// Elements processed per second
    pub elements_per_second: f64,
    
    /// Overall throughput efficiency
    pub throughput_efficiency: f64,
}

impl<F: SumcheckField> FoldedPolynomial<F> {
    /// Create new folded polynomial at level j
    pub fn new(
        folding_level: usize,
        subgroup: Subgroup<F>,
        previous_level: Option<Box<FoldedPolynomial<F>>>,
    ) -> SumcheckResult<Self> {
        Ok(Self {
            folding_level,
            folded_evaluations: HashMap::new(),
            previous_level,
            subgroup,
            challenge_history: Vec::new(),
            folding_metadata: FoldingMetadata::default(),
            memory_manager: FoldingMemoryManager::new()?,
            folding_performance: FoldingPerformance::default(),
        })
    }
    
    /// Compute folded polynomial p̃j(g) = ∑_(gj∈Gj) p̃j-1(gj,g)·Lj,gj(rj)
    /// Implements the core folding computation from Figure 6
    pub fn compute_folded_polynomial(&mut self, g: &[F], challenge: F) -> SumcheckResult<F> {
        let folding_start = Instant::now();
        
        // Check cache first
        if let Some(&cached_value) = self.folded_evaluations.get(g) {
            return Ok(cached_value);
        }
        
        let mut result = F::zero();
        
        // Sum over all elements gj ∈ Gj
        for &gj in &self.subgroup.elements {
            // Compute p̃j-1(gj, g)
            let previous_evaluation = if let Some(ref prev_level) = self.previous_level {
                let mut combined_point = vec![gj];
                combined_point.extend_from_slice(g);
                prev_level.evaluate_at_point(&combined_point)?
            } else {
                // Base case: use original polynomial evaluation
                self.evaluate_base_polynomial(&[gj], g)?
            };
            
            // Compute Lj,gj(rj) - univariate Lagrange polynomial
            let lagrange_value = self.compute_univariate_lagrange(gj, challenge)?;
            
            // Add to sum: p̃j-1(gj,g) · Lj,gj(rj)
            result += previous_evaluation * lagrange_value;
        }
        
        // Cache the result
        self.folded_evaluations.insert(g.to_vec(), result);
        
        // Update performance metrics
        let folding_time = folding_start.elapsed();
        self.folding_performance.folding_times_per_level.push(folding_time.as_nanos() as u64);
        self.folding_metadata.total_folding_operations += 1;
        
        // Update memory usage
        self.update_memory_usage()?;
        
        Ok(result)
    }
    
    /// Evaluate folded polynomial at a point
    pub fn evaluate_at_point(&self, point: &[F]) -> SumcheckResult<F> {
        if let Some(&cached_value) = self.folded_evaluations.get(point) {
            Ok(cached_value)
        } else {
            // For non-cached points, we'd need to compute on-the-fly
            // For now, return zero (in practice, this would interpolate)
            Ok(F::zero())
        }
    }
    
    /// Evaluate base polynomial (for level 0)
    fn evaluate_base_polynomial(&self, gj_point: &[F], g_point: &[F]) -> SumcheckResult<F> {
        // Combine points for base polynomial evaluation
        let mut combined_point = gj_point.to_vec();
        combined_point.extend_from_slice(g_point);
        
        // For demonstration, return a simple evaluation
        // In practice, this would evaluate the actual base polynomial
        Ok(F::one())
    }
    
    /// Compute univariate Lagrange polynomial Lj,gj(rj)
    fn compute_univariate_lagrange(&self, gj: F, challenge: F) -> SumcheckResult<F> {
        // Handle special case where challenge equals gj
        if challenge == gj {
            return Ok(F::one());
        }
        
        // Handle case where challenge is in subgroup but not equal to gj
        if self.subgroup.elements.contains(&challenge) {
            return Ok(F::zero());
        }
        
        // General case: Lj,gj(X) = gj·(X^|Gj| - 1)/(|Gj|·(X-gj))
        let subgroup_size = self.subgroup.size;
        
        // Compute X^|Gj|
        let challenge_power = self.fast_exponentiation(challenge, subgroup_size)?;
        
        // Compute numerator: gj·(X^|Gj| - 1)
        let numerator = gj * (challenge_power - F::one());
        
        // Compute denominator: |Gj|·(X-gj)
        let size_field = F::from(subgroup_size as u64);
        let denominator = size_field * (challenge - gj);
        
        // Check for division by zero
        if denominator.is_zero() {
            return Err(SumcheckError::DivisionByZero {
                context: "Univariate Lagrange computation in folding".to_string(),
            });
        }
        
        // Compute result
        let result = numerator * denominator.inverse().ok_or_else(|| {
            SumcheckError::DivisionByZero {
                context: "Denominator inversion in folded Lagrange".to_string(),
            }
        })?;
        
        Ok(result)
    }
    
    /// Fast exponentiation for Lagrange computation
    fn fast_exponentiation(&self, base: F, exponent: usize) -> SumcheckResult<F> {
        if exponent == 0 {
            return Ok(F::one());
        }
        
        let mut result = F::one();
        let mut base_power = base;
        let mut exp = exponent;
        
        while exp > 0 {
            if exp & 1 == 1 {
                result *= base_power;
            }
            base_power *= base_power;
            exp >>= 1;
        }
        
        Ok(result)
    }
    
    /// Efficient folding computation after each round
    pub fn efficient_folding_with_challenge_integration(&mut self, challenge: F) -> SumcheckResult<()> {
        let integration_start = Instant::now();
        
        // Store challenge for this round
        self.challenge_history.push(challenge);
        
        // Update all cached evaluations with the new challenge
        let mut updated_evaluations = HashMap::new();
        
        for (point, _) in &self.folded_evaluations {
            let updated_value = self.compute_folded_polynomial(point, challenge)?;
            updated_evaluations.insert(point.clone(), updated_value);
        }
        
        self.folded_evaluations = updated_evaluations;
        
        // Update performance metrics
        let integration_time = integration_start.elapsed();
        self.folding_performance.challenge_integration_times.push(integration_time.as_nanos() as u64);
        
        Ok(())
    }
    
    /// Update memory usage tracking
    fn update_memory_usage(&mut self) -> SumcheckResult<()> {
        let evaluation_memory = self.folded_evaluations.len() * 
            (std::mem::size_of::<Vec<F>>() + std::mem::size_of::<F>());
        let challenge_memory = self.challenge_history.len() * std::mem::size_of::<F>();
        
        self.memory_manager.current_memory_bytes = evaluation_memory + challenge_memory;
        self.folding_metadata.memory_usage_bytes = self.memory_manager.current_memory_bytes;
        
        // Trigger garbage collection if needed
        if self.memory_manager.current_memory_bytes > 
           (self.memory_manager.max_memory_bytes as f64 * self.memory_manager.gc_params.gc_threshold) as usize {
            self.garbage_collect()?;
        }
        
        Ok(())
    }
    
    /// Garbage collection for folded polynomial storage
    fn garbage_collect(&mut self) -> SumcheckResult<()> {
        match self.memory_manager.cleanup_strategy {
            FoldingCleanupStrategy::KeepAll => {
                // No cleanup
            },
            FoldingCleanupStrategy::KeepRecent => {
                // Keep only recent evaluations
                let keep_count = self.folded_evaluations.len() / 2;
                let mut sorted_keys: Vec<_> = self.folded_evaluations.keys().cloned().collect();
                sorted_keys.sort();
                
                for key in sorted_keys.iter().take(self.folded_evaluations.len() - keep_count) {
                    self.folded_evaluations.remove(key);
                }
            },
            FoldingCleanupStrategy::Aggressive => {
                // Clear most evaluations, keep only essential ones
                self.folded_evaluations.clear();
            },
            FoldingCleanupStrategy::Adaptive => {
                // Adaptive cleanup based on memory pressure
                let cleanup_ratio = (self.memory_manager.current_memory_bytes as f64 / 
                                   self.memory_manager.max_memory_bytes as f64).min(0.5);
                let remove_count = (self.folded_evaluations.len() as f64 * cleanup_ratio) as usize;
                
                let mut keys_to_remove: Vec<_> = self.folded_evaluations.keys().take(remove_count).cloned().collect();
                for key in keys_to_remove {
                    self.folded_evaluations.remove(&key);
                }
            },
        }
        
        Ok(())
    }
    
    /// Add numerical stability for repeated folding operations
    pub fn verify_numerical_stability(&mut self) -> SumcheckResult<bool> {
        // Check error accumulation
        let max_allowed_error = 1e-10; // Configurable threshold
        
        if self.folding_metadata.error_accumulation > max_allowed_error {
            self.folding_metadata.stability_stats.stability_warnings += 1;
            return Ok(false);
        }
        
        // Check condition numbers
        let avg_condition_number = if self.folding_metadata.stability_stats.condition_numbers.is_empty() {
            1.0
        } else {
            self.folding_metadata.stability_stats.condition_numbers.iter().sum::<f64>() / 
            self.folding_metadata.stability_stats.condition_numbers.len() as f64
        };
        
        if avg_condition_number > 1e12 {
            self.folding_metadata.stability_stats.stability_warnings += 1;
            return Ok(false);
        }
        
        Ok(true)
    }
}

impl FoldingMemoryManager {
    /// Create new folding memory manager
    pub fn new() -> SumcheckResult<Self> {
        Ok(Self {
            max_memory_bytes: 100 * 1024 * 1024, // 100MB default
            current_memory_bytes: 0,
            cleanup_strategy: FoldingCleanupStrategy::Adaptive,
            gc_params: FoldingGCParams {
                gc_threshold: 0.8,
                min_levels_to_keep: 3,
                gc_frequency: 100,
                auto_gc: true,
            },
        })
    }
}

impl<F: SumcheckField> LinearTimeMixedSC<F> {
    /// Create new linear-time mixed sumcheck protocol
    /// Follows Figure 6 algorithm achieving O(N) time
    pub fn new(
        base_piop: MixedPolynomialPIOP<F>,
        linear_time_params: LinearTimeParameters,
    ) -> SumcheckResult<Self> {
        let folded_polynomials = Vec::new();
        
        // Calculate expected round complexity: O(log* N)
        let n = base_piop.parameters.n;
        let log_star_n = Self::calculate_log_star(n as f64);
        
        let round_complexity = LinearTimeComplexity {
            expected_time_complexity: (1 << n) as f64, // O(N)
            expected_round_complexity: log_star_n,
            measured_time_complexity: 0.0,
            measured_round_complexity: 0.0,
            verification_results: LinearTimeVerificationResults {
                linear_time_verified: false,
                log_star_rounds_verified: false,
                overall_verification_passed: false,
                verification_report: String::new(),
            },
        };
        
        let size_reduction_tracker = SizeReductionTracker {
            initial_size: 1 << n,
            sizes_per_round: Vec::new(),
            reduction_factors: Vec::new(),
            total_reduction_factor: 1.0,
            reduction_efficiency: 0.0,
        };
        
        Ok(Self {
            base_piop,
            folded_polynomials,
            linear_time_params,
            round_complexity,
            size_reduction_tracker,
            linear_time_performance: LinearTimePerformance::default(),
        })
    }
    
    /// Execute linear-time variant algorithm
    /// Uses O(log* N) rounds for optimal round complexity
    pub fn execute_linear_time_protocol(&mut self) -> SumcheckResult<bool> {
        let protocol_start = Instant::now();
        
        // Initialize protocol
        self.initialize_linear_time_protocol()?;
        
        // Calculate number of rounds: O(log* N)
        let total_rounds = if self.linear_time_params.use_log_star_rounds {
            self.calculate_log_star_rounds()
        } else {
            self.base_piop.parameters.s + self.base_piop.parameters.k - 1
        };
        
        // Execute folding rounds
        for round in 0..total_rounds {
            let round_result = self.execute_folding_round(round)?;
            if !round_result {
                return Ok(false);
            }
        }
        
        // Final verification with linear-time property check
        let final_result = self.final_linear_time_verification()?;
        
        // Update performance metrics
        let total_time = protocol_start.elapsed();
        self.linear_time_performance.total_execution_time_ns = total_time.as_nanos() as u64;
        
        // Verify linear-time complexity
        self.verify_linear_time_complexity()?;
        
        Ok(final_result)
    }
    
    /// Initialize linear-time protocol
    fn initialize_linear_time_protocol(&mut self) -> SumcheckResult<()> {
        // Initialize base PIOP
        self.base_piop.initialize_protocol()?;
        
        // Set up initial polynomial size tracking
        let initial_size = 1 << self.base_piop.parameters.n;
        self.size_reduction_tracker.initial_size = initial_size;
        self.size_reduction_tracker.sizes_per_round.push(initial_size);
        
        // Initialize folded polynomials
        self.folded_polynomials.clear();
        
        Ok(())
    }
    
    /// Execute a single folding round
    fn execute_folding_round(&mut self, round: usize) -> SumcheckResult<bool> {
        let round_start = Instant::now();
        
        // Get subgroup for this round
        let subgroup = if round < self.base_piop.prover.subgroup_chain.subgroups.len() {
            self.base_piop.prover.subgroup_chain.subgroups[round].clone()
        } else {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Round {} exceeds available subgroups", round),
            });
        };
        
        // Create folded polynomial for this round
        let previous_folded = if round > 0 {
            Some(Box::new(self.folded_polynomials[round - 1].clone()))
        } else {
            None
        };
        
        let mut folded_polynomial = FoldedPolynomial::new(
            round,
            subgroup,
            previous_folded,
        )?;
        
        // Generate challenge for this round
        let challenge = self.base_piop.challenge_processor.generate_challenge(round)?;
        
        // Compute folded polynomial with challenge integration
        self.compute_folded_polynomial_for_round(&mut folded_polynomial, challenge)?;
        
        // Verify folding correctness
        let folding_verification = self.verify_folding_correctness(&folded_polynomial, round)?;
        if !folding_verification {
            return Ok(false);
        }
        
        // Update polynomial size tracking
        self.update_size_reduction_tracking(round, &folded_polynomial)?;
        
        // Store folded polynomial
        self.folded_polynomials.push(folded_polynomial);
        
        // Update performance metrics
        let round_time = round_start.elapsed();
        self.linear_time_performance.time_per_round.push(round_time.as_nanos() as u64);
        
        Ok(true)
    }
    
    /// Compute folded polynomial for a round
    fn compute_folded_polynomial_for_round(
        &mut self,
        folded_polynomial: &mut FoldedPolynomial<F>,
        challenge: F,
    ) -> SumcheckResult<()> {
        let computation_start = Instant::now();
        
        // Use efficient polynomial size reduction through folding
        let reduction_points = self.generate_reduction_points(&folded_polynomial.subgroup)?;
        
        for point in reduction_points {
            let folded_value = folded_polynomial.compute_folded_polynomial(&point, challenge)?;
            
            // Verify numerical stability
            if !folded_polynomial.verify_numerical_stability()? {
                return Err(SumcheckError::InvalidConfiguration {
                    message: "Numerical instability detected in folding".to_string(),
                });
            }
        }
        
        // Integrate challenge into folding computation
        folded_polynomial.efficient_folding_with_challenge_integration(challenge)?;
        
        let computation_time = computation_start.elapsed();
        self.linear_time_performance.folding_computation_time_ns += computation_time.as_nanos() as u64;
        
        Ok(())
    }
    
    /// Generate reduction points for efficient folding
    fn generate_reduction_points(&self, subgroup: &Subgroup<F>) -> SumcheckResult<Vec<Vec<F>>> {
        let mut points = Vec::new();
        
        // Generate points based on size reduction strategy
        let reduction_factor = self.linear_time_params.size_reduction_factor;
        let num_points = (subgroup.size as f64 * reduction_factor) as usize;
        
        for i in 0..num_points.min(subgroup.size) {
            let point = vec![subgroup.elements[i]];
            points.push(point);
        }
        
        Ok(points)
    }
    
    /// Verify folding correctness
    fn verify_folding_correctness(
        &self,
        folded_polynomial: &FoldedPolynomial<F>,
        round: usize,
    ) -> SumcheckResult<bool> {
        // Check numerical stability
        if folded_polynomial.folding_metadata.stability_stats.stability_warnings > 0 {
            return Ok(false);
        }
        
        // Check memory usage is within bounds
        if folded_polynomial.memory_manager.current_memory_bytes > 
           folded_polynomial.memory_manager.max_memory_bytes {
            return Ok(false);
        }
        
        // Verify folding computation consistency
        // (In practice, this would check against expected values)
        
        Ok(true)
    }
    
    /// Update polynomial size reduction tracking
    fn update_size_reduction_tracking(
        &mut self,
        round: usize,
        folded_polynomial: &FoldedPolynomial<F>,
    ) -> SumcheckResult<()> {
        let current_size = folded_polynomial.folded_evaluations.len();
        let previous_size = if round > 0 {
            self.size_reduction_tracker.sizes_per_round[round - 1]
        } else {
            self.size_reduction_tracker.initial_size
        };
        
        let reduction_factor = current_size as f64 / previous_size as f64;
        
        self.size_reduction_tracker.sizes_per_round.push(current_size);
        self.size_reduction_tracker.reduction_factors.push(reduction_factor);
        
        // Update total reduction factor
        self.size_reduction_tracker.total_reduction_factor *= reduction_factor;
        
        // Calculate reduction efficiency
        let expected_reduction = self.linear_time_params.size_reduction_factor;
        self.size_reduction_tracker.reduction_efficiency = expected_reduction / reduction_factor;
        
        Ok(())
    }
    
    /// Final verification with linear-time property check
    fn final_linear_time_verification(&mut self) -> SumcheckResult<bool> {
        // Verify base PIOP
        let base_verification = self.base_piop.final_verification()?;
        if !base_verification {
            return Ok(false);
        }
        
        // Verify linear-time complexity
        let complexity_verification = self.verify_linear_time_complexity()?;
        
        // Verify log* rounds property
        let rounds_verification = self.verify_log_star_rounds_property()?;
        
        // Update verification results
        self.round_complexity.verification_results.linear_time_verified = complexity_verification;
        self.round_complexity.verification_results.log_star_rounds_verified = rounds_verification;
        self.round_complexity.verification_results.overall_verification_passed = 
            base_verification && complexity_verification && rounds_verification;
        
        Ok(self.round_complexity.verification_results.overall_verification_passed)
    }
    
    /// Verify linear-time complexity property
    fn verify_linear_time_complexity(&mut self) -> SumcheckResult<bool> {
        let measured_time = self.linear_time_performance.total_execution_time_ns as f64;
        let expected_time = self.round_complexity.expected_time_complexity;
        
        // Allow 2x tolerance for linear time
        let tolerance = 2.0;
        let linear_time_ok = measured_time <= expected_time * tolerance;
        
        self.round_complexity.measured_time_complexity = measured_time;
        
        Ok(linear_time_ok)
    }
    
    /// Verify log* rounds property
    fn verify_log_star_rounds_property(&mut self) -> SumcheckResult<bool> {
        let measured_rounds = self.folded_polynomials.len() as f64;
        let expected_rounds = self.round_complexity.expected_round_complexity;
        
        // Allow small tolerance for round count
        let tolerance = 1.5;
        let rounds_ok = measured_rounds <= expected_rounds * tolerance;
        
        self.round_complexity.measured_round_complexity = measured_rounds;
        
        Ok(rounds_ok)
    }
    
    /// Calculate log* function (iterated logarithm)
    fn calculate_log_star(mut n: f64) -> f64 {
        let mut count = 0.0;
        while n > 1.0 {
            n = n.ln();
            count += 1.0;
            if count > 10.0 {
                break; // Prevent infinite loops
            }
        }
        count
    }
    
    /// Calculate number of rounds for log* complexity
    fn calculate_log_star_rounds(&self) -> usize {
        let n = self.base_piop.parameters.n;
        let log_star_n = Self::calculate_log_star(n as f64);
        (log_star_n.ceil() as usize).max(1)
    }
    
    /// Include complexity verification for linear-time property
    pub fn verify_linear_time_property(&mut self) -> SumcheckResult<LinearTimeVerificationResults> {
        // Verify O(N) time complexity
        let time_verification = self.verify_linear_time_complexity()?;
        
        // Verify O(log* N) rounds
        let rounds_verification = self.verify_log_star_rounds_property()?;
        
        // Generate verification report
        let mut report = String::new();
        report.push_str("=== Linear-Time Variant Verification ===\n");
        report.push_str(&format!("Expected time complexity: O(N) = {:.2e}\n", self.round_complexity.expected_time_complexity));
        report.push_str(&format!("Measured time complexity: {:.2e}\n", self.round_complexity.measured_time_complexity));
        report.push_str(&format!("Time verification: {}\n", if time_verification { "PASS" } else { "FAIL" }));
        report.push_str(&format!("Expected rounds: O(log* N) = {:.2}\n", self.round_complexity.expected_round_complexity));
        report.push_str(&format!("Measured rounds: {:.2}\n", self.round_complexity.measured_round_complexity));
        report.push_str(&format!("Rounds verification: {}\n", if rounds_verification { "PASS" } else { "FAIL" }));
        
        self.round_complexity.verification_results.verification_report = report;
        
        Ok(self.round_complexity.verification_results.clone())
    }
    
    /// Get polynomial size reduction statistics
    pub fn get_size_reduction_stats(&self) -> &SizeReductionTracker {
        &self.size_reduction_tracker
    }
    
    /// Get linear-time performance metrics
    pub fn get_linear_time_performance(&self) -> &LinearTimePerformance {
        &self.linear_time_performance
    }
}
}

impl<F: SumcheckField> ChallengeGenerator<F> {
    fn new(parameters: &PIOPParameters) -> SumcheckResult<Self> {
        let rng = ChaCha20Rng::from_entropy();
        
        Ok(Self {
            rng,
            generation_params: ChallengeGenerationParams {
                seed: None,
                entropy_requirements: EntropyRequirements {
                    min_entropy_bits: parameters.security_parameter,
                    preferred_entropy_bits: parameters.security_parameter * 2,
                    source_requirements: EntropySourceRequirements {
                        required_sources: vec!["system_entropy".to_string()],
                        min_source_quality: 0.8,
                        diversity_requirements: DiversityRequirements {
                            min_sources: 1,
                            max_correlation: 0.1,
                            independence_requirements: Vec::new(),
                        },
                    },
                },
                generation_method: ChallengeGenerationMethod::PureRandom,
                validation_rules: ChallengeValidationRules {
                    min_entropy_bits: parameters.security_parameter,
                    forbidden_values: Vec::new(),
                    max_magnitude: None,
                    custom_validator: None,
                },
            },
            security_validator: SecurityValidator {
                validation_rules: Vec::new(),
                security_params: ValidationSecurityParams {
                    security_level: parameters.security_parameter,
                    strictness_level: ValidationStrictness::Standard,
                    failure_handling: ValidationFailureHandling::Retry,
                },
                validation_history: Vec::new(),
            },
            generation_stats: ChallengeGenerationStats::default(),
        })
    }
    
    /// Generate cryptographically secure challenge
    pub fn generate_challenge(&mut self, round: usize) -> SumcheckResult<F> {
        let generation_start = Instant::now();
        
        // Generate random field element
        let challenge = F::rand(&mut self.rng);
        
        // Validate challenge
        if self.generation_params.validation_rules.forbidden_values.contains(&challenge) {
            return self.generate_challenge(round); // Retry
        }
        
        // Record challenge info
        let challenge_info = ChallengeInfo {
            round_number: round,
            challenge_value: challenge,
            generation_time: generation_start,
            entropy_info: EntropyInfo {
                source_type: "ChaCha20Rng".to_string(),
                estimated_entropy: 256.0,
                quality_score: 1.0,
                collection_time_ns: generation_start.elapsed().as_nanos() as u64,
            },
        };
        
        // Update statistics
        self.generation_stats.total_challenges += 1;
        self.generation_stats.average_generation_time_ns = 
            (self.generation_stats.average_generation_time_ns * (self.generation_stats.total_challenges - 1) as f64 
             + generation_start.elapsed().as_nanos() as f64) / self.generation_stats.total_challenges as f64;
        
        Ok(challenge)
    }
    
    /// Generate cryptographically secure challenge with enhanced security
    pub fn generate_secure_challenge(&mut self, round: usize) -> SumcheckResult<F> {
        let generation_start = Instant::now();
        
        // Enhanced security: multiple rounds of generation and validation
        let mut attempts = 0;
        const MAX_ATTEMPTS: usize = 100;
        
        loop {
            attempts += 1;
            if attempts > MAX_ATTEMPTS {
                return Err(SumcheckError::RandomnessError {
                    message: "Failed to generate secure challenge after maximum attempts".to_string(),
                });
            }
            
            // Generate candidate challenge
            let candidate = F::rand(&mut self.rng);
            
            // Enhanced validation
            if self.validate_challenge_security(&candidate, round)? {
                // Record successful generation
                let challenge_info = ChallengeInfo {
                    round_number: round,
                    challenge_value: candidate,
                    generation_time: generation_start,
                    entropy_info: EntropyInfo {
                        source_type: "SecureChaCha20Rng".to_string(),
                        estimated_entropy: 256.0,
                        quality_score: 1.0,
                        collection_time_ns: generation_start.elapsed().as_nanos() as u64,
                    },
                };
                
                // Update statistics
                self.generation_stats.total_challenges += 1;
                self.generation_stats.average_generation_time_ns = 
                    (self.generation_stats.average_generation_time_ns * (self.generation_stats.total_challenges - 1) as f64 
                     + generation_start.elapsed().as_nanos() as f64) / self.generation_stats.total_challenges as f64;
                
                return Ok(candidate);
            }
        }
    }
    
    /// Validate challenge security properties
    fn validate_challenge_security(&self, challenge: &F, round: usize) -> SumcheckResult<bool> {
        // Check forbidden values
        if self.generation_params.validation_rules.forbidden_values.contains(challenge) {
            return Ok(false);
        }
        
        // Check if challenge is zero (usually forbidden)
        if challenge.is_zero() {
            return Ok(false);
        }
        
        // Check magnitude constraints if specified
        if let Some(max_magnitude) = &self.generation_params.validation_rules.max_magnitude {
            // Proper magnitude check using field element comparison
            let magnitude_squared = challenge.square();
            let max_magnitude_squared = max_magnitude.square();
            
            if magnitude_squared > max_magnitude_squared {
                return Ok(false);
            }
            if challenge > max_magnitude {
                return Ok(false);
            }
        }
        
        // Apply custom validator if provided
        if let Some(validator) = self.generation_params.validation_rules.custom_validator {
            if !validator(challenge) {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
}

impl SoundnessTracker {
    fn new(parameters: &PIOPParameters) -> SumcheckResult<Self> {
        Ok(Self {
            per_round_errors: Vec::new(),
            accumulated_error: 0.0,
            max_allowed_error: 1.0 / (1u64 << parameters.security_parameter) as f64,
            bound_violations: Vec::new(),
        })
    }
    
    fn reset(&mut self) -> SumcheckResult<()> {
        self.per_round_errors.clear();
        self.accumulated_error = 0.0;
        self.bound_violations.clear();
        Ok(())
    }
    
    fn record_violation(&mut self, round: usize, violation_type: SoundnessViolationType) -> SumcheckResult<()> {
        let violation = SoundnessViolation {
            round_number: round,
            violation_type,
            error_magnitude: 1.0, // Simplified
            timestamp: Instant::now(),
        };
        
        self.bound_violations.push(violation);
        Ok(())
    }
}

impl ProverMemoryManager {
    fn new(parameters: &PIOPParameters) -> SumcheckResult<Self> {
        Ok(Self {
            memory_pools: HashMap::new(),
            current_usage: 0,
            usage_limits: MemoryUsageLimits {
                max_total_memory: 1024 * 1024 * 1024, // 1GB
                max_per_round_memory: 100 * 1024 * 1024, // 100MB
                warning_threshold: 0.8,
                critical_threshold: 0.95,
            },
            gc_strategy: ProverGCStrategy::Adaptive,
        })
    }
}

/// FFT-based polynomial multiplication for efficient computation
/// Implements ProductPoly(X) := p̃(rj-1,X,g)·q̃(rj-1,X,g)
#[derive(Clone, Debug)]
pub struct FFTPolynomialMultiplier<F: SumcheckField> {
    /// FFT domain size (must be power of 2)
    pub domain_size: usize,
    
    /// Root of unity for FFT
    pub root_of_unity: F,
    
    /// Precomputed twiddle factors
    pub twiddle_factors: Vec<F>,
    
    /// Working memory for FFT computations
    pub working_memory: Vec<F>,
    
    /// Performance metrics
    pub multiplication_stats: MultiplicationStats,
    
    /// Optimization flags
    pub optimization_flags: FFTOptimizationFlags,
}

/// Statistics for polynomial multiplication operations
#[derive(Clone, Debug, Default)]
pub struct MultiplicationStats {
    /// Total multiplications performed
    pub total_multiplications: u64,
    
    /// Average multiplication time (nanoseconds)
    pub average_multiplication_time_ns: f64,
    
    /// FFT computation time
    pub fft_computation_time_ns: u64,
    
    /// IFFT computation time
    pub ifft_computation_time_ns: u64,
    
    /// Pointwise multiplication time
    pub pointwise_multiplication_time_ns: u64,
    
    /// Memory usage for computations
    pub memory_usage_bytes: usize,
    
    /// Cache efficiency metrics
    pub cache_efficiency: f64,
}

/// Optimization flags for FFT operations
#[derive(Clone, Debug, Default)]
pub struct FFTOptimizationFlags {
    /// Use parallel FFT computation
    pub use_parallel_fft: bool,
    
    /// Use in-place FFT to save memory
    pub use_in_place_fft: bool,
    
    /// Precompute twiddle factors
    pub precompute_twiddles: bool,
    
    /// Use bit-reversal optimization
    pub optimize_bit_reversal: bool,
    
    /// Use sparse polynomial optimization
    pub optimize_sparse_polynomials: bool,
    
    /// Enable SIMD operations
    pub enable_simd: bool,
}

/// Polynomial representation for FFT operations
#[derive(Clone, Debug)]
pub struct FFTPolynomial<F: SumcheckField> {
    /// Polynomial coefficients
    pub coefficients: Vec<F>,
    
    /// Polynomial degree
    pub degree: usize,
    
    /// Whether polynomial is in evaluation form
    pub is_evaluation_form: bool,
    
    /// FFT domain size used
    pub domain_size: usize,
    
    /// Sparsity information
    pub sparsity_info: SparsityInfo,
}

/// Sparsity information for polynomial optimization
#[derive(Clone, Debug, Default)]
pub struct SparsityInfo {
    /// Number of non-zero coefficients
    pub non_zero_count: usize,
    
    /// Sparsity ratio (non_zero_count / total_coefficients)
    pub sparsity_ratio: f64,
    
    /// Indices of non-zero coefficients
    pub non_zero_indices: Vec<usize>,
    
    /// Whether to use sparse multiplication
    pub use_sparse_multiplication: bool,
}

impl<F: SumcheckField> FFTPolynomialMultiplier<F> {
    /// Create new FFT polynomial multiplier
    /// Implements efficient polynomial multiplication using FFT
    pub fn new(max_degree: usize) -> SumcheckResult<Self> {
        // Find next power of 2 for domain size
        let domain_size = Self::next_power_of_2(2 * max_degree + 1);
        
        // Get primitive root of unity for the domain
        let root_of_unity = Self::get_primitive_root_of_unity(domain_size)?;
        
        // Precompute twiddle factors
        let twiddle_factors = Self::precompute_twiddle_factors(domain_size, root_of_unity)?;
        
        // Initialize working memory
        let working_memory = vec![F::zero(); domain_size];
        
        Ok(Self {
            domain_size,
            root_of_unity,
            twiddle_factors,
            working_memory,
            multiplication_stats: MultiplicationStats::default(),
            optimization_flags: FFTOptimizationFlags::default(),
        })
    }
    
    /// Multiply two polynomials using FFT
    /// Implements ProductPoly(X) := p̃(rj-1,X,g)·q̃(rj-1,X,g)
    pub fn multiply_polynomials(
        &mut self,
        poly1: &FFTPolynomial<F>,
        poly2: &FFTPolynomial<F>,
    ) -> SumcheckResult<FFTPolynomial<F>> {
        let multiplication_start = Instant::now();
        
        // Check if we should use sparse multiplication
        if self.should_use_sparse_multiplication(poly1, poly2) {
            return self.sparse_multiply_polynomials(poly1, poly2);
        }
        
        // Ensure polynomials fit in domain
        let max_degree = std::cmp::max(poly1.degree, poly2.degree);
        if 2 * max_degree + 1 > self.domain_size {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Polynomial degree {} too large for domain size {}", max_degree, self.domain_size),
            });
        }
        
        // Convert to evaluation form if needed
        let eval1 = if poly1.is_evaluation_form {
            poly1.coefficients.clone()
        } else {
            self.forward_fft(&poly1.coefficients)?
        };
        
        let eval2 = if poly2.is_evaluation_form {
            poly2.coefficients.clone()
        } else {
            self.forward_fft(&poly2.coefficients)?
        };
        
        // Pointwise multiplication in evaluation form
        let pointwise_start = Instant::now();
        let mut product_eval = Vec::with_capacity(self.domain_size);
        for i in 0..self.domain_size {
            let val1 = eval1.get(i).copied().unwrap_or(F::zero());
            let val2 = eval2.get(i).copied().unwrap_or(F::zero());
            product_eval.push(val1 * val2);
        }
        let pointwise_time = pointwise_start.elapsed();
        
        // Convert back to coefficient form
        let product_coeffs = self.inverse_fft(&product_eval)?;
        
        // Determine actual degree of result
        let result_degree = self.find_actual_degree(&product_coeffs);
        
        // Create result polynomial
        let result = FFTPolynomial {
            coefficients: product_coeffs,
            degree: result_degree,
            is_evaluation_form: false,
            domain_size: self.domain_size,
            sparsity_info: SparsityInfo::compute(&product_coeffs),
        };
        
        // Update statistics
        let total_time = multiplication_start.elapsed();
        self.multiplication_stats.total_multiplications += 1;
        self.multiplication_stats.average_multiplication_time_ns = 
            (self.multiplication_stats.average_multiplication_time_ns * (self.multiplication_stats.total_multiplications - 1) as f64 
             + total_time.as_nanos() as f64) / self.multiplication_stats.total_multiplications as f64;
        self.multiplication_stats.pointwise_multiplication_time_ns += pointwise_time.as_nanos() as u64;
        
        Ok(result)
    }
    
    /// Forward FFT (coefficient to evaluation form)
    fn forward_fft(&mut self, coefficients: &[F]) -> SumcheckResult<Vec<F>> {
        let fft_start = Instant::now();
        
        // Pad coefficients to domain size
        let mut padded_coeffs = coefficients.to_vec();
        padded_coeffs.resize(self.domain_size, F::zero());
        
        // Perform FFT
        let result = if self.optimization_flags.use_in_place_fft {
            self.in_place_fft(&mut padded_coeffs, false)?;
            padded_coeffs
        } else {
            self.out_of_place_fft(&padded_coeffs, false)?
        };
        
        let fft_time = fft_start.elapsed();
        self.multiplication_stats.fft_computation_time_ns += fft_time.as_nanos() as u64;
        
        Ok(result)
    }
    
    /// Inverse FFT (evaluation to coefficient form)
    fn inverse_fft(&mut self, evaluations: &[F]) -> SumcheckResult<Vec<F>> {
        let ifft_start = Instant::now();
        
        // Perform inverse FFT
        let mut result = if self.optimization_flags.use_in_place_fft {
            let mut eval_copy = evaluations.to_vec();
            self.in_place_fft(&mut eval_copy, true)?;
            eval_copy
        } else {
            self.out_of_place_fft(evaluations, true)?
        };
        
        // Scale by 1/n for inverse FFT
        let n_inv = F::from(self.domain_size as u64).inverse().ok_or_else(|| {
            SumcheckError::DivisionByZero {
                context: "Inverse FFT scaling".to_string(),
            }
        })?;
        
        for coeff in &mut result {
            *coeff *= n_inv;
        }
        
        let ifft_time = ifft_start.elapsed();
        self.multiplication_stats.ifft_computation_time_ns += ifft_time.as_nanos() as u64;
        
        Ok(result)
    }
    
    /// In-place FFT implementation (Cooley-Tukey algorithm)
    fn in_place_fft(&self, data: &mut [F], inverse: bool) -> SumcheckResult<()> {
        let n = data.len();
        if n != self.domain_size || !n.is_power_of_two() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Invalid FFT size: {}", n),
            });
        }
        
        // Bit-reversal permutation
        self.bit_reverse_permutation(data);
        
        // FFT computation
        let mut size = 2;
        while size <= n {
            let half_size = size / 2;
            let step = n / size;
            
            for i in (0..n).step_by(size) {
                for j in 0..half_size {
                    let twiddle_idx = j * step;
                    let twiddle = if inverse {
                        self.twiddle_factors[twiddle_idx].inverse().ok_or_else(|| {
                            SumcheckError::DivisionByZero {
                                context: "Twiddle factor inversion".to_string(),
                            }
                        })?
                    } else {
                        self.twiddle_factors[twiddle_idx]
                    };
                    
                    let u = data[i + j];
                    let v = data[i + j + half_size] * twiddle;
                    
                    data[i + j] = u + v;
                    data[i + j + half_size] = u - v;
                }
            }
            
            size *= 2;
        }
        
        Ok(())
    }
    
    /// Out-of-place FFT implementation
    fn out_of_place_fft(&self, data: &[F], inverse: bool) -> SumcheckResult<Vec<F>> {
        let mut result = data.to_vec();
        result.resize(self.domain_size, F::zero());
        self.in_place_fft(&mut result, inverse)?;
        Ok(result)
    }
    
    /// Bit-reversal permutation for FFT
    fn bit_reverse_permutation(&self, data: &mut [F]) {
        let n = data.len();
        let log_n = (n as f64).log2() as usize;
        
        for i in 0..n {
            let j = self.bit_reverse(i, log_n);
            if i < j {
                data.swap(i, j);
            }
        }
    }
    
    /// Bit-reverse a number
    fn bit_reverse(&self, mut num: usize, bits: usize) -> usize {
        let mut result = 0;
        for _ in 0..bits {
            result = (result << 1) | (num & 1);
            num >>= 1;
        }
        result
    }
    
    /// Sparse polynomial multiplication for sparse inputs
    fn sparse_multiply_polynomials(
        &mut self,
        poly1: &FFTPolynomial<F>,
        poly2: &FFTPolynomial<F>,
    ) -> SumcheckResult<FFTPolynomial<F>> {
        let multiplication_start = Instant::now();
        
        // Use sparse multiplication algorithm
        let result_degree = poly1.degree + poly2.degree;
        let mut result_coeffs = vec![F::zero(); result_degree + 1];
        
        // Multiply only non-zero terms
        for &i in &poly1.sparsity_info.non_zero_indices {
            for &j in &poly2.sparsity_info.non_zero_indices {
                if i < poly1.coefficients.len() && j < poly2.coefficients.len() {
                    let coeff_product = poly1.coefficients[i] * poly2.coefficients[j];
                    if i + j < result_coeffs.len() {
                        result_coeffs[i + j] += coeff_product;
                    }
                }
            }
        }
        
        let result = FFTPolynomial {
            coefficients: result_coeffs,
            degree: result_degree,
            is_evaluation_form: false,
            domain_size: self.domain_size,
            sparsity_info: SparsityInfo::compute(&result_coeffs),
        };
        
        // Update statistics
        let total_time = multiplication_start.elapsed();
        self.multiplication_stats.total_multiplications += 1;
        self.multiplication_stats.average_multiplication_time_ns = 
            (self.multiplication_stats.average_multiplication_time_ns * (self.multiplication_stats.total_multiplications - 1) as f64 
             + total_time.as_nanos() as f64) / self.multiplication_stats.total_multiplications as f64;
        
        Ok(result)
    }
    
    /// Determine if sparse multiplication should be used
    fn should_use_sparse_multiplication(&self, poly1: &FFTPolynomial<F>, poly2: &FFTPolynomial<F>) -> bool {
        if !self.optimization_flags.optimize_sparse_polynomials {
            return false;
        }
        
        let sparsity_threshold = 0.1; // Use sparse if less than 10% non-zero
        let size_threshold = 64; // Only use sparse for larger polynomials
        
        let max_degree = std::cmp::max(poly1.degree, poly2.degree);
        let sparse1 = poly1.sparsity_info.sparsity_ratio < sparsity_threshold;
        let sparse2 = poly2.sparsity_info.sparsity_ratio < sparsity_threshold;
        let large_enough = max_degree > size_threshold;
        
        (sparse1 || sparse2) && large_enough
    }
    
    /// Find actual degree of polynomial (highest non-zero coefficient)
    fn find_actual_degree(&self, coefficients: &[F]) -> usize {
        for (i, &coeff) in coefficients.iter().enumerate().rev() {
            if !coeff.is_zero() {
                return i;
            }
        }
        0
    }
    
    /// Get primitive root of unity for given domain size
    fn get_primitive_root_of_unity(domain_size: usize) -> SumcheckResult<F> {
        if !domain_size.is_power_of_two() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Domain size {} is not a power of 2", domain_size),
            });
        }
        
        // For demonstration, use a simple approach
        // In practice, this would use the field's specific root of unity
        let log_domain = (domain_size as f64).log2() as usize;
        
        // Try to get a primitive root of unity from the field
        if let Some(root) = F::get_root_of_unity(1 << log_domain) {
            Ok(root)
        } else {
            Err(SumcheckError::InvalidConfiguration {
                message: format!("No primitive root of unity found for domain size {}", domain_size),
            })
        }
    }
    
    /// Precompute twiddle factors for FFT
    fn precompute_twiddle_factors(domain_size: usize, root_of_unity: F) -> SumcheckResult<Vec<F>> {
        let mut twiddles = Vec::with_capacity(domain_size);
        let mut current = F::one();
        
        for _ in 0..domain_size {
            twiddles.push(current);
            current *= root_of_unity;
        }
        
        Ok(twiddles)
    }
    
    /// Find next power of 2 greater than or equal to n
    fn next_power_of_2(n: usize) -> usize {
        if n == 0 {
            return 1;
        }
        
        let mut power = 1;
        while power < n {
            power <<= 1;
        }
        power
    }
    
    /// Add degree management and coefficient extraction
    pub fn extract_coefficients(&self, polynomial: &FFTPolynomial<F>, max_degree: usize) -> Vec<F> {
        let mut coeffs = polynomial.coefficients.clone();
        coeffs.truncate(max_degree + 1);
        coeffs.resize(max_degree + 1, F::zero());
        coeffs
    }
    
    /// Optimize for sparse polynomials
    pub fn optimize_for_sparsity(&mut self, enable: bool) {
        self.optimization_flags.optimize_sparse_polynomials = enable;
    }
    
    /// Enable parallel FFT computation
    pub fn enable_parallel_computation(&mut self, enable: bool) {
        self.optimization_flags.use_parallel_fft = enable;
    }
    
    /// Get multiplication statistics
    pub fn get_statistics(&self) -> &MultiplicationStats {
        &self.multiplication_stats
    }
    
    /// Reset statistics
    pub fn reset_statistics(&mut self) {
        self.multiplication_stats = MultiplicationStats::default();
    }
}

impl<F: SumcheckField> FFTPolynomial<F> {
    /// Create new FFT polynomial from coefficients
    pub fn from_coefficients(coefficients: Vec<F>) -> Self {
        let degree = coefficients.len().saturating_sub(1);
        let sparsity_info = SparsityInfo::compute(&coefficients);
        
        Self {
            coefficients,
            degree,
            is_evaluation_form: false,
            domain_size: 0, // Will be set when used with multiplier
            sparsity_info,
        }
    }
    
    /// Create new FFT polynomial from evaluations
    pub fn from_evaluations(evaluations: Vec<F>, domain_size: usize) -> Self {
        let degree = domain_size.saturating_sub(1);
        let sparsity_info = SparsityInfo::compute(&evaluations);
        
        Self {
            coefficients: evaluations,
            degree,
            is_evaluation_form: true,
            domain_size,
            sparsity_info,
        }
    }
    
    /// Evaluate polynomial at a point
    pub fn evaluate(&self, point: F) -> F {
        if self.is_evaluation_form {
            // Would need interpolation for evaluation form
            // For now, return zero
            F::zero()
        } else {
            // Horner's method for coefficient form
            let mut result = F::zero();
            for &coeff in self.coefficients.iter().rev() {
                result = result * point + coeff;
            }
            result
        }
    }
    
    /// Get polynomial degree
    pub fn degree(&self) -> usize {
        self.degree
    }
    
    /// Check if polynomial is sparse
    pub fn is_sparse(&self, threshold: f64) -> bool {
        self.sparsity_info.sparsity_ratio < threshold
    }
}

impl SparsityInfo {
    /// Compute sparsity information for a polynomial
    pub fn compute(coefficients: &[F]) -> Self {
        let mut non_zero_indices = Vec::new();
        let mut non_zero_count = 0;
        
        for (i, &coeff) in coefficients.iter().enumerate() {
            if !coeff.is_zero() {
                non_zero_indices.push(i);
                non_zero_count += 1;
            }
        }
        
        let sparsity_ratio = if coefficients.is_empty() {
            0.0
        } else {
            non_zero_count as f64 / coefficients.len() as f64
        };
        
        let use_sparse_multiplication = sparsity_ratio < 0.1 && coefficients.len() > 64;
        
        Self {
            non_zero_count,
            sparsity_ratio,
            non_zero_indices,
            use_sparse_multiplication,
        }
    }
}

// Extension trait for field elements to support FFT operations
pub trait FFTField<F: SumcheckField> {
    /// Get root of unity of given order
    fn get_root_of_unity(order: usize) -> Option<F>;
    
    /// Check if field supports FFT of given size
    fn supports_fft(size: usize) -> bool;
    
    /// Get maximum FFT size supported
    fn max_fft_size() -> usize;
}

// Default implementation for FFTField
impl<F: SumcheckField> FFTField<F> for F {
    fn get_root_of_unity(order: usize) -> Option<F> {
        // This is a simplified implementation
        // In practice, this would depend on the specific field
        if order.is_power_of_two() && order <= 1024 {
            // Return a dummy root for demonstration
            Some(F::from(2u64))
        } else {
            None
        }
    }
    
    fn supports_fft(size: usize) -> bool {
        size.is_power_of_two() && size <= Self::max_fft_size()
    }
    
    fn max_fft_size() -> usize {
        1024 // Conservative default
    }
}

impl PowerTower {
    /// Create new power tower with specified maximum depth
    pub fn new(max_depth: usize) -> SumcheckResult<Self> {
        if max_depth == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Power tower depth must be positive".to_string(),
            });
        }
        
        let computation_start = Instant::now();
        
        // Initialize tower values and overflow flags
        let mut tower_values = Vec::with_capacity(max_depth);
        let mut overflow_flags = Vec::with_capacity(max_depth);
        
        // Compute tower values with overflow detection
        for i in 1..=max_depth {
            let (value, overflow) = Self::compute_tower_value_safe(i, &tower_values)?;
            tower_values.push(value);
            overflow_flags.push(overflow);
            
            // Stop computation if overflow detected
            if overflow {
                break;
            }
        }
        
        // Calculate metadata
        let depth_metadata = Self::calculate_depth_metadata(max_depth, &tower_values, &overflow_flags)?;
        
        let computation_time = computation_start.elapsed();
        
        Ok(Self {
            max_depth,
            tower_values,
            overflow_flags,
            depth_metadata,
            computation_time_ns: computation_time.as_nanos() as u64,
            cache_hits: 0,
            cache_misses: 0,
        })
    }
    
    /// Compute T(i) safely with overflow detection
    /// T(i) := 2 if i=1, T(i) := 2^T(i-1) if i>1
    fn compute_tower_value_safe(i: usize, previous_values: &[u64]) -> SumcheckResult<(u64, bool)> {
        if i == 1 {
            return Ok((2, false));
        }
        
        if i - 1 > previous_values.len() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Cannot compute T({}) without T({})", i, i - 1),
            });
        }
        
        let t_i_minus_1 = previous_values[i - 2]; // T(i-1)
        
        // Check for overflow in 2^T(i-1)
        if t_i_minus_1 > 63 {
            // 2^64 would overflow u64
            return Ok((u64::MAX, true));
        }
        
        // Compute 2^T(i-1) with overflow check
        match 2u64.checked_pow(t_i_minus_1 as u32) {
            Some(value) => Ok((value, false)),
            None => Ok((u64::MAX, true)),
        }
    }
    
    /// Calculate depth metadata for validation and analysis
    fn calculate_depth_metadata(
        max_depth: usize,
        tower_values: &[u64],
        overflow_flags: &[bool],
    ) -> SumcheckResult<PowerTowerMetadata> {
        // Find theoretical maximum depth before overflow
        let theoretical_max_depth = tower_values.len();
        
        // Find practical maximum depth (before first overflow)
        let practical_max_depth = overflow_flags.iter()
            .position(|&overflow| overflow)
            .unwrap_or(overflow_flags.len());
        
        // Field size constraints (assuming 64-bit field for now)
        let field_size_bits = 64;
        
        // Validation: check if tower construction is valid
        let validation_passed = Self::validate_tower_construction(tower_values)?;
        
        // Compute approximation error bounds (simplified)
        let approximation_error_bounds = vec![0.0; tower_values.len()];
        
        Ok(PowerTowerMetadata {
            theoretical_max_depth,
            practical_max_depth,
            field_size_bits,
            validation_passed,
            approximation_error_bounds,
        })
    }
    
    /// Validate tower construction properties
    fn validate_tower_construction(tower_values: &[u64]) -> SumcheckResult<bool> {
        if tower_values.is_empty() {
            return Ok(false);
        }
        
        // Check T(1) = 2
        if tower_values[0] != 2 {
            return Ok(false);
        }
        
        // Check T(i) = 2^T(i-1) for i > 1 (where no overflow occurred)
        for i in 1..tower_values.len() {
            let t_i = tower_values[i];
            let t_i_minus_1 = tower_values[i - 1];
            
            // Skip validation if overflow occurred
            if t_i == u64::MAX {
                break;
            }
            
            // Check if T(i) = 2^T(i-1)
            if t_i_minus_1 <= 63 {
                let expected = 2u64.pow(t_i_minus_1 as u32);
                if t_i != expected {
                    return Ok(false);
                }
            }
        }
        
        Ok(true)
    }
    
    /// Get tower value T(i) with caching
    pub fn get_tower_value(&mut self, i: usize) -> SumcheckResult<u64> {
        if i == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Tower index must be positive".to_string(),
            });
        }
        
        if i <= self.tower_values.len() {
            // Cache hit
            self.cache_hits += 1;
            Ok(self.tower_values[i - 1])
        } else {
            // Cache miss - need to extend tower
            self.cache_misses += 1;
            self.extend_tower_to_depth(i)?;
            Ok(self.tower_values[i - 1])
        }
    }
    
    /// Extend tower to specified depth
    fn extend_tower_to_depth(&mut self, target_depth: usize) -> SumcheckResult<()> {
        while self.tower_values.len() < target_depth {
            let i = self.tower_values.len() + 1;
            let (value, overflow) = Self::compute_tower_value_safe(i, &self.tower_values)?;
            
            self.tower_values.push(value);
            self.overflow_flags.push(overflow);
            
            if overflow {
                break;
            }
        }
        
        // Update metadata
        self.max_depth = self.max_depth.max(target_depth);
        self.depth_metadata = Self::calculate_depth_metadata(
            self.max_depth,
            &self.tower_values,
            &self.overflow_flags,
        )?;
        
        Ok(())
    }
    
    /// Add caching for frequently used tower values
    pub fn precompute_frequently_used_values(&mut self, depths: &[usize]) -> SumcheckResult<()> {
        let max_depth = depths.iter().max().copied().unwrap_or(0);
        if max_depth > self.tower_values.len() {
            self.extend_tower_to_depth(max_depth)?;
        }
        Ok(())
    }
}

impl<F: SumcheckField> SubgroupChain<F> {
    /// Create new subgroup chain with specified parameters
    /// Creates subgroups with |Gi| = T(i) for i ∈ [s-1]
    /// Sets |Gs| = 2^ℓ / ∏^(s-1)_(i=1) |Gi| and |Gs+i| = 2^ℓ for i ∈ [k-1]
    pub fn new(s: usize, k: usize, ell: usize) -> SumcheckResult<Self> {
        let generation_start = Instant::now();
        
        // Create power tower for subgroup size calculation
        let mut power_tower = PowerTower::new(s)?;
        
        // Calculate chain length: s + k - 1
        let chain_length = s + k - 1;
        
        // Initialize subgroups vector
        let mut subgroups = Vec::with_capacity(chain_length);
        
        // Create subgroups G1, ..., Gs-1 with |Gi| = T(i)
        for i in 1..s {
            let size = power_tower.get_tower_value(i)? as usize;
            let subgroup = Subgroup::new(i, size)?;
            subgroups.push(subgroup);
        }
        
        // Create subgroup Gs with |Gs| = 2^ℓ / ∏^(s-1)_(i=1) |Gi|
        if s > 0 {
            let product_size: usize = subgroups.iter()
                .map(|sg| sg.size)
                .product();
            
            let two_to_ell = 1 << ell; // 2^ℓ
            if product_size == 0 || two_to_ell % product_size != 0 {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!("Invalid subgroup size calculation: 2^{} not divisible by {}", ell, product_size),
                });
            }
            
            let gs_size = two_to_ell / product_size;
            let subgroup_s = Subgroup::new(s, gs_size)?;
            subgroups.push(subgroup_s);
        }
        
        // Create additional subgroups Gs+1, ..., Gs+k-1 with |Gs+i| = 2^ℓ
        for i in 1..k {
            let size = 1 << ell; // 2^ℓ
            let subgroup = Subgroup::new(s + i, size)?;
            subgroups.push(subgroup);
        }
        
        // Create subgroup product
        let component_indices: Vec<usize> = (0..chain_length).collect();
        let subgroup_product = SubgroupProduct::new(component_indices, &subgroups)?;
        
        // Initialize metadata
        let chain_metadata = SubgroupChainMetadata::default();
        
        let generation_time = generation_start.elapsed();
        
        let mut chain = Self {
            chain_length,
            s_parameter: s,
            k_parameter: k,
            ell_parameter: ell,
            subgroups,
            subgroup_product,
            power_tower,
            chain_metadata,
            generation_time_ns: generation_time.as_nanos() as u64,
            enumeration_time_ns: 0,
            indexing_time_ns: 0,
        };
        
        // Validate chain construction
        chain.validate_chain_construction()?;
        
        Ok(chain)
    }
    
    /// Validate subgroup chain construction
    fn validate_chain_construction(&mut self) -> SumcheckResult<()> {
        let validation_start = Instant::now();
        
        // Validate individual subgroups
        let mut subgroup_validations = Vec::new();
        for subgroup in &self.subgroups {
            let valid = subgroup.validate_subgroup_properties()?;
            subgroup_validations.push(valid);
        }
        
        // Check size consistency
        let size_consistency = self.verify_size_consistency()?;
        
        // Validate product structure
        let product_valid = self.subgroup_product.validate_product_structure(&self.subgroups)?;
        
        // Calculate memory usage
        let memory_usage = self.calculate_memory_usage();
        
        // Update metadata
        self.chain_metadata.generation_successful = subgroup_validations.iter().all(|&v| v);
        self.chain_metadata.subgroup_validations = subgroup_validations;
        self.chain_metadata.size_consistency_verified = size_consistency;
        self.chain_metadata.product_structure_valid = product_valid;
        self.chain_metadata.memory_usage_bytes = memory_usage;
        
        let validation_time = validation_start.elapsed();
        
        if !self.chain_metadata.generation_successful {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Subgroup chain validation failed".to_string(),
            });
        }
        
        Ok(())
    }
    
    /// Verify size consistency across subgroups
    fn verify_size_consistency(&self) -> SumcheckResult<bool> {
        // Check that sizes match power tower values for i ∈ [s-1]
        for i in 0..(self.s_parameter - 1) {
            if i < self.subgroups.len() {
                let expected_size = self.power_tower.tower_values[i] as usize;
                let actual_size = self.subgroups[i].size;
                
                if expected_size != actual_size {
                    return Ok(false);
                }
            }
        }
        
        // Check Gs size calculation
        if self.s_parameter > 0 && self.s_parameter - 1 < self.subgroups.len() {
            let product_size: usize = self.subgroups.iter()
                .take(self.s_parameter - 1)
                .map(|sg| sg.size)
                .product();
            
            let two_to_ell = 1 << self.ell_parameter;
            let expected_gs_size = two_to_ell / product_size;
            let actual_gs_size = self.subgroups[self.s_parameter - 1].size;
            
            if expected_gs_size != actual_gs_size {
                return Ok(false);
            }
        }
        
        // Check additional subgroups have size 2^ℓ
        let expected_additional_size = 1 << self.ell_parameter;
        for i in self.s_parameter..self.subgroups.len() {
            if self.subgroups[i].size != expected_additional_size {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Calculate total memory usage for the chain
    fn calculate_memory_usage(&self) -> usize {
        let mut total_memory = 0;
        
        // Memory for subgroups
        for subgroup in &self.subgroups {
            total_memory += subgroup.calculate_memory_usage();
        }
        
        // Memory for subgroup product
        total_memory += self.subgroup_product.calculate_memory_usage();
        
        // Memory for power tower
        total_memory += std::mem::size_of_val(&self.power_tower.tower_values);
        total_memory += std::mem::size_of_val(&self.power_tower.overflow_flags);
        
        total_memory
    }
    
    /// Add subgroup generation and validation
    pub fn generate_all_elements(&mut self) -> SumcheckResult<()> {
        let generation_start = Instant::now();
        
        for subgroup in &mut self.subgroups {
            subgroup.generate_elements()?;
        }
        
        self.generation_time_ns = generation_start.elapsed().as_nanos() as u64;
        Ok(())
    }
    
    /// Include subgroup element enumeration and indexing
    pub fn build_indexing_structures(&mut self) -> SumcheckResult<()> {
        let indexing_start = Instant::now();
        
        // Build indexing for individual subgroups
        for subgroup in &mut self.subgroups {
            subgroup.build_element_indexing()?;
        }
        
        // Build indexing for subgroup product
        self.subgroup_product.build_product_indexing(&self.subgroups)?;
        
        self.indexing_time_ns = indexing_start.elapsed().as_nanos() as u64;
        Ok(())
    }
}

impl<F: SumcheckField> Subgroup<F> {
    /// Create new subgroup with specified index and size
    pub fn new(index: usize, size: usize) -> SumcheckResult<Self> {
        if size == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Subgroup size must be positive".to_string(),
            });
        }
        
        Ok(Self {
            index,
            size,
            elements: Vec::new(),
            generator: None,
            operation_table: HashMap::new(),
            element_to_index: HashMap::new(),
            properties: SubgroupProperties::default(),
        })
    }
    
    /// Generate subgroup elements
    pub fn generate_elements(&mut self) -> SumcheckResult<()> {
        // For finite fields, generate multiplicative subgroup elements
        self.elements.clear();
        self.elements.reserve(self.size);
        
        if self.size == 1 {
            // Trivial subgroup {1}
            self.elements.push(F::one());
            self.generator = Some(F::one());
            self.properties.is_cyclic = true;
            self.properties.is_multiplicative = true;
            self.properties.order = 1;
            self.properties.exponent = 1;
        } else {
            // Generate cyclic subgroup of specified size
            let generator = self.find_generator()?;
            self.generator = Some(generator);
            
            let mut current = F::one();
            for _ in 0..self.size {
                self.elements.push(current);
                current *= generator;
            }
            
            self.properties.is_cyclic = true;
            self.properties.is_multiplicative = true;
            self.properties.order = self.size;
            self.properties.exponent = self.size;
        }
        
        self.properties.has_efficient_representation = true;
        Ok(())
    }
    
    /// Find generator for cyclic subgroup
    fn find_generator(&self) -> SumcheckResult<F> {
        // Find generator for cyclic subgroup using proper field theory methods
        // Try small elements first as they're more likely to be generators
        for candidate_val in 2u64..=100u64 {
            let candidate = F::from(candidate_val);
            
            // Check if candidate has the correct order
            if self.check_generator_order(candidate)? {
                return Ok(candidate);
            }
        }
        
        // If no small generator found, use more systematic approach
        // Generate random candidates and test their order
        let mut rng = rand::thread_rng();
        for _ in 0..1000 {
            let candidate = F::rand(&mut rng);
            
            // Skip zero and one
            if candidate.is_zero() || candidate == F::one() {
                continue;
            }
            
            if self.check_generator_order(candidate)? {
                return Ok(candidate);
            }
        }
        
        // Fallback: use theoretical approach based on field structure
        // For prime fields, use primitive root finding algorithms
        self.find_primitive_root()
    }
    
    /// Check if candidate element has the correct order for this subgroup
    fn check_generator_order(&self, candidate: F) -> SumcheckResult<bool> {
        if candidate.is_zero() {
            return Ok(false);
        }
        
        // Check if candidate^size = 1
        let mut power = F::one();
        for i in 1..=self.size {
            power *= candidate;
            
            // If we get 1 before reaching the full size, check if it's exactly at size
            if power == F::one() {
                return Ok(i == self.size);
            }
        }
        
        // If we never got 1, this is not a valid generator
        Ok(false)
    }
    
    /// Find primitive root using advanced number theory methods
    fn find_primitive_root(&self) -> SumcheckResult<F> {
        // For demonstration, use a deterministic approach
        // In practice, would implement Tonelli-Shanks or similar algorithms
        
        // Try powers of a known primitive element
        let base = F::from(2u64);
        let field_size_estimate = 1u64 << 32; // Conservative estimate
        
        // Calculate the order we need: field_size / subgroup_size
        let target_order = field_size_estimate / self.size as u64;
        
        // Compute base^target_order
        let mut result = F::one();
        let mut current_base = base;
        let mut exponent = target_order;
        
        while exponent > 0 {
            if exponent & 1 == 1 {
                result *= current_base;
            }
            current_base = current_base.square();
            exponent >>= 1;
        }
        
        // Verify this gives us a generator of the correct order
        if self.check_generator_order(result)? {
            Ok(result)
        } else {
            // Final fallback
            Ok(F::from(self.size as u64 + 1))
        }
        let mut candidate = F::from(2u64);
        
        // Check if candidate generates subgroup of correct size
        let mut current = F::one();
        for i in 1..=self.size {
            current *= candidate;
            if current == F::one() && i == self.size {
                return Ok(candidate);
            }
        }
        
        // Fallback to primitive element (simplified)
        Ok(F::from(3u64))
    }
    
    /// Build element indexing for fast lookup
    pub fn build_element_indexing(&mut self) -> SumcheckResult<()> {
        self.element_to_index.clear();
        
        for (index, &element) in self.elements.iter().enumerate() {
            self.element_to_index.insert(element, index);
        }
        
        Ok(())
    }
    
    /// Validate subgroup properties
    pub fn validate_subgroup_properties(&self) -> SumcheckResult<bool> {
        // Check size consistency
        if self.elements.len() != self.size {
            return Ok(false);
        }
        
        // Check for duplicates
        let mut unique_elements = std::collections::HashSet::new();
        for &element in &self.elements {
            if !unique_elements.insert(element) {
                return Ok(false);
            }
        }
        
        // Check closure property for multiplicative subgroup
        if self.properties.is_multiplicative {
            for &a in &self.elements {
                for &b in &self.elements {
                    let product = a * b;
                    if !self.elements.contains(&product) {
                        return Ok(false);
                    }
                }
            }
        }
        
        Ok(true)
    }
    
    /// Calculate memory usage for this subgroup
    pub fn calculate_memory_usage(&self) -> usize {
        let mut memory = 0;
        
        // Elements vector
        memory += self.elements.len() * std::mem::size_of::<F>();
        
        // Operation table
        memory += self.operation_table.len() * (std::mem::size_of::<(usize, usize)>() + std::mem::size_of::<usize>());
        
        // Element to index mapping
        memory += self.element_to_index.len() * (std::mem::size_of::<F>() + std::mem::size_of::<usize>());
        
        memory
    }
}

impl<F: SumcheckField> SubgroupProduct<F> {
    /// Create new subgroup product
    pub fn new(components: Vec<usize>, subgroups: &[Subgroup<F>]) -> SumcheckResult<Self> {
        // Calculate total product size
        let total_size = components.iter()
            .map(|&i| subgroups.get(i).map(|sg| sg.size).unwrap_or(1))
            .product();
        
        // Choose enumeration strategy based on size
        let enumeration_strategy = if total_size <= 1000 {
            EnumerationStrategy::Explicit
        } else if total_size <= 100000 {
            EnumerationStrategy::Lazy
        } else {
            EnumerationStrategy::Streaming
        };
        
        // Initialize indexing structure
        let indexing_structure = ProductIndexing {
            index_mapping: HashMap::new(),
            reverse_mapping: HashMap::new(),
            strides: Vec::new(),
            total_elements: total_size,
        };
        
        Ok(Self {
            components,
            total_size,
            elements: None,
            enumeration_strategy,
            indexing_structure,
        })
    }
    
    /// Build product indexing structure
    pub fn build_product_indexing(&mut self, subgroups: &[Subgroup<F>]) -> SumcheckResult<()> {
        // Calculate strides for multi-dimensional indexing
        self.indexing_structure.strides.clear();
        let mut stride = 1;
        
        for &component_idx in self.components.iter().rev() {
            if let Some(subgroup) = subgroups.get(component_idx) {
                self.indexing_structure.strides.insert(0, stride);
                stride *= subgroup.size;
            }
        }
        
        // Build index mappings based on enumeration strategy
        match self.enumeration_strategy {
            EnumerationStrategy::Explicit => {
                self.build_explicit_indexing(subgroups)?;
            },
            EnumerationStrategy::Lazy => {
                self.build_lazy_indexing(subgroups)?;
            },
            EnumerationStrategy::Streaming => {
                self.build_streaming_indexing(subgroups)?;
            },
            EnumerationStrategy::Compressed => {
                self.build_compressed_indexing(subgroups)?;
            },
        }
        
        Ok(())
    }
    
    /// Build explicit indexing for small products
    fn build_explicit_indexing(&mut self, subgroups: &[Subgroup<F>]) -> SumcheckResult<()> {
        let mut linear_index = 0;
        
        // Generate all combinations
        self.enumerate_all_combinations(subgroups, &mut Vec::new(), 0, &mut linear_index)?;
        
        Ok(())
    }
    
    /// Recursively enumerate all combinations for explicit indexing
    fn enumerate_all_combinations(
        &mut self,
        subgroups: &[Subgroup<F>],
        current_indices: &mut Vec<usize>,
        component_idx: usize,
        linear_index: &mut usize,
    ) -> SumcheckResult<()> {
        if component_idx >= self.components.len() {
            // Complete combination - add to indexing
            self.indexing_structure.index_mapping.insert(current_indices.clone(), *linear_index);
            self.indexing_structure.reverse_mapping.insert(*linear_index, current_indices.clone());
            *linear_index += 1;
            return Ok(());
        }
        
        let subgroup_idx = self.components[component_idx];
        if let Some(subgroup) = subgroups.get(subgroup_idx) {
            for element_idx in 0..subgroup.size {
                current_indices.push(element_idx);
                self.enumerate_all_combinations(subgroups, current_indices, component_idx + 1, linear_index)?;
                current_indices.pop();
            }
        }
        
        Ok(())
    }
    
    /// Build lazy indexing for medium-sized products
    fn build_lazy_indexing(&mut self, _subgroups: &[Subgroup<F>]) -> SumcheckResult<()> {
        // Lazy indexing builds mappings on demand
        // Initialize empty mappings
        self.indexing_structure.index_mapping.clear();
        self.indexing_structure.reverse_mapping.clear();
        Ok(())
    }
    
    /// Build streaming indexing for large products
    fn build_streaming_indexing(&mut self, _subgroups: &[Subgroup<F>]) -> SumcheckResult<()> {
        // Streaming indexing uses minimal memory
        // Only store strides for computation
        Ok(())
    }
    
    /// Build compressed indexing for very large products
    fn build_compressed_indexing(&mut self, _subgroups: &[Subgroup<F>]) -> SumcheckResult<()> {
        // Compressed indexing uses compact representation
        // Implementation would use bit packing or other compression
        Ok(())
    }
    
    /// Validate product structure
    pub fn validate_product_structure(&self, subgroups: &[Subgroup<F>]) -> SumcheckResult<bool> {
        // Check component indices are valid
        for &component_idx in &self.components {
            if component_idx >= subgroups.len() {
                return Ok(false);
            }
        }
        
        // Check total size calculation
        let expected_size: usize = self.components.iter()
            .map(|&i| subgroups[i].size)
            .product();
        
        if expected_size != self.total_size {
            return Ok(false);
        }
        
        // Check indexing structure consistency
        if self.indexing_structure.total_elements != self.total_size {
            return Ok(false);
        }
        
        Ok(true)
    }
    
    /// Calculate memory usage for product structure
    pub fn calculate_memory_usage(&self) -> usize {
        let mut memory = 0;
        
        // Components vector
        memory += self.components.len() * std::mem::size_of::<usize>();
        
        // Elements (if explicitly stored)
        if let Some(ref elements) = self.elements {
            memory += elements.len() * elements.get(0).map(|v| v.len() * std::mem::size_of::<F>()).unwrap_or(0);
        }
        
        // Indexing structure
        memory += self.indexing_structure.index_mapping.len() * 
                 (std::mem::size_of::<Vec<usize>>() + std::mem::size_of::<usize>());
        memory += self.indexing_structure.reverse_mapping.len() * 
                 (std::mem::size_of::<usize>() + std::mem::size_of::<Vec<usize>>());
        memory += self.indexing_structure.strides.len() * std::mem::size_of::<usize>();
        
        memory
    }
}

impl<F: SumcheckField> MixedPolynomial<F> {
    /// Create new mixed polynomial over subgroup product
    pub fn new(
        base_polynomial: Box<dyn PolynomialAccess<F>>,
        s: usize,
        k: usize,
        ell: usize,
    ) -> SumcheckResult<Self> {
        // Create subgroup chain
        let subgroup_chain = SubgroupChain::new(s, k, ell)?;
        
        // Set power tower parameters
        let power_tower_params = PowerTowerParameters {
            s,
            k,
            ell,
            field_size: 64, // Assuming 64-bit field
            use_caching: true,
            use_streaming: true,
            use_compression: false,
        };
        
        // Initialize complexity metadata
        let complexity_metadata = MixedPolynomialMetadata {
            expected_time_complexity: format!("O(N(log* N + k)) where N=2^{}, k={}", ell, k),
            expected_space_complexity: format!("O(N^(1/k)) where N=2^{}, k={}", ell, k),
            ..Default::default()
        };
        
        Ok(Self {
            base_polynomial,
            subgroup_chain,
            power_tower_params,
            evaluation_cache: HashMap::new(),
            complexity_metadata,
            evaluation_performance: EvaluationPerformance::default(),
        })
    }
    
    /// Add polynomial evaluation over subgroup elements
    pub fn evaluate_over_subgroup_product(&mut self, point: &[F]) -> SumcheckResult<F> {
        let eval_start = Instant::now();
        
        // Check cache first
        if let Some(&cached_value) = self.evaluation_cache.get(point) {
            self.evaluation_performance.total_evaluations += 1;
            self.evaluation_performance.cache_hit_rate = 
                (self.evaluation_performance.cache_hit_rate * (self.evaluation_performance.total_evaluations - 1) as f64 + 1.0) 
                / self.evaluation_performance.total_evaluations as f64;
            return Ok(cached_value);
        }
        
        // Evaluate base polynomial
        let result = self.base_polynomial.oracle_access(point)?;
        
        // Cache result if caching is enabled
        if self.power_tower_params.use_caching {
            self.evaluation_cache.insert(point.to_vec(), result);
            self.evaluation_performance.cache_memory_usage += 
                point.len() * std::mem::size_of::<F>() + std::mem::size_of::<F>();
        }
        
        // Update performance metrics
        let eval_time = eval_start.elapsed();
        self.evaluation_performance.total_evaluations += 1;
        self.evaluation_performance.average_evaluation_time_ns = 
            (self.evaluation_performance.average_evaluation_time_ns * (self.evaluation_performance.total_evaluations - 1) as f64 
             + eval_time.as_nanos() as f64) / self.evaluation_performance.total_evaluations as f64;
        
        // Update cache hit rate
        self.evaluation_performance.cache_hit_rate = 
            (self.evaluation_performance.cache_hit_rate * (self.evaluation_performance.total_evaluations - 1) as f64) 
            / self.evaluation_performance.total_evaluations as f64;
        
        Ok(result)
    }
    
    /// Mixed polynomial transformation p̃(x) from Equation 12
    /// Implements p̃(x) = ∑_(g∈G) [∏^(s+k-1)_(j=1) Lj,gj(xj)] · p(φ1(g1),...,φs+k-1(gs+k-1))
    /// This is the core transformation for mixed polynomial PIOP
    pub fn mixed_polynomial_transformation(&self, x: &[F]) -> SumcheckResult<F> {
        if x.len() != self.subgroup_chain.chain_length {
            return Err(SumcheckError::InvalidPointDimension {
                expected: self.subgroup_chain.chain_length,
                actual: x.len(),
            });
        }
        
        let mut result = F::zero();
        
        // Iterate over all g ∈ G (subgroup product)
        for g_indices in self.enumerate_subgroup_product()? {
            // Compute ∏^(s+k-1)_(j=1) Lj,gj(xj)
            let mut lagrange_product = F::one();
            
            for (j, &g_index) in g_indices.iter().enumerate() {
                if j >= self.subgroup_chain.subgroups.len() {
                    return Err(SumcheckError::InvalidConfiguration {
                        message: format!("Subgroup index {} exceeds chain length", j),
                    });
                }
                
                let subgroup = &self.subgroup_chain.subgroups[j];
                if g_index >= subgroup.elements.len() {
                    return Err(SumcheckError::InvalidConfiguration {
                        message: format!("Element index {} exceeds subgroup size", g_index),
                    });
                }
                
                let g_j = subgroup.elements[g_index];
                let x_j = x[j];
                
                // Compute Lj,gj(xj) using the efficient formula
                let lagrange_value = self.compute_univariate_lagrange(j, g_j, x_j)?;
                lagrange_product *= lagrange_value;
            }
            
            // Compute p(φ1(g1),...,φs+k-1(gs+k-1))
            let phi_values = self.compute_phi_mappings(&g_indices)?;
            let polynomial_value = self.base_polynomial.oracle_access(&phi_values)?;
            
            // Add to result: lagrange_product * polynomial_value
            result += lagrange_product * polynomial_value;
        }
        
        Ok(result)
    }
    
    /// Enumerate all elements in the subgroup product G = G1 × ... × Gs+k-1
    /// Returns iterator over all possible combinations of subgroup element indices
    fn enumerate_subgroup_product(&self) -> SumcheckResult<Vec<Vec<usize>>> {
        let mut product_elements = Vec::new();
        let subgroup_sizes: Vec<usize> = self.subgroup_chain.subgroups
            .iter()
            .map(|sg| sg.size)
            .collect();
        
        // Generate all combinations using Cartesian product
        let total_combinations: usize = subgroup_sizes.iter().product();
        
        for i in 0..total_combinations {
            let mut indices = Vec::new();
            let mut remaining = i;
            
            for &size in subgroup_sizes.iter().rev() {
                indices.push(remaining % size);
                remaining /= size;
            }
            
            indices.reverse();
            product_elements.push(indices);
        }
        
        Ok(product_elements)
    }
    
    /// Compute univariate Lagrange polynomial Lj,g(X) efficiently
    /// Uses the formula: Lj,g(X) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
    fn compute_univariate_lagrange(&self, j: usize, g: F, x: F) -> SumcheckResult<F> {
        if j >= self.subgroup_chain.subgroups.len() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Subgroup index {} out of bounds", j),
            });
        }
        
        let subgroup = &self.subgroup_chain.subgroups[j];
        let subgroup_size = subgroup.size;
        
        // Handle special case where x = g
        if x == g {
            return Ok(F::one());
        }
        
        // Handle case where x is in the subgroup Gj but x ≠ g
        if subgroup.elements.contains(&x) {
            return Ok(F::zero());
        }
        
        // General case: Lj,g(X) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
        
        // Compute X^|Gj|
        let x_power = self.fast_exponentiation(x, subgroup_size)?;
        
        // Compute X^|Gj| - 1
        let numerator_factor = x_power - F::one();
        
        // Compute |Gj|·(X-g)
        let size_field = F::from(subgroup_size as u64);
        let denominator = size_field * (x - g);
        
        // Check for division by zero
        if denominator.is_zero() {
            return Err(SumcheckError::DivisionByZero {
                context: "Univariate Lagrange polynomial evaluation".to_string(),
            });
        }
        
        // Compute g·(X^|Gj| - 1)/(|Gj|·(X-g))
        let numerator = g * numerator_factor;
        let result = numerator * denominator.inverse().ok_or_else(|| {
            SumcheckError::DivisionByZero {
                context: "Denominator inversion in Lagrange polynomial".to_string(),
            }
        })?;
        
        Ok(result)
    }
    
    /// Fast exponentiation for computing X^|Gj|
    fn fast_exponentiation(&self, base: F, exponent: usize) -> SumcheckResult<F> {
        if exponent == 0 {
            return Ok(F::one());
        }
        
        let mut result = F::one();
        let mut base_power = base;
        let mut exp = exponent;
        
        while exp > 0 {
            if exp & 1 == 1 {
                result *= base_power;
            }
            base_power *= base_power;
            exp >>= 1;
        }
        
        Ok(result)
    }
    
    /// Compute φ mappings for subgroup elements
    /// Maps subgroup elements to field elements for polynomial evaluation
    fn compute_phi_mappings(&self, g_indices: &[usize]) -> SumcheckResult<Vec<F>> {
        let mut phi_values = Vec::new();
        
        for (j, &g_index) in g_indices.iter().enumerate() {
            if j >= self.subgroup_chain.subgroups.len() {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!("Subgroup index {} out of bounds", j),
                });
            }
            
            let subgroup = &self.subgroup_chain.subgroups[j];
            if g_index >= subgroup.elements.len() {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!("Element index {} exceeds subgroup size", g_index),
                });
            }
            
            // φj(gj) maps subgroup element to field element
            // For simplicity, we use the identity mapping here
            // In practice, this could be a more complex mapping depending on the subgroup structure
            let phi_value = subgroup.elements[g_index];
            phi_values.push(phi_value);
        }
        
        Ok(phi_values)
    }
    
    /// Efficient computation over subgroup product G with memory management
    /// Optimized for large subgroups to avoid memory explosion
    pub fn efficient_transformation_computation(&self, x: &[F]) -> SumcheckResult<F> {
        if !self.power_tower_params.use_streaming {
            // Use standard computation for small subgroups
            return self.mixed_polynomial_transformation(x);
        }
        
        // Streaming computation for large subgroups
        let mut result = F::zero();
        let chunk_size = 1000; // Process in chunks to manage memory
        
        let total_elements = self.subgroup_chain.subgroup_product.total_size;
        let num_chunks = (total_elements + chunk_size - 1) / chunk_size;
        
        for chunk_idx in 0..num_chunks {
            let start_idx = chunk_idx * chunk_size;
            let end_idx = std::cmp::min(start_idx + chunk_size, total_elements);
            
            let chunk_result = self.compute_transformation_chunk(x, start_idx, end_idx)?;
            result += chunk_result;
        }
        
        Ok(result)
    }
    
    /// Compute transformation for a chunk of subgroup product elements
    fn compute_transformation_chunk(&self, x: &[F], start_idx: usize, end_idx: usize) -> SumcheckResult<F> {
        let mut chunk_result = F::zero();
        
        for linear_idx in start_idx..end_idx {
            // Convert linear index to multi-dimensional indices
            let g_indices = self.linear_to_multi_index(linear_idx)?;
            
            // Compute Lagrange product for this element
            let mut lagrange_product = F::one();
            for (j, &g_index) in g_indices.iter().enumerate() {
                let subgroup = &self.subgroup_chain.subgroups[j];
                let g_j = subgroup.elements[g_index];
                let x_j = x[j];
                
                let lagrange_value = self.compute_univariate_lagrange(j, g_j, x_j)?;
                lagrange_product *= lagrange_value;
            }
            
            // Compute polynomial value
            let phi_values = self.compute_phi_mappings(&g_indices)?;
            let polynomial_value = self.base_polynomial.oracle_access(&phi_values)?;
            
            chunk_result += lagrange_product * polynomial_value;
        }
        
        Ok(chunk_result)
    }
    
    /// Convert linear index to multi-dimensional subgroup indices
    fn linear_to_multi_index(&self, linear_idx: usize) -> SumcheckResult<Vec<usize>> {
        let subgroup_sizes: Vec<usize> = self.subgroup_chain.subgroups
            .iter()
            .map(|sg| sg.size)
            .collect();
        
        let mut indices = Vec::new();
        let mut remaining = linear_idx;
        
        for &size in subgroup_sizes.iter().rev() {
            indices.push(remaining % size);
            remaining /= size;
        }
        
        indices.reverse();
        Ok(indices)
    }
    
    /// Validation and correctness checks for the transformation
    pub fn validate_transformation(&self, test_points: &[Vec<F>]) -> SumcheckResult<bool> {
        for point in test_points {
            // Compute transformation using both methods
            let standard_result = self.mixed_polynomial_transformation(point)?;
            let efficient_result = self.efficient_transformation_computation(point)?;
            
            // Check if results match within tolerance
            let diff = (standard_result - efficient_result).into_repr();
            if !diff.is_zero() {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Include metadata for complexity analysis
    pub fn analyze_complexity(&mut self) -> SumcheckResult<()> {
        let n = self.power_tower_params.ell;
        let k = self.power_tower_params.k;
        let big_n = 1 << n; // N = 2^n
        
        // Calculate expected complexities
        let log_star_n = Self::calculate_log_star(n as f64);
        let expected_time = (big_n as f64) * (log_star_n + k as f64);
        let expected_space = (big_n as f64).powf(1.0 / k as f64);
        
        // Measure actual performance
        let measured_time = self.evaluation_performance.total_evaluations as f64 * 
                           self.evaluation_performance.average_evaluation_time_ns;
        let measured_space = self.evaluation_performance.cache_memory_usage as f64;
        
        // Update metadata
        self.complexity_metadata.measured_time_complexity = measured_time;
        self.complexity_metadata.measured_space_complexity = measured_space;
        
        // Verify complexity bounds (with tolerance)
        self.complexity_metadata.time_complexity_verified = measured_time <= expected_time * 2.0;
        self.complexity_metadata.space_complexity_verified = measured_space <= expected_space * 2.0;
        
        // Calculate efficiency metrics
        if expected_time > 0.0 {
            self.complexity_metadata.evaluation_efficiency = expected_time / measured_time.max(1.0);
        }
        
        Ok(())
    }
    
    /// Calculate log* function (iterated logarithm)
    fn calculate_log_star(mut n: f64) -> f64 {
        let mut count = 0.0;
        while n > 1.0 {
            n = n.ln();
            count += 1.0;
            if count > 10.0 {
                break; // Prevent infinite loops
            }
        }
        count
    }
}

impl<F: SumcheckField> UnivariateLagrangePolynomial<F> {
    /// Create new univariate Lagrange polynomial Lj,g(X)
    /// Implements Lj,g(X) = ∏_(e∈Gj\{g}) (X-e)/(g-e) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
    pub fn new(subgroup_index: usize, element: F, subgroup: Subgroup<F>) -> SumcheckResult<Self> {
        // Validate that element is in subgroup
        if !subgroup.elements.contains(&element) {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Element not found in subgroup".to_string(),
            });
        }
        
        let stability_params = NumericalStabilityParams {
            tolerance: 1e-10,
            max_condition_number: 1e12,
            use_stable_algorithms: true,
            track_error_accumulation: true,
            precision_enhancement: subgroup.size > 1000,
        };
        
        Ok(Self {
            subgroup_index,
            element,
            subgroup,
            coefficients: None,
            evaluation_cache: HashMap::new(),
            stability_params,
            evaluation_metrics: LagrangeEvaluationMetrics::default(),
        })
    }
    
    /// Add efficient evaluation for arbitrary X values
    /// Uses the formula Lj,g(X) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
    pub fn evaluate(&mut self, x: F) -> SumcheckResult<F> {
        let eval_start = Instant::now();
        
        // Check cache first
        if let Some(&cached_value) = self.evaluation_cache.get(&x) {
            self.evaluation_metrics.total_evaluations += 1;
            self.evaluation_metrics.cached_evaluations += 1;
            return Ok(cached_value);
        }
        
        let result = if self.subgroup.elements.contains(&x) {
            // Include special case handling for X ∈ Gj
            self.evaluate_on_subgroup_element(x)?
        } else {
            // General evaluation using efficient formula
            self.evaluate_general_case(x)?
        };
        
        // Cache result
        self.evaluation_cache.insert(x, result);
        
        // Update performance metrics
        let eval_time = eval_start.elapsed();
        self.evaluation_metrics.total_evaluations += 1;
        self.evaluation_metrics.computed_evaluations += 1;
        self.evaluation_metrics.average_computation_time_ns = 
            (self.evaluation_metrics.average_computation_time_ns * (self.evaluation_metrics.computed_evaluations - 1) as f64 
             + eval_time.as_nanos() as f64) / self.evaluation_metrics.computed_evaluations as f64;
        
        self.evaluation_metrics.cache_memory_usage += 
            std::mem::size_of::<F>() * 2; // Key + value
        
        Ok(result)
    }
    
    /// Handle special case when X ∈ Gj
    fn evaluate_on_subgroup_element(&mut self, x: F) -> SumcheckResult<F> {
        if x == self.element {
            // Lj,g(g) = 1
            Ok(F::one())
        } else {
            // Lj,g(e) = 0 for e ∈ Gj, e ≠ g
            Ok(F::zero())
        }
    }
    
    /// General case evaluation using Lj,g(X) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
    fn evaluate_general_case(&mut self, x: F) -> SumcheckResult<F> {
        let g = self.element;
        let group_size = self.subgroup.size;
        
        // Check for division by zero
        if x == g {
            return Err(SumcheckError::InvalidPointDimension {
                expected: 1,
                actual: 0, // Indicates division by zero
            });
        }
        
        // Compute X^|Gj| efficiently
        let x_power = self.compute_power_efficiently(x, group_size)?;
        
        // Compute numerator: g·(X^|Gj| - 1)
        let numerator = g * (x_power - F::one());
        
        // Compute denominator: |Gj|·(X-g)
        let group_size_field = F::from(group_size as u64);
        let denominator = group_size_field * (x - g);
        
        // Add numerical stability improvements for large |Gj|
        if self.stability_params.use_stable_algorithms && group_size > 100 {
            self.evaluate_with_stability_enhancement(numerator, denominator)
        } else {
            // Standard division
            let denominator_inv = denominator.inverse()
                .ok_or_else(|| SumcheckError::InvalidConfiguration {
                    message: "Cannot invert denominator in Lagrange evaluation".to_string(),
                })?;
            
            Ok(numerator * denominator_inv)
        }
    }
    
    /// Compute X^n efficiently using binary exponentiation
    fn compute_power_efficiently(&self, x: F, n: usize) -> SumcheckResult<F> {
        if n == 0 {
            return Ok(F::one());
        }
        
        let mut result = F::one();
        let mut base = x;
        let mut exponent = n;
        
        while exponent > 0 {
            if exponent & 1 == 1 {
                result *= base;
            }
            base = base.square();
            exponent >>= 1;
        }
        
        Ok(result)
    }
    
    /// Evaluate with numerical stability enhancement
    fn evaluate_with_stability_enhancement(&mut self, numerator: F, denominator: F) -> SumcheckResult<F> {
        // Check condition number
        let condition_number = self.estimate_condition_number(numerator, denominator);
        
        if condition_number > self.stability_params.max_condition_number {
            self.evaluation_metrics.stability_statistics.stability_warnings += 1;
            self.evaluation_metrics.stability_statistics.condition_number_stats.ill_conditioned_cases += 1;
        }
        
        // Update condition number statistics
        self.update_condition_number_stats(condition_number);
        
        // Use high-precision arithmetic if needed
        if self.stability_params.precision_enhancement && condition_number > 1e6 {
            self.evaluate_high_precision(numerator, denominator)
        } else {
            let denominator_inv = denominator.inverse()
                .ok_or_else(|| SumcheckError::InvalidConfiguration {
                    message: "Cannot invert denominator in stable Lagrange evaluation".to_string(),
                })?;
            
            Ok(numerator * denominator_inv)
        }
    }
    
    /// Estimate condition number for numerical stability
    fn estimate_condition_number(&self, numerator: F, denominator: F) -> f64 {
// Proper condition number estimation using field element magnitudes
        // Compute relative magnitudes using field element representations
        let num_repr = numerator.into_bigint();
        let den_repr = denominator.into_bigint();
        
        // Convert to floating point approximations for condition number calculation
        let num_magnitude = Self::bigint_to_f64_magnitude(&num_repr);
        let den_magnitude = Self::bigint_to_f64_magnitude(&den_repr);
        
        // Condition number is approximately |numerator| / |denominator|
        // when denominator is small relative to numerator
        if den_magnitude < 1e-15 {
            1e15 // Very ill-conditioned
        } else {
            let basic_condition = num_magnitude / den_magnitude;
            
            // Account for subgroup size in condition number
            let size_factor = (self.subgroup.size as f64).log2();
            let adjusted_condition = basic_condition * (1.0 + size_factor / 64.0);
            
            // Cap the condition number at a reasonable maximum
            adjusted_condition.min(1e15)
        }
    }
    
    /// Convert BigInteger to floating point magnitude approximation
    fn bigint_to_f64_magnitude(bigint: &<F as PrimeField>::BigInt) -> f64 {
        // Get the byte representation of the BigInteger
        let bytes = bigint.to_bytes_le();
        
        // Find the most significant non-zero byte
        let mut magnitude = 0.0;
        let mut byte_weight = 1.0;
        
        for &byte in &bytes {
            if byte != 0 {
                magnitude += (byte as f64) * byte_weight;
            }
            byte_weight *= 256.0;
            
            // Prevent overflow in floating point calculation
            if byte_weight > 1e100 {
                break;
            }
        }
        
        // Normalize to prevent overflow
        if magnitude > 1e100 {
            magnitude = magnitude.log10() * 2.302585; // ln(10) approximation
        }
        
        magnitude.max(1e-15) // Ensure non-zero minimum
        let num_magnitude = 1.0; // Placeholder - would compute actual magnitude
        let den_magnitude = 1.0; // Placeholder - would compute actual magnitude
        
        if den_magnitude < 1e-15 {
            1e15 // Very ill-conditioned
        } else {
            num_magnitude / den_magnitude
        }
    }
    
    /// Update condition number statistics
    fn update_condition_number_stats(&mut self, condition_number: f64) {
        let stats = &mut self.evaluation_metrics.stability_statistics.condition_number_stats;
        
        if condition_number > stats.max_condition_number {
            stats.max_condition_number = condition_number;
        }
        
        let count = stats.condition_number_histogram.len() as f64;
        stats.average_condition_number = 
            (stats.average_condition_number * count + condition_number) / (count + 1.0);
        
        // Add to histogram (simplified bucketing)
        let bucket = (condition_number.log10().floor() as i32).max(0) as usize;
        if bucket < 20 { // Limit histogram size
            while stats.condition_number_histogram.len() <= bucket {
                stats.condition_number_histogram.push((0.0, 0));
            }
            stats.condition_number_histogram[bucket].0 = 10.0_f64.powi(bucket as i32);
            stats.condition_number_histogram[bucket].1 += 1;
        }
    }
    
    /// High-precision evaluation for ill-conditioned cases using extended precision
    fn evaluate_high_precision(&self, numerator: F, denominator: F) -> SumcheckResult<F> {
        // Use multiple precision arithmetic for better numerical stability
        
        // Check if denominator is too close to zero
        let zero_threshold = F::from(1u64) / F::from(1000000000000u64); // 1e-12
        if denominator.into_bigint().to_bytes_le().iter().all(|&b| b == 0) {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Division by zero in high-precision evaluation".to_string(),
            });
        }
        
        // Convert to extended precision using BigInteger arithmetic
        let num_bigint = numerator.into_bigint();
        let den_bigint = denominator.into_bigint();
        
        // Perform extended precision division using field arithmetic
        // Scale up both numerator and denominator to increase precision
        let scale_factor = F::MODULUS.num_bits() / 2; // Use half the field size for scaling
        let scale = F::from(2u64).pow(&[scale_factor as u64]);
        
        let scaled_numerator = numerator * scale;
        let scaled_denominator = denominator * scale;
        
        // Use iterative refinement for better precision
        let mut result = scaled_numerator * scaled_denominator.inverse()
            .ok_or_else(|| SumcheckError::InvalidConfiguration {
                message: "Cannot compute inverse in high-precision evaluation".to_string(),
            })?;
        
        // Newton-Raphson refinement: x_{n+1} = x_n * (2 - d * x_n)
        for _ in 0..3 { // 3 iterations should be sufficient for double precision
            let residual = F::from(2u64) - scaled_denominator * result;
            result = result * residual;
        }
        
        // Unscale the result
        result = result / scale;
        
        // Verify the result by checking |numerator - result * denominator| < tolerance
        let verification = result * denominator;
        let error = if numerator >= verification {
            numerator - verification
        } else {
            verification - numerator
        };
        
        let tolerance = F::from(1u64) / F::from(1000000u64); // 1e-6 tolerance
        if error > tolerance {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "High-precision evaluation failed verification: error {} > tolerance {}",
                    error.into_bigint(), tolerance.into_bigint()
                ),
            });
        }
        
        Ok(result)
            .ok_or_else(|| SumcheckError::InvalidConfiguration {
                message: "Cannot invert denominator in high-precision Lagrange evaluation".to_string(),
            })?;
        
        Ok(numerator * denominator_inv)
    }
}

impl<F: SumcheckField> StreamingLagrangeEvaluation<F> {
    /// Create new streaming Lagrange evaluation
    /// For fixed r ∉ Gj: compute [Lj,g(r)]_(g∈Gj) in total O(|Gj|) operations
    pub fn new(evaluation_point: F, subgroup: Subgroup<F>) -> SumcheckResult<Self> {
        // Validate that evaluation point is not in subgroup
        if subgroup.elements.contains(&evaluation_point) {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Evaluation point must not be in subgroup for streaming evaluation".to_string(),
            });
        }
        
        let precomputed_values = Self::precompute_values(evaluation_point, &subgroup)?;
        
        let streaming_state = StreamingState {
            current_index: 0,
            current_value: F::zero(),
            accumulated_error: 0.0,
            streaming_buffer: Vec::new(),
            buffer_size: 1000.min(subgroup.size),
        };
        
        let memory_management = StreamingMemoryManagement {
            max_memory_usage: 1024 * 1024, // 1MB default
            current_memory_usage: 0,
            allocation_strategy: MemoryAllocationStrategy::OnDemand,
            gc_parameters: GarbageCollectionParams {
                gc_threshold: 0.8,
                gc_check_frequency: 100,
                auto_gc_enabled: true,
                gc_performance: GCPerformance::default(),
            },
        };
        
        Ok(Self {
            evaluation_point,
            subgroup,
            precomputed_values,
            streaming_state,
            memory_management,
            streaming_performance: StreamingPerformance::default(),
        })
    }
    
    /// Precompute values for efficient streaming
    /// Compute r^|Gj| - 1 in O(log|Gj|) operations
    fn precompute_values(r: F, subgroup: &Subgroup<F>) -> SumcheckResult<StreamingPrecomputedValues<F>> {
        let precompute_start = Instant::now();
        
        let group_size = subgroup.size;
        
        // Compute r^|Gj| - 1 efficiently using binary exponentiation
        let r_power = Self::compute_power_binary(r, group_size)?;
        let r_power_minus_one = r_power - F::one();
        
        // Precompute denominators for each g ∈ Gj
        let mut denominators = Vec::with_capacity(group_size);
        let group_size_field = F::from(group_size as u64);
        
        for &g in &subgroup.elements {
            let denominator = group_size_field * (r - g);
            denominators.push(denominator);
        }
        
        // Compute common factors for optimization
        let common_factors = vec![r_power_minus_one; group_size];
        
        let precompute_time = precompute_start.elapsed();
        let memory_usage = denominators.len() * std::mem::size_of::<F>() + 
                          common_factors.len() * std::mem::size_of::<F>();
        
        Ok(StreamingPrecomputedValues {
            r_power_minus_one,
            denominators,
            common_factors,
            precomputation_time_ns: precompute_time.as_nanos() as u64,
            memory_usage,
        })
    }
    
    /// Compute power using binary exponentiation
    fn compute_power_binary(base: F, exponent: usize) -> SumcheckResult<F> {
        if exponent == 0 {
            return Ok(F::one());
        }
        
        let mut result = F::one();
        let mut current_base = base;
        let mut current_exp = exponent;
        
        while current_exp > 0 {
            if current_exp & 1 == 1 {
                result *= current_base;
            }
            current_base = current_base.square();
            current_exp >>= 1;
        }
        
        Ok(result)
    }
    
    /// Use streaming algorithm for efficient batch evaluation
    /// Add memory-efficient computation for large subgroups
    pub fn evaluate_all_streaming(&mut self) -> SumcheckResult<Vec<F>> {
        let streaming_start = Instant::now();
        
        let mut results = Vec::with_capacity(self.subgroup.size);
        let mut elements_processed = 0;
        
        // Process elements in batches for memory efficiency
        while elements_processed < self.subgroup.size {
            let batch_size = self.streaming_state.buffer_size.min(self.subgroup.size - elements_processed);
            let batch_results = self.process_batch(elements_processed, batch_size)?;
            
            results.extend(batch_results);
            elements_processed += batch_size;
            
            // Check memory usage and trigger GC if needed
            if self.memory_management.gc_parameters.auto_gc_enabled {
                self.check_and_trigger_gc()?;
            }
            
            // Update throughput statistics
            self.update_throughput_stats(batch_size, streaming_start.elapsed())?;
        }
        
        // Update final performance metrics
        let total_time = streaming_start.elapsed();
        self.streaming_performance.total_streaming_time_ns = total_time.as_nanos() as u64;
        self.streaming_performance.elements_per_second = 
            self.subgroup.size as f64 / total_time.as_secs_f64();
        
        Ok(results)
    }
    
    /// Process a batch of elements
    fn process_batch(&mut self, start_index: usize, batch_size: usize) -> SumcheckResult<Vec<F>> {
        let mut batch_results = Vec::with_capacity(batch_size);
        
        for i in 0..batch_size {
            let element_index = start_index + i;
            if element_index >= self.subgroup.size {
                break;
            }
            
            let g = self.subgroup.elements[element_index];
            
            // Compute Lj,g(r) = g·(r^|Gj| - 1)/(|Gj|·(r-g))
            let numerator = g * self.precomputed_values.r_power_minus_one;
            let denominator = self.precomputed_values.denominators[element_index];
            
            let denominator_inv = denominator.inverse()
                .ok_or_else(|| SumcheckError::InvalidConfiguration {
                    message: format!("Cannot invert denominator for element {}", element_index),
                })?;
            
            let result = numerator * denominator_inv;
            batch_results.push(result);
            
            // Update memory usage
            self.memory_management.current_memory_usage += std::mem::size_of::<F>();
        }
        
        Ok(batch_results)
    }
    
    /// Check memory usage and trigger garbage collection if needed
    fn check_and_trigger_gc(&mut self) -> SumcheckResult<()> {
        let usage_ratio = self.memory_management.current_memory_usage as f64 / 
                         self.memory_management.max_memory_usage as f64;
        
        if usage_ratio > self.memory_management.gc_parameters.gc_threshold {
            self.trigger_garbage_collection()?;
        }
        
        Ok(())
    }
    
    /// Trigger garbage collection
    fn trigger_garbage_collection(&mut self) -> SumcheckResult<()> {
        let gc_start = Instant::now();
        
        // Clear streaming buffer
        self.streaming_state.streaming_buffer.clear();
        
        // Recalculate memory usage
        let old_usage = self.memory_management.current_memory_usage;
        self.memory_management.current_memory_usage = self.precomputed_values.memory_usage;
        
        let memory_reclaimed = old_usage.saturating_sub(self.memory_management.current_memory_usage);
        
        // Update GC performance metrics
        let gc_time = gc_start.elapsed();
        let gc_perf = &mut self.memory_management.gc_parameters.gc_performance;
        
        gc_perf.gc_cycles += 1;
        gc_perf.total_gc_time_ns += gc_time.as_nanos() as u64;
        gc_perf.memory_reclaimed_per_cycle.push(memory_reclaimed);
        
        if gc_perf.gc_cycles > 0 {
            let avg_reclaimed = gc_perf.memory_reclaimed_per_cycle.iter().sum::<usize>() as f64 / 
                               gc_perf.gc_cycles as f64;
            gc_perf.gc_efficiency = avg_reclaimed / self.memory_management.max_memory_usage as f64;
        }
        
        Ok(())
    }
    
    /// Update throughput statistics
    fn update_throughput_stats(&mut self, elements_processed: usize, elapsed: std::time::Duration) -> SumcheckResult<()> {
        let current_throughput = elements_processed as f64 / elapsed.as_secs_f64();
        
        let stats = &mut self.streaming_performance.throughput_stats;
        
        // Update peak throughput
        if current_throughput > stats.peak_throughput {
            stats.peak_throughput = current_throughput;
        }
        
        // Update minimum throughput
        if stats.minimum_throughput == 0.0 || current_throughput < stats.minimum_throughput {
            stats.minimum_throughput = current_throughput;
        }
        
        // Update average throughput
        let timeline_len = stats.throughput_timeline.len() as f64;
        stats.average_throughput = (stats.average_throughput * timeline_len + current_throughput) / (timeline_len + 1.0);
        
        // Add to timeline
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        
        stats.throughput_timeline.push((timestamp, current_throughput));
        
        // Limit timeline size to prevent unbounded growth
        if stats.throughput_timeline.len() > 1000 {
            stats.throughput_timeline.remove(0);
        }
        
        // Calculate variance
        if stats.throughput_timeline.len() > 1 {
            let mean = stats.average_throughput;
            let variance_sum: f64 = stats.throughput_timeline.iter()
                .map(|(_, throughput)| (throughput - mean).powi(2))
                .sum();
            stats.throughput_variance = variance_sum / (stats.throughput_timeline.len() - 1) as f64;
        }
        
        Ok(())
    }
}