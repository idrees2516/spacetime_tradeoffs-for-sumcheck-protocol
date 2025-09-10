// Unified library interface for all sumcheck protocol implementations
// Provides high-level API exposing all algorithms with consistent interface

use crate::core::{SumcheckField, SumcheckError, SumcheckResult};
use crate::protocols::{
    classical::ClassicalSumcheckProver,
    multilinear::MultilinearSumcheckProver,
    product::ProductSumcheckProver,
    mixed::MixedPolynomialSumcheckProver,
};
use crate::algorithms::{
    multilinear_sc_k::MultilinearSCk,
    product_sc_k::ProductSCk,
    mixed_sc_k::MixedSCk,
};
use crate::complexity::{
    time_analysis::TimeComplexityAnalyzer,
    space_analysis::SpaceComplexityAnalyzer,
};
use crate::security::{
    constant_time::ConstantTimeField,
    secure_randomness::SecureRandomGenerator,
};
use crate::benchmarks::{
    table_1_reproduction::Table1Reproduction,
    figure_7_reproduction::Figure7Reproduction,
};
use ark_ff::PrimeField;
use std::collections::HashMap;

/// Unified sumcheck library interface
pub struct SumcheckLibrary<F: SumcheckField> {
    /// Runtime configuration
    config: RuntimeConfig,
    /// Algorithm factory
    factory: AlgorithmFactory<F>,
    /// Performance analyzer
    analyzer: PerformanceAnalyzer<F>,
    /// Security manager
    security: SecurityManager<F>,
    /// Version information
    version: VersionInfo,
}

impl<F: SumcheckField> SumcheckLibrary<F> {
    /// Create new sumcheck library instance
    pub fn new() -> SumcheckResult<Self> {
        let config = RuntimeConfig::default();
        let factory = AlgorithmFactory::new()?;
        let analyzer = PerformanceAnalyzer::new()?;
        let security = SecurityManager::new()?;
        let version = VersionInfo::current();
        
        Ok(Self {
            config,
            factory,
            analyzer,
            security,
            version,
        })
    }
    
    /// Create with custom configuration
    pub fn with_config(config: RuntimeConfig) -> SumcheckResult<Self> {
        let factory = AlgorithmFactory::new()?;
        let analyzer = PerformanceAnalyzer::new()?;
        let security = SecurityManager::new()?;
        let version = VersionInfo::current();
        
        Ok(Self {
            config,
            factory,
            analyzer,
            security,
            version,
        })
    }
    
    /// Get recommended algorithm for given constraints
    pub fn recommend_algorithm(&self, constraints: &AlgorithmConstraints) -> SumcheckResult<AlgorithmType> {
        self.factory.recommend_algorithm(constraints)
    }
    
    /// Create classical sumcheck prover
    pub fn create_classical_prover(
        &self,
        polynomials: Vec<Vec<F>>,
        num_variables: usize,
    ) -> SumcheckResult<ClassicalSumcheckProver<F>> {
        self.factory.create_classical_prover(polynomials, num_variables)
    }
    
    /// Create multilinear sumcheck prover with optimal k
    pub fn create_multilinear_prover(
        &self,
        polynomial: Vec<F>,
        num_variables: usize,
        k_parameter: Option<usize>,
    ) -> SumcheckResult<MultilinearSumcheckProver<F>> {
        let k = k_parameter.unwrap_or_else(|| {
            self.factory.optimal_k_for_multilinear(num_variables, &self.config.constraints)
        });
        
        self.factory.create_multilinear_prover(polynomial, num_variables, k)
    }
    
    /// Create product sumcheck prover with optimal parameters
    pub fn create_product_prover(
        &self,
        polynomials: Vec<Vec<F>>,
        num_variables: usize,
        k_parameter: Option<usize>,
    ) -> SumcheckResult<ProductSumcheckProver<F>> {
        let k = k_parameter.unwrap_or_else(|| {
            self.factory.optimal_k_for_product(num_variables, polynomials.len(), &self.config.constraints)
        });
        
        self.factory.create_product_prover(polynomials, num_variables, k)
    }
}  
  /// Create mixed polynomial sumcheck prover
    pub fn create_mixed_prover(
        &self,
        polynomial: Vec<F>,
        num_variables: usize,
        k_parameter: Option<usize>,
    ) -> SumcheckResult<MixedPolynomialSumcheckProver<F>> {
        let k = k_parameter.unwrap_or_else(|| {
            self.factory.optimal_k_for_mixed(num_variables, &self.config.constraints)
        });
        
        self.factory.create_mixed_prover(polynomial, num_variables, k)
    }
    
    /// Execute protocol with automatic algorithm selection
    pub fn execute_sumcheck(
        &mut self,
        input: SumcheckInput<F>,
    ) -> SumcheckResult<SumcheckOutput<F>> {
        // Analyze input and select optimal algorithm
        let algorithm_type = self.recommend_algorithm(&input.constraints)?;
        
        // Create and execute prover
        let result = match algorithm_type {
            AlgorithmType::Classical => {
                let mut prover = self.create_classical_prover(input.polynomials, input.num_variables)?;
                prover.execute_protocol()?
            }
            AlgorithmType::Multilinear(k) => {
                let polynomial = input.polynomials.into_iter().next()
                    .ok_or_else(|| SumcheckError::InvalidInput("No polynomial provided".to_string()))?;
                let mut prover = self.create_multilinear_prover(polynomial, input.num_variables, Some(k))?;
                prover.execute_protocol()?
            }
            AlgorithmType::Product(k) => {
                let mut prover = self.create_product_prover(input.polynomials, input.num_variables, Some(k))?;
                prover.execute_protocol()?
            }
            AlgorithmType::Mixed(k) => {
                let polynomial = input.polynomials.into_iter().next()
                    .ok_or_else(|| SumcheckError::InvalidInput("No polynomial provided".to_string()))?;
                let mut prover = self.create_mixed_prover(polynomial, input.num_variables, Some(k))?;
                prover.execute_protocol()?
            }
        };
        
        // Analyze performance
        let performance_analysis = self.analyzer.analyze_execution(&result)?;
        
        Ok(SumcheckOutput {
            protocol_result: result,
            algorithm_used: algorithm_type,
            performance_analysis,
            security_analysis: self.security.analyze_execution(&result)?,
        })
    }
    
    /// Run comprehensive benchmarks
    pub fn run_benchmarks(&mut self) -> SumcheckResult<BenchmarkResults<F>> {
        let table1_results = self.run_table1_reproduction()?;
        let figure7_results = self.run_figure7_reproduction()?;
        let custom_benchmarks = self.run_custom_benchmarks()?;
        
        Ok(BenchmarkResults {
            table1_results,
            figure7_results,
            custom_benchmarks,
            timestamp: std::time::SystemTime::now(),
        })
    }
    
    /// Run Table 1 reproduction
    fn run_table1_reproduction(&mut self) -> SumcheckResult<crate::benchmarks::table_1_reproduction::Table1Results> {
        let config = crate::benchmarks::table_1_reproduction::Table1ReproductionConfig::default();
        let mut reproduction = Table1Reproduction::<F>::new(config)?;
        reproduction.run_reproduction()
    }
    
    /// Run Figure 7 reproduction
    fn run_figure7_reproduction(&mut self) -> SumcheckResult<crate::benchmarks::figure_7_reproduction::Figure7Results> {
        let config = crate::benchmarks::figure_7_reproduction::Figure7ReproductionConfig::default();
        let mut reproduction = Figure7Reproduction::<F>::new(config)?;
        reproduction.run_reproduction()
    }
    
    /// Run custom benchmarks
    fn run_custom_benchmarks(&mut self) -> SumcheckResult<CustomBenchmarkResults> {
        let mut results = CustomBenchmarkResults::new();
        
        // Complexity verification benchmarks
        results.complexity_verification = self.analyzer.verify_all_complexity_bounds()?;
        
        // Security benchmarks
        results.security_verification = self.security.run_security_tests()?;
        
        // Cross-algorithm validation
        results.cross_validation = self.run_cross_validation_tests()?;
        
        Ok(results)
    }
    
    /// Run cross-validation tests between algorithms
    fn run_cross_validation_tests(&mut self) -> SumcheckResult<CrossValidationResults> {
        let mut results = CrossValidationResults::new();
        
        // Test small instances where all algorithms should agree
        for n in 4..=8 {
            let polynomial = self.generate_test_polynomial(n)?;
            
            // Run with different algorithms
            let classical_result = {
                let mut prover = self.create_classical_prover(vec![polynomial.clone()], n)?;
                prover.execute_protocol()?
            };
            
            let multilinear_result = {
                let mut prover = self.create_multilinear_prover(polynomial.clone(), n, Some(1))?;
                prover.execute_protocol()?
            };
            
            let product_result = {
                let mid = polynomial.len() / 2;
                let p1 = polynomial[..mid].to_vec();
                let p2 = polynomial[mid..].to_vec();
                let mut prover = self.create_product_prover(vec![p1, p2], n, Some(2))?;
                prover.execute_protocol()?
            };
            
            // Verify consistency
            let consistency_check = CrossValidationCheck {
                num_variables: n,
                classical_valid: classical_result.is_valid,
                multilinear_valid: multilinear_result.is_valid,
                product_valid: product_result.is_valid,
                results_consistent: classical_result.is_valid == multilinear_result.is_valid,
            };
            
            results.checks.push(consistency_check);
        }
        
        Ok(results)
    }
    
    /// Generate test polynomial for validation
    fn generate_test_polynomial(&self, n: usize) -> SumcheckResult<Vec<F>> {
        use ark_std::{test_rng, UniformRand};
        let mut rng = test_rng();
        
        let size = 1 << n;
        let mut polynomial = Vec::with_capacity(size);
        
        for _ in 0..size {
            polynomial.push(F::rand(&mut rng));
        }
        
        Ok(polynomial)
    }
    
    /// Get library version information
    pub fn version(&self) -> &VersionInfo {
        &self.version
    }
    
    /// Get current configuration
    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }
    
    /// Update configuration
    pub fn update_config(&mut self, config: RuntimeConfig) -> SumcheckResult<()> {
        self.config = config;
        self.factory.update_config(&self.config)?;
        self.analyzer.update_config(&self.config)?;
        self.security.update_config(&self.config)?;
        Ok(())
    }
}/
// Runtime configuration for the library
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    /// Algorithm selection constraints
    pub constraints: AlgorithmConstraints,
    /// Security requirements
    pub security_level: SecurityLevel,
    /// Performance optimization flags
    pub optimization_flags: OptimizationFlags,
    /// Memory limits
    pub memory_limits: MemoryLimits,
    /// Parallelization settings
    pub parallelization: ParallelizationConfig,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            constraints: AlgorithmConstraints::default(),
            security_level: SecurityLevel::Standard,
            optimization_flags: OptimizationFlags::default(),
            memory_limits: MemoryLimits::default(),
            parallelization: ParallelizationConfig::default(),
        }
    }
}

/// Algorithm selection constraints
#[derive(Clone, Debug)]
pub struct AlgorithmConstraints {
    /// Maximum memory usage in bytes
    pub max_memory_bytes: Option<usize>,
    /// Maximum execution time in seconds
    pub max_time_seconds: Option<f64>,
    /// Minimum security level required
    pub min_security_bits: usize,
    /// Preferred time-space tradeoff (0.0 = minimize time, 1.0 = minimize space)
    pub time_space_preference: f64,
}

impl Default for AlgorithmConstraints {
    fn default() -> Self {
        Self {
            max_memory_bytes: None,
            max_time_seconds: None,
            min_security_bits: 128,
            time_space_preference: 0.5, // Balanced
        }
    }
}

/// Security level enumeration
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecurityLevel {
    Low,      // 80 bits
    Standard, // 128 bits
    High,     // 192 bits
    Critical, // 256 bits
}

/// Performance optimization flags
#[derive(Clone, Debug)]
pub struct OptimizationFlags {
    /// Enable constant-time operations
    pub constant_time: bool,
    /// Enable SIMD optimizations
    pub simd_optimizations: bool,
    /// Enable cache-friendly algorithms
    pub cache_optimization: bool,
    /// Enable parallel computation where possible
    pub parallelization: bool,
}

impl Default for OptimizationFlags {
    fn default() -> Self {
        Self {
            constant_time: false,
            simd_optimizations: true,
            cache_optimization: true,
            parallelization: true,
        }
    }
}

/// Memory limits configuration
#[derive(Clone, Debug)]
pub struct MemoryLimits {
    /// Maximum heap allocation in bytes
    pub max_heap_bytes: Option<usize>,
    /// Maximum stack usage in bytes
    pub max_stack_bytes: Option<usize>,
    /// Enable memory pool optimization
    pub use_memory_pools: bool,
}

impl Default for MemoryLimits {
    fn default() -> Self {
        Self {
            max_heap_bytes: None,
            max_stack_bytes: None,
            use_memory_pools: true,
        }
    }
}

/// Parallelization configuration
#[derive(Clone, Debug)]
pub struct ParallelizationConfig {
    /// Number of threads to use (None = auto-detect)
    pub num_threads: Option<usize>,
    /// Enable work-stealing scheduler
    pub work_stealing: bool,
    /// Thread pool configuration
    pub thread_pool_config: ThreadPoolConfig,
}

impl Default for ParallelizationConfig {
    fn default() -> Self {
        Self {
            num_threads: None,
            work_stealing: true,
            thread_pool_config: ThreadPoolConfig::default(),
        }
    }
}

/// Thread pool configuration
#[derive(Clone, Debug)]
pub struct ThreadPoolConfig {
    /// Stack size per thread in bytes
    pub stack_size: Option<usize>,
    /// Thread naming prefix
    pub thread_name_prefix: String,
}

impl Default for ThreadPoolConfig {
    fn default() -> Self {
        Self {
            stack_size: None,
            thread_name_prefix: "sumcheck-worker".to_string(),
        }
    }
}

/// Algorithm type enumeration
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlgorithmType {
    Classical,
    Multilinear(usize), // k parameter
    Product(usize),     // k parameter
    Mixed(usize),       // k parameter
}

/// Sumcheck input specification
#[derive(Clone, Debug)]
pub struct SumcheckInput<F: SumcheckField> {
    /// Input polynomials
    pub polynomials: Vec<Vec<F>>,
    /// Number of variables
    pub num_variables: usize,
    /// Algorithm constraints
    pub constraints: AlgorithmConstraints,
    /// Optional claimed sum
    pub claimed_sum: Option<F>,
}

/// Sumcheck execution output
#[derive(Clone, Debug)]
pub struct SumcheckOutput<F: SumcheckField> {
    /// Protocol execution result
    pub protocol_result: crate::protocols::ProtocolResult<F>,
    /// Algorithm that was used
    pub algorithm_used: AlgorithmType,
    /// Performance analysis
    pub performance_analysis: PerformanceAnalysis,
    /// Security analysis
    pub security_analysis: SecurityAnalysis,
}

/// Performance analysis results
#[derive(Clone, Debug)]
pub struct PerformanceAnalysis {
    /// Execution time in milliseconds
    pub execution_time_ms: f64,
    /// Peak memory usage in bytes
    pub peak_memory_bytes: usize,
    /// Field operations count
    pub field_operations: u64,
    /// Complexity verification
    pub complexity_verification: ComplexityVerification,
}

/// Security analysis results
#[derive(Clone, Debug)]
pub struct SecurityAnalysis {
    /// Security level achieved
    pub security_level_bits: usize,
    /// Constant-time verification
    pub constant_time_verified: bool,
    /// Side-channel resistance assessment
    pub side_channel_resistance: SideChannelResistance,
    /// Randomness quality assessment
    pub randomness_quality: RandomnessQuality,
}

/// Complexity verification results
#[derive(Clone, Debug)]
pub struct ComplexityVerification {
    /// Time complexity matches theoretical bound
    pub time_complexity_verified: bool,
    /// Space complexity matches theoretical bound
    pub space_complexity_verified: bool,
    /// Theoretical time bound
    pub theoretical_time_bound: String,
    /// Theoretical space bound
    pub theoretical_space_bound: String,
}

/// Side-channel resistance assessment
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SideChannelResistance {
    None,
    Basic,
    Advanced,
    Maximum,
}

/// Randomness quality assessment
#[derive(Clone, Debug)]
pub struct RandomnessQuality {
    /// Entropy estimation
    pub entropy_bits: f64,
    /// Statistical test results
    pub statistical_tests_passed: bool,
    /// Predictability assessment
    pub predictability_score: f64,
}