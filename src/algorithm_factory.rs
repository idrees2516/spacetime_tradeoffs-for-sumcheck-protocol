// Algorithm factory for creating and managing sumcheck protocol instances
// Implements algorithm selection and optimization logic

use crate::core::{SumcheckField, SumcheckError, SumcheckResult};
use crate::protocols::{
    classical::ClassicalSumcheckProver,
    multilinear::MultilinearSumcheckProver,
    product::ProductSumcheckProver,
    mixed::MixedPolynomialSumcheckProver,
};
use crate::unified_interface::{
    RuntimeConfig, AlgorithmConstraints, AlgorithmType, SecurityLevel,
};
use std::collections::HashMap;

/// Algorithm factory for creating sumcheck protocol instances
pub struct AlgorithmFactory<F: SumcheckField> {
    /// Runtime configuration
    config: RuntimeConfig,
    /// Algorithm performance database
    performance_db: PerformanceDatabase,
    /// Algorithm selection heuristics
    selection_heuristics: SelectionHeuristics,
    /// Field phantom
    _field: std::marker::PhantomData<F>,
}

impl<F: SumcheckField> AlgorithmFactory<F> {
    /// Create new algorithm factory
    pub fn new() -> SumcheckResult<Self> {
        let config = RuntimeConfig::default();
        let performance_db = PerformanceDatabase::new()?;
        let selection_heuristics = SelectionHeuristics::new();
        
        Ok(Self {
            config,
            performance_db,
            selection_heuristics,
            _field: std::marker::PhantomData,
        })
    }
    
    /// Update configuration
    pub fn update_config(&mut self, config: &RuntimeConfig) -> SumcheckResult<()> {
        self.config = config.clone();
        self.selection_heuristics.update_config(config)?;
        Ok(())
    }
    
    /// Recommend optimal algorithm for given constraints
    pub fn recommend_algorithm(&self, constraints: &AlgorithmConstraints) -> SumcheckResult<AlgorithmType> {
        // Analyze constraints and select best algorithm
        let candidates = self.get_algorithm_candidates(constraints)?;
        let scored_candidates = self.score_algorithms(&candidates, constraints)?;
        
        // Select highest scoring algorithm
        scored_candidates.into_iter()
            .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap())
            .map(|candidate| candidate.algorithm_type)
            .ok_or_else(|| SumcheckError::InvalidInput("No suitable algorithm found".to_string()))
    }
    
    /// Get algorithm candidates that satisfy constraints
    fn get_algorithm_candidates(&self, constraints: &AlgorithmConstraints) -> SumcheckResult<Vec<AlgorithmCandidate>> {
        let mut candidates = Vec::new();
        
        // Classical sumcheck (always available)
        candidates.push(AlgorithmCandidate {
            algorithm_type: AlgorithmType::Classical,
            estimated_time: self.performance_db.estimate_classical_time(constraints)?,
            estimated_space: self.performance_db.estimate_classical_space(constraints)?,
            security_level: 128, // Standard security
        });
        
        // Multilinear variants with different k values
        for k in 1..=16 {
            if self.is_k_feasible(k, constraints) {
                candidates.push(AlgorithmCandidate {
                    algorithm_type: AlgorithmType::Multilinear(k),
                    estimated_time: self.performance_db.estimate_multilinear_time(k, constraints)?,
                    estimated_space: self.performance_db.estimate_multilinear_space(k, constraints)?,
                    security_level: 128,
                });
            }
        }
        
        // Product sumcheck variants
        for k in 1..=8 {
            if self.is_k_feasible(k, constraints) {
                candidates.push(AlgorithmCandidate {
                    algorithm_type: AlgorithmType::Product(k),
                    estimated_time: self.performance_db.estimate_product_time(k, constraints)?,
                    estimated_space: self.performance_db.estimate_product_space(k, constraints)?,
                    security_level: 128,
                });
            }
        }
        
        // Mixed polynomial variants (for FFT-friendly fields)
        if F::is_fft_friendly() {
            for k in 1..=4 {
                if self.is_k_feasible(k, constraints) {
                    candidates.push(AlgorithmCandidate {
                        algorithm_type: AlgorithmType::Mixed(k),
                        estimated_time: self.performance_db.estimate_mixed_time(k, constraints)?,
                        estimated_space: self.performance_db.estimate_mixed_space(k, constraints)?,
                        security_level: 128,
                    });
                }
            }
        }
        
        Ok(candidates)
    }
    
    /// Check if k parameter is feasible for given constraints
    fn is_k_feasible(&self, k: usize, constraints: &AlgorithmConstraints) -> bool {
        // Basic feasibility checks
        if k == 0 { return false; }
        
        // Check memory constraints
        if let Some(max_memory) = constraints.max_memory_bytes {
            let estimated_space = self.estimate_space_for_k(k, constraints);
            if estimated_space > max_memory {
                return false;
            }
        }
        
        // Check time constraints
        if let Some(max_time) = constraints.max_time_seconds {
            let estimated_time = self.estimate_time_for_k(k, constraints);
            if estimated_time > max_time {
                return false;
            }
        }
        
        true
    }
    
    /// Estimate space usage for given k
    fn estimate_space_for_k(&self, k: usize, constraints: &AlgorithmConstraints) -> usize {
        // Complete estimation based on theoretical complexity bounds
        let n = constraints.num_variables.unwrap_or(20);
        let field_size = std::mem::size_of::<u64>(); // Assume 64-bit field elements
        
        // O(N^(1/k)) space complexity for MultilinearSC_k
        let n_over_k = n as f64 / k as f64;
        let space_elements = if k == 1 {
            1u64 << n // Linear prover needs O(N) space
        } else if k >= n {
            n as u64 // Log space prover needs O(log N) space
        } else {
            // General case: O(N^(1/k)) = O(2^(n/k))
            1u64 << (n / k)
        };
        
        let space_bytes = space_elements * field_size as u64;
        
        // Add overhead for auxiliary data structures
        let aux_overhead = match k {
            1 => 0, // Linear prover has minimal overhead
            2 => space_bytes / 4, // Square root space with some overhead
            k if k >= n => field_size as u64 * n as u64 * 2, // Lagrange vectors for log space
            _ => field_size as u64 * n as u64 * k as u64, // Stage management overhead
        };
        
        (space_bytes + aux_overhead) as usize
    }
    
    /// Estimate time for given k
    fn estimate_time_for_k(&self, k: usize, constraints: &AlgorithmConstraints) -> f64 {
        // Complete estimation based on theoretical complexity bounds
        let n = constraints.num_variables.unwrap_or(20);
        let field_ops_per_second = 1e9; // Assume 1 billion field ops per second
        
        // O(k*N) time complexity for MultilinearSC_k
        let n_size = 1u64 << n; // N = 2^n
        let total_field_ops = if k == 1 {
            n_size // Linear prover: O(N)
        } else if k >= n {
            n_size * n as u64 // Log space: O(N log N)
        } else {
            k as u64 * n_size // General case: O(k*N)
        };
        
        // Add overhead for different algorithmic phases
        let phase_overhead = match k {
            1 => 1.0, // Linear prover - single pass, minimal overhead
            2 => 1.15, // Two phases with precomputation overhead
            k if k >= n => 1.3 + (n as f64 / 100.0), // Many small phases, more overhead
            _ => 1.1 + (k as f64 / 50.0), // Moderate number of phases
        };
        
        (total_field_ops as f64 * phase_overhead) / field_ops_per_second
    }
    
    /// Score algorithms based on constraints
    fn score_algorithms(
        &self,
        candidates: &[AlgorithmCandidate],
        constraints: &AlgorithmConstraints,
    ) -> SumcheckResult<Vec<ScoredCandidate>> {
        let mut scored = Vec::new();
        
        for candidate in candidates {
            let score = self.calculate_algorithm_score(candidate, constraints)?;
            scored.push(ScoredCandidate {
                algorithm_type: candidate.algorithm_type.clone(),
                score,
                candidate: candidate.clone(),
            });
        }
        
        Ok(scored)
    }
    
    /// Calculate score for algorithm candidate
    fn calculate_algorithm_score(
        &self,
        candidate: &AlgorithmCandidate,
        constraints: &AlgorithmConstraints,
    ) -> SumcheckResult<f64> {
        let mut score = 0.0;
        
        // Time preference scoring
        let time_score = if let Some(max_time) = constraints.max_time_seconds {
            if candidate.estimated_time <= max_time {
                1.0 - (candidate.estimated_time / max_time)
            } else {
                -1.0 // Penalty for exceeding constraint
            }
        } else {
            1.0 / (1.0 + candidate.estimated_time) // Prefer faster algorithms
        };
        
        // Space preference scoring
        let space_score = if let Some(max_space) = constraints.max_memory_bytes {
            if candidate.estimated_space <= max_space {
                1.0 - (candidate.estimated_space as f64 / max_space as f64)
            } else {
                -1.0 // Penalty for exceeding constraint
            }
        } else {
            1.0 / (1.0 + candidate.estimated_space as f64) // Prefer memory-efficient algorithms
        };
        
        // Security scoring
        let security_score = if candidate.security_level >= constraints.min_security_bits {
            1.0
        } else {
            0.0 // Fail if security requirements not met
        };
        
        // Weighted combination based on time-space preference
        let time_weight = 1.0 - constraints.time_space_preference;
        let space_weight = constraints.time_space_preference;
        
        score = time_weight * time_score + space_weight * space_score + 0.1 * security_score;
        
        Ok(score)
    }
}  
  /// Create classical sumcheck prover
    pub fn create_classical_prover(
        &self,
        polynomials: Vec<Vec<F>>,
        num_variables: usize,
    ) -> SumcheckResult<ClassicalSumcheckProver<F>> {
        ClassicalSumcheckProver::new(polynomials, num_variables)
    }
    
    /// Create multilinear sumcheck prover
    pub fn create_multilinear_prover(
        &self,
        polynomial: Vec<F>,
        num_variables: usize,
        k: usize,
    ) -> SumcheckResult<MultilinearSumcheckProver<F>> {
        MultilinearSumcheckProver::new(polynomial, num_variables, k)
    }
    
    /// Create product sumcheck prover
    pub fn create_product_prover(
        &self,
        polynomials: Vec<Vec<F>>,
        num_variables: usize,
        k: usize,
    ) -> SumcheckResult<ProductSumcheckProver<F>> {
        ProductSumcheckProver::new(polynomials, num_variables, k)
    }
    
    /// Create mixed polynomial sumcheck prover
    pub fn create_mixed_prover(
        &self,
        polynomial: Vec<F>,
        num_variables: usize,
        k: usize,
    ) -> SumcheckResult<MixedPolynomialSumcheckProver<F>> {
        MixedPolynomialSumcheckProver::new(polynomial, num_variables, k)
    }
    
    /// Get optimal k for multilinear sumcheck
    pub fn optimal_k_for_multilinear(&self, n: usize, constraints: &AlgorithmConstraints) -> usize {
        self.selection_heuristics.optimal_multilinear_k(n, constraints)
    }
    
    /// Get optimal k for product sumcheck
    pub fn optimal_k_for_product(&self, n: usize, d: usize, constraints: &AlgorithmConstraints) -> usize {
        self.selection_heuristics.optimal_product_k(n, d, constraints)
    }
    
    /// Get optimal k for mixed polynomial sumcheck
    pub fn optimal_k_for_mixed(&self, n: usize, constraints: &AlgorithmConstraints) -> usize {
        self.selection_heuristics.optimal_mixed_k(n, constraints)
    }
}

/// Algorithm candidate for selection
#[derive(Clone, Debug)]
struct AlgorithmCandidate {
    algorithm_type: AlgorithmType,
    estimated_time: f64,
    estimated_space: usize,
    security_level: usize,
}

/// Scored algorithm candidate
#[derive(Clone, Debug)]
struct ScoredCandidate {
    algorithm_type: AlgorithmType,
    score: f64,
    candidate: AlgorithmCandidate,
}

/// Performance database for algorithm estimation
struct PerformanceDatabase {
    /// Time complexity models
    time_models: HashMap<String, ComplexityModel>,
    /// Space complexity models
    space_models: HashMap<String, ComplexityModel>,
    /// Empirical performance data
    empirical_data: HashMap<String, Vec<PerformanceDataPoint>>,
}

impl PerformanceDatabase {
    fn new() -> SumcheckResult<Self> {
        let mut time_models = HashMap::new();
        let mut space_models = HashMap::new();
        
        // Initialize complexity models
        time_models.insert("classical".to_string(), ComplexityModel::new("O(d * 2^n)"));
        time_models.insert("multilinear".to_string(), ComplexityModel::new("O(k * 2^n)"));
        time_models.insert("product".to_string(), ComplexityModel::new("O(2^n * (log log n + k))"));
        time_models.insert("mixed".to_string(), ComplexityModel::new("O(2^n * (log* n + k))"));
        
        space_models.insert("classical".to_string(), ComplexityModel::new("O(2^n)"));
        space_models.insert("multilinear".to_string(), ComplexityModel::new("O(2^(n/k))"));
        space_models.insert("product".to_string(), ComplexityModel::new("O(2^(n/k))"));
        space_models.insert("mixed".to_string(), ComplexityModel::new("O(2^(n/k))"));
        
        Ok(Self {
            time_models,
            space_models,
            empirical_data: HashMap::new(),
        })
    }
    
    fn estimate_classical_time(&self, constraints: &AlgorithmConstraints) -> SumcheckResult<f64> {
        // Complete estimation based on classical sumcheck complexity
        let n = constraints.num_variables.unwrap_or(20);
        let d = constraints.polynomial_degree.unwrap_or(2);
        let field_ops_per_second = 1e9;
        
        // Classical sumcheck: O(n * d * N) field operations
        // - n rounds
        // - Each round: O(d * N) operations for round polynomial computation
        let n_size = 1u64 << n; // N = 2^n
        let total_field_ops = n as u64 * d as u64 * n_size;
        
        // Add overhead for polynomial evaluation and verification
        let verification_overhead = 1.2; // 20% overhead for verifier operations
        let polynomial_overhead = match d {
            1 => 1.0, // Linear polynomials - minimal overhead
            2 => 1.1, // Quadratic polynomials - moderate overhead
            d if d <= 5 => 1.0 + (d as f64 * 0.05), // Higher degree polynomials
            _ => 1.5, // Very high degree - significant overhead
        };
        
        let total_overhead = verification_overhead * polynomial_overhead;
        Ok((total_field_ops as f64 * total_overhead) / field_ops_per_second)
    }
    
    fn estimate_classical_space(&self, constraints: &AlgorithmConstraints) -> SumcheckResult<usize> {
        let n = 20;
        Ok(8 * (1 << n)) // O(2^n) field elements
    }
    
    fn estimate_multilinear_time(&self, k: usize, constraints: &AlgorithmConstraints) -> SumcheckResult<f64> {
        let n = 20;
        Ok(0.001 * k as f64 * (1 << n) as f64) // O(k * 2^n)
    }
    
    fn estimate_multilinear_space(&self, k: usize, constraints: &AlgorithmConstraints) -> SumcheckResult<usize> {
        let n = 20;
        Ok(8 * (1 << (n / k))) // O(2^(n/k)) field elements
    }
    
    fn estimate_product_time(&self, k: usize, constraints: &AlgorithmConstraints) -> SumcheckResult<f64> {
        let n = 20;
        let log_log_n = (n as f64).log2().log2();
        Ok(0.001 * (1 << n) as f64 * (log_log_n + k as f64)) // O(2^n * (log log n + k))
    }
    
    fn estimate_product_space(&self, k: usize, constraints: &AlgorithmConstraints) -> SumcheckResult<usize> {
        let n = 20;
        Ok(8 * (1 << (n / k))) // O(2^(n/k)) field elements
    }
    
    fn estimate_mixed_time(&self, k: usize, constraints: &AlgorithmConstraints) -> SumcheckResult<f64> {
        let n = 20;
        let log_star_n = self.log_star(n as f64);
        Ok(0.001 * (1 << n) as f64 * (log_star_n + k as f64)) // O(2^n * (log* n + k))
    }
    
    fn estimate_mixed_space(&self, k: usize, constraints: &AlgorithmConstraints) -> SumcheckResult<usize> {
        let n = 20;
        Ok(8 * (1 << (n / k))) // O(2^(n/k)) field elements
    }
    
    fn log_star(&self, n: f64) -> f64 {
        // Complete log* (iterated logarithm) computation
        // log*(n) = number of times log must be applied to get ≤ 1
        if n <= 1.0 {
            0.0
        } else {
            let mut result = 0.0;
            let mut current = n;
            
            // Apply logarithm iteratively until we get ≤ 1
            while current > 1.0 {
                current = current.ln() / 2.0_f64.ln(); // log_2
                result += 1.0;
                
                // Prevent infinite loops for edge cases
                if result > 10.0 {
                    break;
                }
            }
            
            result
        }
    }
}

/// Complexity model for performance estimation
struct ComplexityModel {
    formula: String,
}

impl ComplexityModel {
    fn new(formula: &str) -> Self {
        Self {
            formula: formula.to_string(),
        }
    }
}

/// Performance data point for empirical analysis
#[derive(Clone, Debug)]
struct PerformanceDataPoint {
    n: usize,
    k: usize,
    time_ms: f64,
    space_bytes: usize,
}

/// Algorithm selection heuristics
struct SelectionHeuristics {
    config: RuntimeConfig,
}

impl SelectionHeuristics {
    fn new() -> Self {
        Self {
            config: RuntimeConfig::default(),
        }
    }
    
    fn update_config(&mut self, config: &RuntimeConfig) -> SumcheckResult<()> {
        self.config = config.clone();
        Ok(())
    }
    
    fn optimal_multilinear_k(&self, n: usize, constraints: &AlgorithmConstraints) -> usize {
        // Heuristic: balance time O(kN) and space O(N^(1/k))
        if let Some(max_memory) = constraints.max_memory_bytes {
            // Find largest k such that N^(1/k) fits in memory
            let n_f64 = n as f64;
            let max_k = (n_f64 / (max_memory as f64).log2()).ceil() as usize;
            std::cmp::max(1, std::cmp::min(max_k, n))
        } else {
            // Default heuristic based on time-space preference
            let preference = constraints.time_space_preference;
            if preference < 0.3 {
                1 // Prefer time (linear prover)
            } else if preference > 0.7 {
                (n as f64).log2().ceil() as usize // Prefer space (log space)
            } else {
                std::cmp::max(1, n / 4) // Balanced
            }
        }
    }
    
    fn optimal_product_k(&self, n: usize, d: usize, constraints: &AlgorithmConstraints) -> usize {
        // Similar heuristic but accounting for d polynomials
        let base_k = self.optimal_multilinear_k(n, constraints);
        std::cmp::max(1, base_k / d)
    }
    
    fn optimal_mixed_k(&self, n: usize, constraints: &AlgorithmConstraints) -> usize {
        // Mixed polynomial protocols typically use smaller k
        let base_k = self.optimal_multilinear_k(n, constraints);
        std::cmp::max(1, std::cmp::min(base_k, 4))
    }
}