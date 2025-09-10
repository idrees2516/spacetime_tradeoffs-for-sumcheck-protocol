// Complexity analysis engines for algorithm verification and optimization
// Implements comprehensive time and space complexity analysis

pub mod time_analysis;
pub mod space_analysis;
pub mod stream_optimization;
pub mod asymptotic_analysis;
pub mod constant_factor_analysis;

pub use time_analysis::*;
pub use space_analysis::*;
pub use stream_optimization::*;
pub use asymptotic_analysis::*;
pub use constant_factor_analysis::*;

use crate::core::{SumcheckError, SumcheckResult};
use std::collections::HashMap;
use std::time::Duration;

/// Complexity bound types from the paper
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComplexityBound {
    /// O(kN) - MultilinearSC time bound
    LinearInK(usize), // k parameter
    /// O(N log N) - Classical bound
    NLogN,
    /// O(N(log log N + k)) - ProductSC time bound
    ProductSC(usize), // k parameter
    /// O(N(log* N + k)) - MixedSC time bound
    MixedSC(usize), // k parameter
    /// O(N^(1/k)) - Space bound
    SpaceBound(usize), // k parameter
    /// O(log N) - Log space bound
    LogSpace,
    /// O(N) - Linear space bound
    LinearSpace,
    /// Custom bound with expression
    Custom(String),
}

impl ComplexityBound {
    /// Evaluate bound for given parameters
    pub fn evaluate(&self, n: usize, N: usize) -> f64 {
        match self {
            ComplexityBound::LinearInK(k) => (*k as f64) * (N as f64),
            ComplexityBound::NLogN => (N as f64) * (N as f64).log2(),
            ComplexityBound::ProductSC(k) => {
                let log_log_n = (n as f64).log2().log2().max(1.0);
                (N as f64) * (log_log_n + *k as f64)
            }
            ComplexityBound::MixedSC(k) => {
                let log_star_n = Self::log_star(n as f64);
                (N as f64) * (log_star_n + *k as f64)
            }
            ComplexityBound::SpaceBound(k) => {
                if *k == 0 { return N as f64; }
                (N as f64).powf(1.0 / *k as f64)
            }
            ComplexityBound::LogSpace => (n as f64).log2(),
            ComplexityBound::LinearSpace => N as f64,
            ComplexityBound::Custom(_) => 0.0, // Would need expression parser
        }
    }
    
    /// Calculate log* function (iterated logarithm)
    fn log_star(mut n: f64) -> f64 {
        let mut count = 0.0;
        while n > 1.0 {
            n = n.log2();
            count += 1.0;
        }
        count.max(1.0)
    }
    
    /// Get bound description
    pub fn description(&self) -> String {
        match self {
            ComplexityBound::LinearInK(k) => format!("O({}N)", k),
            ComplexityBound::NLogN => "O(N log N)".to_string(),
            ComplexityBound::ProductSC(k) => format!("O(N(log log N + {}))", k),
            ComplexityBound::MixedSC(k) => format!("O(N(log* N + {}))", k),
            ComplexityBound::SpaceBound(k) => format!("O(N^(1/{}))", k),
            ComplexityBound::LogSpace => "O(log N)".to_string(),
            ComplexityBound::LinearSpace => "O(N)".to_string(),
            ComplexityBound::Custom(expr) => expr.clone(),
        }
    }
}

/// Algorithm complexity profile
#[derive(Clone, Debug)]
pub struct ComplexityProfile {
    /// Algorithm name
    pub algorithm_name: String,
    /// Time complexity bound
    pub time_bound: ComplexityBound,
    /// Space complexity bound
    pub space_bound: ComplexityBound,
    /// Number of stream passes
    pub stream_passes: usize,
    /// Field operations count bound
    pub field_operations_bound: Option<ComplexityBound>,
    /// Additional parameters
    pub parameters: HashMap<String, f64>,
}

impl ComplexityProfile {
    /// Create profile for MultilinearSC
    pub fn multilinear_sc(k: usize) -> Self {
        Self {
            algorithm_name: format!("MultilinearSC_k{}", k),
            time_bound: ComplexityBound::LinearInK(k),
            space_bound: if k == 1 {
                ComplexityBound::LinearSpace
            } else {
                ComplexityBound::SpaceBound(k)
            },
            stream_passes: k,
            field_operations_bound: Some(ComplexityBound::LinearInK(k)),
            parameters: [("k".to_string(), k as f64)].iter().cloned().collect(),
        }
    }
    
    /// Create profile for ProductSC
    pub fn product_sc(k: usize) -> Self {
        Self {
            algorithm_name: format!("ProductSC_k{}", k),
            time_bound: ComplexityBound::ProductSC(k),
            space_bound: ComplexityBound::SpaceBound(k),
            stream_passes: k,
            field_operations_bound: Some(ComplexityBound::ProductSC(k)),
            parameters: [("k".to_string(), k as f64)].iter().cloned().collect(),
        }
    }
    
    /// Create profile for MixedSC
    pub fn mixed_sc(k: usize) -> Self {
        Self {
            algorithm_name: format!("MixedSC_k{}", k),
            time_bound: ComplexityBound::MixedSC(k),
            space_bound: ComplexityBound::SpaceBound(k),
            stream_passes: k,
            field_operations_bound: Some(ComplexityBound::MixedSC(k)),
            parameters: [("k".to_string(), k as f64)].iter().cloned().collect(),
        }
    }
}

/// Complexity measurement data
#[derive(Clone, Debug)]
pub struct ComplexityMeasurement {
    /// Input size (n)
    pub input_size: usize,
    /// Problem size (N = 2^n)
    pub problem_size: usize,
    /// Algorithm parameters
    pub parameters: HashMap<String, f64>,
    /// Measured execution time
    pub execution_time: Duration,
    /// Measured peak memory usage
    pub peak_memory: usize,
    /// Field operations count
    pub field_operations: u64,
    /// Stream passes count
    pub stream_passes: usize,
    /// Additional metrics
    pub additional_metrics: HashMap<String, f64>,
}

/// Complexity analysis result
#[derive(Clone, Debug)]
pub struct ComplexityAnalysisResult {
    /// Algorithm profile
    pub profile: ComplexityProfile,
    /// Measurements
    pub measurements: Vec<ComplexityMeasurement>,
    /// Theoretical vs empirical comparison
    pub theoretical_comparison: TheoreticalComparison,
    /// Scaling analysis
    pub scaling_analysis: ScalingAnalysis,
    /// Optimization recommendations
    pub recommendations: Vec<String>,
    /// Analysis timestamp
    pub analysis_timestamp: std::time::SystemTime,
}

/// Theoretical vs empirical comparison
#[derive(Clone, Debug)]
pub struct TheoreticalComparison {
    /// Time complexity comparison
    pub time_comparison: BoundComparison,
    /// Space complexity comparison
    pub space_comparison: BoundComparison,
    /// Field operations comparison
    pub field_ops_comparison: Option<BoundComparison>,
    /// Overall accuracy assessment
    pub overall_accuracy: f64,
}

/// Bound comparison result
#[derive(Clone, Debug)]
pub struct BoundComparison {
    /// Theoretical bound values
    pub theoretical_values: Vec<f64>,
    /// Empirical measurement values
    pub empirical_values: Vec<f64>,
    /// Ratio of empirical to theoretical
    pub ratios: Vec<f64>,
    /// Average ratio
    pub average_ratio: f64,
    /// Standard deviation of ratios
    pub ratio_std_dev: f64,
    /// Correlation coefficient
    pub correlation: f64,
    /// R-squared goodness of fit
    pub r_squared: f64,
}

/// Scaling analysis result
#[derive(Clone, Debug)]
pub struct ScalingAnalysis {
    /// Fitted scaling exponent
    pub scaling_exponent: f64,
    /// Scaling coefficient
    pub scaling_coefficient: f64,
    /// Goodness of fit (R-squared)
    pub goodness_of_fit: f64,
    /// Confidence interval for exponent
    pub exponent_confidence_interval: (f64, f64),
    /// Predicted vs actual comparison
    pub prediction_accuracy: f64,
}

/// Complexity analyzer trait
pub trait ComplexityAnalyzer {
    /// Analyze algorithm complexity
    fn analyze_complexity(&mut self, 
        profile: &ComplexityProfile,
        measurements: &[ComplexityMeasurement]
    ) -> SumcheckResult<ComplexityAnalysisResult>;
    
    /// Verify complexity bounds
    fn verify_bounds(&self,
        profile: &ComplexityProfile,
        measurements: &[ComplexityMeasurement]
    ) -> SumcheckResult<BoundVerificationResult>;
    
    /// Generate optimization recommendations
    fn generate_recommendations(&self,
        analysis: &ComplexityAnalysisResult
    ) -> Vec<String>;
}

/// Bound verification result
#[derive(Clone, Debug)]
pub struct BoundVerificationResult {
    /// Whether time bound is satisfied
    pub time_bound_satisfied: bool,
    /// Whether space bound is satisfied
    pub space_bound_satisfied: bool,
    /// Bound violations (if any)
    pub violations: Vec<BoundViolation>,
    /// Verification confidence
    pub confidence: f64,
}

/// Bound violation information
#[derive(Clone, Debug)]
pub struct BoundViolation {
    /// Type of bound violated
    pub bound_type: String,
    /// Expected value
    pub expected_value: f64,
    /// Actual value
    pub actual_value: f64,
    /// Violation severity
    pub severity: ViolationSeverity,
    /// Input size where violation occurred
    pub input_size: usize,
}

/// Violation severity levels
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ViolationSeverity {
    /// Minor violation (within measurement error)
    Minor,
    /// Moderate violation (noticeable but acceptable)
    Moderate,
    /// Major violation (significant deviation)
    Major,
    /// Critical violation (bound completely wrong)
    Critical,
}

/// Utility functions for complexity analysis
pub struct ComplexityUtils;

impl ComplexityUtils {
    /// Calculate correlation coefficient
    pub fn correlation(x: &[f64], y: &[f64]) -> SumcheckResult<f64> {
        if x.len() != y.len() || x.is_empty() {
            return Ok(0.0);
        }
        
        let n = x.len() as f64;
        let mean_x = x.iter().sum::<f64>() / n;
        let mean_y = y.iter().sum::<f64>() / n;
        
        let mut numerator = 0.0;
        let mut sum_sq_x = 0.0;
        let mut sum_sq_y = 0.0;
        
        for (xi, yi) in x.iter().zip(y.iter()) {
            let dx = xi - mean_x;
            let dy = yi - mean_y;
            
            numerator += dx * dy;
            sum_sq_x += dx * dx;
            sum_sq_y += dy * dy;
        }
        
        let denominator = (sum_sq_x * sum_sq_y).sqrt();
        
        if denominator > 0.0 {
            Ok(numerator / denominator)
        } else {
            Ok(0.0)
        }
    }
    
    /// Calculate R-squared
    pub fn r_squared(actual: &[f64], predicted: &[f64]) -> SumcheckResult<f64> {
        if actual.len() != predicted.len() || actual.is_empty() {
            return Ok(0.0);
        }
        
        let mean_actual = actual.iter().sum::<f64>() / actual.len() as f64;
        
        let ss_tot: f64 = actual.iter().map(|&y| (y - mean_actual).powi(2)).sum();
        let ss_res: f64 = actual.iter().zip(predicted.iter())
            .map(|(&y, &pred)| (y - pred).powi(2))
            .sum();
        
        if ss_tot > 0.0 {
            Ok(1.0 - ss_res / ss_tot)
        } else {
            Ok(0.0)
        }
    }
    
    /// Fit power law: y = a * x^b
    pub fn fit_power_law(x: &[f64], y: &[f64]) -> SumcheckResult<(f64, f64, f64)> {
        if x.len() != y.len() || x.len() < 2 {
            return Ok((0.0, 1.0, 0.0));
        }
        
        // Take logarithm for linear regression
        let log_x: Vec<f64> = x.iter().filter(|&&xi| xi > 0.0).map(|xi| xi.ln()).collect();
        let log_y: Vec<f64> = y.iter().filter(|&&yi| yi > 0.0).map(|yi| yi.ln()).collect();
        
        if log_x.len() != log_y.len() || log_x.len() < 2 {
            return Ok((0.0, 1.0, 0.0));
        }
        
        // Linear regression on log-log data
        let n = log_x.len() as f64;
        let sum_x = log_x.iter().sum::<f64>();
        let sum_y = log_y.iter().sum::<f64>();
        let sum_xy = log_x.iter().zip(log_y.iter()).map(|(xi, yi)| xi * yi).sum::<f64>();
        let sum_x2 = log_x.iter().map(|xi| xi * xi).sum::<f64>();
        
        let slope = (n * sum_xy - sum_x * sum_y) / (n * sum_x2 - sum_x * sum_x);
        let intercept = (sum_y - slope * sum_x) / n;
        
        let coefficient = intercept.exp(); // Convert back from log space
        let exponent = slope;
        
        // Calculate R-squared
        let predicted_log_y: Vec<f64> = log_x.iter().map(|xi| slope * xi + intercept).collect();
        let r_squared = Self::r_squared(&log_y, &predicted_log_y)?;
        
        Ok((coefficient, exponent, r_squared))
    }
    
    /// Calculate confidence interval for parameter
    pub fn confidence_interval(values: &[f64], confidence_level: f64) -> (f64, f64) {
        if values.is_empty() {
            return (0.0, 0.0);
        }
        
        let mean = values.iter().sum::<f64>() / values.len() as f64;
        let variance = values.iter()
            .map(|&x| (x - mean).powi(2))
            .sum::<f64>() / values.len() as f64;
        let std_dev = variance.sqrt();
        
        // Use t-distribution critical value (approximated)
        let t_value = match confidence_level {
            0.90 => 1.645,
            0.95 => 1.96,
            0.99 => 2.576,
            _ => 1.96, // Default to 95%
        };
        
        let margin = t_value * std_dev / (values.len() as f64).sqrt();
        (mean - margin, mean + margin)
    }
}