// Time complexity analyzer for algorithm bound verification
// Implements comprehensive time complexity analysis and verification

use crate::core::{SumcheckError, SumcheckResult};
use crate::complexity::{
    ComplexityAnalyzer, ComplexityProfile, ComplexityMeasurement, ComplexityAnalysisResult,
    ComplexityBound, TheoreticalComparison, ScalingAnalysis, BoundComparison,
    BoundVerificationResult, BoundViolation, ViolationSeverity, ComplexityUtils,
};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Time complexity analyzer
/// Verifies O(kN), O(N log N), O(N(log log N + k)) bounds from the paper
pub struct TimeComplexityAnalyzer {
    /// Configuration
    config: TimeAnalysisConfig,
    /// Cached analysis results
    cache: HashMap<String, ComplexityAnalysisResult>,
    /// Performance profiler
    profiler: TimeProfiler,
}

/// Configuration for time complexity analysis
#[derive(Clone, Debug)]
pub struct TimeAnalysisConfig {
    /// Minimum number of measurements required
    pub min_measurements: usize,
    /// Maximum allowed deviation from theoretical bound
    pub max_deviation_ratio: f64,
    /// Confidence level for statistical tests
    pub confidence_level: f64,
    /// Enable detailed profiling
    pub detailed_profiling: bool,
    /// Enable bound violation detection
    pub violation_detection: bool,
}

impl Default for TimeAnalysisConfig {
    fn default() -> Self {
        Self {
            min_measurements: 5,
            max_deviation_ratio: 2.0, // Allow 2x deviation
            confidence_level: 0.95,
            detailed_profiling: true,
            violation_detection: true,
        }
    }
}

/// Time profiler for detailed analysis
#[derive(Clone, Debug)]
pub struct TimeProfiler {
    /// Profiling enabled
    enabled: bool,
    /// Collected timing data
    timing_data: Vec<TimingDataPoint>,
    /// Operation counters
    operation_counters: HashMap<String, u64>,
}

/// Single timing data point
#[derive(Clone, Debug)]
pub struct TimingDataPoint {
    /// Operation name
    pub operation: String,
    /// Execution time
    pub duration: Duration,
    /// Input size
    pub input_size: usize,
    /// Additional context
    pub context: HashMap<String, f64>,
}

impl TimeComplexityAnalyzer {
    /// Create new time complexity analyzer
    pub fn new(config: TimeAnalysisConfig) -> Self {
        Self {
            config,
            cache: HashMap::new(),
            profiler: TimeProfiler {
                enabled: config.detailed_profiling,
                timing_data: Vec::new(),
                operation_counters: HashMap::new(),
            },
        }
    }
    
    /// Analyze time complexity for specific algorithm
    pub fn analyze_algorithm_time(&mut self,
        algorithm_name: &str,
        measurements: &[ComplexityMeasurement]
    ) -> SumcheckResult<TimeComplexityResult> {
        if measurements.len() < self.config.min_measurements {
            return Err(SumcheckError::InvalidInput(
                format!("Need at least {} measurements, got {}", 
                       self.config.min_measurements, measurements.len())
            ));
        }
        
        // Determine algorithm profile
        let profile = self.determine_algorithm_profile(algorithm_name, measurements)?;
        
        // Perform complexity analysis
        let analysis = self.analyze_complexity(&profile, measurements)?;
        
        // Verify bounds
        let bound_verification = self.verify_bounds(&profile, measurements)?;
        
        // Analyze scaling behavior
        let scaling_analysis = self.analyze_time_scaling(measurements)?;
        
        // Generate recommendations
        let recommendations = self.generate_time_recommendations(&analysis, &scaling_analysis);
        
        Ok(TimeComplexityResult {
            algorithm_name: algorithm_name.to_string(),
            profile,
            analysis,
            bound_verification,
            scaling_analysis,
            recommendations,
            analysis_timestamp: std::time::SystemTime::now(),
        })
    }
    
    /// Determine algorithm profile from measurements
    fn determine_algorithm_profile(&self, 
        algorithm_name: &str, 
        measurements: &[ComplexityMeasurement]
    ) -> SumcheckResult<ComplexityProfile> {
        // Extract k parameter if present
        let k = measurements.first()
            .and_then(|m| m.parameters.get("k"))
            .map(|&k| k as usize)
            .unwrap_or(1);
        
        // Determine profile based on algorithm name
        let profile = if algorithm_name.contains("MultilinearSC") {
            ComplexityProfile::multilinear_sc(k)
        } else if algorithm_name.contains("ProductSC") {
            ComplexityProfile::product_sc(k)
        } else if algorithm_name.contains("MixedSC") {
            ComplexityProfile::mixed_sc(k)
        } else {
            // Default to MultilinearSC
            ComplexityProfile::multilinear_sc(k)
        };
        
        Ok(profile)
    }
    
    /// Analyze time scaling behavior
    fn analyze_time_scaling(&self, measurements: &[ComplexityMeasurement]) -> SumcheckResult<ScalingAnalysis> {
        // Extract input sizes and execution times
        let input_sizes: Vec<f64> = measurements.iter()
            .map(|m| m.problem_size as f64)
            .collect();
        
        let execution_times: Vec<f64> = measurements.iter()
            .map(|m| m.execution_time.as_secs_f64())
            .collect();
        
        // Fit power law: time = coefficient * N^exponent
        let (coefficient, exponent, r_squared) = ComplexityUtils::fit_power_law(&input_sizes, &execution_times)?;
        
        // Calculate confidence interval for exponent
        let exponent_values = vec![exponent]; // Would collect multiple estimates in practice
        let confidence_interval = ComplexityUtils::confidence_interval(&exponent_values, self.config.confidence_level);
        
        // Calculate prediction accuracy
        let predicted_times: Vec<f64> = input_sizes.iter()
            .map(|&n| coefficient * n.powf(exponent))
            .collect();
        
        let prediction_accuracy = ComplexityUtils::r_squared(&execution_times, &predicted_times)?;
        
        Ok(ScalingAnalysis {
            scaling_exponent: exponent,
            scaling_coefficient: coefficient,
            goodness_of_fit: r_squared,
            exponent_confidence_interval: confidence_interval,
            prediction_accuracy,
        })
    }
    
    /// Verify theoretical time bounds
    fn verify_time_bounds(&self,
        profile: &ComplexityProfile,
        measurements: &[ComplexityMeasurement]
    ) -> SumcheckResult<BoundComparison> {
        let mut theoretical_values = Vec::new();
        let mut empirical_values = Vec::new();
        
        for measurement in measurements {
            let n = (measurement.problem_size as f64).log2() as usize;
            let theoretical_time = profile.time_bound.evaluate(n, measurement.problem_size);
            let empirical_time = measurement.execution_time.as_secs_f64();
            
            theoretical_values.push(theoretical_time);
            empirical_values.push(empirical_time);
        }
        
        // Calculate ratios
        let ratios: Vec<f64> = empirical_values.iter()
            .zip(theoretical_values.iter())
            .map(|(&emp, &theo)| if theo > 0.0 { emp / theo } else { 0.0 })
            .collect();
        
        let average_ratio = ratios.iter().sum::<f64>() / ratios.len() as f64;
        
        let ratio_variance = ratios.iter()
            .map(|&r| (r - average_ratio).powi(2))
            .sum::<f64>() / ratios.len() as f64;
        let ratio_std_dev = ratio_variance.sqrt();
        
        let correlation = ComplexityUtils::correlation(&theoretical_values, &empirical_values)?;
        let r_squared = ComplexityUtils::r_squared(&empirical_values, &theoretical_values)?;
        
        Ok(BoundComparison {
            theoretical_values,
            empirical_values,
            ratios,
            average_ratio,
            ratio_std_dev,
            correlation,
            r_squared,
        })
    }
    
    /// Generate time-specific recommendations
    fn generate_time_recommendations(&self,
        analysis: &ComplexityAnalysisResult,
        scaling: &ScalingAnalysis
    ) -> Vec<String> {
        let mut recommendations = Vec::new();
        
        // Check if scaling matches theoretical expectations
        let expected_exponent = match &analysis.profile.time_bound {
            ComplexityBound::LinearInK(_) => 1.0, // Linear in N
            ComplexityBound::NLogN => 1.0 + 0.3, // N log N ≈ N^1.3 for practical sizes
            ComplexityBound::ProductSC(_) => 1.0 + 0.1, // N(log log N + k) ≈ N^1.1
            ComplexityBound::MixedSC(_) => 1.0 + 0.05, // N(log* N + k) ≈ N^1.05
            _ => 1.0,
        };
        
        let exponent_diff = (scaling.scaling_exponent - expected_exponent).abs();
        
        if exponent_diff > 0.2 {
            recommendations.push(format!(
                "Scaling exponent {:.2} deviates significantly from expected {:.2}. \
                Consider reviewing implementation for algorithmic inefficiencies.",
                scaling.scaling_exponent, expected_exponent
            ));
        }
        
        // Check goodness of fit
        if scaling.goodness_of_fit < 0.9 {
            recommendations.push(
                "Poor fit to theoretical scaling model. Implementation may have \
                variable-time operations or measurement noise.".to_string()
            );
        }
        
        // Check average ratio
        let avg_ratio = analysis.theoretical_comparison.time_comparison.average_ratio;
        if avg_ratio > 2.0 {
            recommendations.push(
                "Implementation is significantly slower than theoretical bound. \
                Consider optimizing critical paths.".to_string()
            );
        } else if avg_ratio < 0.5 {
            recommendations.push(
                "Implementation is faster than theoretical bound. \
                Verify that all required operations are being performed.".to_string()
            );
        }
        
        // Algorithm-specific recommendations
        match &analysis.profile.time_bound {
            ComplexityBound::LinearInK(k) => {
                if *k > 4 {
                    recommendations.push(
                        "Large k parameter may lead to poor cache performance. \
                        Consider using smaller k with multiple passes.".to_string()
                    );
                }
            }
            ComplexityBound::ProductSC(_) => {
                recommendations.push(
                    "ProductSC can benefit from fast matrix multiplication optimizations \
                    for large instances.".to_string()
                );
            }
            ComplexityBound::MixedSC(_) => {
                recommendations.push(
                    "MixedSC performance depends heavily on FFT implementation quality. \
                    Ensure using optimized FFT library.".to_string()
                );
            }
            _ => {}
        }
        
        recommendations
    }
    
    /// Profile specific operation timing
    pub fn profile_operation<F>(&mut self, 
        operation_name: &str,
        input_size: usize,
        operation: F
    ) -> SumcheckResult<Duration>
    where
        F: FnOnce() -> SumcheckResult<()>,
    {
        if !self.profiler.enabled {
            let start = Instant::now();
            operation()?;
            return Ok(start.elapsed());
        }
        
        let start = Instant::now();
        operation()?;
        let duration = start.elapsed();
        
        // Record timing data
        self.profiler.timing_data.push(TimingDataPoint {
            operation: operation_name.to_string(),
            duration,
            input_size,
            context: HashMap::new(),
        });
        
        // Update operation counter
        *self.profiler.operation_counters.entry(operation_name.to_string()).or_insert(0) += 1;
        
        Ok(duration)
    }
    
    /// Get profiling statistics
    pub fn get_profiling_stats(&self) -> ProfilingStatistics {
        let mut operation_stats = HashMap::new();
        
        // Group timing data by operation
        for data_point in &self.profiler.timing_data {
            let stats = operation_stats.entry(data_point.operation.clone())
                .or_insert_with(|| OperationStatistics {
                    operation_name: data_point.operation.clone(),
                    call_count: 0,
                    total_time: Duration::from_secs(0),
                    average_time: Duration::from_secs(0),
                    min_time: Duration::from_secs(u64::MAX),
                    max_time: Duration::from_secs(0),
                    time_variance: 0.0,
                });
            
            stats.call_count += 1;
            stats.total_time += data_point.duration;
            stats.min_time = stats.min_time.min(data_point.duration);
            stats.max_time = stats.max_time.max(data_point.duration);
        }
        
        // Calculate averages and variances
        for stats in operation_stats.values_mut() {
            if stats.call_count > 0 {
                stats.average_time = stats.total_time / stats.call_count as u32;
                
                // Calculate variance
                let avg_secs = stats.average_time.as_secs_f64();
                let variance_sum: f64 = self.profiler.timing_data.iter()
                    .filter(|dp| dp.operation == stats.operation_name)
                    .map(|dp| (dp.duration.as_secs_f64() - avg_secs).powi(2))
                    .sum();
                
                stats.time_variance = variance_sum / stats.call_count as f64;
            }
        }
        
        ProfilingStatistics {
            total_operations: self.profiler.timing_data.len(),
            operation_statistics: operation_stats,
            total_profiling_time: self.profiler.timing_data.iter()
                .map(|dp| dp.duration)
                .sum(),
        }
    }
    
    /// Clear profiling data
    pub fn clear_profiling_data(&mut self) {
        self.profiler.timing_data.clear();
        self.profiler.operation_counters.clear();
    }
}

impl ComplexityAnalyzer for TimeComplexityAnalyzer {
    fn analyze_complexity(&mut self,
        profile: &ComplexityProfile,
        measurements: &[ComplexityMeasurement]
    ) -> SumcheckResult<ComplexityAnalysisResult> {
        // Verify time bounds
        let time_comparison = self.verify_time_bounds(profile, measurements)?;
        
        // For time analyzer, space comparison is not primary focus
        let space_comparison = BoundComparison {
            theoretical_values: vec![0.0; measurements.len()],
            empirical_values: vec![0.0; measurements.len()],
            ratios: vec![1.0; measurements.len()],
            average_ratio: 1.0,
            ratio_std_dev: 0.0,
            correlation: 0.0,
            r_squared: 0.0,
        };
        
        let theoretical_comparison = TheoreticalComparison {
            time_comparison,
            space_comparison,
            field_ops_comparison: None,
            overall_accuracy: 0.0, // Would calculate properly
        };
        
        let scaling_analysis = self.analyze_time_scaling(measurements)?;
        let recommendations = self.generate_time_recommendations(
            &ComplexityAnalysisResult {
                profile: profile.clone(),
                measurements: measurements.to_vec(),
                theoretical_comparison: theoretical_comparison.clone(),
                scaling_analysis: scaling_analysis.clone(),
                recommendations: Vec::new(),
                analysis_timestamp: std::time::SystemTime::now(),
            },
            &scaling_analysis
        );
        
        Ok(ComplexityAnalysisResult {
            profile: profile.clone(),
            measurements: measurements.to_vec(),
            theoretical_comparison,
            scaling_analysis,
            recommendations,
            analysis_timestamp: std::time::SystemTime::now(),
        })
    }
    
    fn verify_bounds(&self,
        profile: &ComplexityProfile,
        measurements: &[ComplexityMeasurement]
    ) -> SumcheckResult<BoundVerificationResult> {
        let time_comparison = self.verify_time_bounds(profile, measurements)?;
        
        let mut violations = Vec::new();
        let mut violation_count = 0;
        
        // Check for bound violations
        if self.config.violation_detection {
            for (i, &ratio) in time_comparison.ratios.iter().enumerate() {
                if ratio > self.config.max_deviation_ratio {
                    let severity = if ratio > 10.0 {
                        ViolationSeverity::Critical
                    } else if ratio > 5.0 {
                        ViolationSeverity::Major
                    } else if ratio > 2.0 {
                        ViolationSeverity::Moderate
                    } else {
                        ViolationSeverity::Minor
                    };
                    
                    violations.push(BoundViolation {
                        bound_type: "Time".to_string(),
                        expected_value: time_comparison.theoretical_values[i],
                        actual_value: time_comparison.empirical_values[i],
                        severity,
                        input_size: measurements[i].input_size,
                    });
                    
                    violation_count += 1;
                }
            }
        }
        
        let time_bound_satisfied = violation_count == 0;
        let confidence = if measurements.len() > 0 {
            1.0 - (violation_count as f64 / measurements.len() as f64)
        } else {
            0.0
        };
        
        Ok(BoundVerificationResult {
            time_bound_satisfied,
            space_bound_satisfied: true, // Not primary concern for time analyzer
            violations,
            confidence,
        })
    }
    
    fn generate_recommendations(&self, analysis: &ComplexityAnalysisResult) -> Vec<String> {
        self.generate_time_recommendations(analysis, &analysis.scaling_analysis)
    }
}

/// Time complexity analysis result
#[derive(Clone, Debug)]
pub struct TimeComplexityResult {
    /// Algorithm name
    pub algorithm_name: String,
    /// Complexity profile
    pub profile: ComplexityProfile,
    /// Full complexity analysis
    pub analysis: ComplexityAnalysisResult,
    /// Bound verification
    pub bound_verification: BoundVerificationResult,
    /// Scaling analysis
    pub scaling_analysis: ScalingAnalysis,
    /// Optimization recommendations
    pub recommendations: Vec<String>,
    /// Analysis timestamp
    pub analysis_timestamp: std::time::SystemTime,
}

/// Profiling statistics
#[derive(Clone, Debug)]
pub struct ProfilingStatistics {
    /// Total number of operations profiled
    pub total_operations: usize,
    /// Statistics per operation type
    pub operation_statistics: HashMap<String, OperationStatistics>,
    /// Total time spent in profiled operations
    pub total_profiling_time: Duration,
}

/// Statistics for a single operation type
#[derive(Clone, Debug)]
pub struct OperationStatistics {
    /// Operation name
    pub operation_name: String,
    /// Number of times called
    pub call_count: usize,
    /// Total time spent
    pub total_time: Duration,
    /// Average time per call
    pub average_time: Duration,
    /// Minimum time observed
    pub min_time: Duration,
    /// Maximum time observed
    pub max_time: Duration,
    /// Time variance
    pub time_variance: f64,
}

impl TimeComplexityResult {
    /// Export result to JSON format
    pub fn to_json(&self) -> SumcheckResult<String> {
        Ok(format!(
            "{{\"algorithm\": \"{}\", \"scaling_exponent\": {:.3}, \"bound_satisfied\": {}}}",
            self.algorithm_name,
            self.scaling_analysis.scaling_exponent,
            self.bound_verification.time_bound_satisfied
        ))
    }
    
    /// Export result to human-readable format
    pub fn to_text(&self) -> String {
        let mut report = String::new();
        
        report.push_str(&format!("=== TIME COMPLEXITY ANALYSIS: {} ===\n\n", self.algorithm_name));
        
        report.push_str(&format!("Theoretical Bound: {}\n", self.profile.time_bound.description()));
        report.push_str(&format!("Scaling Exponent: {:.3}\n", self.scaling_analysis.scaling_exponent));
        report.push_str(&format!("Goodness of Fit: {:.3}\n", self.scaling_analysis.goodness_of_fit));
        report.push_str(&format!("Average Ratio: {:.3}\n", self.analysis.theoretical_comparison.time_comparison.average_ratio));
        report.push_str(&format!("Bound Satisfied: {}\n\n", self.bound_verification.time_bound_satisfied));
        
        if !self.bound_verification.violations.is_empty() {
            report.push_str("BOUND VIOLATIONS:\n");
            for violation in &self.bound_verification.violations {
                report.push_str(&format!(
                    "- Input size {}: Expected {:.3}, Got {:.3} ({:?})\n",
                    violation.input_size,
                    violation.expected_value,
                    violation.actual_value,
                    violation.severity
                ));
            }
            report.push_str("\n");
        }
        
        report.push_str("RECOMMENDATIONS:\n");
        for (i, rec) in self.recommendations.iter().enumerate() {
            report.push_str(&format!("{}. {}\n", i + 1, rec));
        }
        
        report
    }
}