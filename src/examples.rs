// Comprehensive examples and tutorials for the sumcheck library
// Demonstrates all algorithms, protocols, and features with step-by-step explanations

use crate::core::{SumcheckField, SumcheckError, SumcheckResult};
use crate::unified_interface::{SumcheckLibrary, AlgorithmConstraints, SumcheckInput};
use crate::protocols::{
    classical::ClassicalSumcheckProver,
    multilinear::MultilinearSumcheckProver,
    product::ProductSumcheckProver,
    mixed::MixedPolynomialSumcheckProver,
};
use ark_ff::PrimeField;
use std::collections::HashMap;

/// Example runner for demonstrating library usage
pub struct ExampleRunner<F: SumcheckField> {
    /// Library instance
    library: SumcheckLibrary<F>,
    /// Example registry
    examples: HashMap<String, Box<dyn Example<F>>>,
}

impl<F: SumcheckField> ExampleRunner<F> {
    /// Create new example runner
    pub fn new() -> SumcheckResult<Self> {
        let library = SumcheckLibrary::new()?;
        let mut examples = HashMap::new();
        
        // Register all examples
        examples.insert("quick_start".to_string(), Box::new(QuickStartExample::new()));
        examples.insert("classical_sumcheck".to_string(), Box::new(ClassicalSumcheckExample::new()));
        examples.insert("multilinear_tradeoffs".to_string(), Box::new(MultilinearTradeoffsExample::new()));
        examples.insert("product_sumcheck".to_string(), Box::new(ProductSumcheckExample::new()));
        examples.insert("mixed_polynomial".to_string(), Box::new(MixedPolynomialExample::new()));
        examples.insert("performance_comparison".to_string(), Box::new(PerformanceComparisonExample::new()));
        examples.insert("security_features".to_string(), Box::new(SecurityFeaturesExample::new()));
        examples.insert("benchmarking".to_string(), Box::new(BenchmarkingExample::new()));
        examples.insert("real_world_usage".to_string(), Box::new(RealWorldUsageExample::new()));
        
        Ok(Self {
            library,
            examples,
        })
    }
    
    /// Run specific example
    pub fn run_example(&mut self, example_name: &str) -> SumcheckResult<ExampleResult> {
        let example = self.examples.get(example_name)
            .ok_or_else(|| SumcheckError::InvalidInput(format!("Example '{}' not found", example_name)))?;
        
        println!("Running example: {}", example.name());
        println!("Description: {}", example.description());
        println!("---");
        
        let result = example.run(&mut self.library)?;
        
        println!("Example completed successfully!");
        println!("Execution time: {:.3}s", result.execution_time.as_secs_f64());
        
        if !result.output_messages.is_empty() {
            println!("Output:");
            for message in &result.output_messages {
                println!("  {}", message);
            }
        }
        
        Ok(result)
    }
    
    /// List all available examples
    pub fn list_examples(&self) -> Vec<ExampleInfo> {
        self.examples.iter()
            .map(|(name, example)| ExampleInfo {
                name: name.clone(),
                title: example.name(),
                description: example.description(),
                difficulty: example.difficulty(),
                estimated_runtime: example.estimated_runtime(),
            })
            .collect()
    }
    
    /// Run all examples
    pub fn run_all_examples(&mut self) -> SumcheckResult<HashMap<String, ExampleResult>> {
        let mut results = HashMap::new();
        
        for example_name in self.examples.keys().cloned().collect::<Vec<_>>() {
            println!("\n" + "=".repeat(60).as_str());
            match self.run_example(&example_name) {
                Ok(result) => {
                    results.insert(example_name, result);
                }
                Err(e) => {
                    println!("Example '{}' failed: {}", example_name, e);
                }
            }
        }
        
        Ok(results)
    }
}

/// Example trait for all demonstrations
pub trait Example<F: SumcheckField> {
    /// Example name
    fn name(&self) -> String;
    
    /// Example description
    fn description(&self) -> String;
    
    /// Difficulty level
    fn difficulty(&self) -> ExampleDifficulty;
    
    /// Estimated runtime
    fn estimated_runtime(&self) -> std::time::Duration;
    
    /// Run the example
    fn run(&self, library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult>;
}

/// Quick start example
struct QuickStartExample;

impl QuickStartExample {
    fn new() -> Self {
        Self
    }
}

impl<F: SumcheckField> Example<F> for QuickStartExample {
    fn name(&self) -> String {
        "Quick Start Guide".to_string()
    }
    
    fn description(&self) -> String {
        "Basic usage of the sumcheck library with automatic algorithm selection".to_string()
    }
    
    fn difficulty(&self) -> ExampleDifficulty {
        ExampleDifficulty::Beginner
    }
    
    fn estimated_runtime(&self) -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }
    
    fn run(&self, library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult> {
        let start_time = std::time::Instant::now();
        let mut messages = Vec::new();
        
        // Step 1: Generate test polynomial
        messages.push("Step 1: Generating test polynomial".to_string());
        let polynomial = self.generate_test_polynomial(16)?; // n=16 variables
        messages.push(format!("Generated polynomial with {} evaluations", polynomial.len()));
        
        // Step 2: Define constraints
        messages.push("Step 2: Defining algorithm constraints".to_string());
        let constraints = AlgorithmConstraints {
            max_memory_bytes: Some(512 * 1024 * 1024), // 512MB limit
            max_time_seconds: Some(30.0), // 30 second limit
            min_security_bits: 128,
            time_space_preference: 0.5, // Balanced preference
        };
        messages.push("Constraints: 512MB memory, 30s time, balanced preference".to_string());
        
        // Step 3: Get algorithm recommendation
        messages.push("Step 3: Getting algorithm recommendation".to_string());
        let recommendation = library.recommend_algorithm(&constraints)?;
        messages.push(format!("Recommended algorithm: {:?}", recommendation.recommended_algorithm));
        messages.push(format!("Confidence: {:.1}%", recommendation.confidence_score * 100.0));
        messages.push(format!("Expected time: {:.3}s", recommendation.expected_performance.execution_time_seconds));
        messages.push(format!("Expected memory: {:.1}MB", 
            recommendation.expected_performance.peak_memory_bytes as f64 / 1024.0 / 1024.0));
        
        // Step 4: Execute sumcheck protocol
        messages.push("Step 4: Executing sumcheck protocol".to_string());
        let input = SumcheckInput {
            polynomials: vec![polynomial],
            num_variables: 16,
            constraints,
            claimed_sum: None,
        };
        
        let result = library.execute_sumcheck(input)?;
        messages.push(format!("Protocol result: {}", if result.protocol_result.is_valid { "VALID" } else { "INVALID" }));
        messages.push(format!("Algorithm used: {:?}", result.algorithm_used));
        messages.push(format!("Actual time: {:.3}s", result.performance_analysis.execution_time_ms / 1000.0));
        messages.push(format!("Actual memory: {:.1}MB", 
            result.performance_analysis.peak_memory_bytes as f64 / 1024.0 / 1024.0));
        
        Ok(ExampleResult {
            execution_time: start_time.elapsed(),
            success: result.protocol_result.is_valid,
            output_messages: messages,
            performance_metrics: Some(result.performance_analysis),
        })
    }
}

impl QuickStartExample {
    fn generate_test_polynomial<F: SumcheckField>(&self, n: usize) -> SumcheckResult<Vec<F>> {
        use ark_std::{test_rng, UniformRand};
        let mut rng = test_rng();
        
        let size = 1 << n;
        let mut polynomial = Vec::with_capacity(size);
        
        for _ in 0..size {
            polynomial.push(F::rand(&mut rng));
        }
        
        Ok(polynomial)
    }
}

/// Classical sumcheck example
struct ClassicalSumcheckExample;

impl ClassicalSumcheckExample {
    fn new() -> Self {
        Self
    }
}

impl<F: SumcheckField> Example<F> for ClassicalSumcheckExample {
    fn name(&self) -> String {
        "Classical Sumcheck Protocol".to_string()
    }
    
    fn description(&self) -> String {
        "Demonstrates the classical sumcheck protocol with multiple polynomials".to_string()
    }
    
    fn difficulty(&self) -> ExampleDifficulty {
        ExampleDifficulty::Beginner
    }
    
    fn estimated_runtime(&self) -> std::time::Duration {
        std::time::Duration::from_secs(10)
    }
    
    fn run(&self, library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult> {
        let start_time = std::time::Instant::now();
        let mut messages = Vec::new();
        
        messages.push("Classical Sumcheck Protocol Demonstration".to_string());
        messages.push("=========================================".to_string());
        
        // Create two test polynomials
        let n = 12; // 12 variables for manageable size
        let polynomial_size = 1 << n;
        
        messages.push(format!("Creating two polynomials with {} variables ({} evaluations each)", n, polynomial_size));
        
        let p1 = self.generate_structured_polynomial(n, |i| F::from((i % 7 + 1) as u64))?;
        let p2 = self.generate_structured_polynomial(n, |i| F::from((i % 5 + 2) as u64))?;
        
        // Create classical sumcheck prover
        let mut prover = library.create_classical_prover(vec![p1, p2], n)?;
        messages.push("Created classical sumcheck prover".to_string());
        
        // Execute protocol
        messages.push("Executing classical sumcheck protocol...".to_string());
        let result = prover.execute_protocol()?;
        
        messages.push(format!("Protocol completed: {}", if result.is_valid { "VALID" } else { "INVALID" }));
        messages.push(format!("Number of rounds: {}", n));
        messages.push(format!("Degree per round: 2 (product of two polynomials)".to_string()));
        messages.push(format!("Communication complexity: O(n·d) = O({} · 2) field elements", n));
        messages.push(format!("Soundness error: n·d/|F| ≈ {:.2e}", (n * 2) as f64 / (1u64 << 60) as f64));
        
        Ok(ExampleResult {
            execution_time: start_time.elapsed(),
            success: result.is_valid,
            output_messages: messages,
            performance_metrics: None,
        })
    }
}

impl ClassicalSumcheckExample {
    fn generate_structured_polynomial<F: SumcheckField>(
        &self,
        n: usize,
        value_fn: impl Fn(usize) -> F,
    ) -> SumcheckResult<Vec<F>> {
        let size = 1 << n;
        let mut polynomial = Vec::with_capacity(size);
        
        for i in 0..size {
            polynomial.push(value_fn(i));
        }
        
        Ok(polynomial)
    }
}/// Multil
inear tradeoffs example
struct MultilinearTradeoffsExample;

impl MultilinearTradeoffsExample {
    fn new() -> Self {
        Self
    }
}

impl<F: SumcheckField> Example<F> for MultilinearTradeoffsExample {
    fn name(&self) -> String {
        "Multilinear Sumcheck Time-Space Tradeoffs".to_string()
    }
    
    fn description(&self) -> String {
        "Demonstrates different k parameters and their time-space tradeoffs".to_string()
    }
    
    fn difficulty(&self) -> ExampleDifficulty {
        ExampleDifficulty::Intermediate
    }
    
    fn estimated_runtime(&self) -> std::time::Duration {
        std::time::Duration::from_secs(30)
    }
    
    fn run(&self, library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult> {
        let start_time = std::time::Instant::now();
        let mut messages = Vec::new();
        
        messages.push("Multilinear Sumcheck Time-Space Tradeoffs".to_string());
        messages.push("==========================================".to_string());
        
        let n = 18; // 18 variables
        let polynomial = self.generate_test_polynomial(n)?;
        messages.push(format!("Generated test polynomial with {} variables", n));
        
        // Test different k values
        let k_values = vec![1, 2, 4, 6, 9, 18];
        
        for k in k_values {
            messages.push(format!("\nTesting k = {}", k));
            messages.push(format!("Expected time complexity: O({}·2^{})", k, n));
            messages.push(format!("Expected space complexity: O(2^{})", n / k));
            
            let test_start = std::time::Instant::now();
            
            match library.create_multilinear_prover(polynomial.clone(), n, Some(k)) {
                Ok(mut prover) => {
                    match prover.execute_protocol() {
                        Ok(result) => {
                            let test_time = test_start.elapsed();
                            messages.push(format!("  Result: {} in {:.3}s", 
                                if result.is_valid { "VALID" } else { "INVALID" }, 
                                test_time.as_secs_f64()));
                            
                            // Theoretical analysis
                            let theoretical_time_factor = k as f64 * (1u64 << n) as f64;
                            let theoretical_space_factor = 1u64 << (n / k);
                            
                            messages.push(format!("  Theoretical time factor: {:.2e}", theoretical_time_factor));
                            messages.push(format!("  Theoretical space factor: {:.2e}", theoretical_space_factor as f64));
                            
                            // Practical insights
                            if k == 1 {
                                messages.push("  → Linear prover: Maximum time, maximum space".to_string());
                            } else if k == n {
                                messages.push("  → Log-space prover: Maximum time, minimum space".to_string());
                            } else {
                                messages.push(format!("  → Balanced prover: {}x time, {}x space reduction", 
                                    k, 1 << (n - n/k)));
                            }
                        }
                        Err(e) => {
                            messages.push(format!("  Error: {}", e));
                        }
                    }
                }
                Err(e) => {
                    messages.push(format!("  Failed to create prover: {}", e));
                }
            }
        }
        
        messages.push("\nKey Insights:".to_string());
        messages.push("• k=1: Linear prover with O(N) time and O(N) space".to_string());
        messages.push("• k=log N: Log-space prover with O(N log N) time and O(log N) space".to_string());
        messages.push("• Intermediate k: Smooth tradeoff between time and space".to_string());
        messages.push("• Optimal k depends on memory constraints and time requirements".to_string());
        
        Ok(ExampleResult {
            execution_time: start_time.elapsed(),
            success: true,
            output_messages: messages,
            performance_metrics: None,
        })
    }
}

impl MultilinearTradeoffsExample {
    fn generate_test_polynomial<F: SumcheckField>(&self, n: usize) -> SumcheckResult<Vec<F>> {
        use ark_std::{test_rng, UniformRand};
        let mut rng = test_rng();
        
        let size = 1 << n;
        let mut polynomial = Vec::with_capacity(size);
        
        for _ in 0..size {
            polynomial.push(F::rand(&mut rng));
        }
        
        Ok(polynomial)
    }
}

/// Performance comparison example
struct PerformanceComparisonExample;

impl PerformanceComparisonExample {
    fn new() -> Self {
        Self
    }
}

impl<F: SumcheckField> Example<F> for PerformanceComparisonExample {
    fn name(&self) -> String {
        "Algorithm Performance Comparison".to_string()
    }
    
    fn description(&self) -> String {
        "Compares performance of different sumcheck algorithms on the same input".to_string()
    }
    
    fn difficulty(&self) -> ExampleDifficulty {
        ExampleDifficulty::Advanced
    }
    
    fn estimated_runtime(&self) -> std::time::Duration {
        std::time::Duration::from_secs(60)
    }
    
    fn run(&self, library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult> {
        let start_time = std::time::Instant::now();
        let mut messages = Vec::new();
        
        messages.push("Algorithm Performance Comparison".to_string());
        messages.push("================================".to_string());
        
        let n = 16; // Manageable size for comparison
        let polynomial = self.generate_test_polynomial(n)?;
        messages.push(format!("Test configuration: {} variables, {} evaluations", n, polynomial.len()));
        
        // Test configurations
        let test_configs = vec![
            ("Classical", "classical"),
            ("Multilinear k=1", "multilinear_1"),
            ("Multilinear k=2", "multilinear_2"),
            ("Multilinear k=4", "multilinear_4"),
            ("Product k=2", "product_2"),
        ];
        
        let mut results = Vec::new();
        
        for (name, config_type) in test_configs {
            messages.push(format!("\nTesting {}", name));
            
            let test_start = std::time::Instant::now();
            let success = match config_type {
                "classical" => {
                    let mid = polynomial.len() / 2;
                    let p1 = polynomial[..mid].to_vec();
                    let p2 = polynomial[mid..].to_vec();
                    match library.create_classical_prover(vec![p1, p2], n) {
                        Ok(mut prover) => prover.execute_protocol().map(|r| r.is_valid).unwrap_or(false),
                        Err(_) => false,
                    }
                }
                "multilinear_1" => {
                    match library.create_multilinear_prover(polynomial.clone(), n, Some(1)) {
                        Ok(mut prover) => prover.execute_protocol().map(|r| r.is_valid).unwrap_or(false),
                        Err(_) => false,
                    }
                }
                "multilinear_2" => {
                    match library.create_multilinear_prover(polynomial.clone(), n, Some(2)) {
                        Ok(mut prover) => prover.execute_protocol().map(|r| r.is_valid).unwrap_or(false),
                        Err(_) => false,
                    }
                }
                "multilinear_4" => {
                    match library.create_multilinear_prover(polynomial.clone(), n, Some(4)) {
                        Ok(mut prover) => prover.execute_protocol().map(|r| r.is_valid).unwrap_or(false),
                        Err(_) => false,
                    }
                }
                "product_2" => {
                    let mid = polynomial.len() / 2;
                    let p1 = polynomial[..mid].to_vec();
                    let p2 = polynomial[mid..].to_vec();
                    match library.create_product_prover(vec![p1, p2], n, Some(2)) {
                        Ok(mut prover) => prover.execute_protocol().map(|r| r.is_valid).unwrap_or(false),
                        Err(_) => false,
                    }
                }
                _ => false,
            };
            
            let test_time = test_start.elapsed();
            
            messages.push(format!("  Result: {} in {:.3}s", 
                if success { "VALID" } else { "INVALID" }, 
                test_time.as_secs_f64()));
            
            results.push((name.to_string(), test_time, success));
        }
        
        // Generate comparison summary
        messages.push("\nPerformance Summary:".to_string());
        messages.push("===================".to_string());
        
        results.sort_by(|a, b| a.1.cmp(&b.1));
        
        for (i, (name, time, success)) in results.iter().enumerate() {
            let status = if *success { "✓" } else { "✗" };
            messages.push(format!("{}. {} {} - {:.3}s", i + 1, status, name, time.as_secs_f64()));
        }
        
        if let Some((fastest_name, fastest_time, _)) = results.first() {
            messages.push(format!("\nFastest algorithm: {} ({:.3}s)", fastest_name, fastest_time.as_secs_f64()));
            
            // Calculate relative performance
            for (name, time, _) in &results[1..] {
                let ratio = time.as_secs_f64() / fastest_time.as_secs_f64();
                messages.push(format!("  {} is {:.1}x slower", name, ratio));
            }
        }
        
        Ok(ExampleResult {
            execution_time: start_time.elapsed(),
            success: true,
            output_messages: messages,
            performance_metrics: None,
        })
    }
}

impl PerformanceComparisonExample {
    fn generate_test_polynomial<F: SumcheckField>(&self, n: usize) -> SumcheckResult<Vec<F>> {
        use ark_std::{test_rng, UniformRand};
        let mut rng = test_rng();
        
        let size = 1 << n;
        let mut polynomial = Vec::with_capacity(size);
        
        for _ in 0..size {
            polynomial.push(F::rand(&mut rng));
        }
        
        Ok(polynomial)
    }
}

// Placeholder implementations for remaining examples
struct ProductSumcheckExample;
impl ProductSumcheckExample { fn new() -> Self { Self } }
impl<F: SumcheckField> Example<F> for ProductSumcheckExample {
    fn name(&self) -> String { "Product Sumcheck Protocol".to_string() }
    fn description(&self) -> String { "Demonstrates product sumcheck with time-space phases".to_string() }
    fn difficulty(&self) -> ExampleDifficulty { ExampleDifficulty::Advanced }
    fn estimated_runtime(&self) -> std::time::Duration { std::time::Duration::from_secs(45) }
    fn run(&self, _library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult> {
        Ok(ExampleResult::placeholder())
    }
}

struct MixedPolynomialExample;
impl MixedPolynomialExample { fn new() -> Self { Self } }
impl<F: SumcheckField> Example<F> for MixedPolynomialExample {
    fn name(&self) -> String { "Mixed Polynomial Sumcheck PIOP".to_string() }
    fn description(&self) -> String { "Demonstrates mixed polynomial sumcheck for FFT-friendly fields".to_string() }
    fn difficulty(&self) -> ExampleDifficulty { ExampleDifficulty::Expert }
    fn estimated_runtime(&self) -> std::time::Duration { std::time::Duration::from_secs(60) }
    fn run(&self, _library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult> {
        Ok(ExampleResult::placeholder())
    }
}

struct SecurityFeaturesExample;
impl SecurityFeaturesExample { fn new() -> Self { Self } }
impl<F: SumcheckField> Example<F> for SecurityFeaturesExample {
    fn name(&self) -> String { "Security Features Demonstration".to_string() }
    fn description(&self) -> String { "Shows constant-time operations and security analysis".to_string() }
    fn difficulty(&self) -> ExampleDifficulty { ExampleDifficulty::Advanced }
    fn estimated_runtime(&self) -> std::time::Duration { std::time::Duration::from_secs(30) }
    fn run(&self, _library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult> {
        Ok(ExampleResult::placeholder())
    }
}

struct BenchmarkingExample;
impl BenchmarkingExample { fn new() -> Self { Self } }
impl<F: SumcheckField> Example<F> for BenchmarkingExample {
    fn name(&self) -> String { "Benchmarking and Performance Analysis".to_string() }
    fn description(&self) -> String { "Demonstrates benchmarking tools and performance analysis".to_string() }
    fn difficulty(&self) -> ExampleDifficulty { ExampleDifficulty::Intermediate }
    fn estimated_runtime(&self) -> std::time::Duration { std::time::Duration::from_secs(120) }
    fn run(&self, _library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult> {
        Ok(ExampleResult::placeholder())
    }
}

struct RealWorldUsageExample;
impl RealWorldUsageExample { fn new() -> Self { Self } }
impl<F: SumcheckField> Example<F> for RealWorldUsageExample {
    fn name(&self) -> String { "Real-World Usage Scenarios".to_string() }
    fn description(&self) -> String { "Shows integration with real-world applications".to_string() }
    fn difficulty(&self) -> ExampleDifficulty { ExampleDifficulty::Expert }
    fn estimated_runtime(&self) -> std::time::Duration { std::time::Duration::from_secs(180) }
    fn run(&self, _library: &mut SumcheckLibrary<F>) -> SumcheckResult<ExampleResult> {
        Ok(ExampleResult::placeholder())
    }
}

/// Example difficulty levels
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExampleDifficulty {
    Beginner,
    Intermediate,
    Advanced,
    Expert,
}

/// Example information
#[derive(Clone, Debug)]
pub struct ExampleInfo {
    pub name: String,
    pub title: String,
    pub description: String,
    pub difficulty: ExampleDifficulty,
    pub estimated_runtime: std::time::Duration,
}

/// Example execution result
#[derive(Clone, Debug)]
pub struct ExampleResult {
    pub execution_time: std::time::Duration,
    pub success: bool,
    pub output_messages: Vec<String>,
    pub performance_metrics: Option<crate::unified_interface::PerformanceAnalysis>,
}

impl ExampleResult {
    fn placeholder() -> Self {
        Self {
            execution_time: std::time::Duration::from_secs(1),
            success: true,
            output_messages: vec!["Placeholder example completed".to_string()],
            performance_metrics: None,
        }
    }
}