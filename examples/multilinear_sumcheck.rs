// Multilinear sumcheck protocol example
// Demonstrates the MultilinearSC_k algorithm implementation

use sumcheck_tradeoffs::core::{
    SumcheckField, MultilinearPolynomial, PolynomialAccess, AccessPattern,
    SumcheckResult
};
use sumcheck_tradeoffs::protocols::{
    MultilinearSumcheckProver, MultilinearConfig, MultilinearResult
};

use ark_test_curves::bls12_381::Fr as TestField;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

// Simple polynomial access wrapper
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("MultilinearSC_k Algorithm Demonstration");
    println!("======================================");
    
    // Initialize RNG
    let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
    
    // Example 1: Linear Prover (k=1)
    println!("\n1. Linear Prover (k=1) - O(N) time, O(N) space");
    demonstrate_linear_prover(&mut rng)?;
    
    // Example 2: Balanced Tradeoff (k=2)
    println!("\n2. Balanced Tradeoff (k=2) - O(2N) time, O(√N) space");
    demonstrate_balanced_tradeoff(&mut rng)?;
    
    // Example 3: Log-Space Prover (k=log N)
    println!("\n3. Log-Space Prover (k=log N) - O(N log N) time, O(log N) space");
    demonstrate_log_space_prover(&mut rng)?;
    
    // Example 4: Complexity Analysis
    println!("\n4. Complexity Analysis and Verification");
    demonstrate_complexity_analysis(&mut rng)?;
    
    // Example 5: Performance Comparison
    println!("\n5. Performance Comparison Across Different k Values");
    demonstrate_performance_comparison(&mut rng)?;
    
    println!("\nMultilinear sumcheck demonstration completed successfully!");
    
    Ok(())
}

fn demonstrate_linear_prover(rng: &mut ChaCha20Rng) -> Result<(), Box<dyn std::error::Error>> {
    let num_vars = 4; // 4 variables, N = 2^4 = 16
    
    // Create polynomial: f(x1,x2,x3,x4) = x1 + x2 + x3 + x4
    let mut evaluations = Vec::new();
    for i in 0..(1 << num_vars) {
        let bits = TestField::to_binary_representation(i, num_vars);
        let value = bits.iter().filter(|&&b| b).count() as u64;
        evaluations.push(TestField::from(value));
    }
    
    let poly = MultilinearPolynomial::new(evaluations, num_vars)?;
    let poly_access = Box::new(SimplePolynomialAccess { poly });
    
    // Create linear prover configuration (k=1)
    let config = MultilinearConfig::linear_prover(num_vars)?;
    println!("   Configuration: k={}, n={}, stages={}", config.k, config.num_vars, config.num_stages);
    println!("   Expected time bound: O({})", config.expected_time_bound());
    println!("   Expected space bound: O({})", config.expected_space_bound());
    
    // Create and execute prover
    let mut prover = MultilinearSumcheckProver::new(poly_access, config, rng)?;
    
    // Simulate challenges (in real protocol, these come from verifier)
    let challenges = vec![
        TestField::from(2u64),
        TestField::from(3u64),
        TestField::from(5u64),
        TestField::from(7u64),
    ];
    
    for (round, challenge) in challenges.iter().enumerate() {
        if round > 0 {
            prover.process_challenge(*challenge)?;
        }
    }
    
    let result = prover.execute_algorithm()?;
    
    println!("   Execution results:");
    println!("     Round polynomials computed: {}", result.round_polynomials.len());
    println!("     Pass count: {} (expected: {})", result.pass_count, 1);
    println!("     Peak memory usage: {} bytes", result.memory_usage.peak_usage);
    println!("     Total field operations: {}", result.performance.overall_performance.total_field_operations);
    println!("     Time complexity compliant: {}", result.complexity_verification.time_verification_passed);
    println!("     Space complexity compliant: {}", result.complexity_verification.space_verification_passed);
    
    Ok(())
}

fn demonstrate_balanced_tradeoff(rng: &mut ChaCha20Rng) -> Result<(), Box<dyn std::error::Error>> {
    let num_vars = 6; // 6 variables, N = 2^6 = 64
    let k = 2;
    
    // Create polynomial: f(x1,...,x6) = x1*x2 + x3*x4 + x5*x6
    let mut evaluations = Vec::new();
    for i in 0..(1 << num_vars) {
        let bits = TestField::to_binary_representation(i, num_vars);
        let x1 = if bits[0] { TestField::one() } else { TestField::zero() };
        let x2 = if bits[1] { TestField::one() } else { TestField::zero() };
        let x3 = if bits[2] { TestField::one() } else { TestField::zero() };
        let x4 = if bits[3] { TestField::one() } else { TestField::zero() };
        let x5 = if bits[4] { TestField::one() } else { TestField::zero() };
        let x6 = if bits[5] { TestField::one() } else { TestField::zero() };
        
        let value = x1 * x2 + x3 * x4 + x5 * x6;
        evaluations.push(value);
    }
    
    let poly = MultilinearPolynomial::new(evaluations, num_vars)?;
    let poly_access = Box::new(SimplePolynomialAccess { poly });
    
    // Create balanced configuration (k=2)
    let config = MultilinearConfig::new(k, num_vars)?;
    println!("   Configuration: k={}, n={}, stages={}", config.k, config.num_vars, config.num_stages);
    println!("   Stage length: {}", config.stage_length);
    println!("   Expected time bound: O({})", config.expected_time_bound());
    println!("   Expected space bound: O({})", config.expected_space_bound());
    
    // Create and execute prover
    let mut prover = MultilinearSumcheckProver::new(poly_access, config, rng)?;
    
    // Simulate challenges
    let challenges = vec![
        TestField::from(11u64),
        TestField::from(13u64),
        TestField::from(17u64),
        TestField::from(19u64),
        TestField::from(23u64),
        TestField::from(29u64),
    ];
    
    for (round, challenge) in challenges.iter().enumerate() {
        if round > 0 {
            prover.process_challenge(*challenge)?;
        }
    }
    
    let result = prover.execute_algorithm()?;
    
    println!("   Execution results:");
    println!("     Round polynomials computed: {}", result.round_polynomials.len());
    println!("     Pass count: {} (expected: {})", result.pass_count, k);
    println!("     Peak memory usage: {} bytes", result.memory_usage.peak_usage);
    println!("     Total field operations: {}", result.performance.overall_performance.total_field_operations);
    println!("     Stage transitions: {}", result.stage_transitions.len());
    
    // Show stage performance breakdown
    println!("   Stage performance:");
    for (i, stage_perf) in result.performance.stage_performance.iter().enumerate() {
        println!("     Stage {}: precomp={}ns, memory={}bytes", 
                 stage_perf.stage, 
                 stage_perf.precomputation_time_ns,
                 stage_perf.memory_usage_bytes);
    }
    
    Ok(())
}

fn demonstrate_log_space_prover(rng: &mut ChaCha20Rng) -> Result<(), Box<dyn std::error::Error>> {
    let num_vars = 4; // 4 variables, k = 4 (log-space)
    
    // Create polynomial: f(x1,x2,x3,x4) = x1*x2*x3*x4 (AND function)
    let mut evaluations = Vec::new();
    for i in 0..(1 << num_vars) {
        let bits = TestField::to_binary_representation(i, num_vars);
        let value = if bits.iter().all(|&b| b) {
            TestField::one()
        } else {
            TestField::zero()
        };
        evaluations.push(value);
    }
    
    let poly = MultilinearPolynomial::new(evaluations, num_vars)?;
    let poly_access = Box::new(SimplePolynomialAccess { poly });
    
    // Create log-space configuration (k = n)
    let config = MultilinearConfig::log_space_prover(num_vars)?;
    println!("   Configuration: k={}, n={}, stages={}", config.k, config.num_vars, config.num_stages);
    println!("   Expected time bound: O({})", config.expected_time_bound());
    println!("   Expected space bound: O({})", config.expected_space_bound());
    
    // Create and execute prover
    let mut prover = MultilinearSumcheckProver::new(poly_access, config, rng)?;
    
    // Simulate challenges
    let challenges = vec![
        TestField::from(31u64),
        TestField::from(37u64),
        TestField::from(41u64),
        TestField::from(43u64),
    ];
    
    for (round, challenge) in challenges.iter().enumerate() {
        if round > 0 {
            prover.process_challenge(*challenge)?;
        }
    }
    
    let result = prover.execute_algorithm()?;
    
    println!("   Execution results:");
    println!("     Round polynomials computed: {}", result.round_polynomials.len());
    println!("     Pass count: {} (expected: {})", result.pass_count, num_vars);
    println!("     Peak memory usage: {} bytes (should be O(log N))", result.memory_usage.peak_usage);
    println!("     Total field operations: {}", result.performance.overall_performance.total_field_operations);
    println!("     Memory efficiency: {:.2}", result.performance.overall_performance.space_efficiency);
    
    Ok(())
}

fn demonstrate_complexity_analysis(rng: &mut ChaCha20Rng) -> Result<(), Box<dyn std::error::Error>> {
    println!("   Analyzing complexity bounds for different k values...");
    
    let num_vars = 5;
    let k_values = vec![1, 2, 3, 5]; // Different k values to test
    
    // Create a test polynomial
    let evaluations: Vec<TestField> = (0..(1 << num_vars))
        .map(|i| TestField::from((i * i) as u64))
        .collect();
    
    for k in k_values {
        println!("\n   k = {}:", k);
        
        let poly = MultilinearPolynomial::new(evaluations.clone(), num_vars)?;
        let poly_access = Box::new(SimplePolynomialAccess { poly });
        
        let config = MultilinearConfig::new(k, num_vars)?;
        let mut prover = MultilinearSumcheckProver::new(poly_access, config.clone(), rng)?;
        
        // Simulate execution
        let challenges: Vec<TestField> = (0..num_vars)
            .map(|i| TestField::from((i * 7 + 3) as u64))
            .collect();
        
        for (round, challenge) in challenges.iter().enumerate() {
            if round > 0 {
                prover.process_challenge(*challenge)?;
            }
        }
        
        let result = prover.execute_algorithm()?;
        
        // Analyze complexity
        let expected_time = config.expected_time_bound();
        let actual_ops = result.performance.overall_performance.total_field_operations as usize;
        let time_ratio = actual_ops as f64 / expected_time as f64;
        
        let expected_space = config.expected_space_bound();
        let actual_space = result.memory_usage.peak_usage / std::mem::size_of::<TestField>();
        let space_ratio = actual_space as f64 / expected_space as f64;
        
        println!("     Time complexity:");
        println!("       Expected: O({}) operations", expected_time);
        println!("       Actual: {} operations", actual_ops);
        println!("       Ratio: {:.2}x", time_ratio);
        println!("       Compliant: {}", time_ratio <= 2.0);
        
        println!("     Space complexity:");
        println!("       Expected: O({}) field elements", expected_space);
        println!("       Actual: {} field elements", actual_space);
        println!("       Ratio: {:.2}x", space_ratio);
        println!("       Compliant: {}", space_ratio <= 2.0);
        
        println!("     Pass count: {} (expected: {})", result.pass_count, k);
        println!("     Verification passed: {}", result.complexity_verification.overall_verification_passed);
    }
    
    Ok(())
}

fn demonstrate_performance_comparison(rng: &mut ChaCha20Rng) -> Result<(), Box<dyn std::error::Error>> {
    println!("   Comparing performance across different k values...");
    
    let num_vars = 4;
    let k_values = vec![1, 2, 4];
    
    // Create test polynomial
    let evaluations: Vec<TestField> = (0..(1 << num_vars))
        .map(|i| TestField::from(i as u64))
        .collect();
    
    println!("\n   Performance Comparison (n = {}):", num_vars);
    println!("   k  | Time (ops) | Space (bytes) | Passes | Stages");
    println!("   ---|------------|---------------|--------|--------");
    
    for k in k_values {
        let poly = MultilinearPolynomial::new(evaluations.clone(), num_vars)?;
        let poly_access = Box::new(SimplePolynomialAccess { poly });
        
        let config = MultilinearConfig::new(k, num_vars)?;
        let mut prover = MultilinearSumcheckProver::new(poly_access, config.clone(), rng)?;
        
        // Execute algorithm
        let challenges: Vec<TestField> = (0..num_vars)
            .map(|i| TestField::from((i * 11 + 7) as u64))
            .collect();
        
        for (round, challenge) in challenges.iter().enumerate() {
            if round > 0 {
                prover.process_challenge(*challenge)?;
            }
        }
        
        let result = prover.execute_algorithm()?;
        
        println!("   {:2} | {:10} | {:13} | {:6} | {:6}",
                 k,
                 result.performance.overall_performance.total_field_operations,
                 result.memory_usage.peak_usage,
                 result.pass_count,
                 config.num_stages);
    }
    
    println!("\n   Analysis:");
    println!("   - k=1 (Linear): Highest memory, lowest time, single pass");
    println!("   - k=2 (Balanced): Moderate memory and time, 2 passes");
    println!("   - k=4 (Log-space): Lowest memory, highest time, 4 passes");
    println!("   - Trade-off: As k increases, space decreases but time and passes increase");
    
    Ok(())
}