// Basic sumcheck protocol example
// Demonstrates the classical sumcheck protocol implementation

use sumcheck_tradeoffs::core::{
    SumcheckField, MultilinearPolynomial, PolynomialAccess, AccessPattern,
    SumcheckResult, StreamingLagrangeComputation
};
use sumcheck_tradeoffs::protocols::{
    SumcheckLanguage, ClassicalSumcheckProver, ClassicalSumcheckVerifier, SumcheckProtocol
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
    println!("Basic Sumcheck Protocol Example");
    println!("===============================");
    
    // Initialize RNG
    let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
    
    // Example 1: Simple polynomial sumcheck
    println!("\n1. Simple Polynomial Sumcheck");
    println!("   Polynomial: p(x1, x2) = x1 * x2");
    
    // Create polynomial p(x1, x2) = x1 * x2
    let evaluations = vec![
        TestField::from(0u64), // p(0,0) = 0 * 0 = 0
        TestField::from(0u64), // p(0,1) = 0 * 1 = 0
        TestField::from(0u64), // p(1,0) = 1 * 0 = 0
        TestField::from(1u64), // p(1,1) = 1 * 1 = 1
    ];
    
    let poly = MultilinearPolynomial::new(evaluations, 2)?;
    let claimed_sum = TestField::from(1u64); // Sum over hypercube = 0 + 0 + 0 + 1 = 1
    
    println!("   Claimed sum: {}", claimed_sum);
    
    // Set up protocol
    let language = SumcheckLanguage::<TestField>::new(2, 1); // 2 variables, 1 polynomial
    
    // Create prover and verifier
    let poly_access = Box::new(SimplePolynomialAccess { poly: poly.clone() });
    let prover = ClassicalSumcheckProver::new(vec![poly_access], language.clone(), &mut rng)?;
    
    let poly_oracle = Box::new(SimplePolynomialAccess { poly });
    let verifier = ClassicalSumcheckVerifier::new(vec![poly_oracle], language.clone(), claimed_sum, &mut rng)?;
    
    // Execute protocol
    let mut protocol = SumcheckProtocol::new(language);
    let result = protocol.execute(prover, verifier, &mut rng)?;
    
    println!("   Protocol result: {}", if result.success { "SUCCESS" } else { "FAILED" });
    println!("   Verification: {}", if result.verified == Some(true) { "PASSED" } else { "FAILED" });
    println!("   Soundness error bound: {:.2e}", result.soundness_error_bound);
    
    // Example 2: Lagrange basis computation
    println!("\n2. Lagrange Basis Streaming Computation");
    println!("   Computing Lagrange basis for 3 variables");
    
    let evaluation_point = vec![
        TestField::from(2u64),
        TestField::from(3u64),
        TestField::from(5u64),
    ];
    
    let mut lagrange_computation = StreamingLagrangeComputation::lag_init(evaluation_point)?;
    
    println!("   Number of variables: {}", lagrange_computation.num_variables());
    println!("   Total evaluations: {}", lagrange_computation.total_evaluations());
    
    // Compute first few Lagrange values
    println!("   First 4 Lagrange values:");
    println!("     χ_000(r) = {}", lagrange_computation.current_value());
    
    for i in 1..4 {
        if !lagrange_computation.is_complete() {
            let value = lagrange_computation.lag_next()?;
            let binary = TestField::to_binary_representation(i, 3);
            println!("     χ_{:?}(r) = {}", binary, value);
        }
    }
    
    let stats = lagrange_computation.statistics();
    println!("   Computation statistics:");
    println!("     Field operations: {}", stats.field_operations);
    println!("     Multiplications: {}", stats.multiplications);
    println!("     Average ops per evaluation: {:.2}", stats.avg_field_ops_per_call());
    
    // Example 3: Product sumcheck (2 polynomials)
    println!("\n3. Product Sumcheck Protocol");
    println!("   Polynomials: p1(x1, x2) = x1, p2(x1, x2) = x2");
    
    // Create p1(x1, x2) = x1
    let p1_evaluations = vec![
        TestField::from(0u64), // p1(0,0) = 0
        TestField::from(0u64), // p1(0,1) = 0
        TestField::from(1u64), // p1(1,0) = 1
        TestField::from(1u64), // p1(1,1) = 1
    ];
    
    // Create p2(x1, x2) = x2
    let p2_evaluations = vec![
        TestField::from(0u64), // p2(0,0) = 0
        TestField::from(1u64), // p2(0,1) = 1
        TestField::from(0u64), // p2(1,0) = 0
        TestField::from(1u64), // p2(1,1) = 1
    ];
    
    let p1 = MultilinearPolynomial::new(p1_evaluations, 2)?;
    let p2 = MultilinearPolynomial::new(p2_evaluations, 2)?;
    
    // Product sum: p1(0,0)*p2(0,0) + p1(0,1)*p2(0,1) + p1(1,0)*p2(1,0) + p1(1,1)*p2(1,1)
    //            = 0*0 + 0*1 + 1*0 + 1*1 = 1
    let product_claimed_sum = TestField::from(1u64);
    
    println!("   Claimed product sum: {}", product_claimed_sum);
    
    // Set up product protocol
    let product_language = SumcheckLanguage::<TestField>::new(2, 2); // 2 variables, 2 polynomials
    
    let p1_access = Box::new(SimplePolynomialAccess { poly: p1.clone() });
    let p2_access = Box::new(SimplePolynomialAccess { poly: p2.clone() });
    let product_prover = ClassicalSumcheckProver::new(
        vec![p1_access, p2_access], 
        product_language.clone(), 
        &mut rng
    )?;
    
    let p1_oracle = Box::new(SimplePolynomialAccess { poly: p1 });
    let p2_oracle = Box::new(SimplePolynomialAccess { poly: p2 });
    let product_verifier = ClassicalSumcheckVerifier::new(
        vec![p1_oracle, p2_oracle], 
        product_language.clone(), 
        product_claimed_sum, 
        &mut rng
    )?;
    
    // Execute product protocol
    let mut product_protocol = SumcheckProtocol::new(product_language);
    let product_result = product_protocol.execute(product_prover, product_verifier, &mut rng)?;
    
    println!("   Protocol result: {}", if product_result.success { "SUCCESS" } else { "FAILED" });
    println!("   Verification: {}", if product_result.verified == Some(true) { "PASSED" } else { "FAILED" });
    println!("   Soundness error bound: {:.2e}", product_result.soundness_error_bound);
    
    // Performance comparison
    println!("\n4. Performance Comparison");
    println!("   Simple sumcheck:");
    println!("     Total time: {:.2} ms", result.performance.total_time_ns as f64 / 1_000_000.0);
    println!("     Field operations: {}", result.performance.total_field_operations);
    
    println!("   Product sumcheck:");
    println!("     Total time: {:.2} ms", product_result.performance.total_time_ns as f64 / 1_000_000.0);
    println!("     Field operations: {}", product_result.performance.total_field_operations);
    
    println!("\nExample completed successfully!");
    
    Ok(())
}