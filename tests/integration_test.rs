// Integration tests for sumcheck protocol implementation

use sumcheck_tradeoffs::core::{
    SumcheckField, MultilinearPolynomial, PolynomialAccess, AccessPattern,
    SumcheckError, SumcheckResult, LagrangeBasisPolynomial, StreamingLagrangeComputation
};
use sumcheck_tradeoffs::protocols::{
    SumcheckLanguage, ClassicalSumcheckProver, ClassicalSumcheckVerifier, SumcheckProtocol
};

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
        None // Simple implementation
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
fn test_basic_field_operations() {
    // Test binary representation
    let bits = TestField::to_binary_representation(5, 4);
    assert_eq!(bits, vec![false, true, false, true]);
    
    let recovered = TestField::from_binary_representation(&bits);
    assert_eq!(recovered, 5);
}

#[test]
fn test_multilinear_polynomial_creation() {
    let evaluations = vec![
        TestField::from(1u64),
        TestField::from(2u64),
        TestField::from(3u64),
        TestField::from(4u64),
    ];
    
    let poly = MultilinearPolynomial::new(evaluations, 2);
    assert!(poly.is_ok());
    
    let poly = poly.unwrap();
    assert_eq!(poly.num_variables(), 2);
}

#[test]
fn test_lagrange_basis_polynomial() {
    let mut lagrange = LagrangeBasisPolynomial::<TestField>::from_integer(1, 2).unwrap();
    
    // Test Lagrange property on hypercube
    for i in 0..4 {
        let point = TestField::to_binary_representation(i, 2);
        let value = lagrange.evaluate_hypercube(&point).unwrap();
        
        if i == 1 {
            assert_eq!(value, TestField::one());
        } else {
            assert_eq!(value, TestField::zero());
        }
    }
}

#[test]
fn test_streaming_lagrange_computation() {
    let point = vec![TestField::from(2u64), TestField::from(3u64)];
    let mut computation = StreamingLagrangeComputation::lag_init(point).unwrap();
    
    assert_eq!(computation.num_variables(), 2);
    assert_eq!(computation.total_evaluations(), 4);
    assert!(!computation.is_complete());
    
    // Collect all values
    let mut values = vec![computation.current_value()];
    while !computation.is_complete() {
        values.push(computation.lag_next().unwrap());
    }
    
    assert_eq!(values.len(), 4);
}

#[test]
fn test_sumcheck_language() {
    let language = SumcheckLanguage::<TestField>::new(2, 1);
    assert_eq!(language.num_variables(), 2);
    assert_eq!(language.num_polynomials(), 1);
    assert_eq!(language.hypercube_size(), 4);
}

#[test]
fn test_simple_sumcheck_protocol() {
    let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
    let language = SumcheckLanguage::<TestField>::new(2, 1);
    
    // Create polynomial: p(x1, x2) = x1 * x2
    let evaluations = vec![
        TestField::from(0u64), // p(0,0) = 0
        TestField::from(0u64), // p(0,1) = 0
        TestField::from(0u64), // p(1,0) = 0
        TestField::from(1u64), // p(1,1) = 1
    ];
    let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
    let claimed_sum = TestField::from(1u64); // Sum = 0 + 0 + 0 + 1 = 1
    
    // Create prover
    let poly_access = Box::new(SimplePolynomialAccess { poly: poly.clone() });
    let prover = ClassicalSumcheckProver::new(vec![poly_access], language.clone(), &mut rng).unwrap();
    
    // Create verifier
    let poly_oracle = Box::new(SimplePolynomialAccess { poly });
    let verifier = ClassicalSumcheckVerifier::new(vec![poly_oracle], language.clone(), claimed_sum, &mut rng).unwrap();
    
    // Execute protocol
    let mut protocol = SumcheckProtocol::new(language);
    let result = protocol.execute(prover, verifier, &mut rng);
    
    assert!(result.is_ok());
    let result = result.unwrap();
    assert!(result.success);
    assert_eq!(result.verified, Some(true));
}