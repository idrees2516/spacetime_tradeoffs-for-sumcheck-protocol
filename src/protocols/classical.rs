// Classical sumcheck protocol implementation
// Implements Definition 2.2 and Lemma 2.3 from the paper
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
    MultilinearPolynomial, PolynomialAccess, AccessPattern
};

/// Sumcheck language SC(F,n,d) for d-product-sumcheck
/// Implements Definition 2.2 from the paper
/// 
/// Language membership: tuples (p1(X),...,pd(X),σ) where
/// σ = ∑_(x∈{0,1}^n) ∏^d_(j=1) pj(x)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SumcheckLanguage<F: SumcheckField> {
    /// Number of variables n
    pub num_vars: usize,
    
    /// Number of polynomials d
    pub num_polynomials: usize,
    
    /// Field F
    _phantom: std::marker::PhantomData<F>,
}

impl<F: SumcheckField> SumcheckLanguage<F> {
    /// Create new sumcheck language SC(F,n,d)
    pub fn new(num_vars: usize, num_polynomials: usize) -> Self {
        Self {
            num_vars,
            num_polynomials,
            _phantom: std::marker::PhantomData,
        }
    }
    
    /// Verify language membership for (p1,...,pd,σ)
    /// Checks if σ = ∑_(x∈{0,1}^n) ∏^d_(j=1) pj(x)
    pub fn verify_membership(
        &self,
        polynomials: &[MultilinearPolynomial<F>],
        claimed_sum: F,
    ) -> SumcheckResult<bool> {
        if polynomials.len() != self.num_polynomials {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Expected {} polynomials, got {}",
                    self.num_polynomials,
                    polynomials.len()
                ),
            });
        }
        
        for poly in polynomials {
            if poly.num_variables() != self.num_vars {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!(
                        "Expected {} variables, got {}",
                        self.num_vars,
                        poly.num_variables()
                    ),
                });
            }
        }
        
        let computed_sum = self.compute_sum(polynomials)?;
        Ok(computed_sum == claimed_sum)
    }
    
    /// Compute the actual sum ∑_(x∈{0,1}^n) ∏^d_(j=1) pj(x)
    pub fn compute_sum(&self, polynomials: &[MultilinearPolynomial<F>]) -> SumcheckResult<F> {
        let mut total_sum = F::zero();
        let hypercube_size = 1 << self.num_vars;
        
        for i in 0..hypercube_size {
            let point = F::to_binary_representation(i, self.num_vars);
            
            let mut product = F::one();
            for poly in polynomials {
                let value = poly.evaluate_hypercube(&point)?;
                product *= value;
            }
            
            total_sum += product;
        }
        
        Ok(total_sum)
    }
    
    /// Get number of variables
    pub fn num_variables(&self) -> usize {
        self.num_vars
    }
    
    /// Get number of polynomials
    pub fn num_polynomials(&self) -> usize {
        self.num_polynomials
    }
    
    /// Get hypercube size N = 2^n
    pub fn hypercube_size(&self) -> usize {
        1 << self.num_vars
    }
}

/// Classical sumcheck prover with random/streaming access to polynomials
/// Implements the prover side of Definition 2.2
#[derive(Clone, Debug)]
pub struct ClassicalSumcheckProver<F: SumcheckField> {
    /// Input polynomials p1, ..., pd with access patterns
    polynomials: Vec<Box<dyn PolynomialAccess<F>>>,
    
    /// Protocol parameters
    language: SumcheckLanguage<F>,
    
    /// Current round challenges r1, ..., ri-1
    challenges: Vec<F>,
    
    /// Current round number (1-indexed)
    current_round: usize,
    
    /// Protocol state and statistics
    state: ProverState<F>,
    
    /// Security context for randomness
    rng: ChaCha20Rng,
}

/// Prover state for multi-round execution
#[derive(Clone, Debug)]
struct ProverState<F: SumcheckField> {
    /// Round polynomial computations
    round_polynomials: Vec<UnivariatePolynomial<F>>,
    
    /// Performance statistics
    stats: ProverStatistics,
    
    /// Current partial sums
    partial_sums: Vec<F>,
    
    /// Access pattern usage
    access_patterns_used: Vec<AccessPattern>,
}

/// Univariate polynomial for round messages
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnivariatePolynomial<F: SumcheckField> {
    /// Coefficients in ascending degree order
    coefficients: Vec<F>,
    
    /// Degree of the polynomial
    degree: usize,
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
}

/// Prover performance statistics
#[derive(Clone, Debug, Default)]
struct ProverStatistics {
    /// Field operations count
    field_operations: u64,
    
    /// Polynomial evaluations
    polynomial_evaluations: u64,
    
    /// Round computation time (nanoseconds)
    round_computation_time_ns: u64,
    
    /// Memory usage tracking
    memory_usage_bytes: usize,
    
    /// Access pattern statistics
    streaming_accesses: u64,
    random_accesses: u64,
    oracle_accesses: u64,
}

impl<F: SumcheckField> ClassicalSumcheckProver<F> {
    /// Create new classical sumcheck prover
    pub fn new<R: CryptoRng + RngCore>(
        polynomials: Vec<Box<dyn PolynomialAccess<F>>>,
        language: SumcheckLanguage<F>,
        rng: &mut R,
    ) -> SumcheckResult<Self> {
        // Validate polynomials match language parameters
        if polynomials.len() != language.num_polynomials() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Expected {} polynomials, got {}",
                    language.num_polynomials(),
                    polynomials.len()
                ),
            });
        }
        
        for poly in &polynomials {
            if poly.num_variables() != language.num_variables() {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!(
                        "Expected {} variables, got {}",
                        language.num_variables(),
                        poly.num_variables()
                    ),
                });
            }
        }
        
        // Initialize secure RNG
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let prover_rng = ChaCha20Rng::from_seed(seed);
        
        Ok(Self {
            polynomials,
            language,
            challenges: Vec::new(),
            current_round: 1,
            state: ProverState {
                round_polynomials: Vec::new(),
                stats: ProverStatistics::default(),
                partial_sums: Vec::new(),
                access_patterns_used: Vec::new(),
            },
            rng: prover_rng,
        })
    }
    
    /// Compute round polynomial ti(X) for round i
    /// Implements ti(X) := ∑_(b∈{0,1}^(n-i)) ∏^d_(j=1) pj(r1,...,ri-1,X,b)
    pub fn compute_round_polynomial(&mut self) -> SumcheckResult<UnivariatePolynomial<F>> {
        let start_time = Instant::now();
        
        if self.current_round > self.language.num_variables() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Round {} exceeds number of variables {}",
                    self.current_round,
                    self.language.num_variables()
                ),
            });
        }
        
        let remaining_vars = self.language.num_variables() - self.current_round + 1;
        let remaining_hypercube_size = 1 << (remaining_vars - 1); // Exclude current variable
        
        // We need to compute ti(0), ti(1), and potentially ti(z) for arbitrary z
        // For degree d polynomials, we need d+1 evaluation points
        let degree = self.language.num_polynomials();
        let mut evaluation_points = Vec::new();
        let mut evaluations = Vec::new();
        
        // Always evaluate at 0 and 1
        evaluation_points.push(F::zero());
        evaluation_points.push(F::one());
        
        // Add additional points for interpolation if degree > 1
        for i in 2..=degree {
            evaluation_points.push(F::from(i as u64));
        }
        
        // Compute ti(x) for each evaluation point
        for &x in &evaluation_points {
            let mut sum = F::zero();
            
            // Sum over all b ∈ {0,1}^(n-i)
            for b_int in 0..remaining_hypercube_size {
                let b = F::to_binary_representation(b_int, remaining_vars - 1);
                
                // Construct full point: (r1, ..., ri-1, x, b)
                let mut full_point = self.challenges.clone();
                full_point.push(x);
                full_point.extend(b.iter().map(|&bit| if bit { F::one() } else { F::zero() }));
                
                // Compute product ∏^d_(j=1) pj(full_point)
                let mut product = F::one();
                for (j, poly) in self.polynomials.iter_mut().enumerate() {
                    let value = poly.oracle_access(&full_point)?;
                    product *= value;
                    
                    // Update statistics
                    self.state.stats.polynomial_evaluations += 1;
                    self.state.stats.oracle_accesses += 1;
                }
                
                sum += product;
                self.state.stats.field_operations += self.language.num_polynomials() as u64 + 1;
            }
            
            evaluations.push(sum);
        }
        
        // Interpolate to get polynomial coefficients
        let round_poly = self.interpolate_univariate(&evaluation_points, &evaluations)?;
        
        // Update statistics
        let duration = start_time.elapsed();
        self.state.stats.round_computation_time_ns += duration.as_nanos() as u64;
        
        // Store round polynomial
        self.state.round_polynomials.push(round_poly.clone());
        
        Ok(round_poly)
    }
    
    /// Interpolate univariate polynomial from evaluation points
    fn interpolate_univariate(
        &self,
        points: &[F],
        values: &[F],
    ) -> SumcheckResult<UnivariatePolynomial<F>> {
        if points.len() != values.len() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Points and values must have same length".to_string(),
            });
        }
        
        if points.is_empty() {
            return Ok(UnivariatePolynomial::new(vec![]));
        }
        
        // Use Lagrange interpolation
        let n = points.len();
        let mut coefficients = vec![F::zero(); n];
        
        for i in 0..n {
            // Compute Lagrange basis polynomial Li(x)
            let mut li_coeffs = vec![F::zero(); n];
            li_coeffs[0] = F::one();
            
            for j in 0..n {
                if i != j {
                    // Multiply by (x - points[j]) / (points[i] - points[j])
                    let denominator = points[i] - points[j];
                    if denominator.is_zero() {
                        return Err(SumcheckError::InvalidConfiguration {
                            message: "Duplicate interpolation points".to_string(),
                        });
                    }
                    
                    let inv_denom = denominator.inverse().ok_or_else(|| {
                        SumcheckError::InvalidConfiguration {
                            message: "Cannot invert denominator in interpolation".to_string(),
                        }
                    })?;
                    
                    // Multiply polynomial by (x - points[j])
                    let mut new_coeffs = vec![F::zero(); n];
                    for k in 1..n {
                        new_coeffs[k] += li_coeffs[k - 1];
                    }
                    for k in 0..n - 1 {
                        new_coeffs[k] -= li_coeffs[k] * points[j];
                    }
                    
                    // Divide by (points[i] - points[j])
                    for k in 0..n {
                        new_coeffs[k] *= inv_denom;
                    }
                    
                    li_coeffs = new_coeffs;
                }
            }
            
            // Add values[i] * Li(x) to result
            for k in 0..n {
                coefficients[k] += values[i] * li_coeffs[k];
            }
        }
        
        // Remove leading zeros
        while coefficients.len() > 1 && coefficients.last() == Some(&F::zero()) {
            coefficients.pop();
        }
        
        Ok(UnivariatePolynomial::new(coefficients))
    }
    
    /// Process verifier challenge for current round
    pub fn process_challenge(&mut self, challenge: F) -> SumcheckResult<()> {
        if self.current_round > self.language.num_variables() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "No more rounds to process".to_string(),
            });
        }
        
        self.challenges.push(challenge);
        self.current_round += 1;
        
        Ok(())
    }
    
    /// Check if protocol is complete
    pub fn is_complete(&self) -> bool {
        self.current_round > self.language.num_variables()
    }
    
    /// Get current round number
    pub fn current_round(&self) -> usize {
        self.current_round
    }
    
    /// Get challenges received so far
    pub fn challenges(&self) -> &[F] {
        &self.challenges
    }
    
    /// Get round polynomials computed so far
    pub fn round_polynomials(&self) -> &[UnivariatePolynomial<F>] {
        &self.state.round_polynomials
    }
    
    /// Get prover statistics
    pub fn statistics(&self) -> &ProverStatistics {
        &self.state.stats
    }
    
    /// Reset prover state for new protocol execution
    pub fn reset(&mut self) {
        self.challenges.clear();
        self.current_round = 1;
        self.state.round_polynomials.clear();
        self.state.stats = ProverStatistics::default();
        self.state.partial_sums.clear();
        self.state.access_patterns_used.clear();
    }
    
    /// Compute final evaluation for verification
    /// Returns ∏^d_(j=1) pj(r1, ..., rn) where r1, ..., rn are all challenges
    pub fn compute_final_evaluation(&mut self) -> SumcheckResult<F> {
        if !self.is_complete() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Protocol not complete, cannot compute final evaluation".to_string(),
            });
        }
        
        let mut product = F::one();
        for poly in &mut self.polynomials {
            let value = poly.oracle_access(&self.challenges)?;
            product *= value;
        }
        
        Ok(product)
    }
}

/// Classical sumcheck verifier with oracle access to polynomials
/// Implements the verifier side of Definition 2.2
#[derive(Clone, Debug)]
pub struct ClassicalSumcheckVerifier<F: SumcheckField> {
    /// Oracle access to polynomials ⟦pj⟧
    polynomial_oracles: Vec<Box<dyn PolynomialAccess<F>>>,
    
    /// Protocol parameters
    language: SumcheckLanguage<F>,
    
    /// Current round sum σi
    current_sum: F,
    
    /// Random challenges generated
    challenges: Vec<F>,
    
    /// Current round number (1-indexed)
    current_round: usize,
    
    /// Verifier state and statistics
    state: VerifierState<F>,
    
    /// Cryptographically secure RNG
    rng: ChaCha20Rng,
}

/// Verifier state for multi-round execution
#[derive(Clone, Debug)]
struct VerifierState<F: SumcheckField> {
    /// Round polynomial messages received
    round_messages: Vec<UnivariatePolynomial<F>>,
    
    /// Verification checks performed
    verification_checks: Vec<VerificationCheck<F>>,
    
    /// Performance statistics
    stats: VerifierStatistics,
    
    /// Protocol transcript
    transcript: Vec<TranscriptEntry<F>>,
}

/// Individual verification check result
#[derive(Clone, Debug)]
struct VerificationCheck<F: SumcheckField> {
    /// Round number
    round: usize,
    
    /// Check type
    check_type: CheckType,
    
    /// Expected value
    expected: F,
    
    /// Actual value
    actual: F,
    
    /// Check passed
    passed: bool,
}

/// Type of verification check
#[derive(Clone, Debug)]
enum CheckType {
    /// ti(0) + ti(1) = σi check
    SumCheck,
    
    /// Final evaluation check
    FinalEvaluation,
    
    /// Degree bound check
    DegreeBound,
}

/// Transcript entry for protocol execution
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TranscriptEntry<F: SumcheckField> {
    /// Round number
    pub round: usize,
    
    /// Message type
    pub message_type: MessageType,
    
    /// Message content
    pub content: TranscriptContent<F>,
    
    /// Timestamp
    pub timestamp: u64,
}

/// Type of protocol message
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum MessageType {
    /// Prover sends round polynomial
    ProverMessage,
    
    /// Verifier sends challenge
    VerifierChallenge,
    
    /// Final verification result
    VerificationResult,
}

/// Content of transcript entry
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum TranscriptContent<F: SumcheckField> {
    /// Round polynomial from prover
    RoundPolynomial(UnivariatePolynomial<F>),
    
    /// Challenge from verifier
    Challenge(F),
    
    /// Verification result
    Result(bool),
    
    /// Error message
    Error(String),
}

/// Verifier performance statistics
#[derive(Clone, Debug, Default)]
struct VerifierStatistics {
    /// Oracle queries made
    oracle_queries: u64,
    
    /// Field operations performed
    field_operations: u64,
    
    /// Verification time (nanoseconds)
    verification_time_ns: u64,
    
    /// Number of checks performed
    checks_performed: u64,
    
    /// Number of failed checks
    failed_checks: u64,
}

impl<F: SumcheckField> ClassicalSumcheckVerifier<F> {
    /// Create new classical sumcheck verifier
    pub fn new<R: CryptoRng + RngCore>(
        polynomial_oracles: Vec<Box<dyn PolynomialAccess<F>>>,
        language: SumcheckLanguage<F>,
        claimed_sum: F,
        rng: &mut R,
    ) -> SumcheckResult<Self> {
        // Validate oracles match language parameters
        if polynomial_oracles.len() != language.num_polynomials() {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Expected {} polynomial oracles, got {}",
                    language.num_polynomials(),
                    polynomial_oracles.len()
                ),
            });
        }
        
        for oracle in &polynomial_oracles {
            if oracle.num_variables() != language.num_variables() {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!(
                        "Expected {} variables, got {}",
                        language.num_variables(),
                        oracle.num_variables()
                    ),
                });
            }
        }
        
        // Initialize secure RNG
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let verifier_rng = ChaCha20Rng::from_seed(seed);
        
        Ok(Self {
            polynomial_oracles,
            language,
            current_sum: claimed_sum,
            challenges: Vec::new(),
            current_round: 1,
            state: VerifierState {
                round_messages: Vec::new(),
                verification_checks: Vec::new(),
                stats: VerifierStatistics::default(),
                transcript: Vec::new(),
            },
            rng: verifier_rng,
        })
    }
    
    /// Verify round polynomial and generate challenge
    /// Checks ti(0) + ti(1) = σi and generates random challenge ri
    pub fn verify_round_and_challenge(
        &mut self,
        round_polynomial: UnivariatePolynomial<F>,
    ) -> SumcheckResult<F> {
        let start_time = Instant::now();
        
        if self.current_round > self.language.num_variables() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "No more rounds to verify".to_string(),
            });
        }
        
        // Check degree bound: degree should be at most d (number of polynomials)
        let expected_degree = self.language.num_polynomials();
        if round_polynomial.degree() > expected_degree {
            let check = VerificationCheck {
                round: self.current_round,
                check_type: CheckType::DegreeBound,
                expected: F::from(expected_degree as u64),
                actual: F::from(round_polynomial.degree() as u64),
                passed: false,
            };
            self.state.verification_checks.push(check);
            self.state.stats.failed_checks += 1;
            
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Round polynomial degree {} exceeds expected {}",
                    round_polynomial.degree(),
                    expected_degree
                ),
            });
        }
        
        // Verify ti(0) + ti(1) = σi
        let ti_0 = round_polynomial.evaluate(F::zero());
        let ti_1 = round_polynomial.evaluate(F::one());
        let sum_check = ti_0 + ti_1;
        
        let sum_check_passed = sum_check == self.current_sum;
        let check = VerificationCheck {
            round: self.current_round,
            check_type: CheckType::SumCheck,
            expected: self.current_sum,
            actual: sum_check,
            passed: sum_check_passed,
        };
        self.state.verification_checks.push(check);
        
        if !sum_check_passed {
            self.state.stats.failed_checks += 1;
            return Err(SumcheckError::InvalidConfiguration {
                message: format!(
                    "Sum check failed: ti(0) + ti(1) = {} ≠ {} = σi",
                    sum_check, self.current_sum
                ),
            });
        }
        
        // Generate random challenge ri
        let challenge = F::random_element(&mut self.rng);
        self.challenges.push(challenge);
        
        // Update current sum: σi+1 = ti(ri)
        self.current_sum = round_polynomial.evaluate(challenge);
        
        // Store round message and update state
        self.state.round_messages.push(round_polynomial.clone());
        
        // Add to transcript
        self.state.transcript.push(TranscriptEntry {
            round: self.current_round,
            message_type: MessageType::ProverMessage,
            content: TranscriptContent::RoundPolynomial(round_polynomial),
            timestamp: start_time.elapsed().as_nanos() as u64,
        });
        
        self.state.transcript.push(TranscriptEntry {
            round: self.current_round,
            message_type: MessageType::VerifierChallenge,
            content: TranscriptContent::Challenge(challenge),
            timestamp: start_time.elapsed().as_nanos() as u64,
        });
        
        // Update statistics
        self.state.stats.checks_performed += 1;
        self.state.stats.field_operations += 3; // ti(0), ti(1), ti(0) + ti(1)
        
        let duration = start_time.elapsed();
        self.state.stats.verification_time_ns += duration.as_nanos() as u64;
        
        self.current_round += 1;
        
        Ok(challenge)
    }
    
    /// Perform final verification
    /// Checks tn(rn) = ∏^d_(j=1) pj(r1, ..., rn)
    pub fn final_verification(&mut self) -> SumcheckResult<bool> {
        let start_time = Instant::now();
        
        if !self.is_complete() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Protocol not complete, cannot perform final verification".to_string(),
            });
        }
        
        // Compute ∏^d_(j=1) pj(r1, ..., rn)
        let mut product = F::one();
        for oracle in &mut self.polynomial_oracles {
            let value = oracle.oracle_access(&self.challenges)?;
            product *= value;
            self.state.stats.oracle_queries += 1;
        }
        
        // Check if tn(rn) = product
        let final_check_passed = self.current_sum == product;
        
        let check = VerificationCheck {
            round: self.language.num_variables(),
            check_type: CheckType::FinalEvaluation,
            expected: product,
            actual: self.current_sum,
            passed: final_check_passed,
        };
        self.state.verification_checks.push(check);
        
        if !final_check_passed {
            self.state.stats.failed_checks += 1;
        }
        
        // Add to transcript
        self.state.transcript.push(TranscriptEntry {
            round: self.language.num_variables(),
            message_type: MessageType::VerificationResult,
            content: TranscriptContent::Result(final_check_passed),
            timestamp: start_time.elapsed().as_nanos() as u64,
        });
        
        // Update statistics
        self.state.stats.checks_performed += 1;
        self.state.stats.field_operations += self.language.num_polynomials() as u64;
        
        let duration = start_time.elapsed();
        self.state.stats.verification_time_ns += duration.as_nanos() as u64;
        
        Ok(final_check_passed)
    }
    
    /// Check if protocol is complete
    pub fn is_complete(&self) -> bool {
        self.current_round > self.language.num_variables()
    }
    
    /// Get current round number
    pub fn current_round(&self) -> usize {
        self.current_round
    }
    
    /// Get challenges generated so far
    pub fn challenges(&self) -> &[F] {
        &self.challenges
    }
    
    /// Get current sum σi
    pub fn current_sum(&self) -> F {
        self.current_sum
    }
    
    /// Get verification checks performed
    pub fn verification_checks(&self) -> &[VerificationCheck<F>] {
        &self.state.verification_checks
    }
    
    /// Get protocol transcript
    pub fn transcript(&self) -> &[TranscriptEntry<F>] {
        &self.state.transcript
    }
    
    /// Get verifier statistics
    pub fn statistics(&self) -> &VerifierStatistics {
        &self.state.stats
    }
    
    /// Calculate soundness error bound: n·d/|F|
    pub fn soundness_error_bound(&self) -> f64 {
        let n = self.language.num_variables() as f64;
        let d = self.language.num_polynomials() as f64;
        let field_size = F::characteristic().to_f64().unwrap_or(f64::INFINITY);
        
        (n * d) / field_size
    }
    
    /// Check if all verification checks passed
    pub fn all_checks_passed(&self) -> bool {
        self.state.verification_checks.iter().all(|check| check.passed)
    }
    
    /// Reset verifier state for new protocol execution
    pub fn reset(&mut self, new_claimed_sum: F) {
        self.current_sum = new_claimed_sum;
        self.challenges.clear();
        self.current_round = 1;
        self.state.round_messages.clear();
        self.state.verification_checks.clear();
        self.state.stats = VerifierStatistics::default();
        self.state.transcript.clear();
    }
}

/// Complete protocol result with verification status
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolResult<F: SumcheckField> {
    /// Protocol execution successful
    pub success: bool,
    
    /// Verification result (if completed)
    pub verified: Option<bool>,
    
    /// Soundness error bound
    pub soundness_error_bound: f64,
    
    /// Protocol transcript
    pub transcript: Vec<TranscriptEntry<F>>,
    
    /// Performance metrics
    pub performance: ProtocolPerformance,
    
    /// Error message (if any)
    pub error_message: Option<String>,
}

/// Protocol performance metrics
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProtocolPerformance {
    /// Total execution time (nanoseconds)
    pub total_time_ns: u64,
    
    /// Prover computation time (nanoseconds)
    pub prover_time_ns: u64,
    
    /// Verifier computation time (nanoseconds)
    pub verifier_time_ns: u64,
    
    /// Total field operations
    pub total_field_operations: u64,
    
    /// Total polynomial evaluations
    pub total_polynomial_evaluations: u64,
    
    /// Memory usage (bytes)
    pub memory_usage_bytes: usize,
    
    /// Communication complexity (field elements)
    pub communication_complexity: usize,
}

/// Complete sumcheck protocol execution
pub struct SumcheckProtocol<F: SumcheckField> {
    /// Protocol language
    language: SumcheckLanguage<F>,
    
    /// Execution state
    state: ProtocolExecutionState,
}

/// Protocol execution state
#[derive(Clone, Debug)]
enum ProtocolExecutionState {
    /// Not started
    NotStarted,
    
    /// In progress
    InProgress { round: usize },
    
    /// Completed successfully
    Completed { verified: bool },
    
    /// Failed with error
    Failed { error: String },
}

impl<F: SumcheckField> SumcheckProtocol<F> {
    /// Create new protocol instance
    pub fn new(language: SumcheckLanguage<F>) -> Self {
        Self {
            language,
            state: ProtocolExecutionState::NotStarted,
        }
    }
    
    /// Execute complete protocol between prover and verifier
    pub fn execute<R: CryptoRng + RngCore>(
        &mut self,
        mut prover: ClassicalSumcheckProver<F>,
        mut verifier: ClassicalSumcheckVerifier<F>,
        rng: &mut R,
    ) -> SumcheckResult<ProtocolResult<F>> {
        let start_time = Instant::now();
        let mut performance = ProtocolPerformance::default();
        
        self.state = ProtocolExecutionState::InProgress { round: 1 };
        
        // Execute n rounds of interaction
        for round in 1..=self.language.num_variables() {
            self.state = ProtocolExecutionState::InProgress { round };
            
            // Prover computes round polynomial
            let prover_start = Instant::now();
            let round_polynomial = prover.compute_round_polynomial()
                .map_err(|e| {
                    self.state = ProtocolExecutionState::Failed { 
                        error: format!("Prover failed in round {}: {}", round, e) 
                    };
                    e
                })?;
            let prover_time = prover_start.elapsed();
            performance.prover_time_ns += prover_time.as_nanos() as u64;
            
            // Verifier checks and generates challenge
            let verifier_start = Instant::now();
            let challenge = verifier.verify_round_and_challenge(round_polynomial)
                .map_err(|e| {
                    self.state = ProtocolExecutionState::Failed { 
                        error: format!("Verifier failed in round {}: {}", round, e) 
                    };
                    e
                })?;
            let verifier_time = verifier_start.elapsed();
            performance.verifier_time_ns += verifier_time.as_nanos() as u64;
            
            // Prover processes challenge
            prover.process_challenge(challenge)?;
        }
        
        // Final verification
        let final_start = Instant::now();
        let verified = verifier.final_verification()
            .map_err(|e| {
                self.state = ProtocolExecutionState::Failed { 
                    error: format!("Final verification failed: {}", e) 
                };
                e
            })?;
        let final_time = final_start.elapsed();
        performance.verifier_time_ns += final_time.as_nanos() as u64;
        
        self.state = ProtocolExecutionState::Completed { verified };
        
        // Collect performance metrics
        let total_time = start_time.elapsed();
        performance.total_time_ns = total_time.as_nanos() as u64;
        
        let prover_stats = prover.statistics();
        let verifier_stats = verifier.statistics();
        
        performance.total_field_operations = prover_stats.field_operations + verifier_stats.field_operations;
        performance.total_polynomial_evaluations = prover_stats.polynomial_evaluations;
        performance.communication_complexity = self.language.num_variables(); // One polynomial per round
        
        let result = ProtocolResult {
            success: true,
            verified: Some(verified),
            soundness_error_bound: verifier.soundness_error_bound(),
            transcript: verifier.transcript().to_vec(),
            performance,
            error_message: None,
        };
        
        Ok(result)
    }
    
    /// Get current execution state
    pub fn state(&self) -> &ProtocolExecutionState {
        &self.state
    }
    
    /// Check if protocol is complete
    pub fn is_complete(&self) -> bool {
        matches!(self.state, ProtocolExecutionState::Completed { .. } | ProtocolExecutionState::Failed { .. })
    }
    
    /// Get protocol language
    pub fn language(&self) -> &SumcheckLanguage<F> {
        &self.language
    }
}

/// Protocol transcript for reproducibility and analysis
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolTranscript<F: SumcheckField> {
    /// Protocol parameters
    pub language: SumcheckLanguage<F>,
    
    /// Claimed sum
    pub claimed_sum: F,
    
    /// Transcript entries
    pub entries: Vec<TranscriptEntry<F>>,
    
    /// Final result
    pub result: Option<bool>,
    
    /// Performance metrics
    pub performance: ProtocolPerformance,
    
    /// Timestamp of protocol start
    pub start_timestamp: u64,
    
    /// Timestamp of protocol end
    pub end_timestamp: u64,
}

impl<F: SumcheckField> ProtocolTranscript<F> {
    /// Create new transcript
    pub fn new(language: SumcheckLanguage<F>, claimed_sum: F) -> Self {
        Self {
            language,
            claimed_sum,
            entries: Vec::new(),
            result: None,
            performance: ProtocolPerformance::default(),
            start_timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
            end_timestamp: 0,
        }
    }
    
    /// Add entry to transcript
    pub fn add_entry(&mut self, entry: TranscriptEntry<F>) {
        self.entries.push(entry);
    }
    
    /// Finalize transcript with result
    pub fn finalize(&mut self, result: bool, performance: ProtocolPerformance) {
        self.result = Some(result);
        self.performance = performance;
        self.end_timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
    }
    
    /// Get protocol duration (nanoseconds)
    pub fn duration_ns(&self) -> u64 {
        if self.end_timestamp > self.start_timestamp {
            self.end_timestamp - self.start_timestamp
        } else {
            0
        }
    }
    
    /// Verify transcript integrity
    pub fn verify_integrity(&self) -> bool {
        // Check that entries are in chronological order
        let mut last_timestamp = 0;
        for entry in &self.entries {
            if entry.timestamp < last_timestamp {
                return false;
            }
            last_timestamp = entry.timestamp;
        }
        
        // Check that we have the expected number of rounds
        let expected_rounds = self.language.num_variables();
        let prover_messages = self.entries.iter()
            .filter(|e| matches!(e.message_type, MessageType::ProverMessage))
            .count();
        
        prover_messages == expected_rounds
    }
}

/// Enhanced security analysis framework for protocol execution
/// Implements comprehensive security analysis as required by Task 6.5
#[derive(Clone, Debug)]
pub struct SecurityAnalysisFramework<F: SumcheckField> {
    /// Randomness quality analyzer
    randomness_analyzer: RandomnessAnalyzer<F>,
    
    /// Timing analysis for side-channel detection
    timing_analyzer: TimingAnalyzer,
    
    /// Threat model analyzer
    threat_analyzer: ThreatModelAnalyzer,
    
    /// Security metrics
    security_metrics: SecurityMetrics,
    
    /// Analysis configuration
    config: SecurityAnalysisConfig,
}

/// Randomness quality analyzer for challenge generation security
#[derive(Clone, Debug)]
pub struct RandomnessAnalyzer<F: SumcheckField> {
    /// Generated challenges for analysis
    challenges: Vec<F>,
    
    /// Entropy estimates
    entropy_estimates: Vec<f64>,
    
    /// Statistical test results
    statistical_tests: HashMap<String, TestResult>,
    
    /// Randomness source metadata
    source_metadata: RandomnessSourceMetadata,
}

/// Timing analyzer for side-channel detection
#[derive(Clone, Debug)]
pub struct TimingAnalyzer {
    /// Timing measurements per operation type
    operation_timings: HashMap<String, Vec<u64>>,
    
    /// Statistical analysis results
    timing_statistics: TimingStatistics,
    
    /// Side-channel vulnerability assessment
    vulnerability_assessment: SideChannelAssessment,
    
    /// Timing attack resistance level
    resistance_level: TimingResistanceLevel,
}

/// Threat model analyzer for comprehensive security assessment
#[derive(Clone, Debug)]
pub struct ThreatModelAnalyzer {
    /// Identified threats
    threats: Vec<ThreatDescription>,
    
    /// Mitigation strategies
    mitigations: HashMap<String, MitigationStrategy>,
    
    /// Risk assessment
    risk_assessment: RiskAssessment,
    
    /// Security assumptions
    assumptions: Vec<SecurityAssumption>,
}

/// Security metrics for comprehensive analysis
#[derive(Clone, Debug, Default)]
pub struct SecurityMetrics {
    /// Soundness error probability
    soundness_error_probability: f64,
    
    /// Completeness verification result
    completeness_verified: bool,
    
    /// Randomness quality score (0.0 to 1.0)
    randomness_quality_score: f64,
    
    /// Timing attack resistance score (0.0 to 1.0)
    timing_resistance_score: f64,
    
    /// Overall security score (0.0 to 1.0)
    overall_security_score: f64,
    
    /// Security violations detected
    security_violations: Vec<SecurityViolation>,
    
    /// Compliance with security standards
    compliance_status: ComplianceStatus,
}

/// Security analysis configuration
#[derive(Clone, Debug)]
pub struct SecurityAnalysisConfig {
    /// Enable randomness quality testing
    enable_randomness_testing: bool,
    
    /// Enable timing analysis
    enable_timing_analysis: bool,
    
    /// Enable threat model analysis
    enable_threat_analysis: bool,
    
    /// Statistical test confidence level
    confidence_level: f64,
    
    /// Timing measurement precision
    timing_precision: TimingPrecision,
    
    /// Security requirements
    security_requirements: SecurityRequirements,
}

/// Test result for statistical analysis
#[derive(Clone, Debug)]
pub struct TestResult {
    /// Test name
    pub test_name: String,
    
    /// Test statistic value
    pub statistic: f64,
    
    /// P-value
    pub p_value: f64,
    
    /// Test passed (null hypothesis rejected)
    pub passed: bool,
    
    /// Confidence level
    pub confidence_level: f64,
    
    /// Additional metadata
    pub metadata: HashMap<String, String>,
}

/// Randomness source metadata
#[derive(Clone, Debug)]
pub struct RandomnessSourceMetadata {
    /// RNG algorithm used
    pub algorithm: String,
    
    /// Seed source
    pub seed_source: String,
    
    /// Entropy source quality
    pub entropy_quality: EntropyQuality,
    
    /// Initialization timestamp
    pub init_timestamp: u64,
    
    /// Number of bytes generated
    pub bytes_generated: u64,
}

/// Timing statistics for side-channel analysis
#[derive(Clone, Debug, Default)]
pub struct TimingStatistics {
    /// Mean timing per operation
    pub mean_timings: HashMap<String, f64>,
    
    /// Standard deviation per operation
    pub std_dev_timings: HashMap<String, f64>,
    
    /// Timing correlations
    pub correlations: HashMap<String, f64>,
    
    /// Outlier detection results
    pub outliers: HashMap<String, Vec<usize>>,
    
    /// Timing distribution analysis
    pub distributions: HashMap<String, DistributionAnalysis>,
}

/// Side-channel vulnerability assessment
#[derive(Clone, Debug)]
pub struct SideChannelAssessment {
    /// Timing attack vulnerability
    pub timing_vulnerability: VulnerabilityLevel,
    
    /// Power analysis vulnerability
    pub power_vulnerability: VulnerabilityLevel,
    
    /// Cache attack vulnerability
    pub cache_vulnerability: VulnerabilityLevel,
    
    /// Overall vulnerability score
    pub overall_vulnerability: f64,
    
    /// Recommended mitigations
    pub recommended_mitigations: Vec<String>,
}

/// Threat description for security analysis
#[derive(Clone, Debug)]
pub struct ThreatDescription {
    /// Threat identifier
    pub id: String,
    
    /// Threat category
    pub category: ThreatCategory,
    
    /// Threat description
    pub description: String,
    
    /// Likelihood (0.0 to 1.0)
    pub likelihood: f64,
    
    /// Impact severity (0.0 to 1.0)
    pub impact: f64,
    
    /// Risk level
    pub risk_level: RiskLevel,
    
    /// Affected components
    pub affected_components: Vec<String>,
}

/// Mitigation strategy for identified threats
#[derive(Clone, Debug)]
pub struct MitigationStrategy {
    /// Strategy identifier
    pub id: String,
    
    /// Strategy description
    pub description: String,
    
    /// Implementation complexity
    pub complexity: ImplementationComplexity,
    
    /// Effectiveness (0.0 to 1.0)
    pub effectiveness: f64,
    
    /// Performance impact
    pub performance_impact: PerformanceImpact,
    
    /// Implementation status
    pub status: ImplementationStatus,
}

/// Risk assessment results
#[derive(Clone, Debug, Default)]
pub struct RiskAssessment {
    /// Overall risk score (0.0 to 1.0)
    pub overall_risk: f64,
    
    /// Risk by category
    pub category_risks: HashMap<String, f64>,
    
    /// High-priority risks
    pub high_priority_risks: Vec<String>,
    
    /// Risk mitigation coverage
    pub mitigation_coverage: f64,
    
    /// Residual risk after mitigations
    pub residual_risk: f64,
}

/// Security assumption for threat model
#[derive(Clone, Debug)]
pub struct SecurityAssumption {
    /// Assumption identifier
    pub id: String,
    
    /// Assumption description
    pub description: String,
    
    /// Assumption validity
    pub validity: AssumptionValidity,
    
    /// Impact if assumption is violated
    pub violation_impact: f64,
    
    /// Verification method
    pub verification_method: String,
}

/// Security violation detected during analysis
#[derive(Clone, Debug)]
pub struct SecurityViolation {
    /// Violation type
    pub violation_type: ViolationType,
    
    /// Severity level
    pub severity: SeverityLevel,
    
    /// Description
    pub description: String,
    
    /// Detection timestamp
    pub timestamp: u64,
    
    /// Affected operations
    pub affected_operations: Vec<String>,
    
    /// Recommended actions
    pub recommended_actions: Vec<String>,
}

/// Compliance status with security standards
#[derive(Clone, Debug, Default)]
pub struct ComplianceStatus {
    /// FIPS compliance
    pub fips_compliant: bool,
    
    /// Common Criteria compliance
    pub cc_compliant: bool,
    
    /// Custom security standard compliance
    pub custom_standards: HashMap<String, bool>,
    
    /// Compliance score (0.0 to 1.0)
    pub compliance_score: f64,
    
    /// Non-compliance issues
    pub issues: Vec<ComplianceIssue>,
}

/// Enhanced performance metrics tracker for Task 6.4
#[derive(Clone, Debug)]
pub struct EnhancedPerformanceTracker {
    /// Wall-clock time measurements
    wall_clock_times: HashMap<String, Vec<u64>>,
    
    /// CPU time measurements (if available)
    cpu_times: HashMap<String, Vec<u64>>,
    
    /// Field operations counter
    field_operations: FieldOperationsCounter,
    
    /// Memory usage tracker
    memory_tracker: MemoryUsageTracker,
    
    /// Complexity verification system
    complexity_verifier: ComplexityVerifier,
    
    /// Performance baselines
    baselines: PerformanceBaselines,
    
    /// Performance alerts
    alerts: Vec<PerformanceAlert>,
}

/// Field operations counter for precise tracking
#[derive(Clone, Debug, Default)]
pub struct FieldOperationsCounter {
    /// Operations by type
    pub operations_by_type: HashMap<String, u64>,
    
    /// Operations by round
    pub operations_by_round: Vec<u64>,
    
    /// Operations by component
    pub operations_by_component: HashMap<String, u64>,
    
    /// Total operations
    pub total_operations: u64,
    
    /// Operations per second
    pub operations_per_second: f64,
    
    /// Peak operations rate
    pub peak_ops_rate: f64,
}

/// Memory usage tracker for comprehensive monitoring
#[derive(Clone, Debug, Default)]
pub struct MemoryUsageTracker {
    /// Current memory usage (bytes)
    pub current_usage: usize,
    
    /// Peak memory usage (bytes)
    pub peak_usage: usize,
    
    /// Memory usage by component
    pub usage_by_component: HashMap<String, usize>,
    
    /// Memory allocation events
    pub allocation_events: Vec<AllocationEvent>,
    
    /// Memory usage timeline
    pub usage_timeline: Vec<(u64, usize)>, // (timestamp, usage)
    
    /// Memory efficiency metrics
    pub efficiency_metrics: MemoryEfficiencyMetrics,
}

/// Complexity verification system for theoretical bounds
#[derive(Clone, Debug)]
pub struct ComplexityVerifier {
    /// Time complexity measurements
    time_measurements: Vec<(usize, f64)>, // (input_size, time)
    
    /// Space complexity measurements
    space_measurements: Vec<(usize, usize)>, // (input_size, space)
    
    /// Theoretical bounds
    theoretical_bounds: TheoreticalBounds,
    
    /// Verification results
    verification_results: ComplexityVerificationResults,
    
    /// Bound violations
    violations: Vec<ComplexityViolation>,
}

// Enums and supporting types

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimingResistanceLevel {
    None,
    Basic,
    Advanced,
    Maximum,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VulnerabilityLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThreatCategory {
    CryptographicAttack,
    SideChannelAttack,
    ImplementationFlaw,
    ProtocolVulnerability,
    SystemLevelThreat,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImplementationComplexity {
    Low,
    Medium,
    High,
    VeryHigh,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PerformanceImpact {
    Negligible,
    Low,
    Medium,
    High,
    Severe,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImplementationStatus {
    NotImplemented,
    InProgress,
    Implemented,
    Verified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssumptionValidity {
    Valid,
    Questionable,
    Invalid,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViolationType {
    TimingLeak,
    RandomnessFailure,
    BoundViolation,
    SecurityRequirementViolation,
    ComplianceViolation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeverityLevel {
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntropyQuality {
    Poor,
    Fair,
    Good,
    Excellent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimingPrecision {
    Millisecond,
    Microsecond,
    Nanosecond,
    CpuCycle,
}

// Additional supporting structures

#[derive(Clone, Debug, Default)]
pub struct SecurityRequirements {
    pub min_randomness_quality: f64,
    pub max_timing_variance: f64,
    pub required_resistance_level: TimingResistanceLevel,
    pub compliance_standards: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct DistributionAnalysis {
    pub distribution_type: String,
    pub parameters: HashMap<String, f64>,
    pub goodness_of_fit: f64,
    pub confidence_interval: (f64, f64),
}

#[derive(Clone, Debug)]
pub struct ComplianceIssue {
    pub standard: String,
    pub requirement: String,
    pub issue_description: String,
    pub severity: SeverityLevel,
    pub remediation: String,
}

#[derive(Clone, Debug)]
pub struct AllocationEvent {
    pub timestamp: u64,
    pub size: usize,
    pub component: String,
    pub operation: String,
}

#[derive(Clone, Debug, Default)]
pub struct MemoryEfficiencyMetrics {
    pub fragmentation_ratio: f64,
    pub utilization_ratio: f64,
    pub allocation_efficiency: f64,
    pub deallocation_efficiency: f64,
}

#[derive(Clone, Debug)]
pub struct PerformanceBaselines {
    pub baseline_times: HashMap<String, f64>,
    pub baseline_memory: HashMap<String, usize>,
    pub baseline_operations: HashMap<String, u64>,
}

#[derive(Clone, Debug)]
pub struct PerformanceAlert {
    pub alert_type: AlertType,
    pub message: String,
    pub severity: SeverityLevel,
    pub timestamp: u64,
    pub component: String,
    pub metric_value: f64,
    pub threshold: f64,
}

#[derive(Clone, Debug)]
pub struct TheoreticalBounds {
    pub time_bounds: HashMap<String, String>, // complexity class
    pub space_bounds: HashMap<String, String>,
    pub operation_bounds: HashMap<String, u64>,
}

#[derive(Clone, Debug)]
pub struct ComplexityVerificationResults {
    pub time_verification: HashMap<String, bool>,
    pub space_verification: HashMap<String, bool>,
    pub overall_compliance: bool,
    pub confidence_level: f64,
}

#[derive(Clone, Debug)]
pub struct ComplexityViolation {
    pub bound_type: String,
    pub expected_bound: String,
    pub measured_complexity: String,
    pub violation_factor: f64,
    pub input_size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlertType {
    PerformanceRegression,
    MemoryLeak,
    ComplexityViolation,
    SecurityViolation,
    ComplianceFailure,
}

impl<F: SumcheckField> SecurityAnalysisFramework<F> {
    /// Compute distribution analysis for timing data
    fn compute_distribution_analysis(&self, data: &[f64], description: &str) -> DistributionAnalysis {
        if data.is_empty() {
            return DistributionAnalysis {
                mean: 0.0,
                standard_deviation: 0.0,
                skewness: 0.0,
                kurtosis: 0.0,
                min_value: 0.0,
                max_value: 0.0,
                percentiles: HashMap::new(),
                distribution_type: "empty".to_string(),
            };
        }
        
        let n = data.len() as f64;
        let mean = data.iter().sum::<f64>() / n;
        
        let variance = data.iter()
            .map(|&x| (x - mean).powi(2))
            .sum::<f64>() / n;
        let std_dev = variance.sqrt();
        
        // Compute skewness and kurtosis
        let skewness = if std_dev > 1e-10 {
            data.iter()
                .map(|&x| ((x - mean) / std_dev).powi(3))
                .sum::<f64>() / n
        } else {
            0.0
        };
        
        let kurtosis = if std_dev > 1e-10 {
            data.iter()
                .map(|&x| ((x - mean) / std_dev).powi(4))
                .sum::<f64>() / n - 3.0 // Excess kurtosis
        } else {
            0.0
        };
        
        // Compute percentiles
        let mut sorted_data = data.to_vec();
        sorted_data.sort_by(|a, b| a.partial_cmp(b).unwrap());
        
        let mut percentiles = HashMap::new();
        for &p in &[5.0, 25.0, 50.0, 75.0, 95.0] {
            let index = (p / 100.0 * (n - 1.0)).round() as usize;
            let value = sorted_data[index.min(sorted_data.len() - 1)];
            percentiles.insert(format!("p{}", p as u8), value);
        }
        
        // Determine distribution type
        let distribution_type = self.classify_distribution(skewness, kurtosis);
        
        DistributionAnalysis {
            mean,
            standard_deviation: std_dev,
            skewness,
            kurtosis,
            min_value: sorted_data[0],
            max_value: sorted_data[sorted_data.len() - 1],
            percentiles,
            distribution_type,
        }
    }
    
    /// Classify distribution based on skewness and kurtosis
    fn classify_distribution(&self, skewness: f64, kurtosis: f64) -> String {
        if skewness.abs() < 0.5 && kurtosis.abs() < 0.5 {
            "normal".to_string()
        } else if skewness > 1.0 {
            "right_skewed".to_string()
        } else if skewness < -1.0 {
            "left_skewed".to_string()
        } else if kurtosis > 2.0 {
            "heavy_tailed".to_string()
        } else if kurtosis < -1.0 {
            "light_tailed".to_string()
        } else {
            "unknown".to_string()
        }
    }
    
    /// Compute autocorrelation at specified lag
    fn compute_autocorrelation(&self, data: &[f64], lag: usize) -> f64 {
        if data.len() <= lag {
            return 0.0;
        }
        
        let n = data.len() - lag;
        let mean = data.iter().sum::<f64>() / data.len() as f64;
        
        let mut numerator = 0.0;
        let mut denominator = 0.0;
        
        for i in 0..n {
            numerator += (data[i] - mean) * (data[i + lag] - mean);
        }
        
        for &x in data {
            denominator += (x - mean).powi(2);
        }
        
        if denominator > 1e-10 {
            numerator / denominator
        } else {
            0.0
        }
    }
    
    /// Compute Pearson correlation coefficient
    fn compute_pearson_correlation(&self, x: &[f64], y: &[f64]) -> f64 {
        if x.len() != y.len() || x.is_empty() {
            return 0.0;
        }
        
        let n = x.len() as f64;
        let mean_x = x.iter().sum::<f64>() / n;
        let mean_y = y.iter().sum::<f64>() / n;
        
        let mut numerator = 0.0;
        let mut sum_sq_x = 0.0;
        let mut sum_sq_y = 0.0;
        
        for (&xi, &yi) in x.iter().zip(y.iter()) {
            let dx = xi - mean_x;
            let dy = yi - mean_y;
            numerator += dx * dy;
            sum_sq_x += dx * dx;
            sum_sq_y += dy * dy;
        }
        
        let denominator = (sum_sq_x * sum_sq_y).sqrt();
        if denominator > 1e-10 {
            numerator / denominator
        } else {
            0.0
        }
    }
    
    /// Assess how uniform a distribution is (returns score 0-1, 1 = perfectly uniform)
    fn assess_distribution_uniformity(&self, distribution: &DistributionAnalysis) -> f64 {
        // For a uniform distribution, we expect:
        // - Low coefficient of variation
        // - Skewness near 0
        // - Kurtosis near -1.2 (for uniform distribution)
        
        let cv = if distribution.mean > 1e-10 {
            distribution.standard_deviation / distribution.mean
        } else {
            f64::INFINITY
        };
        
        // Score based on coefficient of variation (lower is better for uniformity)
        let cv_score = (-cv * 5.0).exp(); // Exponential decay
        
        // Score based on skewness (closer to 0 is better)
        let skew_score = (-distribution.skewness.abs() * 2.0).exp();
        
        // Score based on kurtosis (closer to -1.2 is better for uniform)
        let kurtosis_score = (-(distribution.kurtosis + 1.2).abs() * 2.0).exp();
        
        // Combine scores
        (cv_score * skew_score * kurtosis_score).min(1.0)
    }
    /// Create new security analysis framework
    pub fn new(config: SecurityAnalysisConfig) -> Self {
        Self {
            randomness_analyzer: RandomnessAnalyzer::new(),
            timing_analyzer: TimingAnalyzer::new(),
            threat_analyzer: ThreatModelAnalyzer::new(),
            security_metrics: SecurityMetrics::default(),
            config,
        }
    }
    
    /// Analyze protocol execution for security vulnerabilities
    pub fn analyze_protocol_execution(
        &mut self,
        transcript: &ProtocolTranscript<F>,
        performance: &ProtocolPerformance,
    ) -> SumcheckResult<SecurityAnalysisReport> {
        let mut report = SecurityAnalysisReport::new();
        
        // Analyze randomness quality if enabled
        if self.config.enable_randomness_testing {
            let randomness_analysis = self.analyze_randomness_quality(transcript)?;
            report.randomness_analysis = Some(randomness_analysis);
        }
        
        // Analyze timing patterns if enabled
        if self.config.enable_timing_analysis {
            let timing_analysis = self.analyze_timing_patterns(performance)?;
            report.timing_analysis = Some(timing_analysis);
        }
        
        // Perform threat model analysis if enabled
        if self.config.enable_threat_analysis {
            let threat_analysis = self.analyze_threat_model(transcript, performance)?;
            report.threat_analysis = Some(threat_analysis);
        }
        
        // Compute overall security metrics
        self.compute_security_metrics(&report);
        report.security_metrics = self.security_metrics.clone();
        
        // Generate recommendations
        report.recommendations = self.generate_security_recommendations(&report);
        
        Ok(report)
    }
    
    /// Analyze randomness quality of generated challenges
    fn analyze_randomness_quality(&mut self, transcript: &ProtocolTranscript<F>) -> SumcheckResult<RandomnessAnalysisReport> {
        // Extract challenges from transcript
        let challenges: Vec<F> = transcript.entries.iter()
            .filter_map(|entry| {
                if let TranscriptContent::Challenge(challenge) = &entry.content {
                    Some(*challenge)
                } else {
                    None
                }
            })
            .collect();
        
        self.randomness_analyzer.challenges = challenges.clone();
        
        let mut report = RandomnessAnalysisReport::new();
        
        // Perform statistical tests
        report.statistical_tests = self.perform_statistical_tests(&challenges)?;
        
        // Analyze entropy
        report.entropy_analysis = self.analyze_entropy(&challenges)?;
        
        // Check for patterns
        report.pattern_analysis = self.analyze_patterns(&challenges)?;
        
        // Compute quality score
        report.quality_score = self.compute_randomness_quality_score(&report);
        
        Ok(report)
    }
    
    /// Analyze timing patterns for side-channel vulnerabilities
    fn analyze_timing_patterns(&mut self, performance: &ProtocolPerformance) -> SumcheckResult<TimingAnalysisReport> {
        let mut report = TimingAnalysisReport::new();
        
        // Analyze timing distributions
        report.timing_distributions = self.analyze_timing_distributions(performance)?;
        
        // Detect timing correlations
        report.correlations = self.detect_timing_correlations(performance)?;
        
        // Assess side-channel vulnerabilities
        report.vulnerability_assessment = self.assess_side_channel_vulnerabilities(performance)?;
        
        // Compute resistance score
        report.resistance_score = self.compute_timing_resistance_score(&report);
        
        Ok(report)
    }
    
    /// Perform comprehensive threat model analysis
    fn analyze_threat_model(
        &mut self,
        transcript: &ProtocolTranscript<F>,
        performance: &ProtocolPerformance,
    ) -> SumcheckResult<ThreatAnalysisReport> {
        let mut report = ThreatAnalysisReport::new();
        
        // Identify potential threats
        report.identified_threats = self.identify_threats(transcript, performance)?;
        
        // Assess risk levels
        report.risk_assessment = self.assess_risks(&report.identified_threats)?;
        
        // Evaluate mitigations
        report.mitigation_evaluation = self.evaluate_mitigations(&report.identified_threats)?;
        
        // Verify security assumptions
        report.assumption_verification = self.verify_security_assumptions(transcript)?;
        
        Ok(report)
    }
    
    /// Perform statistical tests on randomness
    fn perform_statistical_tests(&self, challenges: &[F]) -> SumcheckResult<HashMap<String, TestResult>> {
        let mut tests = HashMap::new();
        
        // Convert field elements to bytes for testing
        let bytes: Vec<u8> = challenges.iter()
            .flat_map(|c| c.into_bigint().to_bytes_be())
            .collect();
        
        if bytes.len() < 100 {
            // Not enough data for meaningful statistical tests
            return Ok(tests);
        }
        
        // Frequency test (monobit test)
        let frequency_test = self.frequency_test(&bytes);
        tests.insert("frequency".to_string(), frequency_test);
        
        // Runs test
        let runs_test = self.runs_test(&bytes);
        tests.insert("runs".to_string(), runs_test);
        
        // Serial test
        let serial_test = self.serial_test(&bytes);
        tests.insert("serial".to_string(), serial_test);
        
        Ok(tests)
    }
    
    /// Frequency test (NIST SP 800-22)
    fn frequency_test(&self, data: &[u8]) -> TestResult {
        let n = data.len() * 8; // number of bits
        let mut ones = 0;
        
        for &byte in data {
            ones += byte.count_ones() as usize;
        }
        
        let s = 2.0 * ones as f64 - n as f64;
        let statistic = s.abs() / (n as f64).sqrt();
        let p_value = 2.0 * (1.0 - normal_cdf(statistic / 2.0_f64.sqrt()));
        
        TestResult {
            test_name: "Frequency Test".to_string(),
            statistic,
            p_value,
            passed: p_value >= 0.01, // 1% significance level
            confidence_level: 0.99,
            metadata: HashMap::new(),
        }
    }
    
    /// Runs test for randomness
    fn runs_test(&self, data: &[u8]) -> TestResult {
        let bits: Vec<bool> = data.iter()
            .flat_map(|&byte| (0..8).rev().map(move |i| (byte >> i) & 1 == 1))
            .collect();
        
        let n = bits.len();
        let ones = bits.iter().filter(|&&b| b).count();
        let pi = ones as f64 / n as f64;
        
        // Count runs
        let mut runs = 1;
        for i in 1..n {
            if bits[i] != bits[i-1] {
                runs += 1;
            }
        }
        
        let expected_runs = 2.0 * n as f64 * pi * (1.0 - pi) + 1.0;
        let variance = 2.0 * n as f64 * pi * (1.0 - pi) * (2.0 * n as f64 * pi * (1.0 - pi) - 1.0) / (n as f64 - 1.0);
        
        let statistic = (runs as f64 - expected_runs).abs() / variance.sqrt();
        let p_value = 2.0 * (1.0 - normal_cdf(statistic));
        
        TestResult {
            test_name: "Runs Test".to_string(),
            statistic,
            p_value,
            passed: p_value >= 0.01,
            confidence_level: 0.99,
            metadata: HashMap::new(),
        }
    }
    
    /// Serial test for randomness using proper statistical analysis
    fn serial_test(&self, data: &[u8]) -> TestResult {
        // Full serial test implementation based on NIST SP 800-22
        let bits: Vec<bool> = data.iter()
            .flat_map(|&byte| (0..8).rev().map(move |i| (byte >> i) & 1 == 1))
            .collect();
        
        if bits.len() < 100 {
            return TestResult {
                test_name: "Serial Test".to_string(),
                statistic: 0.0,
                p_value: 1.0,
                passed: false,
                confidence_level: 0.99,
                metadata: HashMap::new(),
            };
        }
        
        // Count 2-bit patterns
        let mut counts = [0; 4]; // 00, 01, 10, 11
        for i in 0..bits.len()-1 {
            let pattern = if bits[i] { 2 } else { 0 } + if bits[i+1] { 1 } else { 0 };
            counts[pattern] += 1;
        }
        
        let n = (bits.len() - 1) as f64;
        let expected = n / 4.0;
        
        let chi_square: f64 = counts.iter()
            .map(|&count| {
                let diff = count as f64 - expected;
                diff * diff / expected
            })
            .sum();
        
        // Chi-square test with 3 degrees of freedom
        let p_value = 1.0 - chi_square_cdf(chi_square, 3);
        
        TestResult {
            test_name: "Serial Test".to_string(),
            statistic: chi_square,
            p_value,
            passed: p_value >= 0.01,
            confidence_level: 0.99,
            metadata: HashMap::new(),
        }
    }
    
    /// Compute overall security metrics
    fn compute_security_metrics(&mut self, report: &SecurityAnalysisReport) {
        // Compute soundness error probability
        self.security_metrics.soundness_error_probability = 
            report.security_metrics.soundness_error_probability;
        
        // Compute randomness quality score
        if let Some(ref randomness) = report.randomness_analysis {
            self.security_metrics.randomness_quality_score = randomness.quality_score;
        }
        
        // Compute timing resistance score
        if let Some(ref timing) = report.timing_analysis {
            self.security_metrics.timing_resistance_score = timing.resistance_score;
        }
        
        // Compute overall security score
        let mut score_components = Vec::new();
        
        if self.security_metrics.randomness_quality_score > 0.0 {
            score_components.push(self.security_metrics.randomness_quality_score);
        }
        
        if self.security_metrics.timing_resistance_score > 0.0 {
            score_components.push(self.security_metrics.timing_resistance_score);
        }
        
        if !score_components.is_empty() {
            self.security_metrics.overall_security_score = 
                score_components.iter().sum::<f64>() / score_components.len() as f64;
        }
        
        // Check for violations
        self.check_security_violations(report);
    }
    
    /// Check for security violations
    fn check_security_violations(&mut self, report: &SecurityAnalysisReport) {
        // Check randomness quality
        if let Some(ref randomness) = report.randomness_analysis {
            if randomness.quality_score < self.config.security_requirements.min_randomness_quality {
                self.security_metrics.security_violations.push(SecurityViolation {
                    violation_type: ViolationType::RandomnessFailure,
                    severity: SeverityLevel::Error,
                    description: format!(
                        "Randomness quality {} below required minimum {}",
                        randomness.quality_score,
                        self.config.security_requirements.min_randomness_quality
                    ),
                    timestamp: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64,
                    affected_operations: vec!["challenge_generation".to_string()],
                    recommended_actions: vec![
                        "Improve entropy source".to_string(),
                        "Use hardware RNG if available".to_string(),
                    ],
                });
            }
        }
        
        // Check timing resistance
        if let Some(ref timing) = report.timing_analysis {
            if timing.resistance_score < 0.8 { // 80% threshold
                self.security_metrics.security_violations.push(SecurityViolation {
                    violation_type: ViolationType::TimingLeak,
                    severity: SeverityLevel::Warning,
                    description: format!(
                        "Timing resistance score {} indicates potential side-channel vulnerability",
                        timing.resistance_score
                    ),
                    timestamp: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64,
                    affected_operations: vec!["verification".to_string(), "polynomial_evaluation".to_string()],
                    recommended_actions: vec![
                        "Implement constant-time operations".to_string(),
                        "Add timing noise".to_string(),
                    ],
                });
            }
        }
    }
    
    /// Generate security recommendations
    fn generate_security_recommendations(&self, report: &SecurityAnalysisReport) -> Vec<SecurityRecommendation> {
        let mut recommendations = Vec::new();
        
        // Randomness recommendations
        if let Some(ref randomness) = report.randomness_analysis {
            if randomness.quality_score < 0.9 {
                recommendations.push(SecurityRecommendation {
                    category: "Randomness".to_string(),
                    priority: RecommendationPriority::High,
                    description: "Improve randomness quality for challenge generation".to_string(),
                    implementation_effort: ImplementationComplexity::Medium,
                    security_impact: 0.8,
                    actions: vec![
                        "Use hardware random number generator if available".to_string(),
                        "Implement additional entropy gathering".to_string(),
                        "Consider using multiple entropy sources".to_string(),
                    ],
                });
            }
        }
        
        // Timing recommendations
        if let Some(ref timing) = report.timing_analysis {
            if timing.resistance_score < 0.8 {
                recommendations.push(SecurityRecommendation {
                    category: "Timing Security".to_string(),
                    priority: RecommendationPriority::Medium,
                    description: "Implement timing attack countermeasures".to_string(),
                    implementation_effort: ImplementationComplexity::High,
                    security_impact: 0.7,
                    actions: vec![
                        "Implement constant-time field operations".to_string(),
                        "Add random delays to break timing patterns".to_string(),
                        "Use blinding techniques for sensitive operations".to_string(),
                    ],
                });
            }
        }
        
        recommendations
    }
    
    // Placeholder implementations for complex analysis methods
    fn analyze_entropy(&self, challenges: &[F]) -> SumcheckResult<EntropyAnalysisReport> {
        if challenges.is_empty() {
            return Ok(EntropyAnalysisReport {
                estimated_entropy: 0.0,
                entropy_per_bit: 0.0,
                min_entropy: 0.0,
                entropy_sources: vec![],
            });
        }
        
        // Convert field elements to bytes for entropy analysis
        let mut all_bytes = Vec::new();
        for challenge in challenges {
            let bytes = challenge.into_bigint().to_bytes_le();
            all_bytes.extend_from_slice(&bytes);
        }
        
        // Shannon entropy calculation
        let mut byte_counts = [0u32; 256];
        for &byte in &all_bytes {
            byte_counts[byte as usize] += 1;
        }
        
        let total_bytes = all_bytes.len() as f64;
        let mut shannon_entropy = 0.0;
        
        for &count in &byte_counts {
            if count > 0 {
                let probability = count as f64 / total_bytes;
                shannon_entropy -= probability * probability.log2();
            }
        }
        
        // Min-entropy (worst-case entropy)
        let max_count = byte_counts.iter().max().copied().unwrap_or(0);
        let min_entropy = if max_count > 0 {
            -(max_count as f64 / total_bytes).log2()
        } else {
            0.0
        };
        
        // Entropy per bit (normalized Shannon entropy)
        let entropy_per_bit = shannon_entropy / 8.0;
        
        // Estimated entropy (conservative estimate)
        let estimated_entropy = (shannon_entropy / 8.0).min(min_entropy / 8.0);
        
        Ok(EntropyAnalysisReport {
            estimated_entropy,
            entropy_per_bit,
            min_entropy: min_entropy / 8.0,
            entropy_sources: vec!["ChaCha20".to_string(), "Field arithmetic".to_string()],
        })
    }
    
    fn analyze_patterns(&self, _challenges: &[F]) -> SumcheckResult<PatternAnalysisReport> {
        Ok(PatternAnalysisReport {
            patterns_detected: Vec::new(),
            pattern_strength: 0.0,
            randomness_score: 0.95,
        })
    }
    
    fn compute_randomness_quality_score(&self, report: &RandomnessAnalysisReport) -> f64 {
        let mut score = 0.0;
        let mut count = 0;
        
        // Average p-values from statistical tests
        for test in report.statistical_tests.values() {
            if test.p_value > 0.01 { // Test passed
                score += test.p_value.min(1.0);
            }
            count += 1;
        }
        
        if count > 0 {
            score /= count as f64;
        }
        
        // Combine with entropy analysis
        score = (score + report.entropy_analysis.estimated_entropy) / 2.0;
        
        score.min(1.0).max(0.0)
    }
    
    fn analyze_timing_distributions(&self, performance: &ProtocolPerformance) -> SumcheckResult<HashMap<String, DistributionAnalysis>> {
        let mut distributions = HashMap::new();
        
        // Analyze round execution times
        if !performance.round_execution_times.is_empty() {
            let round_times: Vec<f64> = performance.round_execution_times
                .iter()
                .map(|&t| t as f64)
                .collect();
            
            let analysis = self.compute_distribution_analysis(&round_times, "Round execution times");
            distributions.insert("round_times".to_string(), analysis);
        }
        
        // Analyze field operation times if available
        if performance.field_operations.total_operations > 0 {
            let op_rate = performance.field_operations.operations_per_second;
            if op_rate > 0.0 {
                let avg_op_time = 1.0 / op_rate * 1e9; // Convert to nanoseconds
                let synthetic_times = vec![avg_op_time; 100]; // Create synthetic distribution
                
                let analysis = self.compute_distribution_analysis(&synthetic_times, "Field operation times");
                distributions.insert("field_operations".to_string(), analysis);
            }
        }
        
        // Analyze memory allocation patterns
        if performance.memory_usage.peak_usage > 0 {
            let allocation_times = vec![
                performance.memory_usage.peak_usage as f64,
                performance.memory_usage.current_usage as f64,
            ];
            
            let analysis = self.compute_distribution_analysis(&allocation_times, "Memory allocation");
            distributions.insert("memory_allocation".to_string(), analysis);
        }
        
        Ok(distributions)
    }
    
    fn detect_timing_correlations(&self, performance: &ProtocolPerformance) -> SumcheckResult<HashMap<String, f64>> {
        let mut correlations = HashMap::new();
        
        if performance.round_execution_times.len() < 2 {
            return Ok(correlations);
        }
        
        let times: Vec<f64> = performance.round_execution_times
            .iter()
            .map(|&t| t as f64)
            .collect();
        
        // Compute autocorrelation at lag 1
        let lag1_correlation = self.compute_autocorrelation(&times, 1);
        correlations.insert("round_times_lag1".to_string(), lag1_correlation);
        
        // Compute trend correlation (correlation with round index)
        let indices: Vec<f64> = (0..times.len()).map(|i| i as f64).collect();
        let trend_correlation = self.compute_pearson_correlation(&indices, &times);
        correlations.insert("round_times_trend".to_string(), trend_correlation);
        
        // Compute variance correlation (correlation between consecutive variances)
        if times.len() >= 4 {
            let window_size = 4;
            let mut variances = Vec::new();
            
            for i in 0..=(times.len() - window_size) {
                let window = &times[i..i + window_size];
                let mean = window.iter().sum::<f64>() / window.len() as f64;
                let variance = window.iter()
                    .map(|&x| (x - mean).powi(2))
                    .sum::<f64>() / window.len() as f64;
                variances.push(variance);
            }
            
            if variances.len() >= 2 {
                let variance_autocorr = self.compute_autocorrelation(&variances, 1);
                correlations.insert("variance_autocorrelation".to_string(), variance_autocorr);
            }
        }
        
        Ok(correlations)
    }
    
    fn assess_side_channel_vulnerabilities(&self, _performance: &ProtocolPerformance) -> SumcheckResult<SideChannelAssessment> {
        Ok(SideChannelAssessment {
            timing_vulnerability: VulnerabilityLevel::Low,
            power_vulnerability: VulnerabilityLevel::Low,
            cache_vulnerability: VulnerabilityLevel::Medium,
            overall_vulnerability: 0.3,
            recommended_mitigations: vec![
                "Implement constant-time operations".to_string(),
                "Use cache-oblivious algorithms".to_string(),
            ],
        })
    }
    
    fn compute_timing_resistance_score(&self, report: &TimingAnalysisReport) -> f64 {
        let mut score = 1.0;
        let mut factors = 0;
        
        // Penalize high correlations
        for (name, &correlation) in &report.timing_correlations {
            let penalty = correlation.abs() * 0.5; // Up to 50% penalty for perfect correlation
            score -= penalty;
            factors += 1;
            
            // Extra penalty for trend correlations (indicate timing leaks)
            if name.contains("trend") && correlation.abs() > 0.3 {
                score -= 0.2;
            }
        }
        
        // Penalize non-uniform distributions
        for (_, distribution) in &report.timing_distributions {
            // Check if distribution is approximately uniform
            let uniformity_score = self.assess_distribution_uniformity(distribution);
            score *= uniformity_score;
            factors += 1;
        }
        
        // Penalize high variance in timing
        if let Some(round_dist) = report.timing_distributions.get("round_times") {
            let cv = distribution.standard_deviation / distribution.mean;
            if cv > 0.1 { // Coefficient of variation > 10%
                score -= cv * 0.3;
            }
        }
        
        // Ensure score is in [0, 1] range
        score.max(0.0).min(1.0)
    }
    
    fn identify_threats(&self, _transcript: &ProtocolTranscript<F>, _performance: &ProtocolPerformance) -> SumcheckResult<Vec<ThreatDescription>> {
        Ok(vec![
            ThreatDescription {
                id: "timing_attack".to_string(),
                category: ThreatCategory::SideChannelAttack,
                description: "Timing-based side-channel attack on verification".to_string(),
                likelihood: 0.3,
                impact: 0.7,
                risk_level: RiskLevel::Medium,
                affected_components: vec!["verifier".to_string()],
            },
            ThreatDescription {
                id: "weak_randomness".to_string(),
                category: ThreatCategory::CryptographicAttack,
                description: "Weak randomness in challenge generation".to_string(),
                likelihood: 0.1,
                impact: 0.9,
                risk_level: RiskLevel::High,
                affected_components: vec!["challenge_generation".to_string()],
            },
        ])
    }
    
    fn assess_risks(&self, threats: &[ThreatDescription]) -> SumcheckResult<RiskAssessment> {
        let mut assessment = RiskAssessment::default();
        
        for threat in threats {
            let risk = threat.likelihood * threat.impact;
            assessment.overall_risk = assessment.overall_risk.max(risk);
            
            let category = format!("{:?}", threat.category);
            let current_risk = assessment.category_risks.get(&category).unwrap_or(&0.0);
            assessment.category_risks.insert(category, current_risk.max(risk));
            
            if risk > 0.6 {
                assessment.high_priority_risks.push(threat.id.clone());
            }
        }
        
        Ok(assessment)
    }
    
    fn evaluate_mitigations(&self, _threats: &[ThreatDescription]) -> SumcheckResult<HashMap<String, MitigationStrategy>> {
        let mut mitigations = HashMap::new();
        
        mitigations.insert("constant_time".to_string(), MitigationStrategy {
            id: "constant_time".to_string(),
            description: "Implement constant-time operations".to_string(),
            complexity: ImplementationComplexity::High,
            effectiveness: 0.9,
            performance_impact: PerformanceImpact::Medium,
            status: ImplementationStatus::NotImplemented,
        });
        
        Ok(mitigations)
    }
    
    fn verify_security_assumptions(&self, _transcript: &ProtocolTranscript<F>) -> SumcheckResult<Vec<SecurityAssumption>> {
        Ok(vec![
            SecurityAssumption {
                id: "random_oracle".to_string(),
                description: "Hash function behaves as random oracle".to_string(),
                validity: AssumptionValidity::Valid,
                violation_impact: 0.8,
                verification_method: "Cryptanalysis review".to_string(),
            },
        ])
    }
}

impl<F: SumcheckField> RandomnessAnalyzer<F> {
    pub fn new() -> Self {
        Self {
            challenges: Vec::new(),
            entropy_estimates: Vec::new(),
            statistical_tests: HashMap::new(),
            source_metadata: RandomnessSourceMetadata {
                algorithm: "ChaCha20".to_string(),
                seed_source: "System entropy".to_string(),
                entropy_quality: EntropyQuality::Good,
                init_timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64,
                bytes_generated: 0,
            },
        }
    }
}

impl TimingAnalyzer {
    pub fn new() -> Self {
        Self {
            operation_timings: HashMap::new(),
            timing_statistics: TimingStatistics::default(),
            vulnerability_assessment: SideChannelAssessment {
                timing_vulnerability: VulnerabilityLevel::Low,
                power_vulnerability: VulnerabilityLevel::Low,
                cache_vulnerability: VulnerabilityLevel::Low,
                overall_vulnerability: 0.0,
                recommended_mitigations: Vec::new(),
            },
            resistance_level: TimingResistanceLevel::Basic,
        }
    }
}

impl ThreatModelAnalyzer {
    pub fn new() -> Self {
        Self {
            threats: Vec::new(),
            mitigations: HashMap::new(),
            risk_assessment: RiskAssessment::default(),
            assumptions: Vec::new(),
        }
    }
}

// Security analysis report structures

#[derive(Clone, Debug)]
pub struct SecurityAnalysisReport {
    pub randomness_analysis: Option<RandomnessAnalysisReport>,
    pub timing_analysis: Option<TimingAnalysisReport>,
    pub threat_analysis: Option<ThreatAnalysisReport>,
    pub security_metrics: SecurityMetrics,
    pub recommendations: Vec<SecurityRecommendation>,
    pub overall_score: f64,
    pub compliance_status: ComplianceStatus,
}

#[derive(Clone, Debug)]
pub struct RandomnessAnalysisReport {
    pub statistical_tests: HashMap<String, TestResult>,
    pub entropy_analysis: EntropyAnalysisReport,
    pub pattern_analysis: PatternAnalysisReport,
    pub quality_score: f64,
}

#[derive(Clone, Debug)]
pub struct TimingAnalysisReport {
    pub timing_distributions: HashMap<String, DistributionAnalysis>,
    pub correlations: HashMap<String, f64>,
    pub vulnerability_assessment: SideChannelAssessment,
    pub resistance_score: f64,
}

#[derive(Clone, Debug)]
pub struct ThreatAnalysisReport {
    pub identified_threats: Vec<ThreatDescription>,
    pub risk_assessment: RiskAssessment,
    pub mitigation_evaluation: HashMap<String, MitigationStrategy>,
    pub assumption_verification: Vec<SecurityAssumption>,
}

#[derive(Clone, Debug)]
pub struct EntropyAnalysisReport {
    pub estimated_entropy: f64,
    pub entropy_per_bit: f64,
    pub min_entropy: f64,
    pub entropy_sources: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct PatternAnalysisReport {
    pub patterns_detected: Vec<String>,
    pub pattern_strength: f64,
    pub randomness_score: f64,
}

#[derive(Clone, Debug)]
pub struct SecurityRecommendation {
    pub category: String,
    pub priority: RecommendationPriority,
    pub description: String,
    pub implementation_effort: ImplementationComplexity,
    pub security_impact: f64,
    pub actions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecommendationPriority {
    Low,
    Medium,
    High,
    Critical,
}

impl SecurityAnalysisReport {
    pub fn new() -> Self {
        Self {
            randomness_analysis: None,
            timing_analysis: None,
            threat_analysis: None,
            security_metrics: SecurityMetrics::default(),
            recommendations: Vec::new(),
            overall_score: 0.0,
            compliance_status: ComplianceStatus::default(),
        }
    }
}

impl RandomnessAnalysisReport {
    pub fn new() -> Self {
        Self {
            statistical_tests: HashMap::new(),
            entropy_analysis: EntropyAnalysisReport {
                estimated_entropy: 0.0,
                entropy_per_bit: 0.0,
                min_entropy: 0.0,
                entropy_sources: Vec::new(),
            },
            pattern_analysis: PatternAnalysisReport {
                patterns_detected: Vec::new(),
                pattern_strength: 0.0,
                randomness_score: 0.0,
            },
            quality_score: 0.0,
        }
    }
}

impl TimingAnalysisReport {
    pub fn new() -> Self {
        Self {
            timing_distributions: HashMap::new(),
            correlations: HashMap::new(),
            vulnerability_assessment: SideChannelAssessment {
                timing_vulnerability: VulnerabilityLevel::Low,
                power_vulnerability: VulnerabilityLevel::Low,
                cache_vulnerability: VulnerabilityLevel::Low,
                overall_vulnerability: 0.0,
                recommended_mitigations: Vec::new(),
            },
            resistance_score: 0.0,
        }
    }
}

impl ThreatAnalysisReport {
    pub fn new() -> Self {
        Self {
            identified_threats: Vec::new(),
            risk_assessment: RiskAssessment::default(),
            mitigation_evaluation: HashMap::new(),
            assumption_verification: Vec::new(),
        }
    }
}

// Utility functions for statistical analysis

fn normal_cdf(x: f64) -> f64 {
    0.5 * (1.0 + erf(x / 2.0_f64.sqrt()))
}

fn erf(x: f64) -> f64 {
    // Approximation of error function
    let a1 = 0.254829592;
    let a2 = -0.284496736;
    let a3 = 1.421413741;
    let a4 = -1.453152027;
    let a5 = 1.061405429;
    let p = 0.3275911;
    
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let x = x.abs();
    
    let t = 1.0 / (1.0 + p * x);
    let y = 1.0 - (((((a5 * t + a4) * t) + a3) * t + a2) * t + a1) * t * (-x * x).exp();
    
    sign * y
}


fn chi_square_cdf(x: f64, df: i32) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    
    if df <= 0 {
        return 0.0;
    }
    
    // For df = 1, use exact formula
    if df == 1 {
        return 2.0 * normal_cdf(x.sqrt()) - 1.0;
    }
    
    // For df = 2, use exact formula: 1 - exp(-x/2)
    if df == 2 {
        return 1.0 - (-x / 2.0).exp();
    }
    
    // For small df (3-10), use series expansion of incomplete gamma
    if df <= 10 {
        let a = df as f64 / 2.0;
        let x_half = x / 2.0;
        
        // Use regularized incomplete gamma function
        let gamma_a = gamma_function(a);
        let incomplete_gamma_val = incomplete_gamma_lower(a, x_half);
        
        return incomplete_gamma_val / gamma_a;
    }
    
    // For larger df, use Wilson-Hilferty transformation (normal approximation)
    let h = 2.0 / (9.0 * df as f64);
    let z = (1.0 - h + ((x / df as f64).powf(1.0/3.0) - 1.0 + h) / h.sqrt()) / h.sqrt();
    
    normal_cdf(z)
}

fn gamma_function(x: f64) -> f64 {
    if x < 0.0 {
        return f64::NAN;
    }
    
    // Handle special cases
    if x == 0.0 {
        return f64::INFINITY;
    }
    
    if x == 1.0 || x == 2.0 {
        return 1.0;
    }
    
    // Use recurrence relation for small values
    if x < 1.0 {
        return gamma_function(x + 1.0) / x;
    }
    
    // For x > 1, use Stirling's approximation with correction terms
    if x > 12.0 {
        let ln_gamma = (x - 0.5) * x.ln() - x + 0.5 * (2.0 * std::f64::consts::PI).ln() 
                      + 1.0 / (12.0 * x) - 1.0 / (360.0 * x.powi(3)) + 1.0 / (1260.0 * x.powi(5));
        return ln_gamma.exp();
    }
    
    // For intermediate values, use Lanczos approximation
    lanczos_gamma(x)
}

fn lanczos_gamma(x: f64) -> f64 {
    // Lanczos coefficients for g = 7
    const G: f64 = 7.0;
    const COEFFS: [f64; 9] = [
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7,
    ];
    
    if x < 0.5 {
        return std::f64::consts::PI / ((std::f64::consts::PI * x).sin() * lanczos_gamma(1.0 - x));
    }
    
    let x = x - 1.0;
    let mut a = COEFFS[0];
    for (i, &coeff) in COEFFS.iter().enumerate().skip(1) {
        a += coeff / (x + i as f64);
    }
    
    let t = x + G + 0.5;
    let sqrt_2pi = (2.0 * std::f64::consts::PI).sqrt();
    
    sqrt_2pi * t.powf(x + 0.5) * (-t).exp() * a
}

fn incomplete_gamma_lower(a: f64, x: f64) -> f64 {
    if x < 0.0 || a <= 0.0 {
        return 0.0;
    }
    
    if x == 0.0 {
        return 0.0;
    }
    
    // For small x, use series expansion
    if x < a + 1.0 {
        return incomplete_gamma_series(a, x);
    } else {
        // For large x, use continued fraction and complement
        let gamma_a = gamma_function(a);
        return gamma_a - incomplete_gamma_continued_fraction(a, x);
    }
}

fn incomplete_gamma_series(a: f64, x: f64) -> f64 {
    let mut sum = 1.0;
    let mut term = 1.0;
    let mut n = 1.0;
    
    // Series: x^a * e^(-x) * sum(x^n / (a+n)!)
    for _ in 0..1000 {
        term *= x / (a + n);
        sum += term;
        
        if term.abs() < 1e-15 * sum.abs() {
            break;
        }
        n += 1.0;
    }
    
    x.powf(a) * (-x).exp() * sum / a
}

fn incomplete_gamma_continued_fraction(a: f64, x: f64) -> f64 {
    // Continued fraction for upper incomplete gamma
    let mut b = x + 1.0 - a;
    let mut c = 1e30;
    let mut d = 1.0 / b;
    let mut h = d;
    
    for i in 1..=1000 {
        let an = -i as f64 * (i as f64 - a);
        b += 2.0;
        d = an * d + b;
        
        if d.abs() < 1e-30 {
            d = 1e-30;
        }
        
        c = b + an / c;
        if c.abs() < 1e-30 {
            c = 1e-30;
        }
        
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        
        if (del - 1.0).abs() < 1e-15 {
            break;
        }
    }
    
    x.powf(a) * (-x).exp() * h
}
    if x <= 0.0 {
        return 0.0;
    }
    
    // For small df, use approximation
    if df <= 3 {
        let half_df = df as f64 / 2.0;
        let gamma_half_df = gamma(half_df);
        let incomplete_gamma = incomplete_gamma(half_df, x / 2.0);
        incomplete_gamma / gamma_half_df
    } else {
        // Normal approximation for larger df
        let mean = df as f64;
        let variance = 2.0 * df as f64;
        let z = (x - mean) / variance.sqrt();
        normal_cdf(z)
    }
}

fn gamma(x: f64) -> f64 {
    // Stirling's approximation for gamma function
    if x < 1.0 {
        return gamma(x + 1.0) / x;
    }
    
    (2.0 * std::f64::consts::PI / x).sqrt() * (x / std::f64::consts::E).powf(x)
}

fn incomplete_gamma(a: f64, x: f64) -> f64 {
    // Simplified incomplete gamma function
    if x == 0.0 {
        return 0.0;
    }
    
    // Series expansion for small x
    let mut sum = 1.0;
    let mut term = 1.0;
    let mut n = 1.0;
    
    for _ in 0..100 {
        term *= x / (a + n - 1.0);
        sum += term;
        if term.abs() < 1e-10 {
            break;
        }
        n += 1.0;
    }
    
    x.powf(a) * (-x).exp() * sum / a
}

impl EnhancedPerformanceTracker {
    /// Create new enhanced performance tracker
    pub fn new() -> Self {
        Self {
            wall_clock_times: HashMap::new(),
            cpu_times: HashMap::new(),
            field_operations: FieldOperationsCounter::default(),
            memory_tracker: MemoryUsageTracker::default(),
            complexity_verifier: ComplexityVerifier::new(),
            baselines: PerformanceBaselines::new(),
            alerts: Vec::new(),
        }
    }
    
    /// Start tracking an operation
    pub fn start_operation(&mut self, operation: &str) -> OperationTracker {
        OperationTracker::new(operation.to_string())
    }
    
    /// Record operation completion
    pub fn record_operation(&mut self, tracker: OperationTracker) {
        let duration = tracker.elapsed();
        
        self.wall_clock_times
            .entry(tracker.operation.clone())
            .or_insert_with(Vec::new)
            .push(duration);
        
        // Check for performance alerts
        self.check_performance_alerts(&tracker.operation, duration);
    }
    
    /// Record field operations
    pub fn record_field_operations(&mut self, operation_type: &str, count: u64) {
        *self.field_operations.operations_by_type
            .entry(operation_type.to_string())
            .or_insert(0) += count;
        
        self.field_operations.total_operations += count;
        
        // Update operations per second
        self.update_operations_rate();
    }
    
    /// Record memory allocation
    pub fn record_memory_allocation(&mut self, component: &str, size: usize, operation: &str) {
        self.memory_tracker.current_usage += size;
        self.memory_tracker.peak_usage = self.memory_tracker.peak_usage.max(self.memory_tracker.current_usage);
        
        *self.memory_tracker.usage_by_component
            .entry(component.to_string())
            .or_insert(0) += size;
        
        self.memory_tracker.allocation_events.push(AllocationEvent {
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
            size,
            component: component.to_string(),
            operation: operation.to_string(),
        });
        
        // Add to timeline
        self.memory_tracker.usage_timeline.push((
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
            self.memory_tracker.current_usage,
        ));
    }
    
    /// Record memory deallocation
    pub fn record_memory_deallocation(&mut self, component: &str, size: usize) {
        self.memory_tracker.current_usage = self.memory_tracker.current_usage.saturating_sub(size);
        
        if let Some(usage) = self.memory_tracker.usage_by_component.get_mut(component) {
            *usage = usage.saturating_sub(size);
        }
        
        // Add to timeline
        self.memory_tracker.usage_timeline.push((
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
            self.memory_tracker.current_usage,
        ));
    }
    
    /// Verify complexity bounds
    pub fn verify_complexity_bounds(&mut self, input_size: usize, measured_time: f64, measured_space: usize) {
        self.complexity_verifier.time_measurements.push((input_size, measured_time));
        self.complexity_verifier.space_measurements.push((input_size, measured_space));
        
        // Check against theoretical bounds
        self.check_complexity_violations(input_size, measured_time, measured_space);
    }
    
    /// Generate performance report
    pub fn generate_report(&self) -> PerformanceReport {
        PerformanceReport {
            timing_analysis: self.analyze_timing_performance(),
            memory_analysis: self.analyze_memory_performance(),
            field_operations_analysis: self.field_operations.clone(),
            complexity_analysis: self.complexity_verifier.verification_results.clone(),
            alerts: self.alerts.clone(),
            recommendations: self.generate_performance_recommendations(),
        }
    }
    
    /// Check for performance alerts
    fn check_performance_alerts(&mut self, operation: &str, duration: u64) {
        if let Some(baseline) = self.baselines.baseline_times.get(operation) {
            let duration_ms = duration as f64 / 1_000_000.0;
            let baseline_ms = *baseline;
            
            if duration_ms > baseline_ms * 2.0 {
                self.alerts.push(PerformanceAlert {
                    alert_type: AlertType::PerformanceRegression,
                    message: format!("Operation {} took {:.2}ms, baseline is {:.2}ms", operation, duration_ms, baseline_ms),
                    severity: SeverityLevel::Warning,
                    timestamp: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64,
                    component: operation.to_string(),
                    metric_value: duration_ms,
                    threshold: baseline_ms * 2.0,
                });
            }
        }
    }
    
    /// Update operations per second rate
    fn update_operations_rate(&mut self) {
        // Simple rate calculation - could be improved with sliding window
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        
        // Placeholder implementation
        self.field_operations.operations_per_second = self.field_operations.total_operations as f64 / now.max(1.0);
    }
    
    /// Check for complexity violations
    fn check_complexity_violations(&mut self, input_size: usize, measured_time: f64, measured_space: usize) {
        // Check time complexity bounds
        for (bound_name, bound_class) in &self.complexity_verifier.theoretical_bounds.time_bounds {
            let expected_time = self.evaluate_complexity_bound(bound_class, input_size);
            if measured_time > expected_time * 2.0 { // 2x tolerance
                self.complexity_verifier.violations.push(ComplexityViolation {
                    bound_type: "time".to_string(),
                    expected_bound: bound_class.clone(),
                    measured_complexity: format!("O({:.2})", measured_time / input_size as f64),
                    violation_factor: measured_time / expected_time,
                    input_size,
                });
            }
        }
        
        // Check space complexity bounds
        for (bound_name, bound_class) in &self.complexity_verifier.theoretical_bounds.space_bounds {
            let expected_space = self.evaluate_space_bound(bound_class, input_size) as f64;
            if measured_space as f64 > expected_space * 2.0 { // 2x tolerance
                self.complexity_verifier.violations.push(ComplexityViolation {
                    bound_type: "space".to_string(),
                    expected_bound: bound_class.clone(),
                    measured_complexity: format!("O({})", measured_space),
                    violation_factor: measured_space as f64 / expected_space,
                    input_size,
                });
            }
        }
    }
    
    /// Evaluate complexity bound for given input size
    fn evaluate_complexity_bound(&self, bound_class: &str, n: usize) -> f64 {
        match bound_class {
            "O(1)" => 1.0,
            "O(n)" => n as f64,
            "O(n log n)" => n as f64 * (n as f64).log2(),
            "O(n^2)" => (n * n) as f64,
            "O(2^n)" => 2.0_f64.powi(n as i32),
            _ => n as f64, // Default to linear
        }
    }
    
    /// Evaluate space bound for given input size
    fn evaluate_space_bound(&self, bound_class: &str, n: usize) -> usize {
        match bound_class {
            "O(1)" => 1,
            "O(log n)" => (n as f64).log2().ceil() as usize,
            "O(n)" => n,
            "O(n^(1/k))" => (n as f64).powf(1.0/3.0).ceil() as usize, // Assume k=3 for example
            "O(2^n)" => 1 << n.min(20), // Cap to prevent overflow
            _ => n, // Default to linear
        }
    }
    
    /// Analyze timing performance
    fn analyze_timing_performance(&self) -> TimingPerformanceAnalysis {
        let mut analysis = TimingPerformanceAnalysis {
            operation_statistics: HashMap::new(),
            performance_trends: HashMap::new(),
            bottlenecks: Vec::new(),
        };
        
        for (operation, times) in &self.wall_clock_times {
            if !times.is_empty() {
                let mean = times.iter().sum::<u64>() as f64 / times.len() as f64;
                let variance = times.iter()
                    .map(|&t| {
                        let diff = t as f64 - mean;
                        diff * diff
                    })
                    .sum::<f64>() / times.len() as f64;
                let std_dev = variance.sqrt();
                
                analysis.operation_statistics.insert(operation.clone(), OperationStatistics {
                    mean_time_ns: mean,
                    std_dev_ns: std_dev,
                    min_time_ns: *times.iter().min().unwrap() as f64,
                    max_time_ns: *times.iter().max().unwrap() as f64,
                    sample_count: times.len(),
                });
                
                // Identify bottlenecks (operations taking > 10ms on average)
                if mean > 10_000_000.0 {
                    analysis.bottlenecks.push(PerformanceBottleneck {
                        operation: operation.clone(),
                        average_time_ns: mean,
                        impact_score: mean / 1_000_000.0, // Convert to ms for score
                        recommendation: format!("Optimize {} operation", operation),
                    });
                }
            }
        }
        
        analysis
    }
    
    /// Analyze memory performance
    fn analyze_memory_performance(&self) -> MemoryPerformanceAnalysis {
        MemoryPerformanceAnalysis {
            peak_usage: self.memory_tracker.peak_usage,
            current_usage: self.memory_tracker.current_usage,
            usage_by_component: self.memory_tracker.usage_by_component.clone(),
            efficiency_metrics: self.memory_tracker.efficiency_metrics.clone(),
            memory_leaks: self.detect_memory_leaks(),
            fragmentation_analysis: self.analyze_memory_fragmentation(),
        }
    }
    
    /// Detect potential memory leaks
    fn detect_memory_leaks(&self) -> Vec<MemoryLeak> {
        let mut leaks = Vec::new();
        
        // Simple heuristic: components with high allocation but low deallocation
        for (component, &usage) in &self.memory_tracker.usage_by_component {
            if usage > 1_000_000 { // > 1MB
                leaks.push(MemoryLeak {
                    component: component.clone(),
                    estimated_leak_size: usage,
                    confidence: 0.7, // Medium confidence
                    description: format!("Component {} has high memory usage: {} bytes", component, usage),
                });
            }
        }
        
        leaks
    }
    
    /// Analyze memory fragmentation
    fn analyze_memory_fragmentation(&self) -> FragmentationAnalysis {
        // Simplified fragmentation analysis
        let total_allocated = self.memory_tracker.usage_by_component.values().sum::<usize>();
        let fragmentation_ratio = if total_allocated > 0 {
            1.0 - (self.memory_tracker.current_usage as f64 / total_allocated as f64)
        } else {
            0.0
        };
        
        FragmentationAnalysis {
            fragmentation_ratio,
            wasted_space: total_allocated.saturating_sub(self.memory_tracker.current_usage),
            recommendations: if fragmentation_ratio > 0.2 {
                vec!["Consider memory pool allocation".to_string(), "Implement garbage collection".to_string()]
            } else {
                vec![]
            },
        }
    }
    
    /// Generate performance recommendations
    fn generate_performance_recommendations(&self) -> Vec<PerformanceRecommendation> {
        let mut recommendations = Vec::new();
        
        // Timing recommendations
        for (operation, times) in &self.wall_clock_times {
            if !times.is_empty() {
                let mean = times.iter().sum::<u64>() as f64 / times.len() as f64;
                if mean > 50_000_000.0 { // > 50ms
                    recommendations.push(PerformanceRecommendation {
                        category: "Timing".to_string(),
                        priority: RecommendationPriority::High,
                        description: format!("Operation {} is slow (avg: {:.2}ms)", operation, mean / 1_000_000.0),
                        impact: PerformanceImpact::High,
                        actions: vec![
                            "Profile the operation for bottlenecks".to_string(),
                            "Consider algorithmic optimizations".to_string(),
                            "Implement caching if applicable".to_string(),
                        ],
                    });
                }
            }
        }
        
        // Memory recommendations
        if self.memory_tracker.peak_usage > 100_000_000 { // > 100MB
            recommendations.push(PerformanceRecommendation {
                category: "Memory".to_string(),
                priority: RecommendationPriority::Medium,
                description: format!("High peak memory usage: {:.2}MB", self.memory_tracker.peak_usage as f64 / 1_000_000.0),
                impact: PerformanceImpact::Medium,
                actions: vec![
                    "Implement streaming algorithms".to_string(),
                    "Use memory pools for frequent allocations".to_string(),
                    "Consider data structure optimizations".to_string(),
                ],
            });
        }
        
        recommendations
    }
}

impl ComplexityVerifier {
    pub fn new() -> Self {
        Self {
            time_measurements: Vec::new(),
            space_measurements: Vec::new(),
            theoretical_bounds: TheoreticalBounds {
                time_bounds: [
                    ("classical_sumcheck".to_string(), "O(n)".to_string()),
                    ("multilinear_sumcheck".to_string(), "O(k*n)".to_string()),
                    ("product_sumcheck".to_string(), "O(n*(log log n + k))".to_string()),
                ].iter().cloned().collect(),
                space_bounds: [
                    ("classical_sumcheck".to_string(), "O(n)".to_string()),
                    ("multilinear_sumcheck".to_string(), "O(n^(1/k))".to_string()),
                    ("product_sumcheck".to_string(), "O(n^(1/k))".to_string()),
                ].iter().cloned().collect(),
                operation_bounds: HashMap::new(),
            },
            verification_results: ComplexityVerificationResults {
                time_verification: HashMap::new(),
                space_verification: HashMap::new(),
                overall_compliance: true,
                confidence_level: 0.95,
            },
            violations: Vec::new(),
        }
    }
}

impl PerformanceBaselines {
    pub fn new() -> Self {
        Self {
            baseline_times: HashMap::new(),
            baseline_memory: HashMap::new(),
            baseline_operations: HashMap::new(),
        }
    }
}

/// Operation tracker for measuring individual operations
pub struct OperationTracker {
    operation: String,
    start_time: Instant,
}

impl OperationTracker {
    pub fn new(operation: String) -> Self {
        Self {
            operation,
            start_time: Instant::now(),
        }
    }
    
    pub fn elapsed(&self) -> u64 {
        self.start_time.elapsed().as_nanos() as u64
    }
}

// Performance analysis result structures

#[derive(Clone, Debug)]
pub struct PerformanceReport {
    pub timing_analysis: TimingPerformanceAnalysis,
    pub memory_analysis: MemoryPerformanceAnalysis,
    pub field_operations_analysis: FieldOperationsCounter,
    pub complexity_analysis: ComplexityVerificationResults,
    pub alerts: Vec<PerformanceAlert>,
    pub recommendations: Vec<PerformanceRecommendation>,
}

#[derive(Clone, Debug)]
pub struct TimingPerformanceAnalysis {
    pub operation_statistics: HashMap<String, OperationStatistics>,
    pub performance_trends: HashMap<String, Vec<f64>>,
    pub bottlenecks: Vec<PerformanceBottleneck>,
}

#[derive(Clone, Debug)]
pub struct OperationStatistics {
    pub mean_time_ns: f64,
    pub std_dev_ns: f64,
    pub min_time_ns: f64,
    pub max_time_ns: f64,
    pub sample_count: usize,
}

#[derive(Clone, Debug)]
pub struct PerformanceBottleneck {
    pub operation: String,
    pub average_time_ns: f64,
    pub impact_score: f64,
    pub recommendation: String,
}

#[derive(Clone, Debug)]
pub struct MemoryPerformanceAnalysis {
    pub peak_usage: usize,
    pub current_usage: usize,
    pub usage_by_component: HashMap<String, usize>,
    pub efficiency_metrics: MemoryEfficiencyMetrics,
    pub memory_leaks: Vec<MemoryLeak>,
    pub fragmentation_analysis: FragmentationAnalysis,
}

#[derive(Clone, Debug)]
pub struct MemoryLeak {
    pub component: String,
    pub estimated_leak_size: usize,
    pub confidence: f64,
    pub description: String,
}

#[derive(Clone, Debug)]
pub struct FragmentationAnalysis {
    pub fragmentation_ratio: f64,
    pub wasted_space: usize,
    pub recommendations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct PerformanceRecommendation {
    pub category: String,
    pub priority: RecommendationPriority,
    pub description: String,
    pub impact: PerformanceImpact,
    pub actions: Vec<String>,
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
            // Simple implementation - not used in these tests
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
    fn test_sumcheck_language_creation() {
        let language = SumcheckLanguage::<TestField>::new(3, 2);
        assert_eq!(language.num_variables(), 3);
        assert_eq!(language.num_polynomials(), 2);
        assert_eq!(language.hypercube_size(), 8);
    }
    
    #[test]
    fn test_sumcheck_language_membership() {
        let language = SumcheckLanguage::<TestField>::new(2, 1);
        
        // Create a simple polynomial: p(x1, x2) = x1 + x2
        let evaluations = vec![
            TestField::from(0u64), // p(0,0) = 0
            TestField::from(1u64), // p(0,1) = 1  
            TestField::from(1u64), // p(1,0) = 1
            TestField::from(2u64), // p(1,1) = 2
        ];
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Compute expected sum: 0 + 1 + 1 + 2 = 4
        let expected_sum = TestField::from(4u64);
        
        let is_member = language.verify_membership(&[poly], expected_sum).unwrap();
        assert!(is_member);
        
        // Test with wrong sum
        let wrong_sum = TestField::from(5u64);
        let is_member = language.verify_membership(&[poly], wrong_sum).unwrap();
        assert!(!is_member);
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
    fn test_classical_sumcheck_prover_creation() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let language = SumcheckLanguage::<TestField>::new(2, 1);
        
        // Create polynomial
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
        ];
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        let poly_access = Box::new(SimplePolynomialAccess { poly });
        
        let prover = ClassicalSumcheckProver::new(vec![poly_access], language, &mut rng);
        assert!(prover.is_ok());
        
        let prover = prover.unwrap();
        assert_eq!(prover.current_round(), 1);
        assert!(prover.challenges().is_empty());
        assert!(!prover.is_complete());
    }
    
    #[test]
    fn test_classical_sumcheck_verifier_creation() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let language = SumcheckLanguage::<TestField>::new(2, 1);
        let claimed_sum = TestField::from(10u64);
        
        // Create polynomial oracle
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
        ];
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        let poly_oracle = Box::new(SimplePolynomialAccess { poly });
        
        let verifier = ClassicalSumcheckVerifier::new(vec![poly_oracle], language, claimed_sum, &mut rng);
        assert!(verifier.is_ok());
        
        let verifier = verifier.unwrap();
        assert_eq!(verifier.current_round(), 1);
        assert_eq!(verifier.current_sum(), claimed_sum);
        assert!(verifier.challenges().is_empty());
        assert!(!verifier.is_complete());
    }
    
    #[test]
    fn test_protocol_execution_simple() {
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
    
    #[test]
    fn test_soundness_error_bound() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let language = SumcheckLanguage::<TestField>::new(3, 2); // n=3, d=2
        let claimed_sum = TestField::zero();
        
        // Create dummy polynomials
        let poly1 = MultilinearPolynomial::new(vec![TestField::zero(); 8], 3).unwrap();
        let poly2 = MultilinearPolynomial::new(vec![TestField::zero(); 8], 3).unwrap();
        
        let oracle1 = Box::new(SimplePolynomialAccess { poly: poly1 });
        let oracle2 = Box::new(SimplePolynomialAccess { poly: poly2 });
        
        let verifier = ClassicalSumcheckVerifier::new(vec![oracle1, oracle2], language, claimed_sum, &mut rng).unwrap();
        
        let error_bound = verifier.soundness_error_bound();
        
        // Error bound should be n*d/|F| = 3*2/|F| = 6/|F|
        // For a large field, this should be very small
        assert!(error_bound > 0.0);
        assert!(error_bound < 1.0);
    }
    
    #[test]
    fn test_protocol_transcript() {
        let language = SumcheckLanguage::<TestField>::new(2, 1);
        let claimed_sum = TestField::from(5u64);
        
        let mut transcript = ProtocolTranscript::new(language, claimed_sum);
        
        // Add some entries
        let entry1 = TranscriptEntry {
            round: 1,
            message_type: MessageType::ProverMessage,
            content: TranscriptContent::RoundPolynomial(
                UnivariatePolynomial::new(vec![TestField::from(1u64), TestField::from(2u64)])
            ),
            timestamp: 1000,
        };
        
        let entry2 = TranscriptEntry {
            round: 1,
            message_type: MessageType::VerifierChallenge,
            content: TranscriptContent::Challenge(TestField::from(3u64)),
            timestamp: 2000,
        };
        
        transcript.add_entry(entry1);
        transcript.add_entry(entry2);
        
        // Finalize
        let performance = ProtocolPerformance::default();
        transcript.finalize(true, performance);
        
        assert_eq!(transcript.entries.len(), 2);
        assert_eq!(transcript.result, Some(true));
        assert!(transcript.verify_integrity());
    }
}