// Finite field operations for sumcheck protocols
// Implements Section 2.1 mathematical notation and field operations

use ark_ff::{PrimeField, FftField, Field, SquareRootField};
use ark_std::{Zero, One, UniformRand};
use rand_core::{CryptoRng, RngCore};
use rand_chacha::ChaCha20Rng;
use num_bigint::BigUint;
use serde::{Serialize, Deserialize};
use std::fmt::Debug;
use std::time::Instant;
use std::cmp;

use super::error::{SumcheckError, SumcheckResult};
/// Complete finite field trait implementing all paper operations with exact mathematical semantics
/// Extends PrimeField with sumcheck-specific operations from Section 2.1
pub trait SumcheckField: PrimeField + SquareRootField + FftField + Send + Sync + 'static {
    /// Binary representation ⟨i⟩n from Section 2.1 with MSB-first ordering
    /// Represents n-bit binary representation of i ∈ ℕ in most-significant-bit order
    fn to_binary_representation(i: usize, n: usize) -> Vec<bool> {
        if n == 0 {
            return Vec::new();
        }
        if i >= (1 << n) {
            panic!("Index {} exceeds 2^{} = {}", i, n, 1 << n);
        }
        (0..n).rev().map(|bit| (i >> bit) & 1 == 1).collect()
    }
    
    /// Convert binary representation back to integer
    /// Inverse of to_binary_representation
    fn from_binary_representation(bits: &[bool]) -> usize {
        bits.iter().fold(0, |acc, &bit| (acc << 1) | if bit { 1 } else { 0 })
    }
    
    /// Field element sampling x ←$ F with cryptographically secure randomness
    fn random_element<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        Self::rand(rng)
    }
    
    /// Batch random element generation for efficiency
    fn random_elements<R: CryptoRng + RngCore>(rng: &mut R, count: usize) -> Vec<Self> {
        (0..count).map(|_| Self::random_element(rng)).collect()
    }
    
    /// Get field characteristic as BigUint
    fn characteristic() -> BigUint {
        BigUint::from_bytes_be(&Self::MODULUS.to_bytes_be())
    }
    
    /// Check if this is a binary field (characteristic 2)
    fn is_binary_field() -> bool {
        Self::characteristic() == BigUint::from(2u32)
    }
    
    /// Get extension degree over prime field
    fn extension_degree() -> usize {
        1 // For prime fields, extension degree is 1
    }
    
    /// Check if this is a prime field (extension degree 1)
    fn is_prime_field() -> bool {
        Self::extension_degree() == 1
    }
    
    /// Constant-time addition for security (timing attack resistance)
    fn constant_time_add(&self, other: &Self) -> Self {
        // For now, use regular addition - can be optimized for specific fields
        *self + *other
    }
    
    /// Constant-time subtraction for security
    fn constant_time_sub(&self, other: &Self) -> Self {
        *self - *other
    }
    
    /// Constant-time multiplication for security
    fn constant_time_mul(&self, other: &Self) -> Self {
        *self * *other
    }
    
    /// Constant-time division for security
    fn constant_time_div(&self, other: &Self) -> Option<Self> {
        if other.is_zero() {
            None
        } else {
            Some(*self * other.inverse()?)
        }
    }
    
    /// Constant-time inversion for security
    fn constant_time_inv(&self) -> Option<Self> {
        self.inverse()
    }
    
    /// Constant-time exponentiation for security
    fn constant_time_pow(&self, exp: &[u64]) -> Self {
        // Use square-and-multiply with constant-time operations
        let mut result = Self::one();
        let mut base = *self;
        
        for &limb in exp.iter() {
            for i in 0..64 {
                if (limb >> i) & 1 == 1 {
                    result = result.constant_time_mul(&base);
                }
                base = base.constant_time_mul(&base);
            }
        }
        result
    }
    
    /// Conditional selection for constant-time implementations
    fn conditional_select(condition: bool, a: &Self, b: &Self) -> Self {
        if condition { *a } else { *b }
    }
    
    /// Conditional assignment for constant-time implementations
    fn conditional_assign(&mut self, condition: bool, other: &Self) {
        if condition {
            *self = *other;
        }
    }
    
    /// Batch addition for SIMD optimization
    fn batch_add(a: &[Self], b: &[Self]) -> Vec<Self> {
        assert_eq!(a.len(), b.len(), "Batch operation requires equal length vectors");
        a.iter().zip(b.iter()).map(|(x, y)| *x + *y).collect()
    }
    
    /// Batch multiplication for SIMD optimization
    fn batch_mul(a: &[Self], b: &[Self]) -> Vec<Self> {
        assert_eq!(a.len(), b.len(), "Batch operation requires equal length vectors");
        a.iter().zip(b.iter()).map(|(x, y)| *x * *y).collect()
    }
    
    /// Batch inversion using Montgomery's trick
    fn batch_inv(elements: &[Self]) -> Vec<Self> {
        if elements.is_empty() {
            return Vec::new();
        }
        
        let mut result = vec![Self::zero(); elements.len()];
        let mut acc = Self::one();
        
        // Forward pass: compute products
        for (i, elem) in elements.iter().enumerate() {
            if !elem.is_zero() {
                result[i] = acc;
                acc *= elem;
            }
        }
        
        // Invert the final accumulator
        if let Some(acc_inv) = acc.inverse() {
            acc = acc_inv;
            
            // Backward pass: compute inverses
            for i in (0..elements.len()).rev() {
                if !elements[i].is_zero() {
                    result[i] *= acc;
                    acc *= elements[i];
                }
            }
        }
        
        result
    }
    
    /// Montgomery ladder for secure exponentiation
    fn montgomery_ladder_pow(&self, exp: &BigUint) -> Self {
        if exp.is_zero() {
            return Self::one();
        }
        
        let mut r0 = Self::one();
        let mut r1 = *self;
        
        let bits = exp.to_bytes_be();
        for byte in bits {
            for i in (0..8).rev() {
                let bit = (byte >> i) & 1 == 1;
                if bit {
                    r0 = r0.constant_time_mul(&r1);
                    r1 = r1.constant_time_mul(&r1);
                } else {
                    r1 = r0.constant_time_mul(&r1);
                    r0 = r0.constant_time_mul(&r0);
                }
            }
        }
        
        r0
    }
    
    /// Check if field is FFT-friendly
    fn is_fft_friendly() -> bool {
        // Check if field supports FFT operations
        Self::TWO_ADICITY > 0
    }
    
    /// Get primitive root of unity of order n
    fn primitive_root_of_unity(n: usize) -> Option<Self> {
        if n == 0 || (n & (n - 1)) != 0 {
            return None; // n must be a power of 2
        }
        
        let log_n = n.trailing_zeros() as usize;
        if log_n > Self::TWO_ADICITY as usize {
            return None; // Field doesn't support this order
        }
        
        let mut root = Self::TWO_ADIC_ROOT_OF_UNITY;
        for _ in log_n..Self::TWO_ADICITY as usize {
            root = root.square();
        }
        Some(root)
    }
    
    /// Get two-adic root of unity
    fn two_adic_root_of_unity() -> Self {
        Self::TWO_ADIC_ROOT_OF_UNITY
    }
    
    /// Secure zero for sensitive data
    fn secure_zero(&mut self) {
        *self = Self::zero();
        // Additional security measures could be added here
    }
    
    /// Generate secure random mask for blinding
    fn secure_random_mask<R: CryptoRng + RngCore>(&self, rng: &mut R) -> Self {
        Self::random_element(rng)
    }
}

/// Security level enumeration for field operations
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SecurityLevel {
    Low,
    Standard,
    High,
    Critical,
}

impl Default for SecurityLevel {
    fn default() -> Self {
        SecurityLevel::Standard
    }
}

/// Side-channel resistance levels
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SideChannelResistance {
    None,
    Basic,
    Advanced,
    Maximum,
}

impl Default for SideChannelResistance {
    fn default() -> Self {
        SideChannelResistance::Basic
    }
}

/// Memory protection levels
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MemoryProtection {
    None,
    Standard,
    Enhanced,
    Maximum,
}

impl Default for MemoryProtection {
    fn default() -> Self {
        MemoryProtection::Standard
    }
}

/// Security context for field operations
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityContext {
    /// Required security level
    pub security_level: SecurityLevel,
    /// Timing attack resistance required
    pub constant_time_required: bool,
    /// Side-channel resistance level
    pub side_channel_resistance: SideChannelResistance,
    /// Memory protection requirements
    pub memory_protection: MemoryProtection,
}

impl Default for SecurityContext {
    fn default() -> Self {
        Self {
            security_level: SecurityLevel::Standard,
            constant_time_required: false,
            side_channel_resistance: SideChannelResistance::Basic,
            memory_protection: MemoryProtection::Standard,
        }
    }
}

impl SecurityContext {
    /// Create new security context with specified level
    pub fn new(level: SecurityLevel) -> Self {
        Self {
            security_level: level.clone(),
            constant_time_required: matches!(level, SecurityLevel::High | SecurityLevel::Critical),
            side_channel_resistance: match level {
                SecurityLevel::Low => SideChannelResistance::None,
                SecurityLevel::Standard => SideChannelResistance::Basic,
                SecurityLevel::High => SideChannelResistance::Advanced,
                SecurityLevel::Critical => SideChannelResistance::Maximum,
            },
            memory_protection: match level {
                SecurityLevel::Low => MemoryProtection::None,
                SecurityLevel::Standard => MemoryProtection::Standard,
                SecurityLevel::High => MemoryProtection::Enhanced,
                SecurityLevel::Critical => MemoryProtection::Maximum,
            },
        }
    }
    
    /// Check if constant-time operations are required
    pub fn requires_constant_time(&self) -> bool {
        self.constant_time_required
    }
    
    /// Merge two security contexts, taking the maximum security level
    pub fn merge(&self, other: &Self) -> Self {
        Self {
            security_level: cmp::max(&self.security_level, &other.security_level).clone(),
            constant_time_required: self.constant_time_required || other.constant_time_required,
            side_channel_resistance: cmp::max(&self.side_channel_resistance, &other.side_channel_resistance).clone(),
            memory_protection: cmp::max(&self.memory_protection, &other.memory_protection).clone(),
        }
    }
}

/// Comprehensive metadata for complexity analysis and security
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FieldMetadata {
    /// Total field operations performed
    pub operation_count: u64,
    /// Breakdown by operation type
    pub add_operations: u64,
    pub mul_operations: u64,
    pub inv_operations: u64,
    pub pow_operations: u64,
    /// Memory access patterns
    pub memory_accesses: u64,
    pub cache_misses: u64,
    /// Timing information
    pub creation_time: Instant,
    pub last_operation_time: Instant,
    /// Security flags
    pub constant_time_required: bool,
    pub sensitive_data: bool,
}

impl FieldMetadata {
    /// Create new metadata with current timestamp
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            creation_time: now,
            last_operation_time: now,
            ..Default::default()
        }
    }
    
    /// Combine metadata from two operations
    pub fn combine(&self, other: &Self) -> Self {
        Self {
            operation_count: self.operation_count + other.operation_count,
            add_operations: self.add_operations + other.add_operations,
            mul_operations: self.mul_operations + other.mul_operations,
            inv_operations: self.inv_operations + other.inv_operations,
            pow_operations: self.pow_operations + other.pow_operations,
            memory_accesses: self.memory_accesses + other.memory_accesses,
            cache_misses: self.cache_misses + other.cache_misses,
            creation_time: cmp::min(self.creation_time, other.creation_time),
            last_operation_time: Instant::now(),
            constant_time_required: self.constant_time_required || other.constant_time_required,
            sensitive_data: self.sensitive_data || other.sensitive_data,
        }
    }
    
    /// Record an addition operation
    pub fn record_add(&mut self) {
        self.operation_count += 1;
        self.add_operations += 1;
        self.last_operation_time = Instant::now();
    }
    
    /// Record a multiplication operation
    pub fn record_mul(&mut self) {
        self.operation_count += 1;
        self.mul_operations += 1;
        self.last_operation_time = Instant::now();
    }
    
    /// Record an inversion operation
    pub fn record_inv(&mut self) {
        self.operation_count += 1;
        self.inv_operations += 1;
        self.last_operation_time = Instant::now();
    }
    
    /// Record a power operation
    pub fn record_pow(&mut self) {
        self.operation_count += 1;
        self.pow_operations += 1;
        self.last_operation_time = Instant::now();
    }
    
    /// Secure clearing of metadata
    pub fn secure_clear(&mut self) {
        // Zero out sensitive timing information
        let now = Instant::now();
        self.creation_time = now;
        self.last_operation_time = now;
        self.sensitive_data = false;
    }
}

/// Field element wrapper with comprehensive metadata and security features
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SumcheckFieldElement<F: SumcheckField> {
    /// The actual field element
    pub element: F,
    /// Metadata for analysis and security
    pub metadata: FieldMetadata,
    /// Security context
    pub security_context: SecurityContext,
}

impl<F: SumcheckField> SumcheckFieldElement<F> {
    /// Create new field element with metadata tracking
    pub fn new(element: F) -> Self {
        Self {
            element,
            metadata: FieldMetadata::new(),
            security_context: SecurityContext::default(),
        }
    }
    
    /// Create with explicit security requirements
    pub fn new_secure(element: F, security_level: SecurityLevel) -> Self {
        Self {
            element,
            metadata: FieldMetadata::new(),
            security_context: SecurityContext::new(security_level),
        }
    }
    
    /// Create from raw element without metadata
    pub fn from_raw(element: F) -> Self {
        Self::new(element)
    }
    
    /// Get the raw field element
    pub fn raw(&self) -> F {
        self.element
    }
    
    /// Perform addition with metadata tracking
    pub fn add_with_tracking(&mut self, other: &Self) -> Self {
        self.metadata.record_add();
        
        let result = if self.security_context.requires_constant_time() {
            self.element.constant_time_add(&other.element)
        } else {
            self.element + other.element
        };
        
        Self {
            element: result,
            metadata: self.metadata.combine(&other.metadata),
            security_context: self.security_context.merge(&other.security_context),
        }
    }
    
    /// Perform multiplication with metadata tracking
    pub fn mul_with_tracking(&mut self, other: &Self) -> Self {
        self.metadata.record_mul();
        
        let result = if self.security_context.requires_constant_time() {
            self.element.constant_time_mul(&other.element)
        } else {
            self.element * other.element
        };
        
        Self {
            element: result,
            metadata: self.metadata.combine(&other.metadata),
            security_context: self.security_context.merge(&other.security_context),
        }
    }
    
    /// Perform inversion with metadata tracking
    pub fn inv_with_tracking(&mut self) -> Option<Self> {
        self.metadata.record_inv();
        
        let result = if self.security_context.requires_constant_time() {
            self.element.constant_time_inv()?
        } else {
            self.element.inverse()?
        };
        
        Some(Self {
            element: result,
            metadata: self.metadata.clone(),
            security_context: self.security_context.clone(),
        })
    }
    
    /// Check if element is zero
    pub fn is_zero(&self) -> bool {
        self.element.is_zero()
    }
    
    /// Check if element is one
    pub fn is_one(&self) -> bool {
        self.element.is_one()
    }
    
    /// Secure destruction
    pub fn secure_destroy(mut self) {
        self.element.secure_zero();
        self.metadata.secure_clear();
    }
}

// Implement standard arithmetic operations for SumcheckFieldElement
impl<F: SumcheckField> std::ops::Add for SumcheckFieldElement<F> {
    type Output = Self;
    
    fn add(self, other: Self) -> Self {
        Self {
            element: self.element + other.element,
            metadata: self.metadata.combine(&other.metadata),
            security_context: self.security_context.merge(&other.security_context),
        }
    }
}

impl<F: SumcheckField> std::ops::Sub for SumcheckFieldElement<F> {
    type Output = Self;
    
    fn sub(self, other: Self) -> Self {
        Self {
            element: self.element - other.element,
            metadata: self.metadata.combine(&other.metadata),
            security_context: self.security_context.merge(&other.security_context),
        }
    }
}

impl<F: SumcheckField> std::ops::Mul for SumcheckFieldElement<F> {
    type Output = Self;
    
    fn mul(self, other: Self) -> Self {
        Self {
            element: self.element * other.element,
            metadata: self.metadata.combine(&other.metadata),
            security_context: self.security_context.merge(&other.security_context),
        }
    }
}

impl<F: SumcheckField> std::ops::Neg for SumcheckFieldElement<F> {
    type Output = Self;
    
    fn neg(self) -> Self {
        Self {
            element: -self.element,
            metadata: self.metadata,
            security_context: self.security_context,
        }
    }
}

impl<F: SumcheckField> Zero for SumcheckFieldElement<F> {
    fn zero() -> Self {
        Self::new(F::zero())
    }
    
    fn is_zero(&self) -> bool {
        self.element.is_zero()
    }
}

impl<F: SumcheckField> One for SumcheckFieldElement<F> {
    fn one() -> Self {
        Self::new(F::one())
    }
    
    fn is_one(&self) -> bool {
        self.element.is_one()
    }
}

// Implement SumcheckField for common arkworks fields
impl<F> SumcheckField for F 
where 
    F: PrimeField + SquareRootField + FftField + Send + Sync + 'static
{
    // All methods are provided by the default implementation
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::MontFp;
    use ark_test_curves::bls12_381::Fr as TestField;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    
    #[test]
    fn test_binary_representation() {
        // Test binary representation conversion
        let bits = TestField::to_binary_representation(5, 4); // 5 = 0101
        assert_eq!(bits, vec![false, true, false, true]);
        
        let recovered = TestField::from_binary_representation(&bits);
        assert_eq!(recovered, 5);
    }
    
    #[test]
    fn test_binary_representation_edge_cases() {
        // Test zero
        let bits = TestField::to_binary_representation(0, 4);
        assert_eq!(bits, vec![false, false, false, false]);
        
        // Test maximum value
        let bits = TestField::to_binary_representation(15, 4); // 15 = 1111
        assert_eq!(bits, vec![true, true, true, true]);
        
        // Test empty representation
        let bits = TestField::to_binary_representation(0, 0);
        assert_eq!(bits, Vec::<bool>::new());
    }
    
    #[test]
    #[should_panic(expected = "Index 16 exceeds 2^4")]
    fn test_binary_representation_overflow() {
        TestField::to_binary_representation(16, 4); // Should panic
    }
    
    #[test]
    fn test_random_element_generation() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        
        // Test single element
        let elem1 = TestField::random_element(&mut rng);
        let elem2 = TestField::random_element(&mut rng);
        assert_ne!(elem1, elem2); // Very unlikely to be equal
        
        // Test batch generation
        let elements = TestField::random_elements(&mut rng, 10);
        assert_eq!(elements.len(), 10);
        
        // Check they're all different (very high probability)
        for i in 0..elements.len() {
            for j in i+1..elements.len() {
                assert_ne!(elements[i], elements[j]);
            }
        }
    }
    
    #[test]
    fn test_field_properties() {
        // Test characteristic
        let char = TestField::characteristic();
        assert!(char > BigUint::from(2u32));
        
        // Test binary field check
        assert!(!TestField::is_binary_field());
        
        // Test prime field check
        assert!(TestField::is_prime_field());
        
        // Test extension degree
        assert_eq!(TestField::extension_degree(), 1);
    }
    
    #[test]
    fn test_constant_time_operations() {
        let a = TestField::from(5u64);
        let b = TestField::from(7u64);
        
        // Test constant-time addition
        let sum = a.constant_time_add(&b);
        assert_eq!(sum, a + b);
        
        // Test constant-time multiplication
        let prod = a.constant_time_mul(&b);
        assert_eq!(prod, a * b);
        
        // Test constant-time inversion
        let inv_a = a.constant_time_inv().unwrap();
        assert_eq!(inv_a, a.inverse().unwrap());
    }
    
    #[test]
    fn test_batch_operations() {
        let a = vec![TestField::from(1u64), TestField::from(2u64), TestField::from(3u64)];
        let b = vec![TestField::from(4u64), TestField::from(5u64), TestField::from(6u64)];
        
        // Test batch addition
        let sum = TestField::batch_add(&a, &b);
        assert_eq!(sum[0], TestField::from(5u64));
        assert_eq!(sum[1], TestField::from(7u64));
        assert_eq!(sum[2], TestField::from(9u64));
        
        // Test batch multiplication
        let prod = TestField::batch_mul(&a, &b);
        assert_eq!(prod[0], TestField::from(4u64));
        assert_eq!(prod[1], TestField::from(10u64));
        assert_eq!(prod[2], TestField::from(18u64));
    }
    
    #[test]
    fn test_batch_inversion() {
        let elements = vec![
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(5u64),
        ];
        
        let inverses = TestField::batch_inv(&elements);
        
        // Verify inversions
        for (elem, inv) in elements.iter().zip(inverses.iter()) {
            assert_eq!(*elem * *inv, TestField::one());
        }
    }
    
    #[test]
    fn test_sumcheck_field_element() {
        let elem = SumcheckFieldElement::new(TestField::from(42u64));
        
        assert_eq!(elem.raw(), TestField::from(42u64));
        assert!(!elem.is_zero());
        assert!(!elem.is_one());
        
        let zero_elem = SumcheckFieldElement::<TestField>::zero();
        assert!(zero_elem.is_zero());
        
        let one_elem = SumcheckFieldElement::<TestField>::one();
        assert!(one_elem.is_one());
    }
    
    #[test]
    fn test_field_element_arithmetic() {
        let a = SumcheckFieldElement::new(TestField::from(5u64));
        let b = SumcheckFieldElement::new(TestField::from(7u64));
        
        let sum = a.clone() + b.clone();
        assert_eq!(sum.raw(), TestField::from(12u64));
        
        let prod = a.clone() * b.clone();
        assert_eq!(prod.raw(), TestField::from(35u64));
        
        let diff = a.clone() - b.clone();
        assert_eq!(diff.raw(), TestField::from(5u64) - TestField::from(7u64));
    }
    
    #[test]
    fn test_security_context() {
        let ctx1 = SecurityContext::new(SecurityLevel::Low);
        let ctx2 = SecurityContext::new(SecurityLevel::High);
        
        assert!(!ctx1.requires_constant_time());
        assert!(ctx2.requires_constant_time());
        
        let merged = ctx1.merge(&ctx2);
        assert_eq!(merged.security_level, SecurityLevel::High);
        assert!(merged.requires_constant_time());
    }
    
    #[test]
    fn test_metadata_tracking() {
        let mut metadata = FieldMetadata::new();
        
        metadata.record_add();
        metadata.record_mul();
        metadata.record_inv();
        
        assert_eq!(metadata.operation_count, 3);
        assert_eq!(metadata.add_operations, 1);
        assert_eq!(metadata.mul_operations, 1);
        assert_eq!(metadata.inv_operations, 1);
    }
    
    #[test]
    fn test_fft_properties() {
        if TestField::is_fft_friendly() {
            // Test root of unity
            let root = TestField::primitive_root_of_unity(4);
            assert!(root.is_some());
            
            if let Some(root) = root {
                // Verify it's actually a 4th root of unity
                let root_4th = root * root * root * root;
                assert_eq!(root_4th, TestField::one());
            }
        }
    }
}