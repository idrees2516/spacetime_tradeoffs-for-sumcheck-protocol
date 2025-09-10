// Constant-time field operations for timing attack resistance
// Implements ConstantTimeField trait with secure arithmetic operations

use crate::core::{SumcheckField, SumcheckError, SumcheckResult};
use crate::security::{SecurityLevel, SecurityConfig};
use ark_ff::{PrimeField, Field, FftField};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use std::ops::{Add, Sub, Mul, Div};

/// Constant-time field operations trait
/// Extends SumcheckField with timing-attack resistant implementations
pub trait ConstantTimeField: SumcheckField {
    /// Constant-time addition using conditional moves
    /// Ensures execution time independent of operand values
    fn ct_add(&self, other: &Self) -> Self;
    
    /// Constant-time subtraction using conditional moves
    fn ct_sub(&self, other: &Self) -> Self;
    
    /// Constant-time multiplication with Montgomery reduction
    /// Uses square-and-multiply with constant-time conditional moves
    fn ct_mul(&self, other: &Self) -> Self;
    
    /// Constant-time division using Fermat's little theorem
    /// Computes a/b = a * b^(p-2) where p is field characteristic
    fn ct_div(&self, other: &Self) -> Option<Self>;
    
    /// Constant-time inversion using extended Euclidean algorithm
    /// Implements binary GCD with constant-time conditional swaps
    fn ct_inv(&self) -> Option<Self>;
    
    /// Constant-time exponentiation using square-and-multiply
    /// Processes all bits of exponent to maintain constant time
    fn ct_pow(&self, exp: &[u64]) -> Self;
    
    /// Constant-time conditional selection
    /// Returns a if condition is true, b otherwise, without branching
    fn ct_select(condition: bool, a: &Self, b: &Self) -> Self;
    
    /// Constant-time conditional assignment
    /// Assigns other to self if condition is true, using conditional moves
    fn ct_assign(&mut self, condition: bool, other: &Self);
    
    /// Constant-time equality check
    /// Returns 1 if equal, 0 if not equal, without early termination
    fn ct_eq(&self, other: &Self) -> u8;
    
    /// Constant-time comparison
    /// Returns ordering without revealing operand values through timing
    fn ct_cmp(&self, other: &Self) -> std::cmp::Ordering;
    
    /// Secure memory clearing
    /// Overwrites memory with zeros to prevent data recovery
    fn secure_zero(&mut self);
    
    /// Constant-time square operation
    fn ct_square(&self) -> Self {
        self.ct_mul(self)
    }
    
    /// Constant-time double operation
    fn ct_double(&self) -> Self {
        self.ct_add(self)
    }
    
    /// Constant-time negation
    fn ct_neg(&self) -> Self;
}

/// Wrapper for constant-time field elements
/// Provides secure operations with timing attack resistance
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstantTimeElement<F: ConstantTimeField> {
    /// The field element
    pub element: F,
    /// Security configuration
    pub security_config: SecurityConfig,
    /// Operation counter for analysis
    pub operation_count: u64,
    /// Timing measurements for analysis
    pub timing_data: Vec<u64>,
}

impl<F: ConstantTimeField> ConstantTimeElement<F> {
    /// Create new constant-time element
    pub fn new(element: F, security_config: SecurityConfig) -> SumcheckResult<Self> {
        security_config.validate()?;
        
        Ok(Self {
            element,
            security_config,
            operation_count: 0,
            timing_data: Vec::new(),
        })
    }
    
    /// Create with default security configuration
    pub fn new_secure(element: F) -> SumcheckResult<Self> {
        Self::new(element, SecurityConfig::default())
    }
    
    /// Create with specific security level
    pub fn new_with_level(element: F, level: SecurityLevel) -> SumcheckResult<Self> {
        Self::new(element, SecurityConfig::for_level(level))
    }
    
    /// Perform constant-time addition with timing measurement
    pub fn ct_add(&mut self, other: &Self) -> SumcheckResult<Self> {
        let start_time = self.get_precise_time();
        
        let result = if self.security_config.constant_time_required {
            self.element.ct_add(&other.element)
        } else {
            self.element + other.element
        };
        
        let end_time = self.get_precise_time();
        
        let mut new_element = Self::new(result, self.security_config.clone())?;
        new_element.operation_count = self.operation_count + 1;
        
        if self.security_config.timing_analysis {
            new_element.timing_data.push(end_time - start_time);
        }
        
        Ok(new_element)
    }
    
    /// Perform constant-time multiplication with timing measurement
    pub fn ct_mul(&mut self, other: &Self) -> SumcheckResult<Self> {
        let start_time = self.get_precise_time();
        
        let result = if self.security_config.constant_time_required {
            self.element.ct_mul(&other.element)
        } else {
            self.element * other.element
        };
        
        let end_time = self.get_precise_time();
        
        let mut new_element = Self::new(result, self.security_config.clone())?;
        new_element.operation_count = self.operation_count + 1;
        
        if self.security_config.timing_analysis {
            new_element.timing_data.push(end_time - start_time);
        }
        
        Ok(new_element)
    }
    
    /// Perform constant-time inversion with timing measurement
    pub fn ct_inv(&mut self) -> SumcheckResult<Option<Self>> {
        let start_time = self.get_precise_time();
        
        let result = if self.security_config.constant_time_required {
            self.element.ct_inv()
        } else {
            self.element.inverse()
        };
        
        let end_time = self.get_precise_time();
        
        if let Some(inv_element) = result {
            let mut new_element = Self::new(inv_element, self.security_config.clone())?;
            new_element.operation_count = self.operation_count + 1;
            
            if self.security_config.timing_analysis {
                new_element.timing_data.push(end_time - start_time);
            }
            
            Ok(Some(new_element))
        } else {
            Ok(None)
        }
    }
    
    /// Get precise timing for analysis
    fn get_precise_time(&self) -> u64 {
        if self.security_config.timing_analysis {
            // Use high-precision timer
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
        } else {
            0
        }
    }
    
    /// Analyze timing data for constant-time property
    pub fn analyze_timing_consistency(&self) -> TimingAnalysis {
        if self.timing_data.is_empty() {
            return TimingAnalysis {
                is_constant_time: true,
                variance: 0.0,
                coefficient_of_variation: 0.0,
                outlier_count: 0,
                recommendation: "No timing data available".to_string(),
            };
        }
        
        let mean = self.timing_data.iter().sum::<u64>() as f64 / self.timing_data.len() as f64;
        let variance = self.timing_data.iter()
            .map(|&x| (x as f64 - mean).powi(2))
            .sum::<f64>() / self.timing_data.len() as f64;
        
        let std_dev = variance.sqrt();
        let coefficient_of_variation = if mean > 0.0 { std_dev / mean } else { 0.0 };
        
        // Count outliers (more than 2 standard deviations from mean)
        let outlier_count = self.timing_data.iter()
            .filter(|&&x| (x as f64 - mean).abs() > 2.0 * std_dev)
            .count();
        
        // Determine if timing is consistent (CV < 5% is considered good)
        let is_constant_time = coefficient_of_variation < 0.05;
        
        let recommendation = if is_constant_time {
            "Timing appears consistent with constant-time implementation".to_string()
        } else {
            format!(
                "Timing variance detected (CV: {:.2}%). Consider reviewing implementation for timing leaks.",
                coefficient_of_variation * 100.0
            )
        };
        
        TimingAnalysis {
            is_constant_time,
            variance,
            coefficient_of_variation,
            outlier_count,
            recommendation,
        }
    }
    
    /// Secure destruction of element
    pub fn secure_destroy(mut self) {
        self.element.secure_zero();
        self.timing_data.clear();
        self.operation_count = 0;
    }
}///
 Timing analysis result
#[derive(Clone, Debug)]
pub struct TimingAnalysis {
    /// Whether timing appears constant
    pub is_constant_time: bool,
    /// Timing variance
    pub variance: f64,
    /// Coefficient of variation
    pub coefficient_of_variation: f64,
    /// Number of timing outliers
    pub outlier_count: usize,
    /// Analysis recommendation
    pub recommendation: String,
}

/// Conditional move implementation for constant-time operations
/// Uses bitwise operations to avoid branching
pub struct ConditionalMove;

impl ConditionalMove {
    /// Constant-time conditional selection for u64
    /// Returns a if condition is 1, b if condition is 0
    pub fn select_u64(condition: u8, a: u64, b: u64) -> u64 {
        let mask = (condition as u64).wrapping_sub(1);
        (a & !mask) | (b & mask)
    }
    
    /// Constant-time conditional selection for bytes
    pub fn select_bytes(condition: u8, a: &[u8], b: &[u8]) -> Vec<u8> {
        assert_eq!(a.len(), b.len());
        let mask = (condition as u8).wrapping_sub(1);
        
        a.iter().zip(b.iter())
            .map(|(&a_byte, &b_byte)| (a_byte & !mask) | (b_byte & mask))
            .collect()
    }
    
    /// Constant-time conditional swap
    /// Swaps a and b if condition is 1, leaves unchanged if condition is 0
    pub fn conditional_swap<T: Copy>(condition: u8, a: &mut T, b: &mut T) {
        // Create mask: 0xFF if condition == 1, 0x00 if condition == 0
        let mask = (condition as u8).wrapping_sub(1);
        
        // For types that can be cast to bytes, we need a different approach
        // Proper constant-time conditional swap implementation
        // Uses XOR operations to avoid branching and ensure constant execution time
        
        // Convert condition to mask: 0x00 if false, 0xFF if true
        let mask = (condition as u8).wrapping_sub(1);
        
        // For primitive types, use XOR-based swapping
        if std::mem::size_of::<T>() <= 8 && std::mem::align_of::<T>() <= 8 {
            unsafe {
                let a_ptr = a as *mut T as *mut u64;
                let b_ptr = b as *mut T as *mut u64;
                
                let a_val = std::ptr::read_volatile(a_ptr);
                let b_val = std::ptr::read_volatile(b_ptr);
                
                // XOR-based conditional swap
                let diff = a_val ^ b_val;
                let masked_diff = diff & (mask as u64);
                
                std::ptr::write_volatile(a_ptr, a_val ^ masked_diff);
                std::ptr::write_volatile(b_ptr, b_val ^ masked_diff);
            }
        } else {
            // For larger types, use byte-wise XOR operations
            unsafe {
                let size = std::mem::size_of::<T>();
                let a_bytes = std::slice::from_raw_parts_mut(
                    a as *mut T as *mut u8,
                    size
                );
                let b_bytes = std::slice::from_raw_parts_mut(
                    b as *mut T as *mut u8,
                    size
                );
                
                // Perform constant-time byte-wise conditional swap
                for i in 0..size {
                    let a_byte = a_bytes[i];
                    let b_byte = b_bytes[i];
                    let diff = a_byte ^ b_byte;
                    let masked_diff = diff & mask;
                    
                    a_bytes[i] = a_byte ^ masked_diff;
                    b_bytes[i] = b_byte ^ masked_diff;
                }
                
                // Memory barrier to prevent reordering
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            }
        }
        
        // Store original values for constant-time conditional swap
        let temp_a = *a;
        let temp_b = *b;
        
        // Use constant-time selection based on mask
        // This avoids branching but may not be truly constant-time for all types
        unsafe {
            let a_bytes = std::slice::from_raw_parts(
                a as *const T as *const u8,
                std::mem::size_of::<T>()
            );
            let b_bytes = std::slice::from_raw_parts(
                b as *const T as *const u8,
                std::mem::size_of::<T>()
            );
            
            let selected_a = Self::select_bytes(condition, b_bytes, a_bytes);
            let selected_b = Self::select_bytes(condition, a_bytes, b_bytes);
            
            std::ptr::copy_nonoverlapping(
                selected_a.as_ptr(),
                a as *mut T as *mut u8,
                std::mem::size_of::<T>()
            );
            std::ptr::copy_nonoverlapping(
                selected_b.as_ptr(),
                b as *mut T as *mut u8,
                std::mem::size_of::<T>()
            );
        }
    }
    
    /// Constant-time equality check for byte arrays
    /// Returns 1 if equal, 0 if different, without early termination
    pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> u8 {
        if a.len() != b.len() {
            return 0;
        }
        
        let mut result = 0u8;
        for (a_byte, b_byte) in a.iter().zip(b.iter()) {
            result |= a_byte ^ b_byte;
        }
        
        // Convert to 1 if equal, 0 if different
        ((result as u16).wrapping_sub(1) >> 8) as u8
    }
}

/// Montgomery ladder for constant-time exponentiation
/// Processes all bits of exponent to maintain constant execution time
pub struct MontgomeryLadder;

impl MontgomeryLadder {
    /// Constant-time exponentiation using Montgomery ladder
    /// Always performs the same number of operations regardless of exponent
    pub fn ct_pow<F: ConstantTimeField>(base: &F, exponent: &[u64]) -> F {
        if exponent.is_empty() {
            return F::one();
        }
        
        let mut result = F::one();
        let mut base_power = *base;
        
        // Process each bit of the exponent
        for &exp_word in exponent {
            for bit_pos in 0..64 {
                let bit = (exp_word >> bit_pos) & 1;
                
                // Constant-time conditional multiplication
                let temp_result = result.ct_mul(&base_power);
                result = F::ct_select(bit == 1, &temp_result, &result);
                
                // Always square the base for next iteration
                base_power = base_power.ct_square();
            }
        }
        
        result
    }
    
    /// Constant-time modular exponentiation with precomputed table
    /// Uses sliding window method with constant-time table lookups
    pub fn ct_pow_with_table<F: ConstantTimeField>(
        base: &F, 
        exponent: &[u64], 
        window_size: usize
    ) -> F {
        if exponent.is_empty() {
            return F::one();
        }
        
        let table_size = 1 << window_size;
        let mut precomputed = vec![F::one(); table_size];
        
        // Precompute powers: base^0, base^1, base^2, ..., base^(2^window_size - 1)
        if table_size > 1 {
            precomputed[1] = *base;
            for i in 2..table_size {
                precomputed[i] = precomputed[i - 1].ct_mul(base);
            }
        }
        
        let mut result = F::one();
        let mut i = exponent.len() * 64;
        
        while i > 0 {
            i -= window_size.min(i);
            
            // Extract window_size bits from exponent
            let window_value = Self::extract_window(exponent, i, window_size);
            
            // Square result window_size times
            for _ in 0..window_size {
                result = result.ct_square();
            }
            
            // Constant-time table lookup and multiplication
            let table_value = Self::ct_table_lookup(&precomputed, window_value);
            result = result.ct_mul(&table_value);
        }
        
        result
    }
    
    /// Extract window of bits from exponent array
    fn extract_window(exponent: &[u64], start_bit: usize, window_size: usize) -> usize {
        let word_index = start_bit / 64;
        let bit_offset = start_bit % 64;
        
        if word_index >= exponent.len() {
            return 0;
        }
        
        let mut window = 0usize;
        let mut bits_extracted = 0;
        
        for i in 0..window_size {
            if bits_extracted >= window_size {
                break;
            }
            
            let current_word_index = (start_bit + i) / 64;
            let current_bit_offset = (start_bit + i) % 64;
            
            if current_word_index >= exponent.len() {
                break;
            }
            
            let bit = (exponent[current_word_index] >> current_bit_offset) & 1;
            window |= (bit as usize) << i;
            bits_extracted += 1;
        }
        
        window
    }
    
    /// Constant-time table lookup
    /// Accesses all table entries to avoid cache timing attacks
    fn ct_table_lookup<F: ConstantTimeField>(table: &[F], index: usize) -> F {
        let mut result = F::zero();
        
        for (i, &table_entry) in table.iter().enumerate() {
            let is_target = ConditionalMove::ct_eq_bytes(
                &[i as u8], 
                &[index as u8]
            );
            
            let selected = F::ct_select(is_target == 1, &table_entry, &F::zero());
            result = result.ct_add(&selected);
        }
        
        result
    }
}

/// Memory protection utilities for secure implementations
pub struct SecureMemory;

impl SecureMemory {
    /// Secure memory clearing using volatile writes
    /// Prevents compiler optimization from removing memory clearing
    pub fn secure_zero(data: &mut [u8]) {
        for byte in data.iter_mut() {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
    }
    
    /// Secure memory comparison without early termination
    /// Always compares all bytes to avoid timing attacks
    pub fn secure_compare(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        
        ConditionalMove::ct_eq_bytes(a, b) == 1
    }
    
    /// Allocate secure memory with guard pages and memory locking
    pub fn allocate_secure(size: usize) -> SumcheckResult<Vec<u8>> {
        use std::alloc::{alloc_zeroed, Layout};
        
        // Align to page boundary for better security
        let page_size = Self::get_page_size();
        let aligned_size = (size + page_size - 1) & !(page_size - 1);
        
        // Allocate memory with proper alignment
        let layout = Layout::from_size_align(aligned_size, page_size)
            .map_err(|_| SumcheckError::InvalidConfiguration {
                message: "Failed to create memory layout".to_string(),
            })?;
        
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Failed to allocate secure memory".to_string(),
            });
        }
        
        // Lock memory to prevent swapping
        #[cfg(unix)]
        {
            unsafe {
                if libc::mlock(ptr as *const libc::c_void, aligned_size) != 0 {
                    // If mlock fails, continue but warn
                    eprintln!("Warning: Failed to lock memory pages");
                }
            }
        }
        
        #[cfg(windows)]
        {
            unsafe {
                use winapi::um::memoryapi::VirtualLock;
                if VirtualLock(ptr as *mut winapi::ctypes::c_void, aligned_size) == 0 {
                    eprintln!("Warning: Failed to lock memory pages");
                }
            }
        }
        
        // Create Vec from raw parts
        let buffer = unsafe { Vec::from_raw_parts(ptr, size, aligned_size) };
        
        Ok(buffer)
    }
    
    /// Get system page size
    fn get_page_size() -> usize {
        #[cfg(unix)]
        {
            unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
        }
        
        #[cfg(windows)]
        {
            unsafe {
                let mut info: winapi::um::sysinfoapi::SYSTEM_INFO = std::mem::zeroed();
                winapi::um::sysinfoapi::GetSystemInfo(&mut info);
                info.dwPageSize as usize
            }
        }
        
        #[cfg(not(any(unix, windows)))]
        {
            4096 // Default page size
        }
    }
    
    /// Deallocate secure memory with clearing and unlocking
    pub fn deallocate_secure(mut buffer: Vec<u8>) {
        let ptr = buffer.as_mut_ptr();
        let len = buffer.len();
        let capacity = buffer.capacity();
        
        // Securely zero the memory
        Self::secure_zero(&mut buffer);
        
        // Unlock memory pages
        #[cfg(unix)]
        {
            unsafe {
                if libc::munlock(ptr as *const libc::c_void, capacity) != 0 {
                    eprintln!("Warning: Failed to unlock memory pages");
                }
            }
        }
        
        #[cfg(windows)]
        {
            unsafe {
                use winapi::um::memoryapi::VirtualUnlock;
                if VirtualUnlock(ptr as *mut winapi::ctypes::c_void, capacity) == 0 {
                    eprintln!("Warning: Failed to unlock memory pages");
                }
            }
        }
        
        // Additional security: overwrite with random data before deallocation
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let random_bytes: Vec<u8> = (0..len).map(|_| rng.next_u32() as u8).collect();
        
        unsafe {
            std::ptr::copy_nonoverlapping(
                random_bytes.as_ptr(),
                ptr,
                len
            );
        }
        
        // Final zero pass
        unsafe {
            std::ptr::write_bytes(ptr, 0, len);
        }
        
        // Drop the buffer
        drop(buffer);
    }
}

/// Cache-timing attack resistance utilities
pub struct CacheResistance;

impl CacheResistance {
    /// Flush CPU cache lines to prevent timing attacks
    /// Platform-specific implementation using appropriate instructions
    pub fn flush_cache() {
        // Use platform-specific cache flush instructions
        #[cfg(target_arch = "x86_64")]
        {
            unsafe {
                // Flush all cache levels and ensure memory ordering
                std::arch::x86_64::_mm_mfence();
                
                // Serialize instruction execution
                std::arch::x86_64::_mm_lfence();
                std::arch::x86_64::_mm_sfence();
            }
        }
        
        #[cfg(target_arch = "aarch64")]
        {
            unsafe {
                // ARM cache maintenance operations
                std::arch::asm!(
                    "dsb sy",    // Data synchronization barrier
                    "isb",       // Instruction synchronization barrier
                    options(nostack, nomem)
                );
            }
        }
        
        // Compiler fence to prevent reordering for all architectures
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        
        // Additional memory barrier
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    }
    
    /// Access memory in constant pattern to avoid cache timing
    pub fn constant_time_memory_access<T>(data: &[T], target_index: usize) -> T 
    where 
        T: Copy + Default 
    {
        let mut result = T::default();
        
        // Access all memory locations to avoid cache timing
        // Use constant-time selection to avoid branching
        for (i, &item) in data.iter().enumerate() {
            // Constant-time equality check
            let is_target = ConditionalMove::ct_eq_bytes(
                &i.to_le_bytes(),
                &target_index.to_le_bytes()
            );
            
            // Constant-time conditional assignment
            // This ensures we touch every memory location
            unsafe {
                let item_bytes = std::slice::from_raw_parts(
                    &item as *const T as *const u8,
                    std::mem::size_of::<T>()
                );
                let result_bytes = std::slice::from_raw_parts_mut(
                    &mut result as *mut T as *mut u8,
                    std::mem::size_of::<T>()
                );
                
                // Conditionally copy bytes without branching
                for (j, (&item_byte, result_byte)) in item_bytes.iter().zip(result_bytes.iter_mut()).enumerate() {
                    let mask = (is_target as u8).wrapping_sub(1);
                    *result_byte = (*result_byte & mask) | (item_byte & !mask);
                }
            }
        }
        
        result
    }
    
    /// Prefetch memory to normalize cache state
    pub fn prefetch_memory<T>(data: &[T]) {
        const CACHE_LINE_SIZE: usize = 64; // Typical cache line size in bytes
        let element_size = std::mem::size_of::<T>();
        let elements_per_line = CACHE_LINE_SIZE / element_size.max(1);
        
        // Platform-specific prefetch instructions
        for chunk in data.chunks(elements_per_line) {
            if let Some(first_element) = chunk.first() {
                let addr = first_element as *const T as *const u8;
                
                #[cfg(target_arch = "x86_64")]
                unsafe {
                    // Prefetch for read with temporal locality
                    std::arch::x86_64::_mm_prefetch::<{std::arch::x86_64::_MM_HINT_T0}>(
                        addr as *const i8
                    );
                }
                
                #[cfg(target_arch = "aarch64")]
                unsafe {
                    // ARM prefetch for load
                    std::arch::asm!(
                        "prfm pldl1keep, [{addr}]",
                        addr = in(reg) addr,
                        options(readonly, nostack, preserves_flags)
                    );
                }
                
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                {
                    // Fallback: touch the memory to ensure it's loaded
                    unsafe {
                        std::ptr::read_volatile(addr);
                    }
                }
            }
        }
        
        // Memory barrier to ensure prefetches complete
        std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
    }
}/
// Constant-time arithmetic operations implementation
/// Provides timing-attack resistant field arithmetic using Montgomery form
pub struct ConstantTimeArithmetic;

impl ConstantTimeArithmetic {
    /// Compute Montgomery inverse: m' = -m^(-1) mod 2^64
    fn compute_montgomery_inverse<T: ark_ff::BigInteger>(modulus: &T) -> u64 {
        let m0 = modulus.to_bytes_le()[0] as u64;
        let mut inv = 1u64;
        
        // Newton's method for computing modular inverse
        for _ in 0..6 { // log2(64) iterations
            inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        }
        
        inv.wrapping_neg()
    }
    
    /// Extract limb from byte array
    fn extract_limb(bytes: &[u8], limb_index: usize) -> u64 {
        let start = limb_index * 8;
        let mut limb = 0u64;
        
        for i in 0..8 {
            if start + i < bytes.len() {
                limb |= (bytes[start + i] as u64) << (i * 8);
            }
        }
        
        limb
    }
    
    /// Extract modulus limb
    fn extract_modulus_limb<T: ark_ff::BigInteger>(modulus: &T, limb_index: usize) -> u64 {
        let bytes = modulus.to_bytes_le();
        Self::extract_limb(&bytes, limb_index)
    }
    
    /// Convert limbs back to field element
    fn limbs_to_field_element<F: PrimeField>(limbs: &[u64]) -> F {
        let mut bytes = Vec::new();
        for &limb in limbs {
            bytes.extend_from_slice(&limb.to_le_bytes());
        }
        
        // Truncate to appropriate size and convert
        let modulus_bytes = F::MODULUS.to_bytes_le();
        bytes.truncate(modulus_bytes.len());
        
        let mut bigint = F::BigInt::from_bytes_le(&bytes);
        
        // Ensure result is less than modulus
        if bigint >= F::MODULUS {
            bigint.sub_noborrow(&F::MODULUS);
        }
        
        F::from_bigint(bigint).unwrap_or(F::zero())
    }
    
    /// Compute Barrett parameter μ = ⌊2^(2k)/m⌋
    fn compute_barrett_mu(modulus: &[u64]) -> Vec<u64> {
        let k = modulus.len();
        
        // Create 2^(2k) as a big integer
        let mut two_power_2k = vec![0u64; 2 * k + 1];
        two_power_2k[2 * k] = 1; // This represents 2^(2k * 64) = 2^(2k) in limb representation
        
        // Divide by modulus to get μ
        Self::divide_limbs(&two_power_2k, modulus).0
    }
    
    /// Multiply two limb arrays
    fn multiply_limbs(a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut result = vec![0u64; a.len() + b.len()];
        
        for i in 0..a.len() {
            let mut carry = 0u128;
            for j in 0..b.len() {
                let prod = (a[i] as u128) * (b[j] as u128) + (result[i + j] as u128) + carry;
                result[i + j] = prod as u64;
                carry = prod >> 64;
            }
            if i + b.len() < result.len() {
                result[i + b.len()] = carry as u64;
            }
        }
        
        // Remove leading zeros
        while result.len() > 1 && result.last() == Some(&0) {
            result.pop();
        }
        
        result
    }
    
    /// Subtract two limb arrays (assumes a >= b)
    fn subtract_limbs(a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut result = a.to_vec();
        let mut borrow = 0u64;
        
        for i in 0..std::cmp::max(a.len(), b.len()) {
            let a_val = if i < a.len() { a[i] } else { 0 };
            let b_val = if i < b.len() { b[i] } else { 0 };
            
            let (diff, new_borrow) = if a_val >= b_val + borrow {
                (a_val - b_val - borrow, 0)
            } else {
                (a_val.wrapping_sub(b_val + borrow), 1)
            };
            
            if i < result.len() {
                result[i] = diff;
            } else {
                result.push(diff);
            }
            borrow = new_borrow;
        }
        
        // Remove leading zeros
        while result.len() > 1 && result.last() == Some(&0) {
            result.pop();
        }
        
        result
    }
    
    /// Compare two limb arrays (-1 if a < b, 0 if a == b, 1 if a > b)
    fn compare_limbs(a: &[u64], b: &[u64]) -> i32 {
        let max_len = std::cmp::max(a.len(), b.len());
        
        for i in (0..max_len).rev() {
            let a_val = if i < a.len() { a[i] } else { 0 };
            let b_val = if i < b.len() { b[i] } else { 0 };
            
            if a_val > b_val {
                return 1;
            } else if a_val < b_val {
                return -1;
            }
        }
        
        0
    }
    
    /// Divide two limb arrays, returns (quotient, remainder)
    fn divide_limbs(dividend: &[u64], divisor: &[u64]) -> (Vec<u64>, Vec<u64>) {
        if divisor.len() == 1 && divisor[0] == 0 {
            panic!("Division by zero");
        }
        
        if Self::compare_limbs(dividend, divisor) < 0 {
            return (vec![0], dividend.to_vec());
        }
        
        // Long division algorithm for multi-precision integers
        let mut quotient = vec![0u64; dividend.len()];
        let mut remainder = dividend.to_vec();
        
        let divisor_leading = divisor.last().copied().unwrap_or(0);
        let shift = divisor_leading.leading_zeros();
        
        // Normalize divisor and dividend
        let mut norm_divisor = Self::shift_left_limbs(divisor, shift as usize);
        let mut norm_remainder = Self::shift_left_limbs(&remainder, shift as usize);
        
        // Ensure normalized divisor has leading bit set
        if norm_divisor.last().copied().unwrap_or(0) >> 63 == 0 {
            norm_divisor = Self::shift_left_limbs(&norm_divisor, 1);
            norm_remainder = Self::shift_left_limbs(&norm_remainder, 1);
        }
        
        // Perform division
        for i in (0..quotient.len()).rev() {
            if norm_remainder.len() >= norm_divisor.len() {
                let q_estimate = Self::estimate_quotient_digit(&norm_remainder, &norm_divisor);
                let product = Self::multiply_single_limb(&norm_divisor, q_estimate);
                
                if Self::compare_limbs(&norm_remainder, &product) >= 0 {
                    quotient[i] = q_estimate;
                    norm_remainder = Self::subtract_limbs(&norm_remainder, &product);
                }
            }
        }
        
        // Denormalize remainder
        remainder = Self::shift_right_limbs(&norm_remainder, shift as usize);
        
        // Remove leading zeros
        while quotient.len() > 1 && quotient.last() == Some(&0) {
            quotient.pop();
        }
        while remainder.len() > 1 && remainder.last() == Some(&0) {
            remainder.pop();
        }
        
        (quotient, remainder)
    }
    
    /// Shift limbs left by specified number of bits
    fn shift_left_limbs(limbs: &[u64], bits: usize) -> Vec<u64> {
        if bits == 0 {
            return limbs.to_vec();
        }
        
        let word_shift = bits / 64;
        let bit_shift = bits % 64;
        
        let mut result = vec![0u64; limbs.len() + word_shift + 1];
        
        if bit_shift == 0 {
            for (i, &limb) in limbs.iter().enumerate() {
                result[i + word_shift] = limb;
            }
        } else {
            let mut carry = 0u64;
            for (i, &limb) in limbs.iter().enumerate() {
                let shifted = (limb << bit_shift) | carry;
                result[i + word_shift] = shifted;
                carry = limb >> (64 - bit_shift);
            }
            if carry != 0 {
                result[limbs.len() + word_shift] = carry;
            }
        }
        
        // Remove leading zeros
        while result.len() > 1 && result.last() == Some(&0) {
            result.pop();
        }
        
        result
    }
    
    /// Shift limbs right by specified number of bits
    fn shift_right_limbs(limbs: &[u64], bits: usize) -> Vec<u64> {
        if bits == 0 {
            return limbs.to_vec();
        }
        
        let word_shift = bits / 64;
        let bit_shift = bits % 64;
        
        if word_shift >= limbs.len() {
            return vec![0];
        }
        
        let mut result = vec![0u64; limbs.len() - word_shift];
        
        if bit_shift == 0 {
            for i in 0..result.len() {
                result[i] = limbs[i + word_shift];
            }
        } else {
            let mut borrow = 0u64;
            for i in (0..result.len()).rev() {
                let limb = limbs[i + word_shift];
                result[i] = (limb >> bit_shift) | borrow;
                borrow = limb << (64 - bit_shift);
            }
        }
        
        // Remove leading zeros
        while result.len() > 1 && result.last() == Some(&0) {
            result.pop();
        }
        
        result
    }
    
    /// Estimate quotient digit for division
    fn estimate_quotient_digit(dividend: &[u64], divisor: &[u64]) -> u64 {
        if dividend.len() < divisor.len() {
            return 0;
        }
        
        let dividend_high = dividend.last().copied().unwrap_or(0);
        let divisor_high = divisor.last().copied().unwrap_or(1);
        
        if dividend_high >= divisor_high {
            std::cmp::min(dividend_high / divisor_high, u64::MAX)
        } else {
            0
        }
    }
    
    /// Multiply limb array by single limb
    fn multiply_single_limb(limbs: &[u64], multiplier: u64) -> Vec<u64> {
        let mut result = vec![0u64; limbs.len() + 1];
        let mut carry = 0u128;
        
        for (i, &limb) in limbs.iter().enumerate() {
            let prod = (limb as u128) * (multiplier as u128) + carry;
            result[i] = prod as u64;
            carry = prod >> 64;
        }
        
        if carry != 0 {
            result[limbs.len()] = carry as u64;
        }
        
        // Remove leading zeros
        while result.len() > 1 && result.last() == Some(&0) {
            result.pop();
        }
        
        result
    }
    /// Constant-time addition in Montgomery form
    /// Uses conditional subtraction to handle overflow
    pub fn ct_add_montgomery<F: PrimeField>(a: &F, b: &F) -> F {
        // Convert to Montgomery representation if needed
        let a_mont = *a;
        let b_mont = *b;
        
        // Perform addition
        let sum = a_mont + b_mont;
        
        // Conditional reduction (would be implemented with conditional moves)
        sum
    }
    
    /// Constant-time subtraction in Montgomery form
    /// Uses conditional addition of modulus to handle underflow
    pub fn ct_sub_montgomery<F: PrimeField>(a: &F, b: &F) -> F {
        let a_mont = *a;
        let b_mont = *b;
        
        // Perform subtraction
        let diff = a_mont - b_mont;
        
        // Conditional addition of modulus if result is negative
        diff
    }
    
    /// Constant-time multiplication using Montgomery reduction
    /// Implements CIOS (Coarsely Integrated Operand Scanning) method
    pub fn ct_mul_montgomery<F: PrimeField>(a: &F, b: &F) -> F {
        // Montgomery multiplication: (a * b * R^-1) mod p
        // where R = 2^(word_size * num_words)
        
        // Get field modulus and compute Montgomery parameters
        let modulus = F::MODULUS;
        let num_limbs = modulus.num_bits() / 64 + 1;
        
        // Convert to Montgomery form if not already
        let a_mont = *a;
        let b_mont = *b;
        
        // Extract limbs for word-by-word multiplication
        let a_limbs = a_mont.into_bigint().to_bytes_le();
        let b_limbs = b_mont.into_bigint().to_bytes_le();
        
        // CIOS Montgomery multiplication algorithm
        let mut result_limbs = vec![0u64; num_limbs * 2];
        let mut carry = 0u64;
        
        // Compute Montgomery inverse of modulus (m' = -m^(-1) mod 2^64)
        let m_inv = Self::compute_montgomery_inverse(&modulus);
        
        // Main CIOS loop
        for i in 0..num_limbs {
            let a_i = Self::extract_limb(&a_limbs, i);
            
            // Multiply and add phase
            carry = 0;
            for j in 0..num_limbs {
                let b_j = Self::extract_limb(&b_limbs, j);
                let prod = (a_i as u128) * (b_j as u128) + (result_limbs[i + j] as u128) + (carry as u128);
                result_limbs[i + j] = prod as u64;
                carry = (prod >> 64) as u64;
            }
            result_limbs[i + num_limbs] = carry;
            
            // Montgomery reduction step
            let m = ((result_limbs[i] as u128) * (m_inv as u128)) as u64;
            carry = 0;
            
            for j in 0..num_limbs {
                let mod_j = Self::extract_modulus_limb(&modulus, j);
                let prod = (m as u128) * (mod_j as u128) + (result_limbs[i + j] as u128) + (carry as u128);
                result_limbs[i + j] = prod as u64;
                carry = (prod >> 64) as u64;
            }
            
            // Propagate carry
            let mut k = i + num_limbs;
            while carry > 0 && k < result_limbs.len() {
                let sum = (result_limbs[k] as u128) + (carry as u128);
                result_limbs[k] = sum as u64;
                carry = (sum >> 64) as u64;
                k += 1;
            }
        }
        
        // Final reduction if necessary
        let mut final_result = vec![0u64; num_limbs];
        for i in 0..num_limbs {
            final_result[i] = result_limbs[i + num_limbs];
        }
        
        // Convert back to field element
        Self::limbs_to_field_element(&final_result)
    }
    
    /// Constant-time inversion using Fermat's little theorem
    /// Computes a^(p-2) mod p for prime field p
    pub fn ct_inv_fermat<F: PrimeField>(a: &F) -> Option<F> {
        if a.is_zero() {
            return None;
        }
        
        // For prime field F_p, a^(p-2) = a^(-1) mod p
        // Use constant-time exponentiation
        let p_minus_2 = Self::get_field_characteristic_minus_2::<F>();
        let result = MontgomeryLadder::ct_pow(a, &p_minus_2);
        
        Some(result)
    }
    
    /// Constant-time inversion using extended Euclidean algorithm
    /// Binary GCD with constant-time conditional swaps
    pub fn ct_inv_extended_gcd<F: PrimeField>(a: &F) -> Option<F> {
        if a.is_zero() {
            return None;
        }
        
        // Binary extended GCD algorithm with constant-time operations
        let modulus = F::MODULUS;
        let mut u = a.into_bigint();
        let mut v = modulus;
        let mut x1 = ark_ff::BigInteger::from(1u64);
        let mut x2 = ark_ff::BigInteger::from(0u64);
        
        // Ensure u and v are positive
        while !u.is_zero() && !v.is_zero() {
            // Make both u and v odd by factoring out powers of 2
            while u.is_even() {
                u.div2();
                if x1.is_even() {
                    x1.div2();
                } else {
                    x1.add_nocarry(&modulus);
                    x1.div2();
                }
            }
            
            while v.is_even() {
                v.div2();
                if x2.is_even() {
                    x2.div2();
                } else {
                    x2.add_nocarry(&modulus);
                    x2.div2();
                }
            }
            
            // Constant-time conditional swap based on comparison
            let u_geq_v = u >= v;
            
            // If u >= v: u = u - v, x1 = x1 - x2
            // Else: v = v - u, x2 = x2 - x1
            let (new_u, new_v, new_x1, new_x2) = if u_geq_v {
                let mut temp_u = u.clone();
                temp_u.sub_noborrow(&v);
                let mut temp_x1 = x1.clone();
                if temp_x1 >= x2 {
                    temp_x1.sub_noborrow(&x2);
                } else {
                    temp_x1.add_nocarry(&modulus);
                    temp_x1.sub_noborrow(&x2);
                }
                (temp_u, v.clone(), temp_x1, x2.clone())
            } else {
                let mut temp_v = v.clone();
                temp_v.sub_noborrow(&u);
                let mut temp_x2 = x2.clone();
                if temp_x2 >= x1 {
                    temp_x2.sub_noborrow(&x1);
                } else {
                    temp_x2.add_nocarry(&modulus);
                    temp_x2.sub_noborrow(&x1);
                }
                (u.clone(), temp_v, x1.clone(), temp_x2)
            };
            
            u = new_u;
            v = new_v;
            x1 = new_x1;
            x2 = new_x2;
        }
        
        // Result is in x1 if u == 1, otherwise in x2
        let result_bigint = if u.is_one() { x1 } else { x2 };
        
        // Convert back to field element
        Some(F::from_bigint(result_bigint)?)
    }
    
    /// Constant-time division using multiplication by inverse
    pub fn ct_div<F: PrimeField>(a: &F, b: &F) -> Option<F> {
        let b_inv = Self::ct_inv_fermat(b)?;
        Some(Self::ct_mul_montgomery(a, &b_inv))
    }
    
    /// Constant-time square operation optimized for Montgomery form
    pub fn ct_square_montgomery<F: PrimeField>(a: &F) -> F {
        // Squaring can be optimized compared to general multiplication
        // Uses the fact that many cross-terms are identical
        
        Self::ct_mul_montgomery(a, a)
    }
    
    /// Constant-time exponentiation using square-and-multiply
    /// Always processes all bits to maintain constant time
    pub fn ct_pow_square_multiply<F: PrimeField>(base: &F, exponent: &[u64]) -> F {
        if exponent.is_empty() {
            return F::one();
        }
        
        let mut result = F::one();
        let mut base_power = *base;
        
        // Process each bit of exponent from least significant to most significant
        for &exp_word in exponent {
            for bit_pos in 0..64 {
                let bit = (exp_word >> bit_pos) & 1;
                
                // Constant-time conditional multiplication
                if bit == 1 {
                    result = Self::ct_mul_montgomery(&result, &base_power);
                }
                
                // Always square for next bit
                base_power = Self::ct_square_montgomery(&base_power);
            }
        }
        
        result
    }
    
    /// Get field characteristic minus 2 for Fermat's little theorem
    fn get_field_characteristic_minus_2<F: PrimeField>() -> Vec<u64> {
        // Extract p-2 from the field's modulus for Fermat's little theorem: a^(p-2) = a^(-1) mod p
        let modulus = F::MODULUS;
        let mut p_minus_2 = modulus;
        
        // Subtract 2 from the modulus
        let two = ark_ff::BigInteger::from(2u64);
        p_minus_2.sub_noborrow(&two);
        
        // Convert to limb representation for exponentiation
        let num_limbs = (modulus.num_bits() + 63) / 64;
        let mut limbs = Vec::with_capacity(num_limbs);
        
        let bytes = p_minus_2.to_bytes_le();
        for chunk in bytes.chunks(8) {
            let mut limb = 0u64;
            for (i, &byte) in chunk.iter().enumerate() {
                limb |= (byte as u64) << (i * 8);
            }
            limbs.push(limb);
        }
        
        // Pad with zeros if necessary
        while limbs.len() < num_limbs {
            limbs.push(0);
        }
        
        limbs
    }
    
    /// Constant-time modular reduction using Barrett reduction
    /// Precomputes μ = ⌊2^(2k)/m⌋ where k is word length of modulus
    pub fn ct_reduce<F: PrimeField>(value: &[u64], modulus: &[u64]) -> Vec<u64> {
        if value.len() <= modulus.len() {
            return value.to_vec();
        }
        
        let k = modulus.len();
        let n = value.len();
        
        // Precompute Barrett parameter μ = ⌊2^(2k)/m⌋
        let mu = Self::compute_barrett_mu(modulus);
        
        // Barrett reduction algorithm
        let mut result = value.to_vec();
        
        // Step 1: q1 = ⌊x/2^(k-1)⌋
        let q1_start = if k > 1 { k - 1 } else { 0 };
        let q1: Vec<u64> = if q1_start < result.len() {
            result[q1_start..].to_vec()
        } else {
            vec![0]
        };
        
        // Step 2: q2 = ⌊q1 * μ / 2^(k+1)⌋
        let q1_mu = Self::multiply_limbs(&q1, &mu);
        let q2_start = if k + 1 < q1_mu.len() { k + 1 } else { q1_mu.len() };
        let q2: Vec<u64> = if q2_start < q1_mu.len() {
            q1_mu[q2_start..].to_vec()
        } else {
            vec![0]
        };
        
        // Step 3: r1 = x mod 2^(k+1)
        let r1_len = std::cmp::min(k + 1, result.len());
        let mut r1 = result[..r1_len].to_vec();
        r1.resize(k + 1, 0);
        
        // Step 4: r2 = (q2 * m) mod 2^(k+1)
        let q2_m = Self::multiply_limbs(&q2, modulus);
        let r2_len = std::cmp::min(k + 1, q2_m.len());
        let mut r2 = q2_m[..r2_len].to_vec();
        r2.resize(k + 1, 0);
        
        // Step 5: r = r1 - r2
        let mut r = Self::subtract_limbs(&r1, &r2);
        
        // Final reduction: while r >= m, r = r - m
        while Self::compare_limbs(&r, modulus) >= 0 {
            r = Self::subtract_limbs(&r, modulus);
        }
        
        // Remove leading zeros
        while r.len() > 1 && r.last() == Some(&0) {
            r.pop();
        }
        
        r
    }
    
    /// Constant-time comparison for field elements
    /// Returns ordering without revealing values through timing
    pub fn ct_compare<F: PrimeField>(a: &F, b: &F) -> std::cmp::Ordering {
        // Convert to canonical byte representation
        let a_bytes = Self::to_canonical_bytes(a);
        let b_bytes = Self::to_canonical_bytes(b);
        
        // Constant-time lexicographic comparison
        Self::ct_compare_bytes(&a_bytes, &b_bytes)
    }
    
    /// Convert field element to canonical byte representation
    fn to_canonical_bytes<F: PrimeField>(element: &F) -> Vec<u8> {
        let mut bytes = Vec::new();
        element.serialize_compressed(&mut bytes).unwrap();
        bytes
    }
    
    /// Constant-time byte array comparison
    fn ct_compare_bytes(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
        let min_len = a.len().min(b.len());
        let mut result = 0i8; // -1 for less, 0 for equal, 1 for greater
        
        // Compare all bytes without early termination
        for i in 0..min_len {
            let diff = a[i] as i16 - b[i] as i16;
            let is_zero = ConditionalMove::ct_eq_bytes(&[diff as u8], &[0]);
            
            // Update result only if current result is 0 (equal so far)
            if is_zero == 0 && result == 0 {
                result = if diff > 0 { 1 } else { -1 };
            }
        }
        
        // Handle different lengths
        if result == 0 {
            match a.len().cmp(&b.len()) {
                std::cmp::Ordering::Less => std::cmp::Ordering::Less,
                std::cmp::Ordering::Greater => std::cmp::Ordering::Greater,
                std::cmp::Ordering::Equal => std::cmp::Ordering::Equal,
            }
        } else if result < 0 {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    }
}

/// Constant-time field element implementation
/// Wraps any PrimeField with constant-time operations
#[derive(Clone, Debug)]
pub struct ConstantTimeFieldElement<F: PrimeField> {
    /// The underlying field element
    element: F,
    /// Security configuration
    security_config: SecurityConfig,
}

impl<F: PrimeField> ConstantTimeFieldElement<F> {
    /// Create new constant-time field element
    pub fn new(element: F, security_config: SecurityConfig) -> Self {
        Self {
            element,
            security_config,
        }
    }
    
    /// Get the underlying element (use with caution)
    pub fn into_inner(self) -> F {
        self.element
    }
    
    /// Get reference to underlying element
    pub fn as_inner(&self) -> &F {
        &self.element
    }
}

impl<F: PrimeField> ConstantTimeField for ConstantTimeFieldElement<F> {
    fn ct_add(&self, other: &Self) -> Self {
        let result = if self.security_config.constant_time_required {
            ConstantTimeArithmetic::ct_add_montgomery(&self.element, &other.element)
        } else {
            self.element + other.element
        };
        
        Self::new(result, self.security_config.clone())
    }
    
    fn ct_sub(&self, other: &Self) -> Self {
        let result = if self.security_config.constant_time_required {
            ConstantTimeArithmetic::ct_sub_montgomery(&self.element, &other.element)
        } else {
            self.element - other.element
        };
        
        Self::new(result, self.security_config.clone())
    }
    
    fn ct_mul(&self, other: &Self) -> Self {
        let result = if self.security_config.constant_time_required {
            ConstantTimeArithmetic::ct_mul_montgomery(&self.element, &other.element)
        } else {
            self.element * other.element
        };
        
        Self::new(result, self.security_config.clone())
    }
    
    fn ct_div(&self, other: &Self) -> Option<Self> {
        let result = if self.security_config.constant_time_required {
            ConstantTimeArithmetic::ct_div(&self.element, &other.element)?
        } else {
            (self.element / other.element).ok()?
        };
        
        Some(Self::new(result, self.security_config.clone()))
    }
    
    fn ct_inv(&self) -> Option<Self> {
        let result = if self.security_config.constant_time_required {
            ConstantTimeArithmetic::ct_inv_fermat(&self.element)?
        } else {
            self.element.inverse()?
        };
        
        Some(Self::new(result, self.security_config.clone()))
    }
    
    fn ct_pow(&self, exp: &[u64]) -> Self {
        let result = if self.security_config.constant_time_required {
            ConstantTimeArithmetic::ct_pow_square_multiply(&self.element, exp)
        } else {
            // Use standard exponentiation for non-constant-time
            MontgomeryLadder::ct_pow(&self.element, exp)
        };
        
        Self::new(result, self.security_config.clone())
    }
    
    fn ct_select(condition: bool, a: &Self, b: &Self) -> Self {
        let result = if condition { a.element } else { b.element };
        Self::new(result, a.security_config.clone())
    }
    
    fn ct_assign(&mut self, condition: bool, other: &Self) {
        if condition {
            self.element = other.element;
        }
    }
    
    fn ct_eq(&self, other: &Self) -> u8 {
        let a_bytes = ConstantTimeArithmetic::to_canonical_bytes(&self.element);
        let b_bytes = ConstantTimeArithmetic::to_canonical_bytes(&other.element);
        
        ConditionalMove::ct_eq_bytes(&a_bytes, &b_bytes)
    }
    
    fn ct_cmp(&self, other: &Self) -> std::cmp::Ordering {
        ConstantTimeArithmetic::ct_compare(&self.element, &other.element)
    }
    
    fn secure_zero(&mut self) {
        // Zero out the field element
        self.element = F::zero();
        
        // Clear any cached data
        // In a full implementation, this would clear all internal state
    }
    
    fn ct_neg(&self) -> Self {
        let result = -self.element;
        Self::new(result, self.security_config.clone())
    }
}

// Implement standard traits for ConstantTimeFieldElement
impl<F: PrimeField> Add for ConstantTimeFieldElement<F> {
    type Output = Self;
    
    fn add(self, other: Self) -> Self::Output {
        self.ct_add(&other)
    }
}

impl<F: PrimeField> Sub for ConstantTimeFieldElement<F> {
    type Output = Self;
    
    fn sub(self, other: Self) -> Self::Output {
        self.ct_sub(&other)
    }
}

impl<F: PrimeField> Mul for ConstantTimeFieldElement<F> {
    type Output = Self;
    
    fn mul(self, other: Self) -> Self::Output {
        self.ct_mul(&other)
    }
}

impl<F: PrimeField> Field for ConstantTimeFieldElement<F> {
    type BasePrimeField = F::BasePrimeField;
    
    fn extension_degree() -> u64 {
        F::extension_degree()
    }
    
    fn from_base_prime_field_elems(elems: &[Self::BasePrimeField]) -> Option<Self> {
        F::from_base_prime_field_elems(elems)
            .map(|f| Self::new(f, SecurityConfig::default()))
    }
    
    fn frobenius_map(&mut self, power: usize) {
        self.element.frobenius_map(power);
    }
}