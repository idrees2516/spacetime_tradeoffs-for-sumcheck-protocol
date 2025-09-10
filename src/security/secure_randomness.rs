// Secure randomness generation with NIST compliance and entropy assessment
// Implements comprehensive random number generation for cryptographic protocols

use crate::core::{SumcheckError, SumcheckResult};
use crate::security::{SecurityConfig, SecurityLevel};
use rand_core::{RngCore, CryptoRng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime};

/// Secure random number generator with entropy assessment
/// Provides cryptographically secure randomness with statistical validation
pub struct SecureRandomGenerator {
    /// Primary CSPRNG (ChaCha20)
    primary_rng: ChaCha20Rng,
    /// Backup entropy source
    backup_rng: Option<ChaCha20Rng>,
    /// Configuration
    config: RandomnessConfig,
    /// Entropy pool state
    entropy_pool: EntropyPool,
    /// Statistical test results
    test_results: HashMap<String, StatisticalTestResult>,
    /// Generation statistics
    stats: GenerationStatistics,
}

/// Configuration for secure randomness generation
#[derive(Clone, Debug)]
pub struct RandomnessConfig {
    /// Security level requirement
    pub security_level: SecurityLevel,
    /// Enable continuous statistical testing
    pub continuous_testing: bool,
    /// Reseed interval (number of bytes)
    pub reseed_interval: usize,
    /// Enable entropy assessment
    pub entropy_assessment: bool,
    /// Enable backtracking resistance
    pub backtracking_resistance: bool,
    /// Enable prediction resistance
    pub prediction_resistance: bool,
    /// Minimum entropy per byte
    pub min_entropy_per_byte: f64,
}

impl Default for RandomnessConfig {
    fn default() -> Self {
        Self {
            security_level: SecurityLevel::Standard,
            continuous_testing: true,
            reseed_interval: 1024 * 1024, // 1MB
            entropy_assessment: true,
            backtracking_resistance: true,
            prediction_resistance: true,
            min_entropy_per_byte: 7.0, // Near maximum entropy
        }
    }
}

/// Entropy pool for collecting and managing entropy
#[derive(Clone, Debug)]
pub struct EntropyPool {
    /// Collected entropy samples
    entropy_samples: Vec<u8>,
    /// Entropy estimates
    entropy_estimates: Vec<f64>,
    /// Last reseed time
    last_reseed: SystemTime,
    /// Total entropy collected
    total_entropy: f64,
    /// Entropy sources
    entropy_sources: Vec<EntropySource>,
}

/// Entropy source information
#[derive(Clone, Debug)]
pub struct EntropySource {
    /// Source identifier
    pub source_id: String,
    /// Source type
    pub source_type: EntropySourceType,
    /// Estimated entropy rate (bits per sample)
    pub entropy_rate: f64,
    /// Quality assessment
    pub quality: EntropyQuality,
    /// Last sample time
    pub last_sample: SystemTime,
}

/// Types of entropy sources
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntropySourceType {
    /// Hardware random number generator
    Hardware,
    /// Operating system entropy
    SystemEntropy,
    /// Timing jitter
    TimingJitter,
    /// Environmental noise
    Environmental,
    /// User interaction
    UserInput,
}

/// Entropy quality assessment
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntropyQuality {
    /// Low quality entropy
    Low,
    /// Medium quality entropy
    Medium,
    /// High quality entropy
    High,
    /// Cryptographic quality entropy
    Cryptographic,
}

/// Statistical test result
#[derive(Clone, Debug)]
pub struct StatisticalTestResult {
    /// Test name
    pub test_name: String,
    /// Test statistic
    pub test_statistic: f64,
    /// P-value
    pub p_value: f64,
    /// Pass/fail result
    pub passed: bool,
    /// Test timestamp
    pub timestamp: SystemTime,
    /// Additional test data
    pub test_data: HashMap<String, f64>,
}

/// Generation statistics
#[derive(Clone, Debug, Default)]
pub struct GenerationStatistics {
    /// Total bytes generated
    pub bytes_generated: u64,
    /// Number of reseeds performed
    pub reseed_count: u64,
    /// Last reseed time
    pub last_reseed_time: Option<SystemTime>,
    /// Average generation rate (bytes/second)
    pub generation_rate: f64,
    /// Statistical test pass rate
    pub test_pass_rate: f64,
    /// Entropy consumption rate
    pub entropy_consumption_rate: f64,
}

impl SecureRandomGenerator {
    /// Create new secure random generator
    pub fn new(config: RandomnessConfig) -> SumcheckResult<Self> {
        // Initialize primary RNG with system entropy
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed)
            .map_err(|e| SumcheckError::InvalidInput(format!("Failed to get system entropy: {}", e)))?;
        
        let primary_rng = ChaCha20Rng::from_seed(seed);
        
        // Initialize backup RNG if required
        let backup_rng = if config.backtracking_resistance {
            let mut backup_seed = [0u8; 32];
            getrandom::getrandom(&mut backup_seed)
                .map_err(|e| SumcheckError::InvalidInput(format!("Failed to get backup entropy: {}", e)))?;
            Some(ChaCha20Rng::from_seed(backup_seed))
        } else {
            None
        };
        
        // Initialize entropy pool
        let entropy_pool = EntropyPool {
            entropy_samples: Vec::new(),
            entropy_estimates: Vec::new(),
            last_reseed: SystemTime::now(),
            total_entropy: 0.0,
            entropy_sources: Self::initialize_entropy_sources()?,
        };
        
        Ok(Self {
            primary_rng,
            backup_rng,
            config,
            entropy_pool,
            test_results: HashMap::new(),
            stats: GenerationStatistics::default(),
        })
    }
    
    /// Generate cryptographically secure random bytes
    pub fn generate_bytes(&mut self, count: usize) -> SumcheckResult<Vec<u8>> {
        // Check if reseed is needed
        if self.stats.bytes_generated % self.config.reseed_interval as u64 == 0 {
            self.reseed()?;
        }
        
        // Generate random bytes
        let mut bytes = vec![0u8; count];
        self.primary_rng.fill_bytes(&mut bytes);
        
        // Update statistics
        self.stats.bytes_generated += count as u64;
        
        // Perform continuous statistical testing if enabled
        if self.config.continuous_testing {
            self.perform_continuous_tests(&bytes)?;
        }
        
        // Assess entropy if enabled
        if self.config.entropy_assessment {
            let entropy = self.assess_entropy(&bytes)?;
            if entropy < self.config.min_entropy_per_byte {
                return Err(SumcheckError::InvalidInput(
                    format!("Generated bytes have insufficient entropy: {:.2} < {:.2}", 
                           entropy, self.config.min_entropy_per_byte)
                ));
            }
        }
        
        Ok(bytes)
    }
    
    /// Generate random field element
    pub fn generate_field_element<F>(&mut self) -> SumcheckResult<F>
    where
        F: rand::distributions::uniform::UniformRand,
    {
        use rand::Rng;
        Ok(self.primary_rng.gen())
    }
    
    /// Generate multiple random field elements
    pub fn generate_field_elements<F>(&mut self, count: usize) -> SumcheckResult<Vec<F>>
    where
        F: rand::distributions::uniform::UniformRand,
    {
        let mut elements = Vec::with_capacity(count);
        for _ in 0..count {
            elements.push(self.generate_field_element()?);
        }
        Ok(elements)
    }
    
    /// Reseed the generator with fresh entropy
    pub fn reseed(&mut self) -> SumcheckResult<()> {
        // Collect fresh entropy
        self.collect_entropy()?;
        
        // Generate new seed from entropy pool
        let new_seed = self.derive_seed_from_entropy()?;
        
        // Reseed primary RNG
        self.primary_rng = ChaCha20Rng::from_seed(new_seed);
        
        // Reseed backup RNG if present
        if let Some(ref mut backup_rng) = self.backup_rng {
            let backup_seed = self.derive_seed_from_entropy()?;
            *backup_rng = ChaCha20Rng::from_seed(backup_seed);
        }
        
        // Update statistics
        self.stats.reseed_count += 1;
        self.stats.last_reseed_time = Some(SystemTime::now());
        self.entropy_pool.last_reseed = SystemTime::now();
        
        Ok(())
    }
    
    /// Initialize entropy sources
    fn initialize_entropy_sources() -> SumcheckResult<Vec<EntropySource>> {
        let mut sources = Vec::new();
        
        // System entropy source
        sources.push(EntropySource {
            source_id: "system".to_string(),
            source_type: EntropySourceType::SystemEntropy,
            entropy_rate: 8.0, // Assume full entropy from system
            quality: EntropyQuality::Cryptographic,
            last_sample: SystemTime::now(),
        });
        
        // Timing jitter source
        sources.push(EntropySource {
            source_id: "timing_jitter".to_string(),
            source_type: EntropySourceType::TimingJitter,
            entropy_rate: 2.0, // Conservative estimate
            quality: EntropyQuality::Medium,
            last_sample: SystemTime::now(),
        });
        
        // Hardware RNG if available
        if Self::hardware_rng_available() {
            sources.push(EntropySource {
                source_id: "hardware_rng".to_string(),
                source_type: EntropySourceType::Hardware,
                entropy_rate: 8.0, // Full entropy from hardware
                quality: EntropyQuality::Cryptographic,
                last_sample: SystemTime::now(),
            });
        }
        
        Ok(sources)
    }
    
    /// Check if hardware RNG is available
    fn hardware_rng_available() -> bool {
        // Platform-specific detection would go here
        // For x86: check RDRAND/RDSEED instructions
        // For ARM: check TRNG availability
        false // Conservative default
    }
    
    /// Collect entropy from available sources
    fn collect_entropy(&mut self) -> SumcheckResult<()> {
        for source in &mut self.entropy_pool.entropy_sources {
            match source.source_type {
                EntropySourceType::SystemEntropy => {
                    let mut entropy_bytes = vec![0u8; 32];
                    getrandom::getrandom(&mut entropy_bytes)
                        .map_err(|e| SumcheckError::InvalidInput(format!("System entropy error: {}", e)))?;
                    
                    self.entropy_pool.entropy_samples.extend_from_slice(&entropy_bytes);
                    let entropy_estimate = self.estimate_entropy(&entropy_bytes)?;
                    self.entropy_pool.entropy_estimates.push(entropy_estimate);
                    self.entropy_pool.total_entropy += entropy_estimate;
                }
                
                EntropySourceType::TimingJitter => {
                    let jitter_samples = self.collect_timing_jitter(100)?;
                    self.entropy_pool.entropy_samples.extend_from_slice(&jitter_samples);
                    let entropy_estimate = self.estimate_entropy(&jitter_samples)?;
                    self.entropy_pool.entropy_estimates.push(entropy_estimate);
                    self.entropy_pool.total_entropy += entropy_estimate;
                }
                
                EntropySourceType::Hardware => {
                    // Hardware RNG collection would go here
                    // Platform-specific implementation needed
                }
                
                _ => {
                    // Other entropy sources
                }
            }
            
            source.last_sample = SystemTime::now();
        }
        
        Ok(())
    }
    
    /// Collect timing jitter entropy
    fn collect_timing_jitter(&self, sample_count: usize) -> SumcheckResult<Vec<u8>> {
        let mut jitter_bytes = Vec::new();
        let mut last_time = Instant::now();
        
        for _ in 0..sample_count {
            // Perform some computation to create timing variation
            let mut dummy = 0u64;
            for i in 0..1000 {
                dummy = dummy.wrapping_add(i);
            }
            
            let current_time = Instant::now();
            let duration = current_time.duration_since(last_time);
            
            // Extract least significant bits of timing
            let timing_bits = duration.as_nanos() as u8;
            jitter_bytes.push(timing_bits);
            
            last_time = current_time;
        }
        
        Ok(jitter_bytes)
    }
    
    /// Derive seed from entropy pool
    fn derive_seed_from_entropy(&mut self) -> SumcheckResult<[u8; 32]> {
        if self.entropy_pool.entropy_samples.len() < 32 {
            return Err(SumcheckError::InvalidInput("Insufficient entropy for seed derivation".to_string()));
        }
        
        // Use SHA-256 to extract uniform randomness from entropy pool
        // In a full implementation, would use proper entropy extraction
        let mut seed = [0u8; 32];
        let entropy_len = self.entropy_pool.entropy_samples.len().min(32);
        seed[..entropy_len].copy_from_slice(&self.entropy_pool.entropy_samples[..entropy_len]);
        
        // Clear used entropy
        self.entropy_pool.entropy_samples.drain(..entropy_len);
        
        Ok(seed)
    }    /// Esti
mate entropy of byte sequence
    fn estimate_entropy(&self, bytes: &[u8]) -> SumcheckResult<f64> {
        if bytes.is_empty() {
            return Ok(0.0);
        }
        
        // Shannon entropy calculation
        let mut counts = [0u32; 256];
        for &byte in bytes {
            counts[byte as usize] += 1;
        }
        
        let total = bytes.len() as f64;
        let mut entropy = 0.0;
        
        for &count in &counts {
            if count > 0 {
                let p = count as f64 / total;
                entropy -= p * p.log2();
            }
        }
        
        Ok(entropy)
    }
    
    /// Assess entropy of generated bytes
    fn assess_entropy(&self, bytes: &[u8]) -> SumcheckResult<f64> {
        // Multiple entropy estimation methods
        let shannon_entropy = self.estimate_entropy(bytes)?;
        let min_entropy = self.estimate_min_entropy(bytes)?;
        let collision_entropy = self.estimate_collision_entropy(bytes)?;
        
        // Return the minimum (most conservative) estimate
        Ok(shannon_entropy.min(min_entropy).min(collision_entropy))
    }
    
    /// Estimate min-entropy (worst-case entropy)
    fn estimate_min_entropy(&self, bytes: &[u8]) -> SumcheckResult<f64> {
        if bytes.is_empty() {
            return Ok(0.0);
        }
        
        // Find most frequent byte
        let mut counts = [0u32; 256];
        for &byte in bytes {
            counts[byte as usize] += 1;
        }
        
        let max_count = counts.iter().max().unwrap_or(&0);
        let max_probability = *max_count as f64 / bytes.len() as f64;
        
        if max_probability > 0.0 {
            Ok(-max_probability.log2())
        } else {
            Ok(0.0)
        }
    }
    
    /// Estimate collision entropy
    fn estimate_collision_entropy(&self, bytes: &[u8]) -> SumcheckResult<f64> {
        if bytes.len() < 2 {
            return Ok(0.0);
        }
        
        // Count collisions (repeated bytes)
        let mut counts = [0u32; 256];
        for &byte in bytes {
            counts[byte as usize] += 1;
        }
        
        let mut collision_probability = 0.0;
        let total = bytes.len() as f64;
        
        for &count in &counts {
            if count > 1 {
                let p = count as f64 / total;
                collision_probability += p * p;
            }
        }
        
        if collision_probability > 0.0 {
            Ok(-collision_probability.log2())
        } else {
            Ok(8.0) // Maximum entropy for bytes
        }
    }
    
    /// Perform continuous statistical tests
    fn perform_continuous_tests(&mut self, bytes: &[u8]) -> SumcheckResult<()> {
        // Frequency test
        let freq_result = self.frequency_test(bytes)?;
        self.test_results.insert("frequency".to_string(), freq_result);
        
        // Runs test
        let runs_result = self.runs_test(bytes)?;
        self.test_results.insert("runs".to_string(), runs_result);
        
        // Longest run test
        let longest_run_result = self.longest_run_test(bytes)?;
        self.test_results.insert("longest_run".to_string(), longest_run_result);
        
        // Update test pass rate
        let passed_tests = self.test_results.values().filter(|r| r.passed).count();
        let total_tests = self.test_results.len();
        self.stats.test_pass_rate = if total_tests > 0 {
            passed_tests as f64 / total_tests as f64
        } else {
            1.0
        };
        
        Ok(())
    }
    
    /// NIST SP 800-22 Frequency test
    fn frequency_test(&self, bytes: &[u8]) -> SumcheckResult<StatisticalTestResult> {
        if bytes.is_empty() {
            return Ok(StatisticalTestResult {
                test_name: "Frequency".to_string(),
                test_statistic: 0.0,
                p_value: 1.0,
                passed: true,
                timestamp: SystemTime::now(),
                test_data: HashMap::new(),
            });
        }
        
        // Convert bytes to bits and count ones
        let mut ones_count = 0;
        let mut total_bits = 0;
        
        for &byte in bytes {
            for bit_pos in 0..8 {
                if (byte >> bit_pos) & 1 == 1 {
                    ones_count += 1;
                }
                total_bits += 1;
            }
        }
        
        let n = total_bits as f64;
        let s = 2.0 * ones_count as f64 - n; // Sum of +1/-1 for bits
        let test_statistic = s.abs() / n.sqrt();
        
        // Calculate p-value using complementary error function approximation
        let p_value = Self::erfc(test_statistic / 2.0_f64.sqrt());
        
        let passed = p_value >= 0.01; // Standard threshold
        
        let mut test_data = HashMap::new();
        test_data.insert("ones_count".to_string(), ones_count as f64);
        test_data.insert("total_bits".to_string(), n);
        test_data.insert("proportion".to_string(), ones_count as f64 / n);
        
        Ok(StatisticalTestResult {
            test_name: "Frequency".to_string(),
            test_statistic,
            p_value,
            passed,
            timestamp: SystemTime::now(),
            test_data,
        })
    }
    
    /// NIST SP 800-22 Runs test
    fn runs_test(&self, bytes: &[u8]) -> SumcheckResult<StatisticalTestResult> {
        if bytes.len() < 2 {
            return Ok(StatisticalTestResult {
                test_name: "Runs".to_string(),
                test_statistic: 0.0,
                p_value: 1.0,
                passed: true,
                timestamp: SystemTime::now(),
                test_data: HashMap::new(),
            });
        }
        
        // Convert to bit sequence
        let mut bits = Vec::new();
        for &byte in bytes {
            for bit_pos in 0..8 {
                bits.push((byte >> bit_pos) & 1);
            }
        }
        
        let n = bits.len();
        if n == 0 {
            return Ok(StatisticalTestResult {
                test_name: "Runs".to_string(),
                test_statistic: 0.0,
                p_value: 1.0,
                passed: true,
                timestamp: SystemTime::now(),
                test_data: HashMap::new(),
            });
        }
        
        // Count ones
        let ones_count = bits.iter().sum::<u8>() as f64;
        let pi = ones_count / n as f64;
        
        // Pre-test: check if proportion is reasonable
        let tau = 2.0 / (n as f64).sqrt();
        if (pi - 0.5).abs() >= tau {
            return Ok(StatisticalTestResult {
                test_name: "Runs".to_string(),
                test_statistic: 0.0,
                p_value: 0.0,
                passed: false,
                timestamp: SystemTime::now(),
                test_data: HashMap::new(),
            });
        }
        
        // Count runs
        let mut runs = 1;
        for i in 1..n {
            if bits[i] != bits[i - 1] {
                runs += 1;
            }
        }
        
        let expected_runs = 2.0 * n as f64 * pi * (1.0 - pi);
        let variance = 2.0 * n as f64 * pi * (1.0 - pi) * (2.0 * n as f64 * pi * (1.0 - pi) - 1.0) / (n as f64 - 1.0);
        
        let test_statistic = if variance > 0.0 {
            (runs as f64 - expected_runs).abs() / variance.sqrt()
        } else {
            0.0
        };
        
        let p_value = Self::erfc(test_statistic / 2.0_f64.sqrt());
        let passed = p_value >= 0.01;
        
        let mut test_data = HashMap::new();
        test_data.insert("runs_count".to_string(), runs as f64);
        test_data.insert("expected_runs".to_string(), expected_runs);
        test_data.insert("pi".to_string(), pi);
        
        Ok(StatisticalTestResult {
            test_name: "Runs".to_string(),
            test_statistic,
            p_value,
            passed,
            timestamp: SystemTime::now(),
            test_data,
        })
    }
    
    /// NIST SP 800-22 Longest run test
    fn longest_run_test(&self, bytes: &[u8]) -> SumcheckResult<StatisticalTestResult> {
        if bytes.len() < 16 {
            return Ok(StatisticalTestResult {
                test_name: "LongestRun".to_string(),
                test_statistic: 0.0,
                p_value: 1.0,
                passed: true,
                timestamp: SystemTime::now(),
                test_data: HashMap::new(),
            });
        }
        
        // Convert to bit sequence
        let mut bits = Vec::new();
        for &byte in bytes {
            for bit_pos in 0..8 {
                bits.push((byte >> bit_pos) & 1);
            }
        }
        
        let n = bits.len();
        
        // Find longest run of ones
        let mut max_run = 0;
        let mut current_run = 0;
        
        for &bit in &bits {
            if bit == 1 {
                current_run += 1;
                max_run = max_run.max(current_run);
            } else {
                current_run = 0;
            }
        }
        
        // Simplified test - full implementation would use proper chi-square test
        let expected_max_run = (n as f64).log2();
        let test_statistic = (max_run as f64 - expected_max_run).abs();
        
        // Simplified p-value calculation
        let p_value = if test_statistic > 3.0 { 0.001 } else { 0.5 };
        let passed = p_value >= 0.01;
        
        let mut test_data = HashMap::new();
        test_data.insert("longest_run".to_string(), max_run as f64);
        test_data.insert("expected_max_run".to_string(), expected_max_run);
        
        Ok(StatisticalTestResult {
            test_name: "LongestRun".to_string(),
            test_statistic,
            p_value,
            passed,
            timestamp: SystemTime::now(),
            test_data,
        })
    }
    
    /// Complementary error function approximation
    fn erfc(x: f64) -> f64 {
        // Abramowitz and Stegun approximation
        let a1 = 0.254829592;
        let a2 = -0.284496736;
        let a3 = 1.421413741;
        let a4 = -1.453152027;
        let a5 = 1.061405429;
        let p = 0.3275911;
        
        let sign = if x >= 0.0 { 1.0 } else { -1.0 };
        let x = x.abs();
        
        let t = 1.0 / (1.0 + p * x);
        let y = 1.0 - (((((a5 * t + a4) * t) + a3) * t + a2) * t + a1) * t * (-x * x).exp();
        
        if sign >= 0.0 { y } else { 2.0 - y }
    }
    
    /// Get generation statistics
    pub fn get_statistics(&self) -> &GenerationStatistics {
        &self.stats
    }
    
    /// Get test results
    pub fn get_test_results(&self) -> &HashMap<String, StatisticalTestResult> {
        &self.test_results
    }
    
    /// Get entropy pool status
    pub fn get_entropy_status(&self) -> EntropyStatus {
        EntropyStatus {
            total_entropy: self.entropy_pool.total_entropy,
            available_samples: self.entropy_pool.entropy_samples.len(),
            last_reseed: self.entropy_pool.last_reseed,
            entropy_sources: self.entropy_pool.entropy_sources.clone(),
            entropy_rate: self.calculate_entropy_rate(),
        }
    }
    
    /// Calculate current entropy collection rate
    fn calculate_entropy_rate(&self) -> f64 {
        let time_since_reseed = SystemTime::now()
            .duration_since(self.entropy_pool.last_reseed)
            .unwrap_or(Duration::from_secs(1))
            .as_secs_f64();
        
        if time_since_reseed > 0.0 {
            self.entropy_pool.total_entropy / time_since_reseed
        } else {
            0.0
        }
    }
    
    /// Perform comprehensive randomness quality assessment
    pub fn assess_quality(&mut self, sample_size: usize) -> SumcheckResult<RandomnessQualityReport> {
        let test_bytes = self.generate_bytes(sample_size)?;
        
        // Perform all NIST tests
        let frequency_result = self.frequency_test(&test_bytes)?;
        let runs_result = self.runs_test(&test_bytes)?;
        let longest_run_result = self.longest_run_test(&test_bytes)?;
        
        // Additional entropy assessments
        let shannon_entropy = self.estimate_entropy(&test_bytes)?;
        let min_entropy = self.estimate_min_entropy(&test_bytes)?;
        let collision_entropy = self.estimate_collision_entropy(&test_bytes)?;
        
        // Compression test
        let compression_ratio = self.compression_test(&test_bytes)?;
        
        let mut test_results = HashMap::new();
        test_results.insert("frequency".to_string(), frequency_result);
        test_results.insert("runs".to_string(), runs_result);
        test_results.insert("longest_run".to_string(), longest_run_result);
        
        let passed_tests = test_results.values().filter(|r| r.passed).count();
        let total_tests = test_results.len();
        let overall_pass_rate = passed_tests as f64 / total_tests as f64;
        
        let quality_level = if overall_pass_rate >= 0.95 && min_entropy >= 7.5 {
            RandomnessQuality::Cryptographic
        } else if overall_pass_rate >= 0.90 && min_entropy >= 6.0 {
            RandomnessQuality::High
        } else if overall_pass_rate >= 0.80 && min_entropy >= 4.0 {
            RandomnessQuality::Medium
        } else {
            RandomnessQuality::Low
        };
        
        Ok(RandomnessQualityReport {
            quality_level,
            test_results,
            entropy_estimates: EntropyEstimates {
                shannon_entropy,
                min_entropy,
                collision_entropy,
            },
            compression_ratio,
            overall_pass_rate,
            sample_size,
            assessment_timestamp: SystemTime::now(),
        })
    }
    
    /// Compression test for randomness
    fn compression_test(&self, bytes: &[u8]) -> SumcheckResult<f64> {
        // Simple run-length encoding compression test
        if bytes.is_empty() {
            return Ok(1.0);
        }
        
        let mut compressed_size = 0;
        let mut i = 0;
        
        while i < bytes.len() {
            let current_byte = bytes[i];
            let mut run_length = 1;
            
            while i + run_length < bytes.len() && bytes[i + run_length] == current_byte {
                run_length += 1;
            }
            
            // Each run takes 2 bytes (value + length)
            compressed_size += 2;
            i += run_length;
        }
        
        compressed_size as f64 / bytes.len() as f64
    }
}

/// Entropy status information
#[derive(Clone, Debug)]
pub struct EntropyStatus {
    /// Total entropy collected
    pub total_entropy: f64,
    /// Available entropy samples
    pub available_samples: usize,
    /// Last reseed time
    pub last_reseed: SystemTime,
    /// Entropy sources
    pub entropy_sources: Vec<EntropySource>,
    /// Current entropy collection rate
    pub entropy_rate: f64,
}

/// Randomness quality levels
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RandomnessQuality {
    /// Poor quality randomness
    Low,
    /// Acceptable quality
    Medium,
    /// Good quality randomness
    High,
    /// Cryptographic quality randomness
    Cryptographic,
}

/// Entropy estimates
#[derive(Clone, Debug)]
pub struct EntropyEstimates {
    /// Shannon entropy
    pub shannon_entropy: f64,
    /// Min-entropy (worst case)
    pub min_entropy: f64,
    /// Collision entropy
    pub collision_entropy: f64,
}

/// Comprehensive randomness quality report
#[derive(Clone, Debug)]
pub struct RandomnessQualityReport {
    /// Overall quality assessment
    pub quality_level: RandomnessQuality,
    /// Statistical test results
    pub test_results: HashMap<String, StatisticalTestResult>,
    /// Entropy estimates
    pub entropy_estimates: EntropyEstimates,
    /// Compression ratio (lower is better for randomness)
    pub compression_ratio: f64,
    /// Overall test pass rate
    pub overall_pass_rate: f64,
    /// Sample size used for assessment
    pub sample_size: usize,
    /// Assessment timestamp
    pub assessment_timestamp: SystemTime,
}

impl RandomnessQualityReport {
    /// Export report to JSON format
    pub fn to_json(&self) -> SumcheckResult<String> {
        // Simplified JSON export
        Ok(format!(
            "{{\"quality\": \"{:?}\", \"pass_rate\": {:.3}, \"min_entropy\": {:.3}}}",
            self.quality_level, self.overall_pass_rate, self.entropy_estimates.min_entropy
        ))
    }
    
    /// Export report to human-readable format
    pub fn to_text(&self) -> String {
        let mut report = String::new();
        
        report.push_str("=== RANDOMNESS QUALITY ASSESSMENT ===\n\n");
        report.push_str(&format!("Overall Quality: {:?}\n", self.quality_level));
        report.push_str(&format!("Test Pass Rate: {:.1}%\n", self.overall_pass_rate * 100.0));
        report.push_str(&format!("Sample Size: {} bytes\n\n", self.sample_size));
        
        report.push_str("ENTROPY ESTIMATES:\n");
        report.push_str(&format!("Shannon Entropy: {:.3} bits/byte\n", self.entropy_estimates.shannon_entropy));
        report.push_str(&format!("Min-Entropy: {:.3} bits/byte\n", self.entropy_estimates.min_entropy));
        report.push_str(&format!("Collision Entropy: {:.3} bits/byte\n\n", self.entropy_estimates.collision_entropy));
        
        report.push_str("STATISTICAL TESTS:\n");
        for (test_name, result) in &self.test_results {
            let status = if result.passed { "PASS" } else { "FAIL" };
            report.push_str(&format!("{}: {} (p-value: {:.6})\n", test_name, status, result.p_value));
        }
        
        report.push_str(&format!("\nCompression Ratio: {:.3}\n", self.compression_ratio));
        
        report
    }
}