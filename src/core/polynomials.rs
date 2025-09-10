// Multilinear polynomial operations for sumcheck protocols
// Implements F≤1[X1,...,Xn] multilinear polynomials with comprehensive functionality
// Based on Section 2.1 and mathematical foundations from the paper

use ark_ff::{Field, Zero, One};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use serde::{Serialize, Deserialize};
use std::collections::HashMap;
use std::fmt::Debug;
use std::time::Instant;
use rand::Rng;

use super::fields::{SumcheckField, SumcheckFieldElement, SecurityContext, FieldMetadata};
use super::error::{SumcheckError, SumcheckResult};

/// Streaming oracle S(v) for vector v ∈ F^N with sequential left-to-right access
/// Implements the streaming access pattern from Section 2.1 of the paper
#[derive(Clone, Debug)]
pub struct StreamingOracle<F: SumcheckField> {
    /// The data vector being streamed
    data: Vec<SumcheckFieldElement<F>>,
    
    /// Current position pointer (0-indexed)
    position: usize,
    
    /// Access statistics for complexity analysis
    pub access_stats: AccessStatistics,
    
    /// Security context for the oracle
    security_context: SecurityContext,
}

/// Access statistics for complexity analysis and performance monitoring
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AccessStatistics {
    /// Total number of next() calls
    pub next_calls: u64,
    
    /// Total number of reset() calls  
    pub reset_calls: u64,
    
    /// Total elements accessed
    pub elements_accessed: u64,
    
    /// Number of complete passes through the data
    pub complete_passes: u64,
    
    /// Time spent on access operations (nanoseconds)
    pub access_time_ns: u64,
    
    /// Memory access patterns
    pub sequential_accesses: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

impl<F: SumcheckField> StreamingOracle<F> {
    /// Create new streaming oracle for vector v ∈ F^N
    /// Implements S(v) from Section 2.1 with sequential left-to-right access only
    pub fn new(data: Vec<F>) -> Self {
        let data: Vec<SumcheckFieldElement<F>> = data.into_iter()
            .map(SumcheckFieldElement::new)
            .collect();
            
        Self {
            data,
            position: 0,
            access_stats: AccessStatistics::default(),
            security_context: SecurityContext::default(),
        }
    }
    
    /// Create streaming oracle with explicit security context
    pub fn new_secure(data: Vec<F>, security_context: SecurityContext) -> Self {
        let mut oracle = Self::new(data);
        oracle.security_context = security_context;
        oracle
    }
    
    /// Get the size N of the vector
    pub fn size(&self) -> usize {
        self.data.len()
    }
    
    /// Check if we're at the end of the stream
    pub fn is_at_end(&self) -> bool {
        self.position >= self.data.len()
    }
    
    /// Get current position in the stream
    pub fn current_position(&self) -> usize {
        self.position
    }
    
    /// S(v).next() - Return current element and increment pointer
    /// This is the fundamental streaming operation from Section 2.1
    pub fn next(&mut self) -> Option<F> {
        let start_time = Instant::now();
        
        if self.position >= self.data.len() {
            return None;
        }
        
        let current_element = self.data[self.position].element;
        self.position += 1;
        
        // Update statistics
        self.access_stats.next_calls += 1;
        self.access_stats.elements_accessed += 1;
        self.access_stats.sequential_accesses += 1;
        
        // Check if we completed a pass
        if self.position == self.data.len() {
            self.access_stats.complete_passes += 1;
        }
        
        let duration = start_time.elapsed();
        self.access_stats.access_time_ns += duration.as_nanos() as u64;
        
        Some(current_element)
    }
    
    /// S(v).reset() - Return pointer to beginning of stream
    /// Allows restarting the stream from the beginning
    pub fn reset(&mut self) {
        let start_time = Instant::now();
        
        self.position = 0;
        self.access_stats.reset_calls += 1;
        
        let duration = start_time.elapsed();
        self.access_stats.access_time_ns += duration.as_nanos() as u64;
    }
    
    /// Peek at current element without advancing pointer
    /// Useful for lookahead without consuming the element
    pub fn peek(&self) -> Option<F> {
        if self.position >= self.data.len() {
            None
        } else {
            Some(self.data[self.position].element)
        }
    }
    
    /// Peek at element at specific offset from current position
    /// Returns None if offset goes beyond the end of stream
    pub fn peek_ahead(&self, offset: usize) -> Option<F> {
        let target_pos = self.position + offset;
        if target_pos >= self.data.len() {
            None
        } else {
            Some(self.data[target_pos].element)
        }
    }
    
    /// Get remaining elements count
    pub fn remaining(&self) -> usize {
        if self.position >= self.data.len() {
            0
        } else {
            self.data.len() - self.position
        }
    }
    
    /// Collect all remaining elements into a vector (consumes the stream)
    pub fn collect_remaining(&mut self) -> Vec<F> {
        let mut result = Vec::with_capacity(self.remaining());
        while let Some(element) = self.next() {
            result.push(element);
        }
        result
    }
    
    /// Collect exactly n elements from current position
    /// Returns None if not enough elements remain
    pub fn collect_n(&mut self, n: usize) -> Option<Vec<F>> {
        if self.remaining() < n {
            return None;
        }
        
        let mut result = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(element) = self.next() {
                result.push(element);
            } else {
                return None; // Should not happen given the check above
            }
        }
        Some(result)
    }
    
    /// Skip n elements in the stream
    /// Returns the number of elements actually skipped
    pub fn skip(&mut self, n: usize) -> usize {
        let start_time = Instant::now();
        
        let available = self.remaining();
        let to_skip = n.min(available);
        
        self.position += to_skip;
        
        // Update statistics
        self.access_stats.elements_accessed += to_skip as u64;
        self.access_stats.sequential_accesses += to_skip as u64;
        
        let duration = start_time.elapsed();
        self.access_stats.access_time_ns += duration.as_nanos() as u64;
        
        to_skip
    }
    
    /// Get access statistics for complexity analysis
    pub fn get_statistics(&self) -> &AccessStatistics {
        &self.access_stats
    }
    
    /// Reset access statistics
    pub fn reset_statistics(&mut self) {
        self.access_stats = AccessStatistics::default();
    }
    
    /// Calculate average access time per element (nanoseconds)
    pub fn average_access_time_ns(&self) -> f64 {
        if self.access_stats.elements_accessed == 0 {
            0.0
        } else {
            self.access_stats.access_time_ns as f64 / self.access_stats.elements_accessed as f64
        }
    }
    
    /// Calculate throughput (elements per second)
    pub fn throughput_eps(&self) -> f64 {
        if self.access_stats.access_time_ns == 0 {
            0.0
        } else {
            let seconds = self.access_stats.access_time_ns as f64 / 1_000_000_000.0;
            self.access_stats.elements_accessed as f64 / seconds
        }
    }
    
    /// Get memory usage estimate in bytes
    pub fn memory_usage(&self) -> usize {
        let element_size = std::mem::size_of::<F>();
        let metadata_size = std::mem::size_of::<Self>();
        self.data.len() * element_size + metadata_size
    }
}

impl<F: SumcheckField> Iterator for StreamingOracle<F> {
    type Item = F;
    
    fn next(&mut self) -> Option<Self::Item> {
        self.next()
    }
    
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.remaining();
        (remaining, Some(remaining))
    }
}

impl<F: SumcheckField> ExactSizeIterator for StreamingOracle<F> {
    fn len(&self) -> usize {
        self.remaining()
    }
}

impl AccessStatistics {
    /// Create new access statistics
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Combine statistics from multiple oracles
    pub fn combine(&self, other: &Self) -> Self {
        Self {
            next_calls: self.next_calls + other.next_calls,
            reset_calls: self.reset_calls + other.reset_calls,
            elements_accessed: self.elements_accessed + other.elements_accessed,
            complete_passes: self.complete_passes + other.complete_passes,
            access_time_ns: self.access_time_ns + other.access_time_ns,
            sequential_accesses: self.sequential_accesses + other.sequential_accesses,
            cache_hits: self.cache_hits + other.cache_hits,
            cache_misses: self.cache_misses + other.cache_misses,
        }
    }
    
    /// Calculate cache hit rate (0.0 to 1.0)
    pub fn cache_hit_rate(&self) -> f64 {
        let total_cache_accesses = self.cache_hits + self.cache_misses;
        if total_cache_accesses == 0 {
            0.0
        } else {
            self.cache_hits as f64 / total_cache_accesses as f64
        }
    }
    
    /// Calculate average elements per pass
    pub fn average_elements_per_pass(&self) -> f64 {
        if self.complete_passes == 0 {
            0.0
        } else {
            self.elements_accessed as f64 / self.complete_passes as f64
        }
    }
}

/// Access pattern enumeration for polynomial access
/// Implements the three access patterns from Section 2.1: streaming ⊆ random ⊆ oracle
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AccessPattern {
    /// Streaming access: sequential access via S(p) over hypercube {0,1}^n
    Streaming,
    /// Random access: query p(x) for any x ∈ {0,1}^n in constant time
    Random,
    /// Oracle access: query p(x) for any x ∈ F^n in constant time with notation ⟦p⟧
    Oracle,
}

impl AccessPattern {
    /// Check if this pattern supports the given operation
    pub fn supports(&self, other: &AccessPattern) -> bool {
        // streaming ⊆ random ⊆ oracle access hierarchy
        match (self, other) {
            (AccessPattern::Oracle, _) => true,
            (AccessPattern::Random, AccessPattern::Random) => true,
            (AccessPattern::Random, AccessPattern::Streaming) => true,
            (AccessPattern::Streaming, AccessPattern::Streaming) => true,
            _ => false,
        }
    }
    
    /// Get all patterns supported by this pattern
    pub fn supported_patterns(&self) -> Vec<AccessPattern> {
        match self {
            AccessPattern::Oracle => vec![AccessPattern::Oracle, AccessPattern::Random, AccessPattern::Streaming],
            AccessPattern::Random => vec![AccessPattern::Random, AccessPattern::Streaming],
            AccessPattern::Streaming => vec![AccessPattern::Streaming],
        }
    }
    
    /// Check if pattern upgrade is possible
    pub fn can_upgrade_to(&self, target: &AccessPattern) -> bool {
        target >= self
    }
    
    /// Get the minimum pattern that supports both patterns
    pub fn union(&self, other: &AccessPattern) -> AccessPattern {
        std::cmp::max(self, other).clone()
    }
}

/// Polynomial access trait with three access patterns from Section 2.1
/// Defines oracle_access(), random_access(), and streaming_access() methods
pub trait PolynomialAccess<F: SumcheckField> {
    /// Oracle access: ⟦p⟧ - query p(x) for arbitrary field points x ∈ F^n
    /// This is the most general access pattern allowing evaluation at any point
    fn oracle_access(&mut self, point: &[F]) -> SumcheckResult<F>;
    
    /// Random access: query p(x) for boolean hypercube points x ∈ {0,1}^n
    /// More restricted than oracle access but still allows arbitrary hypercube queries
    fn random_access(&mut self, point: &[bool]) -> SumcheckResult<F>;
    
    /// Streaming access: sequential access via S(p) over {0,1}^n
    /// Most restricted access pattern, only allows sequential traversal
    fn streaming_access(&mut self) -> Option<F>;
    
    /// Get the supported access patterns for this implementation
    fn supported_patterns(&self) -> Vec<AccessPattern>;
    
    /// Get the current access pattern being used
    fn current_pattern(&self) -> AccessPattern;
    
    /// Check if a specific access pattern is supported
    fn supports_pattern(&self, pattern: &AccessPattern) -> bool {
        self.supported_patterns().contains(pattern)
    }
    
    /// Reset streaming access to beginning (if supported)
    fn reset_streaming(&mut self) -> SumcheckResult<()>;
    
    /// Get the number of variables n
    fn num_variables(&self) -> usize;
    
    /// Get the size N = 2^n
    fn size(&self) -> usize {
        1 << self.num_variables()
    }
    
    /// Batch oracle access for multiple points
    fn batch_oracle_access(&mut self, points: &[Vec<F>]) -> SumcheckResult<Vec<F>> {
        let mut results = Vec::with_capacity(points.len());
        for point in points {
            results.push(self.oracle_access(point)?);
        }
        Ok(results)
    }
    
    /// Batch random access for multiple hypercube points
    fn batch_random_access(&mut self, points: &[Vec<bool>]) -> SumcheckResult<Vec<F>> {
        let mut results = Vec::with_capacity(points.len());
        for point in points {
            results.push(self.random_access(point)?);
        }
        Ok(results)
    }
    
    /// Collect all remaining elements via streaming access
    fn collect_streaming(&mut self) -> SumcheckResult<Vec<F>> {
        let mut results = Vec::new();
        while let Some(element) = self.streaming_access() {
            results.push(element);
        }
        Ok(results)
    }
}

/// Access pattern detector for automatic pattern selection
#[derive(Clone, Debug)]
pub struct AccessPatternDetector {
    /// History of access patterns used
    access_history: Vec<AccessPattern>,
    
    /// Current detected pattern
    detected_pattern: AccessPattern,
    
    /// Confidence in the detection (0.0 to 1.0)
    confidence: f64,
    
    /// Statistics for pattern detection
    pattern_stats: HashMap<AccessPattern, u64>,
}

impl AccessPatternDetector {
    /// Create new access pattern detector
    pub fn new() -> Self {
        Self {
            access_history: Vec::new(),
            detected_pattern: AccessPattern::Streaming, // Start with most restrictive
            confidence: 0.0,
            pattern_stats: HashMap::new(),
        }
    }
    
    /// Record an access pattern usage
    pub fn record_access(&mut self, pattern: AccessPattern) {
        self.access_history.push(pattern.clone());
        *self.pattern_stats.entry(pattern).or_insert(0) += 1;
        
        // Update detected pattern based on recent history
        self.update_detection();
    }
    
    /// Update pattern detection based on access history
    fn update_detection(&mut self) {
        if self.access_history.is_empty() {
            return;
        }
        
        // Look at recent access patterns (last 10 accesses)
        let recent_window = 10;
        let start_idx = if self.access_history.len() > recent_window {
            self.access_history.len() - recent_window
        } else {
            0
        };
        
        let recent_accesses = &self.access_history[start_idx..];
        
        // Count pattern frequencies in recent window
        let mut recent_stats = HashMap::new();
        for pattern in recent_accesses {
            *recent_stats.entry(pattern.clone()).or_insert(0) += 1;
        }
        
        // Detect the most frequently used pattern
        if let Some((most_frequent, count)) = recent_stats.iter()
            .max_by_key(|(_, &count)| count) {
            
            self.detected_pattern = most_frequent.clone();
            self.confidence = *count as f64 / recent_accesses.len() as f64;
        }
    }
    
    /// Get the currently detected pattern
    pub fn detected_pattern(&self) -> AccessPattern {
        self.detected_pattern.clone()
    }
    
    /// Get confidence in the detection
    pub fn confidence(&self) -> f64 {
        self.confidence
    }
    
    /// Get pattern statistics
    pub fn pattern_statistics(&self) -> &HashMap<AccessPattern, u64> {
        &self.pattern_stats
    }
    
    /// Suggest optimal access pattern based on usage history
    pub fn suggest_pattern(&self) -> AccessPattern {
        if self.confidence > 0.8 {
            self.detected_pattern.clone()
        } else {
            // If uncertain, suggest the most general pattern used
            self.pattern_stats.keys()
                .max()
                .cloned()
                .unwrap_or(AccessPattern::Oracle)
        }
    }
    
    /// Reset detection history
    pub fn reset(&mut self) {
        self.access_history.clear();
        self.pattern_stats.clear();
        self.detected_pattern = AccessPattern::Streaming;
        self.confidence = 0.0;
    }
}

/// Access pattern hierarchy manager
/// Ensures streaming ⊆ random ⊆ oracle access is strictly maintained
#[derive(Clone, Debug)]
pub struct AccessPatternHierarchy {
    /// Current access level
    current_level: AccessPattern,
    
    /// Maximum allowed access level
    max_level: AccessPattern,
    
    /// Pattern validation enabled
    validation_enabled: bool,
    
    /// Pattern upgrade/downgrade history
    pattern_history: Vec<(AccessPattern, AccessPattern, Instant)>, // (from, to, timestamp)
    
    /// Access pattern detector
    detector: AccessPatternDetector,
}

impl AccessPatternHierarchy {
    /// Create new hierarchy manager with maximum access level
    pub fn new(max_level: AccessPattern) -> Self {
        Self {
            current_level: AccessPattern::Streaming, // Start with most restrictive
            max_level,
            validation_enabled: true,
            pattern_history: Vec::new(),
            detector: AccessPatternDetector::new(),
        }
    }
    
    /// Create hierarchy with validation disabled (for performance)
    pub fn new_unvalidated(max_level: AccessPattern) -> Self {
        let mut hierarchy = Self::new(max_level);
        hierarchy.validation_enabled = false;
        hierarchy
    }
    
    /// Validate that requested pattern is allowed by hierarchy
    /// Ensures streaming ⊆ random ⊆ oracle access is maintained
    pub fn validate_access(&self, requested: &AccessPattern) -> SumcheckResult<()> {
        if !self.validation_enabled {
            return Ok(());
        }
        
        // Check if requested pattern is within maximum allowed level
        if requested > &self.max_level {
            return Err(SumcheckError::InvalidAccessPattern {
                requested: format!("{:?}", requested),
                max_allowed: format!("{:?}", self.max_level),
            });
        }
        
        // Check hierarchy: streaming ⊆ random ⊆ oracle
        if !self.max_level.supports(requested) {
            return Err(SumcheckError::InvalidAccessPattern {
                requested: format!("{:?}", requested),
                max_allowed: format!("{:?}", self.max_level),
            });
        }
        
        Ok(())
    }
    
    /// Enforce access pattern constraints
    pub fn enforce_access(&mut self, requested: &AccessPattern) -> SumcheckResult<AccessPattern> {
        self.validate_access(requested)?;
        
        // Record the access for pattern detection
        self.detector.record_access(requested.clone());
        
        // Update current level if upgrading
        if requested > &self.current_level {
            self.upgrade_pattern(requested.clone())?;
        }
        
        Ok(requested.clone())
    }
    
    /// Upgrade access pattern (more permissive)
    pub fn upgrade_pattern(&mut self, target: AccessPattern) -> SumcheckResult<()> {
        if !self.current_level.can_upgrade_to(&target) {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Cannot upgrade from {:?} to {:?}", self.current_level, target),
            });
        }
        
        if target > self.max_level {
            return Err(SumcheckError::InvalidAccessPattern {
                requested: format!("{:?}", target),
                max_allowed: format!("{:?}", self.max_level),
            });
        }
        
        // Record the upgrade
        self.pattern_history.push((self.current_level.clone(), target.clone(), Instant::now()));
        self.current_level = target;
        
        Ok(())
    }
    
    /// Downgrade access pattern (more restrictive)
    pub fn downgrade_pattern(&mut self, target: AccessPattern) -> SumcheckResult<()> {
        if target > self.current_level {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Cannot downgrade from {:?} to {:?}", self.current_level, target),
            });
        }
        
        // Record the downgrade
        self.pattern_history.push((self.current_level.clone(), target.clone(), Instant::now()));
        self.current_level = target;
        
        Ok(())
    }
    
    /// Automatic pattern detection and upgrade
    pub fn auto_detect_and_upgrade(&mut self) -> SumcheckResult<AccessPattern> {
        let suggested = self.detector.suggest_pattern();
        
        // Only upgrade if confidence is high and within limits
        if self.detector.confidence() > 0.8 && suggested <= self.max_level {
            if suggested > self.current_level {
                self.upgrade_pattern(suggested.clone())?;
            }
        }
        
        Ok(self.current_level.clone())
    }
    
    /// Get current access pattern
    pub fn current_pattern(&self) -> AccessPattern {
        self.current_level.clone()
    }
    
    /// Get maximum allowed pattern
    pub fn max_pattern(&self) -> AccessPattern {
        self.max_level.clone()
    }
    
    /// Get supported patterns at current level
    pub fn supported_patterns(&self) -> Vec<AccessPattern> {
        self.current_level.supported_patterns()
    }
    
    /// Check if pattern is currently supported
    pub fn supports_pattern(&self, pattern: &AccessPattern) -> bool {
        self.current_level.supports(pattern)
    }
    
    /// Get pattern upgrade/downgrade history
    pub fn pattern_history(&self) -> &[(AccessPattern, AccessPattern, Instant)] {
        &self.pattern_history
    }
    
    /// Get access pattern detector
    pub fn detector(&self) -> &AccessPatternDetector {
        &self.detector
    }
    
    /// Reset hierarchy to most restrictive level
    pub fn reset_to_streaming(&mut self) {
        self.current_level = AccessPattern::Streaming;
        self.detector.reset();
    }
    
    /// Enable/disable validation
    pub fn set_validation(&mut self, enabled: bool) {
        self.validation_enabled = enabled;
    }
    
    /// Check if validation is enabled
    pub fn is_validation_enabled(&self) -> bool {
        self.validation_enabled
    }
}

impl Default for AccessPatternHierarchy {
    fn default() -> Self {
        Self::new(AccessPattern::Oracle) // Default to maximum access level
    }
}

/// Comprehensive access statistics tracker for complexity analysis
/// Tracks number of accesses per pattern type, memory usage, and performance metrics
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessStatisticsTracker {
    /// Statistics per access pattern
    pattern_stats: HashMap<AccessPattern, PatternStatistics>,
    
    /// Overall statistics
    overall_stats: OverallStatistics,
    
    /// Memory usage tracking
    memory_stats: MemoryStatistics,
    
    /// Performance metrics
    performance_stats: PerformanceStatistics,
    
    /// Complexity analysis data
    complexity_stats: ComplexityStatistics,
    
    /// Start time for session tracking
    session_start: Instant,
}

/// Statistics for a specific access pattern
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PatternStatistics {
    /// Number of accesses using this pattern
    pub access_count: u64,
    
    /// Total time spent on accesses (nanoseconds)
    pub total_time_ns: u64,
    
    /// Minimum access time (nanoseconds)
    pub min_time_ns: u64,
    
    /// Maximum access time (nanoseconds)
    pub max_time_ns: u64,
    
    /// Number of cache hits
    pub cache_hits: u64,
    
    /// Number of cache misses
    pub cache_misses: u64,
    
    /// Bytes accessed
    pub bytes_accessed: u64,
    
    /// Number of sequential accesses
    pub sequential_accesses: u64,
    
    /// Number of random accesses
    pub random_accesses: u64,
}

/// Overall access statistics across all patterns
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OverallStatistics {
    /// Total number of accesses across all patterns
    pub total_accesses: u64,
    
    /// Total session time (nanoseconds)
    pub session_time_ns: u64,
    
    /// Total elements accessed
    pub elements_accessed: u64,
    
    /// Total bytes transferred
    pub bytes_transferred: u64,
    
    /// Number of pattern switches
    pub pattern_switches: u64,
    
    /// Number of errors encountered
    pub error_count: u64,
}

/// Memory usage statistics
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MemoryStatistics {
    /// Current memory usage (bytes)
    pub current_usage_bytes: usize,
    
    /// Peak memory usage (bytes)
    pub peak_usage_bytes: usize,
    
    /// Average memory usage (bytes)
    pub average_usage_bytes: f64,
    
    /// Number of memory allocations
    pub allocations: u64,
    
    /// Number of memory deallocations
    pub deallocations: u64,
    
    /// Memory fragmentation estimate (0.0 to 1.0)
    pub fragmentation_estimate: f64,
}

/// Performance metrics for analysis
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PerformanceStatistics {
    /// Throughput (elements per second)
    pub throughput_eps: f64,
    
    /// Latency statistics (nanoseconds)
    pub avg_latency_ns: f64,
    pub p50_latency_ns: u64,
    pub p95_latency_ns: u64,
    pub p99_latency_ns: u64,
    
    /// Bandwidth utilization (bytes per second)
    pub bandwidth_bps: f64,
    
    /// Cache efficiency (hit rate)
    pub cache_efficiency: f64,
    
    /// CPU utilization estimate (0.0 to 1.0)
    pub cpu_utilization: f64,
}

/// Complexity analysis statistics
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ComplexityStatistics {
    /// Time complexity measurements
    pub time_complexity: ComplexityMeasurement,
    
    /// Space complexity measurements
    pub space_complexity: ComplexityMeasurement,
    
    /// Number of passes through data
    pub pass_count: u64,
    
    /// Field operations count
    pub field_operations: u64,
    
    /// Asymptotic behavior analysis
    pub asymptotic_analysis: AsymptoticAnalysis,
}

/// Complexity measurement data
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ComplexityMeasurement {
    /// Measured values for different input sizes
    pub measurements: Vec<(usize, f64)>, // (input_size, measured_value)
    
    /// Estimated complexity class (e.g., "O(n)", "O(n log n)")
    pub estimated_class: String,
    
    /// Confidence in the estimate (0.0 to 1.0)
    pub confidence: f64,
    
    /// R-squared value for curve fitting
    pub r_squared: f64,
}

/// Asymptotic behavior analysis
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AsymptoticAnalysis {
    /// Growth rate estimate
    pub growth_rate: f64,
    
    /// Constant factor estimate
    pub constant_factor: f64,
    
    /// Lower bound estimate
    pub lower_bound: String,
    
    /// Upper bound estimate
    pub upper_bound: String,
    
    /// Tightness of bounds (0.0 to 1.0)
    pub bound_tightness: f64,
}

impl AccessStatisticsTracker {
    /// Advanced complexity class estimation using multiple regression models
    fn estimate_complexity_class_advanced(&self, measurements: &[(usize, f64)]) -> (String, f64, f64) {
        if measurements.len() < 3 {
            return ("Unknown".to_string(), 0.0, 0.0);
        }
        
        // Test multiple complexity models
        let models = vec![
            ("O(1)", |_n: f64| 1.0),
            ("O(log n)", |n: f64| n.log2()),
            ("O(n)", |n: f64| n),
            ("O(n log n)", |n: f64| n * n.log2()),
            ("O(n²)", |n: f64| n * n),
            ("O(n³)", |n: f64| n * n * n),
            ("O(2^n)", |n: f64| 2.0_f64.powf(n.min(20.0))), // Cap to prevent overflow
        ];
        
        let mut best_model = "Unknown".to_string();
        let mut best_r_squared = 0.0;
        let mut best_confidence = 0.0;
        
        for (name, model_fn) in models {
            let r_squared = self.calculate_r_squared(measurements, &model_fn);
            let confidence = self.calculate_model_confidence(measurements, &model_fn);
            
            if r_squared > best_r_squared && confidence > 0.7 {
                best_model = name.to_string();
                best_r_squared = r_squared;
                best_confidence = confidence;
            }
        }
        
        (best_model, best_confidence, best_r_squared)
    }
    
    /// Calculate R-squared value for model fit
    fn calculate_r_squared(&self, measurements: &[(usize, f64)], model_fn: &dyn Fn(f64) -> f64) -> f64 {
        if measurements.len() < 2 {
            return 0.0;
        }
        
        // Calculate mean of observed values
        let y_mean = measurements.iter().map(|(_, y)| y).sum::<f64>() / measurements.len() as f64;
        
        // Calculate total sum of squares and residual sum of squares
        let mut ss_tot = 0.0;
        let mut ss_res = 0.0;
        
        // Find scaling factor for the model
        let mut sum_xy = 0.0;
        let mut sum_x2 = 0.0;
        
        for &(n, y) in measurements {
            let x = model_fn(n as f64);
            sum_xy += x * y;
            sum_x2 += x * x;
        }
        
        let scale = if sum_x2 > 1e-10 { sum_xy / sum_x2 } else { 1.0 };
        
        for &(n, y) in measurements {
            let predicted = scale * model_fn(n as f64);
            ss_tot += (y - y_mean).powi(2);
            ss_res += (y - predicted).powi(2);
        }
        
        if ss_tot > 1e-10 {
            1.0 - (ss_res / ss_tot)
        } else {
            0.0
        }
    }
    
    /// Calculate confidence in model based on consistency of fit
    fn calculate_model_confidence(&self, measurements: &[(usize, f64)], model_fn: &dyn Fn(f64) -> f64) -> f64 {
        if measurements.len() < 3 {
            return 0.0;
        }
        
        // Calculate relative errors
        let mut relative_errors = Vec::new();
        
        // Find scaling factor
        let mut sum_xy = 0.0;
        let mut sum_x2 = 0.0;
        
        for &(n, y) in measurements {
            let x = model_fn(n as f64);
            sum_xy += x * y;
            sum_x2 += x * x;
        }
        
        let scale = if sum_x2 > 1e-10 { sum_xy / sum_x2 } else { 1.0 };
        
        for &(n, y) in measurements {
            let predicted = scale * model_fn(n as f64);
            if y > 1e-10 {
                let relative_error = ((y - predicted) / y).abs();
                relative_errors.push(relative_error);
            }
        }
        
        if relative_errors.is_empty() {
            return 0.0;
        }
        
        // Calculate mean and standard deviation of relative errors
        let mean_error = relative_errors.iter().sum::<f64>() / relative_errors.len() as f64;
        let variance = relative_errors.iter()
            .map(|e| (e - mean_error).powi(2))
            .sum::<f64>() / relative_errors.len() as f64;
        let std_dev = variance.sqrt();
        
        // Confidence is higher when errors are small and consistent
        let error_score = (-mean_error * 10.0).exp(); // Exponential decay with mean error
        let consistency_score = (-std_dev * 5.0).exp(); // Exponential decay with variance
        
        (error_score * consistency_score).min(1.0)
    }
    /// Create new statistics tracker
    pub fn new() -> Self {
        Self {
            pattern_stats: HashMap::new(),
            overall_stats: OverallStatistics::default(),
            memory_stats: MemoryStatistics::default(),
            performance_stats: PerformanceStatistics::default(),
            complexity_stats: ComplexityStatistics::default(),
            session_start: Instant::now(),
        }
    }
    
    /// Record an access operation
    pub fn record_access(&mut self, pattern: AccessPattern, duration_ns: u64, bytes_accessed: u64) {
        // Update pattern-specific statistics
        let pattern_stat = self.pattern_stats.entry(pattern.clone()).or_default();
        pattern_stat.access_count += 1;
        pattern_stat.total_time_ns += duration_ns;
        pattern_stat.bytes_accessed += bytes_accessed;
        
        // Update min/max times
        if pattern_stat.min_time_ns == 0 || duration_ns < pattern_stat.min_time_ns {
            pattern_stat.min_time_ns = duration_ns;
        }
        if duration_ns > pattern_stat.max_time_ns {
            pattern_stat.max_time_ns = duration_ns;
        }
        
        // Update overall statistics
        self.overall_stats.total_accesses += 1;
        self.overall_stats.elements_accessed += 1;
        self.overall_stats.bytes_transferred += bytes_accessed;
        self.overall_stats.session_time_ns = self.session_start.elapsed().as_nanos() as u64;
        
        // Update performance statistics
        self.update_performance_stats();
    }
    
    /// Record cache hit/miss
    pub fn record_cache_access(&mut self, pattern: AccessPattern, hit: bool) {
        let pattern_stat = self.pattern_stats.entry(pattern).or_default();
        if hit {
            pattern_stat.cache_hits += 1;
        } else {
            pattern_stat.cache_misses += 1;
        }
        
        // Update overall cache efficiency
        self.update_performance_stats();
    }
    
    /// Record memory usage
    pub fn record_memory_usage(&mut self, current_bytes: usize) {
        self.memory_stats.current_usage_bytes = current_bytes;
        
        if current_bytes > self.memory_stats.peak_usage_bytes {
            self.memory_stats.peak_usage_bytes = current_bytes;
        }
        
        // Update average (simple moving average)
        let total_measurements = self.overall_stats.total_accesses as f64;
        if total_measurements > 0.0 {
            self.memory_stats.average_usage_bytes = 
                (self.memory_stats.average_usage_bytes * (total_measurements - 1.0) + current_bytes as f64) / total_measurements;
        } else {
            self.memory_stats.average_usage_bytes = current_bytes as f64;
        }
    }
    
    /// Record pattern switch
    pub fn record_pattern_switch(&mut self, from: AccessPattern, to: AccessPattern) {
        self.overall_stats.pattern_switches += 1;
        
        // Record as access for both patterns
        self.record_access(from, 0, 0);
        self.record_access(to, 0, 0);
    }
    
    /// Record error
    pub fn record_error(&mut self) {
        self.overall_stats.error_count += 1;
    }
    
    /// Update performance statistics
    fn update_performance_stats(&mut self) {
        // Calculate throughput
        if self.overall_stats.session_time_ns > 0 {
            let seconds = self.overall_stats.session_time_ns as f64 / 1_000_000_000.0;
            self.performance_stats.throughput_eps = self.overall_stats.elements_accessed as f64 / seconds;
            self.performance_stats.bandwidth_bps = self.overall_stats.bytes_transferred as f64 / seconds;
        }
        
        // Calculate average latency
        if self.overall_stats.total_accesses > 0 {
            let total_time: u64 = self.pattern_stats.values()
                .map(|stats| stats.total_time_ns)
                .sum();
            self.performance_stats.avg_latency_ns = total_time as f64 / self.overall_stats.total_accesses as f64;
        }
        
        // Calculate cache efficiency
        let total_hits: u64 = self.pattern_stats.values().map(|stats| stats.cache_hits).sum();
        let total_misses: u64 = self.pattern_stats.values().map(|stats| stats.cache_misses).sum();
        let total_cache_accesses = total_hits + total_misses;
        
        if total_cache_accesses > 0 {
            self.performance_stats.cache_efficiency = total_hits as f64 / total_cache_accesses as f64;
        }
    }
    
    /// Add complexity measurement
    pub fn add_complexity_measurement(&mut self, input_size: usize, time_value: f64, space_value: f64) {
        self.complexity_stats.time_complexity.measurements.push((input_size, time_value));
        self.complexity_stats.space_complexity.measurements.push((input_size, space_value));
        
        // Update complexity estimates
        self.update_complexity_estimates();
    }
    
    /// Update complexity estimates using sophisticated curve fitting
    fn update_complexity_estimates(&mut self) {
        // Advanced complexity estimation using multiple regression models
        
        if self.complexity_stats.time_complexity.measurements.len() >= 3 {
            let (time_class, confidence, r_squared) = self.estimate_complexity_class_advanced(
                &self.complexity_stats.time_complexity.measurements
            );
            self.complexity_stats.time_complexity.estimated_class = time_class;
            self.complexity_stats.time_complexity.confidence = confidence;
            self.complexity_stats.time_complexity.r_squared = r_squared;
        }
        
        if self.complexity_stats.space_complexity.measurements.len() >= 3 {
            let (space_class, confidence, r_squared) = self.estimate_complexity_class_advanced(
                &self.complexity_stats.space_complexity.measurements
            );
            self.complexity_stats.space_complexity.estimated_class = space_class;
            self.complexity_stats.space_complexity.confidence = confidence;
            self.complexity_stats.space_complexity.r_squared = r_squared;
            let space_class = self.estimate_complexity_class(&self.complexity_stats.space_complexity.measurements);
            self.complexity_stats.space_complexity.estimated_class = space_class;
        }
    }
    
    /// Estimate complexity class from measurements
    fn estimate_complexity_class(&self, measurements: &[(usize, f64)]) -> String {
        if measurements.len() < 2 {
            return "Unknown".to_string();
        }
        
        // Simple heuristic based on growth rate
        let first = &measurements[0];
        let last = &measurements[measurements.len() - 1];
        
        let size_ratio = last.0 as f64 / first.0 as f64;
        let value_ratio = last.1 / first.1;
        
        if value_ratio <= size_ratio * 1.1 {
            "O(n)".to_string()
        } else if value_ratio <= size_ratio * size_ratio.log2() * 1.1 {
            "O(n log n)".to_string()
        } else if value_ratio <= size_ratio * size_ratio * 1.1 {
            "O(n²)".to_string()
        } else {
            "O(n^k) where k > 2".to_string()
        }
    }
    
    /// Get statistics for specific pattern
    pub fn get_pattern_stats(&self, pattern: &AccessPattern) -> Option<&PatternStatistics> {
        self.pattern_stats.get(pattern)
    }
    
    /// Get overall statistics
    pub fn get_overall_stats(&self) -> &OverallStatistics {
        &self.overall_stats
    }
    
    /// Get memory statistics
    pub fn get_memory_stats(&self) -> &MemoryStatistics {
        &self.memory_stats
    }
    
    /// Get performance statistics
    pub fn get_performance_stats(&self) -> &PerformanceStatistics {
        &self.performance_stats
    }
    
    /// Get complexity statistics
    pub fn get_complexity_stats(&self) -> &ComplexityStatistics {
        &self.complexity_stats
    }
    
    /// Generate comprehensive report
    pub fn generate_report(&self) -> String {
        let mut report = String::new();
        
        report.push_str("=== Access Statistics Report ===\n\n");
        
        // Overall statistics
        report.push_str(&format!("Overall Statistics:\n"));
        report.push_str(&format!("  Total Accesses: {}\n", self.overall_stats.total_accesses));
        report.push_str(&format!("  Elements Accessed: {}\n", self.overall_stats.elements_accessed));
        report.push_str(&format!("  Session Time: {:.2}s\n", self.overall_stats.session_time_ns as f64 / 1_000_000_000.0));
        report.push_str(&format!("  Pattern Switches: {}\n", self.overall_stats.pattern_switches));
        report.push_str(&format!("  Errors: {}\n\n", self.overall_stats.error_count));
        
        // Performance statistics
        report.push_str(&format!("Performance Statistics:\n"));
        report.push_str(&format!("  Throughput: {:.2} elements/sec\n", self.performance_stats.throughput_eps));
        report.push_str(&format!("  Average Latency: {:.2} ns\n", self.performance_stats.avg_latency_ns));
        report.push_str(&format!("  Cache Efficiency: {:.2}%\n", self.performance_stats.cache_efficiency * 100.0));
        report.push_str(&format!("  Bandwidth: {:.2} bytes/sec\n\n", self.performance_stats.bandwidth_bps));
        
        // Memory statistics
        report.push_str(&format!("Memory Statistics:\n"));
        report.push_str(&format!("  Current Usage: {} bytes\n", self.memory_stats.current_usage_bytes));
        report.push_str(&format!("  Peak Usage: {} bytes\n", self.memory_stats.peak_usage_bytes));
        report.push_str(&format!("  Average Usage: {:.2} bytes\n\n", self.memory_stats.average_usage_bytes));
        
        // Pattern-specific statistics
        report.push_str("Pattern-Specific Statistics:\n");
        for (pattern, stats) in &self.pattern_stats {
            report.push_str(&format!("  {:?}:\n", pattern));
            report.push_str(&format!("    Accesses: {}\n", stats.access_count));
            report.push_str(&format!("    Total Time: {:.2} ms\n", stats.total_time_ns as f64 / 1_000_000.0));
            report.push_str(&format!("    Avg Time: {:.2} ns\n", 
                if stats.access_count > 0 { stats.total_time_ns as f64 / stats.access_count as f64 } else { 0.0 }));
            report.push_str(&format!("    Cache Hits: {}\n", stats.cache_hits));
            report.push_str(&format!("    Cache Misses: {}\n", stats.cache_misses));
            report.push_str(&format!("    Bytes Accessed: {}\n\n", stats.bytes_accessed));
        }
        
        // Complexity analysis
        report.push_str("Complexity Analysis:\n");
        report.push_str(&format!("  Time Complexity: {}\n", self.complexity_stats.time_complexity.estimated_class));
        report.push_str(&format!("  Space Complexity: {}\n", self.complexity_stats.space_complexity.estimated_class));
        report.push_str(&format!("  Pass Count: {}\n", self.complexity_stats.pass_count));
        report.push_str(&format!("  Field Operations: {}\n", self.complexity_stats.field_operations));
        
        report
    }
    
    /// Reset all statistics
    pub fn reset(&mut self) {
        self.pattern_stats.clear();
        self.overall_stats = OverallStatistics::default();
        self.memory_stats = MemoryStatistics::default();
        self.performance_stats = PerformanceStatistics::default();
        self.complexity_stats = ComplexityStatistics::default();
        self.session_start = Instant::now();
    }
}

impl Default for AccessStatisticsTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Streaming polynomial wrapper with automatic pattern detection and optimization
/// Implements wrapper with automatic pattern detection, caching, and prefetching
#[derive(Clone, Debug)]
pub struct StreamingPolynomialWrapper<F: SumcheckField> {
    /// The underlying multilinear polynomial
    polynomial: MultilinearPolynomial<F>,
    
    /// Streaming oracle for sequential access
    streaming_oracle: StreamingOracle<F>,
    
    /// Access pattern hierarchy manager
    hierarchy: AccessPatternHierarchy,
    
    /// Statistics tracker
    stats_tracker: AccessStatisticsTracker,
    
    /// Cache for frequently accessed elements
    cache: PolynomialCache<F>,
    
    /// Prefetch buffer for sequential access patterns
    prefetch_buffer: PrefetchBuffer<F>,
    
    /// Configuration options
    config: WrapperConfiguration,
}

/// Prefetch buffer for optimizing sequential access patterns
#[derive(Clone, Debug)]
pub struct PrefetchBuffer<F: SumcheckField> {
    /// Buffered elements
    buffer: Vec<(usize, F)>, // (index, value) pairs
    
    /// Buffer size limit
    max_size: usize,
    
    /// Current buffer position
    position: usize,
    
    /// Prefetch strategy
    strategy: PrefetchStrategy,
    
    /// Hit/miss statistics
    hits: u64,
    misses: u64,
}

/// Prefetch strategies for different access patterns
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefetchStrategy {
    /// No prefetching
    None,
    /// Sequential prefetching (next N elements)
    Sequential(usize),
    /// Stride prefetching (every N-th element)
    Stride(usize),
    /// Adaptive prefetching based on access pattern
    Adaptive,
}

/// Configuration for the streaming polynomial wrapper
#[derive(Clone, Debug)]
pub struct WrapperConfiguration {
    /// Enable automatic pattern detection
    pub auto_pattern_detection: bool,
    
    /// Enable caching
    pub enable_caching: bool,
    
    /// Cache size limit
    pub cache_size: usize,
    
    /// Enable prefetching
    pub enable_prefetching: bool,
    
    /// Prefetch buffer size
    pub prefetch_buffer_size: usize,
    
    /// Prefetch strategy
    pub prefetch_strategy: PrefetchStrategy,
    
    /// Enable statistics tracking
    pub enable_statistics: bool,
    
    /// Optimization for different polynomial sizes
    pub size_optimization: SizeOptimization,
}

/// Size-based optimization strategies
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SizeOptimization {
    /// No size-specific optimization
    None,
    /// Optimize for small polynomials (< 1KB)
    Small,
    /// Optimize for medium polynomials (1KB - 1MB)
    Medium,
    /// Optimize for large polynomials (> 1MB)
    Large,
    /// Automatic size detection and optimization
    Adaptive,
}

impl<F: SumcheckField> PrefetchBuffer<F> {
    /// Create new prefetch buffer
    pub fn new(max_size: usize, strategy: PrefetchStrategy) -> Self {
        Self {
            buffer: Vec::with_capacity(max_size),
            max_size,
            position: 0,
            strategy,
            hits: 0,
            misses: 0,
        }
    }
    
    /// Check if element is in buffer
    pub fn get(&mut self, index: usize) -> Option<F> {
        if let Some(pos) = self.buffer.iter().position(|(i, _)| *i == index) {
            self.hits += 1;
            Some(self.buffer[pos].1)
        } else {
            self.misses += 1;
            None
        }
    }
    
    /// Add element to buffer
    pub fn put(&mut self, index: usize, value: F) {
        if self.buffer.len() >= self.max_size {
            // Remove oldest element (FIFO)
            self.buffer.remove(0);
        }
        self.buffer.push((index, value));
    }
    
    /// Prefetch elements based on strategy
    pub fn prefetch(&mut self, current_index: usize, polynomial: &MultilinearPolynomial<F>) -> SumcheckResult<()> {
        match &self.strategy {
            PrefetchStrategy::None => Ok(()),
            PrefetchStrategy::Sequential(count) => {
                self.prefetch_sequential(current_index, *count, polynomial)
            },
            PrefetchStrategy::Stride(stride) => {
                self.prefetch_stride(current_index, *stride, polynomial)
            },
            PrefetchStrategy::Adaptive => {
                self.prefetch_adaptive(current_index, polynomial)
            },
        }
    }
    
    /// Sequential prefetching
    fn prefetch_sequential(&mut self, start_index: usize, count: usize, polynomial: &MultilinearPolynomial<F>) -> SumcheckResult<()> {
        for i in 0..count {
            let index = start_index + i;
            if index < polynomial.size() && !self.buffer.iter().any(|(idx, _)| *idx == index) {
                let value = polynomial.get_evaluation(index)?;
                self.put(index, value);
            }
        }
        Ok(())
    }
    
    /// Stride prefetching
    fn prefetch_stride(&mut self, start_index: usize, stride: usize, polynomial: &MultilinearPolynomial<F>) -> SumcheckResult<()> {
        let mut index = start_index;
        let mut count = 0;
        
        while index < polynomial.size() && count < self.max_size / 2 {
            if !self.buffer.iter().any(|(idx, _)| *idx == index) {
                let value = polynomial.get_evaluation(index)?;
                self.put(index, value);
            }
            index += stride;
            count += 1;
        }
        Ok(())
    }
    
    /// Adaptive prefetching based on access patterns
    fn prefetch_adaptive(&mut self, current_index: usize, polynomial: &MultilinearPolynomial<F>) -> SumcheckResult<()> {
        // Simple adaptive strategy: prefetch next few elements
        // In practice, this would analyze access patterns and adapt accordingly
        self.prefetch_sequential(current_index, 4, polynomial)
    }
    
    /// Get hit rate
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
    
    /// Clear buffer
    pub fn clear(&mut self) {
        self.buffer.clear();
        self.position = 0;
    }
}

impl Default for WrapperConfiguration {
    fn default() -> Self {
        Self {
            auto_pattern_detection: true,
            enable_caching: true,
            cache_size: 1000,
            enable_prefetching: true,
            prefetch_buffer_size: 64,
            prefetch_strategy: PrefetchStrategy::Adaptive,
            enable_statistics: true,
            size_optimization: SizeOptimization::Adaptive,
        }
    }
}

impl<F: SumcheckField> StreamingPolynomialWrapper<F> {
    /// Create new streaming polynomial wrapper
    pub fn new(polynomial: MultilinearPolynomial<F>) -> Self {
        let config = WrapperConfiguration::default();
        Self::new_with_config(polynomial, config)
    }
    
    /// Create wrapper with custom configuration
    pub fn new_with_config(polynomial: MultilinearPolynomial<F>, config: WrapperConfiguration) -> Self {
        let evaluations = polynomial.raw_evaluations();
        let streaming_oracle = StreamingOracle::new(evaluations);
        
        let hierarchy = AccessPatternHierarchy::new(AccessPattern::Oracle);
        let stats_tracker = if config.enable_statistics {
            AccessStatisticsTracker::new()
        } else {
            AccessStatisticsTracker::new()
        };
        
        let cache = if config.enable_caching {
            PolynomialCache::with_capacity(config.cache_size)
        } else {
            PolynomialCache::new()
        };
        
        let prefetch_buffer = if config.enable_prefetching {
            PrefetchBuffer::new(config.prefetch_buffer_size, config.prefetch_strategy.clone())
        } else {
            PrefetchBuffer::new(0, PrefetchStrategy::None)
        };
        
        let mut wrapper = Self {
            polynomial,
            streaming_oracle,
            hierarchy,
            stats_tracker,
            cache,
            prefetch_buffer,
            config,
        };
        
        // Apply size-based optimizations
        wrapper.apply_size_optimizations();
        
        wrapper
    }
    
    /// Apply optimizations based on polynomial size
    fn apply_size_optimizations(&mut self) {
        let size_bytes = self.polynomial.size() * std::mem::size_of::<F>();
        
        let optimization = match self.config.size_optimization {
            SizeOptimization::Adaptive => {
                if size_bytes < 1024 {
                    SizeOptimization::Small
                } else if size_bytes < 1024 * 1024 {
                    SizeOptimization::Medium
                } else {
                    SizeOptimization::Large
                }
            },
            other => other,
        };
        
        match optimization {
            SizeOptimization::Small => {
                // For small polynomials, disable prefetching and use small cache
                self.config.enable_prefetching = false;
                self.config.cache_size = 100;
            },
            SizeOptimization::Medium => {
                // For medium polynomials, use moderate prefetching and cache
                self.config.prefetch_buffer_size = 32;
                self.config.cache_size = 500;
            },
            SizeOptimization::Large => {
                // For large polynomials, use aggressive prefetching and large cache
                self.config.prefetch_buffer_size = 128;
                self.config.cache_size = 2000;
                self.config.prefetch_strategy = PrefetchStrategy::Sequential(8);
            },
            _ => {},
        }
    }
    
    /// Get the underlying polynomial
    pub fn polynomial(&self) -> &MultilinearPolynomial<F> {
        &self.polynomial
    }
    
    /// Get mutable reference to polynomial
    pub fn polynomial_mut(&mut self) -> &mut MultilinearPolynomial<F> {
        &mut self.polynomial
    }
    
    /// Get streaming oracle
    pub fn streaming_oracle(&mut self) -> &mut StreamingOracle<F> {
        &mut self.streaming_oracle
    }
    
    /// Get statistics tracker
    pub fn stats_tracker(&self) -> &AccessStatisticsTracker {
        &self.stats_tracker
    }
    
    /// Get configuration
    pub fn config(&self) -> &WrapperConfiguration {
        &self.config
    }
    
    /// Update configuration
    pub fn update_config(&mut self, config: WrapperConfiguration) {
        self.config = config;
        self.apply_size_optimizations();
    }
}

impl<F: SumcheckField> PolynomialAccess<F> for StreamingPolynomialWrapper<F> {
    /// Oracle access with automatic pattern detection and caching
    fn oracle_access(&mut self, point: &[F]) -> SumcheckResult<F> {
        let start_time = Instant::now();
        
        // Validate and enforce access pattern
        let pattern = AccessPattern::Oracle;
        self.hierarchy.enforce_access(&pattern)?;
        
        // Check cache first
        if self.config.enable_caching {
            if let Some(cached) = self.cache.get_evaluation(point) {
                let duration = start_time.elapsed().as_nanos() as u64;
                self.stats_tracker.record_access(pattern, duration, std::mem::size_of::<F>() as u64);
                self.stats_tracker.record_cache_access(pattern, true);
                return Ok(cached);
            }
        }
        
        // Evaluate polynomial
        let result = self.polynomial.evaluate(point)?;
        
        // Cache the result
        if self.config.enable_caching {
            self.cache.store_evaluation(point.to_vec(), result);
        }
        
        // Record statistics
        let duration = start_time.elapsed().as_nanos() as u64;
        self.stats_tracker.record_access(pattern, duration, std::mem::size_of::<F>() as u64);
        self.stats_tracker.record_cache_access(pattern, false);
        
        Ok(result)
    }
    
    /// Random access with prefetching optimization
    fn random_access(&mut self, point: &[bool]) -> SumcheckResult<F> {
        let start_time = Instant::now();
        
        // Validate and enforce access pattern
        let pattern = AccessPattern::Random;
        self.hierarchy.enforce_access(&pattern)?;
        
        // Convert boolean point to index
        let index = F::from_binary_representation(point);
        
        // Check prefetch buffer first
        if self.config.enable_prefetching {
            if let Some(value) = self.prefetch_buffer.get(index) {
                let duration = start_time.elapsed().as_nanos() as u64;
                self.stats_tracker.record_access(pattern, duration, std::mem::size_of::<F>() as u64);
                self.stats_tracker.record_cache_access(pattern, true);
                return Ok(value);
            }
        }
        
        // Evaluate at hypercube point
        let result = self.polynomial.evaluate_hypercube(point)?;
        
        // Update prefetch buffer
        if self.config.enable_prefetching {
            self.prefetch_buffer.put(index, result);
            // Trigger prefetching
            self.prefetch_buffer.prefetch(index, &self.polynomial)?;
        }
        
        // Record statistics
        let duration = start_time.elapsed().as_nanos() as u64;
        self.stats_tracker.record_access(pattern, duration, std::mem::size_of::<F>() as u64);
        self.stats_tracker.record_cache_access(pattern, false);
        
        Ok(result)
    }
    
    /// Streaming access with automatic pattern detection
    fn streaming_access(&mut self) -> Option<F> {
        let start_time = Instant::now();
        
        // Validate and enforce access pattern
        let pattern = AccessPattern::Streaming;
        if self.hierarchy.enforce_access(&pattern).is_err() {
            return None;
        }
        
        // Get next element from streaming oracle
        let result = self.streaming_oracle.next();
        
        // Record statistics
        if result.is_some() {
            let duration = start_time.elapsed().as_nanos() as u64;
            self.stats_tracker.record_access(pattern, duration, std::mem::size_of::<F>() as u64);
        }
        
        result
    }
    
    /// Get supported patterns
    fn supported_patterns(&self) -> Vec<AccessPattern> {
        self.hierarchy.supported_patterns()
    }
    
    /// Get current pattern
    fn current_pattern(&self) -> AccessPattern {
        self.hierarchy.current_pattern()
    }
    
    /// Reset streaming access
    fn reset_streaming(&mut self) -> SumcheckResult<()> {
        self.streaming_oracle.reset();
        Ok(())
    }
    
    /// Get number of variables
    fn num_variables(&self) -> usize {
        self.polynomial.num_variables()
    }
}

#[cfg(test)]
mod streaming_oracle_tests {
    use super::*;
    use ark_test_curves::bls12_381::Fr as TestField;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    use std::time::Duration;
    
    /// Create test polynomial for testing
    fn create_test_polynomial(num_vars: usize) -> MultilinearPolynomial<TestField> {
        let size = 1 << num_vars;
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let evaluations: Vec<TestField> = (0..size)
            .map(|i| TestField::from(i as u64 + 1))
            .collect();
        
        MultilinearPolynomial::new(evaluations, num_vars).unwrap()
    }
    
    #[test]
    fn test_streaming_oracle_basic_functionality() {
        let data = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
        ];
        
        let mut oracle = StreamingOracle::new(data.clone());
        
        // Test size and initial state
        assert_eq!(oracle.size(), 4);
        assert_eq!(oracle.current_position(), 0);
        assert!(!oracle.is_at_end());
        assert_eq!(oracle.remaining(), 4);
        
        // Test sequential access
        assert_eq!(oracle.next(), Some(TestField::from(1u64)));
        assert_eq!(oracle.current_position(), 1);
        assert_eq!(oracle.remaining(), 3);
        
        assert_eq!(oracle.next(), Some(TestField::from(2u64)));
        assert_eq!(oracle.next(), Some(TestField::from(3u64)));
        assert_eq!(oracle.next(), Some(TestField::from(4u64)));
        
        // Test end of stream
        assert!(oracle.is_at_end());
        assert_eq!(oracle.remaining(), 0);
        assert_eq!(oracle.next(), None);
        
        // Test reset
        oracle.reset();
        assert_eq!(oracle.current_position(), 0);
        assert!(!oracle.is_at_end());
        assert_eq!(oracle.next(), Some(TestField::from(1u64)));
    }
    
    #[test]
    fn test_streaming_oracle_peek_operations() {
        let data = vec![
            TestField::from(10u64),
            TestField::from(20u64),
            TestField::from(30u64),
        ];
        
        let mut oracle = StreamingOracle::new(data);
        
        // Test peek without advancing
        assert_eq!(oracle.peek(), Some(TestField::from(10u64)));
        assert_eq!(oracle.current_position(), 0);
        
        // Test peek ahead
        assert_eq!(oracle.peek_ahead(0), Some(TestField::from(10u64)));
        assert_eq!(oracle.peek_ahead(1), Some(TestField::from(20u64)));
        assert_eq!(oracle.peek_ahead(2), Some(TestField::from(30u64)));
        assert_eq!(oracle.peek_ahead(3), None);
        
        // Advance and test peek again
        oracle.next();
        assert_eq!(oracle.peek(), Some(TestField::from(20u64)));
        assert_eq!(oracle.peek_ahead(1), Some(TestField::from(30u64)));
    }
    
    #[test]
    fn test_streaming_oracle_collect_operations() {
        let data = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
            TestField::from(5u64),
        ];
        
        let mut oracle = StreamingOracle::new(data.clone());
        
        // Test collect_n
        let first_three = oracle.collect_n(3).unwrap();
        assert_eq!(first_three, vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
        ]);
        assert_eq!(oracle.remaining(), 2);
        
        // Test collect_remaining
        let remaining = oracle.collect_remaining();
        assert_eq!(remaining, vec![
            TestField::from(4u64),
            TestField::from(5u64),
        ]);
        assert!(oracle.is_at_end());
        
        // Test collect_n with insufficient elements
        oracle.reset();
        oracle.skip(4);
        assert_eq!(oracle.collect_n(2), None);
    }
    
    #[test]
    fn test_streaming_oracle_skip_operation() {
        let data: Vec<TestField> = (0..10).map(|i| TestField::from(i)).collect();
        let mut oracle = StreamingOracle::new(data);
        
        // Test skip within bounds
        let skipped = oracle.skip(3);
        assert_eq!(skipped, 3);
        assert_eq!(oracle.current_position(), 3);
        assert_eq!(oracle.next(), Some(TestField::from(3u64)));
        
        // Test skip beyond end
        let skipped = oracle.skip(20);
        assert_eq!(skipped, 6); // Only 6 elements remaining
        assert!(oracle.is_at_end());
    }
    
    #[test]
    fn test_streaming_oracle_statistics() {
        let data: Vec<TestField> = (0..5).map(|i| TestField::from(i)).collect();
        let mut oracle = StreamingOracle::new(data);
        
        // Perform some operations
        oracle.next();
        oracle.next();
        oracle.reset();
        oracle.next();
        oracle.skip(2);
        
        let stats = oracle.get_statistics();
        assert_eq!(stats.next_calls, 3);
        assert_eq!(stats.reset_calls, 1);
        assert_eq!(stats.elements_accessed, 5); // 3 next + 2 skip
        assert!(stats.access_time_ns > 0);
    }
    
    #[test]
    fn test_streaming_oracle_iterator() {
        let data: Vec<TestField> = (1..=5).map(|i| TestField::from(i)).collect();
        let oracle = StreamingOracle::new(data.clone());
        
        let collected: Vec<TestField> = oracle.collect();
        assert_eq!(collected, data);
    }
    
    #[test]
    fn test_access_pattern_hierarchy() {
        // Test pattern ordering
        assert!(AccessPattern::Streaming < AccessPattern::Random);
        assert!(AccessPattern::Random < AccessPattern::Oracle);
        
        // Test supports relationship
        assert!(AccessPattern::Oracle.supports(&AccessPattern::Random));
        assert!(AccessPattern::Oracle.supports(&AccessPattern::Streaming));
        assert!(AccessPattern::Random.supports(&AccessPattern::Streaming));
        assert!(!AccessPattern::Streaming.supports(&AccessPattern::Random));
        
        // Test supported patterns
        let oracle_patterns = AccessPattern::Oracle.supported_patterns();
        assert_eq!(oracle_patterns.len(), 3);
        assert!(oracle_patterns.contains(&AccessPattern::Oracle));
        assert!(oracle_patterns.contains(&AccessPattern::Random));
        assert!(oracle_patterns.contains(&AccessPattern::Streaming));
        
        let streaming_patterns = AccessPattern::Streaming.supported_patterns();
        assert_eq!(streaming_patterns.len(), 1);
        assert!(streaming_patterns.contains(&AccessPattern::Streaming));
    }
    
    #[test]
    fn test_access_pattern_hierarchy_manager() {
        let mut hierarchy = AccessPatternHierarchy::new(AccessPattern::Oracle);
        
        // Test initial state
        assert_eq!(hierarchy.current_pattern(), AccessPattern::Streaming);
        assert_eq!(hierarchy.max_pattern(), AccessPattern::Oracle);
        
        // Test valid upgrade
        assert!(hierarchy.upgrade_pattern(AccessPattern::Random).is_ok());
        assert_eq!(hierarchy.current_pattern(), AccessPattern::Random);
        
        // Test invalid upgrade (beyond max)
        let mut limited_hierarchy = AccessPatternHierarchy::new(AccessPattern::Random);
        assert!(limited_hierarchy.upgrade_pattern(AccessPattern::Oracle).is_err());
        
        // Test downgrade
        assert!(hierarchy.downgrade_pattern(AccessPattern::Streaming).is_ok());
        assert_eq!(hierarchy.current_pattern(), AccessPattern::Streaming);
        
        // Test invalid downgrade
        assert!(hierarchy.downgrade_pattern(AccessPattern::Random).is_err());
    }
    
    #[test]
    fn test_access_pattern_detector() {
        let mut detector = AccessPatternDetector::new();
        
        // Record some access patterns
        detector.record_access(AccessPattern::Streaming);
        detector.record_access(AccessPattern::Streaming);
        detector.record_access(AccessPattern::Random);
        detector.record_access(AccessPattern::Streaming);
        
        // Check detection
        assert_eq!(detector.detected_pattern(), AccessPattern::Streaming);
        assert!(detector.confidence() > 0.5);
        
        let stats = detector.pattern_statistics();
        assert_eq!(stats[&AccessPattern::Streaming], 3);
        assert_eq!(stats[&AccessPattern::Random], 1);
    }
    
    #[test]
    fn test_polynomial_access_trait() {
        let poly = create_test_polynomial(3);
        let mut wrapper = StreamingPolynomialWrapper::new(poly);
        
        // Test oracle access
        let point = vec![TestField::from(0u64), TestField::from(1u64), TestField::from(0u64)];
        let result = wrapper.oracle_access(&point).unwrap();
        assert_eq!(result, TestField::from(3u64)); // Binary 010 = index 2, value 3
        
        // Test random access
        let bool_point = vec![false, true, false]; // Same as above
        let result = wrapper.random_access(&bool_point).unwrap();
        assert_eq!(result, TestField::from(3u64));
        
        // Test streaming access
        let first = wrapper.streaming_access().unwrap();
        assert_eq!(first, TestField::from(1u64)); // First element
        
        let second = wrapper.streaming_access().unwrap();
        assert_eq!(second, TestField::from(2u64)); // Second element
        
        // Test reset streaming
        wrapper.reset_streaming().unwrap();
        let first_again = wrapper.streaming_access().unwrap();
        assert_eq!(first_again, TestField::from(1u64));
    }
    
    #[test]
    fn test_streaming_polynomial_wrapper_caching() {
        let poly = create_test_polynomial(2);
        let mut config = WrapperConfiguration::default();
        config.enable_caching = true;
        config.cache_size = 10;
        
        let mut wrapper = StreamingPolynomialWrapper::new_with_config(poly, config);
        
        let point = vec![TestField::from(1u64), TestField::from(0u64)];
        
        // First access (cache miss)
        let result1 = wrapper.oracle_access(&point).unwrap();
        
        // Second access (cache hit)
        let result2 = wrapper.oracle_access(&point).unwrap();
        
        assert_eq!(result1, result2);
        
        // Check statistics show cache hit
        let stats = wrapper.stats_tracker();
        let oracle_stats = stats.get_pattern_stats(&AccessPattern::Oracle).unwrap();
        assert!(oracle_stats.cache_hits > 0);
    }
    
    #[test]
    fn test_prefetch_buffer() {
        let poly = create_test_polynomial(3);
        let mut buffer = PrefetchBuffer::new(4, PrefetchStrategy::Sequential(2));
        
        // Test miss
        assert_eq!(buffer.get(0), None);
        
        // Add element
        buffer.put(0, TestField::from(42u64));
        
        // Test hit
        assert_eq!(buffer.get(0), Some(TestField::from(42u64)));
        
        // Test prefetching
        buffer.prefetch(1, &poly).unwrap();
        
        // Should have prefetched elements 1 and 2
        assert_eq!(buffer.get(1), Some(TestField::from(2u64)));
        assert_eq!(buffer.get(2), Some(TestField::from(3u64)));
    }
    
    #[test]
    fn test_access_statistics_tracker() {
        let mut tracker = AccessStatisticsTracker::new();
        
        // Record some accesses
        tracker.record_access(AccessPattern::Oracle, 1000, 8);
        tracker.record_access(AccessPattern::Random, 500, 8);
        tracker.record_cache_access(AccessPattern::Oracle, true);
        tracker.record_cache_access(AccessPattern::Random, false);
        
        // Check overall statistics
        let overall = tracker.get_overall_stats();
        assert_eq!(overall.total_accesses, 2);
        assert_eq!(overall.elements_accessed, 2);
        assert_eq!(overall.bytes_transferred, 16);
        
        // Check pattern-specific statistics
        let oracle_stats = tracker.get_pattern_stats(&AccessPattern::Oracle).unwrap();
        assert_eq!(oracle_stats.access_count, 1);
        assert_eq!(oracle_stats.total_time_ns, 1000);
        assert_eq!(oracle_stats.cache_hits, 1);
        
        let random_stats = tracker.get_pattern_stats(&AccessPattern::Random).unwrap();
        assert_eq!(random_stats.access_count, 1);
        assert_eq!(random_stats.total_time_ns, 500);
        assert_eq!(random_stats.cache_misses, 1);
        
        // Check performance statistics
        let perf = tracker.get_performance_stats();
        assert!(perf.cache_efficiency > 0.0);
        assert!(perf.throughput_eps > 0.0);
    }
    
    #[test]
    fn test_size_optimization() {
        // Test small polynomial optimization
        let small_poly = create_test_polynomial(2); // 4 elements
        let small_wrapper = StreamingPolynomialWrapper::new(small_poly);
        // Small polynomials should have prefetching disabled
        assert_eq!(small_wrapper.config().prefetch_strategy, PrefetchStrategy::None);
        
        // Test large polynomial optimization  
        let large_poly = create_test_polynomial(10); // 1024 elements
        let large_wrapper = StreamingPolynomialWrapper::new(large_poly);
        // Large polynomials should have aggressive prefetching
        assert!(large_wrapper.config().prefetch_buffer_size >= 64);
    }
    
    #[test]
    fn test_complexity_analysis() {
        let mut tracker = AccessStatisticsTracker::new();
        
        // Add measurements for different sizes
        tracker.add_complexity_measurement(100, 100.0, 50.0);
        tracker.add_complexity_measurement(200, 200.0, 50.0);
        tracker.add_complexity_measurement(400, 400.0, 50.0);
        
        let complexity = tracker.get_complexity_stats();
        
        // Should detect linear time complexity
        assert_eq!(complexity.time_complexity.estimated_class, "O(n)");
        
        // Should detect constant space complexity
        assert_eq!(complexity.space_complexity.estimated_class, "O(n)");
    }
    
    #[test]
    fn test_batch_operations() {
        let poly = create_test_polynomial(3);
        let mut wrapper = StreamingPolynomialWrapper::new(poly);
        
        // Test batch oracle access
        let points = vec![
            vec![TestField::from(0u64), TestField::from(0u64), TestField::from(0u64)],
            vec![TestField::from(1u64), TestField::from(0u64), TestField::from(0u64)],
            vec![TestField::from(0u64), TestField::from(1u64), TestField::from(0u64)],
        ];
        
        let results = wrapper.batch_oracle_access(&points).unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0], TestField::from(1u64)); // Index 0
        assert_eq!(results[1], TestField::from(5u64)); // Index 4
        assert_eq!(results[2], TestField::from(3u64)); // Index 2
        
        // Test batch random access
        let bool_points = vec![
            vec![false, false, false],
            vec![true, false, false],
            vec![false, true, false],
        ];
        
        let results = wrapper.batch_random_access(&bool_points).unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0], TestField::from(1u64));
        assert_eq!(results[1], TestField::from(5u64));
        assert_eq!(results[2], TestField::from(3u64));
    }
    
    #[test]
    fn test_performance_characteristics() {
        let poly = create_test_polynomial(8); // 256 elements
        let mut wrapper = StreamingPolynomialWrapper::new(poly);
        
        let start = std::time::Instant::now();
        
        // Perform many streaming accesses
        for _ in 0..100 {
            wrapper.streaming_access();
        }
        
        let streaming_time = start.elapsed();
        
        wrapper.reset_streaming().unwrap();
        let start = std::time::Instant::now();
        
        // Perform many random accesses
        for i in 0..100 {
            let index = i % 256;
            let bits = TestField::to_binary_representation(index, 8);
            wrapper.random_access(&bits).unwrap();
        }
        
        let random_time = start.elapsed();
        
        // Streaming should be faster than random access for sequential patterns
        // (This might not always be true due to caching, but it's a general expectation)
        println!("Streaming time: {:?}, Random time: {:?}", streaming_time, random_time);
        
        // Check that statistics were recorded
        let stats = wrapper.stats_tracker();
        assert!(stats.get_overall_stats().total_accesses >= 200);
    }
    
    #[test]
    fn test_error_handling() {
        let poly = create_test_polynomial(2);
        let mut wrapper = StreamingPolynomialWrapper::new(poly);
        
        // Test invalid point dimension for oracle access
        let invalid_point = vec![TestField::from(0u64)]; // Should be 2 elements
        assert!(wrapper.oracle_access(&invalid_point).is_err());
        
        // Test invalid point dimension for random access
        let invalid_bool_point = vec![false]; // Should be 2 elements
        assert!(wrapper.random_access(&invalid_bool_point).is_err());
        
        // Test access pattern validation
        let mut limited_hierarchy = AccessPatternHierarchy::new(AccessPattern::Streaming);
        assert!(limited_hierarchy.validate_access(&AccessPattern::Oracle).is_err());
    }
    
    #[test]
    fn test_memory_usage_tracking() {
        let poly = create_test_polynomial(4);
        let wrapper = StreamingPolynomialWrapper::new(poly);
        
        let memory_usage = wrapper.streaming_oracle().memory_usage();
        assert!(memory_usage > 0);
        
        // Memory usage should be roughly: 16 elements * field_size + metadata
        let expected_min = 16 * std::mem::size_of::<TestField>();
        assert!(memory_usage >= expected_min);
    }
}

/// Multilinear polynomial p(X) ∈ F≤1[X1,...,Xn] with comprehensive functionality
/// Stores evaluations p := [p(⟨i⟩)]^(2^n-1)_(i=0) over {0,1}^n in MSB-first order
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultilinearPolynomial<F: SumcheckField> {
    /// Evaluations p := [p(⟨i⟩)]^(2^n-1)_(i=0) over {0,1}^n in MSB-first order
    /// Each evaluation corresponds to p(⟨i⟩) where ⟨i⟩ is the n-bit binary representation of i
    pub evaluations: Vec<SumcheckFieldElement<F>>,
    
    /// Number of variables n
    pub num_vars: usize,
    
    /// Polynomial metadata for analysis and optimization
    pub metadata: PolynomialMetadata,
    
    /// Cached computations for performance
    pub cache: PolynomialCache<F>,
    
    /// Security context
    pub security_context: SecurityContext,
}

/// Comprehensive metadata for polynomial analysis and optimization
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PolynomialMetadata {
    /// Number of variables n
    pub num_vars: usize,
    
    /// Total size N = 2^n
    pub size: usize,
    
    /// Creation timestamp
    pub creation_time: Instant,
    
    /// Last modification timestamp
    pub last_modified: Instant,
    
    /// Number of evaluations performed
    pub evaluation_count: u64,
    
    /// Number of partial evaluations performed
    pub partial_evaluation_count: u64,
    
    /// Whether polynomial has been verified as multilinear
    pub verified_multilinear: bool,
    
    /// Sparsity information (number of non-zero evaluations)
    pub non_zero_count: usize,
    
    /// Memory usage in bytes
    pub memory_usage: usize,
    
    /// Performance statistics
    pub performance_stats: PerformanceStats,
}

/// Performance statistics for polynomial operations
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PerformanceStats {
    /// Total time spent on evaluations (nanoseconds)
    pub evaluation_time_ns: u64,
    
    /// Total time spent on partial evaluations (nanoseconds)
    pub partial_evaluation_time_ns: u64,
    
    /// Total time spent on verification (nanoseconds)
    pub verification_time_ns: u64,
    
    /// Cache hit rate (0.0 to 1.0)
    pub cache_hit_rate: f64,
    
    /// Average evaluation time (nanoseconds)
    pub avg_evaluation_time_ns: f64,
}

/// Cache for polynomial computations to improve performance
#[derive(Clone, Debug, Default)]
pub struct PolynomialCache<F: SumcheckField> {
    /// Cached evaluations at arbitrary points
    evaluation_cache: HashMap<Vec<u64>, F>, // Using u64 representation for keys
    
    /// Cached partial evaluations
    partial_evaluation_cache: HashMap<Vec<u64>, MultilinearPolynomial<F>>,
    
    /// Cache statistics
    cache_hits: u64,
    cache_misses: u64,
    
    /// Maximum cache size
    max_cache_size: usize,
}

impl<F: SumcheckField> PolynomialCache<F> {
    /// Create new cache with default size limit
    pub fn new() -> Self {
        Self {
            evaluation_cache: HashMap::new(),
            partial_evaluation_cache: HashMap::new(),
            cache_hits: 0,
            cache_misses: 0,
            max_cache_size: 1000, // Default cache size
        }
    }
    
    /// Create cache with custom size limit
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            evaluation_cache: HashMap::with_capacity(capacity),
            partial_evaluation_cache: HashMap::with_capacity(capacity),
            cache_hits: 0,
            cache_misses: 0,
            max_cache_size: capacity,
        }
    }
    
    /// Convert field point to cache key
    fn point_to_key(point: &[F]) -> Vec<u64> {
        // Convert field elements to u64 representation using cryptographic hashing
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        
        let mut keys = Vec::with_capacity(point.len());
        
        for elem in point {
            // Serialize field element to bytes
            let bytes = elem.into_bigint().to_bytes_le();
            
            // Use cryptographic hash for better distribution
            let mut hasher = DefaultHasher::new();
            bytes.hash(&mut hasher);
            let hash = hasher.finish();
            
            // Also include the raw bytes for uniqueness
            let mut key = hash;
            for (i, &byte) in bytes.iter().take(8).enumerate() {
                key ^= (byte as u64) << (i * 8);
            }
            
            keys.push(key);
        }).collect()
    }
    
    /// Get cached evaluation if available
    pub fn get_evaluation(&self, point: &[F]) -> Option<F> {
        let key = Self::point_to_key(point);
        self.evaluation_cache.get(&key).copied()
    }
    
    /// Store evaluation in cache
    pub fn store_evaluation(&mut self, point: Vec<F>, value: F) {
        if self.evaluation_cache.len() < self.max_cache_size {
            let key = Self::point_to_key(&point);
            self.evaluation_cache.insert(key, value);
        }
    }
    
    /// Get cache hit rate
    pub fn hit_rate(&self) -> f64 {
        let total = self.cache_hits + self.cache_misses;
        if total == 0 {
            0.0
        } else {
            self.cache_hits as f64 / total as f64
        }
    }
    
    /// Clear cache
    pub fn clear(&mut self) {
        self.evaluation_cache.clear();
        self.partial_evaluation_cache.clear();
        self.cache_hits = 0;
        self.cache_misses = 0;
    }
}

impl<F: SumcheckField> PolynomialMetadata {
    /// Create new metadata for polynomial with n variables
    pub fn new(num_vars: usize) -> Self {
        let now = Instant::now();
        Self {
            num_vars,
            size: 1 << num_vars,
            creation_time: now,
            last_modified: now,
            evaluation_count: 0,
            partial_evaluation_count: 0,
            verified_multilinear: false,
            non_zero_count: 0,
            memory_usage: 0,
            performance_stats: PerformanceStats::default(),
        }
    }
    
    /// Update metadata after evaluation
    pub fn record_evaluation(&mut self, duration_ns: u64) {
        self.evaluation_count += 1;
        self.performance_stats.evaluation_time_ns += duration_ns;
        self.performance_stats.avg_evaluation_time_ns = 
            self.performance_stats.evaluation_time_ns as f64 / self.evaluation_count as f64;
        self.last_modified = Instant::now();
    }
    
    /// Update metadata after partial evaluation
    pub fn record_partial_evaluation(&mut self, duration_ns: u64) {
        self.partial_evaluation_count += 1;
        self.performance_stats.partial_evaluation_time_ns += duration_ns;
        self.last_modified = Instant::now();
    }
    
    /// Update sparsity information
    pub fn update_sparsity(&mut self, non_zero_count: usize) {
        self.non_zero_count = non_zero_count;
    }
    
    /// Calculate and update memory usage
    pub fn update_memory_usage(&mut self, size: usize) {
        // Estimate memory usage: size * field_element_size + metadata overhead
        let field_element_size = std::mem::size_of::<F>();
        let metadata_size = std::mem::size_of::<Self>();
        self.memory_usage = size * field_element_size + metadata_size;
    }
}

impl<F: SumcheckField> MultilinearPolynomial<F> {
    /// Create new multilinear polynomial with validation
    /// Implements the fundamental multilinear polynomial structure from Section 2.1
    pub fn new(evaluations: Vec<F>, num_vars: usize) -> SumcheckResult<Self> {
        let expected_size = 1 << num_vars;
        if evaluations.len() != expected_size {
            return Err(SumcheckError::InvalidPolynomialSize {
                expected: expected_size,
                actual: evaluations.len(),
            });
        }
        
        // Convert to SumcheckFieldElement with metadata
        let evaluations: Vec<SumcheckFieldElement<F>> = evaluations.into_iter()
            .map(SumcheckFieldElement::new)
            .collect();
        
        let mut metadata = PolynomialMetadata::new(num_vars);
        
        // Calculate sparsity
        let non_zero_count = evaluations.iter().filter(|e| !e.is_zero()).count();
        metadata.update_sparsity(non_zero_count);
        metadata.update_memory_usage(evaluations.len());
        
        let mut poly = Self {
            evaluations,
            num_vars,
            metadata,
            cache: PolynomialCache::new(),
            security_context: SecurityContext::default(),
        };
        
        // Verify multilinear property during construction
        if !poly.verify_multilinear()? {
            return Err(SumcheckError::NotMultilinear);
        }
        
        poly.metadata.verified_multilinear = true;
        
        Ok(poly)
    }
    
    /// Create polynomial with explicit security context
    pub fn new_secure(evaluations: Vec<F>, num_vars: usize, security_context: SecurityContext) -> SumcheckResult<Self> {
        let mut poly = Self::new(evaluations, num_vars)?;
        poly.security_context = security_context;
        Ok(poly)
    }
    
    /// Create polynomial from raw evaluations without validation (unsafe but fast)
    pub fn from_evaluations_unchecked(evaluations: Vec<F>, num_vars: usize) -> Self {
        let evaluations: Vec<SumcheckFieldElement<F>> = evaluations.into_iter()
            .map(SumcheckFieldElement::new)
            .collect();
        
        let mut metadata = PolynomialMetadata::new(num_vars);
        let non_zero_count = evaluations.iter().filter(|e| !e.is_zero()).count();
        metadata.update_sparsity(non_zero_count);
        metadata.update_memory_usage(evaluations.len());
        
        Self {
            evaluations,
            num_vars,
            metadata,
            cache: PolynomialCache::new(),
            security_context: SecurityContext::default(),
        }
    }
    
    /// Get the size N = 2^n of the polynomial
    pub fn size(&self) -> usize {
        self.evaluations.len()
    }
    
    /// Get number of variables n
    pub fn num_variables(&self) -> usize {
        self.num_vars
    }
    
    /// Check if polynomial is sparse (has many zero evaluations)
    pub fn is_sparse(&self) -> bool {
        let sparsity_threshold = 0.1; // Consider sparse if >90% zeros
        let zero_count = self.evaluations.iter().filter(|e| e.is_zero()).count();
        (zero_count as f64 / self.evaluations.len() as f64) > (1.0 - sparsity_threshold)
    }
    
    /// Get raw evaluations as field elements
    pub fn raw_evaluations(&self) -> Vec<F> {
        self.evaluations.iter().map(|e| e.element).collect()
    }
    
    /// Multilinear extension v̂(X) such that v̂(i) = v[int(i)] for i ∈ {0,1}^n
    /// This is the fundamental operation from Definition 2.1 of the paper
    /// Creates a multilinear polynomial that extends the given vector v
    pub fn multilinear_extension(v: &[F]) -> SumcheckResult<Self> {
        if v.is_empty() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Cannot create multilinear extension of empty vector".to_string(),
            });
        }
        
        // Calculate the minimum number of variables needed
        let num_vars = if v.len() == 1 {
            0 // Special case: constant polynomial
        } else {
            (v.len() as f64).log2().ceil() as usize
        };
        
        let expected_size = if num_vars == 0 { 1 } else { 1 << num_vars };
        
        let mut evaluations = v.to_vec();
        
        // Pad with zeros if necessary to make size exactly 2^n
        if evaluations.len() < expected_size {
            evaluations.resize(expected_size, F::zero());
        } else if evaluations.len() > expected_size {
            // If input is larger than 2^n, we need to find the next power of 2
            let actual_num_vars = (evaluations.len() as f64).log2().ceil() as usize;
            let actual_size = 1 << actual_num_vars;
            evaluations.resize(actual_size, F::zero());
            return Self::new(evaluations, actual_num_vars);
        }
        
        let poly = Self::new(evaluations, num_vars)?;
        
        // Verify extension property: v̂(i) = v[int(i)] for i ∈ {0,1}^n
        for i in 0..v.len().min(poly.size()) {
            let binary_point = F::to_binary_representation(i, num_vars);
            let field_point: Vec<F> = binary_point.iter()
                .map(|&bit| if bit { F::one() } else { F::zero() })
                .collect();
            
            if num_vars > 0 {
                let extended_value = poly.evaluate_hypercube(&binary_point)?;
                if extended_value != v[i] {
                    return Err(SumcheckError::InvalidConfiguration {
                        message: format!("Extension property violated at index {}", i),
                    });
                }
            }
        }
        
        Ok(poly)
    }
    
    /// Create multilinear extension with validation of input vector size
    /// Ensures input vector size is exactly 2^n for some n
    pub fn multilinear_extension_exact(v: &[F]) -> SumcheckResult<Self> {
        if v.is_empty() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Cannot create multilinear extension of empty vector".to_string(),
            });
        }
        
        // Check if length is a power of 2
        if v.len() & (v.len() - 1) != 0 {
            return Err(SumcheckError::InvalidPolynomialSize {
                expected: v.len().next_power_of_two(),
                actual: v.len(),
            });
        }
        
        let num_vars = (v.len() as f64).log2() as usize;
        Self::new(v.to_vec(), num_vars)
    }
    
    /// Test the multilinear extension property on the boolean hypercube
    /// Verifies that v̂(i) = v[int(i)] for all i ∈ {0,1}^n
    pub fn test_extension_property(&self, original_vector: &[F]) -> SumcheckResult<bool> {
        if original_vector.len() > self.size() {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Original vector is larger than polynomial size".to_string(),
            });
        }
        
        for i in 0..original_vector.len() {
            let binary_point = F::to_binary_representation(i, self.num_vars);
            let extended_value = self.evaluate_hypercube(&binary_point)?;
            
            if extended_value != original_vector[i] {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Convert from vector with automatic size detection and validation
    pub fn from_vector(v: Vec<F>) -> SumcheckResult<Self> {
        Self::multilinear_extension(&v)
    }
    
    /// Convert from vector with explicit number of variables
    pub fn from_vector_with_vars(v: Vec<F>, num_vars: usize) -> SumcheckResult<Self> {
        let expected_size = 1 << num_vars;
        if v.len() != expected_size {
            return Err(SumcheckError::InvalidPolynomialSize {
                expected: expected_size,
                actual: v.len(),
            });
        }
        Self::new(v, num_vars)
    }

    /// Get evaluation at specific index
    pub fn get_evaluation(&self, index: usize) -> SumcheckResult<F> {
        if index >= self.evaluations.len() {
            return Err(SumcheckError::IndexOutOfBounds {
                index,
                size: self.evaluations.len(),
            });
        }
        Ok(self.evaluations[index].element)
    }
    
    /// Set evaluation at specific index
    pub fn set_evaluation(&mut self, index: usize, value: F) -> SumcheckResult<()> {
        if index >= self.evaluations.len() {
            return Err(SumcheckError::IndexOutOfBounds {
                index,
                size: self.evaluations.len(),
            });
        }
        
        self.evaluations[index] = SumcheckFieldElement::new(value);
        self.metadata.last_modified = Instant::now();
        self.cache.clear(); // Clear cache since polynomial changed
        
        Ok(())
    }
    
    /// Evaluation at arbitrary point z ∈ F^n using Lagrange interpolation
    /// Implements the formula: p(z) = ∑_(x∈{0,1}^n) χ_x(z) · p(x)
    /// This is the fundamental evaluation method from the paper
    pub fn evaluate(&mut self, point: &[F]) -> SumcheckResult<F> {
        let start_time = Instant::now();
        
        if point.len() != self.num_vars {
            return Err(SumcheckError::InvalidPointDimension {
                expected: self.num_vars,
                actual: point.len(),
            });
        }
        
        // Check cache first
        if let Some(cached) = self.cache.get_evaluation(point) {
            self.cache.cache_hits += 1;
            return Ok(cached);
        }
        
        self.cache.cache_misses += 1;
        
        let mut result = F::zero();
        
        // For each point x ∈ {0,1}^n, compute χ_x(z) · p(x)
        for i in 0..self.size() {
            let binary_point = F::to_binary_representation(i, self.num_vars);
            let lagrange_value = self.compute_lagrange_basis(&binary_point, point);
            result += lagrange_value * self.evaluations[i].element;
        }
        
        // Cache the result
        self.cache.store_evaluation(point.to_vec(), result);
        
        // Update metadata
        let duration = start_time.elapsed();
        self.metadata.record_evaluation(duration.as_nanos() as u64);
        
        Ok(result)
    }
    
    /// Boolean hypercube evaluation p(x) for x ∈ {0,1}^n
    /// Direct lookup for boolean points (most efficient)
    pub fn evaluate_hypercube(&self, point: &[bool]) -> SumcheckResult<F> {
        if point.len() != self.num_vars {
            return Err(SumcheckError::InvalidPointDimension {
                expected: self.num_vars,
                actual: point.len(),
            });
        }
        
        let index = F::from_binary_representation(point);
        if index >= self.evaluations.len() {
            return Err(SumcheckError::IndexOutOfBounds { 
                index, 
                size: self.evaluations.len() 
            });
        }
        
        Ok(self.evaluations[index].element)
    }
    
    /// Optimized evaluation using Horner's method for dense polynomials
    /// More efficient than Lagrange interpolation for certain cases
    pub fn evaluate_horner(&mut self, point: &[F]) -> SumcheckResult<F> {
        if point.len() != self.num_vars {
            return Err(SumcheckError::InvalidPointDimension {
                expected: self.num_vars,
                actual: point.len(),
            });
        }
        
        // Check cache first
        if let Some(cached) = self.cache.get_evaluation(point) {
            self.cache.cache_hits += 1;
            return Ok(cached);
        }
        
        self.cache.cache_misses += 1;
        let start_time = Instant::now();
        
        let mut result = F::zero();
        
        // Horner's method: evaluate from most significant variable to least
        for i in 0..self.size() {
            let mut term = self.evaluations[i].element;
            
            // Multiply by appropriate Lagrange basis polynomial
            for (var_idx, &point_val) in point.iter().enumerate() {
                let bit = (i >> (self.num_vars - 1 - var_idx)) & 1 == 1;
                term *= if bit { point_val } else { F::one() - point_val };
            }
            
            result += term;
        }
        
        // Cache the result
        self.cache.store_evaluation(point.to_vec(), result);
        
        // Update metadata
        let duration = start_time.elapsed();
        self.metadata.record_evaluation(duration.as_nanos() as u64);
        
        Ok(result)
    }
    
    /// Optimized evaluation for sparse polynomials
    /// Only computes terms for non-zero evaluations
    pub fn evaluate_sparse(&mut self, point: &[F]) -> SumcheckResult<F> {
        if point.len() != self.num_vars {
            return Err(SumcheckError::InvalidPointDimension {
                expected: self.num_vars,
                actual: point.len(),
            });
        }
        
        // Check cache first
        if let Some(cached) = self.cache.get_evaluation(point) {
            self.cache.cache_hits += 1;
            return Ok(cached);
        }
        
        self.cache.cache_misses += 1;
        let start_time = Instant::now();
        
        let mut result = F::zero();
        
        // Only compute for non-zero evaluations
        for (i, evaluation) in self.evaluations.iter().enumerate() {
            if !evaluation.is_zero() {
                let binary_point = F::to_binary_representation(i, self.num_vars);
                let lagrange_value = self.compute_lagrange_basis(&binary_point, point);
                result += lagrange_value * evaluation.element;
            }
        }
        
        // Cache the result
        self.cache.store_evaluation(point.to_vec(), result);
        
        // Update metadata
        let duration = start_time.elapsed();
        self.metadata.record_evaluation(duration.as_nanos() as u64);
        
        Ok(result)
    }
    
    /// Compute Lagrange basis polynomial χ_x(z) for x ∈ {0,1}^n and z ∈ F^n
    /// Implements χ_x(z) = ∏^n_(i=1)(x_i·z_i + (1-x_i)·(1-z_i))
    fn compute_lagrange_basis(&self, x: &[bool], z: &[F]) -> F {
        assert_eq!(x.len(), z.len());
        assert_eq!(x.len(), self.num_vars);
        
        let mut result = F::one();
        
        for (i, (&x_i, &z_i)) in x.iter().zip(z.iter()).enumerate() {
            let term = if x_i {
                z_i // x_i = 1: contributes z_i
            } else {
                F::one() - z_i // x_i = 0: contributes (1 - z_i)
            };
            result *= term;
        }
        
        result
    }
    
    /// Batch evaluation at multiple points for efficiency
    pub fn batch_evaluate(&mut self, points: &[Vec<F>]) -> SumcheckResult<Vec<F>> {
        let mut results = Vec::with_capacity(points.len());
        
        for point in points {
            let result = if self.is_sparse() {
                self.evaluate_sparse(point)?
            } else {
                self.evaluate(point)?
            };
            results.push(result);
        }
        
        Ok(results)
    }
    
    /// Evaluate at a single variable point (for univariate case)
    pub fn evaluate_univariate(&mut self, x: F) -> SumcheckResult<F> {
        if self.num_vars != 1 {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Expected univariate polynomial, got {} variables", self.num_vars),
            });
        }
        
        self.evaluate(&[x])
    }
    
    /// Evaluate at zero (useful for protocol verification)
    pub fn evaluate_at_zero(&self) -> F {
        if self.evaluations.is_empty() {
            F::zero()
        } else {
            self.evaluations[0].element // p(0,...,0) is always the first evaluation
        }
    }
    
    /// Evaluate at one (useful for protocol verification)
    pub fn evaluate_at_one(&self) -> F {
        if self.evaluations.is_empty() {
            F::zero()
        } else {
            // p(1,...,1) is always the last evaluation
            self.evaluations[self.evaluations.len() - 1].element
        }
    }
    
    /// Partial evaluation fixing first k variables to values in partial_point
    /// Returns polynomial in remaining (n-k) variables
    /// This is a fundamental operation for sumcheck protocols
    pub fn partial_evaluate(&mut self, partial_point: &[F]) -> SumcheckResult<Self> {
        let start_time = Instant::now();
        
        if partial_point.len() > self.num_vars {
            return Err(SumcheckError::InvalidPartialPoint {
                max_vars: self.num_vars,
                provided: partial_point.len(),
            });
        }
        
        if partial_point.is_empty() {
            return Ok(self.clone());
        }
        
        let remaining_vars = self.num_vars - partial_point.len();
        let new_size = 1 << remaining_vars;
        let mut new_evaluations = Vec::with_capacity(new_size);
        
        // For each point in the remaining variables, evaluate the polynomial
        for i in 0..new_size {
            // Construct full point by combining partial_point with remaining variables
            let mut full_point = partial_point.to_vec();
            
            // Add the remaining variables based on binary representation of i
            let remaining_bits = F::to_binary_representation(i, remaining_vars);
            for &bit in remaining_bits.iter() {
                full_point.push(if bit { F::one() } else { F::zero() });
            }
            
            let value = self.evaluate(&full_point)?;
            new_evaluations.push(value);
        }
        
        let result = Self::new(new_evaluations, remaining_vars)?;
        
        // Update metadata
        let duration = start_time.elapsed();
        self.metadata.record_partial_evaluation(duration.as_nanos() as u64);
        
        Ok(result)
    }
    
    /// Advanced partial evaluation with streaming computation for efficiency
    /// More memory-efficient for large polynomials
    pub fn partial_evaluate_streaming(&mut self, partial_point: &[F]) -> SumcheckResult<Self> {
        if partial_point.len() > self.num_vars {
            return Err(SumcheckError::InvalidPartialPoint {
                max_vars: self.num_vars,
                provided: partial_point.len(),
            });
        }
        
        if partial_point.is_empty() {
            return Ok(self.clone());
        }
        
        let remaining_vars = self.num_vars - partial_point.len();
        let new_size = 1 << remaining_vars;
        let mut new_evaluations = Vec::with_capacity(new_size);
        
        // Use more efficient computation by directly working with evaluations
        for i in 0..new_size {
            let mut result = F::zero();
            
            // For each evaluation in the original polynomial
            for (j, evaluation) in self.evaluations.iter().enumerate() {
                if evaluation.is_zero() {
                    continue; // Skip zero evaluations for efficiency
                }
                
                let original_point = F::to_binary_representation(j, self.num_vars);
                
                // Check if this evaluation contributes to the current output point
                let mut contributes = true;
                let mut lagrange_factor = F::one();
                
                // Process the fixed variables
                for (var_idx, &fixed_val) in partial_point.iter().enumerate() {
                    let bit_val = if original_point[var_idx] { F::one() } else { F::zero() };
                    if bit_val == F::one() {
                        lagrange_factor *= fixed_val;
                    } else {
                        lagrange_factor *= F::one() - fixed_val;
                    }
                }
                
                // Process the remaining variables
                let remaining_bits = F::to_binary_representation(i, remaining_vars);
                for (var_idx, &remaining_bit) in remaining_bits.iter().enumerate() {
                    let original_bit = original_point[partial_point.len() + var_idx];
                    if original_bit != remaining_bit {
                        contributes = false;
                        break;
                    }
                }
                
                if contributes {
                    result += lagrange_factor * evaluation.element;
                }
            }
            
            new_evaluations.push(result);
        }
        
        Self::new(new_evaluations, remaining_vars)
    }
    
    /// Partial evaluation fixing a single variable at a specific index
    /// More efficient than general partial evaluation for single variables
    pub fn partial_evaluate_single(&mut self, var_index: usize, value: F) -> SumcheckResult<Self> {
        if var_index >= self.num_vars {
            return Err(SumcheckError::IndexOutOfBounds {
                index: var_index,
                size: self.num_vars,
            });
        }
        
        let new_num_vars = self.num_vars - 1;
        let new_size = 1 << new_num_vars;
        let mut new_evaluations = Vec::with_capacity(new_size);
        
        for i in 0..new_size {
            // Construct the evaluation by interpolating between the two possible values
            // for the fixed variable
            
            // Get indices for both possible values of the fixed variable
            let mut index_0 = 0;
            let mut index_1 = 0;
            let mut bit_pos = 0;
            
            for orig_var in 0..self.num_vars {
                if orig_var == var_index {
                    // This is the variable we're fixing
                    // index_0 has bit 0, index_1 has bit 1
                    index_1 |= 1 << (self.num_vars - 1 - orig_var);
                } else {
                    // This is a remaining variable
                    let bit = (i >> (new_num_vars - 1 - bit_pos)) & 1 == 1;
                    if bit {
                        index_0 |= 1 << (self.num_vars - 1 - orig_var);
                        index_1 |= 1 << (self.num_vars - 1 - orig_var);
                    }
                    bit_pos += 1;
                }
            }
            
            // Interpolate: p(x) = p_0 * (1 - value) + p_1 * value
            let p_0 = self.evaluations[index_0].element;
            let p_1 = self.evaluations[index_1].element;
            let interpolated = p_0 * (F::one() - value) + p_1 * value;
            
            new_evaluations.push(interpolated);
        }
        
        Self::new(new_evaluations, new_num_vars)
    }
    
    /// Partial evaluation fixing the last k variables (useful for some protocols)
    pub fn partial_evaluate_suffix(&mut self, suffix_point: &[F]) -> SumcheckResult<Self> {
        if suffix_point.len() > self.num_vars {
            return Err(SumcheckError::InvalidPartialPoint {
                max_vars: self.num_vars,
                provided: suffix_point.len(),
            });
        }
        
        if suffix_point.is_empty() {
            return Ok(self.clone());
        }
        
        let remaining_vars = self.num_vars - suffix_point.len();
        let new_size = 1 << remaining_vars;
        let mut new_evaluations = Vec::with_capacity(new_size);
        
        for i in 0..new_size {
            // Construct full point with prefix variables from i and suffix from suffix_point
            let mut full_point = Vec::with_capacity(self.num_vars);
            
            // Add prefix variables
            let prefix_bits = F::to_binary_representation(i, remaining_vars);
            for &bit in prefix_bits.iter() {
                full_point.push(if bit { F::one() } else { F::zero() });
            }
            
            // Add suffix variables
            full_point.extend_from_slice(suffix_point);
            
            let value = self.evaluate(&full_point)?;
            new_evaluations.push(value);
        }
        
        Self::new(new_evaluations, remaining_vars)
    }
    
    /// Test correctness of partial evaluation against full evaluation
    /// Verifies that partial_eval(p, prefix)(suffix) = p(prefix || suffix)
    pub fn test_partial_evaluation_correctness(
        &mut self,
        partial_point: &[F],
        test_points: &[Vec<F>],
    ) -> SumcheckResult<bool> {
        let mut partial_poly = self.partial_evaluate(partial_point)?;
        
        for test_point in test_points {
            if test_point.len() != self.num_vars - partial_point.len() {
                continue; // Skip invalid test points
            }
            
            // Evaluate partial polynomial at test point
            let partial_result = partial_poly.evaluate(test_point)?;
            
            // Evaluate original polynomial at concatenated point
            let mut full_point = partial_point.to_vec();
            full_point.extend_from_slice(test_point);
            let full_result = self.evaluate(&full_point)?;
            
            if partial_result != full_result {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Verify that the polynomial is multilinear (degree ≤ 1 in each variable)
    /// This is a fundamental property that must hold for sumcheck protocols
    pub fn verify_multilinear(&self) -> SumcheckResult<bool> {
        if self.num_vars == 0 {
            return Ok(true); // Constant polynomial is trivially multilinear
        }
        
        // Check degree bound in each variable by examining partial derivatives
        for var_idx in 0..self.num_vars {
            if !self.verify_degree_bound_single_variable(var_idx, 1)? {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Verify degree bound ≤ d in a specific variable
    /// Uses finite differences to check polynomial degree
    fn verify_degree_bound_single_variable(&self, var_idx: usize, max_degree: usize) -> SumcheckResult<bool> {
        if var_idx >= self.num_vars {
            return Err(SumcheckError::IndexOutOfBounds {
                index: var_idx,
                size: self.num_vars,
            });
        }
        
        // For multilinear polynomials, we need to check that the (max_degree+1)-th derivative is zero
        // For degree 1, we check that the second derivative is zero
        
        let num_points_needed = max_degree + 2;
        if num_points_needed > self.size() {
            // Not enough points to verify degree bound
            return Ok(true);
        }
        
        // Generate test points by varying only the specified variable
        let mut test_points = Vec::new();
        for i in 0..num_points_needed {
            let mut point = vec![F::zero(); self.num_vars];
            point[var_idx] = F::from(i as u64);
            test_points.push(point);
        }
        
        // Evaluate polynomial at test points
        let mut evaluations = Vec::new();
        for point in &test_points {
            // We need a mutable reference for evaluation, but we're in an immutable method
            // For verification, we'll use a different approach
            evaluations.push(self.evaluate_at_point_immutable(point)?);
        }
        
        // Compute finite differences to check degree
        let mut differences = evaluations;
        for _ in 0..=max_degree {
            let mut next_differences = Vec::new();
            for i in 0..differences.len() - 1 {
                next_differences.push(differences[i + 1] - differences[i]);
            }
            differences = next_differences;
            
            if differences.is_empty() {
                break;
            }
        }
        
        // If degree is ≤ max_degree, all remaining differences should be zero
        for diff in differences {
            if !diff.is_zero() {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Immutable evaluation helper for verification
    fn evaluate_at_point_immutable(&self, point: &[F]) -> SumcheckResult<F> {
        if point.len() != self.num_vars {
            return Err(SumcheckError::InvalidPointDimension {
                expected: self.num_vars,
                actual: point.len(),
            });
        }
        
        let mut result = F::zero();
        
        // Use Lagrange interpolation without caching
        for i in 0..self.size() {
            let binary_point = F::to_binary_representation(i, self.num_vars);
            let lagrange_value = self.compute_lagrange_basis(&binary_point, point);
            result += lagrange_value * self.evaluations[i].element;
        }
        
        Ok(result)
    }
    
    /// Verify multilinear property using partial derivatives
    /// More rigorous verification using the mathematical definition
    pub fn verify_multilinear_rigorous(&self) -> SumcheckResult<bool> {
        if self.num_vars == 0 {
            return Ok(true);
        }
        
        // For a multilinear polynomial, all mixed partial derivatives of order > n should be zero
        // and all pure partial derivatives of order > 1 should be zero
        
        // Check that second partial derivatives with respect to each variable are zero
        for var_idx in 0..self.num_vars {
            if !self.verify_second_partial_derivative_zero(var_idx)? {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Verify that the second partial derivative with respect to a variable is zero
    fn verify_second_partial_derivative_zero(&self, var_idx: usize) -> SumcheckResult<bool> {
        // For a polynomial p(x_1, ..., x_n), the second partial derivative
        // ∂²p/∂x_i² should be zero if the polynomial has degree ≤ 1 in x_i
        
        // We'll test this by evaluating the polynomial at three points that differ
        // only in the i-th coordinate and checking that the second difference is zero
        
        let num_test_points = 10; // Test multiple random points
        let mut rng = rand::thread_rng();
        
        for _ in 0..num_test_points {
            // Generate a random base point
            let mut base_point = Vec::with_capacity(self.num_vars);
            for j in 0..self.num_vars {
                if j == var_idx {
                    base_point.push(F::zero()); // We'll vary this coordinate
                } else {
                    base_point.push(F::from(rng.gen::<u32>() as u64));
                }
            }
            
            // Evaluate at three points: x_i = 0, 1, 2
            let mut point_0 = base_point.clone();
            point_0[var_idx] = F::zero();
            let eval_0 = self.evaluate_at_point_immutable(&point_0)?;
            
            let mut point_1 = base_point.clone();
            point_1[var_idx] = F::one();
            let eval_1 = self.evaluate_at_point_immutable(&point_1)?;
            
            let mut point_2 = base_point.clone();
            point_2[var_idx] = F::from(2u64);
            let eval_2 = self.evaluate_at_point_immutable(&point_2)?;
            
            // Compute second difference: (eval_2 - eval_1) - (eval_1 - eval_0)
            let first_diff_1 = eval_1 - eval_0;
            let first_diff_2 = eval_2 - eval_1;
            let second_diff = first_diff_2 - first_diff_1;
            
            // For a multilinear polynomial, second difference should be zero
            if !second_diff.is_zero() {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Efficient verification for large polynomials
    /// Uses sampling to verify multilinear property without full computation
    pub fn verify_multilinear_sampling(&self, num_samples: usize) -> SumcheckResult<bool> {
        if self.num_vars == 0 {
            return Ok(true);
        }
        
        let mut rng = rand::thread_rng();
        
        for _ in 0..num_samples {
            // Pick a random variable to test
            let var_idx = rng.gen_range(0..self.num_vars);
            
            // Generate random point
            let mut point = Vec::with_capacity(self.num_vars);
            for j in 0..self.num_vars {
                if j == var_idx {
                    point.push(F::zero()); // We'll vary this
                } else {
                    point.push(F::from(rng.gen::<u32>() as u64));
                }
            }
            
            // Test degree bound in this variable at this point
            if !self.test_degree_bound_at_point(&point, var_idx, 1)? {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Test degree bound at a specific point
    fn test_degree_bound_at_point(&self, base_point: &[F], var_idx: usize, max_degree: usize) -> SumcheckResult<bool> {
        let num_test_values = max_degree + 2;
        let mut evaluations = Vec::new();
        
        for i in 0..num_test_values {
            let mut point = base_point.to_vec();
            point[var_idx] = F::from(i as u64);
            evaluations.push(self.evaluate_at_point_immutable(&point)?);
        }
        
        // Compute finite differences
        let mut differences = evaluations;
        for _ in 0..=max_degree {
            if differences.len() <= 1 {
                break;
            }
            
            let mut next_differences = Vec::new();
            for i in 0..differences.len() - 1 {
                next_differences.push(differences[i + 1] - differences[i]);
            }
            differences = next_differences;
        }
        
        // All remaining differences should be zero
        for diff in differences {
            if !diff.is_zero() {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Create degree violation detection for debugging
    pub fn detect_degree_violations(&self) -> SumcheckResult<Vec<DegreeViolation>> {
        let mut violations = Vec::new();
        
        for var_idx in 0..self.num_vars {
            if !self.verify_degree_bound_single_variable(var_idx, 1)? {
                violations.push(DegreeViolation {
                    variable_index: var_idx,
                    expected_max_degree: 1,
                    detected_degree: self.estimate_degree_in_variable(var_idx)?,
                    violation_type: ViolationType::ExceedsMaxDegree,
                });
            }
        }
        
        Ok(violations)
    }
    
    /// Estimate the actual degree in a specific variable
    fn estimate_degree_in_variable(&self, var_idx: usize) -> SumcheckResult<usize> {
        // Use finite differences to estimate degree
        let max_test_degree = 5; // Don't test beyond degree 5
        
        for degree in 1..=max_test_degree {
            if self.verify_degree_bound_single_variable(var_idx, degree)? {
                return Ok(degree);
            }
        }
        
        Ok(max_test_degree + 1) // Degree is higher than we tested
    }
}

/// Information about degree bound violations
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DegreeViolation {
    pub variable_index: usize,
    pub expected_max_degree: usize,
    pub detected_degree: usize,
    pub violation_type: ViolationType,
}

/// Types of degree violations
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViolationType {
    ExceedsMaxDegree,
    InvalidStructure,
}

// Implement serialization traits for arkworks compatibility
impl<F: SumcheckField + CanonicalSerialize> CanonicalSerialize for MultilinearPolynomial<F> {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        mut writer: W,
        compress: ark_serialize::Compress,
    ) -> Result<(), ark_serialize::SerializationError> {
        // Serialize number of variables
        self.num_vars.serialize_with_mode(&mut writer, compress)?;
        
        // Serialize evaluations
        let raw_evaluations = self.raw_evaluations();
        raw_evaluations.serialize_with_mode(&mut writer, compress)?;
        
        Ok(())
    }
    
    fn serialized_size(&self, compress: ark_serialize::Compress) -> usize {
        self.num_vars.serialized_size(compress) + 
        self.raw_evaluations().serialized_size(compress)
    }
}

impl<F: SumcheckField + CanonicalDeserialize> CanonicalDeserialize for MultilinearPolynomial<F> {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut reader: R,
        compress: ark_serialize::Compress,
        validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        // Deserialize number of variables
        let num_vars = usize::deserialize_with_mode(&mut reader, compress, validate)?;
        
        // Deserialize evaluations
        let evaluations: Vec<F> = Vec::deserialize_with_mode(&mut reader, compress, validate)?;
        
        // Create polynomial (this will validate multilinear property)
        Self::new(evaluations, num_vars).map_err(|_| {
            ark_serialize::SerializationError::InvalidData
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_test_curves::bls12_381::Fr as TestField;
    use ark_ff::MontFp;
    
    #[test]
    fn test_multilinear_polynomial_creation() {
        // Test valid polynomial creation
        let evaluations = vec![
            TestField::from(0u64), // p(0,0) = 0
            TestField::from(1u64), // p(0,1) = 1  
            TestField::from(2u64), // p(1,0) = 2
            TestField::from(3u64), // p(1,1) = 3
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        assert_eq!(poly.num_variables(), 2);
        assert_eq!(poly.size(), 4);
        assert!(poly.metadata.verified_multilinear);
    }
    
    #[test]
    fn test_invalid_polynomial_size() {
        // Test invalid size (not 2^n)
        let evaluations = vec![TestField::from(1u64), TestField::from(2u64), TestField::from(3u64)];
        let result = MultilinearPolynomial::new(evaluations, 2);
        
        assert!(result.is_err());
        match result.unwrap_err() {
            SumcheckError::InvalidPolynomialSize { expected: 4, actual: 3 } => {},
            _ => panic!("Expected InvalidPolynomialSize error"),
        }
    }
    
    #[test]
    fn test_polynomial_metadata() {
        let evaluations = vec![
            TestField::zero(),
            TestField::one(),
            TestField::zero(),
            TestField::from(5u64),
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Check metadata
        assert_eq!(poly.metadata.num_vars, 2);
        assert_eq!(poly.metadata.size, 4);
        assert_eq!(poly.metadata.non_zero_count, 2); // Only positions 1 and 3 are non-zero
        assert!(poly.metadata.verified_multilinear);
    }
    
    #[test]
    fn test_sparsity_detection() {
        // Create sparse polynomial (mostly zeros)
        let mut evaluations = vec![TestField::zero(); 16];
        evaluations[0] = TestField::one();
        evaluations[15] = TestField::from(2u64);
        
        let poly = MultilinearPolynomial::new(evaluations, 4).unwrap();
        assert!(poly.is_sparse());
        
        // Create dense polynomial
        let dense_evaluations: Vec<TestField> = (0..16).map(|i| TestField::from(i as u64)).collect();
        let dense_poly = MultilinearPolynomial::new(dense_evaluations, 4).unwrap();
        assert!(!dense_poly.is_sparse());
    }
    
    #[test]
    fn test_get_set_evaluation() {
        let evaluations = vec![
            TestField::from(0u64),
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test getting evaluations
        assert_eq!(poly.get_evaluation(0).unwrap(), TestField::from(0u64));
        assert_eq!(poly.get_evaluation(3).unwrap(), TestField::from(3u64));
        
        // Test setting evaluation
        poly.set_evaluation(1, TestField::from(10u64)).unwrap();
        assert_eq!(poly.get_evaluation(1).unwrap(), TestField::from(10u64));
        
        // Test out of bounds
        assert!(poly.get_evaluation(4).is_err());
        assert!(poly.set_evaluation(4, TestField::zero()).is_err());
    }
    
    #[test]
    fn test_cache_functionality() {
        let mut cache = PolynomialCache::<TestField>::new();
        
        let point = vec![TestField::from(1u64), TestField::from(2u64)];
        let value = TestField::from(42u64);
        
        // Initially no cached value
        assert!(cache.get_evaluation(&point).is_none());
        
        // Store value
        cache.store_evaluation(point.clone(), value);
        
        // Should now be cached
        assert_eq!(cache.get_evaluation(&point), Some(value));
        
        // Test hit rate
        assert_eq!(cache.hit_rate(), 0.0); // No hits recorded yet in this simple test
    }
    
    #[test]
    fn test_security_context() {
        let evaluations = vec![TestField::from(1u64); 4];
        let security_context = SecurityContext::new(crate::core::fields::SecurityLevel::High);
        
        let poly = MultilinearPolynomial::new_secure(evaluations, 2, security_context.clone()).unwrap();
        assert_eq!(poly.security_context.security_level, crate::core::fields::SecurityLevel::High);
        assert!(poly.security_context.requires_constant_time());
    }
    
    #[test]
    fn test_multilinear_extension() {
        // Test basic multilinear extension
        let v = vec![
            TestField::from(5u64),  // v[0]
            TestField::from(7u64),  // v[1]
            TestField::from(2u64),  // v[2]
            TestField::from(9u64),  // v[3]
        ];
        
        let poly = MultilinearPolynomial::multilinear_extension(&v).unwrap();
        assert_eq!(poly.num_variables(), 2);
        assert_eq!(poly.size(), 4);
        
        // Test extension property: v̂(i) = v[int(i)] for i ∈ {0,1}^n
        assert!(poly.test_extension_property(&v).unwrap());
        
        // Verify specific evaluations
        assert_eq!(poly.evaluate_hypercube(&[false, false]).unwrap(), v[0]); // (0,0) -> v[0]
        assert_eq!(poly.evaluate_hypercube(&[false, true]).unwrap(), v[1]);  // (0,1) -> v[1]
        assert_eq!(poly.evaluate_hypercube(&[true, false]).unwrap(), v[2]);  // (1,0) -> v[2]
        assert_eq!(poly.evaluate_hypercube(&[true, true]).unwrap(), v[3]);   // (1,1) -> v[3]
    }
    
    #[test]
    fn test_multilinear_extension_padding() {
        // Test extension with padding (input size not power of 2)
        let v = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
        ];
        
        let poly = MultilinearPolynomial::multilinear_extension(&v).unwrap();
        assert_eq!(poly.num_variables(), 2); // Needs 2 variables for 4 evaluations
        assert_eq!(poly.size(), 4);
        
        // Check that original values are preserved
        assert_eq!(poly.get_evaluation(0).unwrap(), TestField::from(1u64));
        assert_eq!(poly.get_evaluation(1).unwrap(), TestField::from(2u64));
        assert_eq!(poly.get_evaluation(2).unwrap(), TestField::from(3u64));
        assert_eq!(poly.get_evaluation(3).unwrap(), TestField::zero()); // Padded with zero
    }
    
    #[test]
    fn test_multilinear_extension_exact() {
        // Test exact extension (input size is power of 2)
        let v = vec![
            TestField::from(10u64),
            TestField::from(20u64),
            TestField::from(30u64),
            TestField::from(40u64),
        ];
        
        let poly = MultilinearPolynomial::multilinear_extension_exact(&v).unwrap();
        assert_eq!(poly.num_variables(), 2);
        assert_eq!(poly.size(), 4);
        assert!(poly.test_extension_property(&v).unwrap());
    }
    
    #[test]
    fn test_multilinear_extension_exact_invalid_size() {
        // Test exact extension with invalid size (not power of 2)
        let v = vec![TestField::from(1u64), TestField::from(2u64), TestField::from(3u64)];
        let result = MultilinearPolynomial::multilinear_extension_exact(&v);
        
        assert!(result.is_err());
        match result.unwrap_err() {
            SumcheckError::InvalidPolynomialSize { expected: 4, actual: 3 } => {},
            _ => panic!("Expected InvalidPolynomialSize error"),
        }
    }
    
    #[test]
    fn test_multilinear_extension_empty_vector() {
        // Test extension of empty vector
        let v: Vec<TestField> = vec![];
        let result = MultilinearPolynomial::multilinear_extension(&v);
        
        assert!(result.is_err());
        match result.unwrap_err() {
            SumcheckError::InvalidConfiguration { .. } => {},
            _ => panic!("Expected InvalidConfiguration error"),
        }
    }
    
    #[test]
    fn test_multilinear_extension_single_element() {
        // Test extension of single element (constant polynomial)
        let v = vec![TestField::from(42u64)];
        let poly = MultilinearPolynomial::multilinear_extension(&v).unwrap();
        
        assert_eq!(poly.num_variables(), 0);
        assert_eq!(poly.size(), 1);
        assert_eq!(poly.get_evaluation(0).unwrap(), TestField::from(42u64));
    }
    
    #[test]
    fn test_from_vector_methods() {
        let v = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
        ];
        
        // Test from_vector
        let poly1 = MultilinearPolynomial::from_vector(v.clone()).unwrap();
        assert_eq!(poly1.num_variables(), 2);
        
        // Test from_vector_with_vars
        let poly2 = MultilinearPolynomial::from_vector_with_vars(v.clone(), 2).unwrap();
        assert_eq!(poly2.num_variables(), 2);
        
        // Test from_vector_with_vars with wrong size
        let result = MultilinearPolynomial::from_vector_with_vars(v, 3);
        assert!(result.is_err());
    }
    
    #[test]
    fn test_extension_property_verification() {
        let v = vec![
            TestField::from(100u64),
            TestField::from(200u64),
            TestField::from(300u64),
            TestField::from(400u64),
            TestField::from(500u64),
            TestField::from(600u64),
            TestField::from(700u64),
            TestField::from(800u64),
        ];
        
        let poly = MultilinearPolynomial::multilinear_extension(&v).unwrap();
        assert_eq!(poly.num_variables(), 3);
        
        // Test extension property holds
        assert!(poly.test_extension_property(&v).unwrap());
        
        // Test with partial vector
        let partial_v = &v[0..4];
        assert!(poly.test_extension_property(partial_v).unwrap());
        
        // Test with vector that's too large
        let mut large_v = v.clone();
        large_v.push(TestField::from(999u64));
        let result = poly.test_extension_property(&large_v);
        assert!(result.is_err());
    }
    
    #[test]
    fn test_lagrange_interpolation_evaluation() {
        // Create a simple 2-variable polynomial: p(x,y) = x + 2y + 3xy
        // Evaluations: p(0,0)=0, p(0,1)=2, p(1,0)=1, p(1,1)=6
        let evaluations = vec![
            TestField::from(0u64), // p(0,0) = 0
            TestField::from(2u64), // p(0,1) = 2
            TestField::from(1u64), // p(1,0) = 1
            TestField::from(6u64), // p(1,1) = 6
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test evaluation at boolean points (should match stored evaluations)
        assert_eq!(poly.evaluate(&[TestField::zero(), TestField::zero()]).unwrap(), TestField::from(0u64));
        assert_eq!(poly.evaluate(&[TestField::zero(), TestField::one()]).unwrap(), TestField::from(2u64));
        assert_eq!(poly.evaluate(&[TestField::one(), TestField::zero()]).unwrap(), TestField::from(1u64));
        assert_eq!(poly.evaluate(&[TestField::one(), TestField::one()]).unwrap(), TestField::from(6u64));
        
        // Test evaluation at non-boolean point
        let half = TestField::from(2u64).inverse().unwrap(); // 1/2
        let result = poly.evaluate(&[half, half]).unwrap();
        
        // For p(x,y) = x + 2y + 3xy, p(1/2, 1/2) = 1/2 + 2*(1/2) + 3*(1/2)*(1/2) = 1/2 + 1 + 3/4 = 9/4
        let expected = TestField::from(9u64) * TestField::from(4u64).inverse().unwrap();
        assert_eq!(result, expected);
    }
    
    #[test]
    fn test_hypercube_evaluation() {
        let evaluations = vec![
            TestField::from(10u64),
            TestField::from(20u64),
            TestField::from(30u64),
            TestField::from(40u64),
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test boolean hypercube evaluations
        assert_eq!(poly.evaluate_hypercube(&[false, false]).unwrap(), TestField::from(10u64));
        assert_eq!(poly.evaluate_hypercube(&[false, true]).unwrap(), TestField::from(20u64));
        assert_eq!(poly.evaluate_hypercube(&[true, false]).unwrap(), TestField::from(30u64));
        assert_eq!(poly.evaluate_hypercube(&[true, true]).unwrap(), TestField::from(40u64));
    }
    
    #[test]
    fn test_horner_evaluation() {
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(3u64),
            TestField::from(5u64),
            TestField::from(7u64),
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test that Horner method gives same result as Lagrange interpolation
        let point = vec![TestField::from(3u64), TestField::from(5u64)];
        let lagrange_result = poly.evaluate(&point).unwrap();
        let horner_result = poly.evaluate_horner(&point).unwrap();
        
        assert_eq!(lagrange_result, horner_result);
    }
    
    #[test]
    fn test_sparse_evaluation() {
        // Create sparse polynomial (mostly zeros)
        let mut evaluations = vec![TestField::zero(); 8];
        evaluations[0] = TestField::from(5u64);
        evaluations[7] = TestField::from(10u64);
        
        let mut poly = MultilinearPolynomial::new(evaluations, 3).unwrap();
        assert!(poly.is_sparse());
        
        // Test sparse evaluation
        let point = vec![TestField::from(2u64), TestField::from(3u64), TestField::from(4u64)];
        let sparse_result = poly.evaluate_sparse(&point).unwrap();
        let regular_result = poly.evaluate(&point).unwrap();
        
        assert_eq!(sparse_result, regular_result);
    }
    
    #[test]
    fn test_batch_evaluation() {
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        let points = vec![
            vec![TestField::zero(), TestField::zero()],
            vec![TestField::one(), TestField::one()],
            vec![TestField::from(2u64), TestField::from(3u64)],
        ];
        
        let results = poly.batch_evaluate(&points).unwrap();
        assert_eq!(results.len(), 3);
        
        // Verify individual results
        for (i, point) in points.iter().enumerate() {
            let individual_result = poly.evaluate(point).unwrap();
            assert_eq!(results[i], individual_result);
        }
    }
    
    #[test]
    fn test_univariate_evaluation() {
        // Create univariate polynomial p(x) = 3 + 5x (evaluations: [3, 8])
        let evaluations = vec![TestField::from(3u64), TestField::from(8u64)];
        let mut poly = MultilinearPolynomial::new(evaluations, 1).unwrap();
        
        // Test evaluation at x = 2: p(2) = 3 + 5*2 = 13
        let result = poly.evaluate_univariate(TestField::from(2u64)).unwrap();
        assert_eq!(result, TestField::from(13u64));
        
        // Test evaluation at x = 0: p(0) = 3
        let result = poly.evaluate_univariate(TestField::zero()).unwrap();
        assert_eq!(result, TestField::from(3u64));
    }
    
    #[test]
    fn test_evaluate_at_zero_one() {
        let evaluations = vec![
            TestField::from(100u64), // p(0,0)
            TestField::from(200u64), // p(0,1)
            TestField::from(300u64), // p(1,0)
            TestField::from(400u64), // p(1,1)
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        assert_eq!(poly.evaluate_at_zero(), TestField::from(100u64)); // p(0,0)
        assert_eq!(poly.evaluate_at_one(), TestField::from(400u64));  // p(1,1)
    }
    
    #[test]
    fn test_evaluation_caching() {
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        let point = vec![TestField::from(5u64), TestField::from(7u64)];
        
        // First evaluation should miss cache
        let result1 = poly.evaluate(&point).unwrap();
        assert_eq!(poly.cache.cache_misses, 1);
        assert_eq!(poly.cache.cache_hits, 0);
        
        // Second evaluation should hit cache
        let result2 = poly.evaluate(&point).unwrap();
        assert_eq!(result1, result2);
        assert_eq!(poly.cache.cache_hits, 1);
    }
    
    #[test]
    fn test_lagrange_basis_computation() {
        let evaluations = vec![TestField::from(1u64); 4];
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test Lagrange basis χ_{(0,0)}(z) at z = (0,0) should be 1
        let x = vec![false, false];
        let z = vec![TestField::zero(), TestField::zero()];
        let basis_value = poly.compute_lagrange_basis(&x, &z);
        assert_eq!(basis_value, TestField::one());
        
        // Test Lagrange basis χ_{(0,0)}(z) at z = (1,1) should be 0
        let z = vec![TestField::one(), TestField::one()];
        let basis_value = poly.compute_lagrange_basis(&x, &z);
        assert_eq!(basis_value, TestField::zero());
        
        // Test Lagrange basis χ_{(1,1)}(z) at z = (1,1) should be 1
        let x = vec![true, true];
        let basis_value = poly.compute_lagrange_basis(&x, &z);
        assert_eq!(basis_value, TestField::one());
    }
    
    #[test]
    fn test_evaluation_error_cases() {
        let evaluations = vec![TestField::from(1u64); 4];
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test wrong dimension
        let wrong_point = vec![TestField::one()]; // Should be 2D
        let result = poly.evaluate(&wrong_point);
        assert!(result.is_err());
        
        // Test hypercube evaluation with wrong dimension
        let wrong_bool_point = vec![true]; // Should be 2D
        let result = poly.evaluate_hypercube(&wrong_bool_point);
        assert!(result.is_err());
        
        // Test univariate on multivariate polynomial
        let result = poly.evaluate_univariate(TestField::one());
        assert!(result.is_err());
    }
    
    #[test]
    fn test_partial_evaluation() {
        // Create polynomial p(x,y,z) with known structure
        let evaluations = vec![
            TestField::from(1u64),  // p(0,0,0) = 1
            TestField::from(2u64),  // p(0,0,1) = 2
            TestField::from(3u64),  // p(0,1,0) = 3
            TestField::from(4u64),  // p(0,1,1) = 4
            TestField::from(5u64),  // p(1,0,0) = 5
            TestField::from(6u64),  // p(1,0,1) = 6
            TestField::from(7u64),  // p(1,1,0) = 7
            TestField::from(8u64),  // p(1,1,1) = 8
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 3).unwrap();
        
        // Test partial evaluation fixing first variable to 0
        let partial_point = vec![TestField::zero()];
        let mut partial_poly = poly.partial_evaluate(&partial_point).unwrap();
        
        assert_eq!(partial_poly.num_variables(), 2);
        assert_eq!(partial_poly.size(), 4);
        
        // Verify partial evaluation results
        assert_eq!(partial_poly.evaluate_hypercube(&[false, false]).unwrap(), TestField::from(1u64)); // p(0,0,0)
        assert_eq!(partial_poly.evaluate_hypercube(&[false, true]).unwrap(), TestField::from(2u64));  // p(0,0,1)
        assert_eq!(partial_poly.evaluate_hypercube(&[true, false]).unwrap(), TestField::from(3u64));  // p(0,1,0)
        assert_eq!(partial_poly.evaluate_hypercube(&[true, true]).unwrap(), TestField::from(4u64));   // p(0,1,1)
    }
    
    #[test]
    fn test_partial_evaluation_multiple_variables() {
        let evaluations = vec![
            TestField::from(10u64), // p(0,0,0) = 10
            TestField::from(20u64), // p(0,0,1) = 20
            TestField::from(30u64), // p(0,1,0) = 30
            TestField::from(40u64), // p(0,1,1) = 40
            TestField::from(50u64), // p(1,0,0) = 50
            TestField::from(60u64), // p(1,0,1) = 60
            TestField::from(70u64), // p(1,1,0) = 70
            TestField::from(80u64), // p(1,1,1) = 80
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 3).unwrap();
        
        // Fix first two variables: x=1, y=0
        let partial_point = vec![TestField::one(), TestField::zero()];
        let mut partial_poly = poly.partial_evaluate(&partial_point).unwrap();
        
        assert_eq!(partial_poly.num_variables(), 1);
        assert_eq!(partial_poly.size(), 2);
        
        // Should give us p(1,0,z) for z ∈ {0,1}
        assert_eq!(partial_poly.evaluate_hypercube(&[false]).unwrap(), TestField::from(50u64)); // p(1,0,0)
        assert_eq!(partial_poly.evaluate_hypercube(&[true]).unwrap(), TestField::from(60u64));  // p(1,0,1)
    }
    
    #[test]
    fn test_partial_evaluation_single_variable() {
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(3u64),
            TestField::from(5u64),
            TestField::from(7u64),
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Fix first variable to 1/2
        let half = TestField::from(2u64).inverse().unwrap();
        let mut partial_poly = poly.partial_evaluate_single(0, half).unwrap();
        
        assert_eq!(partial_poly.num_variables(), 1);
        assert_eq!(partial_poly.size(), 2);
        
        // Verify by comparing with full evaluation
        let result_0 = partial_poly.evaluate_hypercube(&[false]).unwrap();
        let expected_0 = poly.evaluate(&[half, TestField::zero()]).unwrap();
        assert_eq!(result_0, expected_0);
        
        let result_1 = partial_poly.evaluate_hypercube(&[true]).unwrap();
        let expected_1 = poly.evaluate(&[half, TestField::one()]).unwrap();
        assert_eq!(result_1, expected_1);
    }
    
    #[test]
    fn test_partial_evaluation_suffix() {
        let evaluations = vec![
            TestField::from(100u64), // p(0,0,0)
            TestField::from(200u64), // p(0,0,1)
            TestField::from(300u64), // p(0,1,0)
            TestField::from(400u64), // p(0,1,1)
            TestField::from(500u64), // p(1,0,0)
            TestField::from(600u64), // p(1,0,1)
            TestField::from(700u64), // p(1,1,0)
            TestField::from(800u64), // p(1,1,1)
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 3).unwrap();
        
        // Fix last variable to 1
        let suffix_point = vec![TestField::one()];
        let mut partial_poly = poly.partial_evaluate_suffix(&suffix_point).unwrap();
        
        assert_eq!(partial_poly.num_variables(), 2);
        
        // Should give us p(x,y,1) for x,y ∈ {0,1}
        assert_eq!(partial_poly.evaluate_hypercube(&[false, false]).unwrap(), TestField::from(200u64)); // p(0,0,1)
        assert_eq!(partial_poly.evaluate_hypercube(&[false, true]).unwrap(), TestField::from(400u64));  // p(0,1,1)
        assert_eq!(partial_poly.evaluate_hypercube(&[true, false]).unwrap(), TestField::from(600u64));  // p(1,0,1)
        assert_eq!(partial_poly.evaluate_hypercube(&[true, true]).unwrap(), TestField::from(800u64));   // p(1,1,1)
    }
    
    #[test]
    fn test_partial_evaluation_streaming() {
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        let partial_point = vec![TestField::from(3u64)];
        
        // Compare streaming and regular partial evaluation
        let regular_result = poly.partial_evaluate(&partial_point).unwrap();
        let streaming_result = poly.partial_evaluate_streaming(&partial_point).unwrap();
        
        assert_eq!(regular_result.raw_evaluations(), streaming_result.raw_evaluations());
    }
    
    #[test]
    fn test_partial_evaluation_correctness() {
        let evaluations = vec![
            TestField::from(10u64),
            TestField::from(20u64),
            TestField::from(30u64),
            TestField::from(40u64),
            TestField::from(50u64),
            TestField::from(60u64),
            TestField::from(70u64),
            TestField::from(80u64),
        ];
        
        let mut poly = MultilinearPolynomial::new(evaluations, 3).unwrap();
        
        let partial_point = vec![TestField::from(2u64)];
        let test_points = vec![
            vec![TestField::zero(), TestField::zero()],
            vec![TestField::zero(), TestField::one()],
            vec![TestField::one(), TestField::zero()],
            vec![TestField::one(), TestField::one()],
            vec![TestField::from(3u64), TestField::from(5u64)],
        ];
        
        assert!(poly.test_partial_evaluation_correctness(&partial_point, &test_points).unwrap());
    }
    
    #[test]
    fn test_partial_evaluation_empty_point() {
        let evaluations = vec![TestField::from(1u64); 4];
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Empty partial point should return clone of original
        let empty_point = vec![];
        let result = poly.partial_evaluate(&empty_point).unwrap();
        
        assert_eq!(result.num_variables(), poly.num_variables());
        assert_eq!(result.raw_evaluations(), poly.raw_evaluations());
    }
    
    #[test]
    fn test_partial_evaluation_error_cases() {
        let evaluations = vec![TestField::from(1u64); 4];
        let mut poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test too many variables
        let too_many = vec![TestField::one(); 3];
        let result = poly.partial_evaluate(&too_many);
        assert!(result.is_err());
        
        // Test single variable out of bounds
        let result = poly.partial_evaluate_single(2, TestField::one());
        assert!(result.is_err());
    }
    
    #[test]
    fn test_multilinear_verification() {
        // Test valid multilinear polynomial
        let evaluations = vec![
            TestField::from(1u64),  // p(0,0) = 1
            TestField::from(2u64),  // p(0,1) = 2
            TestField::from(3u64),  // p(1,0) = 3
            TestField::from(4u64),  // p(1,1) = 4
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        assert!(poly.verify_multilinear().unwrap());
        assert!(poly.metadata.verified_multilinear);
    }
    
    #[test]
    fn test_degree_bound_verification() {
        // Create a polynomial that should be multilinear
        let evaluations = vec![
            TestField::from(0u64),  // p(0,0) = 0
            TestField::from(1u64),  // p(0,1) = 1
            TestField::from(2u64),  // p(1,0) = 2
            TestField::from(3u64),  // p(1,1) = 3
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test degree bound in each variable
        assert!(poly.verify_degree_bound_single_variable(0, 1).unwrap());
        assert!(poly.verify_degree_bound_single_variable(1, 1).unwrap());
        
        // Test that it fails for degree 0 (unless it's actually constant)
        // This polynomial is not constant in either variable
        assert!(!poly.verify_degree_bound_single_variable(0, 0).unwrap());
        assert!(!poly.verify_degree_bound_single_variable(1, 0).unwrap());
    }
    
    #[test]
    fn test_rigorous_multilinear_verification() {
        let evaluations = vec![
            TestField::from(5u64),
            TestField::from(7u64),
            TestField::from(11u64),
            TestField::from(13u64),
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        assert!(poly.verify_multilinear_rigorous().unwrap());
    }
    
    #[test]
    fn test_sampling_verification() {
        let evaluations = vec![
            TestField::from(10u64),
            TestField::from(20u64),
            TestField::from(30u64),
            TestField::from(40u64),
            TestField::from(50u64),
            TestField::from(60u64),
            TestField::from(70u64),
            TestField::from(80u64),
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 3).unwrap();
        
        // Test with different sample sizes
        assert!(poly.verify_multilinear_sampling(10).unwrap());
        assert!(poly.verify_multilinear_sampling(50).unwrap());
    }
    
    #[test]
    fn test_constant_polynomial_verification() {
        // Constant polynomial (0 variables)
        let evaluations = vec![TestField::from(42u64)];
        let poly = MultilinearPolynomial::new(evaluations, 0).unwrap();
        
        assert!(poly.verify_multilinear().unwrap());
        assert!(poly.verify_multilinear_rigorous().unwrap());
        assert!(poly.verify_multilinear_sampling(10).unwrap());
    }
    
    #[test]
    fn test_univariate_multilinear_verification() {
        // Univariate multilinear polynomial p(x) = a + bx
        let evaluations = vec![
            TestField::from(3u64),  // p(0) = 3
            TestField::from(7u64),  // p(1) = 7
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 1).unwrap();
        assert!(poly.verify_multilinear().unwrap());
        assert!(poly.verify_degree_bound_single_variable(0, 1).unwrap());
    }
    
    #[test]
    fn test_degree_violation_detection() {
        // Create a valid multilinear polynomial
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        let violations = poly.detect_degree_violations().unwrap();
        
        // Should have no violations for a valid multilinear polynomial
        assert!(violations.is_empty());
    }
    
    #[test]
    fn test_immutable_evaluation() {
        let evaluations = vec![
            TestField::from(1u64),
            TestField::from(2u64),
            TestField::from(3u64),
            TestField::from(4u64),
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test immutable evaluation
        let point = vec![TestField::from(2u64), TestField::from(3u64)];
        let result = poly.evaluate_at_point_immutable(&point).unwrap();
        
        // Should give same result as mutable evaluation
        let mut poly_mut = poly.clone();
        let mutable_result = poly_mut.evaluate(&point).unwrap();
        assert_eq!(result, mutable_result);
    }
    
    #[test]
    fn test_degree_estimation() {
        let evaluations = vec![
            TestField::from(0u64),
            TestField::from(1u64),
            TestField::from(4u64),
            TestField::from(9u64),
        ];
        
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // This polynomial might have higher degree in some variables
        // The estimation should detect this
        for var_idx in 0..poly.num_variables() {
            let estimated_degree = poly.estimate_degree_in_variable(var_idx).unwrap();
            // For a multilinear polynomial, degree should be ≤ 1
            assert!(estimated_degree <= 1, "Variable {} has estimated degree {}", var_idx, estimated_degree);
        }
    }
    
    #[test]
    fn test_verification_error_cases() {
        let evaluations = vec![TestField::from(1u64); 4];
        let poly = MultilinearPolynomial::new(evaluations, 2).unwrap();
        
        // Test out of bounds variable index
        let result = poly.verify_degree_bound_single_variable(2, 1);
        assert!(result.is_err());
        
        // Test invalid point dimension for immutable evaluation
        let wrong_point = vec![TestField::one()]; // Should be 2D
        let result = poly.evaluate_at_point_immutable(&wrong_point);
        assert!(result.is_err());
    }
    
    // Property-based tests for multilinear properties
    
    #[test]
    fn property_multilinear_extension_preserves_hypercube_values() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        
        // Test with various sizes
        for num_vars in 0..=4 {
            let size = 1 << num_vars;
            
            // Generate random vector
            let mut v = Vec::with_capacity(size);
            for _ in 0..size {
                v.push(TestField::from(rng.gen::<u32>() as u64));
            }
            
            let poly = MultilinearPolynomial::multilinear_extension(&v).unwrap();
            
            // Property: v̂(i) = v[int(i)] for all i ∈ {0,1}^n
            for i in 0..size {
                let binary_point = TestField::to_binary_representation(i, num_vars);
                let extended_value = poly.evaluate_hypercube(&binary_point).unwrap();
                assert_eq!(extended_value, v[i], 
                    "Extension property failed at index {} for {} variables", i, num_vars);
            }
        }
    }
    
    #[test]
    fn property_lagrange_interpolation_consistency() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        
        let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
        
        // Test Lagrange interpolation property
        for num_vars in 1..=3 {
            let size = 1 << num_vars;
            
            // Generate random evaluations
            let mut evaluations = Vec::with_capacity(size);
            for _ in 0..size {
                evaluations.push(TestField::from(rng.gen::<u32>() as u64));
            }
            
            let mut poly = MultilinearPolynomial::new(evaluations.clone(), num_vars).unwrap();
            
            // Property: Evaluation at boolean points should match stored evaluations
            for i in 0..size {
                let binary_point = TestField::to_binary_representation(i, num_vars);
                let field_point: Vec<TestField> = binary_point.iter()
                    .map(|&bit| if bit { TestField::one() } else { TestField::zero() })
                    .collect();
                
                let lagrange_result = poly.evaluate(&field_point).unwrap();
                assert_eq!(lagrange_result, evaluations[i],
                    "Lagrange interpolation failed at boolean point {:?}", binary_point);
            }
        }
    }
    
    #[test]
    fn property_partial_evaluation_consistency() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        
        let mut rng = ChaCha20Rng::from_seed([2u8; 32]);
        
        for num_vars in 2..=4 {
            let size = 1 << num_vars;
            
            // Generate random polynomial
            let mut evaluations = Vec::with_capacity(size);
            for _ in 0..size {
                evaluations.push(TestField::from(rng.gen::<u32>() as u64));
            }
            
            let mut poly = MultilinearPolynomial::new(evaluations, num_vars).unwrap();
            
            // Test partial evaluation consistency
            for partial_vars in 1..num_vars {
                let mut partial_point = Vec::with_capacity(partial_vars);
                for _ in 0..partial_vars {
                    partial_point.push(TestField::from(rng.gen::<u32>() as u64));
                }
                
                let mut partial_poly = poly.partial_evaluate(&partial_point).unwrap();
                
                // Property: partial_eval(p, prefix)(suffix) = p(prefix || suffix)
                let remaining_vars = num_vars - partial_vars;
                for i in 0..(1 << remaining_vars).min(8) { // Limit to avoid too many tests
                    let suffix_bits = TestField::to_binary_representation(i, remaining_vars);
                    let suffix_point: Vec<TestField> = suffix_bits.iter()
                        .map(|&bit| if bit { TestField::one() } else { TestField::zero() })
                        .collect();
                    
                    let partial_result = partial_poly.evaluate(&suffix_point).unwrap();
                    
                    let mut full_point = partial_point.clone();
                    full_point.extend_from_slice(&suffix_point);
                    let full_result = poly.evaluate(&full_point).unwrap();
                    
                    assert_eq!(partial_result, full_result,
                        "Partial evaluation consistency failed for partial_point {:?}, suffix {:?}",
                        partial_point, suffix_point);
                }
            }
        }
    }
    
    #[test]
    fn property_multilinear_degree_bounds() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        
        let mut rng = ChaCha20Rng::from_seed([3u8; 32]);
        
        // Property: All multilinear polynomials should have degree ≤ 1 in each variable
        for num_vars in 1..=4 {
            let size = 1 << num_vars;
            
            // Generate random multilinear polynomial
            let mut evaluations = Vec::with_capacity(size);
            for _ in 0..size {
                evaluations.push(TestField::from(rng.gen::<u32>() as u64));
            }
            
            let poly = MultilinearPolynomial::new(evaluations, num_vars).unwrap();
            
            // Property: Should pass multilinear verification
            assert!(poly.verify_multilinear().unwrap(),
                "Multilinear verification failed for {} variables", num_vars);
            
            // Property: Each variable should have degree ≤ 1
            for var_idx in 0..num_vars {
                assert!(poly.verify_degree_bound_single_variable(var_idx, 1).unwrap(),
                    "Degree bound verification failed for variable {} in {}-variable polynomial", 
                    var_idx, num_vars);
            }
        }
    }
    
    #[test]
    fn property_evaluation_methods_consistency() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        
        let mut rng = ChaCha20Rng::from_seed([4u8; 32]);
        
        // Property: Different evaluation methods should give same results
        for num_vars in 1..=3 {
            let size = 1 << num_vars;
            
            // Generate random polynomial
            let mut evaluations = Vec::with_capacity(size);
            for _ in 0..size {
                evaluations.push(TestField::from(rng.gen::<u32>() as u64));
            }
            
            let mut poly = MultilinearPolynomial::new(evaluations, num_vars).unwrap();
            
            // Test multiple random points
            for _ in 0..10 {
                let mut point = Vec::with_capacity(num_vars);
                for _ in 0..num_vars {
                    point.push(TestField::from(rng.gen::<u32>() as u64));
                }
                
                // Compare different evaluation methods
                let lagrange_result = poly.evaluate(&point).unwrap();
                let horner_result = poly.evaluate_horner(&point).unwrap();
                
                assert_eq!(lagrange_result, horner_result,
                    "Evaluation methods inconsistent at point {:?}", point);
                
                // For sparse polynomials, also test sparse evaluation
                if poly.is_sparse() {
                    let sparse_result = poly.evaluate_sparse(&point).unwrap();
                    assert_eq!(lagrange_result, sparse_result,
                        "Sparse evaluation inconsistent at point {:?}", point);
                }
            }
        }
    }
    
    #[test]
    fn property_linearity_in_each_variable() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        
        let mut rng = ChaCha20Rng::from_seed([5u8; 32]);
        
        // Property: Multilinear polynomials are linear in each variable
        for num_vars in 1..=3 {
            let size = 1 << num_vars;
            
            let mut evaluations = Vec::with_capacity(size);
            for _ in 0..size {
                evaluations.push(TestField::from(rng.gen::<u32>() as u64));
            }
            
            let mut poly = MultilinearPolynomial::new(evaluations, num_vars).unwrap();
            
            // Test linearity in each variable
            for var_idx in 0..num_vars {
                // Generate random base point
                let mut base_point = Vec::with_capacity(num_vars);
                for j in 0..num_vars {
                    if j == var_idx {
                        base_point.push(TestField::zero()); // We'll vary this
                    } else {
                        base_point.push(TestField::from(rng.gen::<u32>() as u64));
                    }
                }
                
                // Test linearity: p(α·x + β·y) = α·p(x) + β·p(y) for the variable
                let x = TestField::from(rng.gen::<u32>() as u64);
                let y = TestField::from(rng.gen::<u32>() as u64);
                let alpha = TestField::from(rng.gen::<u32>() as u64);
                let beta = TestField::from(rng.gen::<u32>() as u64);
                
                let mut point_x = base_point.clone();
                point_x[var_idx] = x;
                let eval_x = poly.evaluate(&point_x).unwrap();
                
                let mut point_y = base_point.clone();
                point_y[var_idx] = y;
                let eval_y = poly.evaluate(&point_y).unwrap();
                
                let mut point_combo = base_point.clone();
                point_combo[var_idx] = alpha * x + beta * y;
                let eval_combo = poly.evaluate(&point_combo).unwrap();
                
                let expected = alpha * eval_x + beta * eval_y;
                
                assert_eq!(eval_combo, expected,
                    "Linearity property failed for variable {} at base point {:?}", 
                    var_idx, base_point);
            }
        }
    }
    
    #[test]
    fn property_randomized_polynomial_generation() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        
        let mut rng = ChaCha20Rng::from_seed([6u8; 32]);
        
        // Property: Randomly generated polynomials should satisfy basic properties
        for _ in 0..20 { // Test multiple random polynomials
            let num_vars = rng.gen_range(0..=4);
            let size = 1 << num_vars;
            
            let mut evaluations = Vec::with_capacity(size);
            for _ in 0..size {
                evaluations.push(TestField::from(rng.gen::<u64>()));
            }
            
            let poly = MultilinearPolynomial::new(evaluations.clone(), num_vars).unwrap();
            
            // Property: Size should be correct
            assert_eq!(poly.size(), size);
            assert_eq!(poly.num_variables(), num_vars);
            
            // Property: Should pass multilinear verification
            assert!(poly.verify_multilinear().unwrap());
            
            // Property: Raw evaluations should match input
            assert_eq!(poly.raw_evaluations(), evaluations);
            
            // Property: Hypercube evaluations should match
            for i in 0..size {
                let binary_point = TestField::to_binary_representation(i, num_vars);
                let hypercube_eval = poly.evaluate_hypercube(&binary_point).unwrap();
                assert_eq!(hypercube_eval, evaluations[i]);
            }
        }
    }
    
    #[test]
    fn property_extension_uniqueness() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        
        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        
        // Property: Multilinear extension should be unique
        for num_vars in 1..=3 {
            let size = 1 << num_vars;
            
            let mut v = Vec::with_capacity(size);
            for _ in 0..size {
                v.push(TestField::from(rng.gen::<u32>() as u64));
            }
            
            // Create extension using different methods
            let poly1 = MultilinearPolynomial::multilinear_extension(&v).unwrap();
            let poly2 = MultilinearPolynomial::from_vector(v.clone()).unwrap();
            let poly3 = MultilinearPolynomial::from_vector_with_vars(v.clone(), num_vars).unwrap();
            
            // All should give the same result
            assert_eq!(poly1.raw_evaluations(), poly2.raw_evaluations());
            assert_eq!(poly1.raw_evaluations(), poly3.raw_evaluations());
            
            // Test at random points
            for _ in 0..5 {
                let mut point = Vec::with_capacity(num_vars);
                for _ in 0..num_vars {
                    point.push(TestField::from(rng.gen::<u32>() as u64));
                }
                
                let mut poly1_mut = poly1.clone();
                let mut poly2_mut = poly2.clone();
                let mut poly3_mut = poly3.clone();
                
                let eval1 = poly1_mut.evaluate(&point).unwrap();
                let eval2 = poly2_mut.evaluate(&point).unwrap();
                let eval3 = poly3_mut.evaluate(&point).unwrap();
                
                assert_eq!(eval1, eval2);
                assert_eq!(eval1, eval3);
            }
        }
    }
    
    #[test]
    fn property_cache_correctness() {
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        
        let mut rng = ChaCha20Rng::from_seed([8u8; 32]);
        
        // Property: Cached evaluations should match uncached evaluations
        for num_vars in 1..=3 {
            let size = 1 << num_vars;
            
            let mut evaluations = Vec::with_capacity(size);
            for _ in 0..size {
                evaluations.push(TestField::from(rng.gen::<u32>() as u64));
            }
            
            let mut poly = MultilinearPolynomial::new(evaluations, num_vars).unwrap();
            
            // Generate test points
            let mut test_points = Vec::new();
            for _ in 0..10 {
                let mut point = Vec::with_capacity(num_vars);
                for _ in 0..num_vars {
                    point.push(TestField::from(rng.gen::<u32>() as u64));
                }
                test_points.push(point);
            }
            
            // First evaluation (cache miss)
            let mut first_results = Vec::new();
            for point in &test_points {
                first_results.push(poly.evaluate(point).unwrap());
            }
            
            // Second evaluation (should hit cache)
            let mut second_results = Vec::new();
            for point in &test_points {
                second_results.push(poly.evaluate(point).unwrap());
            }
            
            // Results should be identical
            assert_eq!(first_results, second_results);
            
            // Cache should have recorded hits
            assert!(poly.cache.cache_hits > 0);
        }
    }
}