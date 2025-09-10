// Comprehensive error handling system with recovery mechanisms and detailed reporting
// Implements unified error handling across all components with context information

use crate::core::{SumcheckError, SumcheckResult};
use std::collections::HashMap;
use std::fmt;
use std::error::Error as StdError;

/// Enhanced error handling system
pub struct ErrorHandler {
    /// Error recovery strategies
    recovery_strategies: HashMap<ErrorCategory, RecoveryStrategy>,
    /// Error logging system
    logger: ErrorLogger,
    /// Error context tracker
    context_tracker: ErrorContextTracker,
    /// Error statistics
    statistics: ErrorStatistics,
}

impl ErrorHandler {
    /// Create new error handler
    pub fn new() -> SumcheckResult<Self> {
        let mut recovery_strategies = HashMap::new();
        
        // Initialize default recovery strategies
        recovery_strategies.insert(ErrorCategory::InvalidInput, RecoveryStrategy::Validate);
        recovery_strategies.insert(ErrorCategory::InsufficientMemory, RecoveryStrategy::Fallback);
        recovery_strategies.insert(ErrorCategory::ComputationTimeout, RecoveryStrategy::Retry);
        recovery_strategies.insert(ErrorCategory::SecurityViolation, RecoveryStrategy::Abort);
        recovery_strategies.insert(ErrorCategory::ProtocolFailure, RecoveryStrategy::Restart);
        
        let logger = ErrorLogger::new()?;
        let context_tracker = ErrorContextTracker::new();
        let statistics = ErrorStatistics::new();
        
        Ok(Self {
            recovery_strategies,
            logger,
            context_tracker,
            statistics,
        })
    }
    
    /// Handle error with automatic recovery
    pub fn handle_error<T>(&mut self, error: SumcheckError, context: ErrorContext) -> ErrorHandlingResult<T> {
        // Log error with context
        self.logger.log_error(&error, &context)?;
        
        // Update statistics
        self.statistics.record_error(&error, &context);
        
        // Determine error category
        let category = self.categorize_error(&error);
        
        // Get recovery strategy
        let strategy = self.recovery_strategies.get(&category)
            .unwrap_or(&RecoveryStrategy::Abort);
        
        // Execute recovery strategy
        match strategy {
            RecoveryStrategy::Retry => self.handle_retry_recovery(error, context),
            RecoveryStrategy::Fallback => self.handle_fallback_recovery(error, context),
            RecoveryStrategy::Validate => self.handle_validation_recovery(error, context),
            RecoveryStrategy::Restart => self.handle_restart_recovery(error, context),
            RecoveryStrategy::Abort => ErrorHandlingResult::Abort(EnhancedError::new(error, context)),
        }
    }
    
    /// Create error context for current operation
    pub fn create_context(&mut self, operation: &str, component: &str) -> ErrorContext {
        self.context_tracker.create_context(operation, component)
    }
    
    /// Add context information to existing context
    pub fn add_context(&mut self, context: &mut ErrorContext, key: &str, value: &str) {
        context.add_info(key.to_string(), value.to_string());
    }
    
    /// Get error statistics
    pub fn get_statistics(&self) -> &ErrorStatistics {
        &self.statistics
    }
    
    /// Configure recovery strategy for error category
    pub fn set_recovery_strategy(&mut self, category: ErrorCategory, strategy: RecoveryStrategy) {
        self.recovery_strategies.insert(category, strategy);
    }
    
    /// Categorize error for recovery strategy selection
    fn categorize_error(&self, error: &SumcheckError) -> ErrorCategory {
        match error {
            SumcheckError::InvalidInput(_) => ErrorCategory::InvalidInput,
            SumcheckError::InvalidPolynomialSize { .. } => ErrorCategory::InvalidInput,
            SumcheckError::InvalidPointDimension { .. } => ErrorCategory::InvalidInput,
            SumcheckError::NotMultilinear => ErrorCategory::InvalidInput,
            SumcheckError::IndexOutOfBounds { .. } => ErrorCategory::InvalidInput,
            SumcheckError::InvalidPartialPoint { .. } => ErrorCategory::InvalidInput,
            SumcheckError::InsufficientMemory { .. } => ErrorCategory::InsufficientMemory,
            SumcheckError::ComputationTimeout { .. } => ErrorCategory::ComputationTimeout,
            SumcheckError::SecurityViolation { .. } => ErrorCategory::SecurityViolation,
            SumcheckError::ProtocolFailure { .. } => ErrorCategory::ProtocolFailure,
            SumcheckError::SerializationError { .. } => ErrorCategory::SerializationError,
            SumcheckError::CryptographicError { .. } => ErrorCategory::CryptographicError,
            _ => ErrorCategory::Unknown,
        }
    }
    
    /// Handle retry recovery strategy
    fn handle_retry_recovery<T>(&mut self, error: SumcheckError, context: ErrorContext) -> ErrorHandlingResult<T> {
        let retry_config = RetryConfig {
            max_attempts: 3,
            backoff_strategy: BackoffStrategy::Exponential,
            base_delay_ms: 100,
        };
        
        ErrorHandlingResult::Retry(RetryInfo {
            original_error: EnhancedError::new(error, context),
            retry_config,
            attempt_count: 0,
        })
    }
    
    /// Handle fallback recovery strategy
    fn handle_fallback_recovery<T>(&mut self, error: SumcheckError, context: ErrorContext) -> ErrorHandlingResult<T> {
        let fallback_options = self.generate_fallback_options(&error, &context);
        
        ErrorHandlingResult::Fallback(FallbackInfo {
            original_error: EnhancedError::new(error, context),
            fallback_options,
        })
    }
    
    /// Handle validation recovery strategy
    fn handle_validation_recovery<T>(&mut self, error: SumcheckError, context: ErrorContext) -> ErrorHandlingResult<T> {
        let validation_suggestions = self.generate_validation_suggestions(&error, &context);
        
        ErrorHandlingResult::ValidationRequired(ValidationInfo {
            original_error: EnhancedError::new(error, context),
            validation_suggestions,
        })
    }
    
    /// Handle restart recovery strategy
    fn handle_restart_recovery<T>(&mut self, error: SumcheckError, context: ErrorContext) -> ErrorHandlingResult<T> {
        ErrorHandlingResult::Restart(RestartInfo {
            original_error: EnhancedError::new(error, context),
            restart_scope: RestartScope::Component,
        })
    }
    
    /// Generate fallback options for error
    fn generate_fallback_options(&self, error: &SumcheckError, context: &ErrorContext) -> Vec<FallbackOption> {
        let mut options = Vec::new();
        
        match error {
            SumcheckError::InsufficientMemory { .. } => {
                options.push(FallbackOption {
                    description: "Use streaming algorithm with reduced memory".to_string(),
                    estimated_success_probability: 0.8,
                    performance_impact: PerformanceImpact::Moderate,
                });
                
                options.push(FallbackOption {
                    description: "Increase k parameter for better space efficiency".to_string(),
                    estimated_success_probability: 0.9,
                    performance_impact: PerformanceImpact::High,
                });
            }
            
            SumcheckError::ComputationTimeout { .. } => {
                options.push(FallbackOption {
                    description: "Use faster algorithm with higher memory usage".to_string(),
                    estimated_success_probability: 0.7,
                    performance_impact: PerformanceImpact::Low,
                });
                
                options.push(FallbackOption {
                    description: "Enable parallelization".to_string(),
                    estimated_success_probability: 0.6,
                    performance_impact: PerformanceImpact::Low,
                });
            }
            
            _ => {
                options.push(FallbackOption {
                    description: "Use classical sumcheck as fallback".to_string(),
                    estimated_success_probability: 0.95,
                    performance_impact: PerformanceImpact::High,
                });
            }
        }
        
        options
    }
    
    /// Generate validation suggestions for error
    fn generate_validation_suggestions(&self, error: &SumcheckError, context: &ErrorContext) -> Vec<ValidationSuggestion> {
        let mut suggestions = Vec::new();
        
        match error {
            SumcheckError::InvalidInput(msg) => {
                suggestions.push(ValidationSuggestion {
                    field: "input".to_string(),
                    suggestion: format!("Validate input: {}", msg),
                    validation_function: "validate_input".to_string(),
                });
            }
            
            SumcheckError::InvalidPolynomialSize { expected, actual } => {
                suggestions.push(ValidationSuggestion {
                    field: "polynomial_size".to_string(),
                    suggestion: format!("Ensure polynomial has {} elements, got {}", expected, actual),
                    validation_function: "validate_polynomial_size".to_string(),
                });
            }
            
            SumcheckError::InvalidPointDimension { expected, actual } => {
                suggestions.push(ValidationSuggestion {
                    field: "point_dimension".to_string(),
                    suggestion: format!("Ensure point has {} dimensions, got {}", expected, actual),
                    validation_function: "validate_point_dimension".to_string(),
                });
            }
            
            _ => {
                suggestions.push(ValidationSuggestion {
                    field: "general".to_string(),
                    suggestion: "Perform general input validation".to_string(),
                    validation_function: "validate_all_inputs".to_string(),
                });
            }
        }
        
        suggestions
    }
}/// Error 
handling result with recovery options
#[derive(Debug)]
pub enum ErrorHandlingResult<T> {
    /// Retry the operation with specified configuration
    Retry(RetryInfo),
    /// Use fallback strategy
    Fallback(FallbackInfo),
    /// Validation required before retry
    ValidationRequired(ValidationInfo),
    /// Restart component or system
    Restart(RestartInfo),
    /// Abort operation (unrecoverable error)
    Abort(EnhancedError),
}

/// Enhanced error with context information
#[derive(Debug, Clone)]
pub struct EnhancedError {
    /// Original error
    pub original_error: SumcheckError,
    /// Error context
    pub context: ErrorContext,
    /// Timestamp when error occurred
    pub timestamp: std::time::SystemTime,
    /// Error ID for tracking
    pub error_id: String,
}

impl EnhancedError {
    fn new(error: SumcheckError, context: ErrorContext) -> Self {
        Self {
            original_error: error,
            context,
            timestamp: std::time::SystemTime::now(),
            error_id: Self::generate_error_id(),
        }
    }
    
    fn generate_error_id() -> String {
        use std::time::{SystemTime, UNIX_EPOCH};
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("ERR_{}", timestamp)
    }
}

impl fmt::Display for EnhancedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {} in {} ({}): {}", 
               self.error_id,
               self.original_error,
               self.context.component,
               self.context.operation,
               self.context.additional_info.iter()
                   .map(|(k, v)| format!("{}={}", k, v))
                   .collect::<Vec<_>>()
                   .join(", ")
        )
    }
}

impl StdError for EnhancedError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.original_error)
    }
}

/// Error context information
#[derive(Debug, Clone)]
pub struct ErrorContext {
    /// Component where error occurred
    pub component: String,
    /// Operation being performed
    pub operation: String,
    /// Additional context information
    pub additional_info: HashMap<String, String>,
    /// Call stack information
    pub call_stack: Vec<String>,
}

impl ErrorContext {
    fn new(operation: String, component: String) -> Self {
        Self {
            component,
            operation,
            additional_info: HashMap::new(),
            call_stack: Vec::new(),
        }
    }
    
    fn add_info(&mut self, key: String, value: String) {
        self.additional_info.insert(key, value);
    }
    
    fn add_stack_frame(&mut self, frame: String) {
        self.call_stack.push(frame);
    }
}

/// Error category for recovery strategy selection
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ErrorCategory {
    InvalidInput,
    InsufficientMemory,
    ComputationTimeout,
    SecurityViolation,
    ProtocolFailure,
    SerializationError,
    CryptographicError,
    NetworkError,
    FileSystemError,
    Unknown,
}

/// Recovery strategy enumeration
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryStrategy {
    /// Retry operation with backoff
    Retry,
    /// Use fallback algorithm or configuration
    Fallback,
    /// Validate inputs and retry
    Validate,
    /// Restart component or system
    Restart,
    /// Abort operation (no recovery possible)
    Abort,
}

/// Retry information
#[derive(Debug)]
pub struct RetryInfo {
    pub original_error: EnhancedError,
    pub retry_config: RetryConfig,
    pub attempt_count: usize,
}

/// Retry configuration
#[derive(Debug, Clone)]
pub struct RetryConfig {
    pub max_attempts: usize,
    pub backoff_strategy: BackoffStrategy,
    pub base_delay_ms: u64,
}

/// Backoff strategy for retries
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackoffStrategy {
    Fixed,
    Linear,
    Exponential,
    Jittered,
}

/// Fallback information
#[derive(Debug)]
pub struct FallbackInfo {
    pub original_error: EnhancedError,
    pub fallback_options: Vec<FallbackOption>,
}

/// Fallback option
#[derive(Debug, Clone)]
pub struct FallbackOption {
    pub description: String,
    pub estimated_success_probability: f64,
    pub performance_impact: PerformanceImpact,
}

/// Performance impact assessment
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PerformanceImpact {
    None,
    Low,
    Moderate,
    High,
    Severe,
}

/// Validation information
#[derive(Debug)]
pub struct ValidationInfo {
    pub original_error: EnhancedError,
    pub validation_suggestions: Vec<ValidationSuggestion>,
}

/// Validation suggestion
#[derive(Debug, Clone)]
pub struct ValidationSuggestion {
    pub field: String,
    pub suggestion: String,
    pub validation_function: String,
}

/// Restart information
#[derive(Debug)]
pub struct RestartInfo {
    pub original_error: EnhancedError,
    pub restart_scope: RestartScope,
}

/// Restart scope
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartScope {
    Operation,
    Component,
    System,
}

/// Error logger for detailed error reporting
struct ErrorLogger {
    log_level: LogLevel,
    output_destinations: Vec<LogDestination>,
}

impl ErrorLogger {
    fn new() -> SumcheckResult<Self> {
        Ok(Self {
            log_level: LogLevel::Info,
            output_destinations: vec![LogDestination::Console],
        })
    }
    
    fn log_error(&mut self, error: &SumcheckError, context: &ErrorContext) -> SumcheckResult<()> {
        let log_entry = LogEntry {
            level: LogLevel::Error,
            message: format!("{}", error),
            context: context.clone(),
            timestamp: std::time::SystemTime::now(),
        };
        
        for destination in &self.output_destinations {
            self.write_log_entry(&log_entry, destination)?;
        }
        
        Ok(())
    }
    
    fn write_log_entry(&self, entry: &LogEntry, destination: &LogDestination) -> SumcheckResult<()> {
        match destination {
            LogDestination::Console => {
                eprintln!("[{}] {}: {} in {}.{}", 
                         entry.timestamp.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                         entry.level,
                         entry.message,
                         entry.context.component,
                         entry.context.operation);
            }
            LogDestination::File(path) => {
                // Write to file (implementation would use std::fs)
                // For now, just print to console
                eprintln!("FILE[{}]: {}", path, entry.message);
            }
            LogDestination::Network(endpoint) => {
                // Send to network endpoint
                eprintln!("NET[{}]: {}", endpoint, entry.message);
            }
        }
        Ok(())
    }
}

/// Log level enumeration
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
    Critical,
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogLevel::Debug => write!(f, "DEBUG"),
            LogLevel::Info => write!(f, "INFO"),
            LogLevel::Warning => write!(f, "WARN"),
            LogLevel::Error => write!(f, "ERROR"),
            LogLevel::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Log destination
#[derive(Debug, Clone)]
enum LogDestination {
    Console,
    File(String),
    Network(String),
}

/// Log entry
#[derive(Debug, Clone)]
struct LogEntry {
    level: LogLevel,
    message: String,
    context: ErrorContext,
    timestamp: std::time::SystemTime,
}

/// Error context tracker
struct ErrorContextTracker {
    current_contexts: HashMap<String, ErrorContext>,
}

impl ErrorContextTracker {
    fn new() -> Self {
        Self {
            current_contexts: HashMap::new(),
        }
    }
    
    fn create_context(&mut self, operation: &str, component: &str) -> ErrorContext {
        let context = ErrorContext::new(operation.to_string(), component.to_string());
        let context_id = format!("{}::{}", component, operation);
        self.current_contexts.insert(context_id, context.clone());
        context
    }
}

/// Error statistics tracking
#[derive(Debug, Default)]
pub struct ErrorStatistics {
    /// Total error count
    pub total_errors: u64,
    /// Errors by category
    pub errors_by_category: HashMap<ErrorCategory, u64>,
    /// Errors by component
    pub errors_by_component: HashMap<String, u64>,
    /// Recovery success rates
    pub recovery_success_rates: HashMap<RecoveryStrategy, f64>,
    /// Average recovery time
    pub average_recovery_time: std::time::Duration,
}

impl ErrorStatistics {
    fn new() -> Self {
        Self::default()
    }
    
    fn record_error(&mut self, error: &SumcheckError, context: &ErrorContext) {
        self.total_errors += 1;
        
        // Update category statistics
        let category = self.categorize_error(error);
        *self.errors_by_category.entry(category).or_insert(0) += 1;
        
        // Update component statistics
        *self.errors_by_component.entry(context.component.clone()).or_insert(0) += 1;
    }
    
    fn categorize_error(&self, error: &SumcheckError) -> ErrorCategory {
        match error {
            SumcheckError::InvalidInput(_) => ErrorCategory::InvalidInput,
            SumcheckError::InsufficientMemory { .. } => ErrorCategory::InsufficientMemory,
            SumcheckError::ComputationTimeout { .. } => ErrorCategory::ComputationTimeout,
            SumcheckError::SecurityViolation { .. } => ErrorCategory::SecurityViolation,
            SumcheckError::ProtocolFailure { .. } => ErrorCategory::ProtocolFailure,
            SumcheckError::SerializationError { .. } => ErrorCategory::SerializationError,
            SumcheckError::CryptographicError { .. } => ErrorCategory::CryptographicError,
            _ => ErrorCategory::Unknown,
        }
    }
    
    /// Get error rate for specific category
    pub fn get_error_rate(&self, category: &ErrorCategory) -> f64 {
        if self.total_errors == 0 {
            0.0
        } else {
            *self.errors_by_category.get(category).unwrap_or(&0) as f64 / self.total_errors as f64
        }
    }
    
    /// Get most problematic component
    pub fn get_most_problematic_component(&self) -> Option<String> {
        self.errors_by_component.iter()
            .max_by_key(|(_, &count)| count)
            .map(|(component, _)| component.clone())
    }
}