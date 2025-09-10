// Error types for sumcheck protocol implementation

use thiserror::Error;

/// Result type for sumcheck operations
pub type SumcheckResult<T> = Result<T, SumcheckError>;

/// Comprehensive error types for sumcheck protocol implementation
#[derive(Error, Debug, Clone, PartialEq)]
pub enum SumcheckError {
    #[error("Invalid polynomial size: expected {expected}, got {actual}")]
    InvalidPolynomialSize { expected: usize, actual: usize },
    
    #[error("Invalid point dimension: expected {expected}, got {actual}")]
    InvalidPointDimension { expected: usize, actual: usize },
    
    #[error("Index {index} out of bounds for size {size}")]
    IndexOutOfBounds { index: usize, size: usize },
    
    #[error("Polynomial is not multilinear")]
    NotMultilinear,
    
    #[error("Invalid partial point: maximum {max_vars} variables, provided {provided}")]
    InvalidPartialPoint { max_vars: usize, provided: usize },
    
    #[error("Field operation failed: {message}")]
    FieldOperationError { message: String },
    
    #[error("Security requirement violated: {requirement}")]
    SecurityViolation { requirement: String },
    
    #[error("Invalid binary representation: {message}")]
    InvalidBinaryRepresentation { message: String },
    
    #[error("Randomness generation failed: {message}")]
    RandomnessError { message: String },
    
    #[error("Constant-time operation required but not available")]
    ConstantTimeRequired,
    
    #[error("Memory protection violation: {message}")]
    MemoryProtectionViolation { message: String },
    
    #[error("Invalid field characteristic: {message}")]
    InvalidCharacteristic { message: String },
    
    #[error("Arithmetic overflow in operation: {operation}")]
    ArithmeticOverflow { operation: String },
    
    #[error("Invalid configuration: {message}")]
    InvalidConfiguration { message: String },
    
    #[error("Invalid access pattern: requested {requested}, max allowed {max_allowed}")]
    InvalidAccessPattern { requested: String, max_allowed: String },
    
    #[error("Protocol execution failed: {message}")]
    ProtocolError { message: String },
    
    #[error("Verification failed: {message}")]
    VerificationError { message: String },
    
    #[error("Interpolation failed: {message}")]
    InterpolationError { message: String },
    
    #[error("Streaming computation error: {message}")]
    StreamingError { message: String },
    
    #[error("Memory limit exceeded: required {required} bytes, limit {limit} bytes")]
    MemoryLimitExceeded { required: usize, limit: usize },
    
    #[error("Complexity violation: {bound_type} bound exceeded - expected {expected}, actual {actual}")]
    ComplexityViolation { bound_type: String, expected: usize, actual: usize },
    
    #[error("Division by zero in {context}")]
    DivisionByZero { context: String },
    
    // Circuit-related errors
    #[error("Invalid gate ID: {gate_id}")]
    InvalidGateId { gate_id: usize },
    
    #[error("Circuit contains cycle")]
    CircuitHasCycle,
    
    #[error("Invalid input count: expected {expected}, got {actual}")]
    InvalidInputCount { expected: usize, actual: usize },
    
    #[error("Unset input gate: {gate_id}")]
    UnsetInputGate { gate_id: usize },
    
    #[error("Too many circuits: max {max_rounds} rounds, attempted {attempted}")]
    TooManyCircuits { max_rounds: usize, attempted: usize },
    
    #[error("Invalid round: {round}, max rounds {max_rounds}")]
    InvalidRound { round: usize, max_rounds: usize },
    
    #[error("Incomplete prover: expected {expected_rounds} rounds, got {actual_rounds}")]
    IncompleteProver { expected_rounds: usize, actual_rounds: usize },
}