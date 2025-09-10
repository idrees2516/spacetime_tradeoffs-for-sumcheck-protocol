# Space-Time Trade-offs for Sumcheck Protocol

## ⚠️ Educational Purpose Only

**This implementation is strictly for educational and research purposes only.** It is not intended for production use, commercial applications, or any security-critical systems. The code is provided as-is for learning about cryptographic protocols and zero-knowledge proof systems.

## Overview

This repository contains a complete Rust implementation of the space-time trade-offs for the sumcheck protocol as described in the paper "Time-Space Trade-Offs for Sumcheck Protocol" by Baweja et al. (2025). The implementation demonstrates various algorithmic techniques for optimizing both time and space complexity in interactive proof systems.

## Paper Reference

**Title**: Time-Space Trade-Offs for Sumcheck Protocol  
**Authors**: Baweja et al.  
**Year**: 2025  

The implementation follows the exact mathematical formulations and algorithms presented in the paper, including all theorems, lemmas, and complexity bounds.

## Features

### Core Protocols
- **Classical Sumcheck Protocol** (Definition 2.2, Lemma 2.3)
- **MultilinearSC_k Algorithm** (Appendix A, Algorithm A.1)
- **ProductSC_k Algorithm** with time-space trade-offs
- **xed Polynomial Sumcheck** with linear-time variants

### Mathematical Components
- **Lagrange Basis Polynomials** with streaming computation
- **Arithmetic Circuit Model** (Definition 3.1)
- **Space-bounded Prover Analysis** (Definition 5.1)
- **Lower Bound Verification** (Theorems 5.2, 6.5)

### Advanced Features
- **Cryptographically Secure Randomness** using ChaCha20
- **Performance Monitoring** with complexity verification
- **Security Analysis Framework** with timing analysis
- **Multiple Algorithm Variants** for different trade-offs

## Algorithm Variants

### 1. Classical Sumcheck
- **Time Complexity**: O(N)
- **Space Complexity**: O(N)
- **Rounds**: n rounds
- **Use Case**: Standard interactive proof

### 2. MultilinearSC_k
- **Time Complexity**: O(k·N)
- **Space Complexity**: O(N^(1/k))
- **Passes**: Exactly k passes over input
- **Variants**: Linear (k=1), Balanced (k=2), Log-space (k=log N)

### 3. ProductSC_k
- **Time Complexity**: O(N(log log N + k))
- **Space Complexity**: O(N^(1/k))
- **Features**: Fast matrix multiplication optimization
- **Extensions**: Support for d polynomials

### 4. Mixed Polynomial Sumcheck
- **Time Complexity**: O(N(log* N + k))
- **Space Complexity**: O(N^(1/k))
- **Features**: FFT-based polynomial operations
- **Linear Variant**: O(N) time with O(log* N) rounds

## Installation

### Prerequisites
- Rust 1.70 or later
- Cargo package manager

### Clone and Build
```bash
git clone https://github.com/idrees2516/spacetime_tradeoffs-for-sumcheck-protocol.git
cd spacetime_tradeoffs-for-sumcheck-protocol
cargo build --release
```

### Run Examples
```bash
# Basic sumcheck protocol demonstration
cargo run --example basic_sumcheck

# Multilinear sumcheck with different k values
cargo run --example multilinear_sumcheck
```

### Run Benchmarks
```bash
# Performance benchmarks for all algorithms
cargo bench

# Specific benchmark suites
cargo bench multilinear_sc_bench
cargo bench product_sc_bench
cargo bench mixed_sc_bench
```

## Usage Examples

### Basic Sumcheck Protocol
```rust
use sumcheck_tradeoffs::protocols::classical::*;
use ark_ff::Field;

// Create polynomials and execute classical sumcheck
let polynomials = vec![/* your polynomials */];
let protocol = SumcheckProtocol::new(polynomials);
let result = protocol.execute()?;

println!("Protocol result: {:?}", result);
```

### MultilinearSC_k with Custom Parameters
```rust
use sumcheck_tradeoffs::protocols::multilinear::*;

// Configure algorithm parameters
let config = MultilinearConfig::new(
    variables: 10,    // n = 10 variables
    k_parameter: 3,   // k = 3 for time-space trade-off
    optimization_flags: OptimizationFlags::default(),
);

// Execute with space-time trade-off
let prover = MultilinearSumcheckProver::new(config);
let result = prover.execute_with_tradeoff(polynomial)?;
```

## Project Structure

```
src/
├── core/                   # Core mathematical components
│   ├── lagrange.rs        # Lagrange basis polynomials
│   ├── polynomial.rs      # Polynomial operations
│   └── error.rs          # Error handling
├── protocols/             # Sumcheck protocol implementations
│   ├── classical.rs      # Classical sumcheck protocol
│   ├── multilinear.rs    # MultilinearSC_k algorithm
│   ├── product.rs        # ProductSC_k algorithm
│   └── mixed.rs          # Mixed polynomial sumcheck
├── analysis/             # Lower bounds and complexity analysis
│   ├── lower_bounds.rs   # Theorem verification
│   └── circuits.rs       # Arithmetic circuit model
└── lib.rs               # Main library interface

examples/
├── basic_sumcheck.rs     # Basic protocol demonstration
└── multilinear_sumcheck.rs # Advanced algorithm examples

tests/
└── integration_test.rs   # Comprehensive test suite
```

## Mathematical Accuracy

All implementations follow the exact mathematical formulations from the paper:

- **Lagrange Basis**: χy(X) := ∏ⁿᵢ₌₁(yᵢ·Xᵢ + (1-yᵢ)·(1-Xᵢ))
- **Round Polynomials**: tᵢ(X) := Σ_{b∈{0,1}^{n-i}} ∏ᵈⱼ₌₁ pⱼ(r₁,...,rᵢ₋₁,X,b)
- **Verification Checks**: tᵢ(0) + tᵢ(1) = σᵢ and tₙ(rₙ) = ∏ᵈⱼ₌₁ pⱼ(r)
- **Soundness Bound**: n·d/|F| as proven in Lemma 2.3

## Security Considerations

⚠️ **Important Security Notice**: This implementation is for educational purposes only and should not be used in production systems. While it includes cryptographically secure randomness and timing analysis, it has not undergone security audits required for production use.

### Security Features (Educational)
- ChaCha20-based secure random number generation
- Timing side-channel analysis framework
- Statistical randomness quality testing
- Comprehensive threat modeling framework

## Performance

The implementation includes comprehensive performance monitoring:

- **Complexity Verification**: Real-time bound checking
- **Memory Tracking**: Allocation and usage monitoring  
- **Field Operations**: Exact counting and analysis
- **Throughput Measurement**: Performance optimization

### Benchmark Results
Run `cargo bench` to see performance characteristics on your system. Results will vary based on hardware and field size.

## Testing

```bash
# Run all tests
cargo test

# Run specific test suites
cargo test classical_sumcheck
cargo test multilinear_algorithm
cargo test lower_bounds

# Run with verbose output
cargo test -- --nocapture
```

## Contributing

This is an educational implementation. Contributions should focus on:
- Mathematical accuracy improvements
- Educational clarity enhancements
- Performance optimizations for learning
- Additional examples and documentation

Please ensure all contributions maintain the educational focus and include proper mathematical documentation.

## License

This project is licensed under either of:
- MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)

at your option.

## Disclaimer

This software is provided "as is" without warranty of any kind. The authors and contributors are not responsible for any damages or issues arising from the use of this code. This implementation is strictly for educational and research purposes.

## Acknowledgments

- Original paper authors: Baweja et al.
- Arkworks ecosystem for finite field arithmetic
- Rust cryptography community for secure randomness libraries

## References

1. Baweja et al. "Time-Space Trade-Offs for Sumcheck Protocol" (2025)
2. Lund, Fortnow, Karloff, Nisan. "Algebraic methods for interactive proof systems" (1992)
3. Arkworks: A Rust Ecosystem for zkSNARK Programming

---

**Remember**: This implementation is for educational purposes only. Do not use in production systems.