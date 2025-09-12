# Space-Time Trade-Offs for Sumcheck Protocol

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/rust-1.70+-orange.svg)](https://www.rust-lang.org)

## ⚠️ Educational Purpose Only

**This implementation is strictly for educational and research purposes only. It is not intended for production use, commercial applications, or any security-critical systems. Use at your own risk.**

## Overview

This repository contains a complete Rust implementation of the space-time trade-offs for the sumcheck protocol as described in the paper "Time-Space Trade-Offs for Sumcheck Protocol" by Baweja et al. (2025). The implementation provides various algorithms that achieve different time-space complexity trade-offs for zero-knowledge proof systems.

## Paper Reference

This implementation is based on:
- **Paper**: "Time-Space Trade-Offs for Sumcheck Protocol" 
- **Authors**: Baweja et al.
- **Year**: 2025
- **Focus**: Cryptographic protocols, zero-knowledge proofs, polynomial commitments

## Key Features

### 🔬 Complete Protocol Suite
- **Classical Sumcheck Protocol** (Definition 2.2, Lemma 2.3)
- **MultilinearSC_k Algorithm** (Appendix A, Algorithm A.1)
- **ProductSC_k Algorithm** with time/space-constrained phases
- **Mixed Polynomial Transformations** (Equation 12)
- **Lower Bound Analysis** (Theorems 5.2 and 6.5)

### 📊 Time-Space Trade-offs
- **Linear Prover (k=1)**: O(N) time, O(N) space
- **Balanced Trade-off (k=2)**: O(2N) time, O(√N) space  
- **Log-Space Prover (k=log N)**: O(N log N) time, O(log N) space
- **Configurable k parameter** for smooth trade-off curves

### 🛡️ Security Features
- Cryptographically secure randomness (ChaCha20Rng)
- Soundness error bounds: n·d/|F| (Lemma 2.3)
- Side-channel resistance options
- Statistical randomness testing (NIST SP 800-22)

### ⚡ Performance Optimizations
- Parallel computation support (Rayon)
- SIMD operations (optional)
- Memory pool management
- Cache-friendly access patterns
- Real-time complexity verification

## Mathematical Foundations

### Core Algorithms Implemented

1. **Lagrange Basis Polynomials**
   ```
   χy(X) := ∏^n_(i=1)(yi·Xi + (1-yi)·(1-Xi))
   ```

2. **Streaming Lagrange Computation**
   ```
   χ⟨v⟩(r) = χ⟨v-1⟩(r) · (rj/(1-rj)) · ∏^(j-1)_(i=1)((1-ri)/ri)
   ```

3. **Round Polynomial Computation**
   ```
   ti(X) := ∑_(b∈{0,1}^(n-i)) ∏^d_(j=1) pj(r1,...,ri-1,X,b)
   ```

4. **State Table Management**
   ```
   M_{j'}[β1, β2] := ∑_(b∈{0,1}^(n-j'-w(j')+1)) p(r:j', β1, b) · q(r:j', β2, b)
   ```

### Complexity Guarantees

| Algorithm | Time Complexity | Space Complexity | Passes |
|-----------|----------------|------------------|---------|
| Classical | O(N·d) | O(N) | 1 |
| MultilinearSC_k | O(k·N) | O(N^(1/k)) | k |
| ProductSC_k | O(N(log log N + k)) | O(N^(1/k)) | k |
| Mixed Polynomial | O(N(log* N + k)) | O(N^(1/k)) | k |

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

### Features
```bash
# Default build with standard features
cargo build --release

# Build with all optimizations
cargo build --release --features "parallel,asm,simd"

# Build with specific elliptic curves
cargo build --release --features "bls12-381,bn254"

# Build with security features
cargo build --release --features "constant-time,side-channel-resistance"
```

## Usage Examples

### Basic Sumcheck Protocol
```rust
use sumcheck_tradeoffs::protocols::classical::*;
use ark_ff::Field;

// Run basic sumcheck example
cargo run --example basic_sumcheck
```

### Multilinear Sumcheck with Trade-offs
```rust
use sumcheck_tradeoffs::protocols::multilinear::*;

// Run multilinear sumcheck with different k values
cargo run --example multilinear_sumcheck
```

### Custom Configuration
```rust
use sumcheck_tradeoffs::protocols::multilinear::MultilinearConfig;

let config = MultilinearConfig::new(
    8,    // n: number of variables
    2,    // k: trade-off parameter
    true, // enable_caching
    true, // enable_parallel
);
```

## Project Structure

```
src/
├── core/
│   ├── lagrange.rs          # Lagrange basis polynomials
│   ├── error.rs             # Error handling
│   └── mod.rs               # Core module exports
├── protocols/
│   ├── classical.rs         # Classical sumcheck protocol
│   ├── multilinear.rs       # MultilinearSC_k algorithm
│   ├── product.rs           # ProductSC_k algorithm
│   ├── mixed.rs             # Mixed polynomial transformations
│   └── mod.rs               # Protocol exports
├── lower_bounds/
│   ├── multilinear.rs       # Multilinear lower bounds (Theorem 5.2)
│   ├── product.rs           # Product lower bounds (Theorem 6.5)
│   └── mod.rs               # Lower bound analysis
├── circuits/
│   ├── arithmetic.rs        # Arithmetic circuit model
│   └── mod.rs               # Circuit exports
└── lib.rs                   # Main library interface

examples/
├── basic_sumcheck.rs        # Basic protocol demonstration
└── multilinear_sumcheck.rs  # Advanced trade-off examples

tests/
└── integration_test.rs      # Comprehensive test suite
```

## Benchmarking

Run performance benchmarks:
```bash
# All benchmarks
cargo bench

# Specific algorithm benchmarks
cargo bench multilinear_sc_bench
cargo bench product_sc_bench
cargo bench mixed_sc_bench

# Memory usage benchmarks
cargo bench memory_bench

# Scaling analysis
cargo bench scaling_bench
```

## Testing

```bash
# Run all tests
cargo test

# Run with optimizations
cargo test --release

# Run specific test modules
cargo test protocols::classical
cargo test protocols::multilinear

# Run integration tests
cargo test --test integration_test
```

## Implementation Status

### ✅ Completed Features
- [x] **Task 4**: Lagrange Basis Implementation
- [x] **Task 5**: Classical Sumcheck Protocol Foundation
- [x] **Task 6**: Protocol Execution and Security Analysis
- [x] **Task 7**: MultilinearSC_k Algorithm Core
- [x] **Task 10-13**: ProductSC_k Algorithm (Time/Space Phases)
- [x] **Task 15-16**: Mixed Polynomial Transformations
- [x] **Task 18**: Arithmetic Circuit Model
- [x] **Task 19**: Multilinear Sumcheck Lower Bounds
- [x] **Task 20**: Product Sumcheck Lower Bounds

### 🔧 Advanced Features
- [x] Cryptographically secure randomness
- [x] Real-time complexity verification
- [x] Memory pool management
- [x] Parallel computation support
- [x] Statistical security analysis
- [x] Performance monitoring
- [x] Comprehensive error handling

## Dependencies

### Core Dependencies
- **arkworks-rs**: Finite field and polynomial arithmetic
- **rayon**: Parallel computation
- **rand_chacha**: Cryptographically secure randomness
- **serde**: Serialization support

### Development Dependencies
- **criterion**: Benchmarking framework
- **proptest**: Property-based testing
- **approx**: Numerical approximations

## Contributing

This is an educational implementation. Contributions should focus on:
- Mathematical accuracy
- Performance optimizations
- Documentation improvements
- Additional test coverage
- Security enhancements

## Security Considerations

⚠️ **Important Security Notes:**
- This implementation is for educational purposes only
- Not audited for production use
- May contain timing side-channels
- Randomness quality depends on system entropy
- Field choice affects security parameters

## License

This project is licensed under either of:
- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

## Acknowledgments

- **Paper Authors**: Baweja et al. for the theoretical foundations
- **arkworks-rs**: For excellent cryptographic primitives
- **Rust Community**: For the robust ecosystem

## Disclaimer

**EDUCATIONAL USE ONLY**: This implementation is provided solely for educational and research purposes. It is not intended for production use, commercial applications, or any security-critical systems. The authors make no warranties about the correctness, security, or fitness for any particular purpose. Use at your own risk.

---

*For questions about the implementation or paper, please refer to the original research paper and academic literature on sumcheck protocols and zero-knowledge proofs.*