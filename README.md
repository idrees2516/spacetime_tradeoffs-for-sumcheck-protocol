# Time–Space Trade-Offs for Sumcheck

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.70%2B-orange.svg)](https://www.rust-lang.org)

## Overview

Rust implementation and experimentation sandbox for the paper “Time–Space Trade-Offs for Sumcheck Protocol.” This repo contains:
- Classical and multilinear sumcheck protocols
- Product sumcheck with phased time/space scheduling
- Mixed-polynomial PIOP constructions and folded variants
- Lower-bound analyses and circuit models
- Streaming-friendly Lagrange evaluation and oracles
- Benchmarks reproducing figures/tables from the paper

For the complete engineering plan and progress tracker, see:
`.kiro/specs/sumcheck-time-space-tradeoffs/tasks.md`.

## Quickstart

```bash
# Build
cargo build --release

# Run examples
cargo run --example basic_sumcheck
cargo run --example multilinear_sumcheck

# Test
cargo test

# Benchmarks
cargo bench
```

## Features at a Glance

- Streaming oracles with access pattern hierarchy (streaming ⊆ random ⊆ oracle)
- O(1) amortized streaming Lagrange basis updates (gray-code traversal)
- Configurable `k` for MultilinearSC_k and ProductSC_k trade-offs
- Mixed-polynomial framework achieving O(N(log* N + k)) time with O(N^(1/k)) space
- Extended KZG-style commitment interface for mixed polynomials (evaluation proofs)
- Integration tests, property-based tests, and benchmarking suite

## Project Structure

```
src/
  core/                 # Fields, polynomials, Lagrange, error types
  protocols/            # classical, multilinear, product, mixed
  commitments/          # SRS, commitments, evaluation proofs, pairing checks
  lower_bounds/         # circuit model + theorem-driven analyses
  benchmarks/           # table/figure reproduction scaffolding
examples/               # basic_sumcheck.rs, multilinear_sumcheck.rs
tests/                  # integration_test.rs
```

## Implementation Roadmap (condensed)

High-level snapshot distilled from the task spec. See the spec for full details and sub-items.

- Core math + infra
  - Multilinear polynomials and extensions: done (2.1–2.2)
  - Streaming oracle + access patterns: done (3.1–3.3)
  - Streaming Lagrange basis and updates: partial (4.1–4.2 done; 4.3–4.6 pending)
- Classical sumcheck
  - Foundation + round polynomials: done (5, 5.4)
  - Verifier checks, completeness/soundness tests: pending (5.5–5.6)
- MultilinearSC_k (Appendix A)
  - Prover core + pass counting: done (7.1, 7.6)
  - Staging/config/state + complexity verification: pending (7.2–7.5, 7.7)
- ProductSC_k (Section 4)
  - Time/space phase skeleton + cross-product g: done (11, 11.5)
  - Scheduling/state and tests across phases: pending (11.1–11.4, 11.6; 12.1, 12.3–12.6)
  - d-polynomial extension: done (13.1); advanced optimizations pending (13.2–13.6)
- Mixed-polynomial PIOP (Section 7)
  - Mixed transform and efficient prover: done (15.1, 15.2, 15.4)
  - FFT-based multiply + univariate sumcheck: pending (15.3, 15.5–15.7)
  - Folded polynomials + linear-time variant: done (16.1–16.2); extensions pending (16.3–16.6)
- Lower bounds (Sections 5–6)
  - Multilinear and product lower bounds: done (19, 20); extra edge-case tests pending (19.9, 20.9)
- Commitments and verification (Appendix B)
  - Evaluation proofs: done (21.4); SRS/commit/open/verify: pending (21.1–21.3, 21.5–21.7)
  - Pairing verification and batching: pending (22.1–22.6)
- Tooling
  - Bench suite (Table 1, Figure 7): done (30.2); full reproduction pipelines pending (23–24)
  - Property-based testing infra: done (28.1); broad coverage pending (28.2–28.6)
  - Unified interface + runtime config + errors: partial (29.1 done; 29.2–29.6 mixed)

Refer to `.kiro/specs/sumcheck-time-space-tradeoffs/tasks.md` for the authoritative, line-item checklist and requirement references.

## Configuration Hints

- Build flags
  - Parallelism: enable Rayon where beneficial
  - Optional SIMD/ASM backends where supported
  - Curve features as needed (e.g., bls12-381, bn254)
- Security knobs
  - Constant-time arithmetic and side-channel mitigations
  - ChaCha20-based challenge generation
- Benchmarking
  - Multiple runs with statistical aggregation; compare memory/time curves

## License

MIT. See `LICENSE`.

## Acknowledgments

- The underlying theory is due to the authors of “Time–Space Trade-Offs for Sumcheck Protocol.”
- Thanks to the Rust and arkworks communities for the ecosystem.