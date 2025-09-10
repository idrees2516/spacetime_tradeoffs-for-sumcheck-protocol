# Time-Space Trade-Offs for Sumcheck Protocol - Ultra-Comprehensive Requirements Document

## Introduction

This specification provides the most thorough and complete implementation roadmap for the research paper "Time-Space Trade-Offs for Sumcheck" by Baweja et al. (2025). After exhaustive analysis of every theorem, lemma, definition, algorithm, formula, and proof technique in the paper, this document ensures that absolutely nothing is left unimplemented.

**Complete Paper Coverage:**
- **8 Main Theorems** (4.1, 4.3, 5.2, 6.5, 7.2, 7.3, plus informal Theorems 1-4)
- **15 Lemmas** (2.3, 3.3, 4.5, 5.3, 5.4, 6.4, 6.6-6.10, 7.5)
- **7 Definitions** (2.1, 2.2, 3.1, 3.2, 4.4, 5.1, 6.1, 6.3, 7.1)
- **9 Algorithms** (Figures 2, 3, 4, 5, 6, 9, plus ProductSC, MixedSC, LinearTimeMixedSC)
- **All Mathematical Formulas** (Every := definition, summation, product, complexity bound)
- **Complete Proof Techniques** (Compression arguments, rewinding algorithms, circuit analysis)
- **Experimental Results** (Table 1, Figure 7, all benchmarking data)

The implementation will be production-ready with mathematical precision matching the paper exactly.

## Mathematical Foundations and Notation Requirements

### Requirement 0.1: Complete Mathematical Notation System (Section 2.1)

**User Story:** As a cryptographic protocol implementer, I need every mathematical notation from the paper implemented with exact precision so that all algorithms work correctly.

#### Acceptance Criteria

1. WHEN implementing binary representations THEN the system SHALL use ⟨i⟩n to represent n-bit binary representation of i ∈ ℕ in most-significant-bit order
2. WHEN handling multilinear polynomials THEN the system SHALL support p(X) ∈ F≤1[X1,...,Xn] with evaluations p := [p(⟨i⟩)]^(2^n-1)_(i=0) over boolean hypercube {0,1}^n ⊂ F^n
3. WHEN computing multilinear extensions THEN the system SHALL implement v̂(X) ∈ F≤1[X1,...,Xn] such that v̂(i) = v[int(i)] for all i ∈ {0,1}^n
4. WHEN using size notation THEN the system SHALL consistently use N := 2^n throughout all implementations
5. WHEN handling random sampling THEN the system SHALL implement x ←$ S for uniform random selection from finite set S
6. WHEN computing Lagrange basis polynomials THEN the system SHALL implement χy(X) := ∏^n_(i=1)(yi·Xi + (1-yi)·(1-Xi))
7. WHEN evaluating Lagrange basis THEN the system SHALL satisfy χy(z) = 1 if z = y and 0 otherwise for z ∈ {0,1}^n
8. WHEN performing Lagrange interpolation THEN the system SHALL implement p(z) = ∑_(x∈{0,1}^n) χx(z)·p(x) for any z ∈ F^n

### Requirement 0.2: Streaming Oracle Infrastructure (Section 2.1)

**User Story:** As a space-efficient algorithm developer, I need complete streaming oracle implementation so that I can process polynomials with minimal memory.

#### Acceptance Criteria

1. WHEN implementing streaming oracles THEN the system SHALL provide S(v) for vector v ∈ F^N with sequential left-to-right access only
2. WHEN accessing stream elements THEN the system SHALL implement S(v).next() to return current element and increment pointer
3. WHEN resetting streams THEN the system SHALL implement S(v).reset() to return pointer to beginning of stream
4. WHEN providing polynomial access THEN the system SHALL support exactly three access patterns:
   - Oracle access: query p(x) for any x ∈ F^n in constant time with notation ⟦p⟧
   - Random access: query p(x) for any x ∈ {0,1}^n in constant time
   - Streaming access: sequential access via S(p) over hypercube {0,1}^n
5. WHEN implementing access hierarchy THEN streaming ⊆ random ⊆ oracle access SHALL be strictly maintained
6. WHEN handling large polynomials THEN streaming access SHALL be the primary interface for all space-efficient algorithms

## Requirements

### Requirement 1: Core Sumcheck Protocol Infrastructure

**User Story:** As a cryptographic protocol developer, I want a robust foundation for sumcheck protocols so that I can build efficient zero-knowledge proof systems.

#### Acceptance Criteria

1. WHEN implementing the basic sumcheck protocol THEN the system SHALL support multilinear polynomials over arbitrary finite fields
2. WHEN processing polynomial evaluations THEN the system SHALL provide streaming access patterns with O(log N) space overhead
3. WHEN computing Lagrange basis polynomials THEN the system SHALL use the streaming algorithm from Section 3.1 with O(1) amortized time per evaluation
4. WHEN handling field operations THEN the system SHALL support both small characteristic and large characteristic fields
5. WHEN managing polynomial representations THEN the system SHALL efficiently convert between evaluation and coefficient forms
6. WHEN processing verifier challenges THEN the system SHALL maintain cryptographic security with proper randomness handling

### Requirement 2: Space-Efficient Multilinear Sumcheck Prover

**User Story:** As a proof system implementer, I want space-efficient sumcheck provers so that I can handle large computations with limited memory.

#### Acceptance Criteria

1. WHEN implementing Algorithm A.1 (MultilinearSCk) THEN the prover SHALL achieve O(kN) time complexity and O(N^(1/k)) space complexity
2. WHEN k=1 THEN the algorithm SHALL degrade gracefully to O(N) time and O(N) space (linear prover)
3. WHEN k=log N THEN the algorithm SHALL achieve O(N log N) time and O(log N) space
4. WHEN processing input streams THEN the prover SHALL make exactly k passes over the polynomial evaluations
5. WHEN computing partial sums THEN the system SHALL implement the partialSum optimization from Section A.1
6. WHEN updating Lagrange vectors THEN the system SHALL maintain the tree structure efficiently as described in Section A.2
7. WHEN handling stage transitions THEN the prover SHALL correctly manage precomputation phases

### Requirement 3: Space-Efficient Product Sumcheck Prover

**User Story:** As a developer building succinct arguments, I want efficient product sumcheck provers so that I can prove statements about products of multilinear polynomials with optimal resource usage.

#### Acceptance Criteria

1. WHEN implementing Algorithm 4.1 (ProductSCk) THEN the prover SHALL achieve O(N(log log N + k)) time and O(N^(1/k)) space
2. WHEN k=2 THEN the algorithm SHALL use O(√N) space and O(N log log N) time
3. WHEN computing cross products THEN the system SHALL implement the table-based approach from Section 4.2
4. WHEN handling time-constrained phases THEN the prover SHALL make passes at rounds {1, 2, 4, 8, ...}
5. WHEN handling space-constrained phases THEN the prover SHALL make passes every ℓ rounds where ℓ = ⌊n/2k⌋
6. WHEN computing round polynomials THEN the system SHALL correctly evaluate ti(0), ti(1), and ti(z) for degree-2 polynomials
7. WHEN extending to d polynomials THEN the system SHALL support products of d multilinear polynomials as described in Section 4.3
8. WHEN fast matrix multiplication is available THEN the system SHALL optionally use the linear-time variant from Section 4.4

### Requirement 4: Lower Bound Analysis and Verification

**User Story:** As a cryptographic researcher, I want tools to verify and analyze the optimality of sumcheck algorithms so that I can understand fundamental limitations.

#### Acceptance Criteria

1. WHEN implementing Theorem 5.2 THEN the system SHALL verify that T log S = Ω(N log N) for multilinear sumcheck
2. WHEN analyzing non-adaptive provers THEN the system SHALL model algorithms as arithmetic circuits per Definition 3.1
3. WHEN applying the compression lemma THEN the system SHALL implement Corollary 3.4 for finite fields
4. WHEN verifying product sumcheck bounds THEN the system SHALL implement the analysis from Theorem 6.5
5. WHEN handling BPM conjecture THEN the system SHALL provide conditional lower bound verification
6. WHEN analyzing space-bounded provers THEN the system SHALL implement the rewinding algorithm from Section 6.2
7. WHEN computing complexity measures THEN the system SHALL track both time and space usage accurately

### Requirement 5: Mixed Polynomial Sumcheck PIOP

**User Story:** As a protocol designer working with FFT-friendly fields, I want advanced sumcheck protocols so that I can achieve better round complexity and efficiency.

#### Acceptance Criteria

1. WHEN implementing Theorem 7.2 THEN the system SHALL provide O(N(log* N + k)) time and O(N^(1/k)) space PIOP
2. WHEN constructing mixed polynomials THEN the system SHALL implement Equation (12) transformation correctly
3. WHEN handling subgroup structures THEN the system SHALL support power towers T(i) and appropriate subgroup chains
4. WHEN computing univariate Lagrange polynomials THEN the system SHALL implement efficient evaluation over subgroups
5. WHEN implementing the linear-time variant THEN the system SHALL achieve O(N) time with O(log* N) rounds per Theorem 7.3
6. WHEN handling folding operations THEN the system SHALL implement the folded polynomial computations from Section 7.5
7. WHEN providing soundness guarantees THEN the system SHALL implement round-by-round soundness per Lemma 7.5

### Requirement 1: Streaming Oracle Infrastructure (Section 2.1)

**User Story:** As a space-efficient algorithm developer, I need streaming access patterns so that I can process large polynomials with minimal memory overhead.

#### Acceptance Criteria

1. WHEN implementing streaming oracles THEN the system SHALL provide S(v) for vector v ∈ F^N with sequential left-to-right access
2. WHEN accessing stream elements THEN the system SHALL implement S(v).next() to return current element and increment pointer
3. WHEN resetting streams THEN the system SHALL implement S(v).reset() to return pointer to beginning
4. WHEN providing polynomial access THEN the system SHALL support three access patterns:
   - Oracle access: query p(x) for any x ∈ F^n in constant time with notation ⟦p⟧
   - Random access: query p(x) for any x ∈ {0,1}^n in constant time  
   - Streaming access: sequential access via S(p) over hypercube {0,1}^n
5. WHEN implementing access hierarchy THEN streaming ⊆ random ⊆ oracle access SHALL be maintained
6. WHEN handling large polynomials THEN streaming access SHALL be the primary interface for space efficiency

### Requirement 2: Classical Sumcheck Protocol Foundation (Definition 2.1, 2.2, Lemma 2.3)

**User Story:** As a proof system developer, I need the complete classical sumcheck protocol implementation so that I can build advanced variants.

#### Acceptance Criteria

1. WHEN defining sumcheck languages THEN the system SHALL implement SC(F,n,d) for d-product-sumcheck language
2. WHEN handling language membership THEN tuples (p1(X),...,pd(X),σ) SHALL satisfy σ = ∑_(x∈{0,1}^n) ∏^d_(j=1) pj(x)
3. WHEN implementing the protocol THEN the system SHALL provide n-round interactive protocol between prover P and verifier V
4. WHEN P has access THEN P SHALL have random/streaming access to d polynomials
5. WHEN V has access THEN V SHALL have oracle access to d polynomials  
6. WHEN executing rounds THEN in round i ∈ [n]:
   - P sends univariate polynomial ti(X) of degree d
   - V sends random challenge ri ←$ F
   - V checks ti(0) + ti(1) = σi where σ1 = σ and σi = ti-1(ri-1)
7. WHEN P is honest THEN ti(X) := ∑_(b∈{0,1}^(n-i)) ∏^d_(j=1) pj(r1,...,ri-1,X,b)
8. WHEN protocol completes THEN V accepts iff all checks pass and tn(rn) = ∏^d_(j=1) pj(r)
9. WHEN providing completeness THEN if instance ∈ SC(F,n,d) then V accepts with probability 1
10. WHEN providing soundness THEN if instance ∉ SC(F,n,d) then V accepts with probability ≤ n·d/|F|

### Requirement 3: Lagrange Basis Streaming Computation (Section 3.1)

**User Story:** As an algorithm implementer, I need efficient streaming computation of Lagrange basis polynomials so that I can achieve O(1) amortized time per evaluation.

#### Acceptance Criteria

1. WHEN computing Lagrange basis THEN the system SHALL implement streaming algorithm for {χ⟨0⟩(r), χ⟨1⟩(r),...,χ⟨2^n-1⟩(r)}
2. WHEN starting computation THEN χ⟨0⟩(r) = ∏^n_(i=1)(1-ri) SHALL be computed first
3. WHEN computing subsequent values THEN for v ∈ [2^n-1]:
   χ⟨v⟩(r) = χ⟨v-1⟩(r) · (rj/(1-rj)) · ∏^(j-1)_(i=1)((1-ri)/ri)
   where j is index of least significant bit of ⟨v⟩ equal to 0
4. WHEN analyzing complexity THEN algorithm SHALL use only O(n) space
5. WHEN counting operations THEN total multiplications SHALL be ∑^n_(i=1) 2^i = O(2^n)
6. WHEN computing amortized cost THEN each Lagrange evaluation SHALL cost O(1) amortized time
7. WHEN implementing gray code ordering THEN system SHALL support Rothblum's O(n) space streaming variant

### Requirement 4: Arithmetic Circuit Model (Section 3.2, Definition 3.1)

**User Story:** As a complexity theorist, I need precise computational models so that I can analyze and prove lower bounds.

#### Acceptance Criteria

1. WHEN modeling computation THEN the system SHALL use arithmetic model over finite field F
2. WHEN counting operations THEN addition and multiplication SHALL take constant time
3. WHEN measuring space THEN one field element SHALL occupy one unit of space
4. WHEN implementing circuits THEN system SHALL support Definition 3.1:
   - Directed acyclic graph G with labeled vertices
   - Constant gates (in-degree 0, labeled with F elements)
   - Input gates (in-degree 0)
   - Addition gates (in-degree 2, output sum of inputs)
   - Multiplication gates (in-degree 2, output product of inputs)
   - Output gates (subset of vertices)
5. WHEN computing functions THEN circuit C SHALL compute f1,...,fk: F^n → F
6. WHEN modeling provers THEN classical prover SHALL be n arithmetic circuits C1,...,Cn
7. WHEN handling non-adaptivity THEN ComputeIndices SHALL be independent of input values and challenges
8. WHEN measuring complexity THEN:
   - Time complexity ≥ total wires from input gates across all circuits
   - Space complexity ≥ max_i |Oi| where Oi is i-th round output

### Requirement 5: Compression Lemma Infrastructure (Section 3.3, Lemma 3.3, Corollary 3.4)

**User Story:** As a lower bound researcher, I need compression lemma tools so that I can prove information-theoretic lower bounds.

#### Acceptance Criteria

1. WHEN implementing Lemma 3.3 THEN for encoding Enc: {0,1}^N × {0,1}^r → {0,1}^M and decoding Dec: {0,1}^M × {0,1}^r → {0,1}^N:
   If Pr[Dec(Enc(v,r),r) = v] ≥ δ for all v, then M ≥ N - log(1/δ)
2. WHEN extending to finite fields THEN Corollary 3.4 SHALL provide:
   For Enc: F^N × {0,1}^r → F^M and Dec: F^M × {0,1}^r → F^N:
   If Pr[Dec(Enc(v,r),r) = v] ≥ δ for all v, then M ≥ N - log_|F|(1/δ)
3. WHEN applying to provers THEN compression SHALL model round i as encoder and round j > i as decoder
4. WHEN proving bounds THEN system SHALL use t = ⌈log|F|⌉ and M ≥ N - (log(1/δ))/t ≥ N - (log(1/δ))/(log(2|F|))

### Requirement 6: Space-Efficient Multilinear Sumcheck (Section 2.2, Appendix A, Theorem A.1)

**User Story:** As a space-conscious developer, I need optimal multilinear sumcheck algorithms so that I can handle large polynomials with configurable memory usage.

#### Acceptance Criteria

1. WHEN implementing MultilinearSC_k THEN the system SHALL achieve O(kN) time and O(N^(1/k)) space for any k ≥ 1
2. WHEN k=1 THEN algorithm SHALL degrade to O(N) time and O(N) space (linear prover)
3. WHEN k=log N THEN algorithm SHALL achieve O(N log N) time and O(log N) space
4. WHEN partitioning rounds THEN system SHALL divide n rounds into k stages of length ℓ := n/k
5. WHEN implementing precomputation (Section A.1) THEN:
   - Compute array PS^(s) of size 2^ℓ = N^(1/k) at stage s start
   - If k=1: AUX^(s)[b] := f(b)
   - If k>1: AUX^(s)[b2] := ∑_(b1∈{0,1}^((s-1)ℓ)) χ_b1(r1) ∑_(b3∈{0,1}^((k-s)ℓ)) f(b1,b2,b3)
6. WHEN computing AUX^(s) THEN system SHALL use Aux_f(r1) algorithm:
   - Initialize AUX^(s)[b2] := 0 for all b2 ∈ {0,1}^ℓ
   - Use LagInit((s-1)ℓ, r1) and LagNext streaming computation
   - Update AUX^(s)[b2] += LagPoly · ∑_(b3∈{0,1}^((k-s)ℓ)) f(b1,b2,b3)
7. WHEN computing partial sums THEN PS^(s) := partialSum(AUX^(s)) with PS^(s)[i] = ∑^(i)_(j=0) AUX^(s)[j]
8. WHEN implementing round computation (Section A.2) THEN:
   - For round j in stage s: j' := j - (s-1)ℓ
   - Parse b2 = (b2^(s), b2^(e)) with b2^(s) ∈ {0,1}^(j'-1), b2^(e) ∈ {0,1}^(ℓ-j')
   - Compute pj(X) = ∑_(b2^(s)∈{0,1}^(j'-1)) χ_b2^(s)(r2^(s), X) · [PS^(s)[b2^(s),1] - PS^(s)[b2^(s),0]]
9. WHEN updating Lagrange vectors THEN maintain tree structure:
   LagVector^(j'+1)[b,0] := LagVector^(j')[b] · (1-rj)
   LagVector^(j'+1)[b,1] := LagVector^(j')[b] · rj
10. WHEN analyzing efficiency THEN:
    - Time: k·O(N) for precomputation + k·O(N^(1/k)) for rounds = k·O(N)
    - Space: O(2^ℓ) = O(N^(1/k))
    - Passes: exactly k passes over input stream

### Requirement 7: Space-Efficient Product Sumcheck (Section 4, Theorem 4.1, Figure 2)

**User Story:** As a succinct argument developer, I need optimal product sumcheck algorithms so that I can prove statements about polynomial products with minimal resources.

#### Acceptance Criteria

1. WHEN implementing ProductSC_k THEN system SHALL achieve O(N(log log N + k)) time and O(N^(1/k)) space
2. WHEN k=2 THEN algorithm SHALL use O(√N) space and O(N log log N) time  
3. WHEN defining phases THEN set ℓ := ⌊n/2k⌋ and split into:
   - Time-constrained phase: rounds 1 ≤ j ≤ ℓ-1
   - Space-constrained phase: rounds ℓ ≤ j ≤ n
4. WHEN implementing time-constrained phase THEN:
   - Make passes at rounds j ∈ {1, 2, 4, 8, ..., 2^s} where s = ⌊log2(ℓ-1)⌋
   - Set w(j') := j' (number of rounds handled by state Mj')
   - Ensure w(j') ≤ j' for linear time computation
5. WHEN implementing space-constrained phase THEN:
   - Make passes at rounds j' ∈ {ℓ, 2ℓ, ..., ⌊n/ℓ⌋·ℓ}
   - Set w(j') := ℓ (constant number of rounds per state)
   - Ensure w(j') ≤ n/2k for O(N^(1/k)) space
6. WHEN computing state tables THEN for round j' with w(j') rounds:
   Mj'[β1, β2] := ∑_(b∈{0,1}^(n-j'-w(j')+1)) p(r:j', β1, b) · q(r:j', β2, b)
   where β1, β2 ∈ {0,1}^(w(j'))
7. WHEN computing round polynomials THEN for round j ∈ [j', j'+w(j')-1]:
   - Parse r:j = (r:j', r') where r' ∈ F^(j-j')
   - Compute fj(v) = ∑_(b1,b2∈{0,1}^(j-j')) χ_b1(r')χ_b2(r') · g(b1,b2,v)
   - Where g(b1,b2,v) can be computed from Mj' in constant time
8. WHEN handling cross products THEN:
   - For v ∈ {0,1}: g(b1,b2,v) = Mj'[(b1,v), (b2,v)]
   - For v = z: g(b1,b2,z) = (1-z)²·Mj'[(b1,0),(b2,0)] + z(1-z)·Mj'[(b1,0),(b2,1)] + z(1-z)·Mj'[(b1,1),(b2,0)] + z²·Mj'[(b1,1),(b2,1)]
9. WHEN computing table Mj' THEN:
   - Time: O(2^(n-j') · (2^j' + 2^(w(j')))) = O(N) when w(j') ≤ j'
   - Space: O(2^(2w(j'))) = O(N^(1/k)) when w(j') ≤ n/2k
10. WHEN extending to d polynomials THEN:
    - Set ℓ := ⌊n/dk⌋
    - Space-constrained phase starts at round (d-1)·ℓ
    - Use η := d^(d/(d-1)) for time-constrained phase passes
    - Total time: O(N·d·(log log N/(k log(d/(d-1))) + dk))

### Requirement 8: Fast Matrix Multiplication Optimization (Section 4.4, Theorem 4.3)

**User Story:** As a performance optimizer, I need fast matrix multiplication variants so that I can achieve linear time when such algorithms are available.

#### Acceptance Criteria

1. WHEN fast matrix multiplication exists THEN system SHALL provide O(m²) algorithm for m×m matrices
2. WHEN implementing Theorem 4.3 THEN achieve O(k·N) time and O(N^(1/k)) space
3. WHEN solving BPM(n,ℓ) THEN use Definition 4.4 adjacent evaluations:
   adj(x) := {b ∈ {0,1}^n : ∀i ∈ [n] : |xi - bi| ≤ 1/2}
4. WHEN computing adjacent evaluations THEN:
   χb(x) = 0 if b ∉ adj(x), χb(x) = 1/2^w if b ∈ adj(x) where w = number of 1/2s in x
5. WHEN implementing Lemma 4.5 THEN:
   - Arrange evaluations in matrices P (N×S) and Q (S×N)
   - Compute T = PQ = ∑^(S/N)_(i=1) PiQi in O(N^(1+ω)·S) time
   - Extract f(x) = 1/2^(2w) ∑_(b,b'∈adj(x)) T[int(b)][int(b')]
6. WHEN removing time-constrained phase THEN:
   - Set t = O(n/k) to match space constraints
   - Make only O(k) passes over input polynomials
   - Achieve O(kN) total time complexity

### Requirement 9: Multilinear Sumcheck Lower Bounds (Section 5, Theorem 5.2)

**User Story:** As a complexity researcher, I need lower bound verification so that I can confirm optimality of algorithms.

#### Acceptance Criteria

1. WHEN proving Theorem 5.2 THEN for prover P ∈ I(F,n,s) with T total reads and S = 2^s space:
   T ≥ N + (N/2)·⌊n/s⌋ - 1, implying T log S = Ω(N log N)
2. WHEN modeling space-bounded provers THEN use Definition 5.1:
   - Prover P has space bound S = 2^s
   - Rounds I := {1, 1+s, 1+2s, ..., 1+(⌊n/s⌋-1)s}
   - Each round i ∈ I: ComputeIndices, ComputeResponse, ComputeState
3. WHEN proving Lemma 5.3 THEN |reads1(P)| ≥ N:
   - If P doesn't read p(⟨0⟩), construct q with p(⟨0⟩) ≠ q(⟨0⟩) but p(⟨j⟩) = q(⟨j⟩) for j ∈ {1,...,N-1}
   - P returns same a1 for both inputs, contradicting completeness
4. WHEN proving Lemma 5.4 THEN |reads_(ts+1)(P)| ≥ N/2 for t ∈ {1,...,⌊n/s⌋-1}:
   - Use compression argument with rewinding algorithm
   - Show ≥ S+1 partially unread sub-cubes exist
   - Apply Corollary 3.4 to reach contradiction
5. WHEN implementing rewinding algorithm THEN:
   - Input: state_(ts+1), reads_(ts+1)
   - Compute St-1(b,v) for all b ∈ {0,1}^(s+1), v ∈ {0,1}
   - Output unread sums US_(t-1)(β) for partially unread sub-cubes
6. WHEN applying compression THEN:
   - Alice sends state_(ts+1) of size S to Bob
   - Bob recovers u ∈ F^(S') where S' > S
   - Contradicts Corollary 3.4 with communication |state_(ts+1)| ≤ S

### Requirement 10: Product Sumcheck Lower Bounds (Section 6, Theorem 6.5)

**User Story:** As an algorithm analyst, I need product sumcheck lower bounds so that I can understand fundamental limitations.

#### Acceptance Criteria

1. WHEN implementing BPM conjecture THEN Definition 2.6:
   Algorithm A solves BPM(n,ℓ) if for all p1,...,pℓ, q1,...,qℓ ∈ F≤1[X1,...,Xn]:
   A outputs f(X) := ∑^ℓ_(i=1) pi(X)·qi(X) with random access to input evaluations
2. WHEN stating Conjecture 2.7 THEN:
   ∃ constant ω > 0 such that any BPM(n,ℓ) algorithm requires Ω(2^((ω+1)n)·ℓ) field operations
3. WHEN implementing BHPM THEN Definition 6.1:
   Algorithm A solves BHPM(n,ℓ) with sets B1,...,Bℓ ⊆ {0,1}^n where |Bi| = 2^(n-1)
   A outputs f(X) := ∑^ℓ_(i=1) p'i(X)·q'i(X) where p'i(x) = pi(x) if x ∈ Bi, 0 otherwise
4. WHEN stating Conjecture 6.2 THEN:
   ∃ constant ω > 0 such that any BHPM(n,ℓ) algorithm requires Ω(2^((ω+1)n)·ℓ) field operations
5. WHEN proving Theorem 6.5 THEN for extension-agnostic prover P with O(N^(1/2-ε)) space:
   If Conjecture 6.2 holds OR (Conjecture 2.7 holds AND P reads O(N^(1-ε)) values in low-work rounds)
   Then P requires Ω(N(log log N + log ε)/log(1+1/ω)) field operations
6. WHEN implementing Lemma 6.4 THEN for extension-agnostic prover:
   - Circuit Ci computes ti(X,Y) over all fields of characteristic χ
   - Transform to Ci* where every gate outputs bilinear polynomial in X,Y
   - Maintain O(Ti) time and O(Si) space complexity
7. WHEN proving main technical lemma THEN Lemma 6.6:
   - Consider rounds mA, mB with mB = ⌈2(ω+1)mA/ω + 1⌉
   - If Bob uses ≤ N/4 field operations, Alice needs Ω(N log^(ω/2) N) operations
   - Use reduction to BPM/BHPM instances

### Requirement 11: Mixed Polynomial Sumcheck PIOP (Section 7, Theorems 7.2, 7.3)

**User Story:** As a PIOP designer, I need advanced sumcheck protocols for FFT-friendly fields so that I can achieve better round complexity.

#### Acceptance Criteria

1. WHEN implementing power towers THEN T(i) := 2 if i=1, T(i) := 2^T(i-1) if i>1
2. WHEN constructing subgroups THEN for s = log* ℓ:
   - |Gi| = T(i) for i ∈ [s-1]
   - |Gs| = 2^ℓ / ∏^(s-1)_(i=1) |Gi|
   - |Gs+i| = 2^ℓ for i ∈ [k-1]
3. WHEN defining mixed polynomials THEN Equation (12):
   ∀x ∈ G: p̃(x) = ∑_(g∈G) [∏^(s+k-1)_(j=1) Lj,gj(xj)] · p(φ1(g1),...,φs+k-1(gs+k-1))
4. WHEN implementing univariate Lagrange THEN:
   Lj,g(X) = ∏_(e∈Gj\{g}) (X-e)/(g-e) = g·(X^|Gj| - 1)/(|Gj|·(X-g))
5. WHEN computing Lagrange evaluations THEN for fixed r ∉ Gj:
   - Compute r^|Gj| - 1 in O(log|Gj|) operations
   - Compute [Lj,g(r)]_(g∈Gj) in total O(|Gj|) operations using streaming algorithm
6. WHEN implementing MixedSC protocol THEN Figure 4:
   - Round j: P sends ⟦tj⟧ where tj(X) = ∑_(gj+1∈Gj+1,...,gs+k-1∈Gs+k-1) p̃(r1,...,rj-1,X,gj+1,...,gs+k-1)·q̃(r1,...,rj-1,X,gj+1,...,gs+k-1)
   - V checks ∑_(g∈Gj) tj(g) = σj via univariate sumcheck
   - Degree of tj is 2|Gj| - 2
7. WHEN implementing efficient prover THEN Figure 5:
   - Compute LagProdj-1[g] ← ∏^(j-1)_(i=1) Li,gi(ri) for g ∈ Gj-1
   - Use FFT for polynomial multiplication: ProductPoly(X) := p̃(rj-1,X,g)·q̃(rj-1,X,g)
   - Time: O(N(log* N + k)), Space: O(N^(1/k))
8. WHEN implementing linear-time variant THEN Figure 6:
   - Compute folded polynomials p̃j, q̃j after each round
   - p̃j(g) = ∑_(gj∈Gj) p̃j-1(gj,g)·Lj,gj(rj)
   - Achieve O(N) time with O(log* N) rounds
9. WHEN proving soundness THEN Lemma 7.5:
   - Round-by-round soundness errors (2|Gj|-1)/|F| for each round j
   - State function tracks polynomial consistency and univariate sumcheck validity

### Requirement 12: Polynomial Commitment for Mixed Polynomials (Appendix B)

**User Story:** As a succinct argument builder, I need polynomial commitments for mixed polynomials so that I can construct complete argument systems.

#### Acceptance Criteria

1. WHEN extending KZG THEN for mixed polynomial f0: F^t → F:
   - Setup: Sample s = (s1,...,st) ←$ F^t
   - SRS: {H1 · ∏^t_(j=i) Lj,gj(sj)}_(g∈G,i∈[t]) ∪ {H2 · sj}_(j∈[t])
2. WHEN computing commitments THEN:
   cm(f0) = H1 · f0(s) = ∑_(g∈G) (H1 · ∏^t_(j=1) Lj,gj(sj)) · f0(g)
3. WHEN proving evaluations THEN for f0(z) = y:
   - Compute polynomials fj, hj satisfying Equation (17):
     hj(Xj,...,Xt) = (Xj - zj)·fj(Xj,...,Xt) + hj+1(Xj+1,...,Xt)
   - Send proof Π = [H1 · fj(sj,...,st)]_(j∈[t]) ∥ [H1 · hj(sj,...,st)]_(j∈{2,...,t})
4. WHEN verifying proofs THEN check:
   e(cm(f0) - H1·y, H2) = e(Π1, H2·(s1-z1))
   ∀j ∈ {2,...,t}: e(Πj+t-1 - Πj+t, H2) = e(Πj, H2·(sj-zj))
5. WHEN optimizing efficiency THEN:
   - Streaming computation with O(log N) working space
   - Total time O(N) for all fj, hj pairs
   - Each pair requires O(|Gj|···|Gt|) time

### Requirement 13: Implementation and Benchmarking (Section 8)

**User Story:** As a performance engineer, I need comprehensive benchmarking so that I can validate theoretical results and optimize implementations.

#### Acceptance Criteria

1. WHEN reproducing results THEN system SHALL match Table 1 performance data:
   - ProductSC2 vs LinearTimeSC vs LogSpaceSC comparison
   - Memory consumption ratios (up to 120× reduction)
   - Runtime overhead (less than 2× increase)
2. WHEN measuring performance THEN track:
   - Wall-clock time and CPU time
   - Maximum resident set size (peak memory)
   - Field operations count
   - Number of stream passes
3. WHEN scaling experiments THEN support:
   - Variable count n ∈ {16, 17, ..., 30}
   - Instance sizes N = 2^n up to 2^30
   - Different field sizes (128-bit, 256-bit)
   - Various k parameters for space-time tradeoffs
4. WHEN implementing optimizations THEN include:
   - Switch to LinearTimeSC after n - n/k rounds
   - Use LogSpaceSC for first 2 rounds
   - Arkworks ecosystem integration (ark-ff for field arithmetic)
5. WHEN generating reports THEN provide:
   - Performance curves matching Figure 7
   - Memory consumption analysis
   - Comparative analysis across algorithms
   - Reproducible benchmark suites

### Requirement 14: Security and Correctness

**User Story:** As a security engineer, I need provably secure implementations so that the sumcheck protocols maintain their cryptographic properties.

#### Acceptance Criteria

1. WHEN implementing field operations THEN use constant-time arithmetic where required
2. WHEN handling challenges THEN use cryptographically secure randomness (ChaCha20Rng or equivalent)
3. WHEN managing memory THEN implement secure clearing of sensitive data
4. WHEN providing APIs THEN use Rust's type system to prevent misuse
5. WHEN handling errors THEN fail securely without information leakage
6. WHEN implementing protocols THEN maintain completeness and soundness properties
7. WHEN processing inputs THEN validate all parameters and handle edge cases safely

### Requirement 15: Production Readiness and Architecture

**User Story:** As a library maintainer, I need production-ready code so that the implementation can be deployed in real systems.

#### Acceptance Criteria

1. WHEN designing architecture THEN provide:
   - Modular design with clear separation of concerns
   - Generic programming over field types using traits
   - Runtime configuration for k parameters and algorithm variants
   - Both high-level and low-level APIs
2. WHEN implementing traits THEN support:
   - Field: PrimeField + SquareRootField for finite field operations
   - Polynomial: generic over coefficient types
   - Stream: Iterator-based streaming interfaces
   - Prover/Verifier: protocol-agnostic interfaces
3. WHEN handling dependencies THEN use:
   - ark-ff, ark-poly for finite field and polynomial arithmetic
   - ark-serialize for serialization
   - rayon for parallelization where beneficial
   - criterion for benchmarking
4. WHEN providing documentation THEN include:
   - Complete API documentation with examples
   - Mathematical background referencing paper sections
   - Performance characteristics and complexity analysis
   - Migration guides and compatibility notes
5. WHEN ensuring quality THEN implement:
   - >95% test coverage with unit and integration tests
   - Property-based testing for mathematical properties
   - Continuous integration with multiple Rust versions
   - Fuzzing for input validation and edge cases

### Requirement 16: Complete Algorithm Implementation Coverage

**User Story:** As a comprehensive implementer, I need every algorithm from the paper implemented so that no theoretical result is left unimplemented.

#### Acceptance Criteria

1. WHEN implementing all algorithms THEN system SHALL include:
   - MultilinearSCk (Appendix A, Figure 9)
   - ProductSCk (Section 4.2, Figure 2)  
   - MixedSCk (Section 7.3, Figure 5)
   - LinearTimeMixedSC (Section 7.5, Figure 6)
   - Auxf(r1) for precomputation (Appendix A.1)
   - LagInit, LagNext for streaming Lagrange computation
   - Rewinding algorithm R (Section 5.2, Figure 3)
   - All lower bound verification algorithms
2. WHEN implementing mathematical functions THEN include:
   - partialSum for prefix sum computation
   - χx(r) Lagrange basis polynomial evaluation
   - Vanishing polynomials Vj(X) = X^|Gj| - 1
   - Power tower computation T(i)
   - Adjacent evaluation computation adj(x)
3. WHEN implementing data structures THEN provide:
   - Streaming oracles S(v) with next() and reset()
   - Polynomial commitment schemes for mixed polynomials
   - State management for multi-round protocols
   - Cross-product tables Mj' for product sumcheck
   - Lagrange vector trees for efficient updates
4. WHEN implementing complexity analysis THEN track:
   - Field operation counts for each algorithm
   - Memory allocation patterns and peak usage
   - Stream pass counts and access patterns
   - Round complexity for interactive protocols

This comprehensive requirements document ensures that every aspect of the "Time-Space Trade-Offs for Sumcheck" paper is thoroughly specified for implementation, with no simplifications or omissions. Each requirement maps directly to specific sections, theorems, algorithms, and formulas from the paper, providing a complete roadmap for production-ready implementation in Rust.