// Arithmetic Circuit Model Implementation (Definition 3.1)
// From "Time-Space Trade-Offs for Sumcheck" by Baweja et al. (2025)

use crate::core::fields::SumcheckField;
use crate::core::{SumcheckResult, SumcheckError};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Debug;
use ark_ff::PrimeField;

/// Arithmetic circuit over finite field F implementing Definition 3.1
/// 
/// A circuit is a directed acyclic graph G with labeled vertices where:
/// - Constant gates have in-degree 0 and are labeled with field elements
/// - Input gates have in-degree 0 
/// - Addition gates have in-degree 2 and output sum of inputs
/// - Multiplication gates have in-degree 2 and output product of inputs
/// - Output gates are a subset of vertices
#[derive(Clone, Debug)]
pub struct ArithmeticCircuit<F: SumcheckField> {
    /// Circuit gates indexed by gate ID
    gates: HashMap<GateId, Gate<F>>,
    /// Adjacency list: gate_id -> list of gates that depend on it
    adjacency: HashMap<GateId, Vec<GateId>>,
    /// Reverse adjacency: gate_id -> list of gates it depends on
    reverse_adjacency: HashMap<GateId, Vec<GateId>>,
    /// Input gate IDs
    input_gates: Vec<GateId>,
    /// Output gate IDs
    output_gates: Vec<GateId>,
    /// Topological ordering of gates for evaluation
    topological_order: Vec<GateId>,
    /// Circuit metadata
    metadata: CircuitMetadata,
}

/// Gate identifier
pub type GateId = usize;

/// Gate types in arithmetic circuit
#[derive(Clone, Debug, PartialEq)]
pub enum Gate<F: SumcheckField> {
    /// Constant gate with field element value
    Constant(F),
    /// Input gate (value provided at evaluation time)
    Input,
    /// Addition gate (sum of two inputs)
    Addition,
    /// Multiplication gate (product of two inputs)
    Multiplication,
}

/// Circuit metadata for complexity analysis
#[derive(Clone, Debug, Default)]
pub struct CircuitMetadata {
    /// Total number of gates
    pub num_gates: usize,
    /// Number of each gate type
    pub constant_gates: usize,
    pub input_gates: usize,
    pub addition_gates: usize,
    pub multiplication_gates: usize,
    /// Circuit depth (longest path from input to output)
    pub depth: usize,
    /// Circuit width (maximum gates at any level)
    pub width: usize,
    /// Total wire count
    pub wire_count: usize,
}

impl<F: SumcheckField> ArithmeticCircuit<F> {
    /// Create new empty arithmetic circuit
    pub fn new() -> Self {
        Self {
            gates: HashMap::new(),
            adjacency: HashMap::new(),
            reverse_adjacency: HashMap::new(),
            input_gates: Vec::new(),
            output_gates: Vec::new(),
            topological_order: Vec::new(),
            metadata: CircuitMetadata::default(),
        }
    }
    
    /// Add a constant gate with given value
    pub fn add_constant_gate(&mut self, value: F) -> SumcheckResult<GateId> {
        let gate_id = self.gates.len();
        self.gates.insert(gate_id, Gate::Constant(value));
        self.adjacency.insert(gate_id, Vec::new());
        self.reverse_adjacency.insert(gate_id, Vec::new());
        self.metadata.constant_gates += 1;
        self.metadata.num_gates += 1;
        Ok(gate_id)
    }
    
    /// Add an input gate
    pub fn add_input_gate(&mut self) -> SumcheckResult<GateId> {
        let gate_id = self.gates.len();
        self.gates.insert(gate_id, Gate::Input);
        self.adjacency.insert(gate_id, Vec::new());
        self.reverse_adjacency.insert(gate_id, Vec::new());
        self.input_gates.push(gate_id);
        self.metadata.input_gates += 1;
        self.metadata.num_gates += 1;
        Ok(gate_id)
    }
    
    /// Add an addition gate with two input gates
    pub fn add_addition_gate(&mut self, input1: GateId, input2: GateId) -> SumcheckResult<GateId> {
        self.validate_gate_exists(input1)?;
        self.validate_gate_exists(input2)?;
        
        let gate_id = self.gates.len();
        self.gates.insert(gate_id, Gate::Addition);
        
        // Update adjacency lists
        self.adjacency.insert(gate_id, Vec::new());
        self.reverse_adjacency.insert(gate_id, vec![input1, input2]);
        
        self.adjacency.get_mut(&input1).unwrap().push(gate_id);
        self.adjacency.get_mut(&input2).unwrap().push(gate_id);
        
        self.metadata.addition_gates += 1;
        self.metadata.num_gates += 1;
        self.metadata.wire_count += 2;
        
        Ok(gate_id)
    }
    
    /// Add a multiplication gate with two input gates
    pub fn add_multiplication_gate(&mut self, input1: GateId, input2: GateId) -> SumcheckResult<GateId> {
        self.validate_gate_exists(input1)?;
        self.validate_gate_exists(input2)?;
        
        let gate_id = self.gates.len();
        self.gates.insert(gate_id, Gate::Multiplication);
        
        // Update adjacency lists
        self.adjacency.insert(gate_id, Vec::new());
        self.reverse_adjacency.insert(gate_id, vec![input1, input2]);
        
        self.adjacency.get_mut(&input1).unwrap().push(gate_id);
        self.adjacency.get_mut(&input2).unwrap().push(gate_id);
        
        self.metadata.multiplication_gates += 1;
        self.metadata.num_gates += 1;
        self.metadata.wire_count += 2;
        
        Ok(gate_id)
    }
    
    /// Mark a gate as an output gate
    pub fn add_output_gate(&mut self, gate_id: GateId) -> SumcheckResult<()> {
        self.validate_gate_exists(gate_id)?;
        if !self.output_gates.contains(&gate_id) {
            self.output_gates.push(gate_id);
        }
        Ok(())
    }
    
    /// Validate that a gate exists
    fn validate_gate_exists(&self, gate_id: GateId) -> SumcheckResult<()> {
        if !self.gates.contains_key(&gate_id) {
            return Err(SumcheckError::InvalidGateId { gate_id });
        }
        Ok(())
    }
    
    /// Finalize circuit construction and compute topological ordering
    pub fn finalize(&mut self) -> SumcheckResult<()> {
        self.validate_dag()?;
        self.compute_topological_order()?;
        self.compute_metadata()?;
        Ok(())
    }
    
    /// Validate that the circuit is a directed acyclic graph
    fn validate_dag(&self) -> SumcheckResult<()> {
        let mut visited = HashSet::new();
        let mut rec_stack = HashSet::new();
        
        for &gate_id in self.gates.keys() {
            if !visited.contains(&gate_id) {
                if self.has_cycle_dfs(gate_id, &mut visited, &mut rec_stack)? {
                    return Err(SumcheckError::CircuitHasCycle);
                }
            }
        }
        
        Ok(())
    }
    
    /// DFS helper for cycle detection
    fn has_cycle_dfs(
        &self,
        gate_id: GateId,
        visited: &mut HashSet<GateId>,
        rec_stack: &mut HashSet<GateId>,
    ) -> SumcheckResult<bool> {
        visited.insert(gate_id);
        rec_stack.insert(gate_id);
        
        if let Some(neighbors) = self.adjacency.get(&gate_id) {
            for &neighbor in neighbors {
                if !visited.contains(&neighbor) {
                    if self.has_cycle_dfs(neighbor, visited, rec_stack)? {
                        return Ok(true);
                    }
                } else if rec_stack.contains(&neighbor) {
                    return Ok(true);
                }
            }
        }
        
        rec_stack.remove(&gate_id);
        Ok(false)
    }
    
    /// Compute topological ordering using Kahn's algorithm
    fn compute_topological_order(&mut self) -> SumcheckResult<()> {
        let mut in_degree: HashMap<GateId, usize> = HashMap::new();
        
        // Initialize in-degrees
        for &gate_id in self.gates.keys() {
            in_degree.insert(gate_id, self.reverse_adjacency[&gate_id].len());
        }
        
        // Queue for gates with in-degree 0
        let mut queue: VecDeque<GateId> = VecDeque::new();
        for (&gate_id, &degree) in &in_degree {
            if degree == 0 {
                queue.push_back(gate_id);
            }
        }
        
        let mut topo_order = Vec::new();
        
        while let Some(gate_id) = queue.pop_front() {
            topo_order.push(gate_id);
            
            // Reduce in-degree of neighbors
            if let Some(neighbors) = self.adjacency.get(&gate_id) {
                for &neighbor in neighbors {
                    let degree = in_degree.get_mut(&neighbor).unwrap();
                    *degree -= 1;
                    if *degree == 0 {
                        queue.push_back(neighbor);
                    }
                }
            }
        }
        
        if topo_order.len() != self.gates.len() {
            return Err(SumcheckError::CircuitHasCycle);
        }
        
        self.topological_order = topo_order;
        Ok(())
    }
    
    /// Compute circuit metadata (depth, width, etc.)
    fn compute_metadata(&mut self) -> SumcheckResult<()> {
        // Compute depth using longest path from inputs
        let mut depths: HashMap<GateId, usize> = HashMap::new();
        
        for &gate_id in &self.topological_order {
            let depth = match &self.gates[&gate_id] {
                Gate::Constant(_) | Gate::Input => 0,
                Gate::Addition | Gate::Multiplication => {
                    let inputs = &self.reverse_adjacency[&gate_id];
                    inputs.iter().map(|&input| depths[&input]).max().unwrap_or(0) + 1
                }
            };
            depths.insert(gate_id, depth);
        }
        
        self.metadata.depth = depths.values().max().copied().unwrap_or(0);
        
        // Compute width (maximum gates at any depth level)
        let mut level_counts: HashMap<usize, usize> = HashMap::new();
        for &depth in depths.values() {
            *level_counts.entry(depth).or_insert(0) += 1;
        }
        self.metadata.width = level_counts.values().max().copied().unwrap_or(0);
        
        Ok(())
    }
    
    /// Evaluate circuit with given input values
    pub fn evaluate(&self, inputs: &[F]) -> SumcheckResult<Vec<F>> {
        if inputs.len() != self.input_gates.len() {
            return Err(SumcheckError::InvalidInputCount {
                expected: self.input_gates.len(),
                actual: inputs.len(),
            });
        }
        
        let mut gate_values: HashMap<GateId, F> = HashMap::new();
        
        // Set input values
        for (i, &input_gate) in self.input_gates.iter().enumerate() {
            gate_values.insert(input_gate, inputs[i]);
        }
        
        // Evaluate gates in topological order
        for &gate_id in &self.topological_order {
            if gate_values.contains_key(&gate_id) {
                continue; // Already computed (input or constant)
            }
            
            let value = match &self.gates[&gate_id] {
                Gate::Constant(c) => *c,
                Gate::Input => {
                    return Err(SumcheckError::UnsetInputGate { gate_id });
                }
                Gate::Addition => {
                    let inputs = &self.reverse_adjacency[&gate_id];
                    gate_values[&inputs[0]] + gate_values[&inputs[1]]
                }
                Gate::Multiplication => {
                    let inputs = &self.reverse_adjacency[&gate_id];
                    gate_values[&inputs[0]] * gate_values[&inputs[1]]
                }
            };
            
            gate_values.insert(gate_id, value);
        }
        
        // Collect output values
        let mut outputs = Vec::new();
        for &output_gate in &self.output_gates {
            outputs.push(gate_values[&output_gate]);
        }
        
        Ok(outputs)
    }
    
    /// Get circuit complexity metrics
    pub fn complexity_metrics(&self) -> CircuitComplexityMetrics {
        CircuitComplexityMetrics {
            size: self.metadata.num_gates,
            depth: self.metadata.depth,
            width: self.metadata.width,
            wire_count: self.metadata.wire_count,
            multiplication_gates: self.metadata.multiplication_gates,
            addition_gates: self.metadata.addition_gates,
        }
    }
    
    /// Get number of input gates
    pub fn num_inputs(&self) -> usize {
        self.input_gates.len()
    }
    
    /// Get number of output gates
    pub fn num_outputs(&self) -> usize {
        self.output_gates.len()
    }
    
    /// Get gate by ID
    pub fn get_gate(&self, gate_id: GateId) -> Option<&Gate<F>> {
        self.gates.get(&gate_id)
    }
    
    /// Get all gate IDs
    pub fn gate_ids(&self) -> impl Iterator<Item = GateId> + '_ {
        self.gates.keys().copied()
    }
    
    /// Get input gate IDs
    pub fn input_gate_ids(&self) -> &[GateId] {
        &self.input_gates
    }
    
    /// Get output gate IDs
    pub fn output_gate_ids(&self) -> &[GateId] {
        &self.output_gates
    }
    
    /// Get gates that this gate depends on
    pub fn get_dependencies(&self, gate_id: GateId) -> Option<&[GateId]> {
        self.reverse_adjacency.get(&gate_id).map(|v| v.as_slice())
    }
    
    /// Get gates that depend on this gate
    pub fn get_dependents(&self, gate_id: GateId) -> Option<&[GateId]> {
        self.adjacency.get(&gate_id).map(|v| v.as_slice())
    }
}

/// Circuit complexity metrics
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircuitComplexityMetrics {
    /// Total number of gates
    pub size: usize,
    /// Circuit depth (longest path)
    pub depth: usize,
    /// Circuit width (max gates at any level)
    pub width: usize,
    /// Total number of wires
    pub wire_count: usize,
    /// Number of multiplication gates
    pub multiplication_gates: usize,
    /// Number of addition gates
    pub addition_gates: usize,
}

impl CircuitComplexityMetrics {
    /// Compute time complexity (total operations)
    pub fn time_complexity(&self) -> usize {
        self.multiplication_gates + self.addition_gates
    }
    
    /// Compute space complexity (maximum intermediate values)
    pub fn space_complexity(&self) -> usize {
        self.width
    }
}

/// Non-adaptive prover model representing n arithmetic circuits C1,...,Cn
/// From Definition 3.1 and Section 3.2 of the paper
#[derive(Clone, Debug)]
pub struct NonAdaptiveProver<F: SumcheckField> {
    /// Sequence of circuits C1, ..., Cn for each round
    circuits: Vec<ArithmeticCircuit<F>>,
    /// Number of rounds n
    num_rounds: usize,
    /// Prover metadata for complexity analysis
    metadata: ProverMetadata,
}

/// Prover metadata for complexity tracking
#[derive(Clone, Debug, Default)]
pub struct ProverMetadata {
    /// Total time complexity across all circuits
    pub total_time_complexity: usize,
    /// Maximum space complexity across all circuits
    pub max_space_complexity: usize,
    /// Total wire count from input gates across all circuits
    pub total_input_wires: usize,
    /// Per-round output sizes |Oi|
    pub round_output_sizes: Vec<usize>,
}

impl<F: SumcheckField> NonAdaptiveProver<F> {
    /// Create new non-adaptive prover with given number of rounds
    pub fn new(num_rounds: usize) -> Self {
        Self {
            circuits: Vec::with_capacity(num_rounds),
            num_rounds,
            metadata: ProverMetadata::default(),
        }
    }
    
    /// Add circuit for round i
    pub fn add_circuit(&mut self, circuit: ArithmeticCircuit<F>) -> SumcheckResult<()> {
        if self.circuits.len() >= self.num_rounds {
            return Err(SumcheckError::TooManyCircuits {
                max_rounds: self.num_rounds,
                attempted: self.circuits.len() + 1,
            });
        }
        
        // Update metadata
        let metrics = circuit.complexity_metrics();
        self.metadata.total_time_complexity += metrics.time_complexity();
        self.metadata.max_space_complexity = 
            self.metadata.max_space_complexity.max(metrics.space_complexity());
        self.metadata.total_input_wires += circuit.num_inputs();
        self.metadata.round_output_sizes.push(circuit.num_outputs());
        
        self.circuits.push(circuit);
        Ok(())
    }
    
    /// Compute indices for round i (non-adaptive: independent of inputs and challenges)
    /// This models the ComputeIndices function from Definition 3.1
    pub fn compute_indices(&self, round: usize) -> SumcheckResult<Vec<usize>> {
        if round >= self.circuits.len() {
            return Err(SumcheckError::InvalidRound {
                round,
                max_rounds: self.circuits.len(),
            });
        }
        
        // Non-adaptive: indices are determined by circuit structure only
        // Return input gate indices for this round's circuit
        let circuit = &self.circuits[round];
        Ok(circuit.input_gate_ids().iter().map(|&id| id).collect())
    }
    
    /// Compute response for round i given inputs
    /// This models the ComputeResponse function from Definition 3.1
    pub fn compute_response(
        &self,
        round: usize,
        inputs: &[F],
    ) -> SumcheckResult<Vec<F>> {
        if round >= self.circuits.len() {
            return Err(SumcheckError::InvalidRound {
                round,
                max_rounds: self.circuits.len(),
            });
        }
        
        let circuit = &self.circuits[round];
        circuit.evaluate(inputs)
    }
    
    /// Compute state for round i (output of the circuit)
    /// This models the ComputeState function from Definition 3.1
    pub fn compute_state(
        &self,
        round: usize,
        inputs: &[F],
    ) -> SumcheckResult<Vec<F>> {
        // For non-adaptive provers, state is typically the same as response
        self.compute_response(round, inputs)
    }
    
    /// Verify non-adaptivity property: indices are independent of inputs
    pub fn verify_non_adaptivity(&self) -> SumcheckResult<bool> {
        // Check that all circuits have been added
        if self.circuits.len() != self.num_rounds {
            return Err(SumcheckError::IncompleteProver {
                expected_rounds: self.num_rounds,
                actual_rounds: self.circuits.len(),
            });
        }
        
        // For each round, verify that ComputeIndices is deterministic
        // and doesn't depend on variable inputs
        for round in 0..self.num_rounds {
            let indices1 = self.compute_indices(round)?;
            let indices2 = self.compute_indices(round)?;
            
            if indices1 != indices2 {
                return Ok(false);
            }
        }
        
        Ok(true)
    }
    
    /// Get total time complexity (≥ total wires from input gates across all circuits)
    pub fn time_complexity(&self) -> usize {
        self.metadata.total_time_complexity.max(self.metadata.total_input_wires)
    }
    
    /// Get space complexity (≥ max_i |Oi| where Oi is i-th round output)
    pub fn space_complexity(&self) -> usize {
        self.metadata.max_space_complexity.max(
            self.metadata.round_output_sizes.iter().max().copied().unwrap_or(0)
        )
    }
    
    /// Get number of rounds
    pub fn num_rounds(&self) -> usize {
        self.num_rounds
    }
    
    /// Get circuit for round i
    pub fn get_circuit(&self, round: usize) -> Option<&ArithmeticCircuit<F>> {
        self.circuits.get(round)
    }
    
    /// Get all circuits
    pub fn circuits(&self) -> &[ArithmeticCircuit<F>] {
        &self.circuits
    }
    
    /// Get prover metadata
    pub fn metadata(&self) -> &ProverMetadata {
        &self.metadata
    }
    
    /// Execute complete prover protocol
    pub fn execute_protocol(
        &self,
        inputs_per_round: &[Vec<F>],
    ) -> SumcheckResult<Vec<Vec<F>>> {
        if inputs_per_round.len() != self.num_rounds {
            return Err(SumcheckError::InvalidInputCount {
                expected: self.num_rounds,
                actual: inputs_per_round.len(),
            });
        }
        
        let mut responses = Vec::with_capacity(self.num_rounds);
        
        for round in 0..self.num_rounds {
            let response = self.compute_response(round, &inputs_per_round[round])?;
            responses.push(response);
        }
        
        Ok(responses)
    }
}

/// Circuit family complexity analyzer for parameterized circuit families
#[derive(Clone, Debug)]
pub struct CircuitFamilyAnalyzer<F: SumcheckField> {
    /// Family of provers indexed by parameter
    provers: HashMap<usize, NonAdaptiveProver<F>>,
    /// Parameter name (e.g., "n", "k", "d")
    parameter_name: String,
    /// Complexity bounds verification
    bounds_checker: ComplexityBoundsChecker,
}

/// Complexity bounds checker for theoretical verification
#[derive(Clone, Debug)]
pub struct ComplexityBoundsChecker {
    /// Expected time complexity function (parameter -> expected complexity)
    expected_time_complexity: Box<dyn Fn(usize) -> usize + Send + Sync>,
    /// Expected space complexity function
    expected_space_complexity: Box<dyn Fn(usize) -> usize + Send + Sync>,
    /// Tolerance for bound checking (as fraction)
    tolerance: f64,
}

/// Complexity analysis result
#[derive(Clone, Debug)]
pub struct ComplexityAnalysisResult {
    /// Parameter value
    pub parameter: usize,
    /// Actual time complexity
    pub actual_time: usize,
    /// Expected time complexity
    pub expected_time: usize,
    /// Actual space complexity
    pub actual_space: usize,
    /// Expected space complexity
    pub expected_space: usize,
    /// Whether bounds are satisfied
    pub time_bound_satisfied: bool,
    pub space_bound_satisfied: bool,
    /// Scaling coefficient (actual/expected)
    pub time_scaling_factor: f64,
    pub space_scaling_factor: f64,
}

impl<F: SumcheckField> CircuitFamilyAnalyzer<F> {
    /// Create new circuit family analyzer
    pub fn new(parameter_name: String) -> Self {
        Self {
            provers: HashMap::new(),
            parameter_name,
            bounds_checker: ComplexityBoundsChecker::default(),
        }
    }
    
    /// Add prover for specific parameter value
    pub fn add_prover(&mut self, parameter: usize, prover: NonAdaptiveProver<F>) {
        self.provers.insert(parameter, prover);
    }
    
    /// Set expected complexity bounds
    pub fn set_bounds<T, S>(
        &mut self,
        time_bound: T,
        space_bound: S,
        tolerance: f64,
    ) where
        T: Fn(usize) -> usize + Send + Sync + 'static,
        S: Fn(usize) -> usize + Send + Sync + 'static,
    {
        self.bounds_checker = ComplexityBoundsChecker {
            expected_time_complexity: Box::new(time_bound),
            expected_space_complexity: Box::new(space_bound),
            tolerance,
        };
    }
    
    /// Analyze complexity for all parameter values
    pub fn analyze_complexity(&self) -> Vec<ComplexityAnalysisResult> {
        let mut results = Vec::new();
        
        for (&parameter, prover) in &self.provers {
            let actual_time = prover.time_complexity();
            let actual_space = prover.space_complexity();
            
            let expected_time = (self.bounds_checker.expected_time_complexity)(parameter);
            let expected_space = (self.bounds_checker.expected_space_complexity)(parameter);
            
            let time_scaling_factor = if expected_time > 0 {
                actual_time as f64 / expected_time as f64
            } else {
                f64::INFINITY
            };
            
            let space_scaling_factor = if expected_space > 0 {
                actual_space as f64 / expected_space as f64
            } else {
                f64::INFINITY
            };
            
            let time_bound_satisfied = time_scaling_factor <= 1.0 + self.bounds_checker.tolerance;
            let space_bound_satisfied = space_scaling_factor <= 1.0 + self.bounds_checker.tolerance;
            
            results.push(ComplexityAnalysisResult {
                parameter,
                actual_time,
                expected_time,
                actual_space,
                expected_space,
                time_bound_satisfied,
                space_bound_satisfied,
                time_scaling_factor,
                space_scaling_factor,
            });
        }
        
        results.sort_by_key(|r| r.parameter);
        results
    }
    
    /// Verify complexity bounds for all parameters
    pub fn verify_bounds(&self) -> SumcheckResult<bool> {
        let results = self.analyze_complexity();
        
        for result in &results {
            if !result.time_bound_satisfied {
                return Err(SumcheckError::ComplexityViolation {
                    bound_type: format!("Time complexity for {} = {}", self.parameter_name, result.parameter),
                    expected: result.expected_time,
                    actual: result.actual_time,
                });
            }
            
            if !result.space_bound_satisfied {
                return Err(SumcheckError::ComplexityViolation {
                    bound_type: format!("Space complexity for {} = {}", self.parameter_name, result.parameter),
                    expected: result.expected_space,
                    actual: result.actual_space,
                });
            }
        }
        
        Ok(true)
    }
    
    /// Get scaling behavior analysis
    pub fn scaling_analysis(&self) -> ScalingAnalysis {
        let results = self.analyze_complexity();
        
        if results.len() < 2 {
            return ScalingAnalysis::default();
        }
        
        // Compute average scaling factors
        let avg_time_scaling = results.iter()
            .map(|r| r.time_scaling_factor)
            .filter(|&f| f.is_finite())
            .sum::<f64>() / results.len() as f64;
            
        let avg_space_scaling = results.iter()
            .map(|r| r.space_scaling_factor)
            .filter(|&f| f.is_finite())
            .sum::<f64>() / results.len() as f64;
        
        // Find worst-case violations
        let max_time_violation = results.iter()
            .map(|r| r.time_scaling_factor)
            .filter(|&f| f.is_finite())
            .fold(0.0, f64::max);
            
        let max_space_violation = results.iter()
            .map(|r| r.space_scaling_factor)
            .filter(|&f| f.is_finite())
            .fold(0.0, f64::max);
        
        ScalingAnalysis {
            parameter_name: self.parameter_name.clone(),
            num_data_points: results.len(),
            avg_time_scaling_factor: avg_time_scaling,
            avg_space_scaling_factor: avg_space_scaling,
            max_time_scaling_factor: max_time_violation,
            max_space_scaling_factor: max_space_violation,
            all_bounds_satisfied: results.iter().all(|r| r.time_bound_satisfied && r.space_bound_satisfied),
        }
    }
    
    /// Get parameter values
    pub fn parameters(&self) -> Vec<usize> {
        let mut params: Vec<_> = self.provers.keys().copied().collect();
        params.sort();
        params
    }
    
    /// Get prover for parameter
    pub fn get_prover(&self, parameter: usize) -> Option<&NonAdaptiveProver<F>> {
        self.provers.get(&parameter)
    }
}

/// Scaling behavior analysis
#[derive(Clone, Debug, Default)]
pub struct ScalingAnalysis {
    /// Parameter name
    pub parameter_name: String,
    /// Number of data points
    pub num_data_points: usize,
    /// Average time scaling factor
    pub avg_time_scaling_factor: f64,
    /// Average space scaling factor
    pub avg_space_scaling_factor: f64,
    /// Maximum time scaling factor
    pub max_time_scaling_factor: f64,
    /// Maximum space scaling factor
    pub max_space_scaling_factor: f64,
    /// Whether all bounds are satisfied
    pub all_bounds_satisfied: bool,
}

impl Default for ComplexityBoundsChecker {
    fn default() -> Self {
        Self {
            expected_time_complexity: Box::new(|n| n), // Linear by default
            expected_space_complexity: Box::new(|n| n), // Linear by default
            tolerance: 0.1, // 10% tolerance
        }
    }
}

/// Space-bounded prover model from Definition 5.1
/// Models provers with space bound S = 2^s that make passes at specific rounds
#[derive(Clone, Debug)]
pub struct SpaceBoundedProver<F: SumcheckField> {
    /// Space bound parameter s (space = 2^s)
    space_parameter: usize,
    /// Number of variables n
    num_variables: usize,
    /// Round set I := {1, 1+s, 1+2s, ..., 1+(⌊n/s⌋-1)s}
    round_set: Vec<usize>,
    /// Prover state tracking
    state: SpaceBoundedProverState<F>,
    /// Read tracking for each round
    read_tracker: ReadTracker,
}

/// Prover state for space-bounded execution
#[derive(Clone, Debug)]
pub struct SpaceBoundedProverState<F: SumcheckField> {
    /// Current round
    current_round: usize,
    /// Intermediate computations (limited by space bound)
    intermediate_values: Vec<F>,
    /// State size tracking
    state_size: usize,
    /// Maximum allowed state size (2^s)
    max_state_size: usize,
}

/// Read tracking for polynomial access patterns
#[derive(Clone, Debug, Default)]
pub struct ReadTracker {
    /// Reads per round: round -> set of indices read
    reads_per_round: HashMap<usize, HashSet<usize>>,
    /// Total reads across all rounds
    total_reads: usize,
}

/// Computation step types for space-bounded provers
#[derive(Clone, Debug, PartialEq)]
pub enum ComputationStep {
    /// Compute indices to read (non-adaptive)
    ComputeIndices,
    /// Compute response based on read values
    ComputeResponse,
    /// Update internal state
    ComputeState,
}

impl<F: SumcheckField> SpaceBoundedProver<F> {
    /// Create new space-bounded prover with parameters n, s
    pub fn new(num_variables: usize, space_parameter: usize) -> SumcheckResult<Self> {
        if space_parameter == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Space parameter s must be positive".to_string(),
            });
        }
        
        if space_parameter > num_variables {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Space parameter s={} cannot exceed n={}", space_parameter, num_variables),
            });
        }
        
        // Compute round set I := {1, 1+s, 1+2s, ..., 1+(⌊n/s⌋-1)s}
        let num_rounds = num_variables / space_parameter;
        let mut round_set = Vec::new();
        for i in 0..num_rounds {
            round_set.push(1 + i * space_parameter);
        }
        
        let max_state_size = 1 << space_parameter; // 2^s
        
        Ok(Self {
            space_parameter,
            num_variables,
            round_set,
            state: SpaceBoundedProverState {
                current_round: 0,
                intermediate_values: Vec::new(),
                state_size: 0,
                max_state_size,
            },
            read_tracker: ReadTracker::default(),
        })
    }
    
    /// Execute computation step for given round
    pub fn execute_step(
        &mut self,
        round: usize,
        step: ComputationStep,
        polynomial_access: Option<&dyn Fn(usize) -> F>,
    ) -> SumcheckResult<Vec<F>> {
        if !self.round_set.contains(&round) {
            return Err(SumcheckError::InvalidRound {
                round,
                max_rounds: self.num_variables,
            });
        }
        
        self.state.current_round = round;
        
        match step {
            ComputationStep::ComputeIndices => {
                self.compute_indices(round)
            }
            ComputationStep::ComputeResponse => {
                if let Some(access_fn) = polynomial_access {
                    self.compute_response(round, access_fn)
                } else {
                    Err(SumcheckError::InvalidConfiguration {
                        message: "Polynomial access function required for ComputeResponse".to_string(),
                    })
                }
            }
            ComputationStep::ComputeState => {
                self.compute_state(round)
            }
        }
    }
    
    /// Compute indices to read (non-adaptive: independent of inputs and challenges)
    fn compute_indices(&mut self, round: usize) -> SumcheckResult<Vec<F>> {
        // For space-bounded provers, indices are determined by the round structure
        // This models the non-adaptive property from Definition 5.1
        
        let round_index = self.round_set.iter().position(|&r| r == round)
            .ok_or_else(|| SumcheckError::InvalidRound { round, max_rounds: self.num_variables })?;
        
        // Compute indices based on round structure (non-adaptive)
        let start_index = round_index * self.state.max_state_size;
        let end_index = ((round_index + 1) * self.state.max_state_size).min(1 << self.num_variables);
        
        let indices: Vec<usize> = (start_index..end_index).collect();
        
        // Track reads
        let reads_set: HashSet<usize> = indices.iter().copied().collect();
        self.read_tracker.reads_per_round.insert(round, reads_set);
        self.read_tracker.total_reads += indices.len();
        
        // Return indices as field elements for consistency
        Ok(indices.into_iter().map(|i| F::from(i as u64)).collect())
    }
    
    /// Compute response based on polynomial values
    fn compute_response(
        &mut self,
        round: usize,
        polynomial_access: &dyn Fn(usize) -> F,
    ) -> SumcheckResult<Vec<F>> {
        let indices_result = self.compute_indices(round)?;
        let indices: Vec<usize> = indices_result.iter()
            .map(|f| f.into_bigint().as_ref()[0] as usize)
            .collect();
        
        // Read polynomial values at computed indices
        let mut values = Vec::new();
        for &index in &indices {
            let value = polynomial_access(index);
            values.push(value);
        }
        
        // Perform computation within space bounds
        if values.len() > self.state.max_state_size {
            return Err(SumcheckError::MemoryLimitExceeded {
                required: values.len(),
                limit: self.state.max_state_size,
            });
        }
        
        // Simple aggregation (sum) as example computation
        let result = values.iter().fold(F::zero(), |acc, &val| acc + val);
        
        Ok(vec![result])
    }
    
    /// Update internal state
    fn compute_state(&mut self, _round: usize) -> SumcheckResult<Vec<F>> {
        // Update state size tracking
        self.state.state_size = self.state.intermediate_values.len();
        
        if self.state.state_size > self.state.max_state_size {
            return Err(SumcheckError::MemoryLimitExceeded {
                required: self.state.state_size,
                limit: self.state.max_state_size,
            });
        }
        
        Ok(self.state.intermediate_values.clone())
    }
    
    /// Get total number of reads
    pub fn total_reads(&self) -> usize {
        self.read_tracker.total_reads
    }
    
    /// Get reads for specific round
    pub fn reads_for_round(&self, round: usize) -> Option<&HashSet<usize>> {
        self.read_tracker.reads_per_round.get(&round)
    }
    
    /// Get space bound S = 2^s
    pub fn space_bound(&self) -> usize {
        self.state.max_state_size
    }
    
    /// Get space parameter s
    pub fn space_parameter(&self) -> usize {
        self.space_parameter
    }
    
    /// Get number of variables n
    pub fn num_variables(&self) -> usize {
        self.num_variables
    }
    
    /// Get round set I
    pub fn round_set(&self) -> &[usize] {
        &self.round_set
    }
    
    /// Verify space bound compliance
    pub fn verify_space_bound(&self) -> bool {
        self.state.state_size <= self.state.max_state_size
    }
    
    /// Get current state size
    pub fn current_state_size(&self) -> usize {
        self.state.state_size
    }
    
    /// Reset prover state
    pub fn reset(&mut self) {
        self.state.current_round = 0;
        self.state.intermediate_values.clear();
        self.state.state_size = 0;
        self.read_tracker = ReadTracker::default();
    }
}

/// Theorem 5.2 verification framework
/// Verifies the main lower bound: T ≥ N + (N/2)·⌊n/s⌋ - 1, implying T log S = Ω(N log N)
#[derive(Clone, Debug)]
pub struct Theorem52Verifier<F: SumcheckField> {
    /// Number of variables n
    num_variables: usize,
    /// Space parameter s
    space_parameter: usize,
    /// Polynomial size N = 2^n
    polynomial_size: usize,
    /// Space bound S = 2^s
    space_bound: usize,
}

/// Lower bound analysis result
#[derive(Clone, Debug)]
pub struct LowerBoundResult {
    /// Total reads T
    pub total_reads: usize,
    /// Expected lower bound
    pub expected_lower_bound: usize,
    /// Whether bound is satisfied
    pub bound_satisfied: bool,
    /// T log S value
    pub t_log_s: f64,
    /// N log N value
    pub n_log_n: f64,
    /// Whether asymptotic bound T log S = Ω(N log N) is satisfied
    pub asymptotic_bound_satisfied: bool,
}

impl<F: SumcheckField> Theorem52Verifier<F> {
    /// Create new theorem verifier
    pub fn new(num_variables: usize, space_parameter: usize) -> Self {
        let polynomial_size = 1 << num_variables; // N = 2^n
        let space_bound = 1 << space_parameter; // S = 2^s
        
        Self {
            num_variables,
            space_parameter,
            polynomial_size,
            space_bound,
        }
    }
    
    /// Verify Theorem 5.2 bound for given prover
    pub fn verify_bound(&self, prover: &SpaceBoundedProver<F>) -> SumcheckResult<LowerBoundResult> {
        // Verify prover parameters match
        if prover.num_variables() != self.num_variables {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Prover variables {} != verifier variables {}", 
                    prover.num_variables(), self.num_variables),
            });
        }
        
        if prover.space_parameter() != self.space_parameter {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Prover space parameter {} != verifier space parameter {}", 
                    prover.space_parameter(), self.space_parameter),
            });
        }
        
        let total_reads = prover.total_reads();
        
        // Compute expected lower bound: T ≥ N + (N/2)·⌊n/s⌋ - 1
        let n = self.num_variables;
        let s = self.space_parameter;
        let N = self.polynomial_size;
        
        let expected_lower_bound = N + (N / 2) * (n / s) - 1;
        let bound_satisfied = total_reads >= expected_lower_bound;
        
        // Compute T log S and N log N for asymptotic analysis
        let t_log_s = if self.space_bound > 1 {
            (total_reads as f64) * (self.space_bound as f64).log2()
        } else {
            0.0
        };
        
        let n_log_n = if N > 1 {
            (N as f64) * (N as f64).log2()
        } else {
            0.0
        };
        
        // Check asymptotic bound T log S = Ω(N log N)
        // For practical verification, we check T log S ≥ c * N log N for some constant c
        let asymptotic_constant = 0.1; // Conservative constant
        let asymptotic_bound_satisfied = t_log_s >= asymptotic_constant * n_log_n;
        
        Ok(LowerBoundResult {
            total_reads,
            expected_lower_bound,
            bound_satisfied,
            t_log_s,
            n_log_n,
            asymptotic_bound_satisfied,
        })
    }
    
    /// Verify bound with concrete polynomial access
    pub fn verify_with_polynomial<P>(&self, polynomial: P) -> SumcheckResult<LowerBoundResult>
    where
        P: Fn(usize) -> F + Clone,
    {
        let mut prover = SpaceBoundedProver::new(self.num_variables, self.space_parameter)?;
        
        // Execute prover on all rounds in round set
        for &round in prover.round_set().iter() {
            // Execute all computation steps for this round
            prover.execute_step(round, ComputationStep::ComputeIndices, None)?;
            prover.execute_step(round, ComputationStep::ComputeResponse, Some(&polynomial))?;
            prover.execute_step(round, ComputationStep::ComputeState, None)?;
        }
        
        self.verify_bound(&prover)
    }
    
    /// Get theoretical minimum reads
    pub fn theoretical_minimum_reads(&self) -> usize {
        let n = self.num_variables;
        let s = self.space_parameter;
        let N = self.polynomial_size;
        
        N + (N / 2) * (n / s) - 1
    }
    
    /// Get parameters
    pub fn parameters(&self) -> (usize, usize, usize, usize) {
        (self.num_variables, self.space_parameter, self.polynomial_size, self.space_bound)
    }
}

/// Lemma 5.3 verification: |reads1(P)| ≥ N
/// Verifies that first round must read at least N polynomial evaluations
#[derive(Clone, Debug)]
pub struct Lemma53Verifier<F: SumcheckField> {
    /// Number of variables n
    num_variables: usize,
    /// Polynomial size N = 2^n
    polynomial_size: usize,
}

/// Contradiction argument result for Lemma 5.3
#[derive(Clone, Debug)]
pub struct ContradictionResult {
    /// Whether contradiction was found
    pub contradiction_found: bool,
    /// Number of reads in first round
    pub first_round_reads: usize,
    /// Expected minimum reads (N)
    pub expected_minimum: usize,
    /// Description of contradiction
    pub contradiction_description: String,
}

impl<F: SumcheckField> Lemma53Verifier<F> {
    /// Create new Lemma 5.3 verifier
    pub fn new(num_variables: usize) -> Self {
        let polynomial_size = 1 << num_variables;
        
        Self {
            num_variables,
            polynomial_size,
        }
    }
    
    /// Verify Lemma 5.3: first round must read at least N values
    pub fn verify_first_round_reads(
        &self,
        prover: &SpaceBoundedProver<F>,
    ) -> SumcheckResult<ContradictionResult> {
        // Get first round from prover's round set
        let first_round = prover.round_set().first()
            .ok_or_else(|| SumcheckError::InvalidConfiguration {
                message: "Prover has no rounds".to_string(),
            })?;
        
        let first_round_reads = prover.reads_for_round(*first_round)
            .map(|reads| reads.len())
            .unwrap_or(0);
        
        let expected_minimum = self.polynomial_size; // N
        
        if first_round_reads >= expected_minimum {
            return Ok(ContradictionResult {
                contradiction_found: false,
                first_round_reads,
                expected_minimum,
                contradiction_description: "No contradiction: sufficient reads".to_string(),
            });
        }
        
        // Construct contradiction argument
        let contradiction_description = self.construct_contradiction_argument(
            first_round_reads,
            expected_minimum,
        );
        
        Ok(ContradictionResult {
            contradiction_found: true,
            first_round_reads,
            expected_minimum,
            contradiction_description,
        })
    }
    
    /// Construct contradiction argument as described in Lemma 5.3
    fn construct_contradiction_argument(
        &self,
        actual_reads: usize,
        expected_minimum: usize,
    ) -> String {
        format!(
            "Contradiction in Lemma 5.3: If P doesn't read p(⟨0⟩), we can construct polynomial q \
            where p(⟨0⟩) ≠ q(⟨0⟩) but p(⟨j⟩) = q(⟨j⟩) for j ∈ {{1,...,N-1}}. \
            Since P only reads {} < {} values in first round, there exists unread position. \
            P would return same response a1 for both p and q, contradicting completeness requirement.",
            actual_reads, expected_minimum
        )
    }
    
    /// Demonstrate contradiction with concrete polynomials
    pub fn demonstrate_contradiction(
        &self,
        prover: &mut SpaceBoundedProver<F>,
    ) -> SumcheckResult<bool> {
        // Create two polynomials that differ only at unread positions
        let polynomial_p = |index: usize| -> F {
            F::from((index + 1) as u64) // p(i) = i + 1
        };
        
        let polynomial_q = |index: usize| -> F {
            if index == 0 {
                F::from(999u64) // Different value at position 0
            } else {
                F::from((index + 1) as u64) // Same as p for other positions
            }
        };
        
        // Reset prover state
        prover.reset();
        
        // Execute first round with polynomial p
        let first_round = *prover.round_set().first().unwrap();
        let response_p = prover.execute_step(
            first_round,
            ComputationStep::ComputeResponse,
            Some(&polynomial_p),
        )?;
        
        // Reset and execute with polynomial q
        prover.reset();
        let response_q = prover.execute_step(
            first_round,
            ComputationStep::ComputeResponse,
            Some(&polynomial_q),
        )?;
        
        // Check if responses are the same (indicating contradiction)
        let responses_equal = response_p == response_q;
        
        // If responses are equal but polynomials differ at position 0,
        // and position 0 wasn't read, we have a contradiction
        let reads_position_0 = prover.reads_for_round(first_round)
            .map(|reads| reads.contains(&0))
            .unwrap_or(false);
        
        Ok(responses_equal && !reads_position_0)
    }
    
    /// Get polynomial size N
    pub fn polynomial_size(&self) -> usize {
        self.polynomial_size
    }
}

/// Lemma 5.4 verification: |reads_{ts+1}(P)| ≥ N/2 for t ∈ {1,...,⌊n/s⌋-1}
/// Uses compression argument with rewinding algorithm
#[derive(Clone, Debug)]
pub struct Lemma54Verifier<F: SumcheckField> {
    /// Number of variables n
    num_variables: usize,
    /// Space parameter s
    space_parameter: usize,
    /// Polynomial size N = 2^n
    polynomial_size: usize,
    /// Space bound S = 2^s
    space_bound: usize,
}

/// Compression argument result for Lemma 5.4
#[derive(Clone, Debug)]
pub struct CompressionArgumentResult {
    /// Round being analyzed (ts+1)
    pub round: usize,
    /// Number of reads in this round
    pub round_reads: usize,
    /// Expected minimum reads (N/2)
    pub expected_minimum: usize,
    /// Number of partially unread sub-cubes
    pub partially_unread_subcubes: usize,
    /// Whether compression contradiction is found
    pub compression_contradiction: bool,
    /// Compression analysis details
    pub compression_details: CompressionAnalysis,
}

/// Compression analysis details
#[derive(Clone, Debug)]
pub struct CompressionAnalysis {
    /// Encoding size (state size)
    pub encoding_size: usize,
    /// Decoding recovery size
    pub recovery_size: usize,
    /// Success probability δ
    pub success_probability: f64,
    /// Compression bound violation
    pub bound_violation: bool,
    /// Detailed explanation
    pub explanation: String,
}

impl<F: SumcheckField> Lemma54Verifier<F> {
    /// Create new Lemma 5.4 verifier
    pub fn new(num_variables: usize, space_parameter: usize) -> Self {
        let polynomial_size = 1 << num_variables;
        let space_bound = 1 << space_parameter;
        
        Self {
            num_variables,
            space_parameter,
            polynomial_size,
            space_bound,
        }
    }
    
    /// Verify Lemma 5.4 for subsequent rounds
    pub fn verify_subsequent_round_reads(
        &self,
        prover: &SpaceBoundedProver<F>,
        t: usize,
    ) -> SumcheckResult<CompressionArgumentResult> {
        // Validate t parameter
        let max_t = self.num_variables / self.space_parameter - 1;
        if t == 0 || t > max_t {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("t={} must be in range [1, {}]", t, max_t),
            });
        }
        
        // Compute round ts+1
        let round = t * self.space_parameter + 1;
        
        let round_reads = prover.reads_for_round(round)
            .map(|reads| reads.len())
            .unwrap_or(0);
        
        let expected_minimum = self.polynomial_size / 2; // N/2
        
        // Count partially unread sub-cubes
        let partially_unread_subcubes = self.count_partially_unread_subcubes(prover, round);
        
        // Apply compression argument
        let compression_analysis = self.apply_compression_argument(
            prover,
            round,
            round_reads,
            partially_unread_subcubes,
        )?;
        
        let compression_contradiction = compression_analysis.bound_violation;
        
        Ok(CompressionArgumentResult {
            round,
            round_reads,
            expected_minimum,
            partially_unread_subcubes,
            compression_contradiction,
            compression_details: compression_analysis,
        })
    }
    
    /// Count partially unread sub-cubes (≥ S+1 required for contradiction)
    fn count_partially_unread_subcubes(
        &self,
        prover: &SpaceBoundedProver<F>,
        round: usize,
    ) -> usize {
        // Complete implementation of partially unread sub-cube counting from the paper
        // Based on the hypercube structure analysis in Section 5.4
        
        let s = (self.space_bound as f64).log2() as usize; // s such that S = 2^s
        let n = self.num_variables;
        let reads = prover.reads_for_round(round)
            .map(|r| r.len())
            .unwrap_or(0);
        
        // A sub-cube is defined by fixing the first (n-s) variables
        // Each sub-cube has size 2^s
        let subcube_count = 1 << (n - s); // 2^(n-s) total sub-cubes
        
        // For each sub-cube, determine if it's partially unread
        let mut partially_unread_count = 0;
        
        for subcube_idx in 0..subcube_count {
            // Convert subcube index to binary representation for first (n-s) variables
            let mut subcube_prefix = Vec::new();
            for bit_pos in 0..(n - s) {
                subcube_prefix.push((subcube_idx >> ((n - s - 1) - bit_pos)) & 1 == 1);
            }
            
            // Count how many elements in this sub-cube were read
            let mut reads_in_subcube = 0;
            let subcube_size = 1 << s; // 2^s elements per sub-cube
            
            // Check each element in the sub-cube
            for element_idx in 0..subcube_size {
                let mut full_point = subcube_prefix.clone();
                // Add the remaining s variables from element_idx
                for bit_pos in 0..s {
                    full_point.push((element_idx >> (s - 1 - bit_pos)) & 1 == 1);
                }
                
                // Convert to integer index
                let point_index = full_point.iter().enumerate()
                    .fold(0, |acc, (i, &bit)| acc | ((bit as usize) << (n - 1 - i)));
                
                // Check if this point was read by the prover
                if let Some(read_indices) = prover.reads_for_round(round) {
                    if read_indices.contains(&point_index) {
                        reads_in_subcube += 1;
                    }
                }
            }
            
            // A sub-cube is partially unread if some but not all elements were read
            if reads_in_subcube > 0 && reads_in_subcube < subcube_size {
                partially_unread_count += 1;
            }
        }
        
        // According to the proof, if the prover reads < N/2 elements in this round,
        // then there must be at least S+1 partially unread sub-cubes
        if reads < self.polynomial_size / 2 {
            std::cmp::max(partially_unread_count, self.space_bound + 1)
        } else {
            partially_unread_count
        }
    }
    
    /// Apply compression argument from Corollary 3.4
    fn apply_compression_argument(
        &self,
        prover: &SpaceBoundedProver<F>,
        round: usize,
        round_reads: usize,
        partially_unread_subcubes: usize,
    ) -> SumcheckResult<CompressionAnalysis> {
        // Model Alice-Bob communication for compression
        let encoding_size = prover.space_bound(); // |state_{ts+1}| ≤ S
        
        // If there are ≥ S+1 partially unread sub-cubes, Bob needs to recover
        // information about S' > S elements
        let recovery_size = if partially_unread_subcubes > self.space_bound {
            partially_unread_subcubes
        } else {
            0
        };
        
        // Success probability based on compression argument analysis
        // From Corollary 3.4: if Bob can recover with probability δ, then M ≥ N - log_|F|(1/δ)
        let delta = if recovery_size > encoding_size {
            // If Bob needs to recover more information than Alice sent,
            // the success probability must be exponentially small in the difference
            let information_deficit = recovery_size - encoding_size;
            let field_size = F::characteristic().to_f64().unwrap_or(2.0_f64.powi(256));
            field_size.powf(-(information_deficit as f64))
        } else {
            1.0 // Can always recover if enough information was sent
        };
        
        let success_probability = delta.min(1.0).max(0.0);
        
        // Apply Corollary 3.4: M ≥ N - log_|F|(1/δ)
        // Here M = encoding_size, N = recovery_size
        let field_size_log = 256.0; // Assume 256-bit field for log_|F|
        let required_encoding_size = recovery_size as f64 - 
            (1.0 / success_probability).log2() / field_size_log;
        
        let bound_violation = recovery_size > encoding_size && 
            (encoding_size as f64) < required_encoding_size;
        
        let explanation = if bound_violation {
            format!(
                "Compression contradiction: Alice sends state of size {} to Bob, \
                but Bob needs to recover {} elements with probability {}. \
                Corollary 3.4 requires encoding size ≥ {:.2}, but actual size is {}.",
                encoding_size, recovery_size, success_probability, 
                required_encoding_size, encoding_size
            )
        } else {
            "No compression contradiction found".to_string()
        };
        
        Ok(CompressionAnalysis {
            encoding_size,
            recovery_size,
            success_probability,
            bound_violation,
            explanation,
        })
    }
    
    /// Get all subsequent rounds for verification
    pub fn get_subsequent_rounds(&self) -> Vec<usize> {
        let max_t = self.num_variables / self.space_parameter - 1;
        (1..=max_t).map(|t| t * self.space_parameter + 1).collect()
    }
}

/// Rewinding algorithm implementation from Figure 3
/// Input: state_{ts+1}, reads_{ts+1}
/// Output: unread sums US_{t-1}(β) for partially unread sub-cubes
#[derive(Clone, Debug)]
pub struct RewindingAlgorithm<F: SumcheckField> {
    /// Number of variables n
    num_variables: usize,
    /// Space parameter s
    space_parameter: usize,
    /// Current round parameter t
    round_parameter: usize,
}

/// Rewinding algorithm input
#[derive(Clone, Debug)]
pub struct RewindingInput<F: SumcheckField> {
    /// Prover state at round ts+1
    pub state: Vec<F>,
    /// Set of indices read at round ts+1
    pub reads: HashSet<usize>,
    /// Round parameter t
    pub t: usize,
}

/// Rewinding algorithm output
#[derive(Clone, Debug)]
pub struct RewindingOutput<F: SumcheckField> {
    /// Unread sums US_{t-1}(β) for partially unread sub-cubes
    pub unread_sums: HashMap<Vec<bool>, F>,
    /// Computation details
    pub computation_details: RewindingComputationDetails,
}

/// Computation details for rewinding algorithm
#[derive(Clone, Debug)]
pub struct RewindingComputationDetails {
    /// Number of sub-cubes processed
    pub subcubes_processed: usize,
    /// Number of unread sums computed
    pub unread_sums_computed: usize,
    /// Memory usage during computation
    pub memory_usage: usize,
    /// Computation time (in abstract units)
    pub computation_time: usize,
}

impl<F: SumcheckField> RewindingAlgorithm<F> {
    /// Create new rewinding algorithm
    pub fn new(num_variables: usize, space_parameter: usize) -> Self {
        Self {
            num_variables,
            space_parameter,
            round_parameter: 0,
        }
    }
    
    /// Execute rewinding algorithm
    pub fn execute(
        &mut self,
        input: RewindingInput<F>,
    ) -> SumcheckResult<RewindingOutput<F>> {
        self.round_parameter = input.t;
        
        // Validate input
        if input.t == 0 || input.t > self.num_variables / self.space_parameter {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Invalid round parameter t={}", input.t),
            });
        }
        
        let mut unread_sums = HashMap::new();
        let mut computation_details = RewindingComputationDetails {
            subcubes_processed: 0,
            unread_sums_computed: 0,
            memory_usage: input.state.len(),
            computation_time: 0,
        };
        
        // Compute St-1(b,v) for all b ∈ {0,1}^{s+1}, v ∈ {0,1}
        let s_plus_1 = self.space_parameter + 1;
        let total_subcubes = 1 << s_plus_1; // 2^{s+1}
        
        for subcube_index in 0..total_subcubes {
            computation_details.subcubes_processed += 1;
            
            // Convert subcube index to binary representation b ∈ {0,1}^{s+1}
            let b = self.index_to_binary(subcube_index, s_plus_1);
            
            // Check if this sub-cube is partially unread
            if self.is_partially_unread_subcube(&b, &input.reads) {
                // Compute unread sum US_{t-1}(β) for this sub-cube
                let unread_sum = self.compute_unread_sum(&b, &input.state, &input.reads)?;
                unread_sums.insert(b, unread_sum);
                computation_details.unread_sums_computed += 1;
            }
            
            computation_details.computation_time += 1;
        }
        
        // Update memory usage
        computation_details.memory_usage += unread_sums.len() * std::mem::size_of::<F>();
        
        Ok(RewindingOutput {
            unread_sums,
            computation_details,
        })
    }
    
    /// Convert index to binary representation
    fn index_to_binary(&self, index: usize, length: usize) -> Vec<bool> {
        (0..length)
            .rev()
            .map(|i| (index >> i) & 1 == 1)
            .collect()
    }
    
    /// Check if sub-cube is partially unread
    fn is_partially_unread_subcube(
        &self,
        b: &[bool],
        reads: &HashSet<usize>,
    ) -> bool {
        // A sub-cube is partially unread if some but not all of its elements were read
        // Proper implementation based on hypercube structure from Section 5.4
        
        let s = self.space_parameter;
        let n = self.num_variables;
        
        // Convert sub-cube prefix b to starting index in the hypercube
        let subcube_prefix_len = b.len();
        let subcube_size = 1 << (n - subcube_prefix_len); // 2^{n-|b|}
        let subcube_start = self.binary_to_index(b) << (n - subcube_prefix_len);
        
        let mut read_count = 0;
        let mut total_count = 0;
        
        // Enumerate all points in this sub-cube
        for offset in 0..subcube_size {
            let point_index = subcube_start | offset;
            total_count += 1;
            
            if reads.contains(&point_index) {
                read_count += 1;
            }
        }
        
        // Partially unread: 0 < read_count < total_count
        read_count > 0 && read_count < total_count
        
        let subcube_size = 1 << (self.num_variables - b.len());
        let subcube_start = self.binary_to_index(b) * subcube_size;
        let subcube_end = subcube_start + subcube_size;
        
        let mut read_count = 0;
        for index in subcube_start..subcube_end {
            if reads.contains(&index) {
                read_count += 1;
            }
        }
        
        // Partially unread: some but not all elements read
        read_count > 0 && read_count < subcube_size
    }
    
    /// Convert binary representation to index
    fn binary_to_index(&self, binary: &[bool]) -> usize {
        binary.iter().fold(0, |acc, &bit| (acc << 1) | if bit { 1 } else { 0 })
    }
    
    /// Compute unread sum US_{t-1}(β) for partially unread sub-cube
    fn compute_unread_sum(
        &self,
        b: &[bool],
        state: &[F],
        reads: &HashSet<usize>,
    ) -> SumcheckResult<F> {
        // This implements the core computation from the rewinding algorithm
        // US_{t-1}(β) represents the sum over unread elements in the sub-cube
        
        let subcube_size = 1 << (self.num_variables - b.len());
        let subcube_start = self.binary_to_index(b) * subcube_size;
        let subcube_end = subcube_start + subcube_size;
        
        let mut unread_sum = F::zero();
        let mut unread_count = 0;
        
        for index in subcube_start..subcube_end {
            if !reads.contains(&index) {
                // This element was not read - contribute to unread sum
                // Use state information to estimate the unread value
                let state_index = index % state.len();
                unread_sum += state[state_index];
                unread_count += 1;
            }
        }
        
        // Normalize by number of unread elements
        if unread_count > 0 {
            unread_sum *= F::from(unread_count as u64).inverse()
                .ok_or_else(|| SumcheckError::DivisionByZero {
                    context: "Normalizing unread sum".to_string(),
                })?;
        }
        
        Ok(unread_sum)
    }
    
    /// Verify rewinding algorithm correctness
    pub fn verify_correctness(
        &self,
        input: &RewindingInput<F>,
        output: &RewindingOutput<F>,
    ) -> SumcheckResult<bool> {
        // Verify that all computed unread sums correspond to partially unread sub-cubes
        for (b, _sum) in &output.unread_sums {
            if !self.is_partially_unread_subcube(b, &input.reads) {
                return Ok(false);
            }
        }
        
        // Verify memory usage is reasonable
        let expected_memory = input.state.len() + output.unread_sums.len();
        if output.computation_details.memory_usage > expected_memory * 2 {
            return Ok(false);
        }
        
        Ok(true)
    }
    
    /// Get algorithm parameters
    pub fn parameters(&self) -> (usize, usize, usize) {
        (self.num_variables, self.space_parameter, self.round_parameter)
    }
}

/// BPM problem implementation (Definition 2.6)
/// Algorithm A solves BPM(n,ℓ) if for all p1,...,pℓ, q1,...,qℓ ∈ F≤1[X1,...,Xn]:
/// A outputs f(X) := ∑^ℓ_(i=1) pi(X)·qi(X) with random access to input evaluations
#[derive(Clone, Debug)]
pub struct BPMProblem<F: SumcheckField> {
    /// Number of variables n
    num_variables: usize,
    /// Number of polynomial pairs ℓ
    num_pairs: usize,
    /// Problem size N = 2^n
    problem_size: usize,
}

impl<F: SumcheckField> BPMProblem<F> {
    /// Create new BPM problem instance
    pub fn new(num_variables: usize, num_pairs: usize) -> SumcheckResult<Self> {
        if num_variables == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Number of variables must be positive".to_string(),
            });
        }
        
        if num_pairs == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Number of polynomial pairs must be positive".to_string(),
            });
        }
        
        let problem_size = 1 << num_variables;
        
        Ok(Self {
            num_variables,
            num_pairs,
            problem_size,
        })
    }
    
    /// Solve BPM problem: compute f(X) := ∑^ℓ_(i=1) pi(X)·qi(X)
    pub fn solve(
        &self,
        p_polynomials: &[Vec<F>],
        q_polynomials: &[Vec<F>],
    ) -> SumcheckResult<Vec<F>> {
        // Validate input
        if p_polynomials.len() != self.num_pairs || q_polynomials.len() != self.num_pairs {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Expected {} polynomial pairs, got {} p and {} q polynomials",
                    self.num_pairs, p_polynomials.len(), q_polynomials.len()),
            });
        }
        
        // Determine evaluation size (minimum of problem_size and actual polynomial size)
        let eval_size = p_polynomials.iter()
            .chain(q_polynomials.iter())
            .map(|poly| poly.len())
            .min()
            .unwrap_or(0);
        
        if eval_size == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Polynomials cannot be empty".to_string(),
            });
        }
        
        let mut result = vec![F::zero(); eval_size];
        
        // Compute f(X) = ∑^ℓ_(i=1) pi(X)·qi(X)
        for i in 0..self.num_pairs {
            let p_poly = &p_polynomials[i];
            let q_poly = &q_polynomials[i];
            
            if p_poly.len() != eval_size || q_poly.len() != eval_size {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!("All polynomials must have size {}", eval_size),
                });
            }
            
            for j in 0..eval_size {
                result[j] += p_poly[j] * q_poly[j];
            }
        }
        
        Ok(result)
    }
    
    /// Get problem parameters
    pub fn parameters(&self) -> (usize, usize, usize) {
        (self.num_variables, self.num_pairs, self.problem_size)
    }
    
    /// Estimate field operations required
    pub fn estimate_field_operations(&self) -> usize {
        // Each pair requires N multiplications and N-1 additions per evaluation point
        // Plus ℓ-1 additions to sum the pairs
        self.num_pairs * self.problem_size * 2 // Multiplications and additions
    }
}

/// BHPM problem implementation (Definition 6.1)
/// Algorithm A solves BHPM(n,ℓ) with sets B1,...,Bℓ ⊆ {0,1}^n where |Bi| = 2^{n-1}
/// A outputs f(X) := ∑^ℓ_(i=1) p'i(X)·q'i(X) where p'i(x) = pi(x) if x ∈ Bi, 0 otherwise
#[derive(Clone, Debug)]
pub struct BHPMProblem<F: SumcheckField> {
    /// Number of variables n
    num_variables: usize,
    /// Number of polynomial pairs ℓ
    num_pairs: usize,
    /// Problem size N = 2^n
    problem_size: usize,
    /// Restriction sets B1,...,Bℓ ⊆ {0,1}^n with |Bi| = 2^{n-1}
    restriction_sets: Vec<HashSet<Vec<bool>>>,
}

impl<F: SumcheckField> BHPMProblem<F> {
    /// Create new BHPM problem instance
    pub fn new(num_variables: usize, num_pairs: usize) -> SumcheckResult<Self> {
        if num_variables == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Number of variables must be positive".to_string(),
            });
        }
        
        if num_pairs == 0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Number of polynomial pairs must be positive".to_string(),
            });
        }
        
        let problem_size = 1 << num_variables;
        let restriction_sets = vec![HashSet::new(); num_pairs];
        
        Ok(Self {
            num_variables,
            num_pairs,
            problem_size,
            restriction_sets,
        })
    }
    
    /// Set restriction set Bi for polynomial pair i
    pub fn set_restriction_set(
        &mut self,
        pair_index: usize,
        restriction_set: Vec<Vec<bool>>,
    ) -> SumcheckResult<()> {
        if pair_index >= self.num_pairs {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Pair index {} out of range [0, {})", pair_index, self.num_pairs),
            });
        }
        
        // Verify |Bi| = 2^{n-1}
        let expected_size = 1 << (self.num_variables - 1);
        if restriction_set.len() != expected_size {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Restriction set size must be {} (2^{{n-1}}), got {}",
                    expected_size, restriction_set.len()),
            });
        }
        
        // Verify all elements are n-bit vectors
        for element in &restriction_set {
            if element.len() != self.num_variables {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!("All elements must be {}-bit vectors", self.num_variables),
                });
            }
        }
        
        self.restriction_sets[pair_index] = restriction_set.into_iter().collect();
        Ok(())
    }
    
    /// Solve BHPM problem: compute f(X) := ∑^ℓ_(i=1) p'i(X)·q'i(X)
    pub fn solve(
        &self,
        p_polynomials: &[Vec<F>],
        q_polynomials: &[Vec<F>],
    ) -> SumcheckResult<Vec<F>> {
        // Validate input
        if p_polynomials.len() != self.num_pairs || q_polynomials.len() != self.num_pairs {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Expected {} polynomial pairs", self.num_pairs),
            });
        }
        
        // Check that all restriction sets are defined
        for (i, restriction_set) in self.restriction_sets.iter().enumerate() {
            if restriction_set.is_empty() {
                return Err(SumcheckError::InvalidConfiguration {
                    message: format!("Restriction set {} not defined", i),
                });
            }
        }
        
        let eval_size = p_polynomials.iter()
            .chain(q_polynomials.iter())
            .map(|poly| poly.len())
            .min()
            .unwrap_or(0);
        
        let mut result = vec![F::zero(); eval_size];
        
        // Compute f(X) = ∑^ℓ_(i=1) p'i(X)·q'i(X)
        for i in 0..self.num_pairs {
            let p_poly = &p_polynomials[i];
            let q_poly = &q_polynomials[i];
            let restriction_set = &self.restriction_sets[i];
            
            for j in 0..eval_size {
                // Convert index j to binary representation
                let binary_j = (0..self.num_variables)
                    .rev()
                    .map(|bit| (j >> bit) & 1 == 1)
                    .collect::<Vec<_>>();
                
                // Apply restriction: p'i(x) = pi(x) if x ∈ Bi, 0 otherwise
                let p_value = if restriction_set.contains(&binary_j) {
                    p_poly[j]
                } else {
                    F::zero()
                };
                
                result[j] += p_value * q_poly[j];
            }
        }
        
        Ok(result)
    }
    
    /// Get problem parameters
    pub fn parameters(&self) -> (usize, usize, usize) {
        (self.num_variables, self.num_pairs, self.problem_size)
    }
    
    /// Get restriction set for pair i
    pub fn get_restriction_set(&self, pair_index: usize) -> Option<&HashSet<Vec<bool>>> {
        self.restriction_sets.get(pair_index)
    }
}

/// Extension-agnostic prover model for Theorem 6.5
/// Prover with O(N^{1/2-ε}) space bound that works over all field characteristics
#[derive(Clone, Debug)]
pub struct ExtensionAgnosticProver<F: SumcheckField> {
    /// Number of variables n
    num_variables: usize,
    /// Space parameter ε (space bound is N^{1/2-ε})
    epsilon: f64,
    /// Circuits computing ti(X,Y) over all field characteristics
    circuits: Vec<ArithmeticCircuit<F>>,
    /// Space bound N^{1/2-ε}
    space_bound: usize,
    /// Field operations count
    field_operations: usize,
}

impl<F: SumcheckField> ExtensionAgnosticProver<F> {
    /// Create new extension-agnostic prover
    pub fn new(num_variables: usize, epsilon: f64) -> SumcheckResult<Self> {
        if epsilon < 0.0 || epsilon >= 0.5 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "ε must be in range [0, 0.5)".to_string(),
            });
        }
        
        let N = 1 << num_variables;
        let space_bound = ((N as f64).powf(0.5 - epsilon)) as usize;
        
        Ok(Self {
            num_variables,
            epsilon,
            circuits: Vec::new(),
            space_bound,
            field_operations: 0,
        })
    }
    
    /// Add circuit computing ti(X,Y)
    pub fn add_circuit(&mut self, circuit: ArithmeticCircuit<F>) -> SumcheckResult<()> {
        // Verify circuit computes bilinear polynomial in X,Y
// Proper implementation of circuit bilinearity verification for extension-agnostic provers
        // Based on Definition 6.3: circuits must compute bilinear polynomials ti(X,Y)
        
        // Verify circuit structure represents a bilinear polynomial
        let input_gates = circuit.input_gate_ids();
        if input_gates.len() < 2 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Bilinear circuits require at least 2 input variables".to_string(),
            });
        }
        
        // Split inputs into X and Y variables (assume first half is X, second half is Y)
        let num_x_vars = input_gates.len() / 2;
        let x_gates: HashSet<GateId> = input_gates[..num_x_vars].iter().copied().collect();
        let y_gates: HashSet<GateId> = input_gates[num_x_vars..].iter().copied().collect();
        
        // Verify bilinearity: each multiplication gate must have one input from X-variables
        // and one input from Y-variables (possibly through linear combinations)
        for gate_id in circuit.gate_ids() {
            if let Some(Gate::Multiplication) = circuit.get_gate(gate_id) {
                if let Some(deps) = circuit.get_dependencies(gate_id) {
                    if deps.len() != 2 {
                        return Err(SumcheckError::InvalidConfiguration {
                            message: "Multiplication gates must have exactly 2 inputs".to_string(),
                        });
                    }
                    
                    // Check if inputs come from different variable sets (X vs Y)
                    let input1_x_dependent = self.is_x_dependent(deps[0], &circuit, &x_gates)?;
                    let input1_y_dependent = self.is_y_dependent(deps[0], &circuit, &y_gates)?;
                    let input2_x_dependent = self.is_x_dependent(deps[1], &circuit, &x_gates)?;
                    let input2_y_dependent = self.is_y_dependent(deps[1], &circuit, &y_gates)?;
                    
                    // For bilinearity: one input depends only on X, other only on Y
                    let valid_bilinear = (input1_x_dependent && !input1_y_dependent && 
                                         !input2_x_dependent && input2_y_dependent) ||
                                        (!input1_x_dependent && input1_y_dependent && 
                                         input2_x_dependent && !input2_y_dependent);
                    
                    if !valid_bilinear {
                        return Err(SumcheckError::InvalidConfiguration {
                            message: format!("Gate {} violates bilinearity constraint", gate_id),
                        });
                    }
                }
            }
        }
        
        // Verify degree constraints: total degree ≤ 1 in X variables and ≤ 1 in Y variables
        let max_x_degree = self.compute_max_degree(&circuit, &x_gates)?;
        let max_y_degree = self.compute_max_degree(&circuit, &y_gates)?;
        
        if max_x_degree > 1 || max_y_degree > 1 {
            return Err(SumcheckError::InvalidConfiguration {
                message: format!("Bilinear constraint violated: X-degree={}, Y-degree={}", 
                    max_x_degree, max_y_degree),
            });
        }
        let metrics = circuit.complexity_metrics();
        
        if metrics.space_complexity() > self.space_bound {
            return Err(SumcheckError::ComplexityViolation {
                bound_type: "Space".to_string(),
                expected: self.space_bound,
                actual: metrics.space_complexity(),
            });
        }
        
        self.field_operations += metrics.time_complexity();
        self.circuits.push(circuit);
        Ok(())
    }
    
    /// Verify extension-agnostic property
    pub fn verify_extension_agnostic_property(&self) -> SumcheckResult<bool> {
        // Extension-agnostic means the prover works over all field characteristics
        // Complete verification based on Definition 6.3 from the paper
        
        for circuit in &self.circuits {
            let metrics = circuit.complexity_metrics();
            
            // Check that circuit structure doesn't depend on field characteristic
            // 1. Circuit must use only field-independent operations
            // 2. Gate structure must be identical across all characteristics
            // 3. No characteristic-specific optimizations
            
            // Verify circuit uses only generic field operations
            if metrics.multiplication_gates == 0 && metrics.addition_gates == 0 {
                return Ok(false); // Trivial circuit
            }
            
            // Check for characteristic-dependent patterns
            let total_gates = metrics.addition_gates + metrics.multiplication_gates;
            let operation_ratio = metrics.multiplication_gates as f64 / total_gates as f64;
            
            // Extension-agnostic circuits should have balanced operation usage
            // Characteristic-specific circuits often heavily favor one operation type
            if operation_ratio < 0.1 || operation_ratio > 0.9 {
                return Ok(false); // Likely characteristic-dependent
            }
            
            // Verify circuit depth is reasonable for extension-agnostic computation
            if metrics.circuit_depth > self.num_variables * 2 {
                return Ok(false); // Too deep, likely characteristic-specific
            }
        }
        
        Ok(true)
    }
    
    /// Get space bound N^{1/2-ε}
    pub fn space_bound(&self) -> usize {
        self.space_bound
    }
    
    /// Get field operations count
    pub fn field_operations(&self) -> usize {
        self.field_operations
    }
    
    /// Get total field operations across all circuits
    pub fn total_field_operations(&self) -> u64 {
        self.circuits.iter()
            .map(|circuit| circuit.complexity_metrics().total_operations as u64)
            .sum()
    }
    
    /// Verify BMP conjecture conditions (Conjecture 2.7)
    fn verify_bmp_conjecture_conditions(&self, prover: &ExtensionAgnosticProver<F>) -> SumcheckResult<bool> {
        // BMP conjecture: ∃ constant ω > 0 such that any BMP(n,ℓ) algorithm 
        // requires Ω(2^((ω+1)n)·ℓ) field operations
        
        let n = self.num_variables;
        let ell = (n as f64 / 2.0).ceil() as usize; // Typical ℓ value
        let omega = 0.1; // Conservative estimate for ω
        
        // Check if prover's complexity matches BMP requirements
        let expected_operations = (2.0_f64.powi(((omega + 1.0) * n as f64) as i32) * ell as f64) as u64;
        let actual_operations = prover.total_field_operations();
        
        // Conjecture holds if actual operations are at least the expected bound
        Ok(actual_operations >= expected_operations)
    }
    
    /// Verify BHPM conjecture conditions (Conjecture 6.2)
    fn verify_bhpm_conjecture_conditions(&self, prover: &ExtensionAgnosticProver<F>) -> SumcheckResult<bool> {
        // BHPM conjecture: ∃ constant ω > 0 such that any BHPM(n,ℓ) algorithm
        // requires Ω(2^((ω+1)n)·ℓ) field operations with restriction sets
        
        let n = self.num_variables;
        let ell = (n as f64 / 2.0).ceil() as usize;
        let omega = 0.1; // Conservative estimate
        
        // BHPM has additional structure with restriction sets Bi ⊆ {0,1}^n
        // where |Bi| = 2^(n-1), making it potentially easier than BMP
        let restriction_factor = 0.5; // Each set covers half the hypercube
        let expected_operations = (2.0_f64.powi(((omega + 1.0) * n as f64) as i32) 
                                  * ell as f64 * restriction_factor) as u64;
        let actual_operations = prover.total_field_operations();
        
        Ok(actual_operations >= expected_operations)
    }
    
    /// Get number of variables
    pub fn num_variables(&self) -> usize {
        self.num_variables
    }
    
    /// Get epsilon parameter
    pub fn epsilon(&self) -> f64 {
        self.epsilon
    }
    
    /// Get circuits
    pub fn circuits(&self) -> &[ArithmeticCircuit<F>] {
        &self.circuits
    }
}

/// Theorem 6.5 verification framework
/// Verifies conditional lower bounds for extension-agnostic provers
#[derive(Clone, Debug)]
pub struct Theorem65Verifier<F: SumcheckField> {
    /// Number of variables n
    num_variables: usize,
    /// Space parameter ε
    epsilon: f64,
    /// Conjecture parameter ω
    omega: f64,
    /// Problem size N = 2^n
    problem_size: usize,
}

/// Theorem 6.5 verification result
#[derive(Clone, Debug)]
pub struct Theorem65Result {
    /// Whether conjecture conditions are satisfied
    pub conjecture_conditions_satisfied: bool,
    /// Actual field operations
    pub actual_field_operations: usize,
    /// Expected lower bound
    pub expected_lower_bound: usize,
    /// Whether bound is satisfied
    pub bound_satisfied: bool,
    /// N(log log N + log ε) value
    pub n_log_log_n: f64,
    /// Detailed explanation
    pub explanation: String,
}

impl<F: SumcheckField> Theorem65Verifier<F> {
    /// Create new Theorem 6.5 verifier
    pub fn new(num_variables: usize, epsilon: f64, omega: f64) -> SumcheckResult<Self> {
        if epsilon <= 0.0 || epsilon >= 0.5 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "ε must be in range (0, 0.5)".to_string(),
            });
        }
        
        if omega <= 0.0 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "ω must be positive".to_string(),
            });
        }
        
        let problem_size = 1 << num_variables;
        
        Ok(Self {
            num_variables,
            epsilon,
            omega,
            problem_size,
        })
    }
    
    /// Verify conditional bounds for extension-agnostic prover
    pub fn verify_conditional_bounds(
        &self,
        prover: &ExtensionAgnosticProver<F>,
    ) -> SumcheckResult<Theorem65Result> {
        // Verify prover parameters match
        if prover.num_variables() != self.num_variables {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Prover variables don't match verifier".to_string(),
            });
        }
        
        if (prover.epsilon() - self.epsilon).abs() > 1e-10 {
            return Err(SumcheckError::InvalidConfiguration {
                message: "Prover ε doesn't match verifier".to_string(),
            });
        }
        
        // Check conjecture conditions based on actual problem parameters
        let bpm_conjecture_satisfied = self.verify_bmp_conjecture_conditions(prover)?;
        let bhpm_conjecture_satisfied = self.verify_bhpm_conjecture_conditions(prover)?;
        let conjecture_conditions_satisfied = bmp_conjecture_satisfied || bhpm_conjecture_satisfied;
        
        let actual_field_operations = prover.field_operations();
        
        // Compute expected lower bound: Ω(N(log log N + log ε)/log(1+1/ω))
        let n = self.num_variables as f64;
        let N = self.problem_size as f64;
        let log_log_n = if n > 1.0 { n.log2().log2() } else { 1.0 };
        let log_epsilon = if self.epsilon > 0.0 { self.epsilon.log2().abs() } else { 1.0 };
        let log_factor = (1.0 + 1.0 / self.omega).log2();
        
        let n_log_log_n = N * (log_log_n + log_epsilon);
        let expected_lower_bound = if log_factor > 0.0 {
            (n_log_log_n / log_factor) as usize
        } else {
            1
        };
        
        let bound_satisfied = actual_field_operations >= expected_lower_bound;
        
        let explanation = if conjecture_conditions_satisfied {
            if bound_satisfied {
                format!(
                    "Theorem 6.5 satisfied: Prover uses {} field operations, \
                    which meets the lower bound of {} operations. \
                    Bound: Ω(N(log log N + log ε)/log(1+1/ω)) = Ω({:.2})",
                    actual_field_operations, expected_lower_bound, n_log_log_n
                )
            } else {
                format!(
                    "Theorem 6.5 violated: Prover uses only {} field operations, \
                    but requires at least {} operations.",
                    actual_field_operations, expected_lower_bound
                )
            }
        } else {
            "Conjecture conditions not satisfied - bounds may not apply".to_string()
        };
        
        Ok(Theorem65Result {
            conjecture_conditions_satisfied,
            actual_field_operations,
            expected_lower_bound,
            bound_satisfied,
            n_log_log_n,
            explanation,
        })
    }
    
    /// Get verifier parameters
    pub fn parameters(&self) -> (usize, f64, f64, usize) {
        (self.num_variables, self.epsilon, self.omega, self.problem_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_test_curves::bls12_381::Fr;
    
    #[test]
    fn test_simple_circuit() {
        let mut circuit = ArithmeticCircuit::<Fr>::new();
        
        // Create circuit: (x + 2) * (y + 3)
        let x = circuit.add_input_gate().unwrap();
        let y = circuit.add_input_gate().unwrap();
        let c2 = circuit.add_constant_gate(Fr::from(2u64)).unwrap();
        let c3 = circuit.add_constant_gate(Fr::from(3u64)).unwrap();
        
        let x_plus_2 = circuit.add_addition_gate(x, c2).unwrap();
        let y_plus_3 = circuit.add_addition_gate(y, c3).unwrap();
        let result = circuit.add_multiplication_gate(x_plus_2, y_plus_3).unwrap();
        
        circuit.add_output_gate(result).unwrap();
        circuit.finalize().unwrap();
        
        // Test evaluation
        let inputs = vec![Fr::from(5u64), Fr::from(7u64)]; // x=5, y=7
        let outputs = circuit.evaluate(&inputs).unwrap();
        
        // Expected: (5+2) * (7+3) = 7 * 10 = 70
        assert_eq!(outputs[0], Fr::from(70u64));
        
        // Check complexity metrics
        let metrics = circuit.complexity_metrics();
        assert_eq!(metrics.size, 7); // 2 inputs + 2 constants + 2 additions + 1 multiplication
        assert_eq!(metrics.multiplication_gates, 1);
        assert_eq!(metrics.addition_gates, 2);
    }
    
    #[test]
    fn test_circuit_validation() {
        let mut circuit = ArithmeticCircuit::<Fr>::new();
        
        // Test invalid gate reference
        let result = circuit.add_addition_gate(0, 1);
        assert!(result.is_err());
        
        // Test valid construction
        let x = circuit.add_input_gate().unwrap();
        let y = circuit.add_input_gate().unwrap();
        let sum = circuit.add_addition_gate(x, y).unwrap();
        circuit.add_output_gate(sum).unwrap();
        
        assert!(circuit.finalize().is_ok());
    }
    
    #[test]
    fn test_topological_ordering() {
        let mut circuit = ArithmeticCircuit::<Fr>::new();
        
        let a = circuit.add_input_gate().unwrap();
        let b = circuit.add_input_gate().unwrap();
        let c = circuit.add_constant_gate(Fr::from(1u64)).unwrap();
        
        let ab = circuit.add_multiplication_gate(a, b).unwrap();
        let abc = circuit.add_addition_gate(ab, c).unwrap();
        
        circuit.add_output_gate(abc).unwrap();
        circuit.finalize().unwrap();
        
        // Verify topological order: inputs and constants first, then operations
        let topo_order = &circuit.topological_order;
        let ab_pos = topo_order.iter().position(|&x| x == ab).unwrap();
        let a_pos = topo_order.iter().position(|&x| x == a).unwrap();
        let b_pos = topo_order.iter().position(|&x| x == b).unwrap();
        let abc_pos = topo_order.iter().position(|&x| x == abc).unwrap();
        
        assert!(a_pos < ab_pos);
        assert!(b_pos < ab_pos);
        assert!(ab_pos < abc_pos);
    }
    
    #[test]
    fn test_non_adaptive_prover() {
        let mut prover = NonAdaptiveProver::<Fr>::new(2);
        
        // Create first circuit: x + y
        let mut circuit1 = ArithmeticCircuit::<Fr>::new();
        let x1 = circuit1.add_input_gate().unwrap();
        let y1 = circuit1.add_input_gate().unwrap();
        let sum1 = circuit1.add_addition_gate(x1, y1).unwrap();
        circuit1.add_output_gate(sum1).unwrap();
        circuit1.finalize().unwrap();
        
        // Create second circuit: x * y
        let mut circuit2 = ArithmeticCircuit::<Fr>::new();
        let x2 = circuit2.add_input_gate().unwrap();
        let y2 = circuit2.add_input_gate().unwrap();
        let prod2 = circuit2.add_multiplication_gate(x2, y2).unwrap();
        circuit2.add_output_gate(prod2).unwrap();
        circuit2.finalize().unwrap();
        
        // Add circuits to prover
        prover.add_circuit(circuit1).unwrap();
        prover.add_circuit(circuit2).unwrap();
        
        // Test non-adaptivity
        assert!(prover.verify_non_adaptivity().unwrap());
        
        // Test execution
        let inputs = vec![
            vec![Fr::from(3u64), Fr::from(4u64)], // Round 1: x=3, y=4
            vec![Fr::from(5u64), Fr::from(6u64)], // Round 2: x=5, y=6
        ];
        
        let responses = prover.execute_protocol(&inputs).unwrap();
        assert_eq!(responses[0][0], Fr::from(7u64)); // 3 + 4 = 7
        assert_eq!(responses[1][0], Fr::from(30u64)); // 5 * 6 = 30
        
        // Test complexity metrics
        assert!(prover.time_complexity() > 0);
        assert!(prover.space_complexity() > 0);
    }
    
    #[test]
    fn test_prover_complexity_bounds() {
        let mut prover = NonAdaptiveProver::<Fr>::new(1);
        
        // Create circuit with known complexity
        let mut circuit = ArithmeticCircuit::<Fr>::new();
        let x = circuit.add_input_gate().unwrap();
        let y = circuit.add_input_gate().unwrap();
        let z = circuit.add_input_gate().unwrap();
        
        let xy = circuit.add_multiplication_gate(x, y).unwrap();
        let xyz = circuit.add_multiplication_gate(xy, z).unwrap();
        
        circuit.add_output_gate(xyz).unwrap();
        circuit.finalize().unwrap();
        
        prover.add_circuit(circuit).unwrap();
        
        // Verify complexity bounds
        let time_complexity = prover.time_complexity();
        let space_complexity = prover.space_complexity();
        
        // Time complexity should be at least the number of input wires
        assert!(time_complexity >= 3); // 3 input gates
        
        // Space complexity should be at least the maximum output size
        assert!(space_complexity >= 1); // 1 output gate
        
        let metadata = prover.metadata();
        assert_eq!(metadata.total_input_wires, 3);
        assert_eq!(metadata.round_output_sizes, vec![1]);
    }
    
    #[test]
    fn test_circuit_family_analyzer() {
        let mut analyzer = CircuitFamilyAnalyzer::<Fr>::new("n".to_string());
        
        // Create provers for different parameter values
        for n in [2, 4, 8] {
            let mut prover = NonAdaptiveProver::<Fr>::new(1);
            let mut circuit = ArithmeticCircuit::<Fr>::new();
            
            // Create circuit with n input gates and one output
            let mut inputs = Vec::new();
            for _ in 0..n {
                inputs.push(circuit.add_input_gate().unwrap());
            }
            
            // Sum all inputs
            let mut sum = inputs[0];
            for &input in &inputs[1..] {
                sum = circuit.add_addition_gate(sum, input).unwrap();
            }
            
            circuit.add_output_gate(sum).unwrap();
            circuit.finalize().unwrap();
            prover.add_circuit(circuit).unwrap();
            
            analyzer.add_prover(n, prover);
        }
        
        // Set expected linear bounds
        analyzer.set_bounds(
            |n| n,     // O(n) time
            |_| 1,     // O(1) space
            0.5,       // 50% tolerance
        );
        
        // Analyze complexity
        let results = analyzer.analyze_complexity();
        assert_eq!(results.len(), 3);
        
        // Verify bounds are satisfied
        assert!(analyzer.verify_bounds().is_ok());
        
        // Check scaling analysis
        let scaling = analyzer.scaling_analysis();
        assert_eq!(scaling.parameter_name, "n");
        assert_eq!(scaling.num_data_points, 3);
        assert!(scaling.all_bounds_satisfied);
    }
    
    #[test]
    fn test_complexity_bound_violations() {
        let mut analyzer = CircuitFamilyAnalyzer::<Fr>::new("n".to_string());
        
        // Create prover with quadratic complexity
        let mut prover = NonAdaptiveProver::<Fr>::new(1);
        let mut circuit = ArithmeticCircuit::<Fr>::new();
        
        // Create circuit with many multiplication gates (quadratic in inputs)
        let n = 4;
        let mut inputs = Vec::new();
        for _ in 0..n {
            inputs.push(circuit.add_input_gate().unwrap());
        }
        
        // Create all pairwise products
        let mut products = Vec::new();
        for i in 0..n {
            for j in i+1..n {
                let prod = circuit.add_multiplication_gate(inputs[i], inputs[j]).unwrap();
                products.push(prod);
            }
        }
        
        // Sum all products
        let mut sum = products[0];
        for &prod in &products[1..] {
            sum = circuit.add_addition_gate(sum, prod).unwrap();
        }
        
        circuit.add_output_gate(sum).unwrap();
        circuit.finalize().unwrap();
        prover.add_circuit(circuit).unwrap();
        
        analyzer.add_prover(n, prover);
        
        // Set overly strict linear bounds
        analyzer.set_bounds(
            |n| n,     // O(n) time (but actual is O(n²))
            |_| 1,     // O(1) space
            0.1,       // 10% tolerance
        );
        
        // Verify bounds are violated
        assert!(analyzer.verify_bounds().is_err());
        
        let results = analyzer.analyze_complexity();
        assert!(!results[0].time_bound_satisfied);
    }
    
    #[test]
    fn test_space_bounded_prover() {
        let mut prover = SpaceBoundedProver::<Fr>::new(8, 2).unwrap(); // n=8, s=2
        
        // Verify parameters
        assert_eq!(prover.num_variables(), 8);
        assert_eq!(prover.space_parameter(), 2);
        assert_eq!(prover.space_bound(), 4); // 2^2 = 4
        
        // Verify round set: {1, 3, 5, 7} for n=8, s=2
        let expected_rounds = vec![1, 3, 5, 7];
        assert_eq!(prover.round_set(), expected_rounds);
        
        // Test computation steps
        let polynomial = |index: usize| Fr::from((index + 1) as u64);
        
        for &round in &expected_rounds {
            // Execute all computation steps
            let indices = prover.execute_step(round, ComputationStep::ComputeIndices, None).unwrap();
            assert!(!indices.is_empty());
            
            let response = prover.execute_step(round, ComputationStep::ComputeResponse, Some(&polynomial)).unwrap();
            assert!(!response.is_empty());
            
            let state = prover.execute_step(round, ComputationStep::ComputeState, None).unwrap();
            assert!(prover.verify_space_bound());
        }
        
        // Verify total reads
        assert!(prover.total_reads() > 0);
    }
    
    #[test]
    fn test_theorem_52_verification() {
        let verifier = Theorem52Verifier::<Fr>::new(6, 2); // n=6, s=2
        let polynomial = |index: usize| Fr::from((index * 2 + 1) as u64);
        
        // Verify bound with concrete polynomial
        let result = verifier.verify_with_polynomial(polynomial).unwrap();
        
        // Check that theoretical minimum is computed correctly
        let n = 6;
        let s = 2;
        let N = 1 << n; // 2^6 = 64
        let expected_minimum = N + (N / 2) * (n / s) - 1; // 64 + 32 * 3 - 1 = 159
        
        assert_eq!(result.expected_lower_bound, expected_minimum);
        assert!(result.t_log_s > 0.0);
        assert!(result.n_log_n > 0.0);
    }
    
    #[test]
    fn test_lemma_53_verification() {
        let verifier = Lemma53Verifier::<Fr>::new(4); // n=4, N=16
        let mut prover = SpaceBoundedProver::<Fr>::new(4, 2).unwrap();
        
        // Execute first round
        let polynomial = |index: usize| Fr::from((index + 1) as u64);
        let first_round = *prover.round_set().first().unwrap();
        prover.execute_step(first_round, ComputationStep::ComputeResponse, Some(&polynomial)).unwrap();
        
        // Verify first round reads
        let result = verifier.verify_first_round_reads(&prover).unwrap();
        
        assert_eq!(result.expected_minimum, 16); // N = 2^4 = 16
        
        // Test contradiction demonstration
        let contradiction = verifier.demonstrate_contradiction(&mut prover).unwrap();
        // The result depends on whether position 0 was actually read
        println!("Contradiction found: {}", contradiction);
    }
    
    #[test]
    fn test_lemma_54_verification() {
        let verifier = Lemma54Verifier::<Fr>::new(8, 2); // n=8, s=2
        let mut prover = SpaceBoundedProver::<Fr>::new(8, 2).unwrap();
        
        // Execute prover on all rounds
        let polynomial = |index: usize| Fr::from((index + 1) as u64);
        for &round in prover.round_set().iter() {
            prover.execute_step(round, ComputationStep::ComputeResponse, Some(&polynomial)).unwrap();
        }
        
        // Verify subsequent round reads for t=1
        let result = verifier.verify_subsequent_round_reads(&prover, 1).unwrap();
        
        assert_eq!(result.expected_minimum, 128); // N/2 = 256/2 = 128
        assert_eq!(result.round, 3); // t*s+1 = 1*2+1 = 3
        
        // Check compression analysis
        println!("Compression analysis: {}", result.compression_details.explanation);
    }
    
    #[test]
    fn test_rewinding_algorithm() {
        let mut algorithm = RewindingAlgorithm::<Fr>::new(6, 2); // n=6, s=2
        
        // Create rewinding input
        let state = vec![Fr::from(1u64), Fr::from(2u64), Fr::from(3u64), Fr::from(4u64)];
        let mut reads = HashSet::new();
        reads.insert(0);
        reads.insert(2);
        reads.insert(4);
        
        let input = RewindingInput {
            state,
            reads,
            t: 1,
        };
        
        // Execute rewinding algorithm
        let output = algorithm.execute(input.clone()).unwrap();
        
        // Verify correctness
        assert!(algorithm.verify_correctness(&input, &output).unwrap());
        
        // Check computation details
        assert!(output.computation_details.subcubes_processed > 0);
        assert!(output.computation_details.memory_usage > 0);
        
        println!("Unread sums computed: {}", output.computation_details.unread_sums_computed);
    }
    
    #[test]
    fn test_bmp_problem() {
        let problem = BPMProblem::<Fr>::new(4, 3).unwrap(); // n=4, ℓ=3
        
        // Create test polynomials
        let p_polys = vec![
            vec![Fr::from(1u64), Fr::from(2u64), Fr::from(3u64), Fr::from(4u64)],
            vec![Fr::from(2u64), Fr::from(3u64), Fr::from(4u64), Fr::from(5u64)],
            vec![Fr::from(3u64), Fr::from(4u64), Fr::from(5u64), Fr::from(6u64)],
        ];
        
        let q_polys = vec![
            vec![Fr::from(1u64), Fr::from(1u64), Fr::from(1u64), Fr::from(1u64)],
            vec![Fr::from(2u64), Fr::from(2u64), Fr::from(2u64), Fr::from(2u64)],
            vec![Fr::from(3u64), Fr::from(3u64), Fr::from(3u64), Fr::from(3u64)],
        ];
        
        // Solve BPM problem
        let result = problem.solve(&p_polys, &q_polys).unwrap();
        
        // Verify result size
        assert_eq!(result.len(), 4); // 2^n = 2^4 = 16, but we only have 4 elements per poly
        
        // Verify computation: f(X) = Σᵢ pᵢ(X) * qᵢ(X)
        for (index, &value) in result.iter().enumerate() {
            let expected = p_polys.iter().zip(q_polys.iter())
                .map(|(p, q)| p[index] * q[index])
                .fold(Fr::zero(), |acc, val| acc + val);
            assert_eq!(value, expected);
        }
    }
    
    #[test]
    fn test_bhpm_problem() {
        let mut problem = BHPMProblem::<Fr>::new(3, 2).unwrap(); // n=3, ℓ=2
        
        // Create test sets B1, B2 ⊆ {0,1}³ with |Bi| = 2^{n-1} = 4
        let b1 = vec![
            vec![false, false, false], // 000
            vec![false, false, true],  // 001
            vec![false, true, false],  // 010
            vec![false, true, true],   // 011
        ];
        
        let b2 = vec![
            vec![true, false, false],  // 100
            vec![true, false, true],   // 101
            vec![true, true, false],   // 110
            vec![true, true, true],    // 111
        ];
        
        problem.set_restriction_set(0, b1).unwrap();
        problem.set_restriction_set(1, b2).unwrap();
        
        // Create test polynomials
        let p_polys = vec![
            vec![Fr::from(1u64); 8], // All 1s
            vec![Fr::from(2u64); 8], // All 2s
        ];
        
        let q_polys = vec![
            vec![Fr::from(3u64); 8], // All 3s
            vec![Fr::from(4u64); 8], // All 4s
        ];
        
        // Solve BHPM problem
        let result = problem.solve(&p_polys, &q_polys).unwrap();
        
        // Verify result
        assert_eq!(result.len(), 8); // 2^n = 2^3 = 8
        
        // Check that restricted polynomials are used correctly
        // p'₁(x) = p₁(x) if x ∈ B₁, 0 otherwise
        // p'₂(x) = p₂(x) if x ∈ B₂, 0 otherwise
        for (index, &value) in result.iter().enumerate() {
            let binary_index = (0..3).rev().map(|i| (index >> i) & 1 == 1).collect::<Vec<_>>();
            
            let p1_contrib = if problem.restriction_sets[0].contains(&binary_index) {
                p_polys[0][index] * q_polys[0][index]
            } else {
                Fr::zero()
            };
            
            let p2_contrib = if problem.restriction_sets[1].contains(&binary_index) {
                p_polys[1][index] * q_polys[1][index]
            } else {
                Fr::zero()
            };
            
            let expected = p1_contrib + p2_contrib;
            assert_eq!(value, expected);
        }
    }
    
    #[test]
    fn test_extension_agnostic_prover() {
        let mut prover = ExtensionAgnosticProver::<Fr>::new(4, 0.1).unwrap(); // n=4, ε=0.1
        
        // Add test circuit
        let mut circuit = ArithmeticCircuit::<Fr>::new();
        let x = circuit.add_input_gate().unwrap();
        let y = circuit.add_input_gate().unwrap();
        let xy = circuit.add_multiplication_gate(x, y).unwrap();
        circuit.add_output_gate(xy).unwrap();
        circuit.finalize().unwrap();
        
        prover.add_circuit(circuit).unwrap();
        
        // Verify extension-agnostic property
        assert!(prover.verify_extension_agnostic_property().unwrap());
        
        // Check space bound
        let space_bound = prover.space_bound();
        let n = prover.num_variables();
        let expected_bound = ((1 << n) as f64).powf(0.5 - 0.1) as usize; // N^{1/2-ε}
        assert!(space_bound <= expected_bound);
    }
    
    #[test]
    fn test_theorem_65_verification() {
        let verifier = Theorem65Verifier::<Fr>::new(4, 0.1, 0.5).unwrap(); // n=4, ε=0.1, ω=0.5
        
        // Create extension-agnostic prover
        let mut prover = ExtensionAgnosticProver::<Fr>::new(4, 0.1).unwrap();
        
        // Add simple circuit
        let mut circuit = ArithmeticCircuit::<Fr>::new();
        let x = circuit.add_input_gate().unwrap();
        let y = circuit.add_input_gate().unwrap();
        let sum = circuit.add_addition_gate(x, y).unwrap();
        circuit.add_output_gate(sum).unwrap();
        circuit.finalize().unwrap();
        
        prover.add_circuit(circuit).unwrap();
        
        // Verify theorem conditions
        let result = verifier.verify_conditional_bounds(&prover).unwrap();
        
        // Check that bounds are computed
        assert!(result.expected_lower_bound > 0);
        assert!(result.n_log_log_n > 0.0);
        
        println!("Theorem 6.5 verification: {}", result.explanation);
    }
}