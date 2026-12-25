import Lean

namespace SmithersPartitionLocks

structure Lock where
  scope : Nat
  depth : Nat
  deriving DecidableEq

def covers (locks : List Lock) (scope : Nat) : Bool :=
  locks.any fun lock => lock.scope == 0 || lock.scope == scope

def release (locks : List Lock) (depth : Nat) : List Lock :=
  locks.map fun lock =>
    if lock.depth == depth then { lock with depth := depth - 1 } else lock

def rollback (locks : List Lock) (depth : Nat) : List Lock :=
  locks.filter fun lock => lock.depth < depth

theorem release_preserves_scope (locks : List Lock) (depth scope : Nat) :
    covers (release locks depth) scope = covers locks scope := by
  induction locks with
  | nil => rfl
  | cons lock rest ih =>
    simp only [covers, release, List.map_cons, List.any_cons] at *
    rw [ih]
    split <;> rfl

theorem rollback_preserves_ancestor (locks : List Lock) (lock : Lock) (depth : Nat)
    (held : lock ∈ locks) (ancestor : lock.depth < depth) : lock ∈ rollback locks depth := by
  simp [rollback, held, ancestor]

theorem rollback_releases_scope (locks : List Lock) (lock : Lock) (depth : Nat)
    (descendant : depth ≤ lock.depth) : lock ∉ rollback locks depth := by
  simp [rollback, Nat.not_lt.mpr descendant]

theorem released_lock_survives_its_savepoint (locks : List Lock) (lock : Lock) (depth : Nat)
    (held : lock ∈ locks) (acquired : lock.depth = depth) (nested : 0 < depth) :
    { lock with depth := depth - 1 } ∈ rollback (release locks depth) depth := by
  apply rollback_preserves_ancestor
  · apply List.mem_map.mpr
    exact ⟨lock, held, by simp [acquired]⟩
  · dsimp
    omega

theorem schema_covers_every_partition (locks : List Lock) (lock : Lock) (scope : Nat)
    (held : lock ∈ locks) (wide : lock.scope = 0) : covers locks scope = true := by
  exact List.any_eq_true.mpr ⟨lock, held, by simp [wide]⟩

structure State where
  height : Nat
  locks : List Lock

def step (state : State) (operation : Nat) : State :=
  match operation with
  | 0 => { state with height := state.height + 1 }
  | 1 => if state.height > 0 then ⟨state.height - 1, release state.locks state.height⟩ else state
  | 2 => if state.height > 0 then ⟨state.height - 1, rollback state.locks state.height⟩ else state
  | _ =>
    let scope := if operation == 3 then 0 else operation - 2
    if covers state.locks scope then state else { state with locks := ⟨scope, state.height⟩ :: state.locks }

def Bounded (state : State) : Prop :=
  ∀ lock ∈ state.locks, lock.depth ≤ state.height

theorem step_preserves_bound (state : State) (operation : Nat) (held : Bounded state) :
    Bounded (step state operation) := by
  unfold step
  split
  · exact fun lock member => Nat.le_succ_of_le (held lock member)
  · split
    · intro lock member
      obtain ⟨source, present, rfl⟩ := List.mem_map.mp member
      have := held source present
      dsimp only
      split
      · exact Nat.le_refl _
      · simp_all
        omega
    · exact held
  · split
    · intro lock member
      have := of_decide_eq_true (List.mem_filter.mp member).2
      dsimp only
      omega
    · exact held
  · dsimp only
    generalize (if operation == 3 then 0 else operation - 2) = scope
    split
    · exact held
    · intro lock member
      rcases List.mem_cons.mp member with rfl | present
      · exact Nat.le_refl _
      · exact held lock present

/-- No operation sequence leaves a lock owned by a savepoint that has already closed. -/
theorem reachable_locks_have_open_owner (root : Nat) (operations : List Nat) :
    Bounded (operations.foldl step ⟨0, [⟨root, 0⟩]⟩) := by
  suffices preserved : ∀ state, Bounded state → Bounded (operations.foldl step state) from
    preserved _ (by simp [Bounded])
  induction operations with
  | nil => exact fun _ held => held
  | cons operation _ ih => exact fun state held => ih _ (step_preserves_bound state operation held)

def accessMask (state : State) : Nat :=
  ([0, 1, 2, 3].filter (covers state.locks)).foldl (fun bits scope => bits + 2 ^ scope) 0

end SmithersPartitionLocks

open Lean Elab Command in
elab "#audit_partitions" : command => do
  let env ← getEnv
  let allowed := [``propext, ``Classical.choice, ``Quot.sound]
  let anchors : List Name :=
    [ ``SmithersPartitionLocks.release_preserves_scope
    , ``SmithersPartitionLocks.rollback_preserves_ancestor
    , ``SmithersPartitionLocks.rollback_releases_scope
    , ``SmithersPartitionLocks.released_lock_survives_its_savepoint
    , ``SmithersPartitionLocks.schema_covers_every_partition
    , ``SmithersPartitionLocks.step_preserves_bound
    , ``SmithersPartitionLocks.reachable_locks_have_open_owner
    ]
  for anchor in anchors do
    unless (env.find? anchor).any (fun info => match info with
      | .thmInfo _ => true
      | _ => false) do
      throwError "Missing proof {anchor}"
  for (name, info) in env.constants.toList do
    if name.getRoot == `SmithersPartitionLocks then
      if let .axiomInfo _ := info then
        throwError "Project axiom {name}"
      let axioms ← liftCoreM <| Lean.collectAxioms name
      for axiomName in axioms do
        unless allowed.contains axiomName do
          throwError "{name} depends on {axiomName}"

#audit_partitions

def main : IO Unit := do
  for root in [0, 1] do
    for trace in [:6 ^ 5] do
      let mut state : SmithersPartitionLocks.State := ⟨0, [⟨root, 0⟩]⟩
      let mut fields := [toString root, toString trace]
      for place in [:5] do
        state := SmithersPartitionLocks.step state (trace / 6 ^ place % 6)
        fields := fields ++ [toString (SmithersPartitionLocks.accessMask state)]
      IO.println (String.intercalate " " fields)
