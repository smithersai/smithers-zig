import Lean

namespace SmithersReservation

structure Floors where
  seq : Nat
  producer : Nat

structure Allocation where
  reserved : Floors
  next : Floors

def allocate (ceiling : Nat) (cached durable : Floors) (supplied : Option Nat) : Option Allocation :=
  let seq := max cached.seq durable.seq
  let producer := supplied.getD (max cached.producer durable.producer)
  if seq ≤ ceiling ∧ producer ≤ ceiling then
    some ⟨⟨seq, producer⟩, ⟨seq + 1, max cached.producer (producer + 1)⟩⟩
  else none

theorem admitted_advances_floors (ceiling : Nat) (cached durable : Floors)
    (supplied : Option Nat) (allocation : Allocation)
    (h : allocate ceiling cached durable supplied = some allocation) :
    cached.seq ≤ allocation.reserved.seq ∧ durable.seq ≤ allocation.reserved.seq ∧
    allocation.reserved.seq < allocation.next.seq ∧
    cached.producer ≤ allocation.next.producer ∧ allocation.reserved.producer < allocation.next.producer := by
  simp only [allocate] at h
  split at h
  · cases h
    refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> dsimp <;> omega
  · contradiction

theorem explicit_producer_is_preserved (ceiling producer : Nat) (cached durable : Floors)
    (allocation : Allocation) (h : allocate ceiling cached durable (some producer) = some allocation) :
    allocation.reserved.producer = producer := by
  simp only [allocate, Option.getD_some] at h
  split at h
  · cases h
    rfl
  · contradiction

theorem automatic_producer_respects_durable_floor (ceiling : Nat) (cached durable : Floors)
    (allocation : Allocation) (h : allocate ceiling cached durable none = some allocation) :
    max cached.producer durable.producer = allocation.reserved.producer := by
  simp only [allocate, Option.getD_none] at h
  split at h
  · cases h
    rfl
  · contradiction

theorem refused_when_sequence_exhausted (ceiling : Nat) (cached durable : Floors)
    (supplied : Option Nat) (h : ceiling < cached.seq) :
    allocate ceiling cached durable supplied = none := by
  have noRoom : ¬ max cached.seq durable.seq ≤ ceiling := by omega
  simp [allocate, noRoom]

theorem automatic_retry_does_not_reuse_coordinates (ceiling : Nat) (cached durable : Floors)
    (supplied : Option Nat) (earlier later : Allocation)
    (first : allocate ceiling cached durable supplied = some earlier)
    (retry : allocate ceiling earlier.next durable none = some later) :
    earlier.reserved.seq < later.reserved.seq ∧ earlier.reserved.producer < later.reserved.producer := by
  have firstFloors := admitted_advances_floors ceiling cached durable supplied earlier first
  have nextFloors := admitted_advances_floors ceiling earlier.next durable none later retry
  have producer := automatic_producer_respects_durable_floor ceiling earlier.next durable later retry
  omega

def observe (floors : Floors) (sequence : Nat) : Floors :=
  { floors with seq := max floors.seq (sequence + 1) }

theorem observations_compose (floors : Floors) (first second : Nat) :
    observe (observe floors first) second = observe floors (max first second) := by
  simp only [observe]
  congr 1
  omega

theorem reservation_after_observation (ceiling sequence : Nat) (cached durable : Floors)
    (supplied : Option Nat) (allocation : Allocation)
    (h : allocate ceiling (observe cached sequence) durable supplied = some allocation) :
    sequence < allocation.reserved.seq := by
  have bound := (admitted_advances_floors ceiling (observe cached sequence) durable supplied allocation h).1
  simp only [observe] at bound
  omega

/-- A successful reservation clears all observed sequences, even when they
    arrive out of order or more than once. -/
theorem reservation_after_trace (ceiling : Nat) (cached durable : Floors)
    (supplied : Option Nat) (allocation : Allocation) (trace : List Nat)
    (h : allocate ceiling (trace.foldl observe cached) durable supplied = some allocation) :
    ∀ sequence ∈ trace, sequence < allocation.reserved.seq := by
  have bound := (admitted_advances_floors ceiling _ durable supplied allocation h).1
  clear h
  induction trace generalizing cached with
  | nil => simp
  | cons n tail ih =>
    rw [List.foldl_cons] at bound
    intro sequence member
    rcases List.mem_cons.mp member with rfl | later
    · have monotone (xs : List Nat) (f : Floors) : f.seq ≤ (xs.foldl observe f).seq := by
        induction xs generalizing f with
        | nil => exact Nat.le_refl _
        | cons m rest step =>
          exact Nat.le_trans (Nat.le_max_left f.seq (m + 1)) (step (observe f m))
      exact Nat.lt_of_lt_of_le (Nat.lt_succ_self _)
        (Nat.le_trans (Nat.le_max_right _ _) (Nat.le_trans (monotone tail (observe cached _)) bound))
    · exact ih _ bound sequence later

theorem observed_ceiling_exhausts_run (ceiling : Nat) (cached durable : Floors) (supplied : Option Nat) :
    allocate ceiling (observe cached ceiling) durable supplied = none := by
  apply refused_when_sequence_exhausted
  simp only [observe]
  omega

end SmithersReservation

open Lean Elab Command in
elab "#audit_reservation" : command => do
  let env ← getEnv
  let allowed := [``propext, ``Classical.choice, ``Quot.sound]
  let anchors : List Name :=
    [ ``SmithersReservation.admitted_advances_floors
    , ``SmithersReservation.explicit_producer_is_preserved
    , ``SmithersReservation.automatic_producer_respects_durable_floor
    , ``SmithersReservation.refused_when_sequence_exhausted
    , ``SmithersReservation.automatic_retry_does_not_reuse_coordinates
    , ``SmithersReservation.observations_compose
    , ``SmithersReservation.reservation_after_trace
    , ``SmithersReservation.reservation_after_observation
    , ``SmithersReservation.observed_ceiling_exhausts_run
    ]
  for anchor in anchors do
    unless (env.find? anchor).any (fun info => match info with
      | .thmInfo _ => true
      | _ => false) do
      throwError "Missing proof {anchor}"
  for (name, info) in env.constants.toList do
    if name.getRoot == `SmithersReservation then
      if let .axiomInfo _ := info then
        throwError "Project axiom {name}"
      let axioms ← liftCoreM <| Lean.collectAxioms name
      for axiomName in axioms do
        unless allowed.contains axiomName do
          throwError "{name} depends on {axiomName}"

#audit_reservation

def main : IO Unit := do
  let maxSequence := 2 ^ 53 - 2
  let points := [0, 1, 4, maxSequence - 1, maxSequence, maxSequence + 1]
  let explicit := none :: points.map some
  for seq in points do
    for source in points do
      for durableSeq in points do
        for durableSource in points do
          for producer in explicit do
            let input := s!"{seq} {source} {durableSeq} {durableSource} {producer.elim "-" toString}"
            match SmithersReservation.allocate maxSequence ⟨seq, source⟩ ⟨durableSeq, durableSource⟩ producer with
            | none => IO.println s!"{input} -"
            | some result =>
              IO.println s!"{input} {result.reserved.seq} {result.reserved.producer} {result.next.seq} {result.next.producer}"
  for cached in points.drop 1 do
    for seen in points do
      for durable in points do
        let row := s!"O {cached} {seen} {durable}"
        let floors := SmithersReservation.observe ⟨cached, 1⟩ seen
        match SmithersReservation.allocate maxSequence floors ⟨durable, 0⟩ (some 0) with
        | none => IO.println s!"{row} -"
        | some result => IO.println s!"{row} {result.reserved.seq}"
