import Lean

namespace SmithersJournal

/-- An exclusive cursor requests history beginning at its successor. -/
def firstNeeded (after : Option Nat) : Nat :=
  match after with
  | none => 0
  | some seq => seq + 1

/-- The requested interval includes a sequence below the retention floor. -/
def Missing (after : Option Nat) (floor : Nat) : Prop :=
  ∃ seq, firstNeeded after ≤ seq ∧ seq < floor

theorem missing_iff_firstNeeded_lt (after : Option Nat) (floor : Nat) :
    Missing after floor ↔ firstNeeded after < floor := by
  constructor
  · rintro ⟨seq, hneeded, hretired⟩
    exact Nat.lt_of_le_of_lt hneeded hretired
  · intro h
    exact ⟨firstNeeded after, Nat.le_refl _, h⟩

/-- Zig uses saturating arithmetic even when called with a maximal u64. -/
theorem saturated_cursor_iff_missing (after : Option Nat) {floor ceiling : Nat}
    (hfloor : floor ≤ ceiling) :
    min (firstNeeded after) ceiling < floor ↔ Missing after floor := by
  rw [missing_iff_firstNeeded_lt]
  omega

/-- Report a checkpoint when the read needs retired history. A newest-first
page with another retained match can serve its current page first. -/
def checkpoint (floor after : Option Nat) (newest hasMore : Bool) : Option Nat :=
  if newest && hasMore then none
  else floor.filter (fun seq => decide (firstNeeded after < seq))

theorem newest_more_has_no_gap (floor after : Option Nat) :
    checkpoint floor after true true = none := by
  rfl

theorem ascending_gap_iff_missing (floor : Nat) (after : Option Nat) (hasMore : Bool) :
    checkpoint (some floor) after false hasMore = some floor ↔ Missing after floor := by
  rw [missing_iff_firstNeeded_lt]
  by_cases h : firstNeeded after < floor
  · simp [checkpoint, h]
  · simp [checkpoint, h]

theorem final_newest_gap_iff_missing (floor : Nat) (after : Option Nat) :
    checkpoint (some floor) after true false = some floor ↔ Missing after floor := by
  rw [missing_iff_firstNeeded_lt]
  by_cases h : firstNeeded after < floor
  · simp [checkpoint, h]
  · simp [checkpoint, h]

theorem resuming_at_checkpoint_is_admitted (floor : Nat) (newest hasMore : Bool) :
    checkpoint (some floor) (some floor) newest hasMore = none := by
  have h : ¬ floor + 1 < floor := by
    omega
  simp [checkpoint, Option.filter, firstNeeded, h]

end SmithersJournal

open Lean Elab Command in
elab "#audit_journal" : command => do
  let env ← getEnv
  let allowed := [``propext, ``Classical.choice, ``Quot.sound]
  let anchors : List Name :=
    [ ``SmithersJournal.missing_iff_firstNeeded_lt
    , ``SmithersJournal.saturated_cursor_iff_missing
    , ``SmithersJournal.newest_more_has_no_gap
    , ``SmithersJournal.ascending_gap_iff_missing
    , ``SmithersJournal.final_newest_gap_iff_missing
    , ``SmithersJournal.resuming_at_checkpoint_is_admitted
    ]
  for anchor in anchors do
    unless (env.find? anchor).any (fun info => match info with
      | .thmInfo _ => true
      | _ => false) do
      throwError "Missing proof {anchor}"
  for (name, info) in env.constants.toList do
    if name.getRoot == `SmithersJournal then
      if let .axiomInfo _ := info then
        throwError "Project axiom {name}"
      let axioms ← liftCoreM <| Lean.collectAxioms name
      for axiomName in axioms do
        unless allowed.contains axiomName do
          throwError "{name} depends on {axiomName}"

#audit_journal

private def cursorText (value : Option Nat) : String :=
  value.elim "-" toString

def main : IO Unit := do
  let maxU64 := 2 ^ 64 - 1
  let boundaries := List.range 17 ++ [2 ^ 53 - 2, 2 ^ 53 - 1, maxU64 - 1, maxU64]
  let values := none :: boundaries.map some
  for floor in values do
    for after in values do
      for newest in [false, true] do
        for more in [false, true] do
          let result := SmithersJournal.checkpoint floor after newest more
          IO.println s!"{cursorText floor} {cursorText after} {newest} {more} {cursorText result}"
