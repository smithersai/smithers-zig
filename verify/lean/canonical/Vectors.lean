import Lean
import CanonicalSpec

/-!
Audit the upstream canonical JSON specification and generate comparisons for
the native serializer and admission walkers. Each vector carries its UTF-16
text explicitly so an isolated surrogate is representable.
-/

open Lean CanonicalSpec

open Lean Elab Command in
elab "#audit_canonical" : command => do
  let env ← getEnv
  let allowed : List Name := [`propext, `Classical.choice, `Quot.sound]
  for anchor in [``CanonicalSpec.lt_trans, ``CanonicalSpec.sortMembers_idempotent,
      ``CanonicalSpec.canonicalize_idempotent, ``CanonicalSpec.encodedStringBytes_sound,
      ``CanonicalSpec.admitJson_sound, ``CanonicalSpec.admitStrict_sound] do
    unless (env.find? anchor).any (fun info => match info with
      | .thmInfo _ => true
      | _ => false) do
      throwError "Missing proof {anchor}"
  for (name, info) in env.constants.toList do
    if name.getRoot == `CanonicalSpec then
      if let .axiomInfo _ := info then
        throwError "Project axiom {name}"
      let axioms ← liftCoreM <| Lean.collectAxioms name
      for axiomName in axioms do
        unless allowed.contains axiomName do
          throwError "{name} depends on {axiomName}"

#audit_canonical

private def units (text : Text) : Json :=
  .arr (text.map toJson).toArray

private def numberTag : Number → String
  | .int value => toString value
  | .negZero => "-0"
  | .nan => "nan"
  | .posInf => "inf"
  | .negInf => "-inf"

mutual
  private def wire : Value → Json
    | .null => .null
    | .bool flag => .bool flag
    | .num value => Json.mkObj [("n", .str (numberTag value))]
    | .str text => Json.mkObj [("s", units text)]
    | .arr items => .arr (wireItems items).toArray
    | .obj members => Json.mkObj [("o", .arr (wireMembers members).toArray)]

  private def wireItems : Items → List Json
    | .nil => []
    | .cons head tail => wire head :: wireItems tail

  private def wireMembers : Members → List Json
    | .nil => []
    | .cons key value tail => .arr #[units key, wire value] :: wireMembers tail
end

private def rendered : Except Refusal Text → Json
  | .ok text => Json.mkObj [("text", units text)]
  | .error issue => Json.mkObj [("code", .str issue.code), ("path", units issue.path)]

private def issueWire (issue : Issue) : Json :=
  Json.mkObj [("code", .str issue.code), ("path", units (pathText issue.path)),
    ("complaint", .str issue.complaint)]

private def ordinary (limits : Limits) : Json :=
  Json.mkObj [("max_bytes", toJson limits.maxBytes), ("max_depth", toJson limits.maxDepth),
    ("max_members", toJson limits.maxMembers), ("max_total_members", toJson limits.maxTotalMembers),
    ("max_nodes", toJson limits.maxNodes), ("max_string_bytes", toJson limits.maxStringBytes),
    ("max_key_bytes", toJson limits.maxKeyBytes)]

private def strict (limits : StrictLimits) : Json :=
  Json.mkObj [("max_bytes", toJson limits.maxBytes), ("max_depth", toJson limits.maxDepth),
    ("max_members", toJson limits.maxMembers), ("max_nodes", toJson limits.maxNodes),
    ("max_string_bytes", toJson limits.maxStringBytes), ("max_key_bytes", toJson limits.maxKeyBytes)]

private def texts : List Text :=
  [[], ascii "abc", ascii "0", ascii "10", ascii "__proto__", ascii "constructor", ascii "prototype",
    [0, 8, 9, 10, 12, 13, 31, 34, 92], [0x7f, 0x80, 0x7ff, 0x800, 0xffff],
    [0xd83d, 0xde3a], [0xe000], [0xd83d], [0xde3a], [0xd83d, 0x61, 0xde3a],
    [0x61, 0x61, 0x61, 0x61, 0xd83d]]

/-- The model takes objects in own-key order. Numeric property indices
precede names even when the author inserted them later. -/
private def propertyIndex (key : Text) : Bool :=
  match (String.ofList (key.map Char.ofNat)).toNat? with
  | none => false
  | some index => index < 4294967295 && decimalNat index == key

private def values : List Value :=
  let numbers : List Number :=
    [.int 0, .int 1, .int (-17), .int 9007199254740991, .int (-9007199254740991),
      .int 100000000000000000000, .int (-100000000000000000000),
      .negZero, .nan, .posInf, .negInf]
  let leaves : List Value := [.null, .bool false, .bool true] ++ numbers.map .num ++ texts.map .str
  let arrays : List Value := leaves.map fun leaf => .arr (.cons leaf (.cons .null .nil))
  let records : List Value := texts.flatMap fun key => leaves.map fun leaf =>
    let z := Value.arr (.cons leaf .nil)
    if propertyIndex key then .obj (.cons key leaf (.cons (ascii "z") z .nil))
    else .obj (.cons (ascii "z") z (.cons key leaf .nil))
  let nested := Value.obj (.cons (ascii "child")
    (.obj (.cons (ascii "a") .null (.cons (ascii "b") .null .nil)))
    (.cons (ascii "tail") .null .nil))
  let indices := Value.obj (.cons (ascii "2") (.num (.int 2))
    (.cons (ascii "10") (.num (.int 10))
    (.cons (ascii "4294967294") .null
    (.cons (ascii "z") (.bool true)
    (.cons (ascii "4294967295") (.bool false)
    (.cons (ascii "01") .null .nil))))))
  let extras : List Value :=
    [.obj (.cons [0xe000] .null (.cons [0xd83d, 0xde3a] .null .nil)),
      .obj (.cons [0xd83d] .null (.cons [0xde3a] .null .nil)),
      nested, .arr (.cons nested .nil), indices]
  leaves ++ [.arr .nil, .obj .nil] ++ arrays ++ records ++ extras

private def ordinaryLimits : List Limits :=
  let wide : Limits :=
    { maxBytes := none, maxDepth := 20, maxMembers := 20, maxTotalMembers := none,
      maxNodes := 30, maxStringBytes := none, maxKeyBytes := none }
  [wide, { wide with maxBytes := some 14 }, { wide with maxBytes := some 10 }, { wide with maxDepth := 1 },
    { wide with maxMembers := 1 }, { wide with maxTotalMembers := some 2 },
    { wide with maxStringBytes := some 4, maxKeyBytes := some 3 },
    { wide with maxNodes := 3 }, { wide with maxNodes := 2 }]

private def strictLimits : List StrictLimits :=
  let wide : StrictLimits := ⟨4096, 10, 20, 30, 64, 64⟩
  [wide, { wide with maxBytes := 14 }, { wide with maxDepth := 1 },
    { wide with maxMembers := 2 }, { wide with maxStringBytes := 4, maxKeyBytes := 3 },
    { wide with maxNodes := 3 }]

private def emit (kind : String) (fields : List (String × Json)) : IO Unit :=
  IO.println (Json.mkObj (("kind", .str kind) :: fields)).compress

def main : IO Unit := do
  for depth in [0, 1, 9999, 10000, 10001, 10002] do
    emit "canonical_nested" [("depth", toJson depth), ("expected", rendered (canonicalize false (nest depth)))]
  for input in values do
    let value := ("value", wire input)
    for escape in [false, true] do
      emit "canonical" [value, ("flag", .bool escape), ("expected", rendered (canonicalize escape input))]
    for limit in ordinaryLimits do
      for preflight in [false, true] do
        let expected := match admitJson limit preflight input with
          | .ok bytes => Json.mkObj [("bytes", toJson bytes)]
          | .error issue => issueWire issue
        emit "bounded" [value, ("flag", .bool preflight), ("limits", ordinary limit), ("expected", expected)]
    for limit in strictLimits do
      for boundedText in [false, true] do
        let expected := match admitStrict limit boundedText input with
          | .ok counters => Json.mkObj [("bytes", toJson counters.bytes)]
          | .error issue => issueWire issue
        emit "strict" [value, ("flag", .bool boundedText), ("limits", strict limit), ("expected", expected)]
  for text in texts do
    for maximum in [none, some 0, some 2, some 3, some 8, some 20, some 100] do
      emit "string_bytes" [("text", units text), ("maximum", toJson maximum),
        ("expected", toJson (encodedStringBytes text maximum))]
