; src/target_commands.zig: the Mermaid projection tracks one bit per target ID.
; Fix an arbitrary ID. PackageIndex gives distinct IDs to the selected roots.
; Only selected roots and destinations of visible direct edges need captions.
(set-logic QF_LIA)
(declare-const root Bool)
(declare-const reached Bool)
(declare-const count Int)
(declare-const marked Bool)
(declare-const destination Bool)
(declare-const key_only Bool)

(define-fun invariant ((seen Bool) (bit Bool) (copies Int)) Bool
  (and (= bit (or root seen)) (= copies (ite bit 1 0))))

; Base case after all selected targets have been projected.
(push)
(assert (not (invariant false root (ite root 1 0))))
(check-sat)
(pop)

; One more edge. The bit only changes when this ID is appended.
(assert (invariant reached marked count))
(define-fun visible () Bool (and destination (not key_only)))
(define-fun append () Bool (and visible (not marked)))
(define-fun copies_after () Int (+ count (ite append 1 0)))
(define-fun marked_after () Bool (or marked append))
(push)
(assert append)
(check-sat)
(pop)
(push)
(assert (and visible marked))
(check-sat)
(pop)
(assert (not (invariant (or reached visible) marked_after copies_after)))
(check-sat)
