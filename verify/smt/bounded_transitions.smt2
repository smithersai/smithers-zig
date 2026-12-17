; Check for counterexamples to the unsigned arithmetic at three boundaries.
(set-logic QF_BV)

; src/codemode/runner.zig, exchange. Only a successful call increments the
; ordinal. The guard runs before dispatch, and terminal outcomes return.
(echo "code-mode ordinal")
(push 1)
(declare-const ordinal (_ BitVec 32))
(declare-const call_limit (_ BitVec 32))
(assert (bvule ordinal call_limit))
(assert (distinct ordinal call_limit))
(define-fun successor () (_ BitVec 32) (bvadd ordinal #x00000001))
(assert (or (bvule successor ordinal) (bvugt successor call_limit)))
(check-sat)
(pop 1)

; src/journal_upstream_store/reservations.zig, Reservations.allocate. Both
; coordinates are checked against the safe-integer ceiling before increment.
(echo "journal reservation floors")
(push 1)
(declare-const cached_seq (_ BitVec 64))
(declare-const durable_seq (_ BitVec 64))
(declare-const cached_producer (_ BitVec 64))
(declare-const durable_producer (_ BitVec 64))
(declare-const explicit_producer (_ BitVec 64))
(declare-const supplied Bool)
(define-fun max64 ((left (_ BitVec 64)) (right (_ BitVec 64))) (_ BitVec 64)
  (ite (bvuge left right) left right))
(define-fun ceiling () (_ BitVec 64) #x001ffffffffffffe)
(define-fun sequence () (_ BitVec 64) (max64 cached_seq durable_seq))
(define-fun producer () (_ BitVec 64)
  (ite supplied explicit_producer (max64 cached_producer durable_producer)))
(assert (and (bvule sequence ceiling) (bvule producer ceiling)))
(define-fun next_seq () (_ BitVec 64) (bvadd sequence #x0000000000000001))
(define-fun next_producer () (_ BitVec 64) (max64 cached_producer (bvadd producer #x0000000000000001)))
(assert (or (bvule next_seq cached_seq)
            (bvule next_seq durable_seq)
            (bvule next_seq sequence)
            (bvult next_producer cached_producer)
            (bvule next_producer producer)
            (and (not supplied) (bvule next_producer durable_producer))))
(check-sat)
(pop 1)

; src/database_postgres/pool.zig, Pool.reserve and Lease.current use a checked
; increment and exact equality. After a new reservation an old lease cannot
; release or access that slot even if the connection itself was reused.
(echo "postgres lease generation")
(push 1)
(declare-const old_generation (_ BitVec 64))
(declare-const generation (_ BitVec 64))
(assert (bvule old_generation generation))
(assert (distinct generation #xffffffffffffffff))
(define-fun successor () (_ BitVec 64) (bvadd generation #x0000000000000001))
(assert (or (bvule successor generation) (= old_generation successor)))
(check-sat)
(pop 1)
