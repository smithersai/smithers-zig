; src/journal_upstream_store/lossy.zig, Queue.admit. Model ordinary arithmetic
; and check that each intermediate is representable on the target, so the
; corresponding operations on usize cannot overflow or underflow.
(set-logic QF_LIA)
(declare-const max_usize Int)
(declare-const budget Int)
(declare-const used Int)
(declare-const reclaim Int)
(declare-const cost Int)
; Bytes used include the evicted entry. Reclaim is zero without an eviction.
(assert (<= 0 reclaim used budget max_usize))
(define-fun available () Int (- budget used))
(define-fun remaining () Int (- used reclaim))
(define-fun capacity () Int (+ available reclaim))
(assert (<= 0 cost capacity))
(define-fun next () Int (+ remaining cost))
(assert (not (and (<= 0 available max_usize)
                  (<= 0 remaining max_usize)
                  (<= 0 capacity max_usize)
                  (<= 0 next budget))))
(check-sat)
