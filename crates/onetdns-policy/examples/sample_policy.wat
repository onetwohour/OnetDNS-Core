;; Blocks names that start with "x" and refuses HTTPS queries.
(module
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 1024))
  (func (export "alloc") (param $len i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $next))
    (global.set $next (i32.add (global.get $next) (local.get $len)))
    (local.get $p))
  (func (export "evaluate") (param $ctx i32) (param $len i32) (result i32)
    ;; An unknown context version traps, so the server applies the failure mode.
    (if (i32.ne (i32.load16_u (local.get $ctx)) (i32.const 1))
      (then unreachable))
    ;; Name length at 32, name at 36; block = 2.
    (if (i32.and
          (i32.gt_u (i32.load16_u offset=32 (local.get $ctx)) (i32.const 0))
          (i32.eq (i32.load8_u offset=36 (local.get $ctx)) (i32.const 120)))
      (then (return (i32.const 2))))
    ;; Query type at 2; refuse = 3.
    (if (i32.eq (i32.load16_u offset=2 (local.get $ctx)) (i32.const 65))
      (then (return (i32.const 3))))
    (i32.const 0)))
