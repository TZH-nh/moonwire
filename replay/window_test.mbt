///|
test "RFC 6479 ReplayWindow handles sequential, out-of-order, duplicates, jumps, and ceiling" {
  let w = @replay.ReplayWindow::new()
  assert_eq(w.highest_counter(), None)

  // Counter 0 accepted once, rejected on replay
  assert_true(w.check(0UL))
  assert_true(w.accept(0UL))
  assert_true(!w.check(0UL))
  assert_true(!w.accept(0UL))
  assert_eq(w.highest_counter(), Some(0UL))

  // Out-of-order across 64-bit word boundaries: jump to 200, then backfill 63, 64, 199
  assert_true(w.accept(200UL))
  assert_true(w.accept(63UL))
  assert_true(w.accept(64UL))
  assert_true(w.accept(199UL))
  assert_true(!w.accept(63UL))
  assert_true(!w.accept(64UL))
  assert_true(!w.accept(200UL))

  // Advance to 2048: counter 0 is now exactly 2048 behind -> outside window; counter 1 is 2047 behind -> still inside
  assert_true(w.accept(2048UL))
  assert_true(!w.check(0UL))
  assert_true(w.check(1UL))
  assert_true(w.accept(1UL))
  assert_true(!w.accept(1UL))

  // Huge jump (> 2048) clears stale ring bits cleanly
  assert_true(w.accept(50000UL))
  assert_true(!w.check(2048UL))
  assert_true(w.accept(49999UL))
  assert_true(w.accept(50000UL - 2047UL))
  assert_true(!w.accept(50000UL - 2048UL))

  // Pre-check alone never mutates window (DoS protection against forged high counters)
  assert_true(w.check(999999UL))
  assert_eq(w.highest_counter(), Some(50000UL))
  assert_true(w.accept(50001UL))

  // Reject-After-Messages ceiling enforced
  assert_true(!w.check(@replay.REJECT_AFTER_MESSAGES))
  assert_true(!w.accept(@replay.REJECT_AFTER_MESSAGES))
}
