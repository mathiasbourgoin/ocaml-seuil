// Observable API states of one challenge row in the public SQLite adapter.
// The OCaml replay below checks only the generated finite traces, including
// an expiry boundary and a repeat attempt. It is not a general refinement.
module challenge_replay {
  type State = { status: int, accepted: int, lastOk: bool, rowConsumed: bool }
  // status: 0 issued/unconsumed, 1 consumed, 2 expired.
  var s: State
  action init = s' = {
    status: 0, accepted: 0, lastOk: false, rowConsumed: false }
  action consume = all { s.status == 0,
    s' = { status: 1, accepted: s.accepted + 1,
           lastOk: true, rowConsumed: true } }
  action replay = all { s.status == 1,
    s' = { ...s, lastOk: false } }
  action expire = all { s.status == 0,
    s' = { ...s, status: 2, lastOk: false } }
  action late = all { s.status == 2,
    s' = { ...s, lastOk: false } }
  action step = any { consume, replay, expire, late }
  val singleUse = s.accepted <= 1
  val acceptedOnlyAfterConsume = not(s.lastOk) or s.status == 1
  val expiredNeverConsumed = s.status != 2 or not(s.rowConsumed)
  val acceptedRequiresConsumed = s.accepted == 0 or s.rowConsumed
  // Reachability controls, deliberately false on their respective paths.
  val neverAccepts = s.accepted == 0
  val neverExpires = s.status != 2
  val neverDeniesReplay = not(s.status == 1 and not(s.lastOk))
}
