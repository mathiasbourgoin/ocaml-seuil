// A challenge consumption holds BEGIN IMMEDIATE. Its consumer clock runs
// under the lock, then its sampled value is passed to the guarded UPDATE.
// The optional deadline clock and the SQL observer are later callback sites.
// guarded=false is a rejected mutation that permits same-handle reentry.
// The guarded branch abstracts the connection's busy guard. SQLite excludes
// writers on other handles; truthful time and non-modelled effects are assumed.
module challenge_observer_guard {
  type State = {
    stage: int,          // 0 entry, 1 locked, 2 challenge clock, 3 sampled,
                         // 4 deadline, 5 observer, 6 updated
    guarded: bool,
    initialLive: bool,
    rowLive: bool,
    sampledLive: bool,
    challengeAttempted: bool,
    challengeRejected: bool,
    deadlineAttempted: bool,
    deadlineRejected: bool,
    observerAttempted: bool,
    observerRejected: bool,
    accepted: bool
  }
  var s: State

  action initGuardedLive = s' = {
    stage: 0, guarded: true, initialLive: true,
    rowLive: true, sampledLive: false,
    challengeAttempted: false, challengeRejected: false,
    deadlineAttempted: false, deadlineRejected: false,
    observerAttempted: false, observerRejected: false, accepted: false
  }
  action initGuardedExpired = s' = {
    stage: 0, guarded: true, initialLive: false,
    rowLive: false, sampledLive: false,
    challengeAttempted: false, challengeRejected: false,
    deadlineAttempted: false, deadlineRejected: false,
    observerAttempted: false, observerRejected: false, accepted: false
  }
  action initUnguardedLive = s' = {
    stage: 0, guarded: false, initialLive: true,
    rowLive: true, sampledLive: false,
    challengeAttempted: false, challengeRejected: false,
    deadlineAttempted: false, deadlineRejected: false,
    observerAttempted: false, observerRejected: false, accepted: false
  }
  action initUnguardedExpired = s' = {
    stage: 0, guarded: false, initialLive: false,
    rowLive: false, sampledLive: false,
    challengeAttempted: false, challengeRejected: false,
    deadlineAttempted: false, deadlineRejected: false,
    observerAttempted: false, observerRejected: false, accepted: false
  }
  action init = any {
    initGuardedLive, initGuardedExpired, initUnguardedLive,
    initUnguardedExpired
  }

  action begin = all { s.stage == 0, s' = { ...s, stage: 1 } }
  action challengeClockLeaves = all { s.stage == 1, s' = { ...s, stage: 2 } }
  action challengeClockAttemptsWrite = all {
    s.stage == 1,
    s' = { ...s, stage: 2, challengeAttempted: true,
      challengeRejected: s.guarded,
      rowLive: if (s.guarded) s.rowLive else true }
  }
  action sample = all {
    s.stage == 2,
    s' = { ...s, stage: 3, sampledLive: s.rowLive }
  }
  action deadlineLeaves = all { s.stage == 3, s' = { ...s, stage: 4 } }
  action deadlineAttemptsWrite = all {
    s.stage == 3,
    s' = { ...s, stage: 4, deadlineAttempted: true,
      deadlineRejected: s.guarded,
      rowLive: if (s.guarded) s.rowLive else true }
  }
  action observerLeaves = all { s.stage == 4, s' = { ...s, stage: 5 } }
  action observerAttemptsWrite = all {
    s.stage == 4,
    s' = { ...s, stage: 5, observerAttempted: true,
      observerRejected: s.guarded,
      rowLive: if (s.guarded) s.rowLive else true }
  }
  action update = all {
    s.stage == 5,
    s' = { ...s, stage: 6, accepted: s.rowLive }
  }
  action step = any {
    begin, challengeClockLeaves, challengeClockAttemptsWrite, sample,
    deadlineLeaves, deadlineAttemptsWrite, observerLeaves,
    observerAttemptsWrite, update
  }

  val guardedAcceptanceNeedsLiveBeforeClock =
    not(s.guarded) or not(s.accepted) or s.initialLive
  val guardedAcceptanceNeedsLiveAtSample =
    not(s.guarded) or not(s.accepted) or s.sampledLive
  val guardedChallengeAttemptRefused =
    not(s.guarded) or not(s.challengeAttempted) or s.challengeRejected
  val guardedDeadlineAttemptRefused =
    not(s.guarded) or not(s.deadlineAttempted) or s.deadlineRejected
  val guardedObserverAttemptRefused =
    not(s.guarded) or not(s.observerAttempted) or s.observerRejected

  // Expected false, separately: each unguarded callback can extend a row.
  val challengeUnguardedAcceptanceNeedsLiveBeforeClock =
    s.guarded or not(s.accepted) or s.initialLive or
    not(s.challengeAttempted) or s.deadlineAttempted or s.observerAttempted
  val observerUnguardedAcceptanceNeedsLiveAtSample =
    s.guarded or not(s.accepted) or s.sampledLive or
    not(s.observerAttempted) or s.deadlineAttempted or s.challengeAttempted
  val deadlineUnguardedAcceptanceNeedsLiveAtSample =
    s.guarded or not(s.accepted) or s.sampledLive or
    not(s.deadlineAttempted) or s.observerAttempted or s.challengeAttempted
  // Expected false: the guard still permits a valid challenge.
  val neverGuardedSuccess = not(s.guarded) or not(s.accepted)
  // Expected false only at the terminal state: an expired row remains denied
  // after any guarded same-handle write attempt.
  val neverGuardedExpiredDeniedAfterAttempt =
    not(s.guarded) or s.initialLive or s.stage != 6 or
    not(s.challengeAttempted or s.deadlineAttempted or s.observerAttempted) or
    s.accepted
}
