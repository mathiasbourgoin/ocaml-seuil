// Refines the post-lock clock model by separating the callback from UPDATE.
// Decision point: the clock sample while holding SQLite's writer lock.
// Mode 0 is the rejected pre-lock placement; mode 1 is the shipped adapter.
// The callback guard forbids same-connection changes between sample and UPDATE.
module challenge_clock_sample_point {
  type State = {
    mode: int,        // 0 rejected pre-lock; 1 current post-lock
    stage: int,       // 0 entry, 1 pre-lock sample, 2 lock, 3 sample, 4 update
    live: bool,
    decisionLive: bool,
    observedLiveAtSample: bool,
    liveAtLock: bool,
    liveAtUpdate: bool,
    accepted: bool
  }
  var s: State

  action initPreLock = s' = {
    mode: 0, stage: 0, live: true, decisionLive: false,
    observedLiveAtSample: false, liveAtLock: false,
    liveAtUpdate: false, accepted: false
  }
  action initPostLock = s' = {
    mode: 1, stage: 0, live: true, decisionLive: false,
    observedLiveAtSample: false, liveAtLock: false,
    liveAtUpdate: false, accepted: false
  }
  action init = any { initPreLock, initPostLock }

  action preLockSample = all {
    s.mode == 0, s.stage == 0,
    s' = { ...s, stage: 1, decisionLive: s.live,
           observedLiveAtSample: s.live }
  }
  action preLockBegin = all {
    s.mode == 0, s.stage == 1,
    s' = { ...s, stage: 2, liveAtLock: s.live }
  }
  action postLockBegin = all {
    s.mode == 1, s.stage == 0,
    s' = { ...s, stage: 2, liveAtLock: s.live }
  }
  action postLockSample = all {
    s.mode == 1, s.stage == 2,
    s' = { ...s, stage: 3, decisionLive: s.live,
           observedLiveAtSample: s.live }
  }
  action preLockProceed = all {
    s.mode == 0, s.stage == 2,
    s' = { ...s, stage: 3 }
  }
  action timePasses = all {
    s.stage < 4, s.live,
    s' = { ...s, live: false }
  }
  action update = all {
    s.stage == 3,
    s' = { ...s, stage: 4, liveAtUpdate: s.live,
           accepted: s.decisionLive }
  }
  action step = any {
    preLockSample, preLockBegin, postLockBegin, postLockSample,
    preLockProceed, timePasses, update
  }

  val postLockAcceptanceRequiresLiveAtSample =
    s.mode != 1 or not(s.accepted) or s.observedLiveAtSample
  val postLockAcceptanceRequiresLiveAtLock =
    s.mode != 1 or not(s.accepted) or s.liveAtLock
  val acceptanceOnlyAfterUpdate = not(s.accepted) or s.stage == 4

  // Both are deliberately false. A pre-lock sample can outlive the lock
  // wait; time can advance between the current sample and UPDATE.
  val preLockNeverAcceptsExpiredAtLock =
    s.mode != 0 or not(s.accepted) or s.liveAtLock
  val postLockNeverAcceptsExpiredAtUpdate =
    s.mode != 1 or not(s.accepted) or s.liveAtUpdate
}
