// Four adversarial request descriptions around one Guard.decide call. The
// snapshot fields are the sequentially read entry values; live fields change
// in a caller callback. This is a finite projection, not a model of every
// Guard stage or of concurrently mutable interiors of returned values.
module guard_description_replay {
  // 0 identity, 1 required role, 2 administrator flag, 3 container.
  type State = {
    scenario: int, phase: int,
    snapSubject: int, snapResource: int, snapContainer: int,
    snapRequired: int, snapAdministrator: bool,
    liveSubject: int, liveResource: int, liveContainer: int,
    liveRequired: int, liveAdministrator: bool,
    held: int, accepted: bool,
    witnessSubject: int, witnessResource: int
  }
  var s: State

  def initial(scenario) = {
    scenario: scenario, phase: 0,
    snapSubject: 0, snapResource: 0, snapContainer: 0,
    snapRequired: 2, snapAdministrator: false,
    liveSubject: 0, liveResource: 0, liveContainer: 0,
    liveRequired: 2, liveAdministrator: false,
    held: -2, accepted: false, witnessSubject: -1, witnessResource: -1
  }
  action initIdentity = s' = initial(0)
  action initRequired = s' = initial(1)
  action initAdministrator = s' = initial(2)
  action initContainer = s' = initial(3)
  action init = any { initIdentity, initRequired,
                      initAdministrator, initContainer }

  // This logical transition includes one complete OCaml Guard.decide call.
  // The driver hides its result until the next model step so that the trace
  // separately checks the caller's mutation and the returned decision.
  action callbackMutates = all {
    s.phase == 0,
    s' = { ...s, phase: 1,
      liveSubject: (if (s.scenario == 0) 1 else s.liveSubject),
      liveResource: (if (s.scenario == 0) 1 else s.liveResource),
      liveContainer: (if (s.scenario == 3) 1 else s.liveContainer),
      liveRequired: (if (s.scenario == 1) 0 else s.liveRequired),
      liveAdministrator: (if (s.scenario == 2) true else s.liveAdministrator) }
  }

  // Container 1 has role 2 only in scenario 3. The callback changes the
  // caller record to 1; this path checks that the later role lookup still
  // receives the previously sampled container 0.
  val roleFromSnapshot =
    if (s.scenario == 0) 2
    else if (s.scenario == 3 and s.snapContainer == 1) 2
    else if (s.scenario == 3) -1
    else 0
  val effectiveFromSnapshot =
    if (s.snapAdministrator) 2 else roleFromSnapshot
  val grantFromSnapshot = effectiveFromSnapshot >= s.snapRequired and
                          s.snapRequired != -1

  action publishDecision = all {
    s.phase == 1,
    s' = { ...s, phase: 2,
      held: roleFromSnapshot,
      accepted: grantFromSnapshot,
      witnessSubject: (if (grantFromSnapshot) s.snapSubject else -1),
      witnessResource: (if (grantFromSnapshot) s.snapResource else -1) }
  }
  action step = any { callbackMutates, publishDecision }

  // The independent four-case expectation catches late reads of required
  // role, administrator flag and container in the transition above.
  val decisionExact = s.phase != 2 or s.accepted == (s.scenario == 0)
  val roleExact = s.phase != 2 or s.held ==
    (if (s.scenario == 0) 2 else if (s.scenario == 3) -1 else 0)
  val witnessMatchesSnapshot = s.phase != 2 or not(s.accepted) or
    (s.witnessSubject == s.snapSubject and
     s.witnessResource == s.snapResource)
  val denialHasNoWitness = s.phase != 2 or s.accepted or
    (s.witnessSubject == -1 and s.witnessResource == -1)
  val snapshotFrozen =
    s.snapSubject == 0 and s.snapResource == 0 and
    s.snapContainer == 0 and s.snapRequired == 2 and
    not(s.snapAdministrator)
  val mutationReached = s.phase != 2 or
    (if (s.scenario == 0) s.liveSubject == 1 and s.liveResource == 1
     else if (s.scenario == 1) s.liveRequired == 0
     else if (s.scenario == 2) s.liveAdministrator
     else s.liveContainer == 1)
  val noIdentity = s.scenario != 0 or s.phase != 2
  val noRequired = s.scenario != 1 or s.phase != 2
  val noAdministrator = s.scenario != 2 or s.phase != 2
  val noContainer = s.scenario != 3 or s.phase != 2
}
