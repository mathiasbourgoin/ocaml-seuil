// Finite obligation for using an old authorized witness to issue an
// enrolment grant. The old witness is a fixed premise outside the state.
// Current issuance facts, including a Boolean eligibility snapshot, are
// checked again before the abstract write; there is no clock in this model.
// The Boolean facts match the 128-case OCaml boundary matrix.
module grant_issuance {
  type State = {
    phase: int,
    sameActor: bool,
    correctName: bool,
    administrativeClassification: bool,
    eligibleNow: bool,
    notExcluded: bool,
    enoughRole: bool,
    validTtl: bool,
    issued: bool,
    writes: int
  }
  var s: State

  action init = s' = {
    phase: 0,
    sameActor: true,
    correctName: true,
    administrativeClassification: true,
    eligibleNow: true,
    notExcluded: true,
    enoughRole: true,
    validTtl: true,
    issued: false,
    writes: 0
  }

  action actorChanges = all {
    s.phase == 0, s.sameActor,
    s' = { ...s, sameActor: false }
  }
  action nameChanges = all {
    s.phase == 0, s.correctName,
    s' = { ...s, correctName: false }
  }
  action classificationChanges = all {
    s.phase == 0, s.administrativeClassification,
    s' = { ...s, administrativeClassification: false }
  }
  action eligibilityExpires = all {
    s.phase == 0, s.eligibleNow,
    s' = { ...s, eligibleNow: false }
  }
  action exclusionStarts = all {
    s.phase == 0, s.notExcluded,
    s' = { ...s, notExcluded: false }
  }
  action roleIsRemoved = all {
    s.phase == 0, s.enoughRole,
    s' = { ...s, enoughRole: false }
  }
  action ttlInvalid = all {
    s.phase == 0, s.validTtl,
    s' = { ...s, validTtl: false }
  }

  val freshDecisionAllows =
    s.sameActor and s.correctName and s.administrativeClassification and
    s.eligibleNow and s.notExcluded and s.enoughRole and s.validTtl

  action issueSuccess = all {
    s.phase == 0, freshDecisionAllows,
    s' = { ...s, phase: 1, issued: true, writes: 1 }
  }
  action issueDeny = all {
    s.phase == 0, not(freshDecisionAllows),
    s' = { ...s, phase: 1, issued: false, writes: 0 }
  }
  action done = all {
    s.phase == 1,
    s' = s
  }
  action step = any {
    actorChanges, nameChanges, classificationChanges,
    eligibilityExpires, exclusionStarts, roleIsRemoved, ttlInvalid,
    issueSuccess, issueDeny, done
  }

  val grantRequiresCurrentFacts = not(s.issued) or freshDecisionAllows
  val noWriteOnDenial = s.issued or s.writes == 0
  val oneWriteOnGrant = not(s.issued) or s.writes == 1
  val noIssueAfterExpiry = s.eligibleNow or not(s.issued)

  // Reachability controls: an all-true request can grant and an expired
  // request can be refused, so the properties do not pass by dead code.
  val neverIssues = not(s.issued)
  val neverRefusesExpired = s.eligibleNow or s.phase != 1
}
