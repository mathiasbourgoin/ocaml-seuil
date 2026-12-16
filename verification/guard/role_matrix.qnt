// Finite Guard role-decision model. The rank assignments cover all 13 total
// preorders on three labels, with duplicate numeric presentations. Consumer
// callbacks are abstract facts; this is not a refinement proof for OCaml.
module guard_role_matrix {
  type Inputs = {
    rank0: int, rank1: int, rank2: int,
    container: int, resource: int, required: int,
    eligible: bool, excluded: bool, admin: bool
  }
  type State = {
    phase: int,
    rank0: int, rank1: int, rank2: int,
    container: int, resource: int, required: int,
    eligible: bool, excluded: bool, admin: bool,
    input: Inputs,
    effective: int, granted: bool, roleChecked: bool, reason: int
  }
  var s: State

  def rank(role) =
    if (role == -1) -1
    else if (role == 0) s.rank0
    else if (role == 1) s.rank1
    else s.rank2

  // The specification oracle does not call the resolver's rank function.
  def specRank(role) =
    Map(-1 -> -1, 0 -> s.input.rank0, 1 -> s.input.rank1,
        2 -> s.input.rank2).get(role)

  def higher(left, right) =
    if (left == -1) right
    else if (right == -1) left
    else if (rank(right) > rank(left)) right
    else left

  val effectiveContainer = if (s.admin) higher(s.container, 2) else s.container
  val resolvedRole = higher(effectiveContainer, s.resource)
  val sources = Set(s.input.container, s.input.resource,
                    if (s.input.admin) 2 else -1).exclude(Set(-1))
  val shouldGrant = s.input.eligible and not(s.input.excluded) and
    s.input.required != -1 and
    sources.exists(role => specRank(role) >= specRank(s.input.required))
  // 0 granted; 1 ineligible; 2 excluded; 3 unclassified; 4 role denied.
  val shouldReason =
    if (not(s.input.eligible)) 1
    else if (s.input.excluded) 2
    else if (s.input.required == -1) 3
    else if (shouldGrant) 0
    else 4

  action init = {
    nondet rank0 = Set(0, 1, 2).oneOf()
    nondet rank1 = Set(0, 1, 2).oneOf()
    nondet rank2 = Set(0, 1, 2).oneOf()
    nondet container = Set(-1, 0, 1, 2).oneOf()
    nondet resource = Set(-1, 0, 1, 2).oneOf()
    nondet required = Set(-1, 0, 1, 2).oneOf()
    nondet eligible = Set(true, false).oneOf()
    nondet excluded = Set(true, false).oneOf()
    nondet admin = Set(true, false).oneOf()
    s' = { phase: 0,
           rank0: rank0, rank1: rank1, rank2: rank2,
           container: container, resource: resource, required: required,
           eligible: eligible, excluded: excluded, admin: admin,
           input: {rank0: rank0, rank1: rank1, rank2: rank2,
                   container: container, resource: resource, required: required,
                   eligible: eligible, excluded: excluded, admin: admin},
           effective: -1, granted: false, roleChecked: false, reason: -1 }
  }

  action checkEligibility = all {
    s.phase == 0,
    s' = { ...s, phase: (if (s.eligible) 1 else 3),
           reason: (if (s.eligible) -1 else 1) }
  }
  action checkExclusion = all {
    s.phase == 1,
    s' = { ...s, phase: (if (s.excluded) 3 else 2),
           reason: (if (s.excluded) 2 else -1) }
  }
  action checkRole = all {
    s.phase == 2,
    s' = { ...s, phase: 3, effective: resolvedRole, roleChecked: true,
           granted: s.required != -1 and resolvedRole != -1 and
                    rank(resolvedRole) >= rank(s.required),
           reason: (if (s.required == -1) 3
                    else if (resolvedRole != -1 and
                             rank(resolvedRole) >= rank(s.required)) 0
                    else 4) }
  }
  action done = all { s.phase == 3, s' = s }
  action step = any { checkEligibility, checkExclusion, checkRole, done }

  val inputsFrozen =
    s.rank0 == s.input.rank0 and s.rank1 == s.input.rank1 and
    s.rank2 == s.input.rank2 and s.container == s.input.container and
    s.resource == s.input.resource and s.required == s.input.required and
    s.eligible == s.input.eligible and s.excluded == s.input.excluded and
    s.admin == s.input.admin
  val ineligibleDenied = s.input.eligible or not(s.granted)
  val exclusionDenied = not(s.input.excluded) or not(s.granted)
  val unclassifiedDenied = s.input.required != -1 or not(s.granted)
  val grantedRoleSufficient = not(s.granted) or
    (s.input.required != -1 and s.effective != -1 and
     specRank(s.effective) >= specRank(s.input.required))
  val decisionExact = s.phase != 3 or s.granted == shouldGrant
  val reasonExact = s.phase != 3 or s.reason == shouldReason
  val effectiveIsMaxSource = not(s.roleChecked) or
    (if (sources == Set()) s.effective == -1
     else sources.contains(s.effective) and
          sources.forall(role => specRank(s.effective) >= specRank(role)))
  val eligibilityFirst = s.phase != 1 or s.input.eligible
  val exclusionSecond = s.phase != 2 or (s.input.eligible and not(s.input.excluded))
  val roleStageOnlyAfterGates = s.phase != 3 or
    s.roleChecked == (s.input.eligible and not(s.input.excluded))
  val noRoleBeforeStage =
    if (s.phase == 3) s.roleChecked or s.effective == -1
    else not(s.roleChecked) and s.effective == -1
  val noDecisionBeforeTerminal = s.phase == 3 or
    (not(s.granted) and s.reason == -1)
  val containerNeverLowered = not(s.roleChecked) or s.input.container == -1 or
    specRank(s.effective) >= specRank(s.input.container)
  val adminNeverLowered = not(s.roleChecked) or not(s.input.admin) or
    specRank(s.effective) >= specRank(2)

  // Deliberately false: a valid grant is reachable.
  val noGrant = not(s.granted)
  val noContainerOnlyGrant = not(s.phase == 3 and s.granted and
    s.container != -1 and s.resource == -1 and not(s.admin))
  val noResourceOnlyGrant = not(s.phase == 3 and s.granted and
    s.container == -1 and s.resource != -1 and not(s.admin))
  val noAdminOnlyGrant = not(s.phase == 3 and s.granted and
    s.container == -1 and s.resource == -1 and s.admin)
  val noTieGrant = not(s.phase == 3 and s.granted and
    s.container != -1 and s.resource != -1 and
    s.container != s.resource and
    specRank(s.container) == specRank(s.resource) and not(s.admin))
  val noInsufficientDenial = not(s.phase == 3 and s.roleChecked and
    s.required != -1 and s.effective != -1 and
    rank(s.effective) < rank(s.required) and not(s.granted))
}
