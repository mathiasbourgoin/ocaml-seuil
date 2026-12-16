// Finite abstraction of the rollback/quarantine decision.
// A probe proves transaction end only when an empty BEGIN and its cleanup
// ROLLBACK both succeed. The paired OCaml fixture drives each modeled mode
// through the public sqlite3 binding using a test-only fault shim.
module sqlite_rollback_quarantine {
  type State = {
    phase: int,
    mode: int,
    sqliteActive: bool,
    rollbackFailed: bool,
    probeEnded: bool,
    quarantined: bool,
    laterSqlAllowed: bool
  }
  var s: State

  // 0: rollback succeeds; 1: failure leaves the transaction active;
  // 2: SQLite auto-rolled back before the error; 3: probe cannot establish
  // transaction end (BEGIN or its empty-transaction cleanup fails);
  // 4: rollback reports success while SQLite is still in a transaction.
  action init = s' = {
    phase: 0, mode: 0, sqliteActive: false, rollbackFailed: false,
    probeEnded: false,
    quarantined: false, laterSqlAllowed: false
  }
  action chooseActiveFailure = all { s.phase == 0, s.mode == 0,
    s' = { ...s, mode: 1 } }
  action chooseAutomaticRollback = all { s.phase == 0, s.mode == 0,
    s' = { ...s, mode: 2 } }
  action chooseUnknownState = all { s.phase == 0, s.mode == 0,
    s' = { ...s, mode: 3 } }
  action chooseFalseSuccess = all { s.phase == 0, s.mode == 0,
    s' = { ...s, mode: 4 } }
  action begin = all { s.phase == 0,
    s' = { ...s, phase: 1, sqliteActive: true } }
  action rollback = all { s.phase == 1,
    s' = { ...s, phase: 2,
      sqliteActive: s.mode == 1 or s.mode == 4,
      rollbackFailed: s.mode != 0 and s.mode != 4 } }
  action probe = all { s.phase == 2,
    s' = { ...s, phase: 3,
      // BEGIN and the empty-transaction cleanup both succeed in these two
      // modes. A failed stage of the probe maps to mode 3.
      probeEnded: s.mode == 0 or s.mode == 2 } }
  action inspectAndQuarantine = all { s.phase == 3,
    s' = { ...s, phase: 4,
      // Unknown is unsafe even if SQLite has already rolled back. This flag
      // means unusable: a successful close also leaves it true in the model.
      quarantined: not(s.probeEnded) } }
  action laterStatement = all { s.phase == 4,
    s' = { ...s, phase: 5,
      laterSqlAllowed: not(s.quarantined) } }
  action done = all { s.phase == 5, s' = s }
  action step = any {
    chooseActiveFailure, chooseAutomaticRollback, chooseUnknownState,
    chooseFalseSuccess,
    begin, rollback, probe, inspectAndQuarantine, laterStatement, done
  }

  val activeFailureCannotReuse = not(s.phase == 5 and s.mode == 1) or
    not(s.laterSqlAllowed)
  val unknownFailureCannotReuse = not(s.phase == 5 and s.mode == 3) or
    not(s.laterSqlAllowed)
  val falseSuccessCannotReuse = not(s.phase == 5 and s.mode == 4) or
    not(s.laterSqlAllowed)
  val successfulRollbackCanReuse = not(s.phase == 5 and s.mode == 0) or
    s.laterSqlAllowed
  val automaticRollbackCanReuse = not(s.phase == 5 and s.mode == 2) or
    s.laterSqlAllowed
  val noActiveUnquarantinedFailure = not(s.phase >= 4 and
    s.rollbackFailed and s.sqliteActive) or s.quarantined
  val noActiveUnquarantinedSuccess = not(s.phase >= 4 and
    not(s.rollbackFailed) and s.sqliteActive) or s.quarantined

  // Each is deliberately false on a reachable path.
  val noActiveFailure = not(s.phase == 5 and s.mode == 1)
  val noAutomaticRollback = not(s.phase == 5 and s.mode == 2)
  val noUnknownState = not(s.phase == 5 and s.mode == 3)
  val noFalseSuccess = not(s.phase == 5 and s.mode == 4)
}
