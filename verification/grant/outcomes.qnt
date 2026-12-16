// A causal model of grant issuance under storage faults. Implementations:
// 0 = legacy API, 1 = typed insert with an old transaction adapter
// that hides COMMIT failure, 2 = typed insert with a checked, top-level
// transaction that refuses to join an enclosing transaction.
// Faults: 0 = none, 1 = insert reports no write, 2 = write then raise,
// 3 = COMMIT refused before execution, 4 = enclosing transaction rolls back
// after the issuance call. The rollback rule is an assumption; disposable
// SQLite witnesses check faults 3 and 4 for the concrete adapter.
module grant_issue_outcomes {
  type State = {
    phase: int,
    implementation: int,
    fault: int,
    inTransaction: bool,
    rowVisible: bool,
    rowDurable: bool,
    insertOk: bool,
    txReportedOk: bool,
    returnedSecret: bool
  }
  var s: State

  action init = s' = {
    phase: 0, implementation: 0, fault: 0,
    inTransaction: false, rowVisible: false, rowDurable: false,
    insertOk: false, txReportedOk: false, returnedSecret: false
  }

  action chooseTypedUnchecked = all {
    s.phase == 0, s.implementation == 0,
    s' = { ...s, implementation: 1 }
  }
  action chooseTypedChecked = all {
    s.phase == 0, s.implementation == 0,
    s' = { ...s, implementation: 2 }
  }
  action chooseSilentFailure = all {
    s.phase == 0, s.fault == 0,
    s' = { ...s, fault: 1 }
  }
  action chooseWriteThenRaise = all {
    s.phase == 0, s.fault == 0,
    s' = { ...s, fault: 2 }
  }
  action chooseCommitFailure = all {
    s.phase == 0, s.fault == 0,
    s' = { ...s, fault: 3 }
  }
  action chooseOuterRollback = all {
    s.phase == 0, s.fault == 0,
    s' = { ...s, fault: 4 }
  }

  action begin = all {
    s.phase == 0,
    s' = { ...s, phase: 1,
      inTransaction: s.implementation != 0 and
        not(s.implementation == 2 and s.fault == 4) }
  }
  action insert = all {
    s.phase == 1,
    s' = { ...s, phase: 2,
      rowVisible: s.fault == 0 or s.fault == 2 or s.fault == 3 or
        (s.fault == 4 and s.implementation != 2),
      insertOk: s.fault == 0 or s.fault == 3 or
        (s.fault == 4 and s.implementation != 2) or
        (s.implementation == 0 and s.fault == 1)
    }
  }
  action resolveTransaction = all {
    s.phase == 2,
    s' = { ...s, phase: 3, inTransaction: false,
      rowVisible: if (s.implementation == 0) s.rowVisible
        else s.fault == 0,
      rowDurable: if (s.implementation == 0)
        (s.fault == 0 or s.fault == 2) else s.fault == 0,
      txReportedOk: if (s.implementation == 2) s.fault == 0
        else s.fault == 0 or s.fault == 1 or s.fault == 3 or s.fault == 4
    }
  }
  action returnToCaller = all {
    s.phase == 3,
    s' = { ...s, phase: 4,
      returnedSecret: s.insertOk and s.txReportedOk
    }
  }
  action done = all {
    s.phase == 4,
    s' = s
  }
  action step = any {
    chooseTypedUnchecked, chooseTypedChecked,
    chooseSilentFailure, chooseWriteThenRaise, chooseCommitFailure,
    chooseOuterRollback,
    begin, insert, resolveTransaction, returnToCaller, done
  }

  val checkedSecretHasDurableRow =
    s.implementation != 2 or s.phase != 4 or
    not(s.returnedSecret) or s.rowDurable
  val checkedDenialHasNoDurableRow =
    s.implementation != 2 or s.phase != 4 or
    s.returnedSecret or not(s.rowDurable)
  val checkedCommitFailureHasNoSecret =
    s.implementation != 2 or s.fault != 3 or
    not(s.returnedSecret)
  val checkedNestedHasNoSecret =
    s.implementation != 2 or s.fault != 4 or
    not(s.returnedSecret)
  val noEarlySecret = s.phase == 4 or not(s.returnedSecret)

  // Reachability controls deliberately violated by the four relevant paths.
  val noLegacySilentPhantom =
    not(s.phase == 4 and s.implementation == 0 and s.fault == 1 and
      s.returnedSecret and not(s.rowDurable))
  val noLegacyDeniedRow =
    not(s.phase == 4 and s.implementation == 0 and s.fault == 2 and
      not(s.returnedSecret) and s.rowDurable)
  val noUncheckedCommitPhantom =
    not(s.phase == 4 and s.implementation == 1 and s.fault == 3 and
      s.returnedSecret and not(s.rowDurable))
  val noUncheckedNestedPhantom =
    not(s.phase == 4 and s.implementation == 1 and s.fault == 4 and
      s.returnedSecret and not(s.rowDurable))
  val noCheckedSuccess =
    not(s.phase == 4 and s.implementation == 2 and s.fault == 0 and
      s.returnedSecret and s.rowDurable)
}
