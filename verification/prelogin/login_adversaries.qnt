// Bounded login completion model. Invalid signatures for a known credential
// may enter a writer transaction, but they never disable a later holder.
// A forged browser context never enters one. The SQLite trace replay checks
// these concrete actions; other invalid shapes have separate integration tests.
module login_adversaries {
  type State = { invalidAssertions: int, invalidTokens: int,
                 writerBegins: int, accepted: int, lastWriter: bool,
                 lastAction: int, holderEligible: bool, phase: int }
  var s: State
  action init = s' = { invalidAssertions: 0, invalidTokens: 0,
                        writerBegins: 0, accepted: 0, lastWriter: false,
                        lastAction: 0, holderEligible: true, phase: 0 }
  action invalidAssertion = all { s.phase == 0, s.invalidAssertions < 2,
    s' = { ...s, invalidAssertions: s.invalidAssertions + 1,
           writerBegins: s.writerBegins + 1, lastWriter: true,
           lastAction: 1 } }
  // Seven additional invalid assertions cross the historical five-failure
  // boundary without consuming an unbounded number of model steps.
  action invalidAssertionFlood = all { s.phase == 0, s.invalidAssertions <= 1,
    s' = { ...s, invalidAssertions: s.invalidAssertions + 7,
           writerBegins: s.writerBegins + 7, lastWriter: true,
           lastAction: 1 } }
  action invalidTokenFinish = all { s.phase == 0, s.invalidTokens < 2,
    s' = { ...s, invalidTokens: s.invalidTokens + 1,
           lastWriter: false, lastAction: 2 } }
  action invalidTokenFlood = all { s.phase == 0, s.invalidTokens <= 1,
    s' = { ...s, invalidTokens: s.invalidTokens + 7,
           lastWriter: false, lastAction: 2 } }
  action signature = all { s.phase == 0, s.holderEligible,
    s' = { ...s, writerBegins: s.writerBegins + 1,
           accepted: 1, lastWriter: true, lastAction: 3,
           holderEligible: false, phase: 1 } }
  action step = any { invalidAssertion, invalidAssertionFlood,
                      invalidTokenFinish, invalidTokenFlood, signature }
  val holderRemainsEligible = s.phase != 0 or s.holderEligible
  val invalidTokenNeverBeginsWriter = s.lastAction != 2 or not(s.lastWriter)
  val atMostOneAcceptance = s.accepted <= 1
}
