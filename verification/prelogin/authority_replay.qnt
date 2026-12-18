// Finite browser issuance boundary. An anonymous caller may flood twice.
// A registered signature is the replayed authority. Invite, local grant and
// authenticated session are represented as separate authority labels; their
// real SQLite checks live in the service tests, not in this trace replay.
module authority_replay {
  type State = { floods: int, writes: int, accepted: int,
                 lastWrite: bool, authority: int, phase: int }
  // authority: 0 anonymous, 1 signature, 2 invitation,
  // 3 locally audited grant, 4 authenticated session.
  var s: State
  action init = s' = { floods: 0, writes: 0, accepted: 0,
                        lastWrite: false, authority: 0, phase: 0 }
  action flood = all { s.floods < 2,
    s' = { ...s, floods: s.floods + 1, lastWrite: false, authority: 0 } }
  action signature = all { s.phase == 0,
    s' = { ...s, phase: 1, writes: s.writes + 1, accepted: 1,
           lastWrite: true, authority: 1 } }
  action replay = all { s.phase == 1,
    s' = { ...s, phase: 2, lastWrite: false, authority: 0 } }
  action invitation = all { s.phase == 0,
    s' = { ...s, phase: 3, writes: s.writes + 1,
           lastWrite: true, authority: 2 } }
  action grant = all { s.phase == 0,
    s' = { ...s, phase: 4, writes: s.writes + 1,
           lastWrite: true, authority: 3 } }
  action session = all { s.phase == 0,
    s' = { ...s, phase: 5, writes: s.writes + 1,
           lastWrite: true, authority: 4 } }
  action step = any { flood, signature, replay, invitation, grant, session }
  val noAnonymousWrite = not(s.lastWrite) or s.authority != 0
  val oneSignature = s.accepted <= 1
  val signatureWriteHasAuthority = s.accepted == 0 or s.writes >= 1
  val neverFloods = s.floods == 0
  val neverAccepts = s.accepted == 0
}
