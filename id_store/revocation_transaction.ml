open Connection
let ( let* ) = Result.bind
type counts = { sessions:int; refresh_families:int; authorization_codes:int;
  runner_sessions:int; runner_credentials:int; runner_registrations:int }
let steps c ~subject =
  let* sessions =
    Connection.run c "UPDATE sessions SET revoked = 1 WHERE subject = ?1 AND revoked = 0"
      [Text subject] in
  let* refresh_families = Connection.run c
    "UPDATE refresh_families SET revoked = 1 WHERE subject = ?1 AND revoked = 0" [Text subject] in
  let* authorization_codes = Connection.run c
    "UPDATE authorization_codes SET revoked = 1 WHERE subject = ?1 AND consumed_at IS NULL AND revoked = 0" [Text subject] in
  let* runner_sessions = Connection.run c
    "UPDATE runner_authorization_sessions SET revoked = 1 WHERE registration_id IN (SELECT registration_id FROM runner_registrations WHERE delegator = ?1) AND revoked = 0" [Text subject] in
  let* runner_credentials = Connection.run c
    "UPDATE runner_credentials SET revoked = 1 WHERE registration_id IN (SELECT registration_id FROM runner_registrations WHERE delegator = ?1) AND revoked = 0" [Text subject] in
  let* runner_registrations = Connection.run c
    "UPDATE runner_registrations SET revoked = 1 WHERE delegator = ?1 AND revoked = 0" [Text subject] in
  Ok {sessions;refresh_families;authorization_codes;runner_sessions;runner_credentials;runner_registrations}
