let create = Integration_fixture.create
let add = Integration_fixture.add
let revoke ~path ~id =
  Integration_fixture.set_grant_revoked ~path ~id true
