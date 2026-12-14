(** [seuil-id-admin], the id service's operator command.

    {v
    seuil-id-admin migrate <database>
    seuil-id-admin revoke-all <database> <subject>
    seuil-id-admin issue-recovery-grant <database> <subject>
    seuil-id-admin issue-onboarding-invitation <database> <subject> <rp-id> <origin>
    v}

    [migrate] opens the database at [<database>] through
    {!Seuil_id_store.Connection.open_} and runs
    {!Seuil_id_store.Schema.migrate} on it: the one way a schema migration
    runs, since the service's own start only checks the version.

    [revoke-all] opens only an existing, current-version database through
    {!Seuil_id_store.Schema.open_for_service}; it never migrates or creates
    one. It atomically revokes every unrevoked stored browser session,
    unrevoked refresh family, and unconsumed authorization code of
    [<subject>] through
    {!Seuil_id_store.Issuance.revoke_all}. The subject and database path are
    host-local operator inputs, not credentials; no token, code or password
    is accepted in argv.

    [issue-recovery-grant] opens only a target regular database owned by the
    caller's effective Unix identity and at the current schema version.  It
    has no principal, method or TTL options: it issues exactly one
    600-second, ["passkey"] enrolment grant for the explicit [<subject>],
    linked to one durable ["host-operator"] audit row.  The command prints
    the plaintext grant alone, once, on standard output only after both rows
    commit; its hash is the only grant value persisted.  It does not redeem
    the grant, register or revoke a credential, or revoke sessions.

    [issue-onboarding-invitation] is a distinct trusted local operation, never a
    recovery grant. Exact configured RP/origin and a valid UTF-8 subject of at
    most 64 bytes are required; any credential history refuses. It uses one
    original five-second monotonic budget and persists only a 600s invitation
    digest. Plaintext is printed once after commit. Possibly committed missing
    output is indeterminate; no retrieval, rotation or automatic second issue.
    It creates no session, credential or application authority.

    Exit code [0] means that [migrate] completed (or found the current
    version), [revoke-all] committed, or an issue command committed and wrote
    its one plaintext output. Code [1] means refusal or failure; the command
    attempts to report the reason on standard error. An output failure can
    follow a durable operation, so code [1] does not prove that no change
    occurred. A newer database is refused and left untouched. Code [2] is
    any other invocation, with the usage attempted on standard error. The
    database path is not a secret, so it is an argument. *)
