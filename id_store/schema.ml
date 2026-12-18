(* Versioned SQLite schema. See schema.mli. *)

(* Each migration is the version it reaches and the statements that reach it
   from the one below. Version 1 stores credentials,
   browser sessions, authorization codes, refresh families and their tokens,
   pre-registered clients, and challenges. A session, an authorization code,
   a refresh token, a challenge and a client secret are stored as their hash
   only (Law #6). The single-use rows — codes, refresh tokens and challenges
   — carry a consumed_at that is NULL until Single_use consumes them.
   A credential row is any login method's — a passkey, or a
   secret-bearing method found by the hash of its secret (lookup_hash) —
   and invitations, the pending credentials they register and enrolment
   grants are the rows seuil's redemption and enrolment-grant storage
   signatures need; an invitation and a grant are
   keyed on their secret's hash too. Version 2 adds the explicit revocation
   state of an unconsumed authorization code, so the host-local revoke-all
   command can deny it without pretending it was consumed.
   Version 3 adds the audit row linked to each bounded local recovery grant:
   it carries the fixed local actor, the explicitly selected
   subject, method and timestamps, never the plaintext grant. Version 6 adds
   hash-only pre-login browser contexts; creation limits are checked against
   these durable rows. Version 7 reserves the durable recovery clock and
   ceremony/audit state. Its legacy grants are invalidated in the same
   migration transaction, before the version advances. Version 8 adds immutable
   operator-approved runner bindings, hash-only credential status and fixed
   durable audit facts; it issues no token and changes no browser logout.
   Version 18 adds a nullable sealed-browser scope digest to enrolment
   contexts; legacy in-process contexts retain NULL. *)
let migrations =
  [
    ( 1,
      [
        {|CREATE TABLE schema_version (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            version INTEGER NOT NULL
          ) STRICT|};
        {|CREATE TABLE clients (
            client_id TEXT PRIMARY KEY,
            redirect_uris TEXT NOT NULL,
            secret_hash BLOB
          ) STRICT|};
        {|CREATE TABLE credentials (
            credential_id BLOB PRIMARY KEY,
            subject TEXT NOT NULL,
            method TEXT NOT NULL,
            public_key BLOB NOT NULL,
            sign_count INTEGER NOT NULL,
            lookup_hash BLOB UNIQUE,
            expires_at REAL,
            active INTEGER NOT NULL DEFAULT 1
          ) STRICT|};
        {|CREATE TABLE sessions (
            session_hash BLOB PRIMARY KEY,
            subject TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            absolute_expiry INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
          ) STRICT|};
        {|CREATE TABLE authorization_codes (
            code_hash BLOB PRIMARY KEY,
            client_id TEXT NOT NULL REFERENCES clients (client_id),
            subject TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            code_challenge TEXT NOT NULL,
            scope TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            consumed_at INTEGER
          ) STRICT|};
        {|CREATE TABLE challenges (
            challenge_hash BLOB PRIMARY KEY,
            binding BLOB NOT NULL,
            issued_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            consumed_at INTEGER
          ) STRICT|};
        {|CREATE TABLE refresh_families (
            family_id BLOB PRIMARY KEY,
            client_id TEXT NOT NULL REFERENCES clients (client_id),
            subject TEXT NOT NULL,
            scope TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
          ) STRICT|};
        {|CREATE TABLE refresh_tokens (
            token_hash BLOB PRIMARY KEY,
            family_id BLOB NOT NULL REFERENCES refresh_families (family_id),
            generation INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            consumed_at INTEGER,
            UNIQUE (family_id, generation)
          ) STRICT|};
        {|CREATE TABLE invitations (
            invitation_hash BLOB PRIMARY KEY,
            expires_at REAL NOT NULL,
            role_name TEXT NOT NULL,
            scopes TEXT NOT NULL,
            redeemed INTEGER NOT NULL DEFAULT 0
          ) STRICT|};
        {|CREATE TABLE pending_credentials (
            pending_id INTEGER PRIMARY KEY,
            scopes TEXT NOT NULL
          ) STRICT|};
        {|CREATE TABLE enrolment_grants (
            grant_hash BLOB PRIMARY KEY,
            subject TEXT NOT NULL,
            method TEXT NOT NULL,
            expires_at TEXT,
            redeemed INTEGER NOT NULL DEFAULT 0
          ) STRICT|};
      ] );
    ( 2,
      [
        {|ALTER TABLE authorization_codes ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0|};
      ] );
    ( 3,
      [
        {|CREATE TABLE recovery_audit (
            grant_hash BLOB PRIMARY KEY REFERENCES enrolment_grants (grant_hash),
            actor TEXT NOT NULL CHECK (actor = 'host-operator'),
            subject TEXT NOT NULL CHECK (length(subject) > 0),
            method TEXT NOT NULL CHECK (method = 'passkey'),
            issued_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
          ) STRICT|};
      ] );
    ( 4,
      [
        {|CREATE TABLE webauthn_challenges (
            challenge_hash BLOB PRIMARY KEY CHECK (length(challenge_hash) = 32),
            rp_id TEXT NOT NULL CHECK (length(rp_id) > 0),
            origin TEXT NOT NULL CHECK (length(origin) > 0),
            require_uv INTEGER NOT NULL CHECK (require_uv IN (0, 1)),
            issued_at REAL NOT NULL,
            expires_at REAL NOT NULL CHECK (expires_at > issued_at),
            consumed_at REAL
          ) STRICT|};
      ] );
    ( 5,
      [
        {|ALTER TABLE sessions ADD COLUMN csrf_hash BLOB CHECK (csrf_hash IS NULL OR length(csrf_hash) = 32)|};
      ] );
    ( 6,
      [
        {|CREATE TABLE prelogin_contexts (
            handle_hash BLOB PRIMARY KEY CHECK (length(handle_hash) = 32),
            csrf_hash BLOB NOT NULL CHECK (length(csrf_hash) = 32),
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
            challenge_hash BLOB CHECK (challenge_hash IS NULL OR length(challenge_hash) = 32),
            consumed_at INTEGER
          ) STRICT|};
      ] );
    ( 7,
      [
        {|CREATE TABLE recovery_clock (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            high_water_us INTEGER NOT NULL CHECK (high_water_us >= 0)
          ) STRICT|};
        {|CREATE TABLE enrolment_contexts (
            handle_hash BLOB PRIMARY KEY CHECK (length(handle_hash) = 32),
            grant_hash BLOB NOT NULL REFERENCES enrolment_grants (grant_hash) CHECK (length(grant_hash) = 32),
            challenge_hash BLOB NOT NULL UNIQUE REFERENCES webauthn_challenges (challenge_hash)
              CHECK (length(challenge_hash) = 32),
            subject TEXT NOT NULL CHECK (length(subject) > 0),
            rp_id TEXT NOT NULL CHECK (length(rp_id) > 0),
            origin TEXT NOT NULL CHECK (length(origin) > 0),
            require_uv INTEGER NOT NULL CHECK (require_uv = 1),
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL CHECK (expires_at > created_at),
            closed_at REAL,
            close_reason TEXT CHECK (close_reason IN ('expired', 'redeemed', 'cancelled')),
            CHECK ((closed_at IS NULL AND close_reason IS NULL) OR
                   (closed_at IS NOT NULL AND close_reason IS NOT NULL AND closed_at >= created_at))
          ) STRICT|};
        {|CREATE UNIQUE INDEX one_open_enrolment_context_per_grant
          ON enrolment_contexts (grant_hash) WHERE closed_at IS NULL|};
        {|CREATE TABLE recovery_redemptions (
            grant_hash BLOB PRIMARY KEY REFERENCES enrolment_grants (grant_hash) CHECK (length(grant_hash) = 32),
            context_hash BLOB NOT NULL UNIQUE REFERENCES enrolment_contexts (handle_hash)
              CHECK (length(context_hash) = 32),
            subject TEXT NOT NULL CHECK (length(subject) > 0),
            method TEXT NOT NULL CHECK (method = 'passkey'),
            actor TEXT NOT NULL CHECK (actor = 'host-operator'),
            committed_at REAL NOT NULL
          ) STRICT|};
        {|CREATE TABLE recovery_migration_invalidations (
            grant_hash BLOB PRIMARY KEY REFERENCES enrolment_grants (grant_hash) CHECK (length(grant_hash) = 32),
            target_schema_version INTEGER NOT NULL CHECK (target_schema_version = 7)
          ) STRICT|};
      ] );
    ( 8,
      [
        {|CREATE TABLE runner_registrations (
            registration_id TEXT PRIMARY KEY,
            issuer TEXT NOT NULL, client_id TEXT NOT NULL, delegator TEXT NOT NULL,
            runner_id TEXT NOT NULL, audience TEXT NOT NULL, scopes TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
            UNIQUE (issuer, client_id, delegator, runner_id, audience)
          ) STRICT|};
        {|CREATE TABLE runner_credentials (
            registration_id TEXT NOT NULL REFERENCES runner_registrations (registration_id),
            jti_hash BLOB NOT NULL UNIQUE CHECK (length(jti_hash) = 32),
            issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
            expires_at INTEGER NOT NULL CHECK (expires_at > issued_at AND expires_at - issued_at <= 300),
            scopes TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
            PRIMARY KEY (registration_id, jti_hash)
          ) STRICT|};
        {|CREATE TABLE runner_audit (
            id INTEGER PRIMARY KEY,
            registration_id TEXT NOT NULL REFERENCES runner_registrations (registration_id),
            actor TEXT NOT NULL CHECK (actor = 'host-operator'),
            event TEXT NOT NULL CHECK (event IN ('registered', 'credential-recorded', 'credential-revoked', 'registration-revoked')),
            jti_hash BLOB CHECK (jti_hash IS NULL OR length(jti_hash) = 32)
          ) STRICT|};
      ] );
    ( 9,
      [
        {|CREATE TABLE owner_bootstrap_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            subject TEXT NOT NULL CHECK (length(subject) > 0),
            rp_id TEXT NOT NULL CHECK (length(rp_id) > 0),
            origin TEXT NOT NULL CHECK (length(origin) > 0),
            closed_at INTEGER,
            close_reason TEXT CHECK (close_reason IN ('registered', 'preexisting-credential')),
            CHECK ((closed_at IS NULL AND close_reason IS NULL) OR
                   (closed_at IS NOT NULL AND closed_at >= 0 AND close_reason IS NOT NULL))
          ) STRICT|};
        {|CREATE TABLE owner_bootstrap_pending (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            grant_hash BLOB NOT NULL UNIQUE REFERENCES enrolment_grants (grant_hash)
              CHECK (length(grant_hash) = 32),
            binding_hash BLOB NOT NULL CHECK (length(binding_hash) = 32),
            csrf_hash BLOB NOT NULL CHECK (length(csrf_hash) = 32),
            context_hash BLOB UNIQUE REFERENCES enrolment_contexts (handle_hash)
              CHECK (context_hash IS NULL OR length(context_hash) = 32),
            issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
            expires_at INTEGER NOT NULL CHECK (expires_at > issued_at AND expires_at - issued_at <= 600),
            terminal_at INTEGER,
            terminal_reason TEXT CHECK (terminal_reason IN ('expired', 'restart-invalidated', 'registered')),
            CHECK ((terminal_at IS NULL AND terminal_reason IS NULL) OR
                   (terminal_at IS NOT NULL AND terminal_at >= issued_at AND terminal_reason IS NOT NULL))
          ) STRICT|};
        {|CREATE TABLE owner_bootstrap_audit (
            id INTEGER PRIMARY KEY,
            grant_hash BLOB NOT NULL REFERENCES enrolment_grants (grant_hash)
              CHECK (length(grant_hash) = 32),
            event TEXT NOT NULL CHECK (event IN ('approved', 'expired', 'restart-invalidated', 'registered')),
            observed_at INTEGER NOT NULL CHECK (observed_at >= 0)
          ) STRICT|};
      ] );
    ( 10,
      [
        {|CREATE TABLE runner_authorization_sessions (
            sid_hash BLOB PRIMARY KEY CHECK (length(sid_hash) = 32),
            registration_id TEXT NOT NULL REFERENCES runner_registrations (registration_id),
            jti_hash BLOB NOT NULL UNIQUE REFERENCES runner_credentials (jti_hash)
              CHECK (length(jti_hash) = 32),
            authorized_at INTEGER NOT NULL CHECK (authorized_at >= 0),
            revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
          ) STRICT|};
        {|CREATE TABLE runner_issuance_audit (
            id INTEGER PRIMARY KEY,
            registration_id TEXT NOT NULL REFERENCES runner_registrations (registration_id),
            jti_hash BLOB NOT NULL REFERENCES runner_credentials (jti_hash)
              CHECK (length(jti_hash) = 32),
            event TEXT NOT NULL CHECK (event = 'credential-issued'),
            observed_at INTEGER NOT NULL CHECK (observed_at >= 0)
          ) STRICT|};
      ] );
    ( 11,
      [
        {|CREATE TABLE runner_activation_floors (
            issuer TEXT NOT NULL CHECK (length(issuer) BETWEEN 1 AND 255),
            audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 255),
            runner_id TEXT NOT NULL CHECK (length(runner_id) BETWEEN 1 AND 128),
            floor INTEGER NOT NULL CHECK (floor > 0),
            digest BLOB NOT NULL CHECK (length(digest) = 32),
            observed_at INTEGER NOT NULL CHECK (observed_at >= 0),
            PRIMARY KEY (issuer, audience, runner_id)
          ) STRICT|};
        {|CREATE TABLE runner_activation_attempts (
            attempt_id BLOB PRIMARY KEY CHECK (length(attempt_id) = 16),
            registration_id TEXT NOT NULL REFERENCES runner_registrations (registration_id),
            issuer TEXT NOT NULL CHECK (length(issuer) BETWEEN 1 AND 255),
            audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 255),
            runner_id TEXT NOT NULL CHECK (length(runner_id) BETWEEN 1 AND 128),
            jti_hash BLOB NOT NULL REFERENCES runner_credentials (jti_hash)
              CHECK (length(jti_hash) = 32),
            sid_hash BLOB NOT NULL REFERENCES runner_authorization_sessions (sid_hash)
              CHECK (length(sid_hash) = 32),
            resource TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 128),
            incarnation TEXT NOT NULL CHECK (length(incarnation) BETWEEN 1 AND 128),
            epoch INTEGER NOT NULL CHECK (epoch > 0),
            predecessor INTEGER NOT NULL CHECK (predecessor >= 0 AND predecessor < epoch),
            predecessor_digest BLOB NOT NULL CHECK (length(predecessor_digest) = 32),
            digest BLOB NOT NULL CHECK (length(digest) = 32),
            state TEXT NOT NULL CHECK (state IN ('prepared', 'active', 'terminal')),
            prepared_at INTEGER NOT NULL CHECK (prepared_at >= 0),
            activated_at INTEGER CHECK (activated_at >= prepared_at),
            terminal_at INTEGER CHECK (terminal_at >= prepared_at),
            CHECK ((state = 'prepared' AND activated_at IS NULL AND terminal_at IS NULL) OR
                   (state = 'active' AND activated_at IS NOT NULL AND terminal_at IS NULL) OR
                   (state = 'terminal' AND terminal_at IS NOT NULL)),
            UNIQUE (issuer, audience, runner_id, epoch)
          ) STRICT|};
        {|CREATE TABLE runner_activation_audit (
            id INTEGER PRIMARY KEY,
            attempt_id BLOB NOT NULL REFERENCES runner_activation_attempts (attempt_id)
              CHECK (length(attempt_id) = 16),
            event TEXT NOT NULL CHECK (event IN ('prepared', 'active', 'terminal')),
            observed_at INTEGER NOT NULL CHECK (observed_at >= 0)
          ) STRICT|};
      ] );
    ( 12,
      [
        {|CREATE TABLE owner_replacement_config (
           id INTEGER PRIMARY KEY CHECK (id = 1), subject TEXT NOT NULL,
           rp_id TEXT NOT NULL, origin TEXT NOT NULL,
           custody_epoch INTEGER NOT NULL CHECK (custody_epoch > 0),
           next_operation INTEGER NOT NULL CHECK (next_operation >= 0)
         ) STRICT|};
        {|CREATE TABLE owner_replacement_attempts (
           operation_id INTEGER PRIMARY KEY CHECK (operation_id > 0),
           custody_epoch INTEGER NOT NULL CHECK (custody_epoch > 0),
           prepared_at INTEGER NOT NULL CHECK (prepared_at >= 0),
           stage TEXT NOT NULL CHECK (stage IN ('prepared','approved','begun','completed','terminal')),
           grant_hash BLOB UNIQUE REFERENCES enrolment_grants(grant_hash) CHECK (length(grant_hash) = 32),
           old_set_digest BLOB CHECK (length(old_set_digest) = 32),
           binding_hash BLOB CHECK (length(binding_hash) = 32),
           csrf_hash BLOB CHECK (length(csrf_hash) = 32),
           context_hash BLOB REFERENCES enrolment_contexts(handle_hash) CHECK (length(context_hash) = 32),
           issued_at INTEGER CHECK (issued_at >= prepared_at),
           expires_at INTEGER CHECK (expires_at = issued_at + 600),
           terminal_at INTEGER CHECK (terminal_at >= prepared_at),
           terminal_reason TEXT CHECK (terminal_reason IN ('completed','expired','cancelled','custody-replaced')),
           CHECK ((stage = 'prepared' AND grant_hash IS NULL AND old_set_digest IS NULL
             AND binding_hash IS NULL AND csrf_hash IS NULL AND context_hash IS NULL
             AND issued_at IS NULL AND expires_at IS NULL AND terminal_at IS NULL AND terminal_reason IS NULL)
             OR (stage IN ('approved','begun') AND grant_hash IS NOT NULL AND old_set_digest IS NOT NULL
             AND binding_hash IS NOT NULL AND csrf_hash IS NOT NULL AND issued_at IS NOT NULL
             AND expires_at IS NOT NULL AND terminal_at IS NULL AND terminal_reason IS NULL
             AND (stage = 'approved' OR context_hash IS NOT NULL))
             OR (stage IN ('completed','terminal') AND terminal_at IS NOT NULL AND terminal_reason IS NOT NULL))
         ) STRICT|};
        {|CREATE UNIQUE INDEX owner_replacement_one_pending ON owner_replacement_attempts ((1))
           WHERE stage IN ('prepared','approved','begun')|};
        {|CREATE TABLE owner_replacement_old_credentials (
           operation_id INTEGER NOT NULL REFERENCES owner_replacement_attempts(operation_id),
           credential_id BLOB NOT NULL REFERENCES credentials(credential_id),
           public_key_digest BLOB NOT NULL CHECK (length(public_key_digest) = 32),
           PRIMARY KEY (operation_id, credential_id)
         ) STRICT|};
        {|CREATE TABLE owner_replacement_audit (
           id INTEGER PRIMARY KEY,
           operation_id INTEGER NOT NULL REFERENCES owner_replacement_attempts(operation_id),
           custody_epoch INTEGER NOT NULL CHECK (custody_epoch > 0),
           event TEXT NOT NULL CHECK (event IN ('prepared','approved','begun','completed','expired','cancelled','custody-replaced')),
           observed_at INTEGER NOT NULL CHECK (observed_at >= 0),
           old_passkeys INTEGER, sessions INTEGER, refresh_families INTEGER,
           authorization_codes INTEGER, runner_sessions INTEGER,
           runner_credentials INTEGER, runner_registrations INTEGER,
           active_passkeys INTEGER
         ) STRICT|};
      ] );
    (13, Runner_activation_schema.online_statements);
    ( 14,
      [
        {|CREATE TABLE owner_passkey_add_operations (
        operation_hash BLOB PRIMARY KEY CHECK (length(operation_hash) = 32),
        custody_hash BLOB NOT NULL CHECK (length(custody_hash) = 32),
        binding_hash BLOB NOT NULL CHECK (length(binding_hash) = 32),
        session_hash BLOB NOT NULL REFERENCES sessions(session_hash),
        csrf_hash BLOB NOT NULL CHECK (length(csrf_hash) = 32),
        subject TEXT NOT NULL, rp_id TEXT NOT NULL, origin TEXT NOT NULL,
        assertion_challenge_hash BLOB NOT NULL REFERENCES webauthn_challenges(challenge_hash),
        registration_challenge_hash BLOB REFERENCES webauthn_challenges(challenge_hash),
        assertion_credential_id BLOB, assertion_key_digest BLOB,
        stage TEXT NOT NULL CHECK (stage IN ('assertion','registration','completed','closed')),
        created_at REAL NOT NULL, expires_at REAL NOT NULL,
        registration_expires_at REAL, terminal_at REAL, completed_credential_id BLOB,
        CHECK (expires_at > created_at),
        CHECK ((stage IN ('completed','closed')) = (terminal_at IS NOT NULL))
      ) STRICT|};
        {|CREATE UNIQUE INDEX owner_passkey_add_one_pending ON owner_passkey_add_operations (subject)
        WHERE stage IN ('assertion','registration')|};
      ] );
  ]

let onboarding_migration =
  (15, [
    {|CREATE TABLE onboarding_invitations (
      invitation_hash BLOB PRIMARY KEY CHECK(length(invitation_hash)=32),
      profile_hash BLOB NOT NULL CHECK(length(profile_hash)=32),
      subject TEXT NOT NULL, rp_id TEXT NOT NULL, origin TEXT NOT NULL,
      issuer TEXT NOT NULL CHECK(issuer='host-operator'),
      issued_at REAL NOT NULL, expires_at REAL NOT NULL,
      consumed_at REAL, CHECK(expires_at>issued_at)
    ) STRICT|};
    {|CREATE INDEX onboarding_invitation_profile_expiry
      ON onboarding_invitations(profile_hash,expires_at)|};
    {|CREATE TABLE onboarding_operations (
      operation_hash BLOB PRIMARY KEY CHECK(length(operation_hash)=32),
      binding_hash BLOB NOT NULL CHECK(length(binding_hash)=32),
      browser_hash BLOB NOT NULL CHECK(length(browser_hash)=32),
      csrf_hash BLOB NOT NULL CHECK(length(csrf_hash)=32),
      custody_hash BLOB NOT NULL CHECK(length(custody_hash)=32),
      invitation_hash BLOB NOT NULL REFERENCES onboarding_invitations(invitation_hash),
      profile_hash BLOB NOT NULL CHECK(length(profile_hash)=32),
      subject TEXT NOT NULL, rp_id TEXT NOT NULL, origin TEXT NOT NULL,
      challenge_hash BLOB NOT NULL REFERENCES webauthn_challenges(challenge_hash),
      created_at REAL NOT NULL, expires_at REAL NOT NULL,
      phase_expires_at REAL NOT NULL,
      stage TEXT NOT NULL CHECK(stage IN ('registration','completed','closed')),
      terminal_at REAL, completed_credential_id BLOB,
      CHECK(expires_at>created_at), CHECK(phase_expires_at>created_at),
      CHECK((stage IN ('completed','closed'))=(terminal_at IS NOT NULL))
    ) STRICT|};
    {|CREATE UNIQUE INDEX onboarding_one_pending_invitation
      ON onboarding_operations(invitation_hash) WHERE stage='registration'|};
    {|CREATE INDEX onboarding_operation_profile_time
      ON onboarding_operations(profile_hash,created_at)|};
  ])

(* Consumer admission has its own invitation/operation tables.  In particular,
   migration never changes the v15 operator issuer constraint or the foreign
   keys of populated operator operations. *)
let consumer_onboarding_migration =
  (16, [
    {|CREATE TABLE consumer_onboarding_invitations (
      invitation_hash BLOB PRIMARY KEY CHECK(length(invitation_hash)=32),
      profile_hash BLOB NOT NULL CHECK(length(profile_hash)=32),
      subject TEXT NOT NULL UNIQUE, rp_id TEXT NOT NULL, origin TEXT NOT NULL,
      issuer TEXT NOT NULL CHECK(issuer='consumer-admission'),
      issued_at REAL NOT NULL, expires_at REAL NOT NULL,
      consumed_at REAL, CHECK(expires_at>issued_at)
    ) STRICT|};
    {|CREATE INDEX consumer_onboarding_invitation_profile_expiry
      ON consumer_onboarding_invitations(profile_hash,expires_at)|};
    {|CREATE TABLE consumer_onboarding_operations (
      operation_hash BLOB PRIMARY KEY CHECK(length(operation_hash)=32),
      binding_hash BLOB NOT NULL CHECK(length(binding_hash)=32),
      browser_hash BLOB NOT NULL CHECK(length(browser_hash)=32),
      csrf_hash BLOB NOT NULL CHECK(length(csrf_hash)=32),
      custody_hash BLOB NOT NULL CHECK(length(custody_hash)=32),
      invitation_hash BLOB NOT NULL REFERENCES consumer_onboarding_invitations(invitation_hash),
      profile_hash BLOB NOT NULL CHECK(length(profile_hash)=32),
      subject TEXT NOT NULL, rp_id TEXT NOT NULL, origin TEXT NOT NULL,
      challenge_hash BLOB NOT NULL REFERENCES webauthn_challenges(challenge_hash),
      created_at REAL NOT NULL, expires_at REAL NOT NULL,
      phase_expires_at REAL NOT NULL,
      stage TEXT NOT NULL CHECK(stage IN ('registration','completed','closed')),
      terminal_at REAL, completed_credential_id BLOB,
      CHECK(expires_at>created_at), CHECK(phase_expires_at>created_at),
      CHECK((stage IN ('completed','closed'))=(terminal_at IS NOT NULL))
    ) STRICT|};
    {|CREATE UNIQUE INDEX consumer_onboarding_one_pending_invitation
      ON consumer_onboarding_operations(invitation_hash) WHERE stage='registration'|};
    {|CREATE INDEX consumer_onboarding_operation_profile_time
      ON consumer_onboarding_operations(profile_hash,created_at)|};
    {|CREATE TABLE consumer_onboarding_provenance (
      subject TEXT PRIMARY KEY,
      profile_hash BLOB NOT NULL CHECK(length(profile_hash)=32),
      issuer TEXT NOT NULL CHECK(issuer='consumer-admission'),
      first_credential_id BLOB NOT NULL UNIQUE REFERENCES credentials(credential_id),
      registered_at REAL NOT NULL
    ) STRICT|};
  ])

let consumed_scope_migration =
  (17, [
    {|CREATE TABLE consumed_prelogin_scopes (
      scope_hash BLOB PRIMARY KEY CHECK(length(scope_hash)=32),
      key_id BLOB NOT NULL CHECK(length(key_id)=16),
      expires_mono_ns BLOB NOT NULL CHECK(length(expires_mono_ns)=8)
    ) STRICT|};
  ])

let enrolment_scope_migration =
  (18, [
    {|ALTER TABLE enrolment_contexts ADD COLUMN browser_scope_hash BLOB
      CHECK(browser_scope_hash IS NULL OR length(browser_scope_hash)=32)|};
    {|ALTER TABLE runner_issuance_audit ADD COLUMN browser_session_hash BLOB
      CHECK(browser_session_hash IS NULL OR length(browser_session_hash)=32)|};
    {|CREATE INDEX runner_issuance_browser_session_time
      ON runner_issuance_audit(browser_session_hash, observed_at)|};
  ])

let stateless_browser_migration =
  (19, [
    {|DROP TABLE prelogin_contexts|};
  ])

let migrations = migrations @
  [onboarding_migration; consumer_onboarding_migration; consumed_scope_migration;
   enrolment_scope_migration; stateless_browser_migration]

let current_version =
  List.fold_left (fun highest (version, _) -> max highest version) 0 migrations

type refusal =
  | Absent of { expected : int }
  | Older of { stored : int; expected : int }
  | Newer of { stored : int; expected : int }
  | Malformed of string
  | Unavailable of Connection.error

let migrate_command = "seuil-id-admin migrate <database>"

let refusal_message = function
  | Absent { expected } ->
      Printf.sprintf
        "the database has no schema_version (absent), and this binary expects \
         version %d — older: run the migrate command (%s)"
        expected migrate_command
  | Older { stored; expected } ->
      Printf.sprintf
        "schema_version %d is below this binary's %d — older: run the migrate \
         command (%s)"
        stored expected migrate_command
  | Newer { stored; expected } ->
      Printf.sprintf
        "schema_version %d is above this binary's %d — newer: refuse \
         (restore/downgrade mismatch): the database was written by a later \
         binary; run that binary, or restore the backup that matches this one"
        stored expected
  | Malformed what ->
      Printf.sprintf "schema_version holds %s, not exactly one version: refused"
        what
  | Unavailable e -> Connection.error_message e

let ( let* ) = Result.bind
let unavailable = function Ok v -> Ok v | Error e -> Error (Unavailable e)

let stored_version c =
  let* tables =
    unavailable
      (Connection.query c
         "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = \
          'schema_version'")
  in
  match tables with
  | [ [ Some "0" ] ] -> Ok None
  | _ -> (
      let* rows =
        unavailable (Connection.query c "SELECT version FROM schema_version")
      in
      match rows with
      | [ [ Some text ] ] -> (
          match int_of_string_opt text with
          | Some version -> Ok (Some version)
          | None -> Error (Malformed (Printf.sprintf "the value %S" text)))
      | rows -> Error (Malformed (Printf.sprintf "%d rows" (List.length rows))))

let check c =
  let* stored = stored_version c in
  match stored with
  | None -> Error (Absent { expected = current_version })
  | Some stored ->
      if stored = current_version then Ok ()
      else if stored > current_version then
        Error (Newer { stored; expected = current_version })
      else if stored < current_version then
        Error (Older { stored; expected = current_version })
      else Error (Malformed (string_of_int stored))

type migrated = { from_version : int option; to_version : int }

let rec each f = function
  | [] -> Ok ()
  | x :: rest -> ( match f x with Ok () -> each f rest | Error e -> Error e)

let exec c sql = unavailable (Connection.exec c sql)

(* A v6 audit time was a signed second count. SQLite arithmetic can silently
   promote overflowing integer multiplication to REAL, so parse and bound it
   in OCaml before storing integer microseconds. This runs under migrate's
   BEGIN IMMEDIATE, including on a fresh database. *)
let seed_recovery_clock c =
  let* rows =
    unavailable (Connection.query c "SELECT issued_at FROM recovery_audit")
  in
  let rec maximum highest = function
    | [] -> Ok highest
    | [ Some raw ] :: rest -> (
        match int_of_string_opt raw with
        | Some seconds when seconds >= 0 && seconds <= max_int / 1_000_000 ->
            maximum (max highest seconds) rest
        | _ -> Error (Malformed "an invalid recovery_audit.issued_at"))
    | _ -> Error (Malformed "an invalid recovery_audit.issued_at")
  in
  let* seconds = maximum 0 rows in
  let* changed =
    unavailable
      (Connection.run c
         "INSERT INTO recovery_clock (id, high_water_us) VALUES (1, ?1)"
         [ Int (seconds * 1_000_000) ])
  in
  if changed = 1 then Ok () else Error (Malformed "the recovery clock seed")

let invalidate_legacy_recovery_grants c =
  let* () =
    exec c
      {|INSERT INTO recovery_migration_invalidations (grant_hash, target_schema_version)
        SELECT g.grant_hash, 7 FROM enrolment_grants AS g
        INNER JOIN recovery_audit AS a ON a.grant_hash = g.grant_hash
        WHERE g.redeemed = 0|}
  in
  exec c
    {|UPDATE enrolment_grants SET redeemed = 1
      WHERE redeemed = 0 AND grant_hash IN (SELECT grant_hash FROM recovery_migration_invalidations)|}

let finish_migration c version =
  if version = 7 then
    let* () = seed_recovery_clock c in
    invalidate_legacy_recovery_grants c
  else Ok ()

let apply c =
  let* found = stored_version c in
  match found with
  | Some stored when stored > current_version ->
      Error (Newer { stored; expected = current_version })
  | _ ->
      let base = Option.value found ~default:0 in
      let pending =
        List.filter (fun (version, _) -> version > base) migrations
      in
      let* () =
        each
          (fun (version, statements) ->
            let* () = each (exec c) statements in
            finish_migration c version)
          pending
      in
      let* () =
        match (found, pending) with
        | _, [] -> Ok ()
        | None, _ ->
            exec c
              (Printf.sprintf
                 "INSERT INTO schema_version (id, version) VALUES (1, %d)"
                 current_version)
        | Some _, _ ->
            exec c
              (Printf.sprintf "UPDATE schema_version SET version = %d"
                 current_version)
      in
      Ok { from_version = found; to_version = current_version }

let migrate c =
  Result.join (unavailable (Connection.immediate c (fun () -> apply c)))

let canonical_sql sql =
  let quoted = ref false and output = Buffer.create (String.length sql) in
  String.iter
    (fun ch ->
      if ch = '\'' then (
        quoted := not !quoted;
        Buffer.add_char output ch)
      else if !quoted || not (List.mem ch [ ' '; '\t'; '\r'; '\n' ]) then
        Buffer.add_char output ch)
    sql;
  Buffer.contents output

let layout =
  List.fold_left
    (fun objects (_, statements) ->
      List.fold_left
        (fun objects sql ->
          let words =
            String.map (function '\n' | '\r' | '\t' -> ' ' | ch -> ch) sql
            |> String.split_on_char ' '
            |> List.filter (fun word -> word <> "")
          in
          match words with
          | "CREATE" :: "TABLE" :: name :: _ -> (name, "table", sql) :: objects
          | "CREATE" :: "UNIQUE" :: "INDEX" :: name :: _ ->
              (name, "index", sql) :: objects
          | "CREATE" :: "INDEX" :: name :: _ ->
              (name, "index", sql) :: objects
          | "DROP" :: "TABLE" :: name :: _ ->
              List.filter (fun (object_name, _, _) -> object_name <> name) objects
          | "ALTER" :: "TABLE" :: name :: "ADD" :: "COLUMN" :: _ ->
              let prefix = "ALTER TABLE " ^ name ^ " ADD COLUMN " in
              let column =
                String.sub sql (String.length prefix)
                  (String.length sql - String.length prefix)
              in
              List.map
                (fun (object_name, kind, definition) ->
                  if object_name <> name then (object_name, kind, definition)
                  else
                    let closing =
                      (* SQLite appends a new column before table-level CHECK
                         constraints, which must remain last in CREATE TABLE. *)
                      let marker = ",\n            CHECK ((" in
                      let rec find index =
                        if index + String.length marker > String.length definition
                        then String.rindex definition ')'
                        else if String.sub definition index (String.length marker) = marker
                        then index
                        else find (index + 1)
                      in find 0 in
                    ( object_name,
                      kind,
                      String.sub definition 0 closing
                      ^ ", " ^ column
                      ^ String.sub definition closing
                          (String.length definition - closing) ))
                objects
          | _ -> objects)
        objects statements)
    [] migrations
  |> List.map (fun (name, kind, sql) ->
      [ Some name; Some kind; Some (canonical_sql sql) ])
  |> List.sort compare

let check_layout c =
  let* () = check c in
  let* rows =
    unavailable
      (Connection.select c
         "SELECT name,type,sql FROM sqlite_master WHERE name NOT LIKE \
          'sqlite!_%' ESCAPE '!' ORDER BY name LIMIT 128"
         [])
  in
  let actual =
    List.map
      (function
        | [ name; kind; Some sql ] -> [ name; kind; Some (canonical_sql sql) ]
        | row -> row)
      rows
    |> List.sort compare
  in
  if actual = layout then Ok ()
  else Error (Malformed "the current schema layout")

let inspected = function
  | Ok checked -> checked
  | Error e -> Error (Unavailable e)

let open_for_service ?busy_timeout_ms ?deadline path =
  let* () =
    if Sys.file_exists path then Ok ()
    else Error (Absent { expected = current_version })
  in
  let* () =
    inspected (Connection.inspect ?busy_timeout_ms ?deadline path check)
  in
  let* c = unavailable (Connection.open_ ?busy_timeout_ms ?deadline path) in
  let started = check c in
  match started with
  | Ok () -> Ok c
  | Error r ->
      ignore (Connection.close c);
      Error r
