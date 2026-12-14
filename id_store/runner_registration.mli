(** Host-operator-approved runner registration and live credential status.
    This is storage, not authentication, OAuth registration or token issuance.
    Mutations revalidate the existing private owner DB on every operation.
    Operations never create/migrate a database. The additive budgeted call
    treats a failing clock as an expired deadline and returns typed errors. *)

type binding = {
  registration_id : string;
  issuer : string;
  client_id : string;
  delegator : string;
  runner_id : string;
  audience : string;
  scopes : string list;
}
(** Immutable local operator approval. Strings follow Token v1 bounds;
    scopes are canonical, nonempty and at most 512 encoded bytes. This does
    not prove a confidential OAuth registry or transport was authenticated. *)

type credential = {
  registration_id : string;
  jti : string;
  issued_at : int;
  expires_at : int;
  scopes : string list;
}
(** Status of a future credential, never a delivered token. Only a digest of
    its exact 16-byte identifier is stored, with at most Token v1's lifetime. *)

type error = Invalid_input | Refused | Path_refusal of Local_db.error
  | Unavailable | Indeterminate
(** Fixed categories; uncertain transaction outcome must not be auto-retried. *)

val register : database:string -> binding -> (unit, error) result
(** Owner/private-location gate followed by atomic immutable registration and
    fixed durable audit. Duplicate IDs/tuples never resurrect revoked facts. *)

val register_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
  database:string -> binding -> (unit, error) result
(** Same immutable registration under one original monotonic budget, including
    existing-only opening, SQL waits and precommit. Expired entry refuses;
    expiration after a successful commit or failed successful close is
    Indeterminate. No automatic retry or hard syscall-latency guarantee.
    A failing clock also refuses before commit or reports Indeterminate after
    commit. *)

val record_credential : database:string -> now:int -> credential -> (unit, error) result
(** Record status only against an active registration with narrowed scope,
    inside the same write transaction. No signing or delivery occurs. *)

val revoke_credential : database:string -> registration_id:string -> jti:string -> (unit, error) result
(** Idempotently revoke an existing exact credential, retaining its fact. *)

val revoke_registration : database:string -> registration_id:string -> (unit, error) result
(** Idempotently revoke the registration; the live predicate denies every
    child without deleting or restoring any credential. *)

val check : Connection.t -> registration_id:string -> runner_id:string ->
  claims:Seuil_id_client.Token_v1.claims -> now:int -> (unit, error) result
(** Exact live storage predicate, NOT an authenticator: [claims] is a public
    record and MUST come from prior Token v1 verification under trusted
    issuer/audience/key/time policy. Reads registration and credential together;
    checks exact delegator/client/audience/issuer/runner, scope and time. Unknown,
    revoked, unavailable or malformed rows deny. Recheck delayed responses.
    Browser [sid] has no runner-lifecycle meaning and is not consulted. *)
