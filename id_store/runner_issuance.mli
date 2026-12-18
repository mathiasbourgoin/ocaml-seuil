(** Production signed runner credentials, joined to exact confidential-client
    instance provenance and operator approval. No endpoint or key-file loader.
    No epoch witness or rollback resistance is provided. *)
type issuer_context
type verified_principal
type error = Invalid_configuration | Refused | Unavailable | Indeterminate

val configure : database:string -> issuer:string -> audience:string ->
  registry:Seuil_id_client_registry.Client_registry_v1.t ->
  signing_key:Mirage_crypto_ec.Ed25519.priv ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list ->
  (issuer_context, error) result
(** Pin exact immutable loaded registry and trusted issuer/signing-key context.
    Validate current private DB without migration. Domain-bound; no clock/RNG
    callback or raw claims constructor. Configuration does not grant scope. *)

val configure_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
  database:string -> issuer:string -> audience:string ->
  registry:Seuil_id_client_registry.Client_registry_v1.t ->
  signing_key:Mirage_crypto_ec.Ed25519.priv ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list ->
  (issuer_context, error) result
(** Same configuration with an original absolute initialization SQL budget.
    The clock is budget-only, not principal evidence. This budget is not retained
    by the resulting context; subsequent operations use their own bounds. *)

val issue : issuer_context ->
  client:Seuil_id_client_registry.Client_registry_v1.authenticated_confidential ->
  registration_id:string -> scopes:string list -> lifetime_seconds:int ->
  (string, error) result
(** Exact confidential proof and active durable binding authorize only the
    requested canonical scopes when ALL belong to both baselines. Lifetime
    1..300. Production RNG/clock/signing; credential/session/audit commit before
    token output. Indeterminate never outputs a token and must not auto-retry.
    sid names a persisted service authorization session, not browser/epoch. *)

val issue_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> issuer_context ->
  client:Seuil_id_client_registry.Client_registry_v1.authenticated_confidential ->
  registration_id:string -> scopes:string list -> lifetime_seconds:int ->
  (string, error) result
(** Same issuance under the caller's unchanged absolute monotonic budget,
    including owned connection opening, SQL waits, crypto boundaries and
    precommit. Entry expiry takes precedence and refuses; a confirmed callback
    rollback returns its refusal. Opening may be Unavailable and uncertain
    transaction outcomes remain Indeterminate. Successful commit followed by
    expiry (including equality) returns Indeterminate without a token; never
    auto-retry. Preflight may advance the recovery-clock floor even on refusal.
    Budget checks do not preempt synchronous cryptography or internal system
    calls, nor promise atomic revocation/commit linearization. The clock is
    budget-only, never principal evidence; context activation bounds unchanged. *)

val issue_expected_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> issuer_context ->
  client:Seuil_id_client_registry.Client_registry_v1.authenticated_confidential ->
  registration_id:string -> expected_subject:string -> expected_runner_id:string ->
  scopes:string list -> lifetime_seconds:int -> (string, error) result
(** Issue only when the active registration matches both expected values in the
    issuance transaction. The caller supplies expectations from its own trusted
    policy; these strings are not evidence of identity or possession. The token
    does not encode the runner identifier. Subsequent use requires a fresh live
    check. Deadline and indeterminate semantics are those of [issue_before],
    including possible recovery-clock preflight writes on refusal. No atomicity
    with an external authority or rollback resistance is provided. *)

val verify_live : issuer_context -> registration_id:string ->
  runner_id:string -> token:string -> (verified_principal, error) result
(** Internally verify cryptography FIRST, then fresh exact registration,
    credential and authorization-session state. Does not accept public claims.
    Clock compares the durable Recovery_clock floor across configure/restart;
    restoring the DB itself can restore that floor: no global/anti-rollback
    clock guarantee. Expected diagnostics are fixed; fatal errors propagate. *)

val compatible_browser_profile : issuer_context -> database:string -> issuer:string -> bool
(** Pure comparison with the retained exact database/origin and owned domain.
    This grants no authority and performs no database lookup. *)

val browser_budget : Connection.t -> session_hash:string ->
  observed:int -> (unit, error) result
(** Check the rolling 60-second issuance limit for one authenticated browser
    session. The caller must enforce session authentication separately and
    perform this check in the same writer transaction as the issuance audit
    insert. This check grants no authority. *)

val issue_session_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> issuer_context ->
  client:Seuil_id_client_registry.Client_registry_v1.authenticated_confidential ->
  registration_id:string -> runner_id:string -> owner_subject:string ->
  browser_origin:string -> session:string -> csrf:string ->
  headers:(string * string) list -> scopes:string list -> lifetime_seconds:int ->
  (string,error) result
(** Private host issuance: join live browser session, stored synchronizer hash,
    fixed owner and exact current runner registration on the same owned atomic
    issuance connection. Touch rolls back with issuance refusal. Supported
    scopes are runner:create, pty:read plus pty:write, or the distinct
    runner:publish publication-only scope; this is not a
    permanent generic issuer ceiling. At most 60 credentials may be issued
    per authenticated browser session in any rolling minute. All trusted profile arguments are fixed
    by the host, never selected from browser principal claims. Original budget
    and indeterminate/no-output semantics match issue_before. *)

val recheck : issuer_context -> verified_principal -> (unit, error) result
(** Reverify retained token and fresh state; context/domain substitution refuses.
    A previously verified principal is not a reusable authorization decision. *)
val subject : verified_principal -> string
(** Exact verified delegator. *)
val client_id : verified_principal -> string
(** Exact signed and live-checked client identifier; historical observation,
    not a reusable authorization decision. *)
val runner_id : verified_principal -> string
(** Exact checked runner identity. *)
val audience : verified_principal -> string
(** Exact verified configured audience. *)
val scopes : verified_principal -> string list
(** Exact verified issued scope list. *)

type activation_attempt
(** Opaque owned storage-stage facts, NOT a committed activation witness. *)
type activation_error = Ordinary of error | Sealed

val prepare_activation : issuer_context -> verified_principal ->
  resource:string -> incarnation:string -> checkpoint_floor:int64 ->
  checkpoint_digest:string -> (activation_attempt, activation_error) result
(** Fresh crypto/live join in the owned PREPARED transaction. Burn a strictly
    newer runner-wide floor before returning. Checkpoint arguments are ordinary
    comparison data, not authenticated checkpoint authority. Mismatch seals;
    no automatic reconciliation or retry. *)
val activation_epoch : activation_attempt -> int64
(** Read the burned runner-wide floor as comparison data, not authority. *)
val activation_digest : activation_attempt -> string
(** Public commitment bytes, never a token or a witness constructor. *)
val activate_prepared : issuer_context -> activation_attempt ->
  checkpoint_floor:int64 -> checkpoint_digest:string ->
  (unit, activation_error) result
(** Commit ACTIVE storage facts only. The trusted orchestrator must perform the
    actual checkpoint CAS/observation and final fresh check before authority. *)
val check_activation : issuer_context -> activation_attempt ->
  (verified_principal, activation_error) result
(** Fresh crypto and exact live/ACTIVE/floor join. This is the local observation,
    not simultaneous external-checkpoint validity. *)
val close_activation : issuer_context -> activation_attempt ->
  (unit, activation_error) result
(** Terminalize only a known ACTIVE attempt, or no-op its existing TERMINAL
    fact. PREPARED refuses: only real operator recovery may resolve it. Never
    clear a newer attempt or any floor. *)

module Verifier : sig
  type t
  (** Opaque verification-only context; no signing or issuance capability. *)
  val configure : database:string -> issuer:string -> audience:string ->
    trusted_keys:Seuil_id_client.Token_v1.trusted_key list -> (t,error) result
  (** Bind explicit public trust policy and current private local DB. No key
      loader, confidential registry, migration or distributed-freshness claim.
      Empty/missing-exact-issuer keys are invalid. Keep supplied key order and
      Token_v1's first-matching-kid semantics, including mixed/duplicate keys.
      Each configuration owns a distinct domain/physical context seal. *)
  val verify_live : t -> registration_id:string -> runner_id:string -> token:string ->
    (verified_principal,error) result
  (** Fresh cryptographic and exact local registration/credential/session join. *)
  val recheck : t -> verified_principal -> (unit,error) result
  (** Retained principals remain bound to this exact context and domain. *)
  val prepare_activation : t -> verified_principal -> resource:string -> incarnation:string ->
    checkpoint_floor:int64 -> checkpoint_digest:string -> (activation_attempt,activation_error) result
  (** Same owned PREPARED transaction; checkpoint arguments are comparison data. *)
  val activate_prepared : t -> activation_attempt -> checkpoint_floor:int64 ->
    checkpoint_digest:string -> (unit,activation_error) result
  (** Commit ACTIVE only after the orchestrator's authenticated checkpoint CAS. *)
  val check_activation : t -> activation_attempt -> (verified_principal,activation_error) result
  (** Fresh exact local ACTIVE/floor observation, not an atomic cross-store check. *)
  val close_activation : t -> activation_attempt -> (unit,activation_error) result
  (** Terminalize only the owned ACTIVE attempt; never recover PREPARED. *)
end
