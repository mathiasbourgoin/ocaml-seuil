(** PRIVATE genuine verification state and shared runner ledger primitives. *)
type error = Invalid_configuration | Refused | Unavailable | Indeterminate
type verification_context = {
  database:string; issuer:string; audience:string;
  keys:Seuil_id_client.Token_v1.trusted_key list;
  domain:Domain.id; identity:unit ref;
  mutable custody:(string * int64) option;
  mutable activation_budget:((unit -> Mtime.t) * Mtime.t) option;
}
type verified_principal = {
  context:unit ref; domain:Domain.id; registration:string; runner:string;
  token:string; claims:Seuil_id_client.Token_v1.claims;
}
val storage : ('a,'e) result -> ('a,error) result
(** Map storage failure to the private unavailable category. *)
val hash : string -> string
(** Use the existing token commitment digest, without a new domain. *)
val printable : int -> string -> bool
(** Check the existing bounded printable field grammar. *)
val valid_scopes : string list -> bool
(** Require nonempty sorted unique bounded scopes. *)
val own : verification_context -> bool
(** Check the creating domain before owned operations. *)
val with_connection : ?deadline:((unit -> Mtime.t) * Mtime.t) -> verification_context -> (Connection.t -> ('a,error) result) -> ('a,error) result
(** Open an operation-owned current store; an explicit original budget overrides the activation budget. *)
val transaction : Connection.t -> (unit -> ('a,error) result) -> ('a,error) result
(** Run an owned immediate transaction; uncertain storage failure is indeterminate. *)
val clock : Connection.t -> (int,error) result
(** Observe the recovery clock inside the owned transaction. *)
val preflight : Connection.t -> (unit,error) result
(** Perform the legacy recovery-clock preflight. *)
val read_preflight : Connection.t -> (unit,error) result
(** Check the durable clock floor without advancing it before browser session
    authentication. The authorized transaction observes the clock again. *)
val changed : (int,'e) result -> (unit,error) result
(** Require exactly one changed row. *)
val configure_verifier : database:string -> issuer:string -> audience:string ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list -> (verification_context,error) result
(** Validate a legacy verifier without imposing a persistent deadline. *)
val configure_verifier_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
  database:string -> issuer:string -> audience:string ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list -> (verification_context,error) result
(** Bound initialization SQL with the original deadline; do not retain that budget. *)
val live : Connection.t -> string -> string -> Seuil_id_client.Token_v1.claims -> int -> (unit,error) result
(** Join the exact current registration, credential and authorization session. *)
val verify_live_context : verification_context -> registration_id:string -> runner_id:string ->
  token:string -> (verified_principal,error) result
(** Perform genuine cryptographic and current live verification. *)
val verify_live_before : verification_context -> now:(unit -> Mtime.t) -> deadline:Mtime.t ->
  registration_id:string -> runner_id:string -> token:string -> (verified_principal,error) result
(** Original absolute deadline is checked after SQL lock, before commit and delivery.
    Late successful storage completion is indeterminate, never permission. *)

type activation_attempt
type activation_error = Ordinary of error | Sealed
val take_custody : verification_context -> runner_id:string -> now:(unit -> Mtime.t) ->
  deadline:Mtime.t -> (unit,error) result
(** Take the shared runner custody generation under the original deadline. *)
val bind_activation_deadline : verification_context -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> unit
(** Bind the trusted owned activation operation budget. *)
val activation_epoch : activation_attempt -> int64
(** Read the burned epoch as comparison data. *)
val activation_digest : activation_attempt -> string
(** Read the existing v1 commitment, not an authority constructor. *)
val prepare_activation_context : verification_context -> verified_principal ->
  resource:string -> incarnation:string -> checkpoint_floor:int64 -> checkpoint_digest:string ->
  (activation_attempt,activation_error) result
(** Burn a shared floor and insert PREPARED after genuine fresh verification. *)
val activate_prepared_context : verification_context -> activation_attempt ->
  checkpoint_floor:int64 -> checkpoint_digest:string -> (unit,activation_error) result
(** Commit ACTIVE only after exact checkpoint comparison. *)
val check_activation_context : verification_context -> activation_attempt -> (verified_principal,activation_error) result
(** Recheck current custody, floor, attempt and live principal. *)
val close_activation_context : verification_context -> activation_attempt -> (unit,activation_error) result
(** Terminate the exact owned attempt. *)
type migration_error = Migration_deadline | Migration_error of error
val migrate_online_database : database:string -> now:(unit -> Mtime.t) -> deadline:Mtime.t ->
  (unit,migration_error) result
(** Explicitly migrate a recognized runner-only layout; definite read-only expiry and uncertain commit stay distinct. *)
type online_context
type online_identity = {registration_id:string;client_id:string;subject:string;
  scopes:string list;jti_hash:string;sid_hash:string}
type online_attempt
val configure_online : database:string -> issuer:string -> audience:string -> runner_id:string ->
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> (online_context,error) result
(** Validate layout and take shared custody under the original deadline. *)
val online_epoch : online_attempt -> int64
(** Read the burned online epoch as comparison data. *)
val online_digest : online_attempt -> string
(** Read the shared v1 online commitment. *)
val prepare_online : online_context -> deadline:Mtime.t -> online_identity -> resource:string ->
  incarnation:string -> checkpoint_floor:int64 -> checkpoint_digest:string -> (online_attempt,activation_error) result
(** Prepare the exact private authenticated identity against shared floor continuity. *)
val activate_online : online_context -> deadline:Mtime.t -> online_attempt -> checkpoint_floor:int64 ->
  checkpoint_digest:string -> (unit,activation_error) result
(** Activate the prepared attempt after exact checkpoint comparison. *)
val check_online : online_context -> deadline:Mtime.t -> online_attempt -> online_identity -> (unit,activation_error) result
(** Recheck current attempt and exact authenticated identity. *)
val close_online : online_context -> deadline:Mtime.t -> online_attempt -> (unit,activation_error) result
(** Terminate the exact online attempt without resetting the shared floor. *)
