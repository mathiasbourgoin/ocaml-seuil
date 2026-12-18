(** In-process, fixed-policy passkey login over an existing seuil-id store.
    This module has no listener, enrollment authority, or request-supplied
    subject. The caller must supply a deployment-validated RP
    ID and origin; {!start} checks only their local string hygiene. *)

module type DEPENDENCIES = sig
  val now : unit -> float
  (** Service-owned clock. One snapshot is used throughout each operation. *)

  val mono_ns : unit -> int64
  (** Service-owned monotonic nanosecond clock. A fresh sample is taken after
      acquiring the writer lock for completion. *)

  val fresh_bytes : int -> (string, unit) result
  (** Service-owned cryptographic entropy for in-memory sealing keys, context
      handles and challenge nonces. The result has exactly the requested size. *)

  val fresh_session : unit -> (string, unit) result
  (** Service-owned cryptographic session source. Production instances must
      use operating-system entropy. Failure refuses issuance. *)

  val audit : string -> unit
  (** Secret-free attempt notification. An emitted line does not prove commit. *)
end

module type S = sig
  type t
  (** One connection owned by its opening domain. Successful close is terminal. *)

  module Start_error : sig
    type t = Configuration_hygiene_rejected | Store_refused | Unavailable
  end

  module Close_error : sig
    type t = Already_closed | Unavailable
  end

  module Begin_error : sig
    type t = Closed | Invalid_time | Context_refused | Challenge_refused | Unavailable
  end

  module Context_error : sig
    type t = Closed | Invalid_time | Entropy_refused | Unavailable
  end

  module Finish_error : sig
    type t =
      | Closed
      | Invalid_time
      | Context_refused
      | Credential_refused
      | Assertion_refused of Seuil.assertion_error
      | Counter_refused
      | Unavailable
  end

  module Whoami_error : sig
    type t = Closed | Invalid_time | Session_refused | Unavailable
  end

  val start : database:string -> rp_id:string -> origin:string -> (t, Start_error.t) result
  (** Open an existing current-version database only. The RP strings must
      already have been validated for the deployment. Empty strings and C0/DEL
      characters are rejected; URI scheme/host/HTTPS validation is external.
      On Linux, startup takes exclusive advisory custody of the SQLite inode
      before clearing prior-instance digests and holds it until close. A busy
      or unsupported custody boundary refuses startup. Stop older binaries
      that do not acquire custody before upgrading. *)

  val start_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    database:string -> rp_id:string -> origin:string -> (t,Start_error.t) result
  (** Additive startup with the caller's unchanged initialization SQL budget.
      The same exclusive custody and digest cleanup as [start] fit within that
      budget. No migration; successful delivery is checked after schema initialization.
      Cancellation and trusted callback primary exceptions propagate. *)
  val begin_assertion : t -> (string, Begin_error.t) result
  (** Issue a sealed, RP-bound, 60-second context-free challenge. Issuance
      makes no durable write. The challenge is never persisted in plaintext. *)

  val create_browser_context : t -> fresh_csrf:(unit -> (string, unit) result) ->
    ((string * string), Context_error.t) result
  (** Seal a fresh handle and the digest of an independent CSRF value into a
      five-minute browser cookie. Issuance makes no durable write. The callback
      needs OS entropy; a restart invalidates pending cookies. *)

  val open_browser_context : t -> context:string -> csrf:string ->
    (Sealed_prelogin.context, Begin_error.t) result
  (** Authenticate a live browser cookie, RP binding and synchronizer without
      writing. Callers must check it again on every browser operation. *)

  val begin_browser_context : t -> context:string -> csrf:string ->
    (string, Begin_error.t) result
  (** Require a live, unused context and return a sealed challenge bound to
      it. Issuance makes no durable write. Several challenges may coexist;
      the context's unique digest lets at most one complete. *)

  val finish_assertion :
    t -> credential_id:string -> assertion:Seuil.assertion -> (string, Finish_error.t) result
  (** Verify a genuine signed assertion against the active stored passkey,
      authenticate the sealed challenge before taking the writer lock, then
      consume its digest, guard its counter, and insert a hash-only session
      in one immediate transaction. Only a committed session is delivered.
      The stored credential supplies the subject. Invalid signatures for known
      credentials are counted in bounded service-instance memory; unknown IDs
      create no bucket. Prior failures never block a valid assertion. Signature
      verification cost per request remains outside this memory bound. *)

  val finish_browser_assertion :
    t -> credential_id:string -> assertion:Seuil.assertion ->
    fresh_csrf:(unit -> (string, unit) result) ->
    ((string * string), Finish_error.t) result
  (** The browser variant atomically commits the session and its synchronizer
      hash before returning [(session_handle, csrf_token)]. The callback is
      service-owned: the future HTTP adapter must supply operating-system
      entropy, as it already must for [fresh_session]. This layer rejects an
      empty CSRF value or a repeat of the new session handle but cannot certify
      the callback's entropy. A failed draw or bind rolls
      back assertion consumption, counter advancement and session insertion.
      The browser path reports a secret-free attempt before commit, never a
      success claim. Audit failure rolls back the transaction and withholds
      both values. An emitted attempt line does not prove commit.
      The HTTP adapter sets the session handle in a host-only cookie and puts
      the CSRF token in its own browser context/form; neither is logged. *)

  val finish_browser_context :
    t -> context:string -> csrf:string -> credential_id:string -> assertion:Seuil.assertion ->
    fresh_csrf:(unit -> (string, unit) result) ->
    ((string * string), Finish_error.t) result
  (** The signed challenge must authenticate under the live sealed context;
      Seuil's verifier sees only the exact candidate from signed client data.
      The sealed context and challenge are checked without a writer lock. One
      immediate transaction rechecks the context, inserts the unique context digest, guards
      the passkey counter, and inserts a distinct browser session plus
      synchronizer hash. A repeat context refuses as [Context_refused].
      A repeated context or synchronizer drawn as session handle or new
      synchronizer refuses the entire transaction.
      Commit failure withholds the pair and rolls all writes back. *)

  val whoami : t -> session:string -> (string, Whoami_error.t) result
  (** Authenticate a local opaque handle with a 12-hour idle limit. The result
      is the stored subject, not authorization for a consumer resource. *)

  val observe_sql : t -> (string -> unit) -> (unit, Connection.error) result
  (** Install a statement-text observer on this login connection. It sees no
      bound values. The connection's ownership and reentrancy rules apply;
      use it to inspect transaction ordering in integration tests. *)

  val close : t -> (unit, Close_error.t) result
  (** Close from the owning domain. A failed close leaves the context usable. *)
end

module Make (Dependencies : DEPENDENCIES) : S
