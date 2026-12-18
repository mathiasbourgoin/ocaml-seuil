(** Restricted browser-facing login API. Browser adapters use this module so
    they cannot finish a passkey assertion without its pre-login context and
    synchronizer. In-process callers retain {!Local_login} for non-browser use. *)

module Make (Dependencies : Local_login.DEPENDENCIES) : sig
  type t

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
    type t = Closed | Invalid_time | Context_refused | Credential_refused
      | Assertion_refused of Seuil.assertion_error | Counter_refused | Unavailable
  end
  module Whoami_error : sig
    type t = Closed | Invalid_time | Session_refused | Unavailable
  end

  val start : database:string -> rp_id:string -> origin:string -> (t, Start_error.t) result
  (** Open the existing id store with deployment-validated RP settings. *)
  val start_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    database:string -> rp_id:string -> origin:string -> (t,Start_error.t) result
  (** Same existing schema/login initialization under the original SQL budget;
      no fresh timeout or migration, primary callback cancellation propagates. *)
  val create_browser_context : t -> fresh_csrf:(unit -> (string, unit) result) ->
    ((string * string), Context_error.t) result
  (** Issue a sealed, five-minute browser context without a database write. *)
  val create_enrolment_context :
    t -> fresh_csrf:(unit -> (string, unit) result) ->
    ((string * string), Prelogin.denial) result
  (** Transitional durable enrolment context until its ceremony is migrated. *)
  val begin_browser_context : t -> context:string -> csrf:string ->
    (string, Begin_error.t) result
  (** Issue a sealed challenge for a live, unused context without a write. *)
  val finish_browser_context :
    t -> context:string -> csrf:string -> credential_id:string -> assertion:Seuil.assertion ->
    fresh_csrf:(unit -> (string, unit) result) ->
    ((string * string), Finish_error.t) result
  (** Only this contextual finisher is available through the browser API. *)
  val whoami : t -> session:string -> (string, Whoami_error.t) result
  (** Authenticate a committed session; this does not authorize a resource. *)
  val close : t -> (unit, Close_error.t) result
  (** Close the owning domain's connection. *)
end
