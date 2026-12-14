(** Fixed private runner-host startup custody. Loads existing private files and
    the root-installed registry; never generates keys, migrates or activates. *)

type t
(** Owned opaque issuer/client custody; no raw secret or signing-key getter. *)

type target = {
  alias : string;
  registration_id : string;
  runner_id : string;
  lifetime_seconds : int;
}

val load_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  database:string ->
  issuer:string ->
  rp_id:string ->
  host:string ->
  path:string ->
  (t, unit) result
(** Bound closed configuration and private descriptor reads under the original
    initialization budget. Synchronous file I/O is not preemptible; expiration
    refuses publication. Fixed errors reveal no file contents. *)

val issuer : t -> Runner_issuance.issuer_context
(** Return the retained opaque issuer capability, never its signing material. *)

val client :
  t -> Seuil_id_client_registry.Client_registry_v1.authenticated_confidential
(** Return the authenticated fixed confidential client, without raw credentials. *)

val owner_subject : t -> string
(** Return the immutable configured owner subject; this is policy, not proof of
    an authenticated browser session. *)

val targets : t -> target list
(** Retained immutable nonsecret policy and genuine opaque capabilities only. *)
