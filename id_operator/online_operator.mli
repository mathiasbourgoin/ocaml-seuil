(** Internal closed operator startup, never a raw-secret or general config API.
*)

type kind = Live_id | Checkpoint

type profile
(** Validated owned startup material, without raw-key or configuration getters.
*)

type error =
  | Refused
  | Deadline
      (** Closed expected startup failures; foreign callback failures propagate.
      *)

val load_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  kind:kind ->
  path:string ->
  (profile, error) result
(** Load a closed bounded profile under the original initialization budget. This
    performs no service initialization, bind, migration or provisioning. *)

val command : kind -> string array -> int
(** Run one opt-in service command. Fixed refusal categories disclose no loaded
    bytes; caller owns process lifetime. *)

val load_store_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
  checkpoint:bool -> path:string -> (profile,error) result
(** Closed bounded one-shot provision profile. Loading does not acquire custody,
    open storage, initialize schema or listen. No raw profile getters escape. *)

val provision_command : checkpoint:bool -> string array -> int
(** Explicit installed empty-store initialization under actual opaque custody.
    Existing stores refuse; no migration, grants, native creation or listener.
    Possible commit/postcommit/close failure exits75 rather than false success. *)
