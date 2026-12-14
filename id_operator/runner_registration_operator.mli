(** Closed cold operator; no credentials, authentication or listener. *)
type profile
type error = Refused | Deadline
val load_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> path:string ->
  (profile,error) result
(** Bounded existing private profile read under the original budget. *)
val register_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> profile ->
  (unit,Seuil_id_store.Runner_registration.error) result
(** Apply the opaque validated host approval through the public storage API. *)
val command : string array -> int
(** Cold --profile PATH command. Exit0 committed,78 refused,75 indeterminate. *)
