(** Test-only setup for a genuine local approved-recipient row. This is not
    an operator or production approval API. *)

val create :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  id:string ->
  public_key:string ->
  Seuil_content_device.Grant.binding ->
  unit
(** Create one private fixture store and insert a consumed, unrevoked grant
    matching the exact binding and public key. Raises on fixture setup failure. *)

val add :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  id:string ->
  public_key:string ->
  Seuil_content_device.Grant.binding ->
  unit
(** Insert another test grant into an existing dedicated fixture store. Raises
    if the store or binding is invalid or the ID already exists. *)

val set_grant_revoked : path:string -> id:string -> bool -> unit
(** Change only the test row's local revocation bit. Raises on fixture failure. *)
