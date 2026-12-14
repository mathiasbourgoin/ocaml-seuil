(** Installed only by [seuil-id-test-fixtures]. These helpers prepare synthetic
    local grant rows for downstream tests. They do not establish online runner
    authority or attest a human approval. Never link this package in a runner. *)

val create :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  id:string ->
  public_key:string ->
  Seuil_content_device.Grant.binding ->
  unit
(** Create a private fixture store with one consumed, unrevoked grant. The path
    must have a private owner-controlled parent and not exist yet. Raises if
    fixture setup fails. *)

val add :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  id:string ->
  public_key:string ->
  Seuil_content_device.Grant.binding ->
  unit
(** Insert another consumed grant into the same private fixture store. Raises
    on a missing store, invalid binding or duplicate ID. *)

val revoke : path:string -> id:string -> unit
(** Revoke one existing test grant. This public fixture API never reactivates a
    revoked grant. Raises if the row is missing or the update fails. *)
