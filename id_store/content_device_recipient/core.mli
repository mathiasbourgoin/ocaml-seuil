(** Internal store reader: no online authorization is constructed here. *)

type t
type recipient

val configure_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  id:string ->
  (t, Seuil_content_device.Grant.error) result
(** Pin the exact private file and local owner/domain; no grant is admitted. *)

val read_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  Seuil_content_device.Grant.binding ->
  (recipient, Seuil_content_device.Grant.error) result
(** Refuse any binding without [Read], or any absent, unconsumed, revoked or
    tuple/key-mismatched row. [Input] and [Restore] never imply [Read]. *)

val inventory_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  capacity:int ->
  subject:string ->
  runner:string ->
  resource:string ->
  incarnation:string ->
  ((t * Seuil_content_device.Grant.binding) list,
   Seuil_content_device.Grant.error) result
(** Private-store snapshot of at most [capacity] exact active Read grants.
    [capacity + 1] is observed in one SQLite SELECT; overflow, duplicate
    devices, or ambiguous relevant rows refuse the whole inventory. The
    caller must supply target fields from a fresh opaque online lane check. *)

val binding : recipient -> Seuil_content_device.Grant.binding
val public_key : recipient -> string
