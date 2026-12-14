(** Read-only, runner-local lookup of an approved device recipient. This
    interface never approves, consumes or revokes a grant. *)

type t
(** One exact grant identifier, private store location and opaque online lane
    authority, bounded by the original monotonic deadline. *)

type recipient
(** A checked public key snapshot. It is not a reusable authorization: repeat
    [recipient_before] immediately before every sealing operation. *)

val bind_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  id:string ->
  context:Seuil_id_http.Runner_online_authority.Lanes.t ->
  authority:Seuil_id_http.Runner_online_authority.Lanes.authority ->
  binding:Seuil_content_device.Grant.binding ->
  (t, Seuil_content_device.Grant.error) result
(** Check fresh runner authority before opening the exact private grant store;
    refuse an absent, replaced or revoked matching grant. Neither a binding nor
    a path alone is authority. The binding must explicitly include [Read];
    [Input] or [Restore] alone never authorizes recipient lookup. The caller
    must own the local store. *)

val inventory_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  capacity:int ->
  context:Seuil_id_http.Runner_online_authority.Lanes.t ->
  authority:Seuil_id_http.Runner_online_authority.Lanes.authority ->
  (t list, Seuil_content_device.Grant.error) result
(** Discover the complete bounded set of currently consumed, unrevoked Read
    grants for the exact checked runner lane, at one local SQLite SELECT
    snapshot. The current opaque owner is reused; no new owner is configured.
    Capacity overflow, malformed potentially relevant rows and duplicate
    devices refuse the entire result. An empty list still requires a fresh
    online check. Each handle retains the original deadline and must be
    rechecked with [recipient_before] immediately before use. This is not an
    atomic ID/store/encryption transaction; callers must withhold all output
    if any later recheck fails. *)

val recipient_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  (recipient, Seuil_content_device.Grant.error) result
(** Recheck the same online authority, original epoch and deadline, then the
    current exact grant row and public-key commitment. Unavailable authority or
    storage fails closed. This cannot retract a previously returned key. *)

val binding : recipient -> Seuil_content_device.Grant.binding
(** Exact approved tuple checked in the same lookup as [public_key]. *)

val public_key : recipient -> string
(** Approved public-key bytes, not a private key. The selected crypto adapter
    must validate these bytes against the approved suite before use. *)
