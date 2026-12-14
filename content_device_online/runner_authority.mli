(** Optional real online Seuil join, not a constructor from wire claims. *)

type t
(** Retained opaque lane authority and exact independently approved binding. *)

val bind_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  context:Seuil_id_http.Runner_online_authority.Lanes.t ->
  authority:Seuil_id_http.Runner_online_authority.Lanes.authority ->
  binding:Seuil_content_device.Grant.binding ->
  (t, Seuil_content_device.Grant.error) result
(** Actually check fresh Seuil authority and bind its exact observed epoch.
    Binding data alone cannot construct an authenticated principal. *)

val bind_checked_read :
  context:Seuil_id_http.Runner_online_authority.Lanes.t ->
  authority:Seuil_id_http.Runner_online_authority.Lanes.authority ->
  checked:Seuil_id_http.Runner_online_authority.Lanes.checked ->
  binding:Seuil_content_device.Grant.binding ->
  (t, Seuil_content_device.Grant.error) result
(** Retain an exact Read recipient from a real opaque checked lane
    observation, without a second online call. Extra approval scopes do not
    require extra lane powers for reading. The resulting handle is not
    authorization to use a key: [check_before] must be called at use time. *)

val check_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  (Seuil_content_device.Grant.binding, Seuil_content_device.Grant.error) result
(** Recheck live opaque authority, exact
    subject/runner/resource/incarnation/epoch, and the scopes captured by the
    constructor under the original operation budget. [bind_checked_read]
    captures only the Read lane requirement even when the approval has extra
    scopes; [bind_before] retains its full binding-scope requirements. *)

val epoch : t -> int64
(** Captured comparison data, not a reusable current authorization. *)
