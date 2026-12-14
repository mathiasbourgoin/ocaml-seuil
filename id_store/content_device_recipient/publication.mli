(** Publication-only authorization for already sealed output. A fresh Publish
    lane is independent of the historical PTY lane that produced the output. *)

val key_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  capacity:int ->
  context:Seuil_id_http.Runner_online_authority.Lanes.t ->
  authority:Seuil_id_http.Runner_online_authority.Lanes.authority ->
  resource:string ->
  incarnation:string ->
  device:string ->
  suite:string ->
  key_sha256:string ->
  (string, Seuil_content_device.Grant.error) result
(** Return the exact approved public-key bytes only after a fresh Publish-lane
    check and a complete private-store inventory for the historical target.
    [suite] must match the approved grant's crypto suite; [key_sha256] is
    lowercase hexadecimal SHA-256 of the key bytes. Refuse
    empty, duplicate or ambiguous matches, revoked grants, changed keys,
    expired authority, or a PTY/Launch lane. Call immediately before each
    network publication. The caller must independently verify that the row
    being published is a committed ciphertext for this target and key; this
    API does not read the caller's outbox or authorize plaintext/PTY access.
    The selected crypto adapter must also validate the returned key bytes. *)
