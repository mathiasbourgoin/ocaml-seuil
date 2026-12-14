(** Runner-local independently confirmed approval storage; not a browser
    endpoint. *)

type operator
(** Actual nonroot owner/domain/custody capability for the trusted local tool.
    Never hand this capability to a network adapter or infer it from a login. *)

type reader
(** Read/consume capability, not permission to approve devices. *)

type confirmation
(** Single-use local TTY confirmation bound to exact data/public-key bytes. *)

type approval
type grant
type recipient
(** A snapshot of one locally checked, unrevoked grant and its approved public
    key. It is not a durable authority: later revocation cannot alter a value
    already returned to a caller. *)

type current =
  | Missing
  | Pending of approval
  | Granted of grant
  | Revoked
  | Expired

val current_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  reader ->
  id:string ->
  binding:Seuil_content_device.Grant.binding ->
  (current, Seuil_content_device.Grant.error) result
(** Runner-local exact-tuple lookup after restart. Does not consume an approval,
    revive a revoked grant, establish fresh online authority or restore an E2EE
    context. Unknown/wrong tuples refuse; never expose this as relay metadata.
*)

val provision_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  (unit, Seuil_content_device.Grant.error) result
(** Explicit local operator action, existing empty exact-private file only. No
    creation or implicit migration; refuses every foreign schema. *)

val configure_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  (operator * reader, Seuil_content_device.Grant.error) result
(** Existing dedicated schema and actual kernel owner/domain checked. *)

val confirm_local_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  operator ->
  tty:Unix.file_descr ->
  public_key:string ->
  Seuil_content_device.Grant.binding ->
  (confirmation, Seuil_content_device.Grant.error) result
(** Require owned kernel TTY and explicit exact confirmation text after
    displaying the independently checked tuple/commitment. UID/TTY are not human
    attestation: the trusted local tool and explicit operator procedure are part
    of this boundary. Public key bytes must match the commitment; selected
    crypto adapter still must validate the approved key before use. No wire bool
    or login autoapproval. *)

val approve_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  operator ->
  id:string ->
  confirmation ->
  (approval, Seuil_content_device.Grant.error) result
(** Consume local confirmation once; commit bounded immutable approval/audit.
    Only200 retained approvals; expired records remain and duplicates never
    revive. *)

val approval_binding : approval -> Seuil_content_device.Grant.binding

val consume_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  approval ->
  (grant, Seuil_content_device.Grant.error) result
(** Single-use approval consumption and grant commit under original budget.
    Expired/revoked/unknown approval refuses; uncertain commit never
    auto-retries. *)

val check_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  grant ->
  (Seuil_content_device.Grant.binding, Seuil_content_device.Grant.error) result
(** Fresh local retained grant/revocation binding observation, not control
    authority. *)

val recipient_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  grant ->
  (recipient, Seuil_content_device.Grant.error) result
(** Runner-local fresh lookup of the exact approved binding and public-key
    bytes. Refuses a revoked, replaced or malformed row and a mismatched key
    commitment. The selected crypto adapter must validate the key for its
    suite before encryption. This does not establish fresh online runner
    authority or prevent later revocation; a later operation needs a new
    lookup. Intended for a runner-local crypto adapter, not a relay endpoint. *)

val recipient_binding : recipient -> Seuil_content_device.Grant.binding
(** Binding checked in the same local lookup as [recipient_public_key]. *)

val recipient_public_key : recipient -> string
(** Approved public-key bytes only; never a private key or bearer secret. *)

val revoke_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  operator ->
  id:string ->
  (unit, Seuil_content_device.Grant.error) result
(** Retain permanent revocation and audit; no deletion/resurrection. *)
