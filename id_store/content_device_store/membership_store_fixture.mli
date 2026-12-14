(** Test-only empty-store provisioning for genuine membership integration tests.
    This module belongs to [seuil-id-test-fixtures], never [seuil-id]. *)

val provision_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  (unit, Seuil_content_device.Grant.error) result
(** Provision the exact private schema at a new empty file. No approval,
    membership, recipient, identity or authority is created. *)

type durable_snapshot = {
  phase : string;
  generation : int64;
  client_version : int64;
  sender_key_epoch : int64;
  recovery_counter : int64;
  live_memberships : int;
}
(** Test-only read-only projection of durable lifecycle state and currently
    eligible recipient rows. It contains no offer, public key or authority. *)

val observe_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  intent:Seuil_content_device.Lifecycle.intent option ->
  (durable_snapshot, string) result
(** Observe an exact store without issuing SQL writes. [phase] is derived for
    the supplied canonical intent; [None] observes ["Missing"]. *)
