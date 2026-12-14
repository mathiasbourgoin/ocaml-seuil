(** Internal single-deadline composition of online authority and exact local
    recipient. The public entry point fixes the online implementation to Seuil's
    opaque runner-lane authority, not an arbitrary caller callback. *)

module type ONLINE = sig
  type t

  val check_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    ( Seuil_content_device.Grant.binding,
      Seuil_content_device.Grant.error )
    result
end

module Make (Online : ONLINE) : sig
  type t

  val admit_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    reader:Core.t ->
    online:Online.t ->
    (t, Seuil_content_device.Grant.error) result
  (** Refuse unless a live exact recipient exists at first admission. *)

  val retain_snapshot :
    deadline:Mtime.t ->
    reader:Core.t ->
    online:Online.t ->
    binding:Seuil_content_device.Grant.binding ->
    t
  (** Internal construction from one checked inventory snapshot. It does not
      authorize use; [recipient_before] must freshly recheck the exact row. *)

  val recipient_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    (Core.recipient, Seuil_content_device.Grant.error) result
  (** Check online, local store and online again under the original deadline. *)
end
