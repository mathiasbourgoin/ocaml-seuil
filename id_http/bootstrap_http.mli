(** Private first-owner control, not a browser-facing service or activation. *)
type t
val configure : Seuil_id_store.Local_db.location -> owner_subject:string ->
  rp_id:string -> origin:string -> peer_uid:int -> (t, unit) result
(** Refuse permanently closed bootstrap at startup; remove the explicit
    bootstrap option after enrollment to keep ordinary login available. *)
val close : t -> unit
val run : ?stop:'a Eio.Promise.t -> ?on_listening:(unit -> unit) ->
  clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t ->
  sw:Eio.Switch.t -> t -> path:string -> 'a
(** Actual connected peer UID required before parsing. Existing canonical
    UID-owned0700 directory, new0600 socket; at most4 connections. HTTP/1.1
    POST only, fixed Host seuil-bootstrap, one request then close, body16384,
    parser32768, deadline5s. Monotonic600s custody deadline, generation-bound.
    No grant output; indeterminate writes produce no response or retry. *)
