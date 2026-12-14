(** Bounded private operator/browser bridge for sealed-owner replacement. *)
type t
val configure : Seuil_id_store.Local_db.location -> owner_subject:string ->
  rp_id:string -> origin:string -> operator_uid:int -> browser_uid:int -> (t,unit) result
(** Trusted fixed policy/UIDs; no public reset authority or raw grant. *)
val run : ?stop:'a Eio.Promise.t -> ?on_listening:(unit -> unit) ->
  clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t -> sw:Eio.Switch.t ->
  t -> path:string -> 'a
(** Kernel peer checked before parsing; private0700 directory/new0600 socket,
    POST Host seuil-replacement, one request/close, body16384/parser32768,
    max4 connections/absolute5s ingress budget. One retained owned worker;
    timeouts drain, Busy refuses, no renewed store deadline or late output. *)
