(** Private bounded HTTP framing shared by the concrete ID/client, not a flow adopter. *)
val read_request : Eio.Buf_read.t -> (string,unit) result
val read_response : Eio.Buf_read.t -> (string,unit) result
val write_request : [> Eio.Flow.sink_ty] Eio.Resource.t -> string -> unit
val write_response : [> Eio.Flow.sink_ty] Eio.Resource.t -> string -> unit
