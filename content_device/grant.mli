(** Backend-independent recipient binding. Data constructors confer no
    authority. *)

type scope = Read | Input | Restore  (** Closed distinct permissions. *)

type binding
(** Validated exact approval tuple; public comparison data only. *)

type fields = {
  subject : string;
  device : string;
  runner : string;
  resource : string;
  incarnation : string;
  suite : string;
  commitment : string;
  scopes : scope list;
  generation : int64;
}
(** Suite names bind an independently approved adapter; this model selects none.
*)

type error =
  | Invalid_input
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate
      (** Fixed refusal categories, including unknown durable outcome. *)

val binding : fields -> (binding, error) result
(** Validate exact Token.sub printable1..128 without mapping, remaining ASCII
    IDs1..64,32byte key commitment and canonical closed scopes. *)

val fields : binding -> fields
(** Comparison data; never a cryptographic or control proof. *)

val equal : binding -> binding -> bool
(** Exact immutable tuple comparison. *)

(** Trusted adapter must join actual fresh opaque Seuil principal/runner facts.
    A fixture implementation is not authenticated authority acceptance. *)
module type AUTHORITY = sig
  type t

  val check_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> (binding, error) result
end

(** Independent local ceremony/store supplies opaque single-use approval. *)
module type STORE = sig
  type approval
  type grant

  val approval_binding : approval -> binding

  val consume_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    approval ->
    (grant, error) result

  val check_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    grant ->
    (binding, error) result
end

module Make (Authority : AUTHORITY) (Store : STORE) : sig
  type admitted

  val recover_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    authority:Authority.t ->
    grant:Store.grant ->
    (admitted, error) result
  (** Rejoin retained membership to fresh exact online authority, without
      consuming any approval. Does not recover a cryptographic context or its
      replay floor: those require independently established current context. *)

  val admit_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    authority:Authority.t ->
    approval:Store.approval ->
    (admitted, error) result
  (** Fresh exact authority join, then consume once under the original budget.
  *)

  val check_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    authority:Authority.t ->
    admitted ->
    (binding, error) result
  (** Fresh current storage and authority checks; no reusable checked truth
      flag. *)
end
