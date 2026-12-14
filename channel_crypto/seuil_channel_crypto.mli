(** Optional experimental native HPKE boundary; not an authorization protocol.
*)

type t
(** Opaque direction-specific context; not serializable. *)

type error =
  | Invalid_key
  | Authentication_failed
  | Bound_exceeded
  | Retired
  | Busy
  | Unavailable  (** Closed secret-free engine failures. *)

type key
(** Opaque native P256 keypair, not a seed or serialized handle. *)

val key_pair : secret:bytes -> public:bytes -> (key, error) result
(** Import exact 32-byte scalar and 65-byte SEC1 public point, validated
    together. Caller retains responsibility for wiping input secret bytes; not
    IKM. *)

val generate_key : unit -> (key * bytes, error) result
(** Generate through OpenSSL OS-backed randomness; returns public point only. *)

val close_key : key -> (unit, error) result
(** Idempotent key retirement; not application revocation. Existing contexts
    retain their own engine state and must be closed separately. *)

val public_point : key -> (bytes, error) result
(** Return the exact 65-byte uncompressed SEC1 P-256 public point of a live
    opaque key. Private material remains native. Concurrent key use returns
    [Busy], and a retired key returns [Retired]. *)

val sender :
  key:key -> recipient:bytes -> info:bytes -> (t * bytes, error) result
(** Fresh Auth sender, fixed suite and library-owned nonce state.
    Info<=1024bytes. *)

val receiver :
  key:key -> sender:bytes -> enc:bytes -> info:bytes -> (t, error) result
(** Auth receiver; valid ciphertext is not independent control authority. *)

val seal : t -> aad:bytes -> bytes -> (bytes, error) result
(** Sequential sender operation; never exposes nonce state. A failed engine
    operation retires the context, so an uncertain sequence is never reused. *)

val open_ : t -> aad:bytes -> bytes -> (bytes, error) result
(** Sequential receiver operation, rejecting failed authentication. A failed
    engine operation retires the context. *)

val close : t -> (unit, error) result
(** Idempotent retirement; a retired handle cannot acquire a new context. *)

(* Caller must not mutate any input buffer concurrently with an operation.
    Owned native temporary buffers are wiped, but OCaml caller/returned buffers
    are not securely erased by ordinary garbage collection. *)
