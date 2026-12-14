(** Descriptor-based standard PKCS#8 persistence for P-256 channel keys. *)

type error =
  | Invalid_encoding
  | Bound_exceeded
  | Wrong_key
  | Io_error
  | Unavailable
  | Retirement_failed
(** Finite, redacted failures. They contain no path, key bytes, or OpenSSL
    diagnostic text. *)

type 'callback_error use_error =
  | Keyfile_error of error
  | Callback_error of 'callback_error
(** Keeps keyfile failures distinct from the callback's typed failure. *)

val generate_to_fd : Unix.file_descr -> (bytes, error) result
(** Generates an OpenSSL P-256 key, writes one unencrypted PKCS#8 DER object
    at the descriptor's current offset, and returns its 65-byte SEC1 public
    point. The caller retains ownership of the open descriptor. *)

val with_key_fd :
  Unix.file_descr ->
  (Seuil_channel_crypto.key -> ('a, 'callback_error) result) ->
  ('a, 'callback_error use_error) result
(** Loads one bounded, canonically framed PKCS#8 DER object from the
    descriptor's current offset, validates an EC P-256 pair, and supplies an
    opaque key for one
    callback. The key is retired after callback success, typed failure, or
    exception; an exception is re-raised with its original backtrace after
    retirement. The descriptor remains open and caller-owned. Regular files
    reject bytes after the frame. Pipes, FIFOs, and sockets reject bytes that
    are already queued after the frame without waiting for a writer to close;
    bytes written later begin a subsequent frame. *)

(* PKCS#8 is deliberately unencrypted. The caller owns file creation,
   permissions, publication, and custody. This module makes no erasure, HSM,
   or formal-verification claim. *)
