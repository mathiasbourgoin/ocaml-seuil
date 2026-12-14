(** Key-set v1 loading, as [docs/key-set-v1.md] specifies it.

    A key-set file names an issuer, a generation, a deadline ([not_after]) and
    the issuer's Ed25519 public keys. {!load} runs the document's steps 1 to
    24 over the file as {!open_file} reads it, and the first that fails is the
    answer, as one constructor of {!denial}. {!verify_token} verifies a token
    under a loaded set: from the set's deadline on, every token is denied with
    {!Key_set_expired}. Nothing here raises. *)

(** {1 Constants} *)

val prefix : string
(** [KEY_SET_PREFIX]: the 16 bytes [suite-keyset-v1] and a zero byte. *)

val max_key_set_bytes : int
(** [MAX_KEY_SET_BYTES]: 689. *)

val max_generation : int
(** [MAX_GENERATION]: 2{^62} - 1. *)

(** {1 The file as it is opened} *)

(** What a path component or the file is, examined without following a
    symbolic link. *)
type kind =
  | Directory
  | Regular
  | Symbolic_link
  | Changed  (** a file opened that is not the file examined *)
  | Other

type entry = { kind : kind; owner : int; mode : int }
(** A type, owner uid and permission bits. *)

type opened = {
  directories : entry list;
      (** every directory on the file's path, from [/] down to the one holding
          it *)
  file : entry;  (** the file itself, as its open descriptor reports it *)
  bytes : string;
      (** the bytes read from that descriptor, at most one past
          {!max_key_set_bytes}; empty when the file was not opened *)
}
(** The file as the document's Authority section opens it. *)

(** Why {!open_file} produced no {!opened} at all. *)
type open_error =
  | Relative_path
      (** the path is not absolute, so the directories above it cannot be
          examined from [/] down *)
  | Unreadable of string
      (** a system call failed; the system's message, which names no byte of
          the file *)

val open_file : ?before_open:(unit -> unit) -> string -> (opened, open_error) result
(** [open_file path] examines every directory from [/] down to the one
    holding [path] and then [path] itself, each without following a symbolic
    link. A regular file is opened, and its type, owner and mode are taken
    from the open descriptor, which must be the file examined (same device and
    inode) — otherwise it is reported as {!Changed} and not read. A path that
    is not a regular file is reported as what it is and not opened. Whether
    what was found is trusted is {!load}'s decision, not this function's.
    [before_open], by default nothing, runs between the examination and the
    open: where a file renamed over the path would land. An exception out of
    the callback is reported as
    {!Unreadable}. *)

(** {1 Loading} *)

(** One constructor per step of the document's denial table, in step order. *)
type denial =
  | Clock_out_of_range
  | Untrusted_key_set_file
  | Key_set_too_large
  | Unsupported_version
  | Unknown_tag
  | Duplicate_tag
  | Out_of_order_tag
  | Non_minimal_length
  | Claim_length_out_of_bounds
  | Truncated_element
  | Invalid_claim_value
  | Trailing_bytes
  | Missing_claim
  | Malformed_key_record
  | Unknown_key_status
  | Noncanonical_public_key
  | Small_order_public_key
  | Invalid_public_key
  | Kid_mismatch
  | Out_of_order_key
  | Invalid_key_statuses
  | Generation_rollback
  | Generation_reused
  | Key_set_expired

val string_of_denial : denial -> string
(** The constructor's name, as the document writes it. *)

(** A key's status byte. *)
type status = Current | Next | Retiring

type t
(** A loaded key set. Abstract: only {!load} makes one. *)

val issuer : t -> string
(** The [iss] every key of the set is pinned to. *)

val generation : t -> int
(** The set's generation. *)

val not_after : t -> int
(** The set's deadline: from this instant on, {!verify_token} denies every
    token. *)

val keys : t -> (Token_v1.trusted_key * status) list
(** The set's keys in file order, which is ascending kid order. *)

type persisted
(** Per issuer, the highest generation loaded and the SHA-256 digest of the
    file loaded at it. *)

val nothing_persisted : persisted
(** No issuer has a generation yet. *)

val persisted_generation : persisted -> issuer:string -> (int * string) option
(** [persisted_generation p ~issuer] is the generation and raw 32-byte digest
    persisted for [issuer]. *)

val persisted_entries : persisted -> (string * int * string) list
(** Every issuer with its persisted generation and digest, one entry per
    issuer, for a consumer to store. *)

(** Why {!restore_persisted} refuses its entries. *)
type restore_error =
  | Duplicate_issuer of string
      (** the issuer occurs twice, and which generation is the persisted one
          cannot be told *)
  | Invalid_persisted_generation of string
      (** the issuer's generation is outside [1..MAX_GENERATION] or its
          digest is not 32 bytes *)

val restore_persisted : (string * int * string) list -> (persisted, restore_error) result
(** [restore_persisted entries] rebuilds what {!persisted_entries} produced. *)

val load : persisted:persisted -> now:int -> opened -> (t * persisted, denial) result
(** [load ~persisted ~now opened] runs the document's steps 1 to 24 in order
    and stops at the first that fails. Steps 15 to 20 apply to each record in
    file order, so a record's failure is returned before any later record is
    read; the public-key checks are {!Token_v1.trusted_key}'s. On success it
    answers the set and the persisted state: the file's generation and digest
    replace the issuer's entry when there was none or the generation is above
    it, and the state is returned unchanged otherwise. A refused file never
    changes the persisted state. *)

(** {1 Verifying a token under a loaded set} *)

(** The document's [key_set_token_denial]. *)
type token_denial =
  | Key_set_expired  (** [now] is at or after the set's [not_after] *)
  | Token of Token_v1.denial  (** a token-v1 denial *)

val string_of_token_denial : token_denial -> string
(** [Key_set_expired], or the token-v1 denial's name. *)

val verify_token :
  t -> audience:string -> now:int -> string -> (Token_v1.claims, token_denial) result
(** [verify_token set ~audience ~now token] runs token-v1's step 1, then
    refuses with {!Key_set_expired} when [now] is at or after
    [not_after set], then runs token-v1's steps 2 to 25 with the set's keys,
    each pinned to the set's issuer. *)
