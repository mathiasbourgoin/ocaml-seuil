(** The TLV element decoder shared by token v1 and key-set v1.

    [docs/token-v1.md] decodes a token payload in its steps 8 to 16, and
    [docs/key-set-v1.md] decodes a key-set file's fields in its steps 5 to 13
    "as token-v1's steps 8 to 16 decode a payload", with its own field table.
    This module is that one decoder, so the two formats cannot drift apart: a
    change here moves both.

    An element is a one-byte tag, the value's length — one byte below 128,
    otherwise two bytes of unsigned LEB128 — and the value. Every failure is a
    typed {!error}; nothing here raises. *)

type field = {
  tag : int;  (** the element's tag byte *)
  name : string;  (** the field's name, as its document's table writes it *)
  min_length : int;  (** the smallest admissible value length, included *)
  max_length : int;  (** the largest admissible value length, included *)
  valid : string -> bool;
      (** the field's value bound in the table's own terms: the step that
          refuses a value a single value can break on its own *)
}
(** One row of a document's field table. A table is a list of fields in
    strictly ascending tag order, every field mandatory. *)

(** The decoder's denials, named as both documents name them. *)
type error =
  | Unknown_tag  (** a tag is not in the table *)
  | Duplicate_tag  (** a tag equals the previous element's *)
  | Out_of_order_tag  (** a tag is below the previous element's *)
  | Non_minimal_length  (** a two-byte length has a zero second byte *)
  | Claim_length_out_of_bounds
      (** a length lies outside its field's bounds, or would need a third
          byte *)
  | Truncated_element  (** a length or a value runs past the end of the input *)
  | Invalid_claim_value  (** a value breaks its field's [valid] bound *)
  | Trailing_bytes  (** bytes follow the element with the largest tag *)
  | Missing_claim  (** the input ends before every field has occurred *)

val decode : field list -> string -> (string list, error) result
(** [decode table input] decodes [input] one element at a time, in input
    order — its tag, its length, its value and, for the element with the
    largest tag, what follows it — and stops at the first failure, so an
    element's failure is returned before any later element is read. On
    success it answers the values in the table's order, exactly one per field:
    the tags are strictly ascending and each is in the table, so an input that
    holds as many elements as the table has fields holds every one of them. *)

val printable : string -> bool
(** [printable value] holds when every byte of [value] is from 0x21 to 0x7E,
    the alphabet of both documents' printable-ASCII fields. *)

val uint_be : max:int -> string -> int option
(** [uint_be ~max value] is the big-endian unsigned integer [value] encodes,
    when [value] is one to eight bytes long and that integer is at most [max].
    A first byte of 0x40 or more is refused before anything is added up: it
    puts an eight-byte value at or above 2{^62}, above every bound either
    document uses, and with at most eight bytes the computation therefore
    never overflows a 63-bit integer. *)
