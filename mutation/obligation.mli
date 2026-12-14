(** Parser and renderer for an optional security obligation matrix.

    Law #8 names the failure this exists to close: a guarantee described in
    prose with nothing mechanically checked behind it. This module parses
    and structurally validates a declaration of proof mechanisms for the
    eight names in {!Guarantee.all}. It does not resolve a named mutant,
    fixture or trace against the running suite. No obligation matrix is
    committed in this repository; callers must perform that semantic check
    before treating a rendered matrix as evidence. *)

type mechanism = Killed_mutant | Compile_fail_fixture | Trace_replay

type sexp = Atom of string | Slist of sexp list
(** Immutable syntax read by the existing obligation parser. This small
    reader supports parenthesised lists, quoted/bare atoms and semicolon line
    comments; it is not a complete Dune language interpreter. *)

val parse_forms : string -> ((sexp * string) list, string) result
(** Read top-level forms and their original, trimmed source text. Malformed
    input returns a diagnostic including its byte offset. This is the same
    reader used by {!entries_of_text}, exposed for tool/test consumers without
    copying its parsing implementation. *)

val mechanisms : mechanism list
(** The closed set of supported mechanisms. *)

val mechanism_to_string : mechanism -> string
(** The s-expression spelling, e.g. ["killed-mutant"]. *)

type referent =
  | Mutant of { id : string; location : string }
      (** A mutant identifier and the source location it removes a guarantee
          from. *)
  | Fixture of string  (** A compile-fail fixture's name. *)
  | Trace of string  (** A trace name. *)

type entry = {
  invariant : string;
  mechanism : mechanism;
  referent : referent;
  raw : string;
      (** The entry's own source text, exactly as written — what the
          banned-word scan reads, so a violation is reported against the
          entry that actually contains it rather than the file as a whole. *)
}

val expected_invariants : string list
(** The eight invariant names, in {!Guarantee.all} order. Computed as
    [List.map Guarantee.name Guarantee.all] rather than copied by hand: a
    hand-copied second list is exactly the unchecked prose claim Law #8
    forbids — "the same eight and the same order [Guarantee.all] already
    names" would otherwise be an assertion nothing enforces, drifting the
    moment either list is edited without the other. A matrix is checked
    against this list, not against whatever it happens to contain: an entry
    naming a ninth invariant, or a typo of one of the eight, is a missing
    invariant and a stray one, not a matrix of eight. *)

val entries_of_text : string -> (entry list, string list) result
(** Parses matrix text into entries. [Error] lists every
    malformed top-level form it found — an unparseable s-expression, a
    mechanism outside the closed set, or a referent shaped for the wrong
    mechanism — rather than stopping at the first, the same way every other
    checker in this repository reports every defect in one run. A
    successfully decoded entry list says nothing yet about count, duplicates
    or the banned word: those are {!count_violations} and
    {!banned_word_violations} below. *)

val count_violations : entry list -> string list
(** Checker point 1: every problem with {e which} invariants are named —
    fewer or more than {!expected_invariants}, an invariant named twice, an
    invariant from the fixed list missing entirely — each as its own message.
    [[]] means exactly eight entries, each a distinct member of
    {!expected_invariants}. *)

val banned_word_violations : entry list -> string list
(** Checker point 4: one message per entry whose own source text contains
    ["documented"] or ["documenté"], naming the offending invariant. Scoped to
    each entry's {!field:raw} rather than the whole file, so the message can
    say which entry to fix. *)

val render_markdown : entry list -> string
(** Render one row per entry, in {!expected_invariants} order, naming the
    invariant, its mechanism and its referent. This function does not write
    a file or verify that the referents exist. *)
