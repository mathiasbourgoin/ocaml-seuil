(** A compile-fail fixture: what it forbids, its control, and the judgement
    of a compiler's output against it.

    A fixture is a consumer of the library carrying {e exactly one} forbidden
    line — the line ending in the {!marker}, which names the identifier the
    compiler's refusal must mention. The line itself is the location the
    refusal must report. Everything else in the file is the positive control:
    {!control} is the same text with that one line removed, and it must
    compile, so that a refusal caused by any other line — a misspelt
    identifier, a stale signature — is caught rather than believed.

    The judgement never matches the compiler's prose. Wording moves between
    compiler releases; the identifier and the location are the fixture's own,
    and they are what {!judge} reads.

    Nothing here raises, and that is checked rather than stated. The readers
    over text are total — an unreadable fixture is an {!unreadable} value
    naming the file, a header whose line number does not fit an [int] is not
    a header — and the acceptance suite puts each of them to
    generated text. The two functions that touch the system, {!read} and
    {!compile}, report every failure of theirs as an [Error] naming the cause:
    a file that cannot be read, a working directory that cannot be created, a
    compiler that cannot be started, output that cannot be read back. A
    compiler that started and was then killed by a signal is not a failure of
    the driver's and not a refusal either: it is {!Signaled}, a termination
    of its own kind, for the driver to exit {!exit_unusable} on. Each of those
    is driven by the suite. *)

val marker : string
(** The text that opens the marker on the forbidden line: ["(* forbidden: "].
    The identifier follows it and the close of the comment ends it. *)

type forbidden = {
  line : int;  (** one-based, as the compiler numbers lines *)
  identifier : string;  (** what the refusal must name *)
  text : string;  (** the whole line, marker included *)
}
(** The one forbidden line of a fixture. *)

type unreadable =
  | No_forbidden_line of { file : string }
  | Several_forbidden_lines of { file : string; lines : int list }
  | Unnamed_forbidden_line of { file : string; line : int }
      (** a marker with nothing after it names no identifier to look for *)
(** Why a text is not a fixture. Each names the file, and the second names
    every offending line rather than the first: a fixture with two forbidden
    lines has no single control, and one with none forbids nothing. *)

val forbidden : file:string -> string -> (forbidden, unreadable) result
(** [forbidden ~file text] is the one forbidden line of [text], [file] being
    the name the error reports it under. *)

val unreadable_message : unreadable -> string
(** The refusal in one sentence, naming the file and the lines. *)

val control : forbidden -> string -> string
(** [control forbidden text] is [text] with the forbidden line removed and
    nothing else changed: every other line, in order, line endings kept. *)

type location = { path : string; first : int; last : int }
(** A source location as the compiler prints one — the word [File], the
    quoted path, then [line <n>] or [lines <n>-<m>] — with or without a
    character span. *)

val locations : string -> location list
(** Every location header in a compiler's output, in order. A line that does
    not begin with the word [File] and a quoted path is not a header, whatever
    it goes on to say. *)

val names : string -> identifier:string -> bool
(** [names output ~identifier] is whether [output] mentions [identifier] as a
    whole word — bounded on both sides by something other than a letter, a
    digit, an underscore or a quote — so [granted_to] is found inside
    [Proof.granted_to], where a dot precedes it, and not inside
    [granted_to_someone] or [granted]. *)

type verdict =
  | Refused_as_expected
      (** refused, and the output names the identifier at the location *)
  | Compiled  (** the regression: the fixture type-checked *)
  | Refused_for_another_reason of string list
      (** refused, but the output lacks what each reason names *)
(** What a compiler's output says about a fixture. *)

val judge : file:string -> forbidden -> compiled:bool -> string -> verdict
(** [judge ~file forbidden ~compiled output] reads [output] for the fixture's
    identifier and for a location whose basename is [file]'s and whose range
    covers the forbidden line. [compiled] is whether the compiler accepted the
    source, and settles the verdict on its own when it did: an accepted
    fixture is {!Compiled} whatever it printed. Every missing element is
    reported, not only the first. *)

val verdict_message : file:string -> verdict -> string
(** The verdict in a sentence or two, naming the file. *)

val exit_compiled : int
(** What the driver exits with when the consumer compiled: [0]. *)

val exit_refused : int
(** What the driver exits with when the compiler refused the consumer: [1] —
    the code the compile-fail rule accepts, and the only one. *)

val exit_unusable : int
(** What the driver exits with when it could not judge at all — no compiler,
    an unreadable fixture, a missing file, a compiler killed by a signal: [2].
    Neither of the other two, so a driver that never ran is never read as a
    refusal. An OCaml program dying of an uncaught exception exits [2] as
    well, which is why the suite reads the driver's message and not the code
    alone when it drives these cases: the code cannot tell the contract from
    a crash. *)

type termination = Exited of int | Signaled of int
(** How the compiler ended: with an exit code, or killed by a signal — as the
    runtime numbers signals, so [Sys.sigkill] is what a killed compiler
    carries. A signal is not an exit code and is never read as one: a compiler
    that was killed judged nothing. *)

val signal_name : int -> string
(** The signal by name — [SIGKILL], [SIGSEGV] and the other portable ones the
    runtime numbers — or ["signal <n>"] for one it does not know. *)

val read : string -> (string, string) result
(** [read path] is the whole content of the file at [path], or an [Error]
    naming the path and the cause: no such file, a directory, a read that
    stops short. *)

val compile :
  ?scratch:string ->
  compiler:string ->
  against:string ->
  string ->
  (termination * string, string) result
(** [compile ~compiler ~against source] type-checks the file [source] as a
    consumer module with [compiler], against the compiled interfaces in the
    directory [against], writing its own objects and the captured output into
    a working directory created under [scratch] — the temporary directory by
    default — and removed afterwards, best-effort. [Ok] carries how the
    compiler ended and everything it wrote, on both streams; [Error] is a
    working directory that could not be created, a compiler that could not be
    started, or output that could not be read back, each naming its path. *)
