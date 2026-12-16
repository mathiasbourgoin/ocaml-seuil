(** One connection to the id database, set up the one way every connection
    is set up.

    {!open_} opens one SQLite handle of its own — never a pooled or shared
    one — then fixes {!pragmas} on it and
    reads each one back, refusing the connection if any reads back other than
    expected. [journal_mode] is a property of the database file; the four
    others are per handle, which is why every connection sets all five for
    itself.

    A connection belongs to the domain and thread that opened it. The SQLite handle
    never leaves this module — no signature here names the binding, and
    every SQL operation refuses use from any other domain or thread before
    the handle is reached, so concurrent systhreads cannot exchange a
    transaction on one handle. Each worker opens its own connection.

    Ordinary SQLite exceptions are returned as {!Sqlite} or {!Open_failed}.
    [Sys.Break] and [Out_of_memory] are not ordinary refusal results: callback
    and statement boundaries propagate them. An interrupted transaction first
    attempts rollback and always resets its joined-transaction marker. *)

type t
(** An open connection: one SQLite handle and the domain and thread that own it. *)

module Foreign_primary : sig
  type t
  (** An opaque primary captured at a reviewed supplied-callback boundary.
      The type records capture, not a theorem about arbitrary thunk provenance. *)
  val capture : (unit -> 'a) -> ('a, t) result
  (** Preserve the primary exception and its immediate raw backtrace. *)
  val propagate : t -> 'a
  (** Propagate that same primary after the caller's owned cleanup. This
      operation cannot turn a failure into an authorization success. *)
  val after_cleanup : t -> (unit -> unit) -> 'a
  (** Attempt owned cleanup once, then propagate the original captured primary
      even if cleanup itself fails. Cleanup failure cannot replace the primary. *)
end

type error =
  | Open_failed of string  (** the file could not be opened, with SQLite's reason *)
  | Pragma_mismatch of { pragma : string; expected : string; actual : string }
      (** a pragma read back other than what setup fixed: the connection is
          closed and refused rather than run without it *)
  | Unknown_pragma of string
      (** {!read_pragma} was asked for a pragma setup does not fix *)
  | Foreign_domain  (** the connection was used from a domain other than its owner *)
  | Foreign_thread  (** the connection was used from a thread other than its owner *)
  | Reentrant  (** a callback tried to use the same connection during an operation *)
  | Closed  (** the connection was used after {!close} *)
  | Deadline (** the optional original budget is exhausted, including less
                 than one usable millisecond after a SQLite lock refusal;
                 nonexhausted BUSY/LOCKED keeps its ordinary SQLite error *)
  | Sqlite of string  (** a statement failed, with SQLite's reason *)
(** Why a connection could not be opened or used. *)

type pragma = {
  name : string;  (** the pragma's name *)
  setting : string;  (** the value setup assigns *)
  expected : string;  (** the value the pragma reads back as once assigned *)
}
(** One pragma connection setup fixes. *)

val pragmas : pragma list
(** The five pragmas setup fixes, in this order: [journal_mode=WAL] (read
    back [wal]), [synchronous=FULL] ([2]: a revocation or a consumption that
    returned has survived a crash), [busy_timeout=5000] ([5000]),
    [foreign_keys=ON] ([1]) and [secure_delete=ON] ([1]: deleted rows are
    overwritten rather than left in free pages). *)

val open_ : ?busy_timeout_ms:int -> ?deadline:((unit -> Mtime.t) * Mtime.t) -> string -> (t, error) result
(** [open_ path] opens (creating if missing) the database file at [path] on a
    handle of its own, fixes {!pragmas} and reads every one back. It answers
    [Pragma_mismatch] for a database that
    cannot hold them: [":memory:"] reads [journal_mode] back as [memory].
    The connection belongs to the calling domain and systhread. Optional busy timeout is
    bounded0..5000ms (default5000). An optional original monotonic deadline
    is checked before each SQL, including setup, with remaining time sampled
    afresh to narrow lock waiting. Expired SQL refuses; owned rollback remains
    available for cleanup, never a late commit. The clock is budget-only. *)

val release_startup_deadline : t -> (t, error) result
(** Transfer an owned, open, deadline-bound connection to a long-lived service
    after startup validation, before the original deadline and outside a
    transaction. The returned connection has no deadline; the original handle
    is invalidated without closing the transferred SQLite connection. Restore
    the configured busy timeout. The returned service connection retains the
    original domain and thread owner. Ordinary deadline-bound operations do
    not call this function and remain bounded. *)

val read_pragma : t -> string -> (string, error) result
(** [read_pragma t name] is the value [name] reads back as on [t]'s handle
    now, for a [name] on {!pragmas}; any other name is [Unknown_pragma],
    since the name is spliced into the statement. *)

val open_for_provision : ?busy_timeout_ms:int ->
  ?deadline:((unit -> Mtime.t) * Mtime.t) -> string -> (t,error) result
(** Existing-file-only write connection with connection-local FULL synchronization
    and bounded lock waiting, but no persistent pragma/schema setup. Caller must
    first validate private path and hold actual anchor custody. No missing file
    is created. Ordinary {!open_} behavior is unchanged. *)

val empty_for_provision : t -> (bool,error) result
(** Closed canonical empty SQLite predicate, only inside {!immediate}. Includes
    internal schema objects, temp/attached databases and header policy. This
    does not validate path, sidecars or custody; the store owns those gates. *)

val finish_provision : t -> (unit,error) result
(** Select/read back ordinary connection policy only AFTER a committed provision
    transaction. A failure cannot undo that commit: the store must report Unknown.
    Never use this operation on a refused or rolled-back provisioning attempt. *)

val inspect : ?busy_timeout_ms:int -> ?deadline:((unit -> Mtime.t) * Mtime.t) -> string -> (t -> 'a) -> ('a, error) result
(** [inspect path f] is [f] applied to a look at the existing database at
    [path], for reading it before {!open_} would change it. The connection
    [f] gets is opened without creating a missing file ([Open_failed]),
    sets none of the database-changing {!pragmas} — only the per-handle
    busy timeout (default5000ms or the explicit bounded override) and
    [query_only=ON], so a statement that would write is an [Sqlite] error —
    and is closed when [f] returns: any later use of it is [Closed]. It
    belongs to the calling domain and systhread like any other. The optional original
    deadline has the same per-statement checks as {!open_}; it cannot renew
    a caller budget. *)

val query : t -> string -> (string option list list, error) result
(** [query t sql] runs [sql] on [t] and is every row it returned, each as
    its columns' text ([None] for SQL [NULL]), in order: [Foreign_domain]
    from another domain, [Foreign_thread] from another systhread, [Reentrant]
    from a callback inside an operation, and [Closed] after {!close}, with
    [sql] never run. A [REAL] column's text has seventeen significant
    digits, so [float_of_string] reads back exactly the float stored. This
    legacy [sqlite3_exec] callback is NOT binary-safe: an embedded NUL in a
    BLOB can truncate it. Use {!select}, including an empty parameter list,
    for BLOB/hash columns. A bounded follow-up must repair this generic reader;
    do not weaken a hash join to accommodate the representation limitation. *)

val exec : t -> string -> (unit, error) result
(** [exec t sql] runs [sql] on [t], discarding any row, refused like
    {!query}. *)

type value =
  | Int of int
  | Int64 of int64
  | Real of float
  | Text of string
  | Blob of string
  | Null
(** A value bound to a statement parameter. [Int64] preserves the complete
    SQLite signed-integer domain without a host-[int] narrowing. *)

val run : t -> string -> value list -> (int, error) result
(** [run t sql values] runs the one statement [sql] with [values] bound to
    its parameters [?1], [?2], ... in order, and is the number of rows it
    changed — [sqlite3_changes()] read right after it, which is meaningful
    for an [INSERT], [UPDATE] or [DELETE]. A [values] list whose length is
    not the statement's parameter count is an [Sqlite] error and nothing
    runs. Refused like {!query}. *)

val run_with_clock : t -> string -> values:(int -> value list) -> now:(unit -> int) -> (int, error) result
(** [run_with_clock t sql ~values ~now] samples [now] while the owned
    connection is busy, then binds [values sampled] and executes [sql] without
    releasing that guard. The caller must acquire its SQLite write lock before
    this call if row stability is required. The sample is the time decision
    point: wall time may advance before the statement finishes. Supplied clock
    and observer callbacks cannot re-enter this connection. *)

val select : t -> string -> value list -> (string option list list, error) result
(** [select t sql values] is {!query} with [values] bound as {!run} binds
    them. *)

type transaction_failure = Before_begin of error | After_begin of error
(** The phase of an infrastructure failure around {!immediate_classified}.
    [Before_begin] proves that no transaction was opened. [After_begin] means
    the commit outcome or cleanup cannot be inferred from the caller's
    observation alone. *)

val immediate_classified : ?before_commit:(unit -> (unit,'e) result) -> t ->
  (unit -> ('a, 'e) result) -> (('a, 'e) result, transaction_failure) result
(** [immediate_classified] has the semantics of {!immediate}, while retaining
    whether an infrastructure error happened before or after [BEGIN IMMEDIATE]
    succeeded. *)

val immediate : ?before_commit:(unit -> (unit,'e) result) -> t ->
  (unit -> ('a, 'e) result) -> (('a, 'e) result, error) result
(** [immediate t f] runs [f] inside one transaction opened with
    [BEGIN IMMEDIATE], which takes the database's write lock before [f]
    runs (waiting up to [busy_timeout] for another connection's). The
    transaction is committed when [f] returns [Ok], and rolled back when it
    returns [Error] or raises; [Ok r] is [f]'s own result, and [Error] is a
    failure to begin, commit or roll back (or [f]'s ordinary exception, as [Sqlite]).
    Rollback completion is checked on the same connection with an internal
    empty transaction. If that check cannot establish that the transaction
    ended, the connection is closed to release any retained writer lock. If
    closing also fails, it is quarantined: all operations except {!close}
    refuse it until a later close succeeds. SQLite can end the transaction
    before reporting a rollback error; that error is still returned, but the
    verified handle remains usable.
    If ROLLBACK propagates an ordinary exception, it becomes a typed SQLite
    error and the connection is quarantined without a probe.
    [Sys.Break] and [Out_of_memory] propagate after protected cleanup.
    It is the only public operation in [id_store/] that opens a transaction. *)
(** An optional owned precommit gate runs after a successful callback immediately
    before COMMIT. Error rolls back as a callback Error would. Omission retains
    ordinary semantics; exceptions retain the same rollback/fatal rules. *)

val joined : t -> (unit -> ('a, 'e) result) -> (('a, 'e) result, error) result
(** [joined t f] is [f ()] run inside the transaction {!immediate} already
    has open on [t], when one is — [f]'s writes then commit or roll back
    with that transaction's — and [immediate t f] otherwise. It
    is how a write that is a transaction of its own when called alone, like
    an adapter's insertion, becomes one step of an enclosing one. *)

val observe : t -> (string -> unit) -> (unit, error) result
(** [observe t f] has [f] called, from then on, with the SQL text of each
    statement run on [t], before it runs — the text only, never a value
    bound to it. Replaces any earlier observer. Only the owning thread may
    install an observer, and it cannot be replaced during an operation.
    SQL called from an observer is refused as [Reentrant]. Internal rollback
    bypasses the observer, so a throwing observer cannot block cleanup. *)

val close : t -> (unit, error) result
(** [close t] closes [t]'s handle, from the owning domain and systhread only. Any later
    use of [t] is [Closed]. *)

val error_message : error -> string
(** [error_message e] is [e] as one line for an operator. *)
