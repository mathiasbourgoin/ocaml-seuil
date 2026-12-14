(** Keeping a verifier's key set current.

    A reloader holds one loaded key set, read from the one path its
    {!config} names, and verifies tokens under it. Its clock is injected, so
    every time-dependent answer below is decided against the instant the
    clock returns.

    - From {!warning_window_seconds} before the set's deadline,
      {!status} reports {!Deadline_approaching}; from the deadline on it
      reports {!Expired} and {!verify} denies every token with
      {!Key_set_v1.Key_set_expired}.
    - {!reload} reads the file again. A replacement {!Key_set_v1.load}
      accepts — a higher generation, or the same file again — replaces the set
      and the persisted state together, in one atomic step: a verification
      sees either the old set or the new one, never a mix. A refused
      replacement (a lower generation, a malformed or expired file) or an
      unreadable one changes nothing, so it never extends the current
      deadline.
    - A token whose kid is in no key of the set is denied with
      {!Token_v1.Unknown_kid}, and triggers at most one reload per
      {!reload_interval}, after which it is verified once more under
      whatever set is then current.

    The path is fixed by the configuration: no token field ever selects a
    file path or a URL, and nothing here fetches anything over a network.

    Nothing here raises, and an exception out of the injected clock or reader
    does not leave it either: a clock that raises is read as an instant out of
    range, so {!create} and {!reload} refuse with
    {!Key_set_v1.Clock_out_of_range}, {!status} reports
    {!Clock_out_of_range} and {!verify} denies with
    {!Token_v1.Clock_out_of_range}; a reader that raises is read as an
    {!Unreadable} file. Neither changes the current set. *)

val warning_window_seconds : int
(** 259200, 72 hours: {!status} reports a warning from this long before the
    key set's deadline on. *)

type config
(** A validated configuration. Abstract: only {!config} makes one. *)

(** Why {!config} refuses its arguments. *)
type config_error =
  | Relative_key_set_path
      (** the key-set path is not absolute, so the directories above it
          cannot be checked from [/] down *)
  | Reload_interval_not_positive
      (** the interval is zero or negative, which would let every token
          with an unknown kid read the file *)

val config :
  key_set_path:string ->
  audience:string ->
  reload_interval:int ->
  (config, config_error) result
(** [config ~key_set_path ~audience ~reload_interval] is the configuration of
    a reloader reading [key_set_path], verifying tokens for [audience], and
    reloading on an unknown kid at most once every [reload_interval]
    seconds. *)

val key_set_path : config -> string
(** The one path the reloader ever reads. *)

val reload_interval : config -> int
(** The smallest number of seconds between two reloads an unknown kid
    triggers. *)

(** Why the reloader has no new set. *)
type failure =
  | Unreadable of Key_set_v1.open_error  (** the file could not be read *)
  | Refused of Key_set_v1.denial  (** {!Key_set_v1.load} refused the file *)

type t
(** A reloader. *)

val create :
  ?read:(string -> (Key_set_v1.opened, Key_set_v1.open_error) result) ->
  clock:(unit -> int) ->
  persisted:Key_set_v1.persisted ->
  config ->
  (t, failure) result
(** [create ~clock ~persisted config] loads the configured file once, against
    [persisted], and answers a reloader holding it. [read], by default
    {!Key_set_v1.open_file}, is only ever called with
    {!key_set_path}[ config]. *)

val current : t -> Key_set_v1.t
(** The set verifications currently run under. *)

val persisted : t -> Key_set_v1.persisted
(** The persisted generations and digests, as of the last accepted load, for
    the consumer to store. *)

val reload : t -> (Key_set_v1.t, failure) result
(** [reload r] reads the configured file and loads it against
    [persisted r] at the clock's current instant. On success the new set and
    persisted state replace the old ones together; on failure both are kept
    as they were. *)

(** What {!status} reports about the current set's deadline. *)
type status =
  | Valid  (** more than {!warning_window_seconds} before the deadline *)
  | Deadline_approaching of { not_after : int; seconds_left : int }
      (** within {!warning_window_seconds} of the deadline: a warning *)
  | Expired  (** at or after the deadline: every token is denied *)
  | Clock_out_of_range  (** the clock is outside [\[0, MAX_TIME\]] *)

val status : t -> status
(** [status r] is the current set's deadline status at the clock's current
    instant. *)

val verify : t -> string -> (Token_v1.claims, Key_set_v1.token_denial) result
(** [verify r token] verifies [token] under the current set, for the
    configured audience, at the clock's current instant. On
    {!Token_v1.Unknown_kid}, when no unknown kid has triggered a reload in the
    last {!reload_interval} seconds, it reloads once and verifies again; the
    reload's own failure is not the answer, the second verification is. *)
