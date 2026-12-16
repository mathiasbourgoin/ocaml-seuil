(** The id store's single-use rows — authorization codes, challenges and
    refresh tokens — issued once and consumed at most once.

    A consumption is one conditional statement,
    [UPDATE ... SET consumed_at = now WHERE <hash> = ? AND consumed_at IS NULL
    AND expires_at > now], run inside a transaction opened with
    [BEGIN IMMEDIATE] ({!Connection.immediate}), and it is {!Consumed} only
    when that statement changed exactly one row ([sqlite3_changes() = 1]).
    Nothing is read before the update: no [SELECT] decides whether a row may
    be consumed. Only when the update changed no row does a [SELECT], in the
    same transaction, say why — already consumed, revoked, expired or
    unknown — and that answer is never {!Consumed}. Authorization-code
    consumption additionally requires its explicit [revoked] flag to be
    clear, so a host-local revoke-all leaves an unconsumed code unconsumed
    while making it unusable.

    [BEGIN IMMEDIATE] takes SQLite's write lock before the update runs, so
    two connections consuming the same row are serialised: the second waits
    up to [busy_timeout]. If it gets the lock, its update finds [consumed_at]
    set; if the wait expires, it returns a typed SQLite lock error and
    consumes nothing.

    Every write here — an issuance as much as a consumption — runs in its
    own {!Connection.immediate} transaction. Rows are keyed on the hash of
    their secret, never the secret (Law #6), and SQL values are bound, never
    spliced into the statement: each issuance's [INSERT] and each
    consumption's statements carry a placeholder for every value, and no
    literal. This module names no [raise], [failwith], [assert],
    [invalid_arg] or [exit]. *)

type row =
  | Authorization_code  (** a row of [authorization_codes], keyed on [code_hash] *)
  | Challenge  (** a row of [challenges], keyed on [challenge_hash] *)
  | Refresh_token  (** a row of [refresh_tokens], keyed on [token_hash] *)
(** The three kinds of single-use row. *)

val rows : row list
(** Every {!row}, once each. *)

type outcome =
  | Consumed  (** this call's update changed exactly one row: it consumed it *)
  | Already_consumed  (** the row exists and its [consumed_at] is set *)
  | Revoked  (** an authorization code exists but its explicit [revoked] flag is set *)
  | Expired  (** the row exists, is unconsumed, and its [expires_at] is not after [now] *)
  | Unknown  (** no row has this hash *)
(** What one consumption did. Only [Consumed] is a consumption. *)

val consume_statement : row -> string
(** [consume_statement row] is the one statement {!consume} runs to consume
    a [row]: [?1] is bound to [now], [?2] to the hash. *)

val consume : Connection.t -> row -> hash:string -> now:int -> (outcome, Connection.error) result
(** [consume c row ~hash ~now] consumes the [row] whose key is [hash] as of
    [now] (seconds), as described above. A row whose [expires_at] equals
    [now] is [Expired]. A failure of the transaction is an [Error] and
    consumes nothing. *)

val consume_with_clock : Connection.t -> row -> hash:string -> now:(unit -> int) ->
  (outcome, Connection.error) result
(** Consume after [BEGIN IMMEDIATE] has acquired SQLite's write lock. [now]
    is sampled once while the connection remains guarded through the update;
    the guarded update uses that exact sample for expiry and [consumed_at].
    Expiry is defined at the sample, not at a later wall-clock instant. *)

(** {1 Issuance}

    Each of these inserts one row in its own [BEGIN IMMEDIATE] transaction,
    with a [NULL] [consumed_at]. The client and the refresh family are the
    rows an authorization code and a refresh token reference. *)

val add_client :
  Connection.t -> client_id:string -> redirect_uris:string -> secret_hash:string option ->
  (unit, Connection.error) result
(** [add_client c ~client_id ~redirect_uris ~secret_hash] registers a client;
    [secret_hash] is the hash of its secret, [None] for a public client. *)

val issue_authorization_code :
  Connection.t -> code_hash:string -> client_id:string -> subject:string -> redirect_uri:string ->
  code_challenge:string -> scope:string -> expires_at:int -> (unit, Connection.error) result
(** [issue_authorization_code c ~code_hash ...] stores an unconsumed
    authorization code for a registered [client_id]. *)

val issue_challenge :
  Connection.t -> challenge_hash:string -> binding:string -> issued_at:int -> expires_at:int ->
  (unit, Connection.error) result
(** [issue_challenge c ~challenge_hash ~binding ~issued_at ~expires_at]
    stores an unconsumed challenge bound to [binding]. *)

val open_refresh_family :
  Connection.t -> family_id:string -> client_id:string -> subject:string -> scope:string ->
  created_at:int -> (unit, Connection.error) result
(** [open_refresh_family c ~family_id ...] stores a refresh family for a
    registered [client_id]. *)

val issue_refresh_token :
  Connection.t -> token_hash:string -> family_id:string -> generation:int -> expires_at:int ->
  (unit, Connection.error) result
(** [issue_refresh_token c ~token_hash ~family_id ~generation ~expires_at]
    stores an unconsumed refresh token in an open family. *)
