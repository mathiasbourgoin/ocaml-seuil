(** [seuil] — identity and authorization library.

    Numbered laws cited below are defined in [docs/security-rules.md].

    seuil answers one question — {e is this subject allowed to act on this
    resource?} — and answers it so that the answer cannot be faked. It is a
    library and not a service: no HTTP server, no router, no schema statement
    and no engine-specific SQL (Law #1). Persistence is a module signature the
    consuming application implements.

    {1 The proof is a type, not a convention}

    A consumer describes who acts by implementing {!module-type:SUBJECT} and
    what is acted upon by implementing {!module-type:RESOURCE}, then applies
    {!module:Guard}. What it gets back is a module holding an abstract type
    [authorized] and one function able to produce a value of it. Holding such
    a value {e is} the evidence that the guard said yes; there is no other way
    to come by one, and that is enforced by this interface rather than by a
    comment (Law #3).

    {!module:Guard} is {e generative}: it takes a final [()] argument, so every
    application yields a fresh [authorized] type, even two applications over
    the same pair. A proof scoped to one instantiation is therefore a type
    error where another's is expected. Were the functor applicative, two
    applications over one pair would share a type and the guarantee would hold
    only as far as consumers happened to instantiate carefully — which is the
    convention Law #3 rejects.

    A consumer needing administrative reach does {e not} instantiate a second
    time. The global administrative flag is an input on the subject that
    raises its effective container role. An application with organisations
    containing projects instantiates once over its single (subject, resource)
    pair, with the organisation as the project's container, and has exactly
    one [authorized] type.

    {1 What an administrative-only route can and cannot be handed}

    A route that must be reachable only with administrative privilege is
    written, in seuil, as a route over a resource classified at
    {!RESOURCE.administrative_role}. It is not written over a proof type of
    its own, because there is none: this interface exports one [authorized]
    type per instantiation and nothing that is administrative. So the route's
    parameter is a {!Guard.request} — what it must ask the guard about — and
    handing it a proof instead is a type error.

    Three things hold that shut, and each is checked by the suite rather than
    claimed here:

    - a proof from another instantiation is not this instantiation's type;
    - nothing exported takes an [authorized] and returns an [authorized], so a
      proof granted on a low-classification resource cannot be turned into a
      proof on the administratively-classified one;
    - the sole producer is {!Guard.decide}, which reaches the
      administratively-classified resource only through the same role
      comparison as every other request.

    What is {e not} claimed: that a value of type [authorized] tells its
    reader, in the type, which resource it was granted on. It does not. Within
    one instantiation a proof is one type, and a route that needs to know what
    it is a proof of reads {!Guard.resource_id}.

    {1 A denial says its class and nothing else}

    The library keeps eight causes apart internally — a closed variant in a
    module this interface does not export — and hands the caller one collapsed
    value: {!type:denial} for a decision, {!type:refusal} for an authentication
    attempt. Which cause it was reaches an operator through the opt-in,
    [unit]-returning callback supplied at {!Password.create} and reaches
    nothing else, because {!type:reason} is exported with no representation and
    a consumer cannot name a constructor of it.

    Collapsing the value is not on its own indistinguishability, and this
    interface does not pretend otherwise. Three separate rules carry the rest,
    and each has a check of its own: the comparison of a submitted credential
    against a stored hash is digestif's constant-time one over the whole
    digest; an identifier nothing is registered under still costs a PBKDF2
    derivation at the configured parameters, so it is not the fast answer; and
    the cool-down every refusal reports is one value applied to every class
    alike.

    What is {e claimed}: on the password path, once the fixed window has let an
    attempt through, neither the "unknown subject" branch nor the "invalid
    credential" branch returns before the derivation — so between {e those two}
    an early return tells nothing apart — and every hash comparison is
    constant-time. What is {e not} claimed: that {e every} branch of a method
    costs the same. An [attempt_key] already past its lock-out threshold
    is refused before any derivation runs, and that branch is covered instead
    by the uniform cool-down, applied identically to every denial class,
    lock-out included. Nor is it claimed that the derivation itself costs the
    same on the two branches that do reach it: a registered identifier
    derives at its own stored hash's iteration count, an unregistered one at
    the guard's configured count, and the two differ whenever a stored hash
    predates a change to that configuration — a cost differential this
    library does not hide behind a claim of parity. End-to-end wall-clock
    indistinguishability, across methods or under load, is not claimed
    either. These are bounds, not oversights, and they are written here
    rather than left to be assumed.

    {1 The total decision rule}

    {!Guard.decide} is the single decision entry point, and it evaluates, in
    this fixed order and no other: temporal eligibility, then exclusions,
    then role comparison. The global administrative flag is an input to the
    third stage alone — it raises the effective container role and nothing
    else — so it cannot bypass an active exclusion at the second. The guard
    reads the subject and resource identifiers, container, required role and
    administrator flag once before those stages. A callback that changes the
    subject or resource afterward cannot change the recorded values used by
    this decision. These reads are sequential, not atomic; mutable interiors
    of identifier and role values, and the caller's policy functions, are
    outside this guarantee.

    Temporal eligibility and exclusions are read through
    {!Guard.request}'s [eligible] and [excluded] fields, which the caller
    supplies exactly as it supplies [roles]: a function over the pair under
    decision, not an assertion about this decision. Both answer
    {!type:storage_error} rather than raise, because a consumer's storage
    cannot be trusted to be exception-free; and because a contract over
    consumer code is a convention, {!Guard.decide} additionally wraps every
    call to [roles], [eligible] and [excluded] in a single exception barrier
    of its own, so a raising implementation reaches the same denial a
    [Storage_unavailable] result would. A storage outage therefore denies
    rather than errors, and never produces an {!Guard.authorized} value.

    Nothing here raises, asserts or calls [failwith] (Law #5), and an
    unclassified resource is denied (Law #4). *)

val library_name : string
(** The opam package and library name, ["seuil"]. *)

type denial = Denied
(** Why a request was refused, as a caller sees it — which is to say, not why.

    The single constructor is the point, and it carries nothing: a caller
    cannot tell an unknown subject from an insufficient role from an
    unclassified resource, in value, in variant or in payload. The library
    keeps the distinctions it needs internally and projects them onto this
    type at the decision entry point.

    Both halves are checked rather than promised. The suite reads this
    declaration and pins its constructor list — each constructor kept whole —
    at exactly [Denied], so a second cause and a cause carried inside the one
    there is both fail, whatever either is called; and the removal that widens
    the variant is applied to these sources, compiled, and required to let a
    consumer read the cause it cannot read here. *)

type reason
(** Why the library refused, as the library itself knows it.

    Internally seuil keeps the causes apart — an identifier nothing is
    registered under, a credential that does not match, a stored hash record
    that cannot be read at all, an [attempt_key] past its lock-out threshold, a
    grant outside its dates, an exclusion naming the subject, a resource
    carrying no classification, a role below the one required. Eight cases, a
    closed variant declared in an internal module that this interface does not
    export.

    What is exported is this name and no representation: there is no
    constructor to apply and no alias to match through, so consumer code
    cannot pattern-match a cause out of a value of this type — the program
    does not compile, and a paired compile fixture in the suite reads that off
    a real compiler rather than claiming it. {!val:reason_message} is what an
    operator's callback turns it into.

    What is {e not} claimed: that a consumer who opts into
    {!Password.create}'s callback is prevented from recording what it is
    handed. It is given the reason on purpose, so that operators have
    diagnostics; what the guarantee holds shut is the other route — the value
    the library {e returns}, which is {!type:refusal} and carries no cause at
    all, whether or not a callback was supplied. *)

val reason_message : reason -> string
(** What an operator is told about a refusal. This is the diagnostic half of
    the arrangement: the detail exists, it reaches whoever asked for it
    through the audit callback, and it never reaches the caller's value. *)

type refusal = { denied : denial; retry_after : float }
(** The external collapsing projection, and the only failure an authentication
    attempt hands back.

    Every one of the eight internal causes is mapped onto this by a single
    function applied at the single point a refusal is built, so an invalid
    credential and an unknown subject are one value: the same variant, and a
    retry-after of the same shape — the configured cool-down, which does not
    depend on the class. The suite drives both and compares the values, and a
    removal that made the duration depend on the cause is applied to these
    sources, built, and run until it fails.

    [retry_after] is a duration in seconds, and it is reported rather than
    slept: a library that slept would block its consumer's scheduler, so the
    cool-down is a number the caller is told to honour.

    The record has two fields and the suite pins them, for the same reason
    {!type:denial}'s constructor list is pinned: a third field is where a
    cause would travel, whatever it were called. *)

type invalid_parameters =
  | Iterations_not_positive of int
  | Derived_key_length_not_positive of int
  | Attempts_not_positive of int
  | Window_not_positive of float
  | Cool_down_negative of float
(** Why a set of parameters was refused, naming the value that triggered it.

    These are the values the derivation and the lock-out would be undefined
    on. They are reported as a typed error and never raised (Law #5), which is
    also what keeps the library from ever handing [Pbkdf.pbkdf2] an argument
    that function would refuse. *)

val invalid_parameters_message : invalid_parameters -> string
(** The refusal in one sentence, naming the value that triggered it. *)

type invalid_configuration =
  | Iterations_below_floor of int
  | Derived_key_length_unsupported of int
  | Salt_empty
(** Why a configuration was refused at the one point it could still be
    refused as a typed error rather than silently produce an unusable record.

    [Iterations_below_floor] is {!Password.create}'s own refusal: the
    600 000-iteration floor is a rule on {e configuration}, checked once, at
    construction, before a guard exists and therefore before anything on
    this path could reach the derivation primitive. A stored record already
    recording fewer iterations is not affected by it — {!Password.authenticate}
    still verifies it, at the count it names, and answers with a rehash
    rather than a refusal.

    [Derived_key_length_unsupported] is shared by {!Password.create} and
    {!val:hash_password}: a derived-key length other than 32 bytes can never
    subsequently be read back by {!Password.authenticate}'s own
    {!type:hash} reader, so both the guard's construction and the one
    function that ever writes a fresh record down refuse it, rather than
    let a record be written that could never verify.

    [Salt_empty] is {!val:hash_password}'s own refusal of an empty salt: a
    record derived under no salt is the same for every credential holding
    the same password. *)

val invalid_configuration_message : invalid_configuration -> string
(** The refusal in one sentence, naming the value that triggered it. *)

type parameters
(** The cost of a derivation and the shape of the lock-out window: the PBKDF2
    iteration count, the number of failed attempts a fixed window tolerates,
    the length of that window and the cool-down every refusal reports.

    Abstract, because a value of this type has been through {!val:parameters}
    and is therefore inside the domain the derivation requires. *)

val parameters :
  ?iterations:int ->
  ?derived_key_length:int ->
  ?attempts:int ->
  ?window:float ->
  ?cool_down:float ->
  unit ->
  (parameters, invalid_parameters) result
(** The parameters, with every omission answered by the safe value and every
    value given checked (Law #4). Omitting all of them is
    {!val:default_parameters}: 600 000 PBKDF2-HMAC-SHA256 iterations, a
    32-byte derived key, five attempts to a fifteen-minute window, and a
    one-second cool-down. There is no lenient default to fall into, because
    there is no default that is not the safe one.

    [window] must be finite and strictly positive and
    [cool_down] finite and non-negative; NaN, [infinity] and [neg_infinity]
    are refused as {!Window_not_positive} and {!Cool_down_negative}, since a
    NaN window would make every lockout comparison false.

    [derived_key_length] must be positive, the domain the derivation
    primitive is defined on; {!Password.create} additionally requires it to
    be exactly 32 bytes, and {!val:hash_password} refuses to
    write a record down under any other length, since no such record could
    subsequently be read back by {!Password.authenticate}. *)

val default_parameters : parameters
(** What every omission yields, as a value. *)

val iterations : parameters -> int
(** The PBKDF2 iteration count every derivation on the authentication path
    runs at, the dummy one included. *)

val derived_key_length : parameters -> int
(** The length, in bytes, of the key PBKDF2 derives. *)

val attempts : parameters -> int
(** How many failed attempts a fixed window tolerates before the key is
    locked out. *)

val window : parameters -> float
(** How long that window is, in seconds. *)

val cool_down : parameters -> float
(** The cool-down every refusal reports, in seconds. One value, applied to
    every denial class alike — which is what makes {!type:refusal}'s
    retry-after carry no information about the cause. *)

type hash
(** A stored password hash: a salt, the PBKDF2 iteration count it was derived
    at, and the digest PBKDF2-HMAC-SHA256 produced. Abstract, and there is
    deliberately nothing here that takes one and hands back a string — the
    plaintext was derived from and dropped, and the suite's removal of that
    property adds the field and the reader together and watches the check fail
    (Law #6).

    The iteration count travels with the hash rather than being read back off
    the guard's current {!type:parameters}, so that raising the configured
    count for new credentials never silently invalidates one stored under a
    lower one: {!Password.authenticate} derives a registered identifier's
    attempt at the count {e that hash} was made with. *)

val hash_of_stored :
  algorithm:string -> salt:string -> iterations:int -> derived_key:string -> hash
(** [hash_of_stored ~algorithm ~salt ~iterations ~derived_key] reads a
    consumer's stored row back as a {!type:hash}. It derives nothing, and so
    applies no floor and no salt rule of its own: a row written under an
    older, lower configuration must stay readable, and
    {!Password.authenticate} refuses a malformed one (unknown algorithm,
    non-positive iterations, a derived key that is not 32 bytes) as
    {!Reason.Malformed_credential}. A record to {e write} comes from
    {!val:hash_password} alone, which refuses fewer than 600 000 iterations. *)

type stored_hash = { algorithm : string; salt : string; iterations : int; derived_key : string }
(** The non-plaintext fields a consumer persists for a password hash. *)

val stored_hash : hash -> stored_hash
(** Projects a hash to its storage fields; it never exposes a password. *)

val hash_password :
  parameters -> salt:string -> password:string -> (hash, invalid_configuration) result
(** [hash_password parameters ~salt ~password] is what a consumer stores. The
    derivation is [kdf]'s PBKDF2-HMAC-SHA256 at [parameters]' iteration count
    (Law #2), which the hash keeps; the salt is the consumer's to generate,
    uniquely per credential, and that is a precondition this library cannot
    check for them.

    [parameters] only requires a {e positive} derived-key length — the
    domain the derivation primitive is defined on — because it is shared
    with the lockout fields. A positive length other than 32 bytes would
    still derive without raising, but the record it produced could never
    subsequently be read back by {!Password.authenticate}, whose
    {!type:hash} reader refuses any other length. Rather than let such a
    record be written down and discovered unreadable only later, this is
    refused here, as {!Derived_key_length_unsupported}.

    The iteration floor is enforced here as well as at {!Password.create}:
    fewer than 600 000 iterations is {!Iterations_below_floor}, and an empty
    [salt] is {!Salt_empty}, so the floor no longer depends on a record's
    having passed through a guard. *)

module type CREDENTIALS = sig
  type subject
  (** The principal an identifier names, as the consumer models it. *)

  val lookup : string -> (subject * hash) option
  (** The subject registered under a submitted identifier and the hash stored
      for it, or [None] when nothing is registered under it.

      [None] is not an error and not an early exit: the authentication path
      derives at the configured parameters either way, so the two answers cost
      the same. *)
end
(** What a consumer must say about who is registered under an identifier. *)

type standing =
  | Attempts_remain
      (** The key is below the lockout threshold inside its current
          window, or holds no window at all: an attempt may proceed. *)
  | Threshold_reached
      (** The key's failures inside its window have reached the
          threshold: every attempt is refused until the window elapses. The
          value behind this answer saturates at the threshold and never wraps
          or resets on overflow, so once a key is here it stays here
          for the rest of its window whatever else is recorded against it. *)
(** What a failure counter tells the authentication path, and the whole of
    what it tells it. Never the count: the path decides on the standing, so
    there is no integer for a caller to compare against the threshold itself
    — a check-then-act is closed by not exporting the count a caller would
    otherwise read. The suite pins this list at exactly these
    two constructors and asserts that neither guarded step of
    {!FAILURE_COUNTER_STORAGE} mentions [int] in result position. *)

type counter_error =
  | Live_key_bound
      (** A store that cannot make room at its live-key bound — it has no
          eviction — reports that this key's attempt cannot be counted. The
          path treats this exactly as a lockout (Law #4). The in-memory
          reference answers it only when every row it holds is locked out and
          still inside its window: it evicts the oldest unlocked
          row instead, so a table full of attacker-chosen keys that have not
          reached the threshold is not a lockout of everyone. *)
  | Counters_unavailable
      (** The store could not answer at all. Denied the same way. *)
(** Why a counter store refused. Two causes and no third, pinned by the suite:
    the path denies on either, and a third constructor is where an ambiguous
    "it probably went through" would travel. *)

module type FAILURE_COUNTER_STORAGE = sig
  type attempt_key
  (** What a counter is keyed on: an opaque key the calling application
      supplies, never one the library derives from a submitted identifier. The counter is addressed only by this key, so it maps
      exactly [attempt_key -> (count, window_start)] — no identifier column,
      no engine-specific SQL — and a key nothing is registered under is
      counted exactly as one that is. The signature carries an opaque lockout
      key plus a method tag and is method-agnostic — but the tag is not a
      field inside it, because a field would be one more thing every consumer
      has to populate and one more place to get wrong. The tag is the module
      {e instantiation} itself: {!Password} is [FAILURE_COUNTER_STORAGE with
      type attempt_key = string], its own application of this signature over
      its own abstract [attempt_key], and a future method (bearer token,
      passkey) needing a lockout would apply this very signature again, over
      its own [attempt_key], without changing a single declaration here or in
      the guard. One application per method is what tags a store to its
      method. The in-memory implementation is generative: separate
      instantiations keep separate tables, as the suite checks. *)

  val standing :
    attempt_key -> now:float -> parameters -> (standing, counter_error) result
  (** [standing attempt_key ~now parameters] is where the key stands at
      the injected time [now], judged against {!val:attempts} and
      {!val:window} of [parameters]: {!Threshold_reached} when the failures
      inside its current window have reached the threshold, {!Attempts_remain}
      otherwise — including when it holds no row, or a row whose window has
      elapsed. It writes nothing. A full store does not change the answer
      for a key holding no row: it is [Attempts_remain], and {!val:reserve}
      makes room by eviction. *)

  val reserve :
    attempt_key -> now:float -> parameters -> (standing, counter_error) result
  (** [reserve attempt_key ~now parameters] is the atomic admission step, and
      the one the authentication paths call {e before} the expensive check:
      a single indivisible check-and-count. [Ok Attempts_remain] means the
      attempt was admitted and is already counted against the key (a first
      attempt opens a window with one counted); [Ok Threshold_reached] means
      the key had already reached the threshold inside its window and the
      attempt was refused, nothing changed. So of N concurrent reservations
      against a key with K attempts remaining, at most K are admitted. A
      success is refunded by {!val:reset}; a failure needs no further write.
      A key holding no row when the store is full makes room by reclaiming
      elapsed rows and then evicting the oldest row that is not locked out
      (a row at or above its threshold inside its window is never
      evicted); only when every row is such a locked one does it answer
      [Error Live_key_bound], which the authentication paths refuse. *)

  val record_failure :
    attempt_key -> now:float -> parameters -> (standing, counter_error) result
  (** [record_failure attempt_key ~now parameters] is the guarded step. Inside a
      live window it adds one failure, {e saturating} at the threshold — the
      value never wraps and never resets on overflow, which would clear a
      lockout — and answers with the standing after the step. Past an elapsed
      window, or with no row at all, it opens a fresh window at [now] with one
      failure. Opening a row for a previously unseen key is the only
      way the store grows, and it is what the live-key bound governs: an
      implementation applies its one stated policy there — reclaiming rows
      the sweep would remove, then evicting the oldest row not at its
      threshold, or answering [Error Live_key_bound] when there is none —
      and never grows without limit. *)

  val reset : attempt_key -> (unit, counter_error) result
  (** [reset attempt_key] removes the key's row, whatever it holds. This
      is the explicit successful-authentication reset, the refund of a
      reservation: {!Password} and {!val:ssh_authenticate} both call it on a
      success. It is the only operation that clears a row at its owner's
      request. *)

  val sweep : now:float -> parameters -> (unit, counter_error) result
  (** [sweep ~now parameters] is the mandatory expiry sweep: it removes every
      row whose window elapsed before the injected time [now], so the live-key
      count decreases by exactly those rows. Rows it removes are elapsed ones;
      it is not the only thing that removes a row the owner did not ask to
      clear, since {!val:reserve} and {!val:record_failure} evict the oldest
      row that is not locked out when a previously unseen key finds the table
      full. A row at or above its threshold inside its window is never
      evicted, so flooding cannot clear a lockout. *)
end
(** What a consumer must implement to let seuil count failures and lock an
    attempt key out. Bounded in the number of live {e keys}, never in the
    counter {e value}; swept against injected time, never a clock of its own.

    The member list is pinned by the suite at exactly these six, so no raw
    count and no bulk-clear operation can be added to it unnoticed. Rows leave
    the table in three ways: {!val:reset} (the owner's refund), {!val:sweep}
    (elapsed rows), and eviction of the oldest {e unlocked} row by
    {!val:reserve} or {!val:record_failure} under pressure on the bound. *)

val default_live_key_bound : int
(** The live-key bound {!Password.create} builds its own store at when it is
    handed none: 65 536 attempt keys. Bounded rather than unbounded because an
    omission must be answered by the safe value (Law #4); this large because a
    flood of that many distinct failing keys inside one window evicts
    the oldest unlocked rows rather than denying new keys. A locked-out row
    is never evicted, so the flood cannot unlock anybody; only a
    table of that many locked rows refuses a new key. The suite pins the
    value, fills a store with this bound and reads the admission, by eviction,
    one past it. *)

val max_attempt_key_length : int
(** The longest attempt key {!Memory_failure_counters} holds as given: 256
    bytes. A longer key — an SSH principal chosen by an attacker, say — is held
    by its SHA-256 digest instead, never truncated, so two long keys sharing a
    prefix stay two rows and the memory a row costs is bounded. Short and long
    forms are tagged apart, so a short key spelling a long key's digest is a
    row of its own. The suite
    pins the value and exercises a bounded store with huge keys. *)

module Memory_failure_counters (Bound : sig
  val live_key_bound : int
  (** The most rows the store will hold. Pressure evicts the oldest
      unlocked row to admit a new key. A bound of zero or less is raised to one, so
      the table is never unbounded; the suite fills such a store and reads
      that it holds exactly one row. *)
end)
() : sig
  include FAILURE_COUNTER_STORAGE with type attempt_key = string

  val live_keys : unit -> int
  (** How many rows the store holds, elapsed-but-unswept ones included. An
      observable for the conformance kit and for a consumer's own monitoring;
      the authentication path never reads it. *)

  val failures : attempt_key -> int option
  (** The failures held against the attempt key, or [None] when it holds no
      row. The value the kit watches saturate at the threshold. The path never
      reads it: it decides on {!type:standing}, which {!val:reserve} and
      {!val:record_failure} answer with. *)
end
(** The in-memory reference implementation of {!FAILURE_COUNTER_STORAGE},
    keyed on the caller-supplied opaque attempt key: one fixed window per key,
    the value saturating at the threshold, the bound applied by one policy —
    reclaim what the sweep would remove, otherwise evict the oldest row that is
    not locked out, otherwise answer [Live_key_bound] — behind a mutex
    so every operation is one indivisible step even under concurrent domains.
    A sequential oracle: it models nothing of any engine's transactions or
    isolation (Law #1), and it reads no clock — time is the [now] each call
    is handed.

    Generative: each application is a store of its own, which is how a test
    keeps its rows apart from every other test's and how {!Password.create}
    gives each guard a fresh table. *)

module Password (C : CREDENTIALS) : sig
  type t
  (** The guard on the password path: its parameters, its audit callback if it
      was given one, its clock, and the failure counters it is keeping. *)

  type counters = (module FAILURE_COUNTER_STORAGE with type attempt_key = string)
  (** The failure-counter store a guard counts against, keyed on the
      caller-supplied opaque {!val:authenticate}'s [attempt_key], packed as a
      first-class module so a consumer can hand over one of its own. *)

  type verified = { subject : C.subject; needs_rehash : hash option }
  (** What a successful {!val:authenticate} hands back.
      [needs_rehash] is [None] when the stored record already sits at the
      guard's currently configured cost, and [Some record] when it is
      below it: [record] is a fresh one, derived at the current parameters
      under the credential's existing salt, which the caller is expected to
      persist through its own storage — the library performs no I/O of its
      own (Law #1), so it hands the record back rather than writing it. *)

  val create :
    ?audit:(reason -> unit) ->
    ?counters:counters ->
    now:(unit -> float) ->
    parameters ->
    (t, invalid_configuration) result
  (** [create ?audit ?counters ~now parameters] is a guard, or a typed
      refusal.

      [parameters] is validated before any guard exists and therefore
      before anything on this path could reach the derivation primitive: an iteration count below the 600 000 floor is
      {!Iterations_below_floor}, and a derived-key length other than 32
      bytes — the one length {!val:authenticate} can subsequently read back
      — is {!Derived_key_length_unsupported}. The floor is a rule on
      {e configuration} alone: a stored record already recording fewer
      iterations is not affected by it, and {!val:authenticate} answers it
      with a rehash rather than a refusal.

      [audit] is the opt-in diagnostic channel, supplied here at construction
      and nowhere else. It is handed the internal {!type:reason} on every
      denial and returns [unit], so what it is given cannot flow back into the
      value {!val:authenticate} hands the caller — that value is the collapsed
      {!type:refusal} whether or not a callback was supplied, which the suite
      drives both ways and compares.

      [counters] is the failure-counter store — a consumer's own
      implementation of {!FAILURE_COUNTER_STORAGE}, or, when omitted, a fresh
      {!Memory_failure_counters} at {!default_live_key_bound}. The omission is
      answered by a bounded store and never an unbounded one (Law #4).

      [now] is the clock the fixed window is measured against, and the time
      the store is handed on every call. The library does not choose one: a
      wall clock is the consumer's, and a test's is a value it moves by hand.

      As with {!Guard.decide}, failures from [audit], [now] or
      {!CREDENTIALS.lookup} are refused by {!Password.authenticate}'s outer
      exception barrier. Its fallback reports the configured cool-down without
      invoking the failing audit callback again (Law #5). *)

  val authenticate :
    t ->
    identifier:string ->
    attempt_key:string ->
    password:string ->
    (verified, refusal) result
  (** [authenticate guard ~identifier ~attempt_key ~password] is the single
      entry point of the password path.

      [identifier] is looked up in {!CREDENTIALS} to find who, if anyone, is
      registered. [attempt_key] is the opaque lockout key the calling
      application supplies: the library counts and locks out
      by [attempt_key] alone, and never derives it from [identifier] — a
      consumer that wants the two to coincide passes the same string as both,
      but the library itself does not make that choice. Folding a second
      dimension (a client-network bucket, say) into the lockout is therefore
      the consumer's to do, by shaping [attempt_key], never the library's.

      In order: the store's expiry sweep runs against [now], then the
      store's {!FAILURE_COUNTER_STORAGE.reserve} is called for
      [attempt_key], one nothing is registered under included — so the
      derivations an unknown key forces are bounded per key exactly as a
      registered one's are. An [attempt_key] already past its lock-out
      threshold is refused immediately, before any derivation runs, and so is
      one the store could not answer for — at its live-key bound, or
      unavailable — with the very same refusal, so a store under pressure is
      no more an oracle than a lockout is; that branch is covered separately,
      by the uniform cool-down applied identically to every denial class.
      There is no unthrottled fallback: an open lockout window always
      decides deny. Otherwise, whether or not the
      identifier exists, one PBKDF2 derivation runs — at the stored hash's own
      iteration count for a registered identifier, so raising the guard's
      configured count never invalidates a hash stored under a lower one, and
      at [parameters]' iteration count for one that does not exist — against
      the stored salt or against a fixed one, and the result is compared with
      digestif's constant-time equality over the whole digest. Neither the
      "unknown subject" branch nor the "invalid credential" branch returns
      before that derivation, which is what keeps "unknown subject" from being
      the fast answer between {e those two}. A stored record this library
      cannot read at all — an unknown algorithm, zero iterations, a bad
      derived-key length — is folded into the same dummy derivation rather
      than answered on the spot, and denied.

      {b The one timing difference that remains.} The two sides
      are made uniform only {e downward}: a record stored at {e fewer}
      iterations than [parameters]' count is derived at its own count and then
      padded to the configured one, so it costs exactly what an unknown
      identifier costs ({!val:derivation_work} reads equal). A record stored at
      {e more} iterations than the configured count costs its own, larger,
      count, while an unknown identifier and a malformed record cost the
      configured count: refusing the former takes measurably longer. The
      unknown path cannot be raised to match, because the count it would have
      to match is a property of the very record it has not found. It is
      accepted, and is bounded, for three reasons: it exists only while a
      consumer keeps a record above the guard's configured cost, which it
      removes by configuring the guard at the highest count it stores; what it
      tells a caller is that an identifier is registered at a stronger cost,
      never the password nor which of two records is stored; and every probe
      that reads it spends one reservation of [attempt_key], so it is
      bounded by the lockout exactly as any other attempt. The suite pins both
      numbers, so a change that widens or silently closes the difference is
      reported rather than read as the live rule.

      On success, a second derivation runs, at the guard's currently
      configured parameters, exactly when the record just verified sits
      below them: {!type:verified}'s [needs_rehash]
      carries the freshly derived record, for the caller to persist; a
      record already at the current cost costs one derivation, as before.
      A success resets [attempt_key]'s counter, not [identifier]'s — the
      counter never held [identifier] to begin with.

      Every refusal is the same value. Which of the causes it was reaches the
      audit callback and nothing else, and the callback is never handed
      [identifier] or [attempt_key] — a failed attempt's counter row and any
      audited line therefore never carry the submitted identifier (Law #6). *)

  val derivations : t -> int
  (** How many derivations this guard has performed. It is here so that
      "an unknown identifier costs a derivation too" is a number a test reads
      rather than a duration it times, and so that "the lock-out bounds them"
      is the same number ceasing to move. It says nothing about any subject
      and is not part of a decision. *)

  val derivation_work : t -> int
  (** The total PBKDF2 iterations this guard has spent, the work behind
      {!derivations}. A known identifier whose stored record sits below the
      guard's configured count is verified at the count it names and the
      shortfall is then derived on top, so every attempt, whatever it names,
      spends at least the configured count before its verdict: unknown
      identifier and legacy record alike. A number a test reads rather than a
      duration it times. *)
end
(** [Password (C)] is the password authentication path over a consumer's
    directory of credentials. *)

type storage_error = Storage_unavailable
(** Why a consumer's storage could not answer a temporal-eligibility or
    exclusion query. The single constructor is the whole contract: the
    signature offers no way to report failure by exception, only this typed
    result — and {!Guard.decide} still does not trust that on its own, since a
    contract over consumer code is a convention. What raises anyway is caught
    at the single exception barrier described at {!module:Guard} and mapped to
    the same denial this type would have produced. *)

type token_digest
(** The abstract lookup key for a secret-keyed credential — a bearer token,
    typically. Its only constructor is {!val:hash_token}, which hashes with
    [digestif] (Law #2) rather than injecting: there is no public constructor
    of any other shape and no route from a raw [string], so a value of this
    type can never be a plaintext secret and a storage implementation
    receiving one can never have been handed, or have reconstructed, the
    secret it was derived from (Law #6). {!val:token_digest_bytes} exposes only
    the derived hash bytes for storage. The constructor boundary is checked
    by a compile-fail fixture against a real compiler; a signature mutation
    that adds a plaintext-string accessor is rejected by the interface check. *)

val hash_token : string -> token_digest
(** [hash_token secret] is the digest {!CREDENTIAL_STORAGE.lookup} is keyed on
    and {!val:token_matches} verifies against — [digestif]'s SHA-256 over the
    raw secret (Law #2), never a hand-written one. This is the only route by
    which a value of {!type:token_digest} comes to exist. *)

val token_digest_bytes : token_digest -> bytes
(** [token_digest_bytes digest] returns a fresh 32-byte copy of the raw SHA-256
    hash for a storage key. It uses [digestif]'s explicit raw serialization;
    the submitted plaintext is never retained in {!type:token_digest}. *)

val token_matches : token_digest -> token_digest -> bool
(** [token_matches presented stored] is whether a freshly hashed presented
    secret matches a digest already on file, compared with [digestif]'s
    constant-time equality over the whole digest — the same comparison
    {!module:Password}'s path makes, with a bare digest here in place of a
    key-derivation function there. A storage implementation is never asked to
    make this comparison: {!CREDENTIAL_STORAGE.lookup} performs only an
    equality probe on the opaque digest to find the row, and verifying the
    presented secret against what it found is this library's alone. *)

val token_digest_matches_stored_bytes : token_digest -> stored_hash:string -> bool
(** [token_digest_matches_stored_bytes presented ~stored_hash] checks a
    database value against a freshly hashed secret. Only exactly 32 raw
    SHA-256 bytes are accepted; digest equality uses {!val:token_matches}.
    This does not provide a way to construct a {!type:token_digest} from
    stored bytes. *)

type revoked = Revoked
(** The result of a revocation that took effect. Carries nothing beyond the
    fact: the only question {!CREDENTIAL_STORAGE.revoke_credential} answers is
    whether this call was the one that removed the credential, never how many
    rows a driver reports moved. *)

type revoke_error =
  | Last_credential
      (** The referenced credential exists, belongs to the subject, is
          active, and is the subject's last active credential counting
          across every authentication method: removing it would leave the
          subject with none, so the store refused and left it in place. This
          cause is reserved for exactly that case, never for a credential
          that was never there to remove. *)
  | Non_atomic_storage
      (** The store cannot make the "is this the last active credential" test
          and the removal one indivisible step, so it refuses rather than
          risk the check-then-act race a COUNT-then-DELETE would be exposed
          to (Law #4). *)
  | Not_found
      (** The guarded step affected no row for a reason other than
          {!Last_credential}: the referenced credential does not exist, does
          not belong to this subject, or is already inactive. A store cannot
          always tell these three apart from one another, but it must never
          report one of them as {!Last_credential}, which names a distinct
          and narrower condition. *)
(** Why {!CREDENTIAL_STORAGE.revoke_credential} refused. Every cause, and any
    outcome where the guarded step affected no row, is reported as an
    [Error] and never as [Ok Revoked]. *)

type credential_status = Active | Inactive
(** Whether the row {!CREDENTIAL_STORAGE.lookup} found is still live for
    authentication purposes (revocation half of "expired or revoked
    eligibility never authorizes"). A store that revokes a credential by
    deleting its row answers [None] from then on, the same as an
    expired-and-deleted row — nothing new is needed there. A store that
    revokes {e in place}, leaving the row present (for audit, say), must
    report [Inactive] rather than let {!val:bearer_authenticate} infer
    liveness from the row's mere presence: exactly the reasoning
    {!val:bearer_authenticate}'s expiry comparison already rests on
    (Law #4) — a row existing is never on its own a reason to grant. *)

module type CREDENTIAL_STORAGE = sig
  type subject
  (** The principal owning credentials, as the consumer models it. *)

  type credential_ref
  (** The consumer's own reference to one stored credential row — which row a
      revocation targets. Not a lookup key and not a secret: {!val:lookup}
      defines the secret-keyed lookup; this alone names which row is being
      revoked. *)

  val lookup : token_digest -> (subject * token_digest * float * credential_status) option
  (** [lookup digest] is the subject registered under the credential whose own
      unique secret-derived column equals [digest], together with that
      column's stored value, its expiry and its {!type:credential_status}, or
      [None] when no row's digest matches. Keyed on the credential's own
      secret-derived column and never on the subject — the design's own
      requirement, which also satisfies a bearer token's "lookup by token
      hash" — so a newest-key-only, subject-keyed lookup cannot be written
      against this signature, and a single point probe is enough to answer
      "does this token exist", "is it still live" and "was it revoked": there is no second query for a caller to make.
      [digest] is never a plaintext: {!type:token_digest} has no public
      constructor besides {!val:hash_token}, so an implementation of this
      operation cannot receive, and cannot reconstruct, the secret it was
      derived from (Law #6). Finding the row is the store's own equality
      probe on an opaque digest — comparing two abstract values for equality
      needs no access to their representation — and verifying the presented
      secret against what it found is {!val:token_matches}'s, performed by the
      library and never trusted to the store. The expiry is a value the store
      hands back, read from wherever it was written at issuance; this
      signature carries no issuance operation of its own: issuance stays with
      the consumer. What {e counts} as an expiry is
      entirely the consumer's to define — this library only ever compares it
      against an injected clock. The status is likewise
      the store's own to report — {!val:revoke_credential} is what changes a
      credential's fate, this operation only relays what the store currently
      holds — and {!val:bearer_authenticate} treats anything but [Active] the
      same as an absent row: a denial. *)

  val revoke_credential : subject -> credential_ref -> (revoked, revoke_error) result
  (** [revoke_credential subject credential_ref] removes the referenced
      credential, unless it is [subject]'s last active credential counting
      across every authentication method, in which case it refuses with
      {!Last_credential} and leaves the credential exactly as it was. A
      credential that does not exist, does not belong to [subject], or is
      already inactive is refused with {!Not_found} instead — a different
      cause, because nothing was there to be the last one of anything.

      The "is this the last one" test and the removal are one indivisible
      step: no caller can observe a state where the test passed and a
      concurrent revocation has already removed the credential the count
      relied on. A store unable to make that indivisible answers
      {!Non_atomic_storage} instead of proceeding. Atomicity is an obligation
      this signature states; discharging it — inside the consumer's own
      transaction — is the consumer's, never engine-specific SQL written here
      (Law #1).

      There is deliberately no operation in this signature returning a
      standalone count of a subject's active credentials: cross-method
      counting exists only inside this one guarded step, so a
      COUNT-then-DELETE cannot be written against it. *)

  val delete_expired : before:float -> (int, storage_error) result
  (** [delete_expired ~before] is the one explicit, consumer-triggered
      operation this signature offers for reclaiming storage occupied by rows
      whose expiry is at or before [before]. It is pure
      housekeeping and never runs on its own: this library ships no
      background thread, no timer and no scheduling of any kind, so nothing
      calls this but the consumer's own cron, CLI or maintenance route.
      Deleting a row, or leaving it in place, never changes what
      {!val:bearer_authenticate} answers for it — expiry is decided there by
      comparison against the injected clock, never by a row's presence or
      absence (Law #4) — so a consumer that never calls this at all is
      accumulating storage, not an authorization defect. Returns the count of
      rows actually deleted, or a typed {!type:storage_error}, and never
      raises (Law #5). *)
end
(** What a consumer must implement to let seuil find, revoke and expire a
    stored credential. The cross-method active-credential count
    {!val:revoke_credential} needs is never itself exported; the
    lookup {!val:lookup} needs is keyed on the credential's own secret-derived
    digest and never on the subject, and a plaintext secret can never cross
    into this signature at all; a subject may hold more than one
    live row at once, each with its own expiry compared against an injected
    clock rather than trusted from a row's continued existence, and reclaiming
    an expired row is the one explicit operation {!val:delete_expired} offers,
    never something this library schedules for itself. *)

val bearer_authenticate :
  (module CREDENTIAL_STORAGE with type subject = 'subject) ->
  now:(unit -> float) ->
  string ->
  ('subject, denial) result
(** [bearer_authenticate store ~now token] is the bearer-token verification
    path: it hashes [token] in memory with {!val:hash_token} —
    never persisted, logged, or passed in argv (Law #6) — performs the one
    point probe {!CREDENTIAL_STORAGE.lookup} offers, verifies the presented
    digest against what it found with {!val:token_matches}'s constant-time
    comparison, compares the row's expiry against [now ()], and requires its
    {!type:credential_status} to be [Active]. A subject holding several live,
    labelled tokens is authenticated by presenting any one of them; an
    expired token is denied whether or not its storage row has been deleted,
    a revoked token is denied whether the store revokes by deleting the row
    or by reporting it [Inactive] while it stays present, and a row
    {!CREDENTIAL_STORAGE.lookup} never finds is denied identically —
    {!type:denial} carries no representation, so a consumer cannot
    distinguish "no such token", "wrong token", "expired token" and "revoked
    token" from the value alone. A row {!CREDENTIAL_STORAGE.lookup} never
    finds does not return the moment it is found missing: a miss is folded into a dummy row of the same shape a found
    row has, so it spends the very same digest, expiry and status comparisons
    the found branch does before a verdict is reached. None of the three is
    short-circuited by another, so — restricted to these three comparisons
    this module itself performs once {!CREDENTIAL_STORAGE.lookup} has
    returned — a wrong-secret denial on a real row, an expired-or-revoked
    genuine token's denial, and a no-such-token miss all cost the same; the
    storage probe's own miss does not stand out as a place any of them
    could still be told apart within that portion. The probe itself is
    {!CREDENTIAL_STORAGE}'s own implementation, outside this library's
    control or testing, so this equal-cost guarantee says nothing about
    whatever time {!CREDENTIAL_STORAGE.lookup} takes to distinguish a hit
    from a miss. This call never writes: reclaiming expired
    storage is {!CREDENTIAL_STORAGE.delete_expired}'s own, separate,
    explicitly consumer-triggered operation, never a side effect of
    verification. Exceptions from [now] or the storage probe are converted to
    [Error Denied]. Total: every branch returns, none raises, asserts, or
    [failwith]s (Law #5). *)

type consumed = Consumed | Not_consumed
(** The result of a single-use challenge consumption attempt.

    [Consumed] means this call is the one that transitioned the challenge
    from unconsumed to consumed; every other case — already consumed,
    expired, absent, or lost to a concurrent winner — is [Not_consumed].
    There is deliberately no third constructor and no raw affected-row count
    anywhere near this type: an ambiguous or unavailable storage outcome has
    nothing to be but [Not_consumed], so a decision path that consumes this
    result treats it as a denial and never as a consumption without needing
    to be told to (Law #4). The suite pins this list at exactly these two
    constructors, for the same reason {!type:revoke_error}'s list is
    pinned. *)

module type CHALLENGE_STORAGE = sig
  type challenge_ref
  (** The consumer's own reference to one single-use challenge row. *)

  val consume_challenge : challenge_ref -> consumed
  (** [consume_challenge challenge_ref] performs the guarded update: it
      applies only if the challenge is unconsumed and unexpired, and reports
      whether {e this} call caused the transition, never the driver's own
      affected-row count. The contract is "this call caused the transition",
      not "the driver's counter said 1" — an implementation must never
      report more than one affected row, and an implementation written
      against an engine whose rows-affected reporting can diverge from the
      actual transition (a trigger, or an [ON CONFLICT DO NOTHING] path, on
      the consumed table being the known hazard) must not install either,
      because either could make the reported outcome disagree with the real
      transition.

      Of two calls made against the same row, at most one may return
      [Consumed]: the guarded step and the removal are one indivisible
      step, exactly as {!CREDENTIAL_STORAGE.revoke_credential}'s guarded
      step is. The shared storage test kit runs the concurrent-consumption
      case and the replay case against every implementation — the in-memory
      reference, a SQLite implementation, or another consumer backend — and an
      implementation whose rows-affected semantics diverge fails it. *)
end
(** What a consumer must implement to let seuil consume a single-use
    challenge exactly once. *)

module type BINDING = sig
  type t
  (** An opaque, consumer-supplied value attached to a challenge at issuance
      and required, unchanged, at consumption. SSH binds a
      namespace; WebAuthn binds the pair (relying-party identifier, origin).
      Both are instances of this one parameter, so there is no second
      challenge mechanism to keep in sync. *)

  val same : t -> t -> bool
  (** Whether two bindings are the same one, for {!Challenge.consume}'s
      equality check. Total: a consumer whose [t] happened to carry a
      function, where OCaml's structural [(=)] can raise, would otherwise put
      a raise on an authorization path if this library used [(=)] itself
      (Law #5) — [same] is what keeps that choice the consumer's, made once,
      rather than this library's, made implicitly. *)
end
(** What a consumer names as the shape of the value a challenge is bound to. *)

module type CHALLENGE_ISSUANCE_STORAGE = sig
  include CHALLENGE_STORAGE

  type binding
  (** The binding type this store keys rows on — an instance of a
      {!BINDING}'s [t]. *)

  val insert :
    digest:token_digest ->
    binding:binding ->
    issued_at:float ->
    expiry:float ->
    challenge_ref
  (** [insert ~digest ~binding ~issued_at ~expiry] persists a new challenge
      row holding exactly these four values and an unset consumed-at, and
      returns the reference {!consume_challenge} and {!find} target. [digest]
      can only ever have come from {!hash_token} — never a plaintext (Law #6)
      — the same abstract, secret-keyed digest {!CREDENTIAL_STORAGE.lookup}
      is keyed on, reused here rather than a second near-identical type
      invented for the same guarantee. *)

  val find : token_digest -> (challenge_ref * binding * token_digest) option
  (** [find digest] is the reference, the binding and the stored digest of the row found for [digest], or
      [None] when nothing is stored under it. An equality probe on the opaque
      digest, the same shape {!CREDENTIAL_STORAGE.lookup} performs — a store
      can be no more than a search over what it holds, and never the
      binding comparison itself, which is {!Challenge.consume}'s. The stored
      digest is returned so the library re-compares it with the presented one
      in constant time ({!token_matches}) before it trusts the row, exactly as
      {!bearer_authenticate} does: a store's own probe may be a short-circuit
      equality, or may return a near row, and neither is allowed to decide. *)

  val expiry : challenge_ref -> float option
  (** [expiry challenge_ref] is the expiry instant {!insert} stored for
      [challenge_ref], exactly as given, or [None] when nothing is stored
      under it. {!Challenge.consume} compares it against its own injected
      [now] itself, so an expired challenge is refused whatever clock the
      store's own guarded step reads, or none at all. *)
end
(** What a consumer must implement to let seuil issue and consume a bound,
    single-use challenge: {!CHALLENGE_STORAGE}'s guarded step,
    plus the two operations issuance and lookup need. *)

module type CHALLENGE_READ_STORAGE = sig
  include CHALLENGE_STORAGE
  type binding
  (** The consumer-defined binding retained on a challenge row. *)
  val find : token_digest -> (challenge_ref * binding * token_digest) option
  (** Hash-keyed lookup with the same contract as {!CHALLENGE_ISSUANCE_STORAGE.find}.
      Failed reads answer [None], never a fabricated row. *)
  val expiry : challenge_ref -> float option
  (** The stored expiry, as {!CHALLENGE_ISSUANCE_STORAGE.expiry}. *)
end
(** Read/consume subset shared by legacy and checked-persistence challenge stores.
    No insertion operation is required. *)

module type CHECKED_CHALLENGE_ISSUANCE_STORAGE = sig
  include CHALLENGE_READ_STORAGE
  val insert :
    digest:token_digest -> binding:binding -> issued_at:float -> expiry:float ->
    (challenge_ref, storage_error) result
  (** Persist the hash-only bound row and return its reference only after success.
      Failed persistence is [Error Storage_unavailable], not an exception or a
      fabricated successful reference. *)
end
(** Additive fallible counterpart to {!CHALLENGE_ISSUANCE_STORAGE}. The legacy
    signature remains unchanged for its existing consumers. *)

type eligibility_record = { from : float; until : float }
(** The half-open window a grant is in date under: eligible from
    [from] inclusive, and no longer eligible from [until] onward — [until]
    itself denies. Plain and public, like {!type:relying_party}: a value
    a consumer's storage lookup hands to {!Guard.decide} through
    {!Guard.request.eligible}, never a proof this library produces itself.
    Both fields are the same [float] instant every other injected-time
    signature here already uses ({!CHALLENGE_ISSUANCE_STORAGE.insert}'s
    [issued_at] and [expiry] among them). *)

val eligible_at : now:float -> eligibility_record -> bool
(** [eligible_at ~now record] is whether [now] falls inside [record]'s
    half-open window: [record.from <= now && now < record.until]. [from] is
    closed — an instant equal to [from] is eligible — and [until] is open —
    an instant equal to or past [until] is not. The one place this
    comparison is written; {!Guard.decide} calls it and nothing else in this
    library evaluates a window on its own.

    All three instants, [now], [from] and [until], must be
    finite, and anything else is ineligible. In particular
    [until = infinity] is {b not} an open-ended grant — it is refused, so an
    unbounded window is never what a lost or corrupted bound silently
    becomes; a grant with no practical end is written as a far-future finite
    instant such as [max_float]. *)

module type ELIGIBILITY_STORAGE = sig
  type subject
  (** The principal an eligibility window is granted to, as the consumer
      models it. *)

  type resource
  (** The resource an eligibility window covers, as the consumer models it. *)

  val insert : subject:subject -> resource:resource -> from:float -> until:float -> unit
  (** [insert ~subject ~resource ~from ~until] persists the window for the
      pair, replacing whatever was stored for it before. The two instants
      are stored exactly as given: an implementation that cannot hand back
      the identical [float] it was given — sub-second precision included —
      fails the conformance kit this signature ships with rather than
      merely losing precision quietly. *)

  val find : subject:subject -> resource:resource -> eligibility_record option
  (** [find ~subject ~resource] is the window stored for the pair, or [None]
      when none is. What {!Guard.request.eligible} is built from: [None]
      denies exactly as an out-of-window instant does (Law #4), so a
      consumer with no window on file cannot be mistaken for one perpetually
      eligible. *)
end
(** What a consumer must implement to let seuil find a subject's eligibility
    window for a resource. No third state between "has a window"
    and "does not": a store that fails to find one answers {!val:find} with
    [None], not with a placeholder window of its own invention. *)

module Namespace : BINDING with type t = string
(** The binding SSH challenges carry: the namespace string, compared with
    string equality. What {!val:ssh_authenticate} instantiates {!Challenge}
    over. *)

module Challenge
    (Binding : BINDING)
    (Store : CHALLENGE_ISSUANCE_STORAGE with type binding = Binding.t) : sig
  val issue : now:(unit -> float) -> binding:Binding.t -> ttl:float -> (string, denial) result
  (** [issue ~now ~binding ~ttl] generates a fresh random challenge, stores
      only {!hash_token} of it together with [binding], [now ()] as the
      issued-at and [now () +. ttl] as the expiry — never the plaintext
      (Law #6) — and returns the plaintext. This is the only place it
      is ever returned: nothing here logs it, and nothing here places it in a
      subprocess argument vector, because nothing here starts a subprocess at
      all. [ttl] is a per-issuance parameter and not a constant: SSH passes
      two minutes; WebAuthn passes its own. It must be finite and strictly
      positive, and [now () +. ttl] finite: otherwise nothing is stored and
      the result is [Error Denied], so no challenge is ever
      issued with an expiry that can never elapse. Total: an
      exception raised by [now] or by {!CHALLENGE_ISSUANCE_STORAGE.insert}
      is returned as [Error Denied] and never escapes. *)

  val consume : now:(unit -> float) -> binding:Binding.t -> string -> (unit, denial) result
  (** [consume ~now ~binding value] hashes [value] and looks the row up by
      that hash. It denies — the same {!type:denial} every other decision in
      this library collapses its causes into — when no row is found at all,
      when the stored binding differs from [binding] under {!BINDING.same}
, when the store reports no
      {!CHALLENGE_ISSUANCE_STORAGE.expiry} for the row, when [now () >=
      expiry], or when the guarded storage step reports
      {!Not_consumed}, which covers an already-consumed row. The expiry
      comparison is this function's own, made against the injected [now]
      before the guarded step is reached: it does not depend on what the
      store's step does about time.
      Missing, expired, already-consumed and binding-mismatched challenges
      are therefore indistinguishable to a caller, all four the identical
      [Error Denied]. Total: every branch returns, none raises,
      asserts, or [failwith]s (Law #5) — an exception raised by [now], by
      [Binding.same] or by any of {!CHALLENGE_ISSUANCE_STORAGE.find},
      {!CHALLENGE_ISSUANCE_STORAGE.expiry} or
      {!CHALLENGE_STORAGE.consume_challenge} is returned as [Error Denied]
      too — and a binding mismatch never reaches
      the guarded consumption step at all — the row it did not match is left
      exactly as it was, so a caller who then supplies the right binding can
      still consume it, and the mismatched attempt is never "treated as
      satisfied" (this phrase for the guarantee). *)
end
(** The shared challenge mechanism: one module, parameterised
    by the binding type a consumer names, rather than one mechanism per
    authentication ceremony. SSH instantiates it over a namespace binding
    with a two-minute [ttl]; WebAuthn issues through it, unchanged, over
    {!Relying_party} — the pair (relying-party identifier, origin) — with
    its own [ttl]. WebAuthn does not consume through {!Challenge.consume}:
    {!val:assertion_ceremony} reads the same rows from a
    {!WEBAUTHN_CHALLENGE_STORAGE} and drives the same guarded
    {!CHALLENGE_STORAGE.consume_challenge} step itself, because its
    callers are owed a distinct cause for a challenge never issued, expired
    or already consumed, which [consume]'s single {!Denied} does not
    carry. *)

module Challenge_checked
    (Binding : BINDING)
    (Store : CHECKED_CHALLENGE_ISSUANCE_STORAGE with type binding = Binding.t) : sig
  val issue : now:(unit -> float) -> binding:Binding.t -> ttl:float -> (string, denial) result
  (** Same generation/hash/lifetime path as {!Challenge.issue}, but [Error]
      from checked persistence withholds the challenge. Exceptions from the
      clock or store collapse to [Error Denied]. *)
  val consume : now:(unit -> float) -> binding:Binding.t -> string -> (unit, denial) result
  (** Same constant-time digest verification, binding, expiry and single-use path as
      {!Challenge.consume}; failed reads or consumes deny. *)
end
(** Checked-persistence challenge mechanism, additive to the legacy functor. *)

val ssh_active_key_cap : int
(** [10] — the hard bound on active SSH keys per subject.
    Enforced in two places for two different reasons: {!SSH_KEY_STORAGE.register_active_key}
    refuses an eleventh registration outright, which is what keeps the set
    {!val:ssh_verify_signature} is ever handed at 10 in the first place; and
    {!val:ssh_verify_signature} itself refuses to verify against a set larger
    than this, fail closed (Law #4), in case storage this library does not
    control ever hands one back anyway — truncating instead would silently
    drop a valid key and break the design's own oldest-key criterion, so a set
    over the cap is refused whole, never trimmed. *)

val ssh_verify_timeout_default : float
(** Five seconds — the safe default {!val:ssh_verify_signature} times a single
    [ssh-keygen -Y verify] invocation out at when [~timeout] is omitted
    (Law #4). Verification timeout is a
    failure mode that must clean up and deny, without fixing a duration; an
    omission here is answered by this bounded value and never by an
    unbounded wait. *)

val ssh_verify_signature :
  ssh_keygen:string ->
  namespace:string ->
  principal:string ->
  active_public_keys:string list ->
  signed_data:string ->
  signature:string ->
  (unit, denial) result
(** [ssh_verify_signature ~namespace ~principal ~active_public_keys ~signed_data ~signature]
    is signature verification against the full active key set at
    {!val:ssh_verify_timeout_default}. A caller wanting a
    non-default timeout, or the lockout accounting that makes one call count
    as one attempt, wants {!val:ssh_authenticate} instead — layered on top of
    the very same verification rather than duplicating it.

    [active_public_keys] is the caller's already-filtered active set — one
    OpenSSH public-key line per entry — never the full registered set: a
    revoked key is simply never a member of it, so this function carries no
    separate notion of "revoked" at all. Legacy [ssh-dss] keys are refused
    before the external verifier runs. A set larger than {!val:ssh_active_key_cap}
    is refused before anything else — the same fail-closed refusal an empty
    set gets — rather than silently truncated to the first ten entries: this
    is what keeps a corrupted or over-cap storage answer from ever driving
    more than {!val:ssh_active_key_cap} subprocess spawns, without
    ever skipping the oldest key an over-cap set might still hold.

    The single [ssh-keygen -Y verify] child this call spawns is given
    {!val:ssh_verify_timeout_default} seconds to exit. A run that has not
    exited by then is sent [SIGKILL] and reaped, and the call denies exactly
    as every other tool failure does (Law #4) — waited for with periodic
    non-blocking polls rather than a single blocking wait, so a wedged or
    adversarial tool cannot hold this call open past the deadline. The
    temporary directory is still removed on this exit path, the same
    [Fun.protect ~finally] every other path already runs through.

    {b Where the files live}. Every entry of
    [active_public_keys] is written, one line each as [principal], a space
    and the key, into an allowed-signers file inside one fresh, single-use
    temporary directory; the detached [signature] is written, unchanged, into
    a second file in the same directory. The directory is created at mode
    [0700], directly under the OS temp root — what [TMPDIR] names — with a
    name of [seuil-ssh-] and sixteen random bytes hex-encoded, never a
    predictable path; the two files are named [allowed_signers] and
    [signature], so no caller-supplied value is ever part of a path; both are
    created [0600] with [O_EXCL], so a path that already exists is refused
    rather than overwritten.

    {b How the tool is reached.} [ssh-keygen] is invoked
    exactly once per call, through an argument vector and never a shell
    string, so a shell metacharacter in [principal] or [namespace] reaches
    it as one literal argv element and is interpreted by nothing. The binary
    is the one [ssh_keygen] names, an {e absolute} path taken from the
    consumer's configuration and never looked up on [PATH]: a relative path
    is refused (a [Denied], with no directory created and no tool run). [signed_data] is written to the
    tool's stdin and appears nowhere else — not in the argument vector and
    in neither file. The pipe that carries it is created close-on-exec, so
    the tool inherits no copy of the write end this function keeps, which is
    what lets it see EOF once the write is done.

    {b What is left afterwards}. The directory and its contents are
    removed on every exit path — a verification that succeeds, one that
    fails, a tool that ran and exited non-zero, a tool that is not installed,
    a write failure inside the directory, and an exception escaping the
    verification — via [Fun.protect ~finally]. A cleanup that cannot
    complete (a directory this function may not empty) is abandoned where it
    stands and changes neither the result nor the fact that this function
    returns: cleanup itself never raises out of it.

    {b What is refused, and when} (Law #4, Law #5). [Error Denied] is
    fail-closed's own answer here. The following refusals are made before the
    directory is created and before the tool is invoked: an empty
    [active_public_keys]; an [active_public_keys] longer than
    {!val:ssh_active_key_cap}; an [ssh_keygen] that is not an absolute path;
    a [principal] containing whitespace, [*], [?] or [,] — the first field of
    an allowed-signers line is a comma-separated pattern list ended by
    whitespace, so such a principal is several names or a wildcard rather than
    one name; a member of [active_public_keys] carrying an embedded ['\n']
    or ['\r'] — the allowed-signers format is one entry per line, a surface
    [namespace]'s own argv-only discipline says nothing about, since
    [namespace] never becomes file content, and a line break is refused
    outright rather than escaped so that no caller-supplied value can splice
    an extra line into the file; and a member of
    [active_public_keys] that does not begin with a recognized SSH public-key
    type ([ssh-ed25519], [ssh-rsa], and the other OpenSSH key-type tokens) —
    the format is [principals \[options\] key-type base64-key], and
    [ssh-keygen] reparses an unrecognized leading token as an [options] field
    rather than refusing the line, so a corrupted entry could otherwise
    verify under a meaning this library never intended. After that, a
    directory or file that cannot be created or written, a spawn failure, a
    missing [ssh-keygen], a non-zero exit, and a signature that validates
    against no entry of the active set all collapse onto the very same value
    — reused rather than a second near-identical type, the way
    {!Challenge.consume}'s own denial is — and nothing on any of those paths
    raises (Law #5). A caller cannot tell "no active key validated" from "a
    revoked key signed" from "the tool could not be run", and this
    function produces no {!Guard.authorized} value on any branch (Law #3). *)

type ssh_register_error =
  | Ssh_key_cap_reached
      (** The subject already holds {!val:ssh_active_key_cap} active SSH
          keys; the referenced key was neither inserted nor counted, and the
          stored active set is unchanged. *)
  | Ssh_key_storage_not_atomic
      (** The store cannot make "count the subject's active keys, then
          insert" one indivisible step, so it refuses rather than risk the
          check-then-act race an eleventh key could slip through under
          concurrent registration — the same hazard {!type:revoke_error}'s
          own {!Non_atomic_storage} names for
          {!CREDENTIAL_STORAGE.revoke_credential}. *)
(** Why {!SSH_KEY_STORAGE.register_active_key} refused. Two causes and no
    third, pinned the way {!type:revoke_error} and {!type:counter_error} are
    pinned: every refusal here leaves the stored active set exactly as it
    was. *)

module type SSH_KEY_STORAGE = sig
  type subject
  (** The principal an active SSH key is registered to, as the consumer
      models it. *)

  val register_active_key : subject -> key:string -> (unit, ssh_register_error) result
  (** [register_active_key subject ~key] is the guarded registration step: it counts [subject]'s currently active SSH keys and
      inserts [key] as a new active one only when that count is below
      {!val:ssh_active_key_cap}, refusing with {!Ssh_key_cap_reached}
      otherwise and leaving the stored set exactly as it was — never
      truncated, never replacing an older key with a newer one. The count and
      the insertion are one indivisible step, the same shape
      {!CREDENTIAL_STORAGE.revoke_credential}'s "is this the last one" test
      and removal already are: no caller can observe a state where the count
      passed and a concurrent registration has already used the last slot the
      count relied on. A store unable to make that indivisible answers
      {!Ssh_key_storage_not_atomic} instead of proceeding, both refusals
      leaving [subject]'s stored active set unchanged. This library does not
      itself validate [key]'s shape — that is
      {!val:ssh_verify_signature}'s own line-break and key-type guards, run
      at verification time against whatever a store then hands back. *)
end
(** What a consumer must implement to let seuil enforce the hard cap on
    active SSH keys per subject at registration time, per
    Law #1: seuil is a library, so counting and inserting a subject's rows is
    the consumer's own storage operation, guarded by this one contract rather
    than by engine-specific SQL written here. *)

val ssh_authenticate :
  ?timeout:float ->
  ?counters:(module FAILURE_COUNTER_STORAGE with type attempt_key = string) ->
  challenges:
    (module CHALLENGE_ISSUANCE_STORAGE with type binding = string and type challenge_ref = 'challenge_ref) ->
  now:(unit -> float) ->
  parameters ->
  ssh_keygen:string ->
  namespace:string ->
  principal:string ->
  active_public_keys:string list ->
  signed_data:string ->
  signature:string ->
  (unit, refusal) result
(** [ssh_authenticate ?timeout ?counters ~challenges ~now parameters ~ssh_keygen ~namespace ~principal ~active_public_keys ~signed_data ~signature]
    is the SSH authentication path's single entry point:
    {!val:ssh_verify_signature} (with the same absolute [ssh_keygen] path)
    wrapped in the same fixed-window lockout
    {!module:Password} already carries, so SSH counts against and
    cool-downs from the identical mechanism rather than a second,
    SSH-specific budget (this rationale).

    [counters] is the failure-counter store, keyed on [principal] — a
    consumer's own {!FAILURE_COUNTER_STORAGE}, or, when omitted, one shared
    {!Memory_failure_counters} at {!val:default_live_key_bound}, built once
    and reused across every call that omits [counters] rather than rebuilt
    per call, so failures against the same [principal] still accumulate
    toward the lock-out threshold the way they would under a consumer's own
    persistent store — the same omission {!Password.create} answers, but
    made to persist the way {!Password.create}'s own default does across the
    guard's whole lifetime rather than resetting empty on every request
    (Law #4). [now] is the clock the fixed window is measured against and the
    time the store is handed on every call, read exactly once per call.

    In order: the store's expiry sweep runs against [now], then
    [principal] is reserved through {!FAILURE_COUNTER_STORAGE.reserve}, one
    indivisible check-and-count; a [principal] already past its lock-out threshold,
    or one the store could not answer for, is refused immediately as
    {!Reason.Locked_out} — collapsed, like every refusal here, to the same
    {!type:refusal} carrying [parameters]' own {!val:cool_down} — {b before}
    {!val:ssh_verify_signature} ever runs. Otherwise {!val:ssh_verify_signature}
    is called exactly once — the whole of "up to ten keys tried" is internal
    to that one call, since the allowed-signers file it writes carries every
    entry of [active_public_keys] and [ssh-keygen] itself walks all of them
    in the one invocation it makes.

    [signed_data] is the challenge a consumer issued through
    [Challenge (Namespace) (challenges)] bound to [namespace]. After the
    reservation and before any verification, [ssh_authenticate] consumes it
    itself through that {!Challenge} instance, so a captured signature
    replayed over an already-consumed, expired, unissued or differently
    bound challenge is refused as {!Reason.Invalid_credential} without
    [ssh-keygen] running, and a storage that raises is a refusal rather than
    a raise. The reservation was counted before that
    call, so a denial needs no further write, and
    {!FAILURE_COUNTER_STORAGE.reset} refunds it on success: one authentication
    request, whatever it tried internally, is exactly one reservation against
    the counter and exactly one cool-down (the criterion this function exists to discharge), never one
    per key.

    [timeout] must be finite and strictly positive; otherwise the
    call is refused as {!Reason.Invalid_credential} before anything is
    reserved or spawned. A [now] that is not finite is refused as a lockout
    by this function itself, before any {!FAILURE_COUNTER_STORAGE} is
    called ({!Password.authenticate} does the same), so a consumer store
    never sees a non-finite instant from either path. Exceptions raised by the failure-counter storage or by the [now]
    clock {b propagate} to the caller, the same as a {!Password} guard's own
    store and clock calls do; only the challenge storage's exceptions are caught and answered as a
    refusal. *)

module type PASSKEY_LISTING_STORAGE = sig
  type identifier
  (** The consumer's own type for whatever names a subject before
      authentication — a username, an email, a WebAuthn user handle. *)

  type credential_handle
  (** The consumer's own opaque reference to one registered passkey — what
      WebAuthn calls a credential ID. It is a handle the browser is told
      about, never a value this library verifies anything against. *)

  type metadata
  (** Whatever a caller's assertion ceremony needs about one credential to
      build a WebAuthn [allowCredentials] entry — transports, algorithm, or
      anything else the consumer's own ceremony reads. {!Seuil} does not
      interpret this value: it is forwarded by {!val:allowed_credentials}
      unread, which is what keeps a plaintext secret from arriving here in
      the first place (Law #6) — the type itself is a promise this library
      never opens. *)

  val list_credentials : identifier -> (credential_handle * metadata) list
  (** [list_credentials identifier] is every active passkey registered under
      [identifier], or the empty list both when [identifier] names no
      subject and when the subject holds none. {!val:allowed_credentials}
      performs exactly this one call and forwards its result unexamined, so
      the two "empty" cases cannot be told apart from within this library:
      there is no second query this signature offers to ask "does this
      identifier exist" on its own. *)
end
(** The storage a consumer implements for the WebAuthn
    allowed-credential listing — the pre-authentication lookup that answers
    [allowCredentials]. Deliberately the narrowest signature that can answer
    it: one function, returning a plain list, with no way to report
    "unknown identifier" as anything other than that same empty list. *)

val allowed_credentials :
  (module PASSKEY_LISTING_STORAGE
     with type identifier = 'identifier
      and type credential_handle = 'credential_handle
      and type metadata = 'metadata) ->
  'identifier ->
  (('credential_handle * 'metadata) list, storage_error) result
(** [allowed_credentials store identifier] is the WebAuthn allowed-credential
    listing for [identifier]: the handles and per-credential
    metadata a caller assembles into [allowCredentials], for the
    non-discoverable-credential fallback. The documented posture is to rely
    on discoverable credentials (resident keys) instead, so
    [allowCredentials] is left empty and this call is unnecessary; it exists
    for consumers that still need it.

    It performs exactly one call to [Store.list_credentials] and returns its
    result wrapped in [Ok], unconditionally: an unknown [identifier] and a
    known subject with no credentials both reach that one call and both
    answer [Ok []], byte-identical, with no typed error distinguishing them
    — this listing is not a credential-enumeration oracle. A [Store] that
    raises instead of answering is the only route to [Error
    Storage_unavailable]; nothing here raises, asserts, or calls [failwith].

    What it never returns: a hashed secret. [credential_handle] and
    [metadata] are the consumer's own opaque types, forwarded unread, so
    this library has no representation of a secret to leak in the first
    place (Law #6). And what it never produces: an {!type:authorized} value
    — this listing is storage-backed, not decision-backed, and knowing a
    credential exists confers nothing; only {!module:Guard} decides
    (Law #3). *)

type relying_party = { rp_id : string; origin : string; require_user_verification : bool }
(** The relying party a registration or an assertion is verified for:
    its relying-party identifier — the value whose
    SHA-256 the authenticator places in [authenticatorData]'s [rpIdHash] —
    the exact origin the browser must report in [clientDataJSON], and its
    user-verification policy. [require_user_verification] has no default: a
    caller states it, so no omission can skip the check. When [true], both
    {!val:registration_ceremony} and {!val:assertion_ceremony} refuse a
    response whose user-verified flag is clear ({!Registration_user_not_verified},
    {!User_not_verified}); when [false], a user-present-only response is
    accepted. Also the binding a WebAuthn
    challenge is issued under: {!Relying_party} is this type as a
    {!BINDING}. *)

module Relying_party : BINDING with type t = relying_party
(** WebAuthn's instance of the shared challenge mechanism's binding: a consumer issues an assertion challenge with
    [Challenge (Relying_party) (Store).issue ~binding:relying_party], and
    {!val:assertion_ceremony} refuses a challenge whose stored binding is not
    {!BINDING.same} as the relying party it is called for. [same] compares
    [rp_id] and [origin] with [=] on strings and cannot raise; the
    user-verification policy is not part of a challenge's binding. *)

module type WEBAUTHN_CHALLENGE_STORAGE = sig
  include CHALLENGE_ISSUANCE_STORAGE with type binding = relying_party
  (** [expiry] is {!CHALLENGE_ISSUANCE_STORAGE.expiry}: {!val:assertion_ceremony}
      compares it against its own injected [now] itself, so an expired
      challenge is refused as {!Challenge_expired} — told apart from a
      consumed one — whatever clock the store's own guarded step reads. *)
end
(** The challenge storage the WebAuthn assertion ceremony looks a
    challenge up in and consumes it through: the shared
    {!CHALLENGE_ISSUANCE_STORAGE} — the same rows {!Challenge.issue} writes —
    bound on {!type:relying_party}, plus the one read the ceremony needs to
    tell an expired challenge from a consumed one.

    {b Retention.} An implementation must keep a row answerable after it is
    consumed and after it expires: [find] still returns its reference and
    binding, and [expiry] still returns its stored instant, for as long as
    the consumer wants a replay reported as {!Challenge_already_consumed}
    and a late presentation as {!Challenge_expired}. Those two causes are
    only distinguishable from {!Challenge_not_issued} through a row that is
    still there; the ceremony has nothing else to tell them apart by. A
    store that deletes a row on consumption or on expiry stays safe — the
    replay and the late presentation are still refused, never [Ok] — but
    both are then reported as {!Challenge_not_issued}. *)

module type WEBAUTHN_CHALLENGE_READ_STORAGE =
  CHALLENGE_READ_STORAGE with type binding = relying_party
(** WebAuthn's read/consume-only store. Checked database issuance need not
    implement the legacy infallible insert operation. Retention and refusal
    semantics are identical to {!WEBAUTHN_CHALLENGE_STORAGE}. *)

type stored_credential = { public_key : string; sign_count : int }
(** The two fields of a registered passkey the assertion ceremony needs: its
    public key, as the raw octets of a NIST P-256 point exactly as
    {!val:registration_ceremony} returned them in
    {!type:enrolled_credential.public_key}, and the signature counter last
    recorded for it. The ceremony does not identify which credential this
    is, because a caller has already selected it before calling; so only the
    credential actually used is ever read by a call — a sibling passkey's
    {!type:stored_credential} is never handed to the call that authenticates
    a different one. *)

type assertion = { client_data_json : string; authenticator_data : string; signature : string }
(** A WebAuthn assertion response's three signed-over or signing fields,
    as the bytes the browser returned (after the transport's own base64url
    decoding): [clientDataJSON], [authenticatorData], and the ES256
    signature, DER-encoded. Nothing here is a pre-parsed field the caller
    could set independently of the signed bytes: every value the ceremony
    checks is read out of [client_data_json] or [authenticator_data], and
    both are covered by [signature]. *)

type accepted_assertion = { new_sign_count : int; last_used_at : float }
(** What a successful assertion returns for the caller to persist: the new
    signature counter and the last-used instant, and nothing else. Both are
    values the ceremony itself computed — the new count is exactly the one
    the signed [authenticatorData] presented, and the last-used instant is
    exactly the injected [now] — so correct persistence needs no derivation
    of the caller's own. *)

type assertion_error =
  | Client_data_malformed
  | Client_data_type_mismatch
  | Origin_mismatch
  | Authenticator_data_malformed
  | Rp_id_mismatch
  | User_not_present
  | User_not_verified
  | Challenge_not_issued
  | Challenge_expired
  | Challenge_storage_unavailable
  | Public_key_unparseable
  | Signature_missing
  | Signature_malformed
  | Signature_mismatch
  | Challenge_already_consumed
  | Sign_count_regressed
(** Why {!val:assertion_ceremony} refused, one cause per independent check it
    performs, in the order it performs them. Nothing in the accepted
    material asks that an assertion failure be indistinguishable from
    another, so each check reports the typed error naming it. *)

val assertion_ceremony_read :
  (module WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = 'challenge_ref) ->
  relying_party -> stored_credential -> assertion -> float ->
  (accepted_assertion, assertion_error) result
(** The same verification implementation as {!assertion_ceremony}, accepting
    only the read/consume operations it uses. No insertion or crypto bypass
    is introduced; every check and its ordering remains identical. *)

val assertion_ceremony :
  (module WEBAUTHN_CHALLENGE_STORAGE with type challenge_ref = 'challenge_ref) ->
  relying_party ->
  stored_credential ->
  assertion ->
  float ->
  (accepted_assertion, assertion_error) result
(** [assertion_ceremony store relying_party stored_credential assertion now]
    is the WebAuthn assertion ceremony. It verifies key material as well as
    origin and signature-counter checks, following WebAuthn Level 3 §7.2.
    [now] is the current instant, supplied by
    the caller; the ceremony reads no ambient clock. Its only I/O is through
    [store]: its [find], its [expiry] and its [consume_challenge], the last
    reached at most once and only once every other check has passed.

    The checks, evaluated in this order and no other, each refusing with
    its own cause:

    + [client_data_json] does not open with the members [type],
      [challenge] and [origin], in that order, with no whitespace, each a
      JSON string carrying no escape and no control character, followed by
      [,] or the object's closing [}] — and end with [}]:
      {!Client_data_malformed}. This is WebAuthn L3 §5.8.1.2's limited
      verification algorithm over the serialization every conforming client
      emits (§5.8.1.1), not a general JSON parse: this library carries no
      JSON dependency. What
      follows [origin] is not read, but it is covered by [signature].
    + Its [type] is not ["webauthn.get"] — a registration's client data
      replayed as an assertion: {!Client_data_type_mismatch}.
    + Its [origin] differs from [relying_party.origin]:
      {!Origin_mismatch}.
    + [authenticator_data] is shorter than its fixed 37-byte prefix:
      {!Authenticator_data_malformed}.
    + Its [rpIdHash] is not SHA-256 of [relying_party.rp_id]:
      {!Rp_id_mismatch}.
    + Its user-present flag is clear: {!User_not_present}.
    + [relying_party.require_user_verification] is [true] and its
      user-verified flag is clear: {!User_not_verified}.
    + The client data's [challenge], base64url-decoded (unpadded, canonical)
      and hashed with {!val:hash_token}, names no row the store finds, or a
      row whose binding is not {!Relying_party.same} as [relying_party] —
      a challenge never issued, or never issued to this relying party:
      {!Challenge_not_issued}. The plaintext challenge is never persisted
      or returned (Law #6).
    + [store]'s [expiry] finds no row for the reference
      [find] just returned — a store inconsistent with itself:
      {!Challenge_not_issued}. The row's stored expiry is at or before
      [now]: {!Challenge_expired}.
    + [stored_credential.public_key] is not a valid P-256 point:
      {!Public_key_unparseable}.
    + [signature] is empty: {!Signature_missing}; not a strict DER
      [SEQUENCE] of two non-negative, minimally encoded integers of at most
      32 significant bytes: {!Signature_malformed}; a well-formed signature
      that does not verify, under [stored_credential.public_key] with
      [Mirage_crypto_ec.P256.Dsa.verify] (Law #2), over SHA-256 of
      [authenticator_data] followed by SHA-256 of [client_data_json]:
      {!Signature_mismatch}. A signature by another key (a forgery) and a
      signature by the right key over other bytes (a wrong one) are both
      this one cause: an ECDSA verifier cannot tell them apart.
    + The store's guarded step does not report that this call consumed the
      challenge: {!Challenge_already_consumed}. Consumption happens only
      here, after the signature verified, so a forged or malformed attempt
      never burns a pending challenge; a replay of a genuinely signed
      assertion is refused here. A store whose own clock expired the row
      after the expiry check above also answers through this cause.
    + The signed counter, if it or [stored_credential.sign_count] is
      non-zero, does not strictly exceed [stored_credential.sign_count]:
      {!Sign_count_regressed}. When {e both} are zero — a synced passkey,
      which never increments — the counter check is skipped, as §7.2
      step 21 requires; a zero presented against a non-zero stored count is
      refused like any other count that does not exceed it.

    A store call that raises is caught and refused as
    {!Challenge_storage_unavailable}, at whichever of the three calls it
    raised. Only once every check clears does it succeed, returning
    [{ new_sign_count; last_used_at = now }] with the count the signed
    [authenticator_data] presented — the caller writes back exactly these
    two fields and derives neither.

    Not checked, and not claimed: the user-verified flag when the policy does
      not require it, the backup flags,
    [clientDataJSON]'s [crossOrigin]/[topOrigin], extension outputs, and
    [userHandle] — a caller needing a user-handle match enforces it at its
    own layer.

    Total: every branch returns; none raises, asserts, or [failwith]s
    (Law #5). It produces no {!type:authorized} value on any branch
    (Law #3); only {!module:Guard} decides. There is no exported function
    that checks fewer than all of the conditions above:
    {!val:assertion_ceremony} is the only value in this signature whose
    result mentions {!type:accepted_assertion}, so a caller cannot reach an
    accepted assertion by calling a partial checker instead of the whole
    ceremony (Core design, criterion 4). *)

type registration_response = { client_data_json : string; attestation_object : string }
(** A WebAuthn enrolment response, as the two byte strings the browser
    returned (after the transport's own base64url decoding):
    [clientDataJSON] and the CBOR [attestationObject]. Nothing is pre-parsed
    by the caller: {!val:registration_ceremony} reads every value it checks
    out of these bytes. *)

type enrolled_credential = { credential_id : string; public_key : string; attestation_fmt : string }
(** What a successful registration returns for the caller to persist: the
    credential id the authenticator chose, the parsed public key as the raw
    uncompressed octets of a NIST P-256 point — the form
    {!type:stored_credential.public_key} holds — and the attestation format
    exactly as observed, never normalised, so a consumer's stricter
    enrolment policy can read {!field:attestation_fmt}. This
    library makes no claim about authenticator provenance: it verifies no
    attestation certificate and carries no trust store. *)

type registration_error =
  | Registration_challenge_expired
  | Registration_client_data_malformed
  | Registration_client_data_type_mismatch
  | Registration_origin_mismatch
  | Registration_challenge_mismatch
  | Registration_attestation_object_malformed
  | Registration_authenticator_data_malformed
  | Registration_rp_id_mismatch
  | Registration_user_not_present
  | Registration_user_not_verified
  | Registration_cose_key_malformed
  | Registration_unsupported_algorithm of int
  | Registration_public_key_unparseable
  | Registration_challenge_storage_unavailable
  | Registration_challenge_already_consumed
(** Why {!val:registration_ceremony} refused, one cause per independent check
    it performs, in the order it performs them. {!Registration_unsupported_algorithm}
    carries the COSE algorithm identifier the credential key named. *)

val registration_ceremony_read :
  (module WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = 'challenge_ref) ->
  relying_party -> registration_response -> float -> (enrolled_credential, registration_error) result
(** Same verification implementation and ordering as {!registration_ceremony},
    accepting only its read/consume operations. This is not enrollment authority
    or browser-context verification. *)

val registration_ceremony :
  (module WEBAUTHN_CHALLENGE_STORAGE with type challenge_ref = 'challenge_ref) ->
  relying_party ->
  registration_response ->
  float ->
  (enrolled_credential, registration_error) result
(** [registration_ceremony store relying_party response now] is the WebAuthn
    registration ceremony. It parses the response and consumes its challenge
    through [store], as {!val:assertion_ceremony} does, so a captured response
    cannot be replayed. [now] is the current instant, supplied by the
    caller; the ceremony reads no ambient clock. Its only I/O is through
    [store]: its [find], its [expiry] and its [consume_challenge], the last
    reached at most once and only once every other check has passed.

    The checks, evaluated in this order and no other, each refusing with its
    own cause:

    + [response.client_data_json] does not open with the members [type],
      [challenge] and [origin] in the serialization {!val:assertion_ceremony}
      reads (WebAuthn L3 §5.8.1.2): {!Registration_client_data_malformed}.
    + Its [type] is not ["webauthn.create"] — an assertion's client data
      replayed as a registration: {!Registration_client_data_type_mismatch}.
    + Its [origin] differs from [relying_party.origin]:
      {!Registration_origin_mismatch}.
    + Its [challenge], base64url-decoded (unpadded, canonical) and hashed
      with {!val:hash_token}, names no row the store finds, or a row whose
      binding is not {!Relying_party.same} as [relying_party]:
      {!Registration_challenge_mismatch}. The plaintext challenge is never
      persisted, logged, or retained (Law #6).
    + [store]'s [expiry] finds no row for the reference
      [find] just returned: {!Registration_challenge_mismatch}. The row's
      stored expiry is at or before [now]: {!Registration_challenge_expired}.
    + [response.attestation_object] is not one CBOR map, with no trailing
      byte, carrying [fmt] as a text string, [attStmt] as a map and
      [authData] as a byte string:
      {!Registration_attestation_object_malformed}. The CBOR reader accepts
      definite lengths only, refuses a map with a repeated key and bounds
      nesting; the library carries no CBOR dependency.
    + [authData] is shorter than its fixed 37-byte prefix:
      {!Registration_authenticator_data_malformed}.
    + Its [rpIdHash] is not SHA-256 of
      [relying_party.rp_id]: {!Registration_rp_id_mismatch}.
    + Its user-present flag is clear: {!Registration_user_not_present}.
    + [require_user_verification] is [true] and its user-verified flag is
      clear: {!Registration_user_not_verified}.
    + The attested-credential-data flag is clear, or the credential data
      after the prefix is truncated, has an empty or over-long credential id,
      or is followed by bytes the extension-data flag does not account for:
      {!Registration_authenticator_data_malformed}.
    + The credential public key is not one well-formed CBOR COSE_Key map of
      the ES256 shape — key type EC2, curve P-256, a 32-byte [x] and a
      32-byte [y]: {!Registration_cose_key_malformed}. A key naming any
      algorithm other than ES256 (-7) is refused explicitly, whatever else
      it carries: {!Registration_unsupported_algorithm}.
    + The coordinates are not a point on the curve, checked with
      [Mirage_crypto_ec.P256.Dsa.pub_of_octets] (Law #2 — an established
      cryptographic library, no hand-written primitive):
      {!Registration_public_key_unparseable}.
    + The store's guarded step does not report that this call consumed the
      challenge: {!Registration_challenge_already_consumed}. Consumption
      happens only here, after every other check passed, so a rejected
      response never burns a pending challenge; a replay of an accepted
      response, or a second response for the same challenge, is refused
      here. A store whose own clock expired the row after the expiry check
      above also answers through this cause.

    A store call that raises — [find], [expiry] or [consume_challenge] — is
    caught, like every consumer callback in this library, and refused as
    {!Registration_challenge_storage_unavailable}. Only once every check clears does it succeed, returning the credential
    id, the public key and the attestation format exactly as presented
    (design decision: any format is accepted, including ["none"]); a refusal
    returns nothing to store. A signature in the attestation statement is
    not verified.

    Total: every branch returns; none raises, asserts, or
    [failwith]s (Law #5). It produces no {!type:authorized} value on any
    branch (Law #3); only
    {!module:Guard} decides. There is no exported function that checks fewer
    than all of the conditions above: {!val:registration_ceremony} is the
    only value in this signature whose result mentions
    {!type:enrolled_credential}, so a caller cannot reach an enrolled
    credential by calling a partial checker instead of the whole ceremony.

    What is {b not claimed}: {!type:enrolled_credential} establishes no
    initial signature counter for {!val:assertion_ceremony}'s
    {!type:stored_credential} to be seeded with — a caller choosing the value
    it writes as [stored_credential.sign_count] on first persistence
    (conventionally [0]) does so under its own convention. *)

module type SUBJECT = sig
  type t
  (** The authenticated principal a decision is made about. *)

  type id
  (** How a subject is named. The guard looks a subject's roles up by this, so
      it is part of the pair the guard is instantiated over rather than a
      detail of the consumer's own storage. The generic API does not make
      mutable identifier values immutable; a callback can retain and mutate
      an identifier after a decision. Consumers needing a stable authorization
      witness must choose immutable identifier values. *)

  val id : t -> id
  (** The subject's identifier. *)

  val is_global_administrator : t -> bool
  (** Whether the subject carries the global administrative flag.

      This is the flag's {e only} appearance in the library: it is an input to
      the effective container role and to nothing else. It is not a bypass, it
      does not reach past the role it raises the subject to, and there is no
      second code path that consults it. *)
end
(** What a consumer must say about the principal acting. *)

module type RESOURCE = sig
  type t
  (** The thing being acted upon, such as a project. *)

  type id
  (** How a resource is named. A proof names the resource it was granted on by
      this, which is what an audit record and a route hold on to. As with
      {!SUBJECT.id}, the generic API does not prevent mutation of the value
      itself after it has been passed to a callback. *)

  type container_id
  (** How the container a resource belongs to is named — an organisation, in
      a project hierarchy. Roles are held at the container level, which is why containment
      is part of what a consumer must declare rather than something the
      library assumes. *)

  type role
  (** The scale of roles held in a container. *)

  val id : t -> id
  (** The resource's identifier. *)

  val container : t -> container_id
  (** The container the resource belongs to. This is the key the guard looks
      the subject's role up under — not one the caller chooses — so a role
      held in some other container cannot reach a decision about this
      resource. *)

  val compare_role : role -> role -> int
  (** Total order on the role scale: negative when the first role is the
      lesser, zero when they are equal, positive when it is the greater — the
      convention of [compare]. A role is sufficient when it is not less than
      the one required. *)

  val administrative_role : role
  (** The role the global administrative flag raises a subject to. Naming it
      here, on the consumer's own scale, is what keeps administrative
      privilege inside the role comparison instead of beside it: an
      administrator reaches what this role reaches and no further. *)

  val required_role : t -> role option
  (** The role this resource requires, or [None] when the resource carries no
      classification. [None] denies (Law #4): the guard has nothing to compare
      against, and the safe answer to an unanswerable comparison is no. It is
      an [option] rather than a default so that a consumer cannot make the
      omission safe-looking by choosing a lenient default. *)
end
(** What a consumer must say about the thing acted upon, and about the
    container whose roles govern it. *)

(** {1 Role ordering over a consumer-supplied enumeration}

    The library never ships a role list or decides where a given role sits
    on it: {!module-type:RESOURCE} already asks the consumer for
    [compare_role] and [role]. What it cannot check on its own is whether
    that comparison is well-formed, because it never sees the consumer's
    finite enumeration of every role that exists. {!module-type:ROLE} is
    that enumeration, named so it can be inspected; {!module:Ordering}
    checks it exhaustively, over every pair and triple, at the point a
    consumer applies it — cheap for small role enumerations and mandatory because Law #8
    makes running it a test in the consumer's own suite rather than a claim
    left unchecked. *)

module type ROLE = sig
  type t
  (** The consumer's scale of roles — the same type {!RESOURCE.role} names. *)

  val compare : t -> t -> int
  (** The consumer's ordering, in the convention of [compare]: negative when
      the first role is the lesser, positive when it is the greater, zero
      when the two tie. {!module:Ordering} is what checks that this
      convention actually holds. *)

  val all : t list
  (** The finite enumeration of every role that exists — the one thing this
      library never supplies and must be able to inspect to validate
      [compare] against. *)

  val peers : t -> t -> bool
  (** Whether two distinct roles are declared peers: equal in rank
      ([compare] ties them) but differing in kind rather than in power —
      two distinct role kinds at equal rank, for example. The role axis carries
      strength and the scope axis carries kind, so a peer relationship is
      expressed here, as an equal rank, and separately in the two roles'
      scope baselines ({!val:effective_scopes}), never by ordering one
      above the other. This is consumer data, supplied once, here; the
      library does not decide where any role sits or which roles are
      peers. *)
end
(** What a consumer must supply about its role scale beyond
    {!RESOURCE.compare_role} itself, so the ordering it describes can be
    checked rather than trusted. *)

type 'role ordering_error =
  | Inconsistent_pair of 'role * 'role
      (** [compare a b] and [compare b a] disagree about which of the two is
          greater — both positive, or one zero and the other not — so no
          consistent order can be read off this pair. This is what "an
          ordering that leaves some pair of roles incomparable" means for a
          function that always returns some [int]: resolving it by trusting
          either side would be resolving an undefined comparison by a
          default, exactly the fail-open shape Law #4 forbids, so it is
          reported instead of resolved. *)
  | Undeclared_tie of 'role * 'role
      (** Two distinct roles of {!ROLE.all} for which [compare] ties them
          ([compare a b = 0]), and neither is declared the other's peer by
          {!ROLE.peers}. A tie is permitted only between declared peers;
          this pair is not one, so the tie is refused rather than silently
          let through. *)
  | Not_transitive of 'role * 'role * 'role
      (** A triple of {!ROLE.all} for which [compare a b <= 0] and
          [compare b c <= 0] but not [compare a c <= 0]. *)
  | Empty_enumeration
      (** {!ROLE.all} is empty. Every pair-and-triple check is vacuously
          satisfied over an empty enumeration, so an omitted [all] would
          otherwise validate to [Ok []] — a configuration omission turning
          a vacuous check into a passing one, exactly the fail-open shape
          Law #4 forbids. Refused instead of resolved. This check cannot
          detect a non-empty [all] that is merely incomplete — an
          enumeration missing some role still validates over whatever it
          lists — only the empty case is a configuration mistake this
          library can recognize by construction. *)
  | Raised
      (** [Role.compare] or [Role.peers] raised instead of returning. Per
          Law #5, no authorization code path raises: this is the exception
          barrier around {!module:Ordering}'s own consumer callbacks, the
          same shape as every storage callback the {!module:Guard} functor
          wraps, reporting the raise instead of letting it escape functor
          application as a module-initialization exception. *)
(** Why {!module:Ordering}'s check refused a consumer's declared ordering,
    naming the offending pair or triple so the consumer can fix the
    declaration without guessing. *)

module Ordering (Role : ROLE) : sig
  val validated : ((Role.t * Role.t) list, Role.t ordering_error) result
  (** The result of checking [Role.compare] over every pair and triple of
      [Role.all] — reflexive pairs included, so [compare a a <> 0] is
      examined and not only distinct pairs — computed once, at this
      functor's own application — never raising (Law #5): every
      [Role.compare]/[Role.peers] invocation crosses an exception barrier
      that turns a raise into {!constructor:Raised} — and never re-run per
      authorization decision. [Ok ties] is the validated
      relation: a total preorder, where [ties] names every pair the check
      found tied and permitted — so a permitted tie is reported explicitly
      and is never silent — and [Error] is exactly one of
      {!type:ordering_error}'s causes, naming the pair or triple that
      failed, or {!constructor:Empty_enumeration} when [Role.all] is empty:
      an omitted enumeration is refused rather than vacuously accepted
      (Law #4).

      Per Law #8, this value is meant to be read by a mandatory assertion
      in the consumer's own test suite: a consumer that never asserts
      [Ok _] here has stated the guarantee in its role declaration without
      ever checking it. *)
end
(** [Ordering (Role)] validates [Role]'s declared ordering exhaustively:
    O(n²) pairs for consistency and permitted ties, O(n³) triples for
    transitivity, over the finite [Role.all] — acceptable
    because a consumer's role enumeration is small, and run once rather
    than per decision. *)

(** {1 Scopes: baseline intersection for a granted role}

    A grant names a role and a list of scope strings. {!val:effective_scopes}
    is what turns that pair into what the grant actually confers: the plain
    set intersection of the granted list with the baseline scope set of the
    named role, by equality on the opaque scope value. This library never
    parses, canonicalises or otherwise interprets a scope's structure, and it
    accepts no consumer-supplied containment or widening predicate (Law #4)
    — a wrong or omitted containment relation could turn a safe default into
    a broader grant, so none is offered to get wrong. A consumer whose scopes
    are hierarchical, such as validated file paths where [/a] is intended to
    cover [/a/b], canonicalises and enumerates every covered scope string on
    its own side, into the role's baseline, before ever calling this
    function; [/a] present in a baseline does not make [/a/b] a member of it. *)

type scope = string
(** An opaque string naming an area a grant applies to. Compared only by
    structural equality — this library reads no further into it. *)

val effective_scopes : granted:scope list -> baseline:scope list -> scope list
(** [effective_scopes ~granted ~baseline] is the plain set intersection of
    [granted] with [baseline], by equality on the opaque scope string: every
    scope in the result is a member of both, and every scope named by
    [granted] but absent from [baseline] is absent from the result too — so a
    grant can never confer more than its role's baseline allows, for any
    consumer and any scope shape.

    Total (Law #5): every combination of [granted] and [baseline], including
    the empty list on either side, has a defined answer here, and nothing in
    this signature — no argument, no labelled parameter — is a callback able
    to fail, diverge, or widen the result. The returned list holds no
    duplicate, in no order this interface promises. *)

(** {1 Invitation record: named role and scope list}

    An invitation proposes a role and a named scope list to a not-yet
    registered credential; it is stored, hashed, for as long as it remains
    unredeemed — possibly weeks — so both the named role and the named
    scopes may have drifted from the consumer's current configuration by the
    time this is asked. The ruling is asymmetric: fail closed on the
    role, drop-and-narrow on the scopes. Redemption itself — consuming the
    invitation and registering the credential as one atomic unit — is out of
    scope here; this is only what an invitation currently
    confers, resolved against the consumer's configuration at the instant of
    resolution, never at the instant of issuance. *)

type invitation = {
  token_digest : token_digest;
      (** The invitation's single-use secret, hashed at issuance the same way
          a bearer credential's is (Law #6): {!val:hash_token} is the only
          route to a value here, so the plaintext token itself is never a
          field of this record. *)
  expires_at : float;
      (** The instant after which the invitation is no longer redeemable,
          compared against a caller-injected [now], never an
          ambient clock. *)
  role_name : string;
      (** The named role this invitation proposes, kept as the consumer's own
          vocabulary rather than as {!module:ROLE}'s abstract [t]: an
          invitation outliving a change to that enumeration — including the
          removal of the very role it names — must still be able to name
          what it once named. *)
  scopes : scope list;
      (** The named scope list this invitation proposes, narrowed by
          {!val:effective_scopes} against the role's *currently* resolved
          baseline — never resolved into anything but the opaque
          {!type:scope} string itself. *)
}
(** A stored, hashed, expiring, single-use invitation naming a role and a
    scope list. Constructing one is a plain record literal — nothing here is
    abstract — because nothing about an invitation needs hiding: unlike
    {!type:authorized}, holding one confers nothing by itself; only
    {!val:invitation_grant} (and, once redeemed, the credential it
    registers) does. *)

type invitation_error =
  | Unknown_role
      (** [role_name] no longer resolves through the consumer's role
          configuration — deleted, renamed, or never valid. Redemption is
          denied outright rather than substituting a default or broader
          role, because an unresolvable role would otherwise leave the
          redeemer unclassified, and Law #4 forbids resolving that by a
          fail-open default. *)
  | Invitation_expired
      (** [now] is at or past [expires_at]. *)
(** Why {!val:invitation_grant} refused, as a typed value (Law #5): never a
    raised exception, and never conflated with the other cause. *)

val invitation_grant :
  resolve_role:(string -> scope list option) ->
  now:float ->
  invitation ->
  (scope list, invitation_error) result
(** [invitation_grant ~resolve_role ~now invitation] is the grant this
    invitation currently confers.

    Expiry is checked first, against the caller-supplied [now] and never an
    ambient clock: [now >= invitation.expires_at] is [Error
    Invitation_expired] before [resolve_role] is even consulted.

    Otherwise, [resolve_role invitation.role_name] re-asks the consumer's own
    configuration for the named role's *current* baseline scope list — at
    this instant, not at issuance — and [None] is [Error Unknown_role]: an
    unclassified role is exactly the case Law #4 requires denying rather than
    reinterpreting. A [resolve_role] that raises is treated exactly as one
    that answers [None] (Law #5): the raise never escapes this function, and
    the fail-closed branch is reached either way.

    Once a baseline is resolved, the grant is
    [effective_scopes ~granted:invitation.scopes ~baseline] — the plain
    intersection {!val:effective_scopes} already computes, by equality on the
    opaque {!type:scope} string and nothing else: a scope removed from the
    baseline since simply drops out, which can only shrink the grant, never
    widen it, and an empty result is a legitimate grant rather than an error.

    Total (Law #5): every combination of an unresolvable role, an expired
    invitation, and a scope list narrower than, equal to, wider than, or
    disjoint from the resolved baseline has a defined answer here, and
    nothing in this signature raises. *)

(** {1 Redemption: atomic consumption bound to credential registration}


    Redemption consumes the invitation and registers the credential as one
    atomic unit: a guarded update of the invitation row — resolved by
    rows affected, not by a second read — followed by credential
    registration, both inside a storage-provided atomicity combinator.
    Redemption is a registration operation, never an authorization one: it creates the credential in {!type:subject_status}'s [Pending]
    state, and neither {!val:redeem} nor {!module-type:REDEMPTION_STORAGE}
    mentions [authorized] anywhere in their declared signatures. *)

module type REDEMPTION_STORAGE = sig
  type t

  val atomically : t -> (t -> ('a, 'e) result) -> ('a, 'e) result
  (** [atomically store f] runs [f store] as one atomic unit: on [Error],
      nothing [f] wrote through [store] is visible afterwards. The consumer implements this over its own storage — a SQL
      transaction, say — entirely outside this library (Law #1); [seuil]
      only ever calls it, never reimplements it. *)

  type credential
  (** What registering a credential yields. Opaque to this library: a
      consumer's own subject/credential representation, created in
      {!type:subject_status}'s [Pending] state. *)

  val consume_invitation : t -> token_digest -> invitation option
  (** The guarded update: applies only if a row exists under
      this digest and is not already redeemed, and returns that row's
      stored {!type:invitation} fields on the one call that performed the
      transition — [None] on every other case: no such row, a row already
      redeemed, or a row lost to a concurrent winner. Of two calls made
      against the same row, at most one may return [Some] — the same
      "guarded update, checked by rows affected" contract
      {!val:CHALLENGE_STORAGE.consume_challenge} already uses, applied here
      to the invitation row instead of the challenge row. *)

  type registration_error
  (** The consumer's own reason credential registration failed. Opaque to
      this library: {!val:redeem} discards it entirely, reporting only
      {!constructor:Registration_failed} (Law #4 — a specific storage
      failure is never surfaced as a reason to retry differently, only
      that it failed). *)

  val register_pending_credential :
    t -> scopes:scope list -> (credential, registration_error) result
  (** Registers the redeemer's credential, in [Pending] state, holding
      exactly [scopes]. *)
end
(** The storage capability {!val:redeem} needs: the atomicity combinator
, the guarded consumption of the invitation row, and credential
    registration. No SQL, no schema: a consumer implements this over
    whatever storage it already has (Law #1). *)

type redemption_error =
  | Invitation_not_redeemable
      (** {!val:REDEMPTION_STORAGE.consume_invitation} affected no row: the
          digest never existed, the invitation was already redeemed, or
          this call lost a concurrent race to another. *)
  | Invitation_denied of invitation_error
      (** The consumed invitation's own {!val:invitation_grant} rule denied
          it ({!constructor:Unknown_role} or
          {!constructor:Invitation_expired}) {e after} the row was already
          consumed. Because this happens inside
          {!val:REDEMPTION_STORAGE.atomically}'s closure, the consumption
          itself is rolled back on this [Error]: the invitation is
          left exactly as unredeemed as it was before this call. *)
  | Registration_failed
      (** {!val:REDEMPTION_STORAGE.register_pending_credential} returned
          [Error], or any of {!val:REDEMPTION_STORAGE.atomically},
          {!val:REDEMPTION_STORAGE.consume_invitation} and
          {!val:REDEMPTION_STORAGE.register_pending_credential} raised
          instead of returning at all — the same single exception barrier
          {!val:Guard.decide} already crosses for [roles], [eligible] and
          [excluded] (Law #5), applied at two scopes here: a raise from
          [consume_invitation] or [register_pending_credential] is converted
          to this same [Error] *before* {!val:REDEMPTION_STORAGE.atomically}
          ever sees it, so its own rollback (driven by matching the closure's
          [Ok]/[Error], not by catching an exception) still runs; and a raise
          from [atomically] itself — its own commit/rollback machinery,
          independent of what its closure returned — is caught around the
          call to it, so that one never escapes {!val:redeem} uncaught
          either. For a raise converted before it reaches [atomically],
          rollback still runs the normal way: the invitation is
          still unredeemed and no credential exists. For a raise from
          [atomically] itself, [redeem] cannot make that same guarantee —
          [atomically]'s commit/rollback machinery is a consumer-supplied
          capability (Law #1), entirely outside this library's control, and
          may have partially applied the closure's effects before raising;
          [redeem] only guarantees that the raise is caught and reported as
          this same [Error], not that the row was left unredeemed. *)
(** Why {!val:redeem} refused, as a typed value (Law #5). The two causes
    reached by returning [Error] from the closure {!val:redeem} passes to
    {!val:REDEMPTION_STORAGE.atomically} — {!constructor:Invitation_denied}
    and the closure-raise case of {!constructor:Registration_failed} — share
    one rollback mechanism, so "the invitation MUST still be unredeemed"
    holds for those. It does not extend to the sub-case of
    {!constructor:Registration_failed} where [atomically] itself raises:
    that case never returns [Error] from the closure at all, so there is
    nothing for [atomically]'s own rollback to match against.
    A store whose [atomically] raises after
    partially committing is not a case this library can detect or repair. *)

val redeem :
  (module REDEMPTION_STORAGE with type t = 't and type credential = 'c) ->
  resolve_role:(string -> scope list option) ->
  now:float ->
  token_digest:token_digest ->
  't ->
  ('c, redemption_error) result
(** [redeem (module Store) ~resolve_role ~now ~token_digest store] is the
    single atomic redemption: inside one call to
    [Store.atomically store], it (1) calls
    [Store.consume_invitation store token_digest] — [None] is
    [Error Invitation_not_redeemable] from inside the closure, which
    {!val:REDEMPTION_STORAGE.atomically} then rolls back to nothing
    visible; (2) applies {!val:invitation_grant}'s own rule — expiry
    first, then [resolve_role], then {!val:effective_scopes} — to the
    consumed row, wrapping a refusal as [Error (Invitation_denied _)],
    again rolled back; (3) on a resolved grant, calls
    [Store.register_pending_credential store ~scopes], wrapping [Error _]
    as [Error Registration_failed] (rolled back) and relaying
    [Ok credential] as this function's own [Ok].

    No [authorized] value is produced on any path (Law #3): this function's
    return type does not mention it, so the guarantee is structural.

    Total (Law #5): every combination of an unredeemable invitation, a
    denied {!val:invitation_grant} outcome and a failed registration has a
    defined answer here, and nothing raises — a raise out of any
    {!val:REDEMPTION_STORAGE} call, {!val:REDEMPTION_STORAGE.atomically}
    itself included, is caught by the same exception barrier that already
    surrounds every other consumer callback this library invokes, and
    reported as {!constructor:Registration_failed}. *)

(** {1 Subject status gate in front of the guard}

    Redemption above creates a subject in [Pending] state; only an explicit
    administrator validation moves it to the guard-eligible state named
    {!constructor:Validated} below, and a consumer
    is expected to pass only a {!constructor:Validated} subject to
    {!module:Guard} — {!val:authorize} below is what a consumer composes in
    front of {!Guard.decide} to make that gate happen; this library itself
    does not intercept {!Guard.decide} and cannot stop it being called
    directly with an unvalidated subject's decision inputs. The
    constructor is not spelled [Active] here because that name is already
    {!type:credential_status}'s, and OCaml's constructor disambiguation
    without an annotation resolves an unqualified [Active]/[Inactive] pair
    used elsewhere in this codebase against whichever variant was declared
    last — reusing it here would silently break every such call site rather
    than raise a visible error. {!val:authorize} is a plain, generic
    wrapper composed in front of a decision — typically {!Guard.decide} —
    and not a change to the guard itself, since the guard's own export and
    type lists are pinned exactly: this keeps {!val:authorize} usable
    in front of any {!module:Guard} instantiation. *)

type subject_status = Pending | Validated
(** The lifecycle status of a subject created by redemption. A subject remains
    [Pending] until an administrator explicitly validates it to [Validated]; a consumer is expected
    to pass only a [Validated] subject to {!module:Guard}, by composing its
    decision behind {!val:authorize}, but nothing in this type or in
    {!module:Guard} enforces that composition — [Guard.decide] remains
    directly callable regardless of a subject's status. How a consumer's own
    [SUBJECT] implementation tracks this is entirely its own business —
    this library holds no field naming it and offers no storage signature
    for it, the same way {!type:credential_status} is the consumer's own
    concern for {!module-type:CREDENTIAL_STORAGE}. *)

type authorization_error =
  | Subject_pending
      (** [status = Pending]: denied before the decision thunk is ever
          called, so no role or scope resolution is attempted. *)
  | Guard_denied of denial
      (** [status = Validated], and the decision thunk itself denied it. *)
(** Why {!val:authorize} refused, as a typed value (Law #5): never a raised
    exception, and the two causes are never conflated. *)

val authorize :
  status:subject_status -> (unit -> ('a, denial) result) -> ('a, authorization_error) result
(** [authorize ~status decide] gates any [('a, denial) result]-producing
    thunk — typically [fun () -> Guard.decide ~now request] — behind
    subject status.

    [status = Pending] is [Error Subject_pending] {b without ever calling}
    [decide]: the thunk is exactly what would perform role or scope
    resolution, and it is simply never invoked, which is what makes
    "denied before any role or scope resolution is attempted" true by
    construction rather than by an ordering convention inside the thunk.

    [status = Validated] calls [decide ()] once and relays it: [Ok a] is
    [Ok a], [Error d] is [Error (Guard_denied d)].

    Total (Law #5): every combination of [status] and every outcome the
    thunk can produce has a defined answer, and nothing here raises. *)

(** {1 Attributed, subtractive exclusion}

    An exclusion is what {!Guard.decide}'s [excluded] stage answers about: a
    removal of access that names an actor and a reason, and that can only
    subtract, never grant. It cannot be anonymous — there is no route to a
    value of {!type:exclusion} that omits either field, and the reason
    vocabulary is left entirely to the consumer: this library requires
    only that the code is non-empty, and never enumerates what it may say.

    Attribution is enforced by this type, not by a consumer's storage
    schema: a database [NOT NULL] column is consumer-side and could be
    omitted, which Law #4 forbids depending on. {!type:exclusion} is abstract
    and {!val:exclusion} is its only constructor, so an unattributed
    exclusion cannot be expressed at all, structurally rather than by
    convention (Law #3's own pattern, applied here to a record instead of to
    a decision proof). *)

type exclusion_error = Missing_actor | Empty_reason_code
(** Why {!val:exclusion} refused, and the whole of what it distinguishes: no
    exclusion is ever partially constructed, so there is nothing between
    these two causes and success. Pinned to exactly these two constructors,
    for the same reason every other error variant in this signature is. *)

val exclusion_error_message : exclusion_error -> string
(** The refusal in one sentence, naming which mandatory field was missing. *)

type exclusion
(** An attributed, subtractive denial naming who revoked access and why.
    Abstract: the suite reads this declaration among
    {!module:Signature}'s abstract types, and a paired compile fixture
    forges a value out of the fields the implementation actually has and
    watches a real compiler refuse it (Law #3's pattern, Law #7's proof).
    There is no route to a value of this type besides {!val:exclusion}: no
    other exported value takes an [exclusion_error] or a bare pair of
    strings and returns one, and no exported type mentions it in a way that
    would let a consumer assemble one by hand.

    What this type does not claim: it does not decide which subject or
    resource an exclusion covers, and it is not what {!Guard.decide}'s
    [excluded] field reads — that field is the caller's own storage-backed
    predicate (Law #1: no schema, no query, lives here). This type is the
    attributed record a consumer's storage keeps once it decides to answer
    that predicate [true], not a second decision path of its own. *)

val exclusion : revoked_by:string -> reason_code:string -> (exclusion, exclusion_error) result
(** [exclusion ~revoked_by ~reason_code] is the single smart constructor: [Error Missing_actor] when [revoked_by] is empty, [Error
    Empty_reason_code] when [reason_code] is empty (checked in that order,
    so a call missing both is reported as the missing actor), and otherwise
    [Ok] a record carrying both fields exactly as given. Never raises,
    asserts, or calls [failwith] (Law #5): every rejection is this typed
    result, and no exclusion record exists on the [Error] branch.

    [reason_code]'s vocabulary is the consumer's own: this library
    checks only that it is non-empty and reads no further into it — no
    length bound, character set, or normalisation is imposed or claimed. *)

val revoked_by : exclusion -> string
(** The actor {!val:exclusion} recorded as having revoked access. Never
    empty: {!val:exclusion} is the only route to a value of this type, and
    it refuses an empty one. *)

val reason_code : exclusion -> string
(** The consumer-supplied reason {!val:exclusion} recorded, exactly as
    given. Never empty, for the same reason {!val:revoked_by} never is. *)

(** {1 Attributed invitation revocation}

    Revocation of an invitation is the extraction plus one new field: the
    revoking actor. This mirrors {!type:exclusion}'s own pattern
 exactly: abstract, with a single smart constructor, so an
    unattributed revocation cannot be expressed at all — attribution
    enforced by the type, not by a consumer's storage schema (Law #3's
    pattern, applied here to a second record). *)

type invitation_revocation_error = Missing_revoking_actor
(** Why {!val:invitation_revocation} refused: the whole of what it
    distinguishes, pinned to exactly this one constructor for the same
    reason {!type:exclusion_error} is pinned to its two. *)

val invitation_revocation_error_message : invitation_revocation_error -> string
(** The refusal in one sentence. *)

type invitation_revocation
(** An invitation revocation, always naming who revoked it. Abstract, for
    the same reason {!type:exclusion} is: the suite reads this declaration
    among {!module:Signature}'s abstract types, and a paired compile
    fixture forges a value out of the fields the implementation actually
    has and watches a real compiler refuse it (Law #3's pattern, Law #7's
    proof). There is no route to a value of this type besides
    {!val:invitation_revocation}. *)

val invitation_revocation :
  revoked_by:string -> (invitation_revocation, invitation_revocation_error) result
(** [invitation_revocation ~revoked_by] is the single smart constructor:
    [Error Missing_revoking_actor] when [revoked_by] is empty, and
    otherwise [Ok] a record carrying it exactly as given. Never raises,
    asserts, or calls [failwith] (Law #5): every rejection is this typed
    result, and no revocation record exists on the [Error] branch. *)

val invitation_revocation_revoked_by : invitation_revocation -> string
(** The actor {!val:invitation_revocation} recorded as having revoked the
    invitation. Never empty, for the same reason {!val:revoked_by} never
    is for {!type:exclusion}. *)

(** {1 Enrolment grant: the operator-issued re-entry credential}

    Re-entry after a subject has lost their only credential is delegated
    entirely to a human operator, out of band: nothing in this library
    authenticates the subject who lost access, and nothing here defines or
    stores the identity evidence the operator gathers — that lives in the
    consumer's own audit store. The typed grant supports this flow:
    {e (1) an operator, already authorized through
    {!module:Guard}, confirms the subject's identity and records that
    confirmation elsewhere; (2) the operator issues this single-use,
    short-lived, scoped enrolment grant; (3) the subject redeems it,
    registering one fresh credential of the lost method; (4) the old
    credential is revoked only once the new one is active}, so the subject
    never transits through zero active credentials.

    Mechanically the grant is a credential like any other, inheriting the
    existing rules rather than a parallel path: its secret is
    hashed with {!val:hash_token} exactly as a bearer token's is, reusing
    {!type:token_digest} rather than a second near-identical abstraction
    (Law #6), and {!val:redeem_enrolment_grant} registers the new credential
    and revokes the old one through the very same
    {!CREDENTIAL_STORAGE.revoke_credential}. *)

type enrolment_grant = {
  enrolment_grant_subject : string;
      (** The one subject this grant is scoped to, in the consumer's own
          vocabulary — the same reason {!type:invitation}'s [role_name] is
          kept as a plain string rather than as an abstract identifier. *)
  enrolment_grant_method : string;
      (** The one authentication method this grant is scoped to
          ["passkey"], ["ssh_key"], ["bearer_token"] or ["password"], say,
          entirely the consumer's own vocabulary. {!val:redeem_enrolment_grant}
          denies with {!constructor:Enrolment_grant_method_mismatch} when the
          method presented at redemption differs from this one. *)
  enrolment_grant_expires_at : string option;
      (** The raw value a store hands back for this row's expiry — not a
          [float] — because Law #4's own requirement here ("a missing or
          unparseable expiry is treated as expired, never as unlimited")
          needs a shape that can actually be missing or unparseable: a
          [float] is always one or the other, never neither. [None] models a
          store with nothing recorded for this row's expiry at all; [Some
          raw] models a store that recorded something, which
          {!val:redeem_enrolment_grant} then tries to parse with
          [float_of_string_opt] — and both a missing value and an
          unparseable one collapse onto the very same
          {!constructor:Enrolment_grant_expired}, since a fail-closed default
          may not distinguish "unlimited" from "already over". *)
}
(** The row a store persists for one issued grant, read back by
    {!val:ENROLMENT_GRANT_STORAGE.consume_enrolment_grant}. Needs no
    abstraction of its own: unlike {!type:authorized}, holding one confers
    nothing by itself, the same reasoning {!type:invitation}'s own plain
    record rests on. *)

module type ENROLMENT_GRANT_STORAGE = sig
  type t

  val atomically : t -> (t -> ('a, 'e) result) -> (('a, 'e) result, storage_error) result
  (** [atomically] may join an enclosing transaction. [Ok (Ok value)] then
      means the closure succeeded, but its writes can still be rolled back by
      that transaction. A closure error must be propagated to the owner of
      the enclosing transaction so it can roll back all writes. Outside an
      enclosing transaction, [Ok (Ok value)] means the commit succeeded.
      [Error Storage_unavailable] means the store could not confirm a
      successful transaction, including a failed begin or commit. A caller
      must not release a new grant secret on either error shape. *)

  val committed_atomically : t -> (t -> ('a, 'e) result) -> (('a, 'e) result, storage_error) result
  (** Unlike [atomically], refuses to join an enclosing transaction. [Ok
      (Ok value)] means the closure's writes committed before this call
      returned. [Ok (Error reason)] means they were rolled back. [Error
      Storage_unavailable] means the store cannot confirm a commit, including
      a failed begin or commit. A closure exception must roll back its writes
      and return [Error Storage_unavailable]. A failed commit with an uncertain
      durable outcome still needs operator recovery. *)

  val insert :
    t ->
    digest:token_digest ->
    subject:string ->
    method_:string ->
    expires_at:string option ->
    (unit, storage_error) result
  (** [insert store ~digest ~subject ~method_ ~expires_at] reports [Ok ()]
      only when it accepted a new grant row holding exactly these values and
      an unset redeemed marker; [Error Storage_unavailable] refuses it.
      Returning [unit] would let a failed write look like success. The call
      runs inside {!val:committed_atomically} for issuance, so an error rolls back a
      partial write. [digest] can only ever have come from {!val:hash_token} — never a
      plaintext (Law #6) — the same abstract, secret-keyed digest
      {!CREDENTIAL_STORAGE.lookup} is keyed on, reused here rather than a
      second near-identical type invented for the same guarantee. *)

  val consume_enrolment_grant : t -> token_digest -> enrolment_grant option
  (** The guarded update (this shape, reused a third time after
      {!CHALLENGE_STORAGE.consume_challenge} and
      {!REDEMPTION_STORAGE.consume_invitation}): applies only if a row
      exists under this digest and is not already redeemed, and returns
      that row's stored {!type:enrolment_grant} fields on the one call that
      performed the transition — [None] on every other case: no such row, a
      row already redeemed, or a row lost to a concurrent winner. Of two
      calls made against the same row, at most one may return [Some] — so
      "unknown grant identifier" and "already redeemed" both collapse onto
      the very same single-use refusal, never a raw affected-row count a
      caller could misread as a success. *)
end
(** What a consumer must implement to let seuil issue and redeem an
    enrolment grant: no SQL, no schema (Law #1) — a consumer
    implements this over whatever storage it already has, the same as every
    other storage sub-signature this library names. *)

type enrolment_grant_error =
  | Enrolment_grant_not_redeemable
      (** {!val:ENROLMENT_GRANT_STORAGE.consume_enrolment_grant} affected no
          row: the digest never existed, the grant was already redeemed, or
          this call lost a concurrent race to another. *)
  | Enrolment_grant_expired
      (** The consumed grant's own expiry is at or before [now], or its
          stored expiry was missing or could not be parsed — treated as
          expired rather than unlimited (Law #4). *)
  | Enrolment_grant_subject_mismatch
      (** The consumed grant is scoped to a different subject than the one
          presented at redemption — the grant is scoped to exactly one
          subject, and this is denied even when the presented token digest
          itself matches the row. *)
  | Enrolment_grant_method_mismatch
      (** The consumed grant is scoped to a different method than the one
          presented at redemption. *)
  | Enrolment_grant_registration_failed
      (** Registration returned [Error], a consumer callback raised, or the
          store could not confirm its transaction. The caller must treat
          the result as a denial; the precise storage fault is available
          from a concrete store's diagnostics when it exposes them. *)
(** Why {!val:redeem_enrolment_grant} refused, as a typed value (Law #5):
    never a raised exception. Distinct authorization refusals remain
    distinct; storage failures share [Enrolment_grant_registration_failed]. *)

val enrolment_grant_error_message : enrolment_grant_error -> string
(** The refusal in one sentence, naming the reported cause. *)

type enrolment_revocation =
  | No_old_credential  (** No [old_credential] was given; nothing to revoke. *)
  | Old_credential_revoked  (** The old credential was revoked. *)
  | Revocation_failed of revoke_error
      (** The store refused the revocation; the old credential may still be
          active. *)
  | Revocation_raised
      (** The store's [revoke_credential] raised; the old credential may
          still be active. *)
(** What happened to the old credential during a successful redemption. *)

type 'cred enrolment_redemption = {
  credential : 'cred;  (** The newly registered credential. *)
  revocation : enrolment_revocation;
      (** Reported explicitly, never ignored: a failed revocation leaves the
          redemption successful but says so. *)
}
(** The successful outcome of {!val:redeem_enrolment_grant}. *)

val redeem_enrolment_grant :
  (module ENROLMENT_GRANT_STORAGE with type t = 'g) ->
  (module CREDENTIAL_STORAGE with type subject = 'subject and type credential_ref = 'cred) ->
  now:float ->
  subject:string ->
  method_:string ->
  token_digest:token_digest ->
  register:(unit -> ('cred, 'e) result) ->
  credential_subject:'subject ->
  old_credential:'cred option ->
  'g ->
  ('cred enrolment_redemption, enrolment_grant_error) result
(** [redeem_enrolment_grant (module Grants) (module Credentials) ~now
    ~subject ~method_ ~token_digest ~register ~credential_subject
    ~old_credential store] consumes the grant and registers the replacement:
    it (1) calls [Grants.consume_enrolment_grant store
    token_digest] — [None] is [Error Enrolment_grant_not_redeemable]; (2)
    applies this library's own fail-closed expiry check (missing or
    unparseable counted as expired, Law #4), then the subject-scope check
    comparing the grant's own stored {!field:enrolment_grant_subject}
    against [subject] — the caller's own string identity for whoever is
    presenting the grant, in the same vocabulary {!val:issue_enrolment_grant}
    wrote it in — and then the method-scope check, denying as
    {!constructor:Enrolment_grant_expired},
    {!constructor:Enrolment_grant_subject_mismatch} or
    {!constructor:Enrolment_grant_method_mismatch}; (3) on a grant that
    clears all three, calls [register ()] — the consumer's own way to
    register a fresh credential of the granted method — wrapping [Error _]
    as {!constructor:Enrolment_grant_registration_failed}; and (4), only
    once [register] has returned [Ok], calls
    [Credentials.revoke_credential credential_subject old_credential] when
    [old_credential] is [Some _], so the old credential is revoked only
    after the new one is already active. The subject is never observed holding
    zero active credentials.
    [credential_subject] is the storage-typed principal
    {!CREDENTIAL_STORAGE.revoke_credential} is invoked against, and need not
    share a representation with [subject]: the grant's own subject field is
    plain, consumer-vocabulary text (the same reason {!type:invitation}'s
    [role_name] is), while [credential_subject] is whatever opaque type the
    consumer's own {!CREDENTIAL_STORAGE} instantiation uses. [old_credential]'s
    own revocation outcome — including a store's own {!Last_credential}
    refusal, which should never fire here since the new credential is
    already active by the time it is attempted — is reported in the
    [revocation] field of the {!type:enrolment_redemption} and never
    ignored, yet it never turns the redemption into an [Error]: the new
    credential's activity is decided by [register] alone.

    Steps (1)-(3) run inside one [Grants.atomically] block, so a failure of
    the subject or method check, or of [register], rolls the consumption back
    and the grant is still redeemable afterwards. Step (4) runs once that
    block has committed.

    Two caveats bound that guarantee. [register] runs {e inside} the grant
    store's transaction, so anything it writes to a {e separate} credential
    store is not rolled back with the grant: a refused attempt after
    [register] returned [Ok] cannot happen, but a failure of
    [Grants.atomically] itself at commit time can — the caller then gets an
    [Error] while the new credential is live and the grant is rolled back or
    burned, depending on the store. "Leaves the grant redeemable" holds for
    refusals decided inside the block (unknown, expired, subject, method, a
    failed or raising [register]), not for a commit failure of the store.

    No [authorized] value is produced on any path (this reasoning
    applied here): redemption is the subject's own act, not an
    authorization decision the guard makes.

    Total (Law #5): every combination of an unredeemable grant, a denied
    expiry, subject-scope or method check, and a failed or raising
    registration or revocation has a defined answer here, and nothing
    raises — a raise out of [Grants.consume_enrolment_grant], [register] or
    [Credentials.revoke_credential] is caught by the same exception barrier
    that already surrounds every other consumer callback this library
    invokes. *)

module Guard (S : SUBJECT) (R : RESOURCE) () : sig
  type authorized
  (** The proof that the guard said yes.

      Abstract, with no representation and no constructor reachable from
      outside: {!val:decide} is the only value in this signature with
      [authorized] in result position, no exported value takes one and returns
      one, and no exported type mentions it — so there is no record field,
      variant argument or tuple component through which one could leave
      without being decided. Fresh at every application of {!module:Guard}, so
      a proof obtained here is a type error anywhere else.

      [Marshal], [Obj.magic] and the unsafe stdlib ([Bytes.unsafe_*],
      [Array.unsafe_*], [Obj.*] beyond [Obj.magic] itself) are outside the
      trust boundary; no OCaml
      library can defend against them and none is claimed here. The proof
      contains the same identifier values passed to the request callbacks.
      Its abstraction prevents construction through this interface but cannot
      prevent a callback from mutating an identifier value it kept. *)

  type request = {
    subject : S.t;  (** who is acting *)
    resource : R.t;  (** what is being acted upon *)
    roles : S.id -> R.container_id -> R.role option;
        (** the role a subject holds in a container, or [None] where it holds
            none. The guard asks this for one subject and one container — the
            acting subject, and {!RESOURCE.container} of [resource] — so a
            caller supplies a membership table and not an assertion about this
            decision. A missing role is [None] and not a lenient default, for
            the same reason {!RESOURCE.required_role} is an [option]. *)
    resource_role : S.id -> R.id -> R.role option;
        (** the role a subject holds directly on the resource under decision,
            or [None] where it holds none — for example, a project-level role,
            asked for by the acting subject and this resource alone. {e Monotone hierarchical resolution}: this role may raise
            the effective role computed from [roles] above the container's,
            but it can never lower it — there is no comparison anywhere in
            this library through which a lower resource-level role reaches
            past a higher container one. A subject who is to be denied what
            their container role would otherwise grant is never expressed by
            a resource-level assignment; the library admits no downward
            override in resolution at all. That restriction is instead an
            explicit, attributed exclusion — {!field:excluded} below — the
            only form of narrowing this design admits. *)
    eligible : S.id -> R.id -> (eligibility_record option, storage_error) result;
        (** the eligibility window on file for the acting subject and the
            resource under decision, or [None] where none is — the first
            stage {!val:decide} evaluates. [decide] is what applies
            {!val:eligible_at} to whatever window this returns, against the
            single [now] it was called with; this field only ever looks one
            up. [None] and every {!type:storage_error} deny
            alike, exactly as an instant outside the window does (Law #4);
            there is no third answer for an omitted or unavailable check to
            hide behind. *)
    excluded : S.id -> R.id -> (bool, storage_error) result;
        (** whether an active exclusion names the acting subject and the
            resource under decision — the second stage, evaluated after
            eligibility and before role comparison. [true] denies regardless
            of role, administrators included: the global administrative flag
            is an input to the third stage alone and cannot reach past this
            one. *)
  }
  (** Everything the guard is asked to decide about, assembled by the caller. *)

  val decide : now:float -> request -> (authorized, denial) result
  (** The decision entry point, and the only producer of an {!type:authorized}
      value.

      [now] is the single instant every stage of this call is decided
      against: {!val:eligible_at} is applied to whatever
      [request.eligible] returns for this [now] and no other, {!module:Guard}
      reads no clock of its own anywhere in [decide] or the stages it calls
      ([Unix.gettimeofday], [Unix.time] and [Sys.time] occur zero times from
      [module Guard] onward in [lib/seuil.ml], scoped to the
      guard's own module because the SSH verification path elsewhere in this
      file does read a deadline), and the two calls a caller makes moments apart with
      two different [now] values over the same otherwise-unchanged [request]
      can disagree, because there is exactly one clock reading per call and
      it is the caller's.

      It answers with a [result] and never with an exception of its own: no
      [raise], [raise_notrace], [assert], [failwith] or [invalid_arg] appears
      anywhere in this library's sources outside their comments, and the suite
      reads both of them and checks for each of the five rather than taking
      this sentence for it (Law #5, Law #8).

      It evaluates, in this fixed order and no other: temporal eligibility
      ([request.eligible], resolved against [now] by {!val:eligible_at}),
      then exclusions ([request.excluded]), then role comparison — the
      subject's {e effective} role for the resource, and
      comparing it against the role {!RESOURCE.required_role} names, refusing
      when the resource names none. An active exclusion denies before the
      role stage is ever reached, so a raised role can never outrun it.

      Before calling any of those storage callbacks, the guard obtains each
      subject and resource description once: subject and resource identifiers,
      container identifier, required role and administrator flag. All three
      stages and the returned witness use those same values. This prevents a
      callback from changing the recorded results between lookups. The reads
      are sequential, not an atomic view of a concurrently changing request;
      the guard does not copy the internals of identifier or role values or
      make policy callbacks and their backing stores immutable.

      The effective role is computed monotonically: the
      container role ([request.roles]), raised to
      {!RESOURCE.administrative_role} when the subject carries the global
      administrative flag and that role is the greater, is then combined with
      the role held directly on the resource ([request.resource_role]) by
      taking whichever of the two is greater. A resource-level role may
      therefore raise the effective role above the container's, but neither
      it nor the administrative flag can ever lower it below the container
      role — there is no branch of this comparison that produces a lesser
      result than the container alone would have.

      Every call to [request.roles], [request.resource_role],
      [request.eligible] and [request.excluded] passes through a single
      exception barrier: whatever
      it returns, [Ok] or [Error Storage_unavailable], is honoured, and
      whatever exception it raises instead is caught there and denied exactly
      as a [Storage_unavailable] would be. The outer decision barrier also
      converts exceptions raised by [S] or [R]'s subject and resource
      descriptions to [Error Denied].

      There is deliberately no exported way to ask any part of that question
      on its own: no role check, no eligibility check, nothing returning a
      [bool]. A caller cannot assemble a decision out of pieces, so a decision
      is what the guard made or nothing at all. *)

  val subject_id : authorized -> S.id
  (** Which subject the proof was granted to. Reading a proof is not producing
      one: [authorized] stands in argument position here, and what comes back
      is an identifier and not another proof. *)

  val resource_id : authorized -> R.id
  (** Which resource the proof was granted on. *)

  val issue_enrolment_grant :
    authorized ->
    issuance:(string -> request) ->
    resource_name:(R.id -> string) ->
    (module ENROLMENT_GRANT_STORAGE with type t = 'g) ->
    now:float ->
    ttl:float ->
    subject:string ->
    method_:string ->
    'g ->
    (string, denial) result
  (** [issue_enrolment_grant proof ~issuance ~resource_name (module Grants)
      ~now ~ttl ~subject ~method_ store] issues an enrolment grant.
      Issuance is itself an authorization decision, so this
      function takes an {!type:authorized} value as its first argument —
      the only route to one is {!val:decide}, so there is no way to call
      this at all without the operator's authority over issuance already
      having been established by the guard (Law #3, enforced structurally
      by this very signature and not by convention).

      The proof is {e not} the authority to issue: it only
      says the guard approved something, possibly an unrelated resource. A
      dedicated issuance decision is made inside this function, over
      [issuance subject] — the request the caller builds for the resource
      [enrolment-grant/<subject>] — through {!val:decide}, at [now]. It is
      refused with [Error Denied], and nothing is stored, unless: the
      resource of that request requires exactly
      {!RESOURCE.administrative_role}; [resource_name] (the caller's
      rendering of {!RESOURCE.id}) names that resource exactly
      ["enrolment-grant/" ^ subject], for the very [~subject] the grant is
      issued to; the request's acting subject is the one [proof] was granted
      to; and the decision itself grants. Each of those four is removed by a
      driven mutation in the suite. A raise out of [issuance], [resource_name]
      or a subject or resource description accessor is a refusal too. A
      raising {!RESOURCE.compare_role} in either the prechecks or fresh
      decision is also a refusal.

      The issuance prechecks and its fresh decision use one description of
      the request. A [resource_name] callback changing a mutable resource
      afterward cannot make the fresh decision use a weaker classification.

      Generates a fresh random secret — from the same private CSPRNG
      generator {!module:Challenge}'s own issuance already reads, never a
      hand-rolled one (Law #2) — stores only {!val:hash_token} of it
      together with [subject], [method_] and [now +. ttl] as the raw stored
      expiry (Law #6), and returns the plaintext: the only place
      it is ever returned, because nothing here logs it and nothing here
      places it in a subprocess argument vector. [ttl] is a per-issuance
      parameter and not a library-fixed constant: the API promises a
      short-lived challenge but fixes no numeric bound, so the
      consumer supplies the duration at issuance, the same way
      {!module:Challenge}'s own [ttl] is a per-issuance parameter and not a
      constant. It must be finite and strictly positive and [now +. ttl]
      finite; otherwise the result is [Error Denied] and nothing is stored.

      Issuance uses [Grants.committed_atomically] and releases the secret only after
      both [insert] and the transaction report success. A failed begin or
      commit, an [insert] error, or a raised callback returns [Error Denied];
      the transaction contract rolls back a partial insertion. This depends
      on the consumer's storage implementation honoring that contract.

      Total (Law #5): if [Grants.insert] raises, the exception is caught and
      the result is [Error Denied]; it never escapes. [denial] has a single
      case, so a storage failure and an authorization refusal are the same
      answer to the caller: this function does not tell an outage from a
      denial. Every handler is a catch-all, as every other consumer-callback
      barrier in this library is. *)
end
(** [Guard (S) (R) ()] is the guard for one (subject, resource) pair.

    Applying it yields a module whose [authorized] type is fresh, so proofs do
    not travel between applications. Apply it once per consumer. *)
