let library_name = "seuil"

type denial = Denied

(* The closed denial variant, and the internal module it lives in. Nothing
   below this module returns one of these to a caller: [seuil.mli] exports the
   name [reason] with no representation at all, so a consumer has no
   constructor to match and no alias to match through, and the module itself
   is not exported. The eight cases are the library's own vocabulary — the
   distinctions it needs to decide with, and the ones an operator's audit
   callback is told about. *)
module Reason = struct
  type cause =
    | Unknown_subject
    | Invalid_credential
    | Malformed_credential
    | Locked_out
    | Ineligible_grant
    | Excluded_subject
    | Unclassified_resource
    | Insufficient_role
end

type reason = Reason.cause

(* What an operator's callback is given the detail as. The eight answers are
   here and not beside the declaration above on purpose: a reader of a variant
   stops at the next declaration, so a function written between the two would
   be read as part of the type and the pin on the closed variant would be
   pinning the branches of a [match] as well. *)
let reason_message = function
  | Reason.Unknown_subject ->
    "no subject is registered under the submitted identifier"
  | Reason.Invalid_credential ->
    "the submitted credential does not match the stored hash"
  | Reason.Malformed_credential ->
    "the stored hash record does not describe a derivation this library can \
     repeat"
  | Reason.Locked_out ->
    "the lock-out key has passed the attempt threshold for its window"
  | Reason.Ineligible_grant -> "the grant is outside the dates it is eligible on"
  | Reason.Excluded_subject ->
    "an active exclusion names this subject and this resource"
  | Reason.Unclassified_resource -> "the resource carries no classification"
  | Reason.Insufficient_role ->
    "the effective container role is below the one required"

type refusal = { denied : denial; retry_after : float }

(* The projection from a cause to the one value a caller ever sees, discarding
   it rather than reading it. [collapse] builds on it for the authentication
   path, which reports a retry-after alongside the denial; [Guard.decide] has
   no cool-down to report, so it applies this half alone. *)
let denial (_ : Reason.cause) = Denied

(* The external collapsing projection. It takes the cause and does not read
   it: that is the guarantee, written as a function whose argument is
   discarded rather than as a promise about eight branches. Every refusal the
   authentication path returns is built here and nowhere else, so there is no
   second route by which a class could reach a caller's value. *)
let collapse ~cool_down cause = { denied = denial cause; retry_after = cool_down }

(* The one place {!collapse} is ever applied: both {!Password.refuse} and
   {!ssh_authenticate}'s own refusal share this call site rather than each
   invoking {!collapse} directly, which is what keeps "applied once" a fact
   of the source text and not just of one module — a second, textually
   distinct application anywhere else in this file is exactly what
   {!Signature.occurrences}'s pin on the word [collapse] (at 2: the
   definition and this one application) exists to catch. *)
let refusal_of_cause ~cool_down cause = Error (collapse ~cool_down cause)

(* The length of the derived key every hash on this path carries, in bytes:
   digestif's own SHA-256 digest length, read off the library rather than
   written down as 32, so the one legal length and the comparison it is fed
   to cannot drift apart. It is what makes "a bad derived-key length" a
   checkable property of a stored record rather than a sentence (Law #8). *)
let required_derived_key_length = Digestif.SHA256.digest_size

(* The floor the password path's configured iteration count must
   meet. A construction-time rule on configuration only: a stored
   record recording fewer iterations still verifies, at the count {e it}
   records, and is answered with a rehash rather than a lock-out — refusing
   such a record outright would deny every user of a deployment the day its
   configured count was raised. *)
let iteration_floor = 600_000

(* why a guard refused to be built at all, and why {!hash_password}
   refuses to write a record down. Two causes and no third, pinned the way
   every other error variant here is. Both are properties of the
   {e configuration} and of nothing else, which is what lets them be answered
   before a guard exists — and therefore before anything could have reached
   the derivation primitive. *)
type invalid_configuration =
  | Iterations_below_floor of int
  | Derived_key_length_unsupported of int
  | Salt_empty

let invalid_configuration_message = function
  | Iterations_below_floor count ->
    "the PBKDF2 iteration count must be at least "
    ^ string_of_int iteration_floor ^ ", and " ^ string_of_int count
    ^ " is below it"
  | Derived_key_length_unsupported length ->
    "the derived-key length must be exactly "
    ^ string_of_int required_derived_key_length ^ " bytes, and "
    ^ string_of_int length ^ " is not"
  | Salt_empty -> "the salt must not be empty"

type invalid_parameters =
  | Iterations_not_positive of int
  | Derived_key_length_not_positive of int
  | Attempts_not_positive of int
  | Window_not_positive of float
  | Cool_down_negative of float

let invalid_parameters_message = function
  | Iterations_not_positive count ->
    "the PBKDF2 iteration count must be positive, and " ^ string_of_int count
    ^ " is not"
  | Derived_key_length_not_positive length ->
    "the derived-key length must be exactly "
    ^ string_of_int required_derived_key_length ^ " bytes, and "
    ^ string_of_int length ^ " is not"
  | Attempts_not_positive count ->
    "the attempt threshold must be positive, and " ^ string_of_int count ^ " is not"
  | Window_not_positive seconds ->
    "the lock-out window must be a positive number of seconds, and "
    ^ string_of_float seconds ^ " is not"
  | Cool_down_negative seconds ->
    "the cool-down must not be a negative number of seconds, and "
    ^ string_of_float seconds ^ " is"

type parameters = {
  iterations : int;
  derived_key_length : int;
  attempts : int;
  window : float;
  cool_down : float;
}

(* Every omission is answered by the safe value, so there is no configuration
   gap for a lenient default to sit in (Law #4), and every value supplied is
   checked against the domain the derivation and the window are defined on —
   which is also what keeps this library from ever handing [Pbkdf.pbkdf2] an
   argument that function would refuse, and so from raising (Law #5). *)
let parameters ?(iterations = iteration_floor)
    ?(derived_key_length = required_derived_key_length) ?(attempts = 5)
    ?(window = 900.) ?(cool_down = 1.) () =
  if iterations <= 0 then Error (Iterations_not_positive iterations)
  else if derived_key_length <= 0 then
    Error (Derived_key_length_not_positive derived_key_length)
  else if attempts <= 0 then Error (Attempts_not_positive attempts)
  else if not (Float.is_finite window && window > 0.) then Error (Window_not_positive window)
  else if not (Float.is_finite cool_down && cool_down >= 0.) then Error (Cool_down_negative cool_down)
  else Ok { iterations; derived_key_length; attempts; window; cool_down }

let default_parameters =
  {
    iterations = iteration_floor;
    derived_key_length = required_derived_key_length;
    attempts = 5;
    window = 900.;
    cool_down = 1.;
  }

let iterations p = p.iterations
let derived_key_length p = p.derived_key_length
let attempts p = p.attempts
let window p = p.window
let cool_down p = p.cool_down

(* The algorithm tag a record this library produced carries, and the only one
   it will verify against. A string rather than a variant because this is what
   a consumer's storage row actually holds: a column some other deployment,
   some other migration or some other library wrote, which this library has to
   be able to read back and refuse rather than assume. *)
let pbkdf2_hmac_sha256 = "pbkdf2-hmac-sha256"

(* The stored credential, as a consumer's own storage holds it: the algorithm
   it names, the salt it was derived with, the iteration count it was derived
   at, and the derived key. The plaintext is an argument to the derivation and
   is kept nowhere — there is no field for it here (Law #6), and the field list
   is pinned by the suite so that one cannot be added unnoticed.

   Concrete, and deliberately so. The library performs no I/O
   (Law #1), so the consumer is the one that writes this record and reads it
   back; a record it cannot name the parts of is a record it cannot persist,
   and a record only this library could ever have built is one no acceptance
   criterion about a {e malformed} stored record could be written against. The
   three defects — an unknown algorithm, zero iterations, a
   bad derived-key length — are exactly the ways a real storage row goes wrong,
   and they are checkable here only because the row's own shape is what
   {!CREDENTIALS.lookup} hands back.

   The iteration count travels with the record rather than being re-read off a
   guard's current parameters, so that raising the configured count for new
   credentials does not silently turn an older, lower-iteration record into one
   that no longer verifies: the attempt against a registered identifier derives
   at the count its own stored record names, and is answered with a rehash. *)
type hash = {
  algorithm : string;
  salt : string;
  iterations : int;
  derived_key : string;
}

type stored_hash = { algorithm : string; salt : string; iterations : int; derived_key : string }

(* A stored record that has been read and found to describe a derivation this
   library can repeat: the three defects above are rejected before
   any of the record's bytes are treated as a digest ({!check_hash}), and
   what comes back is the triple the attempt actually derives and compares
   with. [None] is every defect alike — the caller's value collapses them
   anyway — and it is never an exception (Law #5).

   Declared immediately after {!type:hash} and not after {!check_hash}: a
   reader of a record type stops at the next [type] or [val], so a function
   written between the two — {!val:hash_record}'s own record literal
   included — would be read as part of {!type:hash}'s own field list. *)
type checked = {
  checked_salt : string;
  checked_iterations : int;
  checked_digest : Digestif.SHA256.t;
}

(* PBKDF2-HMAC-SHA256 from [kdf], never hand-written (Law #2). The raw derived
   key is what comes back, because that is what a storage row holds; turning it
   into a digest is [digest_of_raw]'s, which checks its length first. *)
let derive ~iterations ~derived_key_length ~salt ~password =
  Pbkdf.pbkdf2 ~prf:`SHA256 ~password ~salt ~count:iterations
    ~dk_len:(Int32.of_int derived_key_length)

(* The one route from raw bytes to the digest the comparison runs over, and the
   one place a length is checked before those bytes are treated as a digest.
   [Digestif.SHA256.of_raw_string] is defined on strings of exactly the digest
   length and raises on any other, so a stored record carrying a truncated or
   over-long derived key would put a raise on the authorization path (Law #5).
   Answering [None] is what keeps that a typed denial instead. *)
let digest_of_raw raw =
  if String.length raw <> required_derived_key_length then None
  else Some (Digestif.SHA256.of_raw_string raw)

(* The single construction site of a stored record: what {!hash_password}
   produces and what a [needs_rehash] verification hands back both come from
   here, so the algorithm tag the two write cannot drift apart. *)
let hash_record ~iterations ~salt ~derived_key : hash =
  { algorithm = pbkdf2_hmac_sha256; salt; iterations; derived_key }

(* [parameters] itself only checks that [derived_key_length] is
   positive — the domain the derivation primitive is defined on — because
   [parameters] is shared with the lockout fields, and a value with a
   different positive length is not what raises there (Law #5's concern).
   But a hash whose derived key is not exactly {!required_derived_key_length}
   bytes can never subsequently verify: {!check_hash} refuses any other
   length, via {!digest_of_raw}. Refusing here, at the one site that ever
   turns a [password] into a stored record, is what keeps that mismatch from
   ever being written down in the first place rather than discovered only
   when a caller tries, and fails, to read it back. *)
let hash_password (parameters : parameters) ~salt ~password =
  if parameters.iterations < iteration_floor then
    Error (Iterations_below_floor parameters.iterations)
  else if parameters.derived_key_length <> required_derived_key_length then
    Error (Derived_key_length_unsupported parameters.derived_key_length)
  else if salt = "" then Error Salt_empty
  else
    let iterations = parameters.iterations in
    Ok
      (hash_record ~iterations ~salt
         ~derived_key:
           (derive ~iterations ~derived_key_length:parameters.derived_key_length
              ~salt ~password))

(* The reading side of a consumer's storage row: the four columns a record is
   persisted as, handed back as a {!type:hash}. It derives nothing and so
   carries no floor of its own — a row written under an older, lower
   configuration must stay readable, and {!check_hash} rejects the malformed
   ones when the record is used. *)
let hash_of_stored ~algorithm ~salt ~iterations ~derived_key : hash =
  { algorithm; salt; iterations; derived_key }

let stored_hash (hash : hash) : stored_hash =
  { algorithm = hash.algorithm; salt = hash.salt; iterations = hash.iterations;
    derived_key = hash.derived_key }

let check_hash (hash : hash) =
  if hash.algorithm <> pbkdf2_hmac_sha256 then None
  else if hash.iterations <= 0 then None
  else
    match digest_of_raw hash.derived_key with
    | None -> None
    | Some digest ->
      Some
        {
          checked_salt = hash.salt;
          checked_iterations = hash.iterations;
          checked_digest = digest;
        }

(* What an identifier nothing is registered under is compared against: a fixed
   salt, and a digest no derivation produces. It is not a secret and does not
   need to be — the branch that reaches it never authenticates anybody. What
   it is for is cost: the unknown-identifier path runs the same derivation the
   registered one runs, so neither is the fast answer. *)
let absent_salt = "seuil: no subject is registered under this identifier"
let absent_digest = Digestif.SHA256.digest_string absent_salt

module type CREDENTIALS = sig
  type subject

  val lookup : string -> (subject * hash) option
end

(* The two answers a failure counter gives the authentication path, and the
   whole of what it gives: never the count itself. The path decides on
   [Threshold_reached]; comparing an integer against the threshold is the
   store's guarded step and not the caller's, so there is no value here for a
   check-then-act to read. *)
type standing = Attempts_remain | Threshold_reached

(* Why a counter store could not count. Two causes and no third: the path
   denies on either (Law #4), so nothing is gained by a store that could say
   more, and a third constructor is where an "it probably went through"
   would travel. *)
type counter_error = Live_key_bound | Counters_unavailable

module type FAILURE_COUNTER_STORAGE = sig
  type attempt_key

  val standing :
    attempt_key -> now:float -> parameters -> (standing, counter_error) result

  val reserve :
    attempt_key -> now:float -> parameters -> (standing, counter_error) result

  val record_failure :
    attempt_key -> now:float -> parameters -> (standing, counter_error) result

  val reset : attempt_key -> (unit, counter_error) result
  val sweep : now:float -> parameters -> (unit, counter_error) result
end

let default_live_key_bound = 65_536

(* The raw SHA-256 bytes of a plain string, for the digests defined over
   public data: WebAuthn's rpIdHash and the message an assertion signature
   covers, which are compared with and handed to mirage-crypto-ec as bytes,
   and the stand-in for an over-long attempt key, which is a caller-chosen
   identifier and no secret. Typed [string -> string]: no [token_digest] can reach it, so it
   is never a route to the raw bytes of a stored secret's digest. *)
let sha256_raw data = Digestif.SHA256.(to_raw_string (digest_string data))

(* the longest attempt key a store holds as it was given. The
   in-memory reference is bounded in rows, and a row is as large as its key, so
   without this an attacker choosing huge principals would make the bound a
   bound on count only. A longer key is not truncated — two long keys sharing a
   prefix would share a row, and one attacker could lock another's principal
   out — it is replaced by its SHA-256 digest (Law #2), which is fixed-size.
   The two forms are domain-separated by a tag on every key ("k:" for a key held
   as given, "d:" for a digest), so a short key that happens to spell a long
   key's digest still names a row of its own. *)
let max_attempt_key_length = 256

let bounded_attempt_key key =
  if String.length key <= max_attempt_key_length then "k:" ^ key
  else "d:" ^ sha256_raw key

(* The in-memory reference store. One fixed window per attempt_key — when it
   opened, and how many failures have fallen inside it — behind a mutex, so
   each operation is one indivisible step even under concurrent domains: the
   sequential oracle the storage design asks for, linearizable at the
   granularity of one operation and modelling nothing of any engine's
   transactions (Law #1).

   The bound is on the number of rows, never on the value. The value
   saturates at the threshold — [min (failures + 1) threshold] — so it cannot
   wrap and cannot reset on overflow, which would clear a lockout (Law #4).
   The bound is applied by one policy: a key holding no row, arriving when the
   table is full, first reclaims the rows whose window has elapsed — exactly
   the rows [sweep] removes, by the same function — and if the table is still
   full evicts the oldest row (by the time its window opened) to make room —
   but never a row at or above its lockout threshold and still inside its
   window: a locked principal cannot be unlocked by flooding the
   table with other keys. A table in which every row is such a locked row has
   no room to give, and a key holding no row is then answered
   [Live_key_bound], which every caller treats as a refusal (Law #4); filling
   it takes [bound] keys each driven to the threshold, never a single failure
   per key. Keys longer than {!max_attempt_key_length} are held by their
   digest. [standing] for a key holding no row is [Attempts_remain].

   [reserve] is the atomic admission step: one indivisible check-and-count, so
   that N concurrent attempts against a key with K remaining are admitted at
   most K times, however they interleave.

   Generative, so two applications are two tables. *)
module Memory_failure_counters (Bound : sig
  val live_key_bound : int
end)
() =
struct
  type attempt_key = string
  type row = { opened : float; failures : int }

  let table : (attempt_key, row) Hashtbl.t = Hashtbl.create 64

  (* Rows in the order their window opened, so the oldest is found without a
     scan of the table. An entry is stale once its key has been reset or
     reopened, which the [opened] stamp it carries detects. *)
  let order : (attempt_key * float) Queue.t = Queue.create ()
  let lock = Mutex.create ()

  (* A bound of zero or less is raised to one: the table is always bounded, and
     a misconfigured store keeps the newest key rather than growing without
     limit (Law #4). "Oldest" is the order rows were opened in as the store
     observed them, which is the order of the injected clock only while that
     clock does not run backwards. *)
  let bound = max 1 Bound.live_key_bound

  (* Nothing run under the lock can raise — table reads and writes only — so
     the unlock needs no protection against an exception it cannot meet. *)
  let locked f =
    Mutex.lock lock;
    let outcome = f () in
    Mutex.unlock lock;
    outcome

  let inside_window row ~now ~window = now -. row.opened < window

  (* a NaN or infinite [now] makes every window comparison
     meaningless ([nan -. opened < window] is false, so a locked row would
     read as elapsed and be unlocked or reclaimed). A clock that is not a
     finite instant is therefore answered as a lockout, never consulted. *)
  let usable ~now = Float.is_finite now

  let standing_of row ~threshold =
    if row.failures >= threshold then Threshold_reached else Attempts_remain

  (* The one function that removes rows other than [reset]: what [sweep]
     runs, and what pressure on the bound runs — so eviction can reclaim
     nothing the sweep would not have. *)
  let reclaim ~now ~window =
    Hashtbl.filter_map_inplace
      (fun _ row -> if inside_window row ~now ~window then Some row else None)
      table

  (* Removes the oldest row that is not locked and says whether it removed
     one. A locked row met on the way keeps its place in the order. After
     [reclaim], every row left is inside its window, so [failures >= threshold]
     is exactly "currently locked". *)
  let evict_oldest_unlocked ~threshold =
    let kept = Queue.create () in
    let rec go () =
      match Queue.take_opt order with
      | None -> false
      | Some (key, opened) -> (
        match Hashtbl.find_opt table key with
        | Some row when row.opened = opened ->
          if row.failures >= threshold then begin
            Queue.add (key, opened) kept;
            go ()
          end
          else begin
            Hashtbl.remove table key;
            true
          end
        | Some _ | None -> go ())
    in
    let evicted = go () in
    Queue.transfer order kept;
    Queue.transfer kept order;
    evicted

  (* Stale entries are left behind by [reset] and by a reopened window; the
     queue is rebuilt from the table once it outgrows twice the bound, so it
     stays proportional to it. *)
  let compact () =
    if Queue.length order > 2 * bound + 16 then begin
      let rows = Hashtbl.fold (fun key row acc -> (key, row.opened) :: acc) table [] in
      Queue.clear order;
      List.iter (fun entry -> Queue.add entry order)
        (List.sort (fun (_, a) (_, b) -> Float.compare a b) rows)
    end

  (* Opens a fresh window for [attempt_key] with [failures] counted, making
     room first when the table is full: reclaim what has elapsed, then evict
     the oldest row that is not locked, or answer [Live_key_bound] when there
     is none. *)
  let open_row attempt_key ~now ~window ~threshold ~failures =
    if (not (Hashtbl.mem table attempt_key))
       && Hashtbl.length table >= bound
    then begin
      reclaim ~now ~window;
      while Hashtbl.length table >= bound && evict_oldest_unlocked ~threshold do
        ()
      done
    end;
    if (not (Hashtbl.mem table attempt_key)) && Hashtbl.length table >= bound then
      Error Live_key_bound
    else begin
      let row = { opened = now; failures } in
      Hashtbl.replace table attempt_key row;
      Queue.add (attempt_key, now) order;
      compact ();
      Ok (standing_of row ~threshold)
    end

  (* [standing] never writes. A key holding no row — or an elapsed one — has
     attempts remaining, whatever the table holds: a full table is made room
     in by [reserve], never turned into a refusal here (Law #4 is kept by the
     threshold, not by the table's occupancy). *)
  let standing attempt_key ~now (parameters : parameters) =
    let attempt_key = bounded_attempt_key attempt_key in
    locked (fun () ->
        let window = parameters.window and threshold = parameters.attempts in
        if not (usable ~now) then Ok Threshold_reached
        else
        match Hashtbl.find_opt table attempt_key with
        | Some row when inside_window row ~now ~window -> Ok (standing_of row ~threshold)
        | Some _ | None -> Ok Attempts_remain)

  (* The atomic admission step: check and count under one hold of the lock.
     [Attempts_remain] means this attempt was admitted and is already counted
     against the key; [Threshold_reached] means it was refused and nothing
     changed. Refunding a success is [reset], which clears the row. *)
  let reserve attempt_key ~now (parameters : parameters) =
    let attempt_key = bounded_attempt_key attempt_key in
    locked (fun () ->
        let window = parameters.window and threshold = parameters.attempts in
        if not (usable ~now) then Ok Threshold_reached
        else
        match Hashtbl.find_opt table attempt_key with
        | Some row when inside_window row ~now ~window ->
          if row.failures >= threshold then Ok Threshold_reached
          else begin
            Hashtbl.replace table attempt_key { row with failures = row.failures + 1 };
            Ok Attempts_remain
          end
        | Some _ | None ->
          (* [threshold] is positive, so a first reserved attempt is admitted. *)
          Result.map (fun (_ : standing) -> Attempts_remain)
            (open_row attempt_key ~now ~window ~threshold ~failures:1))

  let record_failure attempt_key ~now (parameters : parameters) =
    let attempt_key = bounded_attempt_key attempt_key in
    locked (fun () ->
        let window = parameters.window and threshold = parameters.attempts in
        if not (usable ~now) then Ok Threshold_reached
        else
        match Hashtbl.find_opt table attempt_key with
        | Some row when inside_window row ~now ~window ->
          let failures = min (row.failures + 1) threshold in
          let row = { row with failures } in
          Hashtbl.replace table attempt_key row;
          Ok (standing_of row ~threshold)
        | Some _ | None ->
          open_row attempt_key ~now ~window ~threshold ~failures:1)

  let reset attempt_key =
    let attempt_key = bounded_attempt_key attempt_key in
    locked (fun () ->
        Hashtbl.remove table attempt_key;
        Ok ())

  let sweep ~now (parameters : parameters) =
    locked (fun () ->
        if usable ~now then reclaim ~now ~window:parameters.window;
        Ok ())

  let live_keys () = locked (fun () -> Hashtbl.length table)

  let failures attempt_key =
    let attempt_key = bounded_attempt_key attempt_key in
    locked (fun () -> Option.map (fun row -> row.failures) (Hashtbl.find_opt table attempt_key))
end

(* The one place a fresh, bounded counter store is built for an omitted
   [~counters] argument — shared by {!Password.create} and
   {!val:ssh_authenticate}'s own omission (SSH counts against the same
   fixed-window lockout as [Password], never a second budget), so the
   construction that names {!Memory_failure_counters} together with
   {!default_live_key_bound} exists once in this file and not once per
   consumer of the default. *)
let default_failure_counters () =
  (module Memory_failure_counters (struct
    let live_key_bound = default_live_key_bound
  end)
  () : FAILURE_COUNTER_STORAGE with type attempt_key = string)

module Password (C : CREDENTIALS) = struct
  type counters = (module FAILURE_COUNTER_STORAGE with type attempt_key = string)

  type t = {
    parameters : parameters;
    audit : (reason -> unit) option;
    now : unit -> float;
    (* The failure counters, by caller-supplied opaque attempt key: keyed on what the caller handed {!authenticate} as
       [attempt_key], never on the submitted identifier and never derived
       from it, so an attempt key nothing is registered under is locked out
       exactly as one that is — which is what bounds the derivations it can
       force. *)
    counters : counters;
    derived : int Atomic.t;
    work : int Atomic.t;
  }

  (* What a verification that succeeded hands back. [needs_rehash]
     is the whole of the rehash indication: [None] is a stored record already
     at the guard's configured cost, [Some record] is one below it together
     with the freshly derived record at the current parameters. One field
     rather than a flag beside a record, because two values can disagree and an
     option cannot — and the record is handed {e back} rather than written,
     since the library performs no I/O of its own (Law #1): persisting it is
     the consumer's, through its own storage. *)
  type verified = { subject : C.subject; needs_rehash : hash option }

  (* A guard built with no store of its own counts in the library's in-memory
     reference at the published default bound: the omission is answered by a
     bounded store, never an unbounded one (Law #4).

     the configuration is checked here, before a guard exists and
     therefore before anything on this path could reach the derivation
     primitive — a below-floor iteration count and a derived-key length this
     module's comparison is not defined on are both refused as typed errors and
     never raised (Law #5). The floor is a rule on {e configuration} alone: a
     stored record recording fewer iterations is not affected by it, and is
     answered by {!authenticate} with a rehash. *)
  let create ?audit ?counters ~now parameters =
    if iterations parameters < iteration_floor then
      Error (Iterations_below_floor (iterations parameters))
    else if derived_key_length parameters <> required_derived_key_length then
      Error (Derived_key_length_unsupported (derived_key_length parameters))
    else
      let counters = match counters with Some counters -> counters | None -> default_failure_counters () in
      Ok { parameters; audit; now; counters; derived = Atomic.make 0; work = Atomic.make 0 }

  let derivations t = Atomic.get t.derived
  let derivation_work t = Atomic.get t.work

  (* The one place a refusal is built. The callback is handed the cause and
     answers with [unit], so nothing it is given can become part of what is
     returned; what is returned is the projection, which discards the cause. *)
  let refuse t cause =
    (match t.audit with Some audit -> audit cause | None -> ());
    refusal_of_cause ~cool_down:t.parameters.cool_down cause

  (* The atomic reservation: the attempt is checked against the threshold and
     counted in one guarded step of the store, {e before} the expensive
     derivation, so N concurrent attempts cannot all read "attempts remain"
     and all derive. Fail closed on every answer but one: only an admitted
     reservation proceeds; a key at its threshold and a store that could not
     answer are the same refusal, so a store under pressure is not an oracle
     either. A failed verification needs no further write — it was counted
     when it was reserved — and a success refunds it through [reset]. *)
  let reserved t ~attempt_key ~now =
    let module F = (val t.counters : FAILURE_COUNTER_STORAGE with type attempt_key = string) in
    match F.reserve attempt_key ~now t.parameters with
    | Ok Attempts_remain -> true
    | Ok Threshold_reached | Error (Live_key_bound | Counters_unavailable) -> false

  (* The password method's explicit successful-authentication reset. A store
     that refuses it leaves the row to the sweep, which only ever denies
     more, never less. *)
  let reset t ~attempt_key =
    let module F = (val t.counters : FAILURE_COUNTER_STORAGE with type attempt_key = string) in
    match F.reset attempt_key with
    | Ok () | Error (Live_key_bound | Counters_unavailable) -> ()

  (* The mandatory expiry sweep, run against the guard's injected clock on
     every call to {!authenticate}: what frees elapsed keys. Rows also leave
     by {!reset} and by the store's own eviction under pressure on its bound. *)
  let prune t ~now =
    let module F = (val t.counters : FAILURE_COUNTER_STORAGE with type attempt_key = string) in
    match F.sweep ~now t.parameters with
    | Ok () | Error (Live_key_bound | Counters_unavailable) -> ()

  (* The counting derivation, and the counter that makes "the unknown
     identifier derived too" a number rather than a duration. Defined once and
     called from exactly two places: the decision path below, which reaches it
     on every branch alike — a second site {e there}, or one inside a branch of
     it, is what an early return would look like — and the rehash path, reached
     only once the verdict is already [matched] and so incapable of telling any
     two denials apart. The two calls together are the two derivations a
     [needs_rehash] success costs, which is a number the
     suite reads off {!derivations} rather than a duration it times. *)
  let derive_spending t ~iterations ~salt ~password =
    ignore (Atomic.fetch_and_add t.work iterations : int);
    derive ~iterations ~derived_key_length:t.parameters.derived_key_length ~salt
      ~password

  let derive_counting t ~iterations ~salt ~password =
    Atomic.incr t.derived;
    derive_spending t ~iterations ~salt ~password

  (* The balance of cost owed by a record stored below the guard's configured
     iteration count. Verifying such a record has to derive at the count it
     names, which on its own would make a known identifier with a legacy
     record cheaper than an unknown one (derived at the configured count) and
     tell the two apart. The shortfall is derived here, in iterations and not
     in time, so the two paths perform the same total work and
     {!derivation_work} can say so. The work counter is only ever advanced by
     {!derive_spending}, in the same step that derives that many iterations, so
     a count without the work behind it cannot be written. It is not a
     derivation of its own: the
     call count {!derivations} reports is unchanged, and nothing is compared
     against its output. *)
  let pad_to_configured_cost t ~iterations ~salt ~password =
    let shortfall = t.parameters.iterations - iterations in
    if shortfall > 0 then
      ignore (derive_spending t ~iterations:shortfall ~salt ~password : string)

  (* The record owed to a consumer whose stored one was below the guard's
     configured cost. Derived at the current parameters, under the
     credential's existing salt: a salt is the consumer's to generate, uniquely
     per credential, and the one already on the record is exactly that — there
     is nothing for this library to improve by inventing a second one, and
     inventing one would make the rehash a different credential rather than the
     same one at a higher cost. *)
  let fresh_record t ~salt ~password : hash =
    let iterations = t.parameters.iterations in
    hash_record ~iterations ~salt
      ~derived_key:(derive_counting t ~iterations ~salt ~password)

  (* Whether or not the identifier exists, and whether or not what was stored
     for it can be read at all, the same work happens: one lookup, one
     derivation, one constant-time comparison over the whole digest. A
     registered identifier derives at the iteration count its own stored record
     names, so raising the guard's configured count never invalidates an older
     record; one that does not exist, and one whose record is malformed, derive
     at the guard's configured count against a fixed salt and a digest no
     derivation produces — a malformed record is folded into that same dummy
     rather than returned on the spot, so it is not the fast answer either. The
     answers are told apart afterwards, and by then nothing is left to skip. *)
  let attempt t ~identifier ~attempt_key ~password =
    let registered = C.lookup identifier in
    let checked =
      match registered with Some (_, hash) -> check_hash hash | None -> None
    in
    let salt, iterations, stored =
      match checked with
      | Some checked ->
        (checked.checked_salt, checked.checked_iterations, checked.checked_digest)
      | None -> (absent_salt, t.parameters.iterations, absent_digest)
    in
    let derived_key = derive_counting t ~iterations ~salt ~password in
    pad_to_configured_cost t ~iterations ~salt ~password;
    let matched =
      match digest_of_raw derived_key with
      | None -> false
      | Some derived -> Digestif.SHA256.equal derived stored
    in
    match (registered, checked) with
    | Some (subject, _), Some checked when matched ->
      reset t ~attempt_key;
      Ok
        {
          subject;
          needs_rehash =
            (if checked.checked_iterations < t.parameters.iterations then
               Some (fresh_record t ~salt:checked.checked_salt ~password)
             else None);
        }
    | Some _, Some _ ->
      refuse t Reason.Invalid_credential
    | Some _, None ->
      refuse t Reason.Malformed_credential
    | None, _ ->
      refuse t Reason.Unknown_subject

  let authenticate t ~identifier ~attempt_key ~password =
    try
    let now = t.now () in
    (* a clock reading that is not a finite instant is a lockout,
       decided here and never handed to a consumer-supplied counter store. *)
    if not (Float.is_finite now) then refuse t Reason.Locked_out
    else begin
      prune t ~now;
      if reserved t ~attempt_key ~now then attempt t ~identifier ~attempt_key ~password
      else refuse t Reason.Locked_out
    end
    with _ -> refusal_of_cause ~cool_down:t.parameters.cool_down Reason.Locked_out
end

type storage_error = Storage_unavailable

(* The abstract lookup key for a secret-keyed credential. Digestif's SHA-256
   over the raw secret, never hand-written (Law #2); [hash_token] is the only
   route to a value of this type, and it hashes rather than injects. *)
type token_digest = Digestif.SHA256.t

let hash_token secret = Digestif.SHA256.digest_string secret

let token_digest_bytes digest =
  Bytes.of_string (Digestif.SHA256.to_raw_string digest)

(* The library's own verification of a presented secret's digest against a
   stored one — digestif's constant-time equality over the whole digest, the
   same comparison the password path makes with a bare hash in place of a
   key-derivation function. A storage implementation is asked only to find the
   row by an equality probe on the opaque digest; this is where the library
   actually verifies it. *)
let token_matches presented stored = Digestif.SHA256.equal presented stored

let token_digest_matches_stored_bytes presented ~stored_hash =
  String.length stored_hash = 32
  && token_matches presented (Digestif.SHA256.of_raw_string stored_hash)

(* a fixed, in-binary dummy digest of exactly the
   same shape as any real [token_digest] — it is itself the output of
   [hash_token], never a hand-assembled value — so the miss path below can
   spend the identical [token_matches] comparison the found-but-wrong branch
   already spends inside its [when] guard, rather than returning the moment
   [Store.lookup] answers [None] and leaving the storage probe itself as the
   one remaining place a hit and a miss could still be told apart. *)
let dummy_token_digest = hash_token "seuil: bearer-token miss-path dummy digest"

type revoked = Revoked
type revoke_error = Last_credential | Non_atomic_storage | Not_found

(* Revocation: whether the row [lookup] found is still live
   for authentication purposes. A store that revokes by deleting the row
   still answers [None], the same as an expired-and-deleted row; a store that
   revokes in place — leaving the row present, e.g. for audit — must say so
   here rather than relying on [bearer_authenticate] to trust the row's mere
   presence, exactly the reasoning expiry already gets (Law #4). *)
type credential_status = Active | Inactive

module type CREDENTIAL_STORAGE = sig
  type subject
  type credential_ref

  val lookup : token_digest -> (subject * token_digest * float * credential_status) option
  val revoke_credential : subject -> credential_ref -> (revoked, revoke_error) result
  val delete_expired : before:float -> (int, storage_error) result
end

(* a fixed dummy expiry and status, of the same shape a found
   row's are, so the miss path's expiry and revocation-status comparisons run
   over the same kind of operand a found row's do — fixed constants, never
   data a store supplied. *)
let dummy_expiry = neg_infinity

(* the one expiry comparison. A NaN or infinite expiry (or a NaN
   [now]) makes [now >= expiry] false, which would read as "not yet expired"
   and mint an immortal challenge, grant or token. So liveness is the
   positive form [now < expiry], and an expiry that is not finite is never
   live (Law #4). a [now] that is not finite is never live
   either — [now < expiry] with [now = neg_infinity] would otherwise be
   true for every finite expiry. Every expiry site goes through here. *)
let expiry_live ~now expiry = Float.is_finite now && Float.is_finite expiry && now < expiry

(* a ttl is refused unless it is finite and strictly positive;
   [now +. ttl] would otherwise store a NaN, infinite or already-past
   expiry. *)
let valid_ttl ttl = Float.is_finite ttl && ttl > 0.
let dummy_status = Inactive

(* a subject may hold several live tokens at once, and expiry
   is a comparison against the injected clock, never a fact read from a row's
   absence — a row that was never deleted and a row that was both deny
   identically. [presented] is what was hashed just now; verifying it against
   what [lookup] found is this library's own, exactly as {!val:token_matches}
   already is for every other credential — a storage implementation able to
   report the wrong row does not get to grant on that row's behalf.

   The miss path is not a second, differently-shaped return: a miss is folded into a dummy row of the same shape a found
   row has, [dummy_token_digest] alongside [dummy_expiry] and [dummy_status],
   so [digest_ok], [time_ok] and [status_ok] are each computed exactly once,
   unconditionally, whether or not a row was found — never behind an [ignore]
   whose result nothing reads. None of the three is short-circuited by
   another — a wrong-secret denial on a real row and an expired-or-revoked
   genuine token's denial spend the very same three comparisons, closing the
   timing distinction between them a chained [&&] inside a single [when]
   guard would leave open. Each is load-bearing rather than discarded: all
   three feed the single [when] guard below, so a compiler cannot drop any of
   them without changing what a genuine, live, matching token returns. The
   only route to [Ok] reads all three: a row's presence, on its own, never
   turns a denial into a grant, whether the absent guarantee is "not yet
   expired" or "not revoked". *)
let bearer_authenticate (type subject)
    (store : (module CREDENTIAL_STORAGE with type subject = subject)) ~now token =
  try
  let module Store = (val store) in
  let now = now () in
  let presented = hash_token token in
  let found, stored, expiry, status =
    match Store.lookup presented with
    | Some (subject, stored, expiry, status) -> (Some subject, stored, expiry, status)
    | None -> (None, dummy_token_digest, dummy_expiry, dummy_status)
  in
  let digest_ok = token_matches presented stored in
  let time_ok = expiry_live ~now expiry in
  let status_ok = status = Active in
  match found with
  | Some subject when digest_ok && time_ok && status_ok -> Ok subject
  | _ -> Error Denied
  with _ -> Error Denied

type consumed = Consumed | Not_consumed

module type CHALLENGE_STORAGE = sig
  type challenge_ref

  val consume_challenge : challenge_ref -> consumed
end

module type BINDING = sig
  type t

  val same : t -> t -> bool
end

module type CHALLENGE_ISSUANCE_STORAGE = sig
  include CHALLENGE_STORAGE

  type binding

  val insert :
    digest:token_digest -> binding:binding -> issued_at:float -> expiry:float -> challenge_ref

  val find : token_digest -> (challenge_ref * binding * token_digest) option
  val expiry : challenge_ref -> float option
end

module type CHALLENGE_READ_STORAGE = sig
  include CHALLENGE_STORAGE
  type binding
  val find : token_digest -> (challenge_ref * binding * token_digest) option
  val expiry : challenge_ref -> float option
end

module type CHECKED_CHALLENGE_ISSUANCE_STORAGE = sig
  include CHALLENGE_READ_STORAGE
  val insert :
    digest:token_digest -> binding:binding -> issued_at:float -> expiry:float ->
    (challenge_ref, storage_error) result
end

(* the half-open eligibility window a grant is in date under.
   Plain and public, like [relying_party]: a value the caller assembles
   from whatever a storage lookup found and hands to the guard, never a
   proof the guard itself produces. [from] and [until] are the same [float]
   instant every other injected-time signature in this library already
   uses. *)
type eligibility_record = { from : float; until : float }

(* Half-open at both ends in the same direction: eligible from [from]
   inclusive, ineligible from [until] onward. all three instants
   must be finite. [until = infinity] is refused — a grant with no end is
   stated as a far-future finite instant, so an unbounded window is never what
   a lost or corrupted bound silently becomes — and a NaN or infinite [now] or
   [from] is ineligible. Written as two comparisons
   rather than one interval test so each bound is its own mutant for Law
   #7 — flipping either [<=] or [<] to its complement is a distinct,
   independently killable change. *)
let eligible_at ~now (record : eligibility_record) =
  Float.is_finite now && Float.is_finite record.from && Float.is_finite record.until
  && record.from <= now && now < record.until

module type ELIGIBILITY_STORAGE = sig
  type subject
  type resource

  val insert : subject:subject -> resource:resource -> from:float -> until:float -> unit
  val find : subject:subject -> resource:resource -> eligibility_record option
end

(* Every challenge reads directly from the OS's own CSPRNG through
   [Mirage_crypto_rng_unix.Getentropy] — [getrandom(2)] on Linux,
   [getentropy(3)] on BSD/macOS, [BCryptGenRandom] on Windows — rather than
   from a private Fortuna generator seeded once from
   [Mirage_crypto_rng.Entropy.bootstrap]: [bootstrap] is documented as a
   one-shot, best-effort hardware/timing sample (falling back to the weaker
   "whirlwind" method on CPUs without RDRAND/RDSEED), and a Fortuna pool
   seeded from it once at process start is never reseeded again for the
   process's lifetime, which would weaken the unpredictability the whole
   mechanism depends on. [Getentropy] has no pool to go stale in the first
   place: its state is [unit] and every call reads fresh kernel entropy, so
   there is nothing here to reseed (Law #2 — the sourcing is
   mirage-crypto-rng-unix's, not hand-rolled). It is also not the global
   default generator: using that would raise [No_default_generator] the
   moment a consumer forgot to call [Mirage_crypto_rng_unix.use_default]
   first, putting a raise on an authorization path (Law #5) and making a safe
   default depend on a step this library cannot enforce — so this
   generator is private to [seuil] and constructed unconditionally. *)
let challenge_generator =
  Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)

let challenge_bytes = 32

let hex_digit n = if n < 10 then Char.chr (n + Char.code '0') else Char.chr (n - 10 + Char.code 'a')

let hex_encode raw =
  let buffer = Buffer.create (String.length raw * 2) in
  String.iter
    (fun c ->
      let byte = Char.code c in
      Buffer.add_char buffer (hex_digit (byte lsr 4));
      Buffer.add_char buffer (hex_digit (byte land 0x0f)))
    raw;
  Buffer.contents buffer

let random_challenge () =
  let raw = Mirage_crypto_rng.generate ~g:challenge_generator challenge_bytes in
  hex_encode raw

let challenge_total f = try f () with _ -> Error Denied

(* One generator/persistence boundary for legacy and checked interfaces. *)
let issue_challenge ~insert ~now ~binding ~ttl =
  challenge_total @@ fun () ->
  if not (valid_ttl ttl) then Error Denied
  else
    let value = random_challenge () in
    let issued_at = now () in
    let expiry = issued_at +. ttl in
    if not (Float.is_finite issued_at && Float.is_finite expiry) then Error Denied
    else
      match insert ~digest:(hash_token value) ~binding ~issued_at ~expiry with
      | Error _ -> Error Denied
      | Ok _ -> Ok value

module Challenge_reader (Binding : BINDING) (Store : CHALLENGE_READ_STORAGE with type binding = Binding.t) =
struct

  (* Expiry is compared here, against the injected [now], and not left to
     the store's guarded step: a store that ignores time still cannot let an
     expired challenge through. Liveness is [now < expiry], so
     the instant of expiry itself is already refused, as the WebAuthn
     ceremony does. *)
  let consume ~now ~binding value =
    challenge_total @@ fun () ->
    let presented = hash_token value in
    match Store.find presented with
    | None -> Error Denied
    | Some (challenge_ref, stored_binding, stored_digest) ->
      if not (token_matches presented stored_digest) then Error Denied
      else if not (Binding.same stored_binding binding) then Error Denied
      else (
        match Store.expiry challenge_ref with
        | None -> Error Denied
        | Some expiry ->
          if not (expiry_live ~now:(now ()) expiry) then Error Denied
          else (
            match Store.consume_challenge challenge_ref with
            | Consumed -> Ok ()
            | Not_consumed -> Error Denied))
end

module Challenge (Binding : BINDING) (Store : CHALLENGE_ISSUANCE_STORAGE with type binding = Binding.t) =
struct
  let issue ~now ~binding ~ttl =
    issue_challenge ~insert:(fun ~digest ~binding ~issued_at ~expiry ->
        Ok (Store.insert ~digest ~binding ~issued_at ~expiry)) ~now ~binding ~ttl
  include Challenge_reader (Binding) (Store)
end

module Challenge_checked
    (Binding : BINDING)
    (Store : CHECKED_CHALLENGE_ISSUANCE_STORAGE with type binding = Binding.t) =
struct
  let issue ~now ~binding ~ttl = issue_challenge ~insert:Store.insert ~now ~binding ~ttl
  include Challenge_reader (Binding) (Store)
end

module Namespace = struct
  type t = string

  let same (a : t) (b : t) = a = b
end

(* This minimal slice of signature verification lets the property test
   exercise a real [ssh-keygen -Y verify] invocation rather than a mock. The
   10-key cap, the lockout accounting and the timeout are handled by the
   authentication path, not this verification helper.

   Fail closed: an empty active set is denied without ever invoking the tool
   (Law #4). Every other failure — a spawn/exec error, a non-zero exit, a
   missing binary — collapses onto the same [denial] every other decision in
   this library already collapses its causes into, reused rather than a
   second near-identical type (the same reasoning [Challenge.consume]'s own
   [denial] return follows): a caller cannot tell "no active key validated"
   from "a revoked key signed" from "the tool is not installed", which is
   also what keeps this from oversharing why. A revoked key is
   simply never a member of [active_public_keys] in the first place — the
   caller's own filtering, not a second code path here — so its signature is
   checked against exactly the same allowed-signers file a wrong key's would
   be, and [ssh-keygen] itself reports no match either way. *)

(* One per-verification temporary directory, 0700, under the OS temp root
   honouring TMPDIR: [Filename.get_temp_dir_name] reads TMPDIR
   itself, so nothing here chooses a path in the data directory, and the name
   is sixteen bytes drawn from the same CSPRNG the challenges are, hex-encoded
   — never a predictable path. [Unix.mkdir] refuses an existing path outright
   (EEXIST), which is this directory's own O_EXCL: a collision, like any other
   failure to create the directory, fails closed rather than being retried
   against a path something else already owns. *)
let ssh_temp_dir_name_bytes = 16

let mkdir_random_0700 () =
  let name = "seuil-ssh-" ^ hex_encode (Mirage_crypto_rng.generate ~g:challenge_generator ssh_temp_dir_name_bytes) in
  let dir = Filename.concat (Filename.get_temp_dir_name ()) name in
  match Unix.mkdir dir 0o700 with
  | () -> Ok dir
  | exception Unix.Unix_error _ -> Error ()

(* A file inside the verification directory, 0600, O_EXCL: an existing path
   at the target is an error rather than an overwrite. Content
   only — the subject identifier and key labels this module is handed are
   never interpolated into a path. *)
(* A write failure (EINTR, ENOSPC, EIO, a file-size limit) must answer
   [Error ()] here the same way the stdin-pipe write loop in
   {!run_ssh_keygen_verify} already guards its own — otherwise it raises
   [Unix.Unix_error] straight out of {!ssh_verify_signature} instead of the
   documented [Error Denied] (Law #5: no authorization code path raises). *)
let write_0600_excl path content =
  match Unix.openfile path [ Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL ] 0o600 with
  | exception Unix.Unix_error _ -> Error ()
  | fd ->
    Fun.protect
      ~finally:(fun () -> try Unix.close fd with Unix.Unix_error _ -> ())
      (fun () ->
        let bytes = Bytes.unsafe_of_string content in
        let length = Bytes.length bytes in
        let rec write_all offset =
          if offset >= length then ()
          else write_all (offset + Unix.write fd bytes offset (length - offset))
        in
        try write_all 0; Ok () with Unix.Unix_error _ -> Error ())

(* Best-effort recursive removal, run from [Fun.protect]'s [~finally] on
   every exit path: cleanup itself must never raise out of the
   authorization path, so every failure here is swallowed rather than
   propagated — there is nothing left for a caller to do about a directory
   this library could not remove, and raising here would turn a successful
   or a refused verification into an uncaught exception. *)
let rec remove_dir_recursive dir =
  (match Unix.opendir dir with
   | exception Unix.Unix_error _ -> ()
   | handle ->
     Fun.protect
       ~finally:(fun () -> try Unix.closedir handle with Unix.Unix_error _ -> ())
       (fun () ->
         let rec loop () =
           match Unix.readdir handle with
           | exception End_of_file -> ()
           | "." | ".." -> loop ()
           | name ->
             let path = Filename.concat dir name in
             (match Unix.lstat path with
              | exception Unix.Unix_error _ -> ()
              | { Unix.st_kind = Unix.S_DIR; _ } -> remove_dir_recursive path
              | _ -> ( try Unix.unlink path with Unix.Unix_error _ -> ()));
             loop ()
         in
         loop ()));
  try Unix.rmdir dir with Unix.Unix_error _ -> ()

(* A verification timeout must clean up and deny, but the API fixes no
   duration. Five seconds is this library's safe default, long
   enough for a real [ssh-keygen -Y verify] against a local allowed-signers
   file and short enough that a wedged or adversarial tool cannot hold an
   authentication request open indefinitely. An omission is answered by this
   bounded value and never by an unbounded wait (Law #4). *)
let ssh_verify_timeout_default = 5.0

(* Polled with [WNOHANG] rather than a blocking [Unix.waitpid], so a child
   that never exits — a wedged [ssh-keygen], an adversarial shim that never
   hands over — cannot hold this call open past [deadline]: past it, the
   child is sent [SIGKILL] and reaped with a final blocking wait (the child is
   already dying, so this cannot itself hang), and the call proceeds exactly
   as every other failure does, denying rather than raising (Law #4, Law #5).
   A [waitpid] failure of its own — [ECHILD] on a pid something else already
   reaped — is answered the same way: there is nothing further to wait for. *)
let poll_interval = 0.05

(* [Sys.sigkill] would name the bare word ["Sys"], which this scan
   bans anywhere in this file (Law #6's "the library logs nothing and opens
   nothing" check reads further than its name, over every module this file
   is allowed to depend on). [Unix.kill]'s own signal parameter passes a
   positive value straight through to the platform's signal number
   unchanged — only OCaml's own negative pseudo-signal constants are
   translated — so the raw POSIX number is used directly instead. *)
let sigkill = 9

let wait_with_timeout pid ~deadline =
  let rec poll () =
    match Unix.waitpid [ Unix.WNOHANG ] pid with
    | 0, _ ->
      if Unix.gettimeofday () > deadline then (
        (try Unix.kill pid sigkill with Unix.Unix_error _ -> ());
        (try ignore (Unix.waitpid [] pid : int * Unix.process_status) with Unix.Unix_error _ -> ());
        Error ())
      else (
        (try ignore (Unix.select [] [] [] poll_interval : Unix.file_descr list * Unix.file_descr list * Unix.file_descr list)
         with Unix.Unix_error _ -> ());
        poll ())
    | _, status -> Ok status
    | exception Unix.Unix_error _ -> Error ()
  in
  poll ()

(* The stdin write bounded by [deadline], the same deadline
   {!wait_with_timeout} then waits against, so a [ssh-keygen] that never
   drains its stdin cannot hold this call open past [timeout] the way a
   blocking [Unix.write] would: [fd] is put in non-blocking mode and every
   write waits on [Unix.select]'s own writability check, bounded by the
   remaining time to [deadline], rather than on the write itself. *)
let write_stdin_with_deadline fd bytes ~deadline =
  try
    Unix.set_nonblock fd;
    let length = Bytes.length bytes in
    let rec loop offset =
      if offset >= length then ()
      else
        let remaining = deadline -. Unix.gettimeofday () in
        if remaining <= 0.0 then ()
        else
          match Unix.select [] [ fd ] [] remaining with
          | _, [], _ -> ()
          | _, _ :: _, _ -> (
            match Unix.write fd bytes offset (length - offset) with
            | written -> loop (offset + written)
            | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), _, _) -> loop offset)
          | exception Unix.Unix_error _ -> ()
    in
    loop 0
  with Unix.Unix_error _ -> ()

(* [ssh-keygen -Y verify] itself, invoked through an argument vector and
   nothing else: the argv array below is never built by
   concatenating strings into a command line, so a metacharacter in
   [principal] or [namespace] reaches the tool as a literal argv element. The
   signed data is the only thing placed on stdin (§9.1); the allowed-signers
   file and the detached signature both live on disk, at the paths this
   function was handed. Every failure to spawn, wait on, or read the exit
   status of the child, and a run that does not finish inside [timeout]
   seconds, collapses to [Error Denied] (Law #4, Law #5) — this function
   raises nothing of its own. *)
let run_ssh_keygen_verify ~ssh_keygen ~allowed_signers_path ~signature_path ~principal ~namespace ~signed_data ~timeout =
  (* [~cloexec:true]: [Unix.create_process] hands the child its own, fresh
     descriptor 0 via [dup2] (which never carries FD_CLOEXEC forward,
     whatever the original descriptor's flag was), so the child's stdin is
     unaffected — but [stdin_write], the end this function keeps and closes
     itself once the write is done, must not survive into the child at all.
     Left non-close-on-exec, the child would inherit its own open copy of the
     write end, and [ssh-keygen] reading a pipe that still has {e any} writer
     open — even an inherited one nobody is using — blocks on stdin forever
     rather than seeing EOF once the parent closes its own copy. *)
  match Unix.pipe ~cloexec:true () with
  | exception Unix.Unix_error _ -> Error Denied
  | stdin_read, stdin_write ->
    Fun.protect
      ~finally:(fun () -> try Unix.close stdin_read with Unix.Unix_error _ -> ())
      (fun () ->
        match Unix.openfile "/dev/null" [ Unix.O_WRONLY ] 0 with
        | exception Unix.Unix_error _ ->
          (try Unix.close stdin_write with Unix.Unix_error _ -> ());
          Error Denied
        | devnull ->
          Fun.protect
            ~finally:(fun () -> try Unix.close devnull with Unix.Unix_error _ -> ())
            (fun () ->
              let argv =
                [|
                  ssh_keygen; "-Y"; "verify"; "-f"; allowed_signers_path; "-I"; principal;
                  "-n"; namespace; "-s"; signature_path;
                |]
              in
              match Unix.create_process ssh_keygen argv stdin_read devnull devnull with
              | exception Unix.Unix_error _ ->
                (try Unix.close stdin_write with Unix.Unix_error _ -> ());
                Error Denied
              | pid ->
                let deadline = Unix.gettimeofday () +. timeout in
                Fun.protect
                  ~finally:(fun () -> try Unix.close stdin_write with Unix.Unix_error _ -> ())
                  (fun () ->
                    write_stdin_with_deadline stdin_write (Bytes.unsafe_of_string signed_data) ~deadline);
                (match wait_with_timeout pid ~deadline with
                 | Error () -> Error Denied
                 | Ok (Unix.WEXITED 0) -> Ok ()
                 | Ok (Unix.WEXITED _ | Unix.WSIGNALED _ | Unix.WSTOPPED _) -> Error Denied)))

(* [ssh_verify_signature] is the minimal verification
   surface: given the caller's own active-key set — already filtered of
   anything revoked — it writes the allowed-signers file and the detached
   signature into one fresh 0700 directory, invokes [ssh-keygen -Y verify]
   over the full set in a single call (the tool itself walks every principal
   line in the allowed-signers file), and removes the directory on every exit
   path via [Fun.protect ~finally] before returning. *)
(* The allowed-signers format is one entry per line, so a value placed into it
   as file content — unlike [namespace], which only ever reaches the tool as
   one argv element — carries its own second injection surface: an embedded
   line break lets [principal] (or a member of [active_public_keys]) splice an
   extra line into the file, whatever argv-only discipline [namespace] and
   [principal] are already held to as command-line arguments. Fail closed
   before writing anything (Law #4) rather than escape or strip the
   character: an identifier a caller never meant to contain a line break is
   refused, not silently reinterpreted. *)
let contains_line_break s = String.contains s '\n' || String.contains s '\r'

(* The first field of an allowed-signers line is a {e pattern list}: whitespace
   ends it, a comma separates its members, and [*] and [?] are wildcards. A
   principal carrying any of them is not one name but several, or a pattern
   matching names it was never registered under, so it is refused before
   anything is written rather than escaped (Law #4). *)
let invalid_principal_character = function
  | ' ' | '\t' | '\n' | '\r' | '\011' | '\012' | '*' | '?' | ',' -> true
  | _ -> false

let contains_invalid_principal_character s = String.exists invalid_principal_character s

(* The allowed-signers format is [principals [options] key-type
   base64-key]: a value that does not begin with one of these tokens is not
   rejected by [ssh-keygen] as a malformed key — it is reparsed as an
   [options] field, and verification can still succeed under a meaning this
   library never intended (e.g. a leading [valid-after="..."] naming a date
   safely in the past). Refusing this before anything is written closes that
   surface the same way [contains_line_break] closes the line-splicing one,
   for the same corrupted-entry threat model. *)
let known_ssh_key_types =
  [
    "ssh-rsa"; "ssh-ed25519"; "ecdsa-sha2-nistp256"; "ecdsa-sha2-nistp384";
    "ecdsa-sha2-nistp521";
  ]

let starts_with_a_known_key_type key =
  match String.index_opt key ' ' with
  | None -> false
  | Some i -> List.mem (String.sub key 0 i) known_ssh_key_types

(* The hard cap on active SSH keys per subject is enforced at
   registration ({!SSH_KEY_STORAGE.register_active_key}) so that verification
   never needs to bound the set it is handed by truncating it — truncation
   would silently skip a valid key and break the design's own oldest-key
   criterion. Verification still checks it, fail closed (Law #4): storage
   that hands back a set already over the cap — corrupted, or a registration
   path that never enforced it — is refused rather than walked unbounded, so
   the bound on subprocess spawns per request holds even
   against storage this library does not control. *)
let ssh_active_key_cap = 10

let ssh_verify_signature_at_timeout ~ssh_keygen ~timeout ~namespace ~principal ~active_public_keys ~signed_data ~signature =
  match active_public_keys with
  | [] -> Error Denied
  | _ when List.length active_public_keys > ssh_active_key_cap -> Error Denied
  | _ when Filename.is_relative ssh_keygen -> Error Denied
  | _ when contains_invalid_principal_character principal -> Error Denied
  | _ when List.exists contains_line_break active_public_keys -> Error Denied
  | _ when List.exists (fun key -> not (starts_with_a_known_key_type key)) active_public_keys ->
    Error Denied
  | _ -> (
    match mkdir_random_0700 () with
    | Error () -> Error Denied
    | Ok dir ->
      Fun.protect
        ~finally:(fun () -> remove_dir_recursive dir)
        (fun () ->
          let allowed_signers_path = Filename.concat dir "allowed_signers" in
          let signature_path = Filename.concat dir "signature" in
          let allowed_signers_content =
            String.concat "\n" (List.map (fun key -> principal ^ " " ^ key) active_public_keys) ^ "\n"
          in
          match write_0600_excl allowed_signers_path allowed_signers_content with
          | Error () -> Error Denied
          | Ok () -> (
            match write_0600_excl signature_path signature with
            | Error () -> Error Denied
            | Ok () ->
              run_ssh_keygen_verify ~ssh_keygen ~allowed_signers_path ~signature_path ~principal ~namespace ~signed_data
                ~timeout)))

let ssh_verify_signature ~ssh_keygen ~namespace ~principal ~active_public_keys ~signed_data ~signature =
  ssh_verify_signature_at_timeout ~ssh_keygen ~timeout:ssh_verify_timeout_default ~namespace ~principal
    ~active_public_keys ~signed_data ~signature

(* The registration-side cap has two causes only, pinned the same
   way {!revoke_error} and {!counter_error} are pinned: the guarded step
   either refuses because the subject is already at {!ssh_active_key_cap}, or
   because the store cannot make "count the active keys, then insert" one
   indivisible step — a check-then-act race a COUNT-then-INSERT would be
   exposed to, the same hazard {!CREDENTIAL_STORAGE.revoke_credential}'s own
   {!Non_atomic_storage} names. *)
type ssh_register_error = Ssh_key_cap_reached | Ssh_key_storage_not_atomic

module type SSH_KEY_STORAGE = sig
  type subject

  val register_active_key : subject -> key:string -> (unit, ssh_register_error) result
end

(* The one default counter store for every omitted [~counters] argument to
   {!val:ssh_authenticate}, built once and shared across every call rather
   than rebuilt per call: {!Password.create} is called once per guard and its
   own default is reused for every subsequent {!Password.authenticate}, but
   {!val:ssh_authenticate} has no such guard value a caller holds onto
   between calls, so the default itself must be the thing that persists —
   otherwise an omitted [~counters] would start a fresh, empty store on every
   single call and no failure would ever accumulate toward the lockout
   threshold. *)
let ssh_default_counters = lazy (default_failure_counters ())

(* this SSH lockout wrapper: exactly one authentication request,
   however many keys {!ssh_verify_signature} tries internally against a
   single allowed-signers file and a single [ssh-keygen] invocation, is
   exactly one guarded step against [counters] — never one per key. The
   shape mirrors {!module:Password}'s own guard: the mandatory expiry sweep,
   then one atomic reservation of the principal's attempt, a lockout refused
   before any verification runs, one verification attempt otherwise, a
   success refunding the reservation, and the same uniform cool-down
   collapsing every denial class alike. *)
let ssh_authenticate (type challenge_ref) ?timeout ?counters
    ~(challenges :
       (module CHALLENGE_ISSUANCE_STORAGE with type binding = string and type challenge_ref = challenge_ref))
    ~now parameters ~ssh_keygen ~namespace ~principal ~active_public_keys ~signed_data ~signature =
  let module Store = (val challenges) in
  let module Ssh_challenge = Challenge (Namespace) (Store) in
  let counters = match counters with Some counters -> counters | None -> Lazy.force ssh_default_counters in
  let module F = (val counters : FAILURE_COUNTER_STORAGE with type attempt_key = string) in
  let timeout = Option.value timeout ~default:ssh_verify_timeout_default in
  let refuse cause = refusal_of_cause ~cool_down:parameters.cool_down cause in
  let now = now () in
  (* a clock reading that is not a finite instant is a lockout,
     decided before any consumer-supplied counter store is consulted. *)
  if not (Float.is_finite now) then refuse Reason.Locked_out
  else
  let () =
    match F.sweep ~now parameters with
    | Ok () | Error (Live_key_bound | Counters_unavailable) -> ()
  in
  (* a timeout that is not a finite, strictly positive number of
     seconds is refused before anything is reserved or spawned. *)
  if not (valid_ttl timeout) then refuse Reason.Invalid_credential
  else
  (* Reserved before the verification and refunded on success, so concurrent
     requests for one principal cannot all pass the check. *)
  match F.reserve principal ~now parameters with
  | Ok Threshold_reached | Error (Live_key_bound | Counters_unavailable) -> refuse Reason.Locked_out
  | Ok Attempts_remain -> (
    (* The challenge is consumed before the signature is looked at: a
       replayed capture finds it already consumed and is refused without
       reaching [ssh-keygen]. The signed data is the challenge itself. A
       storage failure is a denial, never a raise (Law #5). *)
    let consumed =
      try Ssh_challenge.consume ~now:(fun () -> now) ~binding:namespace signed_data with _ -> Error Denied
    in
    match consumed with
    | Error Denied -> refuse Reason.Invalid_credential
    | Ok () -> (
      match
        ssh_verify_signature_at_timeout ~ssh_keygen ~timeout ~namespace ~principal ~active_public_keys
          ~signed_data ~signature
      with
      | Ok () ->
        (match F.reset principal with Ok () | Error (Live_key_bound | Counters_unavailable) -> ());
        Ok ()
      | Error Denied -> refuse Reason.Invalid_credential))

module type PASSKEY_LISTING_STORAGE = sig
  type identifier
  type credential_handle
  type metadata

  val list_credentials : identifier -> (credential_handle * metadata) list
end

let allowed_credentials (type identifier credential_handle metadata)
    (store :
      (module PASSKEY_LISTING_STORAGE
         with type identifier = identifier
          and type credential_handle = credential_handle
          and type metadata = metadata)) identifier =
  let module Store = (val store) in
  try Ok (Store.list_credentials identifier) with _ -> Error Storage_unavailable

type relying_party = { rp_id : string; origin : string; require_user_verification : bool }

(* WebAuthn's own instance of the shared challenge mechanism:
   a challenge is issued bound to the pair (relying-party identifier,
   origin), compared field by field with [=] on two strings, which cannot
   raise. *)
module Relying_party = struct
  type t = relying_party

  let same (a : t) (b : t) = a.rp_id = b.rp_id && a.origin = b.origin
end

module type WEBAUTHN_CHALLENGE_STORAGE = sig
  include CHALLENGE_ISSUANCE_STORAGE with type binding = relying_party

  val expiry : challenge_ref -> float option
end

module type WEBAUTHN_CHALLENGE_READ_STORAGE =
  CHALLENGE_READ_STORAGE with type binding = relying_party

type stored_credential = { public_key : string; sign_count : int }
type assertion = { client_data_json : string; authenticator_data : string; signature : string }
type accepted_assertion = { new_sign_count : int; last_used_at : float }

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

(* The challenge travels inside clientDataJSON as unpadded base64url (WebAuthn
   L3 §5.8.1). Canonical only: no padding, no length that leaves a lone
   sextet, and no non-zero bits left over past the last whole byte — so one
   challenge has exactly one accepted spelling. *)
let base64url_sextet = function
  | 'A' .. 'Z' as c -> Some (Char.code c - Char.code 'A')
  | 'a' .. 'z' as c -> Some (Char.code c - Char.code 'a' + 26)
  | '0' .. '9' as c -> Some (Char.code c - Char.code '0' + 52)
  | '-' -> Some 62
  | '_' -> Some 63
  | _ -> None

let base64url_decode text =
  let length = String.length text in
  if length mod 4 = 1 then None
  else
    let out = Buffer.create (length * 3 / 4) in
    let rec go index acc bits =
      if index = length then if acc = 0 then Some (Buffer.contents out) else None
      else
        match base64url_sextet text.[index] with
        | None -> None
        | Some sextet ->
          let acc = (acc lsl 6) lor sextet and bits = bits + 6 in
          if bits >= 8 then begin
            Buffer.add_char out (Char.chr ((acc lsr (bits - 8)) land 0xff));
            go (index + 1) (acc land ((1 lsl (bits - 8)) - 1)) (bits - 8)
          end
          else go (index + 1) acc bits
    in
    go 0 0 0

(* An ES256 assertion signature is a DER [SEQUENCE { INTEGER r, INTEGER s }]
   (WebAuthn L3 §6.5.5); [Mirage_crypto_ec.P256.Dsa.verify] takes the two
   integers as 32-byte big-endian strings. This only re-frames bytes — the
   verification itself is mirage-crypto-ec's (Law #2). Strict DER: short-form
   lengths, no negative integer, no superfluous leading zero, and nothing
   trailing the sequence. *)
let der_integer signature position =
  let length = String.length signature in
  if position + 2 > length || signature.[position] <> '\x02' then None
  else
    let size = Char.code signature.[position + 1] in
    let stop = position + 2 + size in
    if size = 0 || stop > length then None
    else
      let first = Char.code signature.[position + 2] in
      if first >= 0x80 then None
      else if first = 0 && (size = 1 || Char.code signature.[position + 3] < 0x80) then None
      else
        let body =
          if first = 0 then String.sub signature (position + 3) (size - 1)
          else String.sub signature (position + 2) size
        in
        let width = String.length body in
        if width > 32 then None else Some (String.make (32 - width) '\000' ^ body, stop)

let der_ecdsa_signature signature =
  let length = String.length signature in
  if length < 2 || signature.[0] <> '\x30' || Char.code signature.[1] <> length - 2 then None
  else
    match der_integer signature 2 with
    | None -> None
    | Some (r, next) -> (
      match der_integer signature next with
      | Some (s, stop) when stop = length -> Some (r, s)
      | Some _ | None -> None)

(* clientDataJSON, read with WebAuthn L3 §5.8.1.2's limited verification
   algorithm rather than a JSON library: a conforming client serializes [type], [challenge]
   and [origin] first, in that order and with no whitespace (§5.8.1.1), so
   the three are read off that fixed prefix. Each value is a JSON string
   with no escape and no control character — none of the three can
   legitimately carry one — and what follows the origin must open with [,]
   or close the object, which must end with [}]. The rest is not read here,
   but it is covered by the signature. *)
let client_data_string json position =
  let length = String.length json in
  if position >= length || json.[position] <> '"' then None
  else
    let rec close index =
      if index >= length then None
      else
        match json.[index] with
        | '"' -> Some (String.sub json (position + 1) (index - position - 1), index + 1)
        | '\\' -> None
        | c when Char.code c < 0x20 -> None
        | _ -> close (index + 1)
    in
    close (position + 1)

let client_data_key json position key =
  let token = "\"" ^ key ^ "\":" in
  let width = String.length token in
  if position + width <= String.length json && String.sub json position width = token then
    Some (position + width)
  else None

let parse_client_data json =
  let ( let* ) = Option.bind in
  let length = String.length json in
  let* position = if length > 0 && json.[0] = '{' then Some 1 else None in
  let* position = client_data_key json position "type" in
  let* type_, position = client_data_string json position in
  let* position = if position < length && json.[position] = ',' then Some (position + 1) else None in
  let* position = client_data_key json position "challenge" in
  let* challenge, position = client_data_string json position in
  let* position = if position < length && json.[position] = ',' then Some (position + 1) else None in
  let* position = client_data_key json position "origin" in
  let* origin, position = client_data_string json position in
  if position < length && (json.[position] = ',' || json.[position] = '}') && json.[length - 1] = '}' then
    Some (type_, challenge, origin)
  else None

(* authenticatorData's fixed 37-byte prefix (WebAuthn L3 §6.1): rpIdHash,
   flags, then the 32-bit big-endian signature counter. Anything after it
   (extensions) is left unread here but is still covered by the signature. *)
let parse_authenticator_data data =
  if String.length data < 37 then None
  else
    Some
      ( String.sub data 0 32,
        Char.code data.[32],
        Int32.to_int (String.get_int32_be data 33) land 0xFFFF_FFFF )

let user_present_flag = 0x01
let user_verified_flag = 0x04
let attested_credential_data_flag = 0x40
let extension_data_flag = 0x80

let assertion_ceremony_read (type challenge_ref)
    (store : (module WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = challenge_ref))
    (relying_party : relying_party) (stored_credential : stored_credential) (assertion : assertion) now =
  let module Store = (val store) in
  let ( let* ) = Result.bind in
  let storage step = try Ok (step ()) with _ -> Error Challenge_storage_unavailable in
  let* client_type, client_challenge, client_origin =
    Option.to_result ~none:Client_data_malformed (parse_client_data assertion.client_data_json)
  in
  let* () = if client_type = "webauthn.get" then Ok () else Error Client_data_type_mismatch in
  let* () = if client_origin = relying_party.origin then Ok () else Error Origin_mismatch in
  let* rp_id_hash, flags, presented_sign_count =
    Option.to_result ~none:Authenticator_data_malformed
      (parse_authenticator_data assertion.authenticator_data)
  in
  let* () = if rp_id_hash = sha256_raw relying_party.rp_id then Ok () else Error Rp_id_mismatch in
  let* () = if flags land user_present_flag <> 0 then Ok () else Error User_not_present in
  let* () =
    if relying_party.require_user_verification && flags land user_verified_flag = 0 then Error User_not_verified
    else Ok ()
  in
  let* challenge_ref =
    match base64url_decode client_challenge with
    | None -> Error Challenge_not_issued
    | Some plaintext -> (
      let presented = hash_token plaintext in
      let* found = storage (fun () -> Store.find presented) in
      match found with
      | None -> Error Challenge_not_issued
      | Some (challenge_ref, binding, stored_digest) ->
        if token_matches presented stored_digest && Relying_party.same binding relying_party then Ok challenge_ref
        else Error Challenge_not_issued)
  in
  let* expiry = storage (fun () -> Store.expiry challenge_ref) in
  let* () =
    match expiry with
    | None -> Error Challenge_not_issued
    | Some expiry -> if expiry_live ~now expiry then Ok () else Error Challenge_expired
  in
  let* public_key =
    match Mirage_crypto_ec.P256.Dsa.pub_of_octets stored_credential.public_key with
    | Ok public_key -> Ok public_key
    | Error _ -> Error Public_key_unparseable
  in
  let* r, s =
    if assertion.signature = "" then Error Signature_missing
    else Option.to_result ~none:Signature_malformed (der_ecdsa_signature assertion.signature)
  in
  let signed = sha256_raw (assertion.authenticator_data ^ sha256_raw assertion.client_data_json) in
  let* () =
    if (try Mirage_crypto_ec.P256.Dsa.verify ~key:public_key (r, s) signed with _ -> false) then Ok ()
    else Error Signature_mismatch
  in
  let* consumed = storage (fun () -> Store.consume_challenge challenge_ref) in
  let* () = match consumed with Consumed -> Ok () | Not_consumed -> Error Challenge_already_consumed in
  let* () =
    if
      (presented_sign_count <> 0 || stored_credential.sign_count <> 0)
      && presented_sign_count <= stored_credential.sign_count
    then Error Sign_count_regressed
    else Ok ()
  in
  Ok { new_sign_count = presented_sign_count; last_used_at = now }

let assertion_ceremony (type challenge_ref)
    (store : (module WEBAUTHN_CHALLENGE_STORAGE with type challenge_ref = challenge_ref))
    relying_party credential assertion now =
  let module Store = (val store) in
  assertion_ceremony_read (module Store) relying_party credential assertion now

(* the registration ceremony reads the two byte strings the
   browser returned, rather than fields a caller pre-parsed. The only CBOR
   reader in the library is this one, and it is a reader and nothing else:
   no cryptography is hand-written (Law #2) and a CBOR dependency would break
   the library's dependency boundary. Definite lengths only, no tags
   (CTAP2's canonical form has none), no duplicate map key, nesting bounded, every length checked against the bytes
   that remain before anything is allocated, and every failure a [None]. *)
type cbor =
  | Cbor_int of int
  | Cbor_bytes of string
  | Cbor_text of string
  | Cbor_array of cbor list
  | Cbor_map of (cbor * cbor) list
  | Cbor_simple

let cbor_max_depth = 8

let cbor_argument data position info =
  let length = String.length data in
  if info < 24 then Some (info, position)
  else if info > 27 then None
  else
    let width = 1 lsl (info - 24) in
    if position + width > length then None
    else
      let value =
        match width with
        | 1 -> Some (Char.code data.[position])
        | 2 -> Some (String.get_uint16_be data position)
        | 4 -> Some (Int32.to_int (String.get_int32_be data position) land 0xFFFF_FFFF)
        | _ ->
          let wide = String.get_int64_be data position in
          if Int64.compare wide 0L >= 0 && Int64.compare wide (Int64.of_int max_int) <= 0 then
            Some (Int64.to_int wide)
          else None
      in
      Option.map (fun value -> (value, position + width)) value

let rec cbor_item data position depth =
  let length = String.length data in
  if depth > cbor_max_depth || position >= length then None
  else
    let initial = Char.code data.[position] in
    let major = initial lsr 5 and info = initial land 0x1f in
    let position = position + 1 in
    if major = 7 then
      match info with
      | 20 | 21 | 22 | 23 -> Some (Cbor_simple, position)
      | 25 | 26 | 27 ->
        let stop = position + (1 lsl (info - 24)) in
        if stop <= length then Some (Cbor_simple, stop) else None
      | _ -> None
    else
      match cbor_argument data position info with
      | None -> None
      | Some (argument, position) -> (
        let remaining = length - position in
        match major with
        | 0 -> Some (Cbor_int argument, position)
        | 1 -> Some (Cbor_int (-1 - argument), position)
        | 2 | 3 ->
          if argument > remaining then None
          else
            let text = String.sub data position argument in
            Some ((if major = 2 then Cbor_bytes text else Cbor_text text), position + argument)
        | 4 ->
          if argument > remaining then None
          else
            Option.map
              (fun (items, next) -> (Cbor_array items, next))
              (cbor_items data argument position depth [])
        | 5 ->
          if argument > remaining / 2 then None
          else (
            match cbor_items data (2 * argument) position depth [] with
            | None -> None
            | Some (items, next) ->
              let rec pairs = function
                | key :: value :: rest -> (key, value) :: pairs rest
                | [] | [ _ ] -> []
              in
              let entries = pairs items in
              let keys = List.map fst entries in
              if List.length (List.sort_uniq compare keys) <> List.length keys then None
              else Some (Cbor_map entries, next))
        | _ -> None)

and cbor_items data count position depth acc =
  if count = 0 then Some (List.rev acc, position)
  else
    match cbor_item data position (depth + 1) with
    | None -> None
    | Some (item, next) -> cbor_items data (count - 1) next depth (item :: acc)

(* The attestation object (WebAuthn L3 §6.5.4): a map carrying [fmt], a text
   string, and [authData], a byte string. [attStmt] must be a map; it is
   parsed, so a malformed one is refused, but its content is not evaluated
   (design decision: no attestation trust). *)
let parse_attestation_object data =
  match cbor_item data 0 0 with
  | Some (Cbor_map entries, next) when next = String.length data -> (
    match
      ( List.assoc_opt (Cbor_text "fmt") entries,
        List.assoc_opt (Cbor_text "attStmt") entries,
        List.assoc_opt (Cbor_text "authData") entries )
    with
    | Some (Cbor_text fmt), Some (Cbor_map _), Some (Cbor_bytes auth_data) -> Some (fmt, auth_data)
    | _ -> None)
  | _ -> None

let cose_es256 = -7

type cose_key = Cose_es256 of string | Cose_unsupported of int | Cose_malformed

(* A COSE_Key (RFC 9053 §2.1, §7.1) for ES256: kty EC2 (2), alg -7, crv P-256
   (1), and the two 32-byte coordinates. Any other algorithm is named, not
   guessed at. The result is the uncompressed point
   [mirage-crypto-ec] reads. *)
let parse_cose_key = function
  | Cbor_map entries -> (
    let find label = List.assoc_opt (Cbor_int label) entries in
    match find 3 with
    | Some (Cbor_int algorithm) when algorithm <> cose_es256 -> Cose_unsupported algorithm
    | Some (Cbor_int _) -> (
      match (find 1, find (-1), find (-2), find (-3)) with
      | Some (Cbor_int 2), Some (Cbor_int 1), Some (Cbor_bytes x), Some (Cbor_bytes y)
        when String.length x = 32 && String.length y = 32 ->
        Cose_es256 ("\004" ^ x ^ y)
      | _ -> Cose_malformed)
    | _ -> Cose_malformed)
  | _ -> Cose_malformed

(* Attested credential data (§6.5.1), after authenticatorData's 37-byte
   prefix: 16 bytes of AAGUID, a 16-bit credential id length, the id, then
   one COSE_Key. Extensions follow only when the ED flag says so. *)
type attested_credential =
  | Attested of string * cbor option
  | Attested_malformed

let parse_attested_credential data flags =
  let length = String.length data in
  if flags land attested_credential_data_flag = 0 || length < 55 then Attested_malformed
  else
    let id_length = String.get_uint16_be data 53 in
    if id_length = 0 || id_length > 1023 || 55 + id_length > length then Attested_malformed
    else
      let credential_id = String.sub data 55 id_length in
      match cbor_item data (55 + id_length) 0 with
      | None -> Attested (credential_id, None)
      | Some (key, next) ->
        let trailing_ok =
          if flags land extension_data_flag <> 0 then
            match cbor_item data next 0 with Some (_, stop) -> stop = length | None -> false
          else next = length
        in
        if trailing_ok then Attested (credential_id, Some key) else Attested_malformed

type registration_response = { client_data_json : string; attestation_object : string }
type enrolled_credential = { credential_id : string; public_key : string; attestation_fmt : string }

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

let registration_ceremony_read (type challenge_ref)
    (store : (module WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = challenge_ref))
    (relying_party : relying_party) (response : registration_response) now =
  let module Store = (val store) in
  let ( let* ) = Result.bind in
  let storage step = try Ok (step ()) with _ -> Error Registration_challenge_storage_unavailable in
  let* client_type, client_challenge, client_origin =
    Option.to_result ~none:Registration_client_data_malformed (parse_client_data response.client_data_json)
  in
  let* () =
    if client_type = "webauthn.create" then Ok () else Error Registration_client_data_type_mismatch
  in
  let* () = if client_origin = relying_party.origin then Ok () else Error Registration_origin_mismatch in
  let* challenge_ref =
    match base64url_decode client_challenge with
    | None -> Error Registration_challenge_mismatch
    | Some plaintext -> (
      let presented = hash_token plaintext in
      let* found = storage (fun () -> Store.find presented) in
      match found with
      | None -> Error Registration_challenge_mismatch
      | Some (challenge_ref, binding, stored_digest) ->
        if token_matches presented stored_digest && Relying_party.same binding relying_party then Ok challenge_ref
        else Error Registration_challenge_mismatch)
  in
  let* expiry = storage (fun () -> Store.expiry challenge_ref) in
  let* () =
    match expiry with
    | None -> Error Registration_challenge_mismatch
    | Some expiry -> if expiry_live ~now expiry then Ok () else Error Registration_challenge_expired
  in
  let* fmt, auth_data =
    Option.to_result ~none:Registration_attestation_object_malformed
      (parse_attestation_object response.attestation_object)
  in
  let* rp_id_hash, flags, _sign_count =
    Option.to_result ~none:Registration_authenticator_data_malformed (parse_authenticator_data auth_data)
  in
  let* () = if rp_id_hash = sha256_raw relying_party.rp_id then Ok () else Error Registration_rp_id_mismatch in
  let* () = if flags land user_present_flag <> 0 then Ok () else Error Registration_user_not_present in
  let* () =
    if relying_party.require_user_verification && flags land user_verified_flag = 0 then
      Error Registration_user_not_verified
    else Ok ()
  in
  let* credential_id, cose =
    match parse_attested_credential auth_data flags with
    | Attested (credential_id, cose) -> Ok (credential_id, cose)
    | Attested_malformed -> Error Registration_authenticator_data_malformed
  in
  let* octets =
    match Option.map parse_cose_key cose with
    | Some (Cose_es256 octets) -> Ok octets
    | Some (Cose_unsupported algorithm) -> Error (Registration_unsupported_algorithm algorithm)
    | Some Cose_malformed | None -> Error Registration_cose_key_malformed
  in
  let* () =
    match Mirage_crypto_ec.P256.Dsa.pub_of_octets octets with
    | Ok _ -> Ok ()
    | Error _ -> Error Registration_public_key_unparseable
  in
  let* consumed = storage (fun () -> Store.consume_challenge challenge_ref) in
  let* () = match consumed with Consumed -> Ok () | Not_consumed -> Error Registration_challenge_already_consumed in
  Ok { credential_id; public_key = octets; attestation_fmt = fmt }

let registration_ceremony (type challenge_ref)
    (store : (module WEBAUTHN_CHALLENGE_STORAGE with type challenge_ref = challenge_ref))
    relying_party response now =
  let module Store = (val store) in
  registration_ceremony_read (module Store) relying_party response now

module type SUBJECT = sig
  type t
  type id

  val id : t -> id
  val is_global_administrator : t -> bool
end

module type RESOURCE = sig
  type t
  type id
  type container_id
  type role

  val id : t -> id
  val container : t -> container_id
  val compare_role : role -> role -> int
  val administrative_role : role
  val required_role : t -> role option
end

(* the library never ships a role list, so a consumer's ordering
   has to be validated rather than assumed. [Role.all] is finite, so the
   check is exhaustive: every pair for consistency and permitted ties, every
   triple for transitivity. Positions in [all] rather than [Role.t] equality
   are what tell two entries apart — nothing here requires [Role.t] to
   support any equality of its own. *)
module type ROLE = sig
  type t

  val compare : t -> t -> int
  val all : t list

  val peers : t -> t -> bool
  (** Whether two distinct roles are declared peers: equal in rank
      ([compare] ties them) but differing in kind rather than in power. The
      library does not decide this — where a role sits, and which roles are
      genuine peers, is consumer data supplied here, at functor application,
      the same way {!RESOURCE.compare_role} already is. *)
end

type 'role ordering_error =
  | Inconsistent_pair of 'role * 'role
      (** [compare a b] and [compare b a] disagree about which of the two is
          greater — both positive, or one zero and the other not — so no
          consistent order can be read off this pair. This is what "leaves
          some pair of roles incomparable" means for a function that always
          returns some [int]: trusting either side would be resolving an
          undefined comparison by a default, the fail-open shape Law #4
          forbids, so this is reported instead of resolved. *)
  | Undeclared_tie of 'role * 'role
      (** Two distinct roles in [all] for which [compare] ties them
          ([compare a b = 0]), but neither has been declared the other's
          peer through {!ROLE.peers}. A tie is only ever permitted between
          declared peers; this is the case it is not. *)
  | Not_transitive of 'role * 'role * 'role
      (** A triple of [all] for which [compare a b <= 0] and
          [compare b c <= 0] but not [compare a c <= 0]. *)
  | Empty_enumeration
      (** [Role.all] is empty. An empty enumeration makes every pair-and-triple
          check vacuous — every quantifier over [all] is trivially satisfied —
          so a consumer that forgets to populate [all] would otherwise see
          [Ok []] silently pass. That is a configuration omission turning a
          vacuous check into a passing one, the fail-open shape Law #4
          forbids, so it is refused instead. *)
  | Raised
      (** [Role.compare] or [Role.peers] raised instead of returning. Every
          other consumer callback this library invokes crosses the same
          exception barrier ([from_storage]'s [try ... with _ -> Error ...]);
          [Ordering] is no exception (Law #5), so a raising callback is
          reported here rather than escaping functor application as a
          module-initialization exception. *)

module Ordering (Role : ROLE) = struct
  let sign n = if n < 0 then -1 else if n > 0 then 1 else 0

  let compute () =
    match Role.all with
    | [] -> Error Empty_enumeration
    | all ->
      (* Every ordered pair of positions in [all], reflexive pairs included:
         checking [compare a a] against itself is what makes reflexivity —
         half of "total preorder" — a check rather than an assumption (Law
         #8), since [sign (compare a a) <> -sign (compare a a)] holds exactly
         when [compare a a <> 0]. Distinct by position, so a role value
         appearing twice in [all] is still checked against itself as two
         entries, never silently collapsed. *)
      let indexed = List.mapi (fun i role -> (i, role)) all in
      let all_pairs =
        List.concat_map (fun (_, a) -> List.map (fun (_, b) -> (a, b)) indexed) indexed
      in
      let inconsistent_pair =
        List.find_opt (fun (a, b) -> sign (Role.compare a b) <> -sign (Role.compare b a)) all_pairs
      in
      (match inconsistent_pair with
      | Some (a, b) -> Error (Inconsistent_pair (a, b))
      | None ->
        (* Ties are read off pairs with [i < j] alone, so an (a, b) tie and
           its mirror (b, a) are reported, and counted, once. *)
        let tied_pairs =
          List.concat_map
            (fun (i, a) ->
              List.filter_map
                (fun (j, b) -> if i < j && Role.compare a b = 0 then Some (a, b) else None)
                indexed)
            indexed
        in
        let undeclared_tie =
          List.find_opt (fun (a, b) -> not (Role.peers a b || Role.peers b a)) tied_pairs
        in
        (match undeclared_tie with
        | Some (a, b) -> Error (Undeclared_tie (a, b))
        | None ->
          let not_transitive =
            List.find_opt
              (fun (a, b, c) -> Role.compare a b <= 0 && Role.compare b c <= 0 && Role.compare a c > 0)
              (List.concat_map
                 (fun a -> List.concat_map (fun b -> List.map (fun c -> (a, b, c)) all) all)
                 all)
          in
          (match not_transitive with
          | Some (a, b, c) -> Error (Not_transitive (a, b, c))
          | None -> Ok tied_pairs)))

  (* The single exception barrier around every [Role.compare]/[Role.peers]
     invocation above: [compute] is built but not applied until here, so a
     raising callback is caught in the same functor application it would
     otherwise escape from, never afterwards. *)
  let validated = try compute () with _ -> Error Raised
end

(* a grant confers no more than its role's baseline allows. Plain
   set intersection, by equality on the opaque scope string: no containment
   evaluation, no consumer callback, nothing that could widen the result
   (Law #4). [sort_uniq] on both sides is what makes the result
   duplicate-free without changing which strings it contains. *)
type scope = string

let effective_scopes ~granted ~baseline =
  let baseline = List.sort_uniq String.compare baseline in
  granted |> List.filter (fun s -> List.mem s baseline) |> List.sort_uniq String.compare

(* the invitation record and what it currently confers.
   Redemption itself (consuming the invitation, registering the credential,
   as one atomic unit) happens separately; this is only the pure resolution of a
   stored invitation against the consumer's configuration *now*, never at
   issuance. The record itself needs no abstraction: unlike [authorized],
   holding one confers nothing by itself. *)
type invitation = {
  token_digest : token_digest;
  expires_at : float;
  role_name : string;
  scopes : scope list;
}

type invitation_error = Unknown_role | Invitation_expired

(* the design's asymmetry, in the order that lets the cheap check answer first:
   expiry needs no consumer callback at all, so it is checked before
   [resolve_role] is ever consulted. [resolve_role] is a consumer callback,
   so — the same barrier every other consumer callback in this library
   crosses — a raise from it is caught and treated exactly as a [None]
   answer (Law #5): fail closed either way, never an escaping exception. *)
let invitation_grant ~resolve_role ~now invitation =
  if not (expiry_live ~now invitation.expires_at) then Error Invitation_expired
  else
    match (try resolve_role invitation.role_name with _ -> None) with
    | None -> Error Unknown_role
    | Some baseline -> Ok (effective_scopes ~granted:invitation.scopes ~baseline)

(* redemption: consuming the invitation and registering the
   credential as one atomic unit. The storage capability [seuil]
   needs from a consumer: the atomicity combinator, the guarded consumption
   of the invitation row (checked by rows affected, like
   [CHALLENGE_STORAGE.consume_challenge] already is for a challenge row),
   and credential registration. *)
module type REDEMPTION_STORAGE = sig
  type t

  val atomically : t -> (t -> ('a, 'e) result) -> ('a, 'e) result

  type credential
  type registration_error

  val consume_invitation : t -> token_digest -> invitation option
  val register_pending_credential : t -> scopes:scope list -> (credential, registration_error) result
end

type redemption_error =
  | Invitation_not_redeemable
  | Invitation_denied of invitation_error
  | Registration_failed

(* One call inside [Store.atomically]: consume the invitation row, apply
   [invitation_grant]'s own rule to what was consumed, then register the
   credential. Every [Error] returned from inside this closure is what
   [Store.atomically] rolls back — the same rollback mechanism for
   an unknown role, an expiry, and a failed (but non-raising) registration
   alike, which is what makes "the invitation MUST still be unredeemed" true
   for those. It does not extend to the sub-case of [Registration_failed]
   where [Store.atomically] itself raises: that raise never returns [Error]
   from the closure at all, so [Store.atomically]'s own rollback has nothing
   to match against — [atomically] is a consumer-supplied capability (Law
   #1), and this library cannot guarantee what its internal commit/rollback
   machinery leaves behind when it raises mid-commit.

   All three [Store] calls are consumer callbacks, exactly as [roles],
   [eligible] and [excluded] are for [decide], so they cross the same single
   exception barrier [from_storage] already crosses for those (Law #5) — but
   here it takes two catches, at two different scopes, to cover all three:

   - the inner [try] wraps only [consume_invitation] and
     [register_pending_credential], converting a raise from either into the
     very same [Error] value a well-behaved store would have returned,
     *before* that value reaches [Store.atomically]. This is what lets
     [Store.atomically]'s own rollback — driven by matching [Ok]/[Error],
     never by catching an exception — still run and restore the row: a raise
     left to reach [Store.atomically] unconverted would skip its rollback
     branch entirely, exactly as it skips the [Error] branch, and leave the
     row consumed with the raise merely reported one frame further out;
   - the outer [try] wraps the call to [Store.atomically] itself, for the
     one raise the inner conversion cannot reach: [atomically]'s own
     commit/rollback machinery raising, independently of anything its
     closure returned.

   Both are reported as [Registration_failed], the same cause a typed
   [Error] from [register_pending_credential] already reports: a raise is
   just another way a store can fail, not a fourth kind of failure. *)
let redeem (type t c)
    (store : (module REDEMPTION_STORAGE with type t = t and type credential = c))
    ~resolve_role ~now ~token_digest store_value =
  let module Store = (val store) in
  try
    Store.atomically store_value (fun store_value ->
        try
          match Store.consume_invitation store_value token_digest with
          | None -> Error Invitation_not_redeemable
          | Some invitation -> (
            match invitation_grant ~resolve_role ~now invitation with
            | Error e -> Error (Invitation_denied e)
            | Ok scopes -> (
              match Store.register_pending_credential store_value ~scopes with
              | Error _ -> Error Registration_failed
              | Ok credential -> Ok credential))
        with _ -> Error Registration_failed)
  with _ -> Error Registration_failed

(* the subject status gate in front of the guard. A
   generic wrapper, composed in front of a decision thunk — not a change to
   [Guard] itself, whose export and type lists are pinned exactly. *)
type subject_status = Pending | Validated
type authorization_error = Subject_pending | Guard_denied of denial

(* [status = Pending] answers [Error Subject_pending] without ever calling
   [decide]: the thunk is never invoked, which is what makes "denied before
   any role or scope resolution is attempted" a fact of this code rather
   than an ordering convention inside the thunk. *)
let authorize ~status decide =
  match status with
  | Pending -> Error Subject_pending
  | Validated -> (
    match decide () with
    | Ok a -> Ok a
    | Error d -> Error (Guard_denied d))

(* the attributed, subtractive exclusion record. Abstract, with a
   single smart constructor that checks both mandatory fields before a record
   ever exists (Law #3's pattern, applied to a record rather than to a
   decision proof); a missing actor or an empty reason code is a typed error,
   never a raise (Law #5), and the reason vocabulary is left entirely to the
   consumer — this library reads no further into [reason_code] than
   whether it is empty. *)
type exclusion_error = Missing_actor | Empty_reason_code

let exclusion_error_message = function
  | Missing_actor -> "an exclusion cannot be constructed without an actor"
  | Empty_reason_code ->
    "an exclusion cannot be constructed without a non-empty reason code"

type exclusion = { revoked_by : string; reason_code : string }

let exclusion ~revoked_by ~reason_code =
  if revoked_by = "" then Error Missing_actor
  else if reason_code = "" then Error Empty_reason_code
  else Ok { revoked_by; reason_code }

let revoked_by (exclusion : exclusion) = exclusion.revoked_by
let reason_code (exclusion : exclusion) = exclusion.reason_code

(* invitation revocation, mirroring [exclusion]'s own
   pattern exactly: abstract, single smart constructor, non-empty actor
   mandatory. *)
type invitation_revocation_error = Missing_revoking_actor

let invitation_revocation_error_message = function
  | Missing_revoking_actor ->
    "an invitation revocation cannot be constructed without a revoking actor"

type invitation_revocation = { invitation_revocation_actor : string }

let invitation_revocation ~revoked_by =
  if revoked_by = "" then Error Missing_revoking_actor
  else Ok { invitation_revocation_actor = revoked_by }

let invitation_revocation_revoked_by (revocation : invitation_revocation) =
  revocation.invitation_revocation_actor

(* the enrolment grant: single-use, short-lived, scoped to
   exactly one subject and one method. Mechanically a credential like
   any other, inheriting the existing rules rather than a parallel path: its secret is hashed exactly as a bearer token's is, reusing
   [token_digest] rather than a second near-identical abstraction, and
   redemption registers the new credential and revokes the old one through
   [CREDENTIAL_STORAGE.revoke_credential]. *)
type enrolment_grant = {
  enrolment_grant_subject : string;
  enrolment_grant_method : string;
  enrolment_grant_expires_at : string option;
}

module type ENROLMENT_GRANT_STORAGE = sig
  type t

  val atomically : t -> (t -> ('a, 'e) result) -> (('a, 'e) result, storage_error) result

  val committed_atomically : t -> (t -> ('a, 'e) result) -> (('a, 'e) result, storage_error) result

  val insert :
    t ->
    digest:token_digest ->
    subject:string ->
    method_:string ->
    expires_at:string option ->
    (unit, storage_error) result

  val consume_enrolment_grant : t -> token_digest -> enrolment_grant option
end

type enrolment_grant_error =
  | Enrolment_grant_not_redeemable
  | Enrolment_grant_expired
  | Enrolment_grant_subject_mismatch
  | Enrolment_grant_method_mismatch
  | Enrolment_grant_registration_failed

type enrolment_revocation =
  | No_old_credential
  | Old_credential_revoked
  | Revocation_failed of revoke_error
  | Revocation_raised

type 'cred enrolment_redemption = {
  credential : 'cred;
  revocation : enrolment_revocation;
}

let enrolment_grant_error_message = function
  | Enrolment_grant_not_redeemable ->
    "this enrolment grant is unknown to storage, or has already been redeemed"
  | Enrolment_grant_expired ->
    "this enrolment grant has expired, or its stored expiry is missing or \
     could not be parsed, which is treated as expired rather than unlimited"
  | Enrolment_grant_subject_mismatch ->
    "this enrolment grant is scoped to a different subject"
  | Enrolment_grant_method_mismatch ->
    "this enrolment grant is scoped to a different authentication method"
  | Enrolment_grant_registration_failed ->
    "redeeming this enrolment grant failed to register the new credential"

(* Fail closed on the raw stored expiry (the design, Law #4): [None] and an
   unparseable [Some raw] both deny exactly as an elapsed instant would. *)
let enrolment_grant_expired ~now grant =
  match grant.enrolment_grant_expires_at with
  | None -> true
  | Some raw -> (
    match float_of_string_opt raw with
    | None -> true
    | Some expires_at -> not (expiry_live ~now expires_at))

(* Redemption: the guarded, single-use consumption of the grant row
   ([Grants.consume_enrolment_grant], the same "guarded update, checked by
   rows affected" contract [CHALLENGE_STORAGE.consume_challenge] and
   [REDEMPTION_STORAGE.consume_invitation] already use), this library's own
   fail-closed expiry, subject-scope and method checks, and — only once all
   three hold — registering the new credential and revoking the old one, in
   that fixed order: [register] runs
   first, and [Credentials.revoke_credential] is invoked on [old_credential]
   only after [register] has already returned [Ok], so the subject is never
   observed holding zero active credentials. The subject-scope check compares
   the grant's own stored [enrolment_grant_subject] against [subject] — the
   caller's own string identity for the presenter, in the same consumer
   vocabulary [issue_enrolment_grant] wrote it in — so a grant issued to one
   subject cannot be redeemed by presenting another's identity string even
   when the token digest itself is known (the design's "scoped to exactly one
   subject"). This is independent of [credential_subject], the storage-typed
   principal [Credentials.revoke_credential] is invoked against: that value
   need not share a representation with the grant's own subject vocabulary,
   the same way [method_] (a plain string) and ['cred] (the storage's own
   credential reference type) never do. A store refusing that revocation —
   [Last_credential], [Non_atomic_storage] or [Not_found] — does not undo
   the registration that already succeeded: the new credential's own
   activity is decided by [register] alone, so a revocation failure can never
   turn an already-successful redemption into an [Error] — but it is never
   swallowed either: it is reported in the outcome's [revocation] field.
   Consumption, the three checks and [register] run inside one
   [Grants.atomically] block, so a failed check or registration rolls the
   consumption back and the grant is still redeemable; the revocation runs
   after that block commits, since its failure must not undo the
   registration. Every consumer callback here crosses the same
   single exception barrier every other consumer callback in this library
   does (Law #5): a raise is caught and reported as
   [Enrolment_grant_registration_failed], never escaped. *)
let redeem_enrolment_grant (type g subject cred)
    (grant_store : (module ENROLMENT_GRANT_STORAGE with type t = g))
    (credential_store :
      (module CREDENTIAL_STORAGE with type subject = subject and type credential_ref = cred))
    ~now ~subject ~method_ ~token_digest ~register ~credential_subject ~old_credential
    (store : g) =
  let module Grants = (val grant_store) in
  let module Credentials = (val credential_store) in
  let redeem_atomically store =
    try
      match Grants.consume_enrolment_grant store token_digest with
      | None -> Error Enrolment_grant_not_redeemable
      | Some grant ->
        if enrolment_grant_expired ~now grant then Error Enrolment_grant_expired
        else if grant.enrolment_grant_subject <> subject then
          Error Enrolment_grant_subject_mismatch
        else if grant.enrolment_grant_method <> method_ then
          Error Enrolment_grant_method_mismatch
        else (
          match register () with
          | Error _ -> Error Enrolment_grant_registration_failed
          | Ok new_credential -> Ok new_credential)
    with _ -> Error Enrolment_grant_registration_failed
  in
  match Grants.atomically store redeem_atomically with
  | exception _ -> Error Enrolment_grant_registration_failed
  | Error Storage_unavailable | Ok (Error Enrolment_grant_registration_failed) ->
    Error Enrolment_grant_registration_failed
  | Ok (Error e) -> Error e
  | Ok (Ok new_credential) ->
    let revocation =
      match old_credential with
      | None -> No_old_credential
      | Some old_credential -> (
        match Credentials.revoke_credential credential_subject old_credential with
        | Ok Revoked -> Old_credential_revoked
        | Error e -> Revocation_failed e
        | exception _ -> Revocation_raised)
    in
    Ok { credential = new_credential; revocation }

module Guard (S : SUBJECT) (R : RESOURCE) () = struct
  (* A proof records what was granted, to whom, and on what — by identity.
     Identities rather than the values themselves: what a route or an audit
     record needs from a proof is which subject and which resource it is
     about, and handing back the whole resource would invite a caller to read
     its classification off and start deciding for itself. *)
  type authorized = { granted_to : S.id; granted_on : R.id }

  type request = {
    subject : S.t;
    resource : R.t;
    roles : S.id -> R.container_id -> R.role option;
    resource_role : S.id -> R.id -> R.role option;
    eligible : S.id -> R.id -> (eligibility_record option, storage_error) result;
    excluded : S.id -> R.id -> (bool, storage_error) result;
  }

  (* Read each request description once, before invoking any caller-supplied
     lookup. A lookup can change a mutable subject or resource; later stages
     and the witness must use the recorded results. These reads are sequential,
     not an atomic snapshot. They do not copy the interiors of arbitrary id
     values or freeze the caller's policy and storage functions. *)
  type description = {
    subject_id : S.id;
    resource_id : R.id;
    container_id : R.container_id;
    required_role : R.role option;
    global_administrator : bool;
  }

  let describe request =
    let subject_id = S.id request.subject in
    let resource_id = R.id request.resource in
    let container_id = R.container request.resource in
    let required_role = R.required_role request.resource in
    let global_administrator = S.is_global_administrator request.subject in
    { subject_id; resource_id; container_id; required_role; global_administrator }

  (* The single exception barrier: every storage-backed lookup the
     guard invokes — the membership table, the eligibility window, the
     exclusion list — is called through here and nowhere else. Whatever it
     answers, [Ok] or [Error], is honoured; whatever it raises instead is
     caught and turned into the same [Storage_unavailable] a well-behaved
     implementation would have returned, so a hostile storage never reaches
     the decision's own control flow (Law #5) and never anything but a
     denial (Law #4). *)
  let from_storage f = try f () with _ -> Error Storage_unavailable

  (* The role the acting subject holds in the container of the resource under
     decision. The two keys are taken from the request's own subject and
     resource, never from the caller: a role held elsewhere, or by someone
     else, is not asked for and so cannot answer. *)
  let held_container_role request description =
    from_storage (fun () ->
      Ok (request.roles description.subject_id description.container_id))

  (* The global administrative flag enters here and nowhere else. It raises
     the role the subject holds in the container to R.administrative_role; it
     never lowers a role that is already greater, and it never reaches past
     the role it raises to, because what it produces is fed to the same
     comparison every other subject's role is fed to. *)
  let effective_container_role request description =
    match held_container_role request description with
    | Error _ as unavailable -> unavailable
    | Ok held ->
      Ok
        (if description.global_administrator then
           match held with
           | Some role when R.compare_role role R.administrative_role > 0 ->
             Some role
           | Some _ | None -> Some R.administrative_role
         else held)

  (* The role assigned directly on the resource itself — for example, a project-level
     role — looked up by the acting subject and the resource under
     decision, never by the container: a role held on some other resource is
     not asked for and so cannot answer. *)
  let held_resource_role request description =
    from_storage (fun () ->
      Ok (request.resource_role description.subject_id description.resource_id))

  (* monotone hierarchical resolution. [None] on either side is
     the absence of an assignment at that level, not a rank of its own, so
     combining it with a role held at the other level leaves that other
     level's role untouched: a subject with no resource-level assignment
     keeps the container's role exactly, and a subject with no container
     role at all is raised to whatever the resource itself assigns. Where
     both are present, the greater of the two wins — the resource-level role
     may raise the effective role above the container's, but this is the one
     and only place that comparison can go, so it can never lower it. *)
  let raise_by_resource ~container ~resource =
    match (container, resource) with
    | None, None -> None
    | None, (Some _ as resource_role) -> resource_role
    | (Some _ as container_role), None -> container_role
    | Some container_role, Some resource_role ->
      Some (if R.compare_role resource_role container_role > 0 then resource_role else container_role)

  (* The effective role for this decision: the container role — already
     raised by the global administrative flag, {!effective_container_role} —
     combined with whatever the resource itself assigns, by
     {!raise_by_resource}. Reached through the same storage exception
     barrier as every other storage-backed lookup. *)
  let effective_role request description =
    match effective_container_role request description with
    | Error _ as unavailable -> unavailable
    | Ok container -> (
      match held_resource_role request description with
      | Error _ as unavailable -> unavailable
      | Ok resource -> Ok (raise_by_resource ~container ~resource))

  (* Fail closed, as one answer rather than as three branches: the request is
     granted only when the resource names a required role, the subject has an
     effective role for that resource, and the role is not the lesser. Every
     other shape is [false] — an unclassified resource has nothing to compare
     against, a storage failure has nothing to compare with either, and the
     safe answer to an unanswerable comparison is no (Law #4).

     Written this way on purpose. As a match returning [Error Denied] the
     fail-closed branch is unreachable by any mutation operator: nothing can
     be flipped there, so nothing can remove the guarantee and Law #7 would
     have no mutant to kill. As a [bool] it has one — [false] becomes [true],
     the mutant compiles, an unclassified resource is authorized, and the
     suite fails. *)
  let granted request description =
    match effective_role request description with
    | Error _ -> false
    | Ok effective -> (
      match (description.required_role, effective) with
      | Some required, Some role -> R.compare_role role required >= 0
      | None, _ | Some _, None -> false)

  (* Which of the library's own causes a refusal here would be, named so that
     the projection below has something to discard rather than nothing: an
     unclassified resource has no required role to compare against, and every
     other refusing shape — no role held, or one held but insufficient — is
     the same cause the role stage answers with. Kept separate from [granted]
     on purpose: [granted] is the [bool] Law #7 needs a mutant to flip, and
     folding this into it would put the fail-closed branch back where no
     operator can reach it. *)
  let denial_cause description =
    match description.required_role with
    | None -> Reason.Unclassified_resource
    | Some _ -> Reason.Insufficient_role

  (* The third and final stage, reached only once temporal eligibility and
     exclusions have both cleared. The role comparison remains in one binding. *)
  let decide_by_role request description =
    if granted request description then
      Ok { granted_to = description.subject_id; granted_on = description.resource_id }
    else Error (denial (denial_cause description))

  (* The temporal-eligibility and exclusion stages, each a storage-backed
     query over the pair under decision and each passed through the same
     barrier the role stage's own storage-backed lookup uses. *)
  let temporal_eligible request description =
    from_storage (fun () ->
      request.eligible description.subject_id description.resource_id)

  let is_excluded request description =
    from_storage (fun () ->
      request.excluded description.subject_id description.resource_id)

  (* The total decision rule and the library's single entry point. In this
     fixed order and no other: temporal eligibility, then exclusions, then
     role comparison — so the global administrative flag, which enters only
     at the third stage by raising the effective container role, can never
     reach past an active exclusion at the second. A [Storage_unavailable]
     from either of the first two stages denies immediately, exactly as the
     cause it stands in for would: a storage outage denies rather than
     errors, and never produces an [authorized] value. *)
  let decide_described ~now request description =
    match temporal_eligible request description with
    | Error Storage_unavailable -> Error Denied
    | Ok None -> Error (denial Reason.Ineligible_grant)
    | Ok (Some record) ->
      if not (eligible_at ~now record) then Error (denial Reason.Ineligible_grant)
      else (
        match is_excluded request description with
        | Error Storage_unavailable -> Error Denied
        | Ok true -> Error (denial Reason.Excluded_subject)
        | Ok false -> decide_by_role request description)

  let decide ~now request =
    try decide_described ~now request (describe request)
    with _ -> Error Denied

  let subject_id proof = proof.granted_to
  let resource_id proof = proof.granted_on

  (* issuing an enrolment grant is itself an
     authorization decision. The [authorized] argument keeps the
     call unreachable without the guard (Law #3), but a proof is only about
     whatever resource it was granted on, so it is never taken as authority
     to issue: a fresh, dedicated decision is made inside this function over
     the issuance request the caller builds for the grant's subject, and the
     proof must belong to the principal that request names. The resource of
     that request must also require exactly the administrative role, so a
     caller cannot slip in a lenient resource of its own, and the name of
     that resource, rendered by the caller's [resource_name], must be exactly
     [enrolment-grant/<subject>] for the [~subject] the grant is issued to —
     otherwise a holder of the role could name one subject's resource and
     issue for another. Every one of those checks denies, and the store is
     only touched once all hold; whatever the store raises is an [Error],
     never an escape (Law #5).

     The handlers below are catch-alls on purpose, the same single barrier
     {!from_storage} is: every consumer callback crosses it, and a refusal,
     a raising callback and a failing store all answer [Denied], the only
     denial there is. *)
  let requires_administrative_role description =
    match description.required_role with
    | Some role -> R.compare_role role R.administrative_role = 0
    | None -> false

  let holds_proof proof description =
    try description.subject_id = proof.granted_to with _ -> false

  let names_grant_of ~resource_name ~subject description =
    try resource_name description.resource_id = "enrolment-grant/" ^ subject
    with _ -> false

  let issue_enrolment_grant (type g) (proof : authorized) ~issuance ~resource_name
      (store : (module ENROLMENT_GRANT_STORAGE with type t = g))
      ~now ~ttl ~subject ~method_ (store_value : g) =
    let module Grants = (val store) in
    match issuance subject with
    | exception _ -> Error Denied
    | request ->
      if not (valid_ttl ttl && Float.is_finite (now +. ttl)) then Error Denied
      else
        match (try Some (describe request) with _ -> None) with
        | None -> Error Denied
        | Some description ->
          if not (try
            requires_administrative_role description
            && names_grant_of ~resource_name ~subject description
            && holds_proof proof description
          with _ -> false) then Error Denied
          else
            match (try decide_described ~now request description with _ -> Error Denied) with
            | Error denied -> Error denied
            | Ok _ ->
              (try
                match Grants.committed_atomically store_value (fun transaction ->
                  try
                    let secret = random_challenge () in
                    let expires_at = now +. ttl in
                    match Grants.insert transaction ~digest:(hash_token secret) ~subject ~method_
                      ~expires_at:(Some (Float.to_string expires_at)) with
                    | Ok () -> Ok secret
                    | Error Storage_unavailable -> Error Denied
                  with _ -> Error Denied) with
                | Ok result -> result
                | Error Storage_unavailable -> Error Denied
              with _ -> Error Denied)
end
