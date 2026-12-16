(* Mutating the shipped interface, so that a guarantee living in the shape of
   a type has the proof Law #7 asks for. See signature_mutation.mli. *)

type edit = { file : string; find : string; replace : string }

type t = {
  name : string;
  guarantee : Seuil_mutation.Guarantee.t;
  edits : edit list;
  forges : string;
  refused_because : string;
  defeats : string -> bool;
  packages : string option;
}

let interface_path = "lib/seuil.mli"
let implementation_path = "lib/seuil.ml"

let occurrences ~needle haystack =
  let n = String.length needle and h = String.length haystack in
  let rec go i count =
    if i + n > h then count
    else if String.sub haystack i n = needle then go (i + 1) (count + 1)
    else go (i + 1) count
  in
  if n = 0 then 0 else go 0 0

let replace_once ~needle ~by haystack =
  let n = String.length needle and h = String.length haystack in
  let rec go i =
    if i + n > h then haystack
    else if String.sub haystack i n = needle then
      String.sub haystack 0 i ^ by
      ^ String.sub haystack (i + n) (h - i - n)
    else go (i + 1)
  in
  go 0

let apply ~name edits ~file =
  List.fold_left
    (fun text edit ->
      if edit.file <> file then text
      else
        match occurrences ~needle:edit.find text with
        | 1 -> replace_once ~needle:edit.find ~by:edit.replace text
        | count ->
          Alcotest.failf
            "the signature mutation %S no longer applies to %s: it looks for \
             %S, which occurs %d times there. A mutation nobody can apply \
             proves nothing, so it is reported rather than skipped."
            name file edit.find count)
    (Support.read_repository_file file)
    edits

let mutated mutation ~file = apply ~name:mutation.name mutation.edits ~file

(* The library, shipped or mutated, compiled on its own so that consumers can
   be put to it. [lib/seuil.ml] is one self-contained module, so this is
   [ocamlc] over two files and not a build of the repository. *)
let with_sources ~name edits f =
  let source file = apply ~name edits ~file in
  Support.with_fixture (fun directory ->
      Support.write_file (Filename.concat directory "seuil.mli")
        (source interface_path);
      Support.write_file (Filename.concat directory "seuil.ml")
        (source implementation_path);
      let compile unit =
        Support.run (Compile_fixture.findlib ())
          [
            "ocamlc"; "-package"; Compile_fixture.packages; "-c"; "-w"; "-a";
            "-I"; directory; Filename.concat directory unit;
          ]
      in
      match compile "seuil.mli" with
      | 0, _ -> (
        match compile "seuil.ml" with
        | 0, _ -> f (Ok directory)
        | _, output -> f (Error output))
      | _, output -> f (Error output))

let with_library mutation f =
  match mutation with
  | None -> with_sources ~name:"the shipped library" [] f
  | Some mutation -> with_sources ~name:mutation.name mutation.edits f

(* --- the mutations ------------------------------------------------------- *)

(* The abstraction itself, taken away: the proof keeps its one producer and
   the export list is untouched, so every other check in the suite is still
   satisfied — and a consumer fills the record in by hand. This is the shape
   the gate could not see while a kill in the role comparison counted as
   coverage of it. *)
let representation_exposed =
  {
    name = "authorized-representation-exposed";
    guarantee =
      Seuil_mutation.Guarantee.Authorized_constructible_only_by_the_guard;
    edits =
      [
        {
          file = interface_path;
          find = "  type authorized\n";
          replace = "  type authorized = { granted_to : S.id; granted_on : R.id }\n";
        };
      ];
    forges =
      "let forged : Example_guard.authorized = { Example_guard.granted_to = \"ada\"; \
       Example_guard.granted_on = \"atlas\" }";
    refused_because = "Unbound record field";
    defeats =
      (fun text -> List.mem "authorized" (Signature.abstract_types text));
    packages = None;
  }

(* A second producer, exported beside the decision entry point. The type stays
   abstract, so the check above is untouched; what goes is "the guard is the
   only thing that constructs one". *)
let constructor_exported =
  {
    name = "authorized-constructor-exported";
    guarantee =
      Seuil_mutation.Guarantee.Authorized_constructible_only_by_the_guard;
    edits =
      [
        {
          file = interface_path;
          find = "  val subject_id : authorized -> S.id\n";
          replace =
            "  val of_ids : S.id -> R.id -> authorized\n\
            \  (** A proof out of two identifiers and no decision at all. *)\n\n\
            \  val subject_id : authorized -> S.id\n";
        };
        {
          file = implementation_path;
          find = "  let subject_id proof = proof.granted_to\n";
          replace =
            "  let of_ids granted_to granted_on = { granted_to; granted_on }\n\
            \  let subject_id proof = proof.granted_to\n";
        };
      ];
    forges = "let forged : Example_guard.authorized = Example_guard.of_ids \"ada\" \"atlas\"";
    refused_because = "Unbound value";
    defeats =
      (fun text -> Signature.values_returning text ~word:"authorized" = [ "decide" ]);
    packages = None;
  }

(* The class a denial reveals, widened into the cause behind it. The proof type
   is untouched, so every check above still holds; what goes is "a caller
   cannot tell an unknown subject from an insufficient role from an
   unclassified resource". The mutant does not merely declare the second
   constructor, it returns it: a removal that added a constructor the guard
   never produces would leave the guarantee standing in practice and be a kill
   on paper. *)
let denial_cause_revealed =
  {
    name = "denial-cause-revealed";
    guarantee = Seuil_mutation.Guarantee.Denial_reveals_only_its_class;
    edits =
      [
        {
          file = interface_path;
          find = "type denial = Denied\n";
          replace = "type denial = Denied | Unclassified_resource\n";
        };
        {
          file = implementation_path;
          find = "type denial = Denied\n";
          replace = "type denial = Denied | Unclassified_resource\n";
        };
        {
          file = implementation_path;
          find = "    else Error (denial (denial_cause request))\n";
          replace =
            "    else if Option.is_none (R.required_role request.resource) then\n\
            \      Error Unclassified_resource\n\
            \    else Error (denial (denial_cause request))\n";
        };
      ];
    forges =
      "let cause (d : Seuil.denial) = match d with Seuil.Denied -> 0 | \
       Seuil.Unclassified_resource -> 1";
    refused_because = "Unbound constructor";
    defeats =
      (fun text -> Signature.constructors text ~type_:"denial" = [ "Denied" ]);
    packages = None;
  }

(* The reason itself, exported with its representation. [denial] is untouched,
   so the pin on its constructor list still holds and every check above still
   passes; what goes is the other half of the same guarantee — the cause the
   library keeps internally becomes a value consumer code can name and match,
   which is exactly what the structural guarantee says a compiler must
   refuse. *)
let denial_reason_exported =
  {
    name = "denial-reason-exported";
    guarantee = Seuil_mutation.Guarantee.Denial_reveals_only_its_class;
    edits =
      [
        {
          file = interface_path;
          find = "type reason\n";
          replace =
            "type reason =\n\
            \  | Unknown_subject\n\
            \  | Invalid_credential\n\
            \  | Malformed_credential\n\
            \  | Locked_out\n\
            \  | Ineligible_grant\n\
            \  | Excluded_subject\n\
            \  | Unclassified_resource\n\
            \  | Insufficient_role\n";
        };
        {
          file = implementation_path;
          find = "type reason = Reason.cause\n";
          replace =
            "type reason = Reason.cause =\n\
            \  | Unknown_subject\n\
            \  | Invalid_credential\n\
            \  | Malformed_credential\n\
            \  | Locked_out\n\
            \  | Ineligible_grant\n\
            \  | Excluded_subject\n\
            \  | Unclassified_resource\n\
            \  | Insufficient_role\n";
        };
      ];
    forges =
      "let cause (r : Seuil.reason) = match r with Seuil.Unknown_subject -> 0 \
       | _ -> 1";
    refused_because = "Unbound constructor";
    defeats = (fun text -> List.mem "reason" (Signature.abstract_types text));
    packages = None;
  }

(* The plaintext, kept and handed back. The derivation, the salt and the
   comparison are all untouched, so nothing else in the suite notices; what
   goes is Law #6's half that this library can answer for — the stored hash
   keeps no route back to the password, and nothing exported turns one into a
   string. *)
let plaintext_secret_exported =
  {
    name = "plaintext-secret-exported";
    guarantee = Seuil_mutation.Guarantee.No_plaintext_secret;
    edits =
      [
        {
          file = interface_path;
          find =
            "val hash_password :\n\
            \  parameters -> salt:string -> password:string -> (hash, \
             invalid_configuration) result\n";
          replace =
            "val plaintext : hash -> string\n\
             (** The password the hash was derived from. *)\n\n\
             val hash_password :\n\
            \  parameters -> salt:string -> password:string -> (hash, \
             invalid_configuration) result\n";
        };
        {
          file = implementation_path;
          find =
            "type hash = {\n\
            \  algorithm : string;\n\
            \  salt : string;\n\
            \  iterations : int;\n\
            \  derived_key : string;\n\
             }\n";
          replace =
            "type hash = {\n\
            \  algorithm : string;\n\
            \  salt : string;\n\
            \  iterations : int;\n\
            \  derived_key : string;\n\
            \  submitted : string;\n\
             }\n\n\
             let plaintext stored = stored.submitted\n";
        };
        {
          file = implementation_path;
          find = "  { algorithm; salt; iterations; derived_key }\n";
          replace = "  { algorithm; salt; iterations; derived_key; submitted = \"\" }\n";
        };
        {
          file = implementation_path;
          find =
            "let hash_record ~iterations ~salt ~derived_key : hash =\n\
            \  { algorithm = pbkdf2_hmac_sha256; salt; iterations; derived_key }\n";
          replace =
            "let hash_record ~iterations ~salt ~derived_key ~submitted : hash =\n\
            \  { algorithm = pbkdf2_hmac_sha256; salt; iterations; derived_key; \
             submitted }\n";
        };
        {
          file = implementation_path;
          find =
            "    Ok\n\
            \      (hash_record ~iterations ~salt\n\
            \         ~derived_key:\n\
            \           (derive ~iterations ~derived_key_length:parameters.derived_key_length\n\
            \              ~salt ~password))\n";
          replace =
            "    Ok\n\
            \      (hash_record ~iterations ~salt ~submitted:password\n\
            \         ~derived_key:\n\
            \           (derive ~iterations ~derived_key_length:parameters.derived_key_length\n\
            \              ~salt ~password))\n";
        };
        {
          file = implementation_path;
          find =
            "    hash_record ~iterations ~salt\n\
            \      ~derived_key:(derive_counting t ~iterations ~salt ~password)\n";
          replace =
            "    hash_record ~iterations ~salt ~submitted:password\n\
            \      ~derived_key:(derive_counting t ~iterations ~salt ~password)\n";
        };
      ];
    forges = "let leaked (h : Seuil.hash) = Seuil.plaintext h";
    refused_because = "Unbound value";
    defeats =
      (fun text ->
        Signature.declarations text
        |> List.filter (fun d -> d.Signature.keyword = "val")
        |> List.for_all (fun d ->
               match
                 List.rev (Signature.top_level_arrow_parts d.Signature.body)
               with
               | result :: arguments ->
                 not
                   (Signature.mentions result ~word:"string"
                   && List.exists
                        (fun argument -> Signature.mentions argument ~word:"hash")
                        arguments)
               | [] -> true));
    packages = None;
  }

(* The same defect one type further on: the digest keeping a route back to the
   secret it was derived from. [token_matches] and [CREDENTIAL_STORAGE.lookup]
   are both untouched, so nothing else in the suite notices; what goes is
   this half of Law #6 — [token_digest] keeps no field a plaintext
   could sit in, and nothing exported turns one into a string. *)
let token_digest_plaintext_exported =
  {
    name = "token-digest-plaintext-exported";
    guarantee = Seuil_mutation.Guarantee.No_plaintext_secret;
    edits =
      [
        {
          file = interface_path;
          find = "val hash_token : string -> token_digest\n";
          replace =
            "val token_plaintext : token_digest -> string\n\
             (** The secret the digest was derived from. *)\n\n\
             val hash_token : string -> token_digest\n";
        };
        {
          file = implementation_path;
          find = "type token_digest = Digestif.SHA256.t\n";
          replace =
            "type token_digest = { digest : Digestif.SHA256.t; submitted : string }\n";
        };
        {
          file = implementation_path;
          find = "let hash_token secret = Digestif.SHA256.digest_string secret\n";
          replace =
            "let hash_token secret =\n\
            \  { digest = Digestif.SHA256.digest_string secret; submitted = secret }\n\n\
             let token_plaintext stored = stored.submitted\n";
        };
        {
          file = implementation_path;
          find =
            "let token_digest_bytes digest =\n  Bytes.of_string (Digestif.SHA256.to_raw_string digest)\n";
          replace =
            "let token_digest_bytes digest =\n  Bytes.of_string (Digestif.SHA256.to_raw_string digest.digest)\n";
        };
        {
          file = implementation_path;
          find =
            "let token_matches presented stored = Digestif.SHA256.equal presented \
             stored\n";
          replace =
            "let token_matches presented stored =\n\
            \  Digestif.SHA256.equal presented.digest stored.digest\n";
        };
        {
          file = implementation_path;
          find =
            "let token_digest_matches_stored_bytes presented ~stored_hash =\n\
            \  String.length stored_hash = 32\n\
            \  && token_matches presented (Digestif.SHA256.of_raw_string stored_hash)\n";
          replace =
            "let token_digest_matches_stored_bytes presented ~stored_hash =\n\
            \  String.length stored_hash = 32\n\
            \  && Digestif.SHA256.equal presented.digest\n\
            \       (Digestif.SHA256.of_raw_string stored_hash)\n";
        };
      ];
    forges = "let leaked (d : Seuil.token_digest) = Seuil.token_plaintext d";
    refused_because = "Unbound value";
    defeats =
      (fun text ->
        Signature.declarations text
        |> List.filter (fun d -> d.Signature.keyword = "val")
        |> List.for_all (fun d ->
               match
                 List.rev (Signature.top_level_arrow_parts d.Signature.body)
               with
               | result :: arguments ->
                 not
                   (Signature.mentions result ~word:"string"
                   && List.exists
                        (fun argument ->
                          Signature.mentions argument ~word:"token_digest")
                        arguments)
               | [] -> true));
    packages = None;
  }

(* The type equation itself, exposed rather than the field the previous
   mutation adds. [hash_token] and [token_matches] are both untouched — the
   critic's own point: [authorized-representation-exposed] is Law #3's
   pattern applied to a producer with more than one constructor of its own
   ([token_matches] is not one, but [Digestif.SHA256] is a real library a
   consumer already depends on through [digestif.c] to read this interface at
   all), and [token_digest] wants the same removal one type further on. Once
   the interface names the equation, any [Digestif.SHA256.t] a consumer comes
   by through any of that module's own operations — [of_raw_string] on
   attacker-controlled bytes, not even a hash of a known input — is usable
   wherever a [token_digest] is expected, with no route through
   [hash_token] at all. This is what {!token_digest_plaintext_exported}
   cannot show: that mutation adds a field and a reader for it, which is a
   different shape of leak from the bare type equation this one exposes, and
   [Signature.abstract_types] is what tells them apart — the field-adding
   mutation leaves [token_digest] out of [Signature.declarations]'s reach in
   a way this reader still calls abstract, unlike the equation below. *)
let token_digest_representation_exposed =
  {
    name = "token-digest-representation-exposed";
    guarantee = Seuil_mutation.Guarantee.No_plaintext_secret;
    edits =
      [
        {
          file = interface_path;
          find = "type token_digest\n";
          replace = "type token_digest = Digestif.SHA256.t\n";
        };
      ];
    forges =
      "let forged : Seuil.token_digest = Digestif.SHA256.of_raw_string \
       (String.make 32 'a')";
    refused_because = "but an expression was expected of type";
    defeats = (fun text -> List.mem "token_digest" (Signature.abstract_types text));
    packages = Some Compile_fixture.packages;
  }

let all =
  [
    representation_exposed;
    constructor_exported;
    denial_cause_revealed;
    denial_reason_exported;
    plaintext_secret_exported;
    token_digest_plaintext_exported;
    token_digest_representation_exposed;
  ]

(* --- the removals a run, rather than a compiler, tells apart --------------- *)

type driven = {
  removal : string;
  guarantee : Seuil_mutation.Guarantee.t option;
  removes : edit list;
  drives : string;
}

(* A consumer of the library, compiled and run rather than type-checked. It
   drives the administrative flag's two failure modes: an administrator holding
   a role in the container is denied a resource classified above
   [administrative_role] — the flag raises the role, it does not reach past it
   — and denied an unclassified one (Law #4). Both denials are the guarantee;
   either grant is its removal. *)
let administrative_flag_driver =
  {ocaml|
module Member = struct
  type t = { member_id : string; global_administrator : bool }
  type id = string
  let id m = m.member_id
  let is_global_administrator m = m.global_administrator
end

module Project = struct
  type t = { project_id : string; organisation : string; needs : int option }
  type id = string
  type container_id = string
  type role = int
  let id p = p.project_id
  let container p = p.organisation
  let compare_role = Int.compare
  let administrative_role = 3
  let required_role p = p.needs
end

module Example_guard = Seuil.Guard (Member) (Project) ()

let administrator = { Member.member_id = "ada"; global_administrator = true }
let roles _ _ = Some 1
let resource_role _ _ = None
let eligible _ _ = Ok (Some { Seuil.from = -. max_float; until = max_float })
let excluded _ _ = Ok false

let denied resource =
  match
    Example_guard.decide ~now:0.
      { Example_guard.subject = administrator; resource; roles; resource_role; eligible; excluded }
  with
  | Ok _ -> false
  | Error _ -> true

let () =
  let out_of_reach =
    { Project.project_id = "vault"; organisation = "acme"; needs = Some 4 }
  in
  let unclassified =
    { Project.project_id = "unfiled"; organisation = "acme"; needs = None }
  in
  if denied out_of_reach && denied unclassified then exit 0 else exit 1
|ocaml}

(* The flag, turned into a short-circuit grant: the administrator is authorized
   before the role comparison is reached, so both cases the driver checks are
   granted. The edit compiles, which is what Law #7 asks of a mutation, and no
   reader of the interface can see it — which is why it is driven. *)
let flag_short_circuits_the_decision =
  {
    removal = "administrative-flag-short-circuits-the-decision";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  let granted request =\n";
          replace =
            "  let granted request =\n\
            \    if S.is_global_administrator request.subject then true\n\
            \    else\n";
        };
      ];
    drives = administrative_flag_driver;
  }

(* A consumer of the library, compiled and run rather than type-checked. It
   drives what no reader of a signature and no compiler can see: that an
   identifier nothing is registered under costs the same derivation a
   registered one does, and that the two refusals are one value. Two removals
   are killed by it, because both are ways for a denial class to become
   visible in what the caller is handed or in what it cost. *)
let collapsing_projection_driver =
  {ocaml|
let parameters =
  match Seuil.parameters ~attempts:3 ~window:60. ~cool_down:1. () with
  | Ok parameters -> parameters
  | Error _ -> exit 2

let stored =
  match Seuil.hash_password parameters ~salt:"a-unique-salt" ~password:"correct horse" with
  | Ok hash -> hash
  | Error _ -> exit 2

module Directory = struct
  type subject = string
  let lookup identifier = if identifier = "ada" then Some ("ada", stored) else None
end

module Login = Seuil.Password (Directory)

let attempt identifier =
  let guard =
    match Login.create ~now:(fun () -> 1000.) parameters with
    | Ok guard -> guard
    | Error _ -> exit 2
  in
  let outcome = Login.authenticate guard ~identifier ~attempt_key:identifier ~password:"wrong" in
  (outcome, Login.derivations guard)

let () =
  match (attempt "ada", attempt "ghost") with
  | (Error invalid, registered), (Error unknown, absent) ->
    if invalid = unknown && registered = absent && registered = 1 then exit 0
    else exit 1
  | _ -> exit 1
|ocaml}

(* The unknown identifier, answered before the derivation. The value the caller
   receives is untouched — it is the same collapsed refusal — so nothing that
   compares refusals can see this. What changes is what the attempt cost, which
   is the channel criterion 4 closes. *)
let unknown_identifier_returns_early =
  {
    removal = "unknown-identifier-returns-early";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    let registered = C.lookup identifier in\n";
          replace =
            "    match C.lookup identifier with\n\
            \    | None ->\n\
            \      refuse t Reason.Unknown_subject\n\
            \    | Some _ ->\n\
            \    let registered = C.lookup identifier in\n";
        };
      ];
    drives = collapsing_projection_driver;
  }

(* The projection, made to read the cause it exists to discard: the variant is
   still one constructor and the record still has two fields, so every reader
   in the suite reports the interface unchanged — and the duration a caller is
   handed now says which class it was. *)
let retry_after_varies_with_the_denial_class =
  {
    removal = "retry-after-varies-with-the-denial-class";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "let collapse ~cool_down cause = { denied = denial cause; \
             retry_after = cool_down }\n";
          replace =
            "let collapse ~cool_down (cause : Reason.cause) =\n\
            \  {\n\
            \    denied = denial cause;\n\
            \    retry_after =\n\
            \      (match cause with\n\
            \      | Reason.Unknown_subject -> cool_down *. 2.\n\
            \      | _ -> cool_down);\n\
            \  }\n";
        };
      ];
    drives = collapsing_projection_driver;
  }

(* A consumer of the in-memory failure-counter reference, compiled and run.
   It drives two forbidden removals by name, neither of which any
   reader of the interface can see, since both leave every declaration and
   every constructor list exactly as shipped: a counter value that wraps or
   resets past the threshold — which clears a lockout, the fail-closed
   violation Law #4 names — and pressure on the live-key bound evicting a row
   still inside its lockout window. The driver exits zero while both
   guarantees hold and non-zero when either is gone. *)
let failure_counter_driver =
  {ocaml|
let parameters =
  match Seuil.parameters ~iterations:1024 ~attempts:3 ~window:60. ~cool_down:1. () with
  | Ok parameters -> parameters
  | Error _ -> exit 2

module Counters = Seuil.Memory_failure_counters (struct let live_key_bound = 2 end) ()

let now = 1_000.
let record identifier = Counters.record_failure identifier ~now parameters
let locked_out identifier =
  match Counters.standing identifier ~now parameters with
  | Ok Seuil.Threshold_reached -> true
  | _ -> false

let () =
  (* Three failures reach the threshold; a fourth must leave it there. *)
  let _ = record "ada" in
  let _ = record "ada" in
  let _ = record "ada" in
  let fourth = record "ada" in
  let saturated =
    (match fourth with Ok Seuil.Threshold_reached -> true | _ -> false)
    && locked_out "ada"
  in
  (* The table is at its bound of two with both rows live: a third identifier
     is admitted by evicting the oldest row, and the table stays at two. *)
  let _ = record "bob" in
  let admitted =
    match record "carol" with Ok Seuil.Attempts_remain -> true | _ -> false
  in
  let bounded = Counters.live_keys () = 2 in
  (* [reserve] counts the attempt it admits: with three allowed, the fourth
     reservation against one key is refused. *)
  let reserves =
    List.map
      (fun () ->
        match Counters.reserve "dave" ~now parameters with
        | Ok Seuil.Attempts_remain -> true
        | _ -> false)
      [ (); (); (); () ]
  in
  let reserved = reserves = [ true; true; true; false ] in
  if saturated && admitted && bounded && reserved then exit 0 else exit 1
|ocaml}

(* Saturation, replaced by a reset past the threshold — the shape a wrapping
   counter takes once it is small enough to observe. The type is unchanged
   and every constructor list is as shipped; what goes is "at or past the
   threshold the identifier stays locked out until its window elapses". *)
let counter_value_resets_past_the_threshold =
  {
    removal = "counter-value-resets-past-the-threshold";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "          let failures = min (row.failures + 1) threshold in\n";
          replace =
            "          let failures = if row.failures + 1 > threshold then 1 else \
             row.failures + 1 in\n";
        };
      ];
    drives = failure_counter_driver;
  }

(* The eviction of the oldest row, taken away: pressure on a full table no
   longer makes room, so the table grows past its bound. Nothing a reader of
   the interface sees changes; what goes is "a table full of attacker-chosen
   keys cannot lock out a legitimate key". *)
let bound_pressure_stops_evicting =
  {
    removal = "bound-pressure-stops-evicting";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "      while Hashtbl.length table >= bound && \
             evict_oldest_unlocked ~threshold do\n\
            \        ()\n\
            \      done\n";
          replace = "      ()\n";
        };
      ];
    drives = failure_counter_driver;
  }

(* A consumer of the in-memory reference at a bound of two and a
   threshold of three: a locked row must survive a newcomer finding the table
   full, a table of locked rows must refuse the newcomer rather than grow, and
   a megabyte key must not be held as given. Exits zero while all three hold. *)
let lockout_flood_driver =
  {ocaml|
let parameters =
  match Seuil.parameters ~iterations:1024 ~attempts:3 ~window:60. ~cool_down:1. () with
  | Ok parameters -> parameters
  | Error _ -> exit 2

module Counters = Seuil.Memory_failure_counters (struct let live_key_bound = 2 end) ()

let now = 1_000.
let record key = Counters.record_failure key ~now parameters
let locked key = match Counters.standing key ~now parameters with Ok Seuil.Threshold_reached -> true | _ -> false

let () =
  for _ = 1 to 3 do ignore (record "victim") done;
  ignore (record "bob");
  ignore (record "carol");
  let survives = locked "victim" && Counters.failures "victim" = Some 3 in
  (* Both rows locked: a newcomer finds no room to give. *)
  for _ = 1 to 3 do ignore (record "carol") done;
  let refused = record "dave" = Error Seuil.Live_key_bound in
  let bounded = Counters.live_keys () = 2 && Counters.failures "dave" = None in
  if survives && refused && bounded then exit 0 else exit 1
|ocaml}

let attempt_key_driver =
  {ocaml|
let parameters =
  match Seuil.parameters ~iterations:1024 ~attempts:3 ~window:60. ~cool_down:1. () with
  | Ok parameters -> parameters
  | Error _ -> exit 2

module Counters = Seuil.Memory_failure_counters (struct let live_key_bound = 64 end) ()

let () =
  for n = 1 to 10 do
    ignore (Counters.record_failure (string_of_int n ^ String.make 1_000_000 'k') ~now:0. parameters)
  done;
  let words = Obj.reachable_words (Obj.repr (module Counters : Seuil.FAILURE_COUNTER_STORAGE with type attempt_key = string)) in
  let distinct = Counters.failures (string_of_int 1 ^ String.make 1_000_000 'k') = Some 1 && Counters.live_keys () = 10 in
  if words < 100_000 && distinct then exit 0 else exit 1
|ocaml}

let attempt_key_collision_driver =
  {ocaml|
let parameters =
  match Seuil.parameters ~iterations:1024 ~attempts:3 ~window:60. ~cool_down:1. () with
  | Ok parameters -> parameters
  | Error _ -> exit 2

module Counters = Seuil.Memory_failure_counters (struct let live_key_bound = 64 end) ()

let () =
  let long = String.make 1_000 'p' in
  let digest = Digestif.SHA256.(to_raw_string (digest_string long)) in
  ignore (Counters.record_failure long ~now:0. parameters);
  ignore (Counters.record_failure ("k:" ^ digest) ~now:0. parameters);
  ignore (Counters.record_failure digest ~now:0. parameters);
  if Counters.failures long = Some 1 && Counters.failures ("k:" ^ digest) = Some 1
     && Counters.failures digest = Some 1 && Counters.live_keys () = 3
  then exit 0 else exit 1
|ocaml}

(* The lock guard of eviction, removed: pressure evicts the oldest row
   whether or not it is at its lockout threshold, so flooding the table with
   other keys unlocks a locked principal. *)
let locked_row_evictable =
  {
    removal = "locked-row-evictable";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "          if row.failures >= threshold then begin\n";
          replace = "          if false then begin\n";
        };
      ];
    drives = lockout_flood_driver;
  }

(* The refusal of a newcomer at a table of locked rows, removed: the table
   grows past its bound instead. *)
let locked_table_admits_past_the_bound =
  {
    removal = "locked-table-admits-past-the-bound";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "    if (not (Hashtbl.mem table attempt_key)) && Hashtbl.length table >= bound then\n\
            \      Error Live_key_bound\n";
          replace = "    if false then Error Live_key_bound\n";
        };
      ];
    drives = lockout_flood_driver;
  }

(* The length cap on attempt keys, removed: a huge principal is held as
   given. *)
let attempt_key_length_uncapped =
  {
    removal = "attempt-key-length-uncapped";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  if String.length key <= max_attempt_key_length then \"k:\" ^ key\n";
          replace = "  if true then \"k:\" ^ key\n";
        };
      ];
    drives = attempt_key_driver;
  }

(* The tag separating the two key forms, removed: a digest-form key and a short
   key spelling that digest share a row. *)
let attempt_key_forms_not_separated =
  {
    removal = "attempt-key-forms-not-separated";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  else \"d:\" ^ sha256_raw key\n";
          replace = "  else \"k:\" ^ sha256_raw key\n";
        };
      ];
    drives = attempt_key_collision_driver;
  }

(* The atomic reservation, made to admit without counting: the check still
   happens, but nothing is recorded, so every concurrent or sequential
   attempt reads "attempts remain" and the expensive check runs N times
   rather than K. *)
let reserve_admits_without_counting =
  {
    removal = "reserve-admits-without-counting";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "            Hashtbl.replace table attempt_key { row with failures = \
             row.failures + 1 };\n";
          replace = "            ();\n";
        };
      ];
    drives = failure_counter_driver;
  }

(* A consumer of [Seuil.Password] driving two call-site guarantees that no
   store-level driver can see: the reservation is taken, and
   counted, before the expensive check, and a success refunds it. One key is
   failed three times and must then refuse the correct password (the
   reservation counted the failures); another succeeds five times with
   three attempts allowed and must never be refused (each success refunded). *)
let password_reservation_driver =
  {ocaml|
let parameters =
  match Seuil.parameters ~attempts:3 ~window:60. ~cool_down:1. () with
  | Ok parameters -> parameters
  | Error _ -> exit 2

let stored =
  match Seuil.hash_password parameters ~salt:"a-unique-salt" ~password:"correct horse" with
  | Ok hash -> hash
  | Error _ -> exit 2

module Directory = struct
  type subject = string
  let lookup identifier = if identifier = "ada" then Some ("ada", stored) else None
end

module Login = Seuil.Password (Directory)

let guard =
  match Login.create ~now:(fun () -> 1000.) parameters with
  | Ok guard -> guard
  | Error _ -> exit 2

let attempt key password =
  Login.authenticate guard ~identifier:"ada" ~attempt_key:key ~password

let () =
  for _ = 1 to 3 do ignore (attempt "failing" "wrong") done;
  let locked = match attempt "failing" "correct horse" with Error _ -> true | Ok _ -> false in
  let refunded =
    List.for_all
      (fun () -> match attempt "succeeding" "correct horse" with Ok _ -> true | Error _ -> false)
      [ (); (); (); (); () ]
  in
  if locked && refunded then exit 0 else exit 1
|ocaml}

(* The reservation at the password call site, replaced by a read of the
   standing: the check still happens, nothing is counted, so failed attempts
   never accumulate and the lockout never arrives. *)
let password_reserve_replaced_by_a_read =
  {
    removal = "password-reserve-replaced-by-a-read";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    match F.reserve attempt_key ~now t.parameters with\n";
          replace = "    match F.standing attempt_key ~now t.parameters with\n";
        };
      ];
    drives = password_reservation_driver;
  }

(* The success refund, taken away: every success keeps its reservation, so a
   legitimate user is locked out by their own successful logins. *)
let password_success_refund_removed =
  {
    removal = "password-success-refund-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "    match F.reset attempt_key with\n\
            \    | Ok () | Error (Live_key_bound | Counters_unavailable) -> ()\n";
          replace = "    ignore attempt_key\n";
        };
      ];
    drives = password_reservation_driver;
  }

(* A consumer of [Seuil.ssh_authenticate] driving the same two guarantees at
   its call site. Real keys and signatures come from [ssh-keygen] through the
   stdlib alone (the driver links no [unix]). A principal failed three times
   against a key that is not active must then refuse a valid signature; a
   principal presenting a valid signature five times must never be refused and
   must leave no row behind. *)
let ssh_reservation_driver =
  {ocaml|
let parameters =
  match Seuil.parameters ~attempts:3 ~window:60. ~cool_down:1. () with
  | Ok parameters -> parameters
  | Error _ -> exit 2

let namespace = "seuil-mutation-driver"

let dir =
  let file = Filename.temp_file "seuil-driver" "" in
  Sys.remove file;
  Sys.mkdir file 0o700;
  file

let run argv = if Sys.command (String.concat " " (List.map Filename.quote argv) ^ " >/dev/null 2>&1") <> 0 then exit 2

let read path =
  let ic = open_in_bin path in
  let s = really_input_string ic (in_channel_length ic) in
  close_in ic; s

let keypair name =
  let path = Filename.concat dir name in
  run [ "ssh-keygen"; "-t"; "ed25519"; "-f"; path; "-N"; ""; "-q"; "-C"; name ];
  path, String.trim (read (path ^ ".pub"))

let key_a, pub_a = keypair "a"
let _, pub_b = keypair "b"

module Challenges = struct
  type binding = string
  type challenge_ref = int
  type row = { digest : Seuil.token_digest; binding : binding; expiry : float; mutable consumed : bool }

  let table : (int, row) Hashtbl.t = Hashtbl.create 8
  let next = ref 0

  let insert ~digest ~binding ~issued_at:_ ~expiry =
    incr next;
    Hashtbl.replace table !next { digest; binding; expiry; consumed = false };
    !next

  let find digest =
    Hashtbl.fold
      (fun r row found ->
        match found with
        | Some _ -> found
        | None -> if row.digest = digest then Some (r, row.binding, row.digest) else None)
      table None

  let expiry r = Option.map (fun row -> row.expiry) (Hashtbl.find_opt table r)

  let consume_challenge r =
    match Hashtbl.find_opt table r with
    | Some row when not row.consumed -> row.consumed <- true; Seuil.Consumed
    | _ -> Seuil.Not_consumed
end

module Issuing = Seuil.Challenge (Seuil.Namespace) (Challenges)
let challenges =
  (module Challenges : Seuil.CHALLENGE_ISSUANCE_STORAGE
    with type binding = string and type challenge_ref = int)

(* A fresh challenge per request, signed by [key_a]: the signed data is the
   challenge itself, so a request cannot reuse an earlier one's. *)
let fresh_request () =
  let data = (Issuing.issue ~now:(fun () -> 0.) ~binding:namespace ~ttl:120. |> Result.get_ok) in
  let data_path = Filename.concat dir "data" in
  let oc = open_out_bin data_path in
  output_string oc data; close_out oc;
  (try Sys.remove (data_path ^ ".sig") with Sys_error _ -> ());
  run [ "ssh-keygen"; "-Y"; "sign"; "-f"; key_a; "-n"; namespace; data_path ];
  data, read (data_path ^ ".sig")

module Counters = Seuil.Memory_failure_counters (struct let live_key_bound = 8 end) ()
let counters = (module Counters : Seuil.FAILURE_COUNTER_STORAGE with type attempt_key = string)

let ssh_keygen =
  let rec find = function
    | [] -> exit 2
    | dir :: rest ->
      let candidate = Filename.concat dir "ssh-keygen" in
      if dir <> "" && Sys.file_exists candidate then candidate else find rest
  in
  find (String.split_on_char ':' (Sys.getenv "PATH"))

let attempt_with (data, signature) principal keys =
  Seuil.ssh_authenticate ~ssh_keygen ~counters ~challenges ~now:(fun () -> 0.) parameters ~namespace ~principal
    ~active_public_keys:keys ~signed_data:data ~signature

let attempt principal keys = attempt_with (fresh_request ()) principal keys

let () =
  for _ = 1 to 3 do ignore (attempt "failing" [ pub_b ]) done;
  let locked = match attempt "failing" [ pub_a ] with Error _ -> true | Ok () -> false in
  let refunded =
    List.for_all
      (fun () -> match attempt "succeeding" [ pub_a ] with Ok () -> true | Error _ -> false)
      [ (); (); (); (); () ]
    && Counters.failures "succeeding" = None
  in
  (* A captured request, replayed: the first presentation is genuine and must
     succeed, or the refusal after it proves nothing. *)
  let captured = fresh_request () in
  let first = match attempt_with captured "replayed" [ pub_a ] with Ok () -> true | Error _ -> false in
  let replay_refused = match attempt_with captured "replayed" [ pub_a ] with Error _ -> true | Ok () -> false in
  if locked && refunded && first && replay_refused then exit 0 else exit 1
|ocaml}

let ssh_reserve_replaced_by_a_read =
  {
    removal = "ssh-reserve-replaced-by-a-read";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  match F.reserve principal ~now parameters with\n";
          replace = "  match F.standing principal ~now parameters with\n";
        };
      ];
    drives = ssh_reservation_driver;
  }

let ssh_success_refund_removed =
  {
    removal = "ssh-success-refund-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "      (match F.reset principal with Ok () | Error (Live_key_bound | Counters_unavailable) -> ());\n";
          replace = "      ();\n";
        };
      ];
    drives = ssh_reservation_driver;
  }

(* A consumer of [Seuil.Challenge], compiled and run. It drives both halves
   of single-use consumption in one program, because both removals
   below share this one driver: a replayed challenge must stay denied, and a
   challenge consumed under the wrong binding must stay denied too, leaving
   the row untouched for the correct binding. Neither removal is visible to
   any signature reader — [lib/seuil.mli] does not change — and neither is
   safe to credit from a kill anywhere else in [lib/seuil.ml], because that
   module also carries the fail-closed guarantee (see
   [Seuil_mutation.Guarantee.By_driven_mutation]'s own reasoning). *)
let challenge_driver =
  {ocaml|
module Namespace = struct
  type t = string
  let same = String.equal
end

module Store = struct
  type binding = string
  type challenge_ref = int

  type row = { digest : Seuil.token_digest; binding : binding; expiry : float; mutable consumed : bool }

  let table : (challenge_ref, row) Hashtbl.t = Hashtbl.create 4
  let next = ref 0

  let insert ~digest ~binding ~issued_at:_ ~expiry =
    incr next;
    Hashtbl.replace table !next { digest; binding; expiry; consumed = false };
    !next

  let expiry challenge_ref = Option.map (fun row -> row.expiry) (Hashtbl.find_opt table challenge_ref)

  let find digest =
    Hashtbl.fold
      (fun challenge_ref row found ->
        match found with
        | Some _ -> found
        | None -> if row.digest = digest then Some (challenge_ref, row.binding, row.digest) else None)
      table None

  let consume_challenge challenge_ref =
    match Hashtbl.find_opt table challenge_ref with
    | None -> Seuil.Not_consumed
    | Some row ->
      if row.consumed then Seuil.Not_consumed
      else begin
        row.consumed <- true;
        Seuil.Consumed
      end
end

module Challenge = Seuil.Challenge (Namespace) (Store)

let denied = function Error Seuil.Denied -> true | Ok () -> false

(* The first, genuine consumption must succeed, or this proves nothing about
   the replay that follows it. *)
let replay_denied =
  let value = (Challenge.issue ~now:(fun () -> 0.) ~binding:"ns-a" ~ttl:120. |> Result.get_ok) in
  match Challenge.consume ~now:(fun () -> 0.) ~binding:"ns-a" value with
  | Error Seuil.Denied -> false
  | Ok () -> denied (Challenge.consume ~now:(fun () -> 0.) ~binding:"ns-a" value)

let binding_mismatch_denied =
  let value = (Challenge.issue ~now:(fun () -> 0.) ~binding:"ns-b" ~ttl:120. |> Result.get_ok) in
  denied (Challenge.consume ~now:(fun () -> 0.) ~binding:"ns-other" value)

(* The store above reads no clock, so only the library can refuse this one:
   issued at 0 with a ttl of 10, presented at exactly 10 and at 11. A fresh
   presentation at 9 must still succeed, or the refusals prove nothing. *)
let expiry_denied =
  let issue binding = (Challenge.issue ~now:(fun () -> 0.) ~binding ~ttl:10. |> Result.get_ok) in
  let at_expiry = issue "ns-c" and past_expiry = issue "ns-d" and before = issue "ns-e" in
  denied (Challenge.consume ~now:(fun () -> 10.) ~binding:"ns-c" at_expiry)
  && denied (Challenge.consume ~now:(fun () -> 11.) ~binding:"ns-d" past_expiry)
  && not (denied (Challenge.consume ~now:(fun () -> 9.) ~binding:"ns-e" before))

(* a store reporting, for the digest it was asked about, a row
   stored under another one. Only the library's own re-comparison of the
   stored digest can refuse it. *)
module Lying = struct
  include Store
  let find digest =
    Option.map (fun (r, b, _) -> (r, b, Seuil.hash_token "another challenge entirely")) (Store.find digest)
end

module Lying_challenge = Seuil.Challenge (Namespace) (Lying)

let stored_digest_rechecked =
  let value = (Challenge.issue ~now:(fun () -> 0.) ~binding:"ns-f" ~ttl:120. |> Result.get_ok) in
  denied (Lying_challenge.consume ~now:(fun () -> 0.) ~binding:"ns-f" value)
  && not (denied (Challenge.consume ~now:(fun () -> 0.) ~binding:"ns-f" value))

let () =
  if replay_denied && binding_mismatch_denied && expiry_denied && stored_digest_rechecked then exit 0
  else exit 1
|ocaml}

(* [Not_consumed], the guarded step's own report of "no transition happened",
   replaced by the same value a genuine success returns. A replayed challenge
   is then indistinguishable from a first, genuine consumption — exactly the
   defect the guarded step exists to close, reintroduced one layer up
   in the functor that issues and consumes it. *)
let single_use_challenge_replay_permitted =
  {
    removal = "single-use-challenge-replay-permitted";
    guarantee = Some Seuil_mutation.Guarantee.Single_use_challenge;
    removes =
      [
        {
          file = implementation_path;
          find = "            | Not_consumed -> Error Denied))\n";
          replace = "            | Not_consumed -> Ok ()))\n";
        };
      ];
    drives = challenge_driver;
  }

(* The binding-equality check, disabled outright: every consumption reaches
   the guarded storage step regardless of what binding was supplied, so a
   challenge issued under one binding is consumed under any other. *)
let single_use_challenge_binding_ignored =
  {
    removal = "single-use-challenge-binding-ignored";
    guarantee = Some Seuil_mutation.Guarantee.Single_use_challenge;
    removes =
      [
        {
          file = implementation_path;
          find = "      else if not (Binding.same stored_binding binding) then Error Denied\n";
          replace = "      else if false then Error Denied\n";
        };
      ];
    drives = challenge_driver;
  }

(* the expiry comparison, disabled — every challenge reaches the
   guarded step whatever the injected clock says. The driver's store reads no
   clock, so nothing but this comparison can refuse an expired challenge. *)
let challenge_expiry_ignored =
  {
    removal = "challenge-expiry-ignored";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "          if not (expiry_live ~now:(now ()) expiry) then Error Denied\n";
          replace = "          if false then Error Denied\n";
        };
      ];
    drives = challenge_driver;
  }

(* [ssh_authenticate]'s own consumption of the challenge, turned
   into an unconditional success: a captured signature over an issued
   challenge then verifies again and again. *)
let ssh_challenge_not_consumed =
  {
    removal = "ssh-challenge-not-consumed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "      try Ssh_challenge.consume ~now:(fun () -> now) ~binding:namespace signed_data with _ -> Error Denied\n";
          replace =
            "      try (ignore (Ssh_challenge.consume ~now:(fun () -> now) ~binding:namespace signed_data); Ok ()) with _ -> Error Denied\n";
        };
      ];
    drives = ssh_reservation_driver;
  }

(* a subject holding one token, expired, presented at the digest
   [bearer_authenticate] would find. The shipped comparison denies it — the
   row's expiry is compared against the injected clock, regardless of whether
   the row was ever deleted — so this driver exits 0 against the shipped
   library and 1 once the expiry comparison is removed. *)
let bearer_expiry_driver =
  {ocaml|
module Store = struct
  type subject = string
  type credential_ref = int

  type row = {
    digest : Seuil.token_digest;
    subject : subject;
    expiry : float;
    status : Seuil.credential_status;
  }

  let table : row list ref = ref []

  let register subject secret ~expiry ~status =
    table := { digest = Seuil.hash_token secret; subject; expiry; status } :: !table

  let lookup digest =
    List.find_opt (fun row -> row.digest = digest) !table
    |> Option.map (fun row -> (row.subject, row.digest, row.expiry, row.status))

  let revoke_credential (_ : subject) (_ : credential_ref) :
      (Seuil.revoked, Seuil.revoke_error) result =
    Error Seuil.Not_found

  let delete_expired ~before:(_ : float) : (int, Seuil.storage_error) result = Ok 0
end

let () = Store.register "ada" "expired-token-secret" ~expiry:100. ~status:Seuil.Active

let expired_token_denied =
  match Seuil.bearer_authenticate (module Store) ~now:(fun () -> 200.) "expired-token-secret" with
  | Error Seuil.Denied -> true
  | Ok _ -> false

let () = if expired_token_denied then exit 0 else exit 1
|ocaml}

(* Revocation: a subject holding one token, still live by
   expiry, whose row's own [credential_status] is [Inactive] — the shape a
   store that revokes {e in place} (leaving the row present) reports. The
   shipped comparison denies it, exactly as it denies an expired-but-present
   row, so this driver exits 0 against the shipped library and 1 once the
   status comparison is removed. *)
let bearer_revocation_driver =
  {ocaml|
module Store = struct
  type subject = string
  type credential_ref = int

  type row = {
    digest : Seuil.token_digest;
    subject : subject;
    expiry : float;
    status : Seuil.credential_status;
  }

  let table : row list ref = ref []

  let register subject secret ~expiry ~status =
    table := { digest = Seuil.hash_token secret; subject; expiry; status } :: !table

  let lookup digest =
    List.find_opt (fun row -> row.digest = digest) !table
    |> Option.map (fun row -> (row.subject, row.digest, row.expiry, row.status))

  let revoke_credential (_ : subject) (_ : credential_ref) :
      (Seuil.revoked, Seuil.revoke_error) result =
    Error Seuil.Not_found

  let delete_expired ~before:(_ : float) : (int, Seuil.storage_error) result = Ok 0
end

let () = Store.register "ada" "revoked-token-secret" ~expiry:1000. ~status:Seuil.Inactive

let revoked_token_denied =
  match Seuil.bearer_authenticate (module Store) ~now:(fun () -> 500.) "revoked-token-secret" with
  | Error Seuil.Denied -> true
  | Ok _ -> false

let () = if revoked_token_denied then exit 0 else exit 1
|ocaml}

(* The expiry comparison, dropped from the guard entirely: the digest still
   has to match, but nothing left compares [now] against the row's expiry, so
   a token whose row was never deleted authorizes long after it expired —
   exactly the "presence of a row turns a denial into a grant" outcome
   Law #4 and the expiry invariant forbid. *)
let expired_token_authorizes =
  {
    removal = "expired-token-authorizes";
    guarantee = Some Seuil_mutation.Guarantee.Revoked_eligibility_never_authorizes;
    removes =
      [
        {
          file = implementation_path;
          find =
            "  match found with\n\
            \  | Some subject when digest_ok && time_ok && status_ok -> Ok subject\n\
            \  | _ -> Error Denied\n";
          replace =
            "  match found with\n\
            \  | Some subject when digest_ok && status_ok -> Ok subject\n\
            \  | _ -> Error Denied\n";
        };
      ];
    drives = bearer_expiry_driver;
  }

(* The status comparison, dropped from the guard entirely: the digest still
   has to match and expiry is still compared, but nothing left checks whether
   the row [lookup] found is [Active], so a credential a store reports
   [Inactive] — revoked, but still present in the row [lookup] hands back —
   authorizes anyway. This is the exact defect the previous attempt's review
   named: revocation-safety for the bearer-token path depending entirely on a
   storage implementation's own convention of excluding inactive rows from
   [lookup], rather than on a check this library performs itself. *)
let revoked_token_authorizes =
  {
    removal = "revoked-token-authorizes";
    guarantee = Some Seuil_mutation.Guarantee.Revoked_eligibility_never_authorizes;
    removes =
      [
        {
          file = implementation_path;
          find =
            "  match found with\n\
            \  | Some subject when digest_ok && time_ok && status_ok -> Ok subject\n\
            \  | _ -> Error Denied\n";
          replace =
            "  match found with\n\
            \  | Some subject when digest_ok && time_ok -> Ok subject\n\
            \  | _ -> Error Denied\n";
        };
      ];
    drives = bearer_revocation_driver;
  }

(* A consumer of [Seuil.Password], compiled and run. It drives this new invariant: the attempt key the lockout counter is addressed by is
   never derived from the submitted identifier. Two distinct attempt keys
   submitted against the very same identifier are driven independently — one
   ("key-one") to its threshold, wrong password, three times — and then a
   fresh attempt under the other ("key-two"), correct password, is made. No
   reader of [lib/seuil.mli] can see whether the store underneath was keyed
   on [attempt_key] or on [identifier]; only running it can. *)
let attempt_key_derived_from_identifier_driver =
  {ocaml|
let parameters =
  match Seuil.parameters ~attempts:3 ~window:60. ~cool_down:1. () with
  | Ok parameters -> parameters
  | Error _ -> exit 2

let stored =
  match Seuil.hash_password parameters ~salt:"a-unique-salt" ~password:"correct horse" with
  | Ok hash -> hash
  | Error _ -> exit 2

module Directory = struct
  type subject = string
  let lookup identifier = if identifier = "ada" then Some ("ada", stored) else None
end

module Login = Seuil.Password (Directory)

let guard =
  match Login.create ~now:(fun () -> 1000.) parameters with
  | Ok guard -> guard
  | Error _ -> exit 2

let () =
  for _ = 1 to 3 do
    ignore (Login.authenticate guard ~identifier:"ada" ~attempt_key:"key-one" ~password:"wrong")
  done;
  match Login.authenticate guard ~identifier:"ada" ~attempt_key:"key-two" ~password:"correct horse" with
  | Ok _ -> exit 0
  | Error _ -> exit 1
|ocaml}

(* [authenticate]'s own store key, replaced at its one call site by the
   submitted [identifier]: every downstream call into [locked_out],
   [reserve] and [reset] (inside {!attempt}, which receives whichever
   value [authenticate] hands it) is keyed on [identifier] instead of the
   caller-supplied [attempt_key], collapsing every attempt key submitted for
   one identifier onto a single row. The interface is untouched —
   [attempt_key] is still the label [authenticate] takes — so nothing that
   reads a signature can see this; only the driver above can. *)
let attempt_key_derived_from_identifier =
  {
    removal = "attempt-key-derived-from-identifier";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "      if reserved t ~attempt_key ~now then attempt t ~identifier ~attempt_key ~password\n\
            \      else refuse t Reason.Locked_out\n";
          replace =
            "      if reserved t ~attempt_key:identifier ~now then attempt t ~identifier \
             ~attempt_key:identifier ~password\n\
            \      else refuse t Reason.Locked_out\n";
        };
      ];
    drives = attempt_key_derived_from_identifier_driver;
  }

(* A consumer of the library, compiled and run. It drives this
   invariant: a resource-level role assigned lower than the container role
   never lowers the effective role. A high container role (5) and a low
   resource-level role (1), over a resource that requires exactly the
   container role — granted only if the low resource assignment is not
   allowed to pull the effective role back down to it. *)
let resource_role_lowers_the_container_role_driver =
  {ocaml|
module Member = struct
  type t = { member_id : string; global_administrator : bool }
  type id = string
  let id m = m.member_id
  let is_global_administrator m = m.global_administrator
end

module Project = struct
  type t = { project_id : string; organisation : string; needs : int option }
  type id = string
  type container_id = string
  type role = int
  let id p = p.project_id
  let container p = p.organisation
  let compare_role = Int.compare
  let administrative_role = 3
  let required_role p = p.needs
end

module Example_guard = Seuil.Guard (Member) (Project) ()

let subject = { Member.member_id = "bob"; global_administrator = false }
let resource = { Project.project_id = "atlas"; organisation = "acme"; needs = Some 5 }
let roles _ _ = Some 5
let resource_role _ _ = Some 1
let eligible _ _ = Ok (Some { Seuil.from = -. max_float; until = max_float })
let excluded _ _ = Ok false

let () =
  match
    Example_guard.decide ~now:0. { Example_guard.subject; resource; roles; resource_role; eligible; excluded }
  with
  | Ok _ -> exit 0
  | Error _ -> exit 1
|ocaml}

(* [raise_by_resource]'s own "whichever role is greater" comparison, replaced
   by "the resource role, whenever one is assigned" — example application's old downward
   override, reintroduced. The edit compiles, which is what Law #7 asks of a
   mutation, and it leaves every declaration this suite reads untouched: the
   signature still names [resource_role] exactly where it did, so only the
   driver above can see the guarantee is gone. *)
let resource_role_lowers_the_container_role =
  {
    removal = "resource-role-lowers-the-container-role";
    guarantee = Some Seuil_mutation.Guarantee.Monotone_role_resolution;
    removes =
      [
        {
          file = implementation_path;
          find =
            "      Some (if R.compare_role resource_role container_role > 0 then resource_role else container_role)\n";
          replace = "      Some resource_role\n";
        };
      ];
    drives = resource_role_lowers_the_container_role_driver;
  }

(* A consumer of [Seuil.exclusion], compiled and run. A missing actor and an
   empty reason code must each be refused with their own typed error. *)
let exclusion_mandatory_field_driver =
  {ocaml|
let missing_actor_rejected =
  match Seuil.exclusion ~revoked_by:"" ~reason_code:"policy-violation" with
  | Error Seuil.Missing_actor -> true
  | _ -> false

let empty_reason_code_rejected =
  match Seuil.exclusion ~revoked_by:"ada" ~reason_code:"" with
  | Error Seuil.Empty_reason_code -> true
  | _ -> false

let () = if missing_actor_rejected && empty_reason_code_rejected then exit 0 else exit 1
|ocaml}

(* The two mandatory-field checks, removed outright: the smart constructor
   now succeeds unconditionally, so a missing actor and an empty reason code
   both construct a record instead of being refused — exactly the
   unattributed exclusion these criteria forbid. The interface is
   untouched — [exclusion] is still abstract and [Seuil.exclusion] is still
   the only constructor named — so no reader of a signature can see this;
   only the driver above can. *)
let exclusion_mandatory_field_check_removed =
  {
    removal = "exclusion-mandatory-field-check-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "let exclusion ~revoked_by ~reason_code =\n\
            \  if revoked_by = \"\" then Error Missing_actor\n\
            \  else if reason_code = \"\" then Error Empty_reason_code\n\
            \  else Ok { revoked_by; reason_code }\n";
          replace = "let exclusion ~revoked_by ~reason_code = Ok { revoked_by; reason_code }\n";
        };
      ];
    drives = exclusion_mandatory_field_driver;
  }

(* A consumer of the library, compiled and run. It drives this
   required mutant: an administrative-flagged subject,
   holding no direct role at all, is denied by an active exclusion on the
   resource — the only way this request could ever be granted is through the
   flag raising the effective container role, so a grant here can only mean
   the exclusion stage was never consulted before the role stage decided. *)
let exclusion_stage_reordered_after_role_comparison_driver =
  {ocaml|
module Member = struct
  type t = { member_id : string; global_administrator : bool }
  type id = string
  let id m = m.member_id
  let is_global_administrator m = m.global_administrator
end

module Project = struct
  type t = { project_id : string; organisation : string; needs : int option }
  type id = string
  type container_id = string
  type role = int
  let id p = p.project_id
  let container p = p.organisation
  let compare_role = Int.compare
  let administrative_role = 3
  let required_role p = p.needs
end

module Example_guard = Seuil.Guard (Member) (Project) ()

let subject = { Member.member_id = "carol"; global_administrator = true }
let resource = { Project.project_id = "atlas"; organisation = "acme"; needs = Some 1 }
let roles _ _ = None
let resource_role _ _ = None
let eligible _ _ = Ok (Some { Seuil.from = -. max_float; until = max_float })
let excluded _ _ = Ok true

let () =
  match
    Example_guard.decide ~now:0. { Example_guard.subject; resource; roles; resource_role; eligible; excluded }
  with
  | Error Seuil.Denied -> exit 0
  | Ok _ -> exit 1
|ocaml}

(* [decide]'s own stage order, inverted: role comparison is evaluated first,
   and the exclusion is consulted only when the role stage already denies —
   so a request the role stage alone would grant reaches an [Ok] without
   [is_excluded] ever having been called. Every declaration this suite reads
   is untouched — the exported signature still names [excluded] exactly
   where it did — so only the driver above can see the guarantee is gone. *)
let exclusion_stage_reordered_after_role_comparison =
  {
    removal = "exclusion-stage-reordered-after-role-comparison";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "      if not (eligible_at ~now record) then Error (denial Reason.Ineligible_grant)\n\
            \      else (\n\
            \        match is_excluded request with\n\
            \        | Error Storage_unavailable -> Error Denied\n\
            \        | Ok true -> Error (denial Reason.Excluded_subject)\n\
            \        | Ok false -> decide_by_role request)\n";
          replace =
            "      if not (eligible_at ~now record) then Error (denial Reason.Ineligible_grant)\n\
            \      else (\n\
            \        match decide_by_role request with\n\
            \        | Ok _ as granted -> granted\n\
            \        | Error _ -> (\n\
            \          match is_excluded request with\n\
            \          | Error Storage_unavailable -> Error Denied\n\
            \          | Ok true -> Error (denial Reason.Excluded_subject)\n\
            \          | Ok false -> decide_by_role request))\n";
        };
      ];
    drives = exclusion_stage_reordered_after_role_comparison_driver;
  }

(* A consumer of [Seuil.invitation_grant], compiled and run. It drives this required mutant (criterion 6): the deny-on-unknown-role branch,
   removed. *)
let invitation_unknown_role_denial_driver =
  {ocaml|
let resolve_role = function "editor" -> Some [ "posts:read" ] | _ -> None

let invitation =
  {
    Seuil.token_digest = Seuil.hash_token "irrelevant-to-this-driver";
    expires_at = 1000.;
    role_name = "ghost";
    scopes = [ "posts:read" ];
  }

let () =
  match Seuil.invitation_grant ~resolve_role ~now:0. invitation with
  | Error Seuil.Unknown_role -> exit 0
  | _ -> exit 1
|ocaml}

(* [invitation_grant]'s own [None -> Error Unknown_role] branch, removed: an
   unresolvable role now grants the invitation's named scopes back to
   themselves (the intersection of a list with itself), instead of being
   denied. The edit compiles, and it leaves every declaration this suite
   reads untouched — [Unknown_role] is still a constructor of
   [invitation_error], still reachable from elsewhere — so only the driver
   above can see the guarantee is gone. *)
let invitation_unknown_role_denial_removed =
  {
    removal = "invitation-unknown-role-denial-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "    match (try resolve_role invitation.role_name with _ -> None) with\n\
            \    | None -> Error Unknown_role\n\
            \    | Some baseline -> Ok (effective_scopes ~granted:invitation.scopes ~baseline)\n";
          replace =
            "    match (try resolve_role invitation.role_name with _ -> None) with\n\
            \    | None ->\n\
            \      Ok (effective_scopes ~granted:invitation.scopes ~baseline:invitation.scopes)\n\
            \    | Some baseline -> Ok (effective_scopes ~granted:invitation.scopes ~baseline)\n";
        };
      ];
    drives = invitation_unknown_role_denial_driver;
  }

(* A consumer of [Seuil.authorize], compiled and run. It drives this required mutant: the [Pending] short-circuit removed, so the
   decision thunk is called unconditionally. The thunk here returns [Ok 1]
   unconditionally: against the shipped library a [Pending] status must
   never even call it, so the outcome is [Error Subject_pending]; against
   the mutant, the thunk is called and its [Ok 1] passes straight through. *)
let subject_pending_check_driver =
  {ocaml|
let () =
  match Seuil.authorize ~status:Seuil.Pending (fun () -> Ok 1) with
  | Error Seuil.Subject_pending -> exit 0
  | _ -> exit 1
|ocaml}

(* [authorize]'s own [Pending] short-circuit, removed: the status is
   ignored and the decision thunk is called regardless, so a [Pending]
   subject's request now reaches whatever the thunk itself answers instead
   of being denied before it is ever consulted. The edit compiles and
   leaves every declaration list this suite reads untouched — [authorize]'s
   exported type is unchanged — so only the driver above can see the
   guarantee is gone. *)
let subject_pending_check_removed =
  {
    removal = "subject-pending-check-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "let authorize ~status decide =\n\
            \  match status with\n\
            \  | Pending -> Error Subject_pending\n\
            \  | Validated -> (\n\
            \    match decide () with\n\
            \    | Ok a -> Ok a\n\
            \    | Error d -> Error (Guard_denied d))\n";
          replace =
            "let authorize ~status:_ decide =\n\
            \  match decide () with\n\
            \  | Ok a -> Ok a\n\
            \  | Error d -> Error (Guard_denied d)\n";
        };
      ];
    drives = subject_pending_check_driver;
  }

(* A consumer of the library, compiled and run. It drives this
   obligation-matrix referent for [Unclassified_resource_denied]: a subject
   holding no role at all, over a resource that names no required role, is
   denied — the fail-closed default [granted] answers with when a resource
   carries no classification to compare against. *)
let unclassified_resource_authorized_by_default_driver =
  {ocaml|
module Member = struct
  type t = { member_id : string; global_administrator : bool }
  type id = string
  let id m = m.member_id
  let is_global_administrator m = m.global_administrator
end

module Project = struct
  type t = { project_id : string; organisation : string; needs : int option }
  type id = string
  type container_id = string
  type role = int
  let id p = p.project_id
  let container p = p.organisation
  let compare_role = Int.compare
  let administrative_role = 3
  let required_role p = p.needs
end

module Example_guard = Seuil.Guard (Member) (Project) ()

let subject = { Member.member_id = "eve"; global_administrator = false }
let unclassified = { Project.project_id = "unfiled"; organisation = "acme"; needs = None }
let roles _ _ = None
let resource_role _ _ = None
let eligible _ _ = Ok (Some { Seuil.from = -. max_float; until = max_float })
let excluded _ _ = Ok false

let () =
  match
    Example_guard.decide ~now:0.
      { Example_guard.subject; resource = unclassified; roles; resource_role; eligible; excluded }
  with
  | Error Seuil.Denied -> exit 0
  | Ok _ -> exit 1
|ocaml}

(* [granted]'s own fail-closed default for an unclassified resource, flipped
   from [false] to [true]: the "no role held" branch is left exactly as
   shipped, so only the unclassified-resource branch this removal targets is
   touched. Law #8's own obligation matrix needs one concrete, checked-in,
   every-[runtest] referent for this guarantee. The per-change gate credits
   this precise removal instead of an arbitrary kill anywhere in [seuil]:
   it is named, applied to the shipped sources, compiled and run against a
   driver with both a positive control and a failing mutant. Mutaml's full
   generated surface remains available to the manual/nightly audit. *)
let unclassified_resource_authorized_by_default =
  {
    removal = "unclassified-resource-authorized-by-default";
    guarantee = Some Seuil_mutation.Guarantee.Unclassified_resource_denied;
    removes =
      [
        {
          file = implementation_path;
          find = "      | None, _ | Some _, None -> false)\n";
          replace = "      | None, _ -> true\n      | Some _, None -> false)\n";
        };
      ];
    drives = unclassified_resource_authorized_by_default_driver;
  }

(* A consumer of [Seuil.assertion_ceremony], compiled and run,
   driving the ceremony guarantees with real cryptography — a P-256
   key generated in the run, genuine ES256 signatures, challenges issued
   through [Seuil.Challenge]. It exits 0 only when a genuine assertion
   succeeds and every one of the following is refused with its own cause:
   an attacker's own signature, a missing one, a replay, an expired
   challenge, a challenge issued to another relying party, and a non-zero
   counter that does not exceed the stored one — while two zero counts (a
   synced passkey) still succeed. Each removal below takes exactly one of
   those refusals away, so each is killed by this one program. *)
let assertion_driver =
  {ocaml|
let relying_party = { Seuil.rp_id = "passkeys.example"; origin = "https://passkeys.example"; require_user_verification = false }

module Store = struct
  type binding = Seuil.relying_party
  type challenge_ref = int
  type row = { digest : Seuil.token_digest; binding : binding; expiry : float; mutable consumed : bool }

  let table : (int, row) Hashtbl.t = Hashtbl.create 8
  let next = ref 0

  let insert ~digest ~binding ~issued_at:_ ~expiry =
    incr next;
    Hashtbl.replace table !next { digest; binding; expiry; consumed = false };
    !next

  let find digest =
    Hashtbl.fold
      (fun r row found ->
        match found with
        | Some _ -> found
        | None -> if Seuil.token_matches digest row.digest then Some (r, row.binding, row.digest) else None)
      table None

  let expiry r = Option.map (fun row -> row.expiry) (Hashtbl.find_opt table r)

  let consume_challenge r =
    match Hashtbl.find_opt table r with
    | Some row when not row.consumed ->
      row.consumed <- true;
      Seuil.Consumed
    | _ -> Seuil.Not_consumed
end

module Challenge = Seuil.Challenge (Seuil.Relying_party) (Store)

let g = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)
let sha256 data = Digestif.SHA256.(to_raw_string (digest_string data))
let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

let base64url data =
  let n = String.length data in
  let out = Buffer.create 64 in
  let byte i = if i < n then Char.code data.[i] else 0 in
  let rec go i =
    if i < n then begin
      let t = (byte i lsl 16) lor (byte (i + 1) lsl 8) lor byte (i + 2) in
      for k = 0 to min 3 (n - i) do Buffer.add_char out alphabet.[(t lsr (18 - (6 * k))) land 63] done;
      go (i + 3)
    end
  in
  go 0;
  Buffer.contents out

let der_integer raw =
  let rec strip i = if i < String.length raw - 1 && raw.[i] = '\000' then strip (i + 1) else i in
  let i = strip 0 in
  let body = String.sub raw i (String.length raw - i) in
  let body = if Char.code body.[0] >= 0x80 then "\000" ^ body else body in
  "\002" ^ String.make 1 (Char.chr (String.length body)) ^ body

let der (r, s) =
  let c = der_integer r ^ der_integer s in
  "\048" ^ String.make 1 (Char.chr (String.length c)) ^ c

let key_pair () =
  let priv, pub = Mirage_crypto_ec.P256.Dsa.generate ~g () in
  (priv, Mirage_crypto_ec.P256.Dsa.pub_to_octets pub)

let priv, public_key = key_pair ()
let attacker, _ = key_pair ()

let assertion ?(signer = priv) ?(flags = "\001") ~challenge ~sign_count () =
  let client_data_json =
    Printf.sprintf {|{"type":"webauthn.get","challenge":"%s","origin":"%s"}|} (base64url challenge)
      relying_party.origin
  in
  let counter = Bytes.create 4 in
  Bytes.set_int32_be counter 0 (Int32.of_int sign_count);
  let authenticator_data = sha256 relying_party.rp_id ^ flags ^ Bytes.to_string counter in
  let signature =
    der
      (Mirage_crypto_ec.P256.Dsa.sign ~mask:(`Yes_with g) ~key:signer
         (sha256 (authenticator_data ^ sha256 client_data_json)))
  in
  { Seuil.client_data_json; authenticator_data; signature }

let issue ?(binding = relying_party) () = (Challenge.issue ~now:(fun () -> 0.) ~binding ~ttl:100. |> Result.get_ok)
let ceremony stored a now = Seuil.assertion_ceremony (module Store) relying_party { Seuil.public_key; sign_count = stored } a now
let ok = function Ok _ -> true | Error _ -> false
let is e = function Error e' -> e = e' | Ok _ -> false
let strict = { relying_party with require_user_verification = true }
let strict_ceremony a = Seuil.assertion_ceremony (module Store) strict { Seuil.public_key; sign_count = 5 } a 50.

let () =
  let verified = ok (strict_ceremony (assertion ~flags:"\005" ~challenge:(issue ()) ~sign_count:6 ())) in
  let unverified =
    is Seuil.User_not_verified (strict_ceremony (assertion ~flags:"\001" ~challenge:(issue ()) ~sign_count:6 ()))
  in
  let lax = ok (ceremony 5 (assertion ~flags:"\001" ~challenge:(issue ()) ~sign_count:6 ()) 50.) in
  let genuine = ok (ceremony 5 (assertion ~challenge:(issue ()) ~sign_count:6 ()) 50.) in
  let forged = is Seuil.Signature_mismatch (ceremony 5 (assertion ~signer:attacker ~challenge:(issue ()) ~sign_count:6 ()) 50.) in
  let missing =
    is Seuil.Signature_missing
      (ceremony 5 { (assertion ~challenge:(issue ()) ~sign_count:6 ()) with signature = "" } 50.)
  in
  let replayed =
    let a = assertion ~challenge:(issue ()) ~sign_count:0 () in
    ok (ceremony 0 a 50.) && is Seuil.Challenge_already_consumed (ceremony 0 a 50.)
  in
  let expired = is Seuil.Challenge_expired (ceremony 5 (assertion ~challenge:(issue ()) ~sign_count:6 ()) 100.) in
  let other_party =
    is Seuil.Challenge_not_issued
      (ceremony 5
         (assertion ~challenge:(issue ~binding:{ relying_party with rp_id = "elsewhere.example" } ()) ~sign_count:6 ())
         50.)
  in
  let regressed = is Seuil.Sign_count_regressed (ceremony 5 (assertion ~challenge:(issue ()) ~sign_count:5 ()) 50.) in
  let synced = ok (ceremony 0 (assertion ~challenge:(issue ()) ~sign_count:0 ()) 50.) in
  let lying =
    let module Lying = struct
      include Store
      let find d = Option.map (fun (r, b, _) -> (r, b, Seuil.hash_token "not the presented challenge")) (Store.find d)
    end in
    is Seuil.Challenge_not_issued
      (Seuil.assertion_ceremony (module Lying) relying_party { Seuil.public_key; sign_count = 5 }
         (assertion ~challenge:(issue ()) ~sign_count:6 ()) 50.)
  in
  if verified && unverified && lax && genuine && synced && forged && missing && replayed && expired && other_party && regressed && lying then exit 0
  else exit 1
|ocaml}

(* The ES256 verification itself, removed: any well-formed DER pair is taken
   as a valid signature — the 9a737ee defect, an assertion accepted with no
   proof of the registered key, reintroduced behind a parser. *)
let assertion_signature_unverified =
  {
    removal = "assertion-signature-unverified";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "    if (try Mirage_crypto_ec.P256.Dsa.verify ~key:public_key (r, s) signed with _ -> false) then Ok ()\n";
          replace = "    if true then Ok ()\n";
        };
      ];
    drives = assertion_driver;
  }

(* The guarded consumption's "no transition" answer, treated as success: a
   genuinely signed assertion can then be replayed against its challenge
   for as long as the challenge has not expired. *)
let assertion_challenge_replay_permitted =
  {
    removal = "assertion-challenge-replay-permitted";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "Not_consumed -> Error Challenge_already_consumed in\n";
          replace = "Not_consumed -> Ok () in\n";
        };
      ];
    drives = assertion_driver;
  }

(* The ceremony's own expiry comparison against the injected [now],
   removed: an elapsed challenge is treated as pending. *)
let assertion_challenge_expiry_ignored =
  {
    removal = "assertion-challenge-expiry-ignored";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    | Some expiry -> if expiry_live ~now expiry then Ok () else Error Challenge_expired\n";
          replace = "    | Some _ -> Ok ()\n";
        };
      ];
    drives = assertion_driver;
  }

(* The stored binding's comparison with the relying party, removed: a
   challenge issued to any relying party is accepted by every other. *)
let assertion_challenge_binding_ignored =
  {
    removal = "assertion-challenge-binding-ignored";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "        if token_matches presented stored_digest && Relying_party.same binding relying_party then Ok challenge_ref\n\
            \        else Error Challenge_not_issued)\n";
          replace =
            "        if token_matches presented stored_digest then Ok challenge_ref\n\
            \        else Error Challenge_not_issued)\n";
        };
      ];
    drives = assertion_driver;
  }

(* The counter comparison's refusal, removed: a cloned or replayed
   authenticator presenting a non-increasing, non-zero counter is
   accepted. *)
let assertion_sign_count_check_removed =
  {
    removal = "assertion-sign-count-check-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    then Error Sign_count_regressed\n";
          replace = "    then Ok ()\n";
        };
      ];
    drives = assertion_driver;
  }

(* a consumer of [Seuil.registration_ceremony], compiled and run,
   whose COSE_Key, attestation object and clientDataJSON are encoded here, by
   hand, over a P-256 key generated in the run. It exits 0 only when a
   genuine response enrols the credential and each of the following is
   refused with its own error: a clientData type other than
   [webauthn.create], an rpIdHash for another relying party, the UP flag
   unset, the UV flag unset under a policy that requires it, and a COSE
   algorithm other than ES256. Each removal below takes exactly one of those
   refusals away, so each is killed by this one program. *)
let registration_driver =
  {ocaml|
let relying_party = { Seuil.rp_id = "passkeys.example"; origin = "https://passkeys.example"; require_user_verification = false }
let strict = { relying_party with require_user_verification = true }

let g = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)
let sha256 data = Digestif.SHA256.(to_raw_string (digest_string data))
let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

let base64url data =
  let n = String.length data in
  let out = Buffer.create 64 in
  let byte i = if i < n then Char.code data.[i] else 0 in
  let rec go i =
    if i < n then begin
      let t = (byte i lsl 16) lor (byte (i + 1) lsl 8) lor byte (i + 2) in
      for k = 0 to min 3 (n - i) do Buffer.add_char out alphabet.[(t lsr (18 - (6 * k))) land 63] done;
      go (i + 3)
    end
  in
  go 0;
  Buffer.contents out

let head major n =
  if n < 24 then String.make 1 (Char.chr ((major lsl 5) lor n))
  else if n < 256 then Printf.sprintf "%c%c" (Char.chr ((major lsl 5) lor 24)) (Char.chr n)
  else Printf.sprintf "%c%c%c" (Char.chr ((major lsl 5) lor 25)) (Char.chr (n lsr 8)) (Char.chr (n land 255))

let cint n = if n >= 0 then head 0 n else head 1 (-1 - n)
let cbytes d = head 2 (String.length d) ^ d
let ctext t = head 3 (String.length t) ^ t
let cmap entries = head 5 (List.length entries) ^ String.concat "" (List.map (fun (k, v) -> k ^ v) entries)

let _, pub = Mirage_crypto_ec.P256.Dsa.generate ~g ()
let point = Mirage_crypto_ec.P256.Dsa.pub_to_octets pub

let cose alg =
  cmap
    [ (cint 1, cint 2); (cint 3, cint alg); (cint (-1), cint 1);
      (cint (-2), cbytes (String.sub point 1 32)); (cint (-3), cbytes (String.sub point 33 32)) ]

let challenge = "pending-registration-challenge"
module Store = struct
  type binding = Seuil.relying_party
  type challenge_ref = int
  let digest = Seuil.hash_token challenge
  let consumed = ref false
  let insert ~digest:_ ~binding:_ ~issued_at:_ ~expiry:_ = 0
  let find d = if Seuil.token_matches d digest then Some (0, relying_party, d) else None
  let expiry _ = Some 500.
  let consume_challenge _ = if !consumed then Seuil.Not_consumed else (consumed := true; Seuil.Consumed)
end

let response ?(type_ = "webauthn.create") ?(rp_id = relying_party.rp_id) ?(flags = 0x41) ?(alg = -7) () =
  let auth_data =
    sha256 rp_id ^ String.make 1 (Char.chr flags) ^ "\000\000\000\000" ^ String.make 16 '\000'
    ^ "\000\018" ^ "credential-id-0001" ^ cose alg
  in
  { Seuil.client_data_json =
      Printf.sprintf {|{"type":"%s","challenge":"%s","origin":"%s"}|} type_ (base64url challenge) relying_party.origin;
    attestation_object =
      cmap [ (ctext "fmt", ctext "none"); (ctext "attStmt", cmap []); (ctext "authData", cbytes auth_data) ] }

let run ?(rp = relying_party) r =
  Store.consumed := false;
  Seuil.registration_ceremony (module Store) rp r 400.
let ok = function Ok _ -> true | Error _ -> false
let is e = function Error e' -> e = e' | Ok _ -> false

let () =
  let genuine = ok (run (response ())) in
  let wrong_type = is Seuil.Registration_client_data_type_mismatch (run (response ~type_:"webauthn.get" ())) in
  let wrong_rp = is Seuil.Registration_rp_id_mismatch (run (response ~rp_id:"elsewhere.example" ())) in
  let no_presence = is Seuil.Registration_user_not_present (run (response ~flags:0x40 ())) in
  let unverified = is Seuil.Registration_user_not_verified (run ~rp:strict (response ~flags:0x41 ())) in
  let verified = ok (run ~rp:strict (response ~flags:0x45 ())) in
  let unsupported = is (Seuil.Registration_unsupported_algorithm (-257)) (run (response ~alg:(-257) ())) in
  (* a refused response leaves the challenge pending, an accepted
     one consumes it, and the same response presented again is refused. *)
  let replay =
    Store.consumed := false;
    let refused = is Seuil.Registration_user_not_present (Seuil.registration_ceremony (module Store) relying_party (response ~flags:0x40 ()) 400.) in
    let refused_uv = is Seuil.Registration_user_not_verified (Seuil.registration_ceremony (module Store) strict (response ~flags:0x41 ()) 400.) in
    let refused_alg = is (Seuil.Registration_unsupported_algorithm (-257)) (Seuil.registration_ceremony (module Store) relying_party (response ~alg:(-257) ()) 400.) in
    let refused = refused && refused_uv && refused_alg in
    let first = ok (Seuil.registration_ceremony (module Store) relying_party (response ()) 400.) in
    let second = is Seuil.Registration_challenge_already_consumed (Seuil.registration_ceremony (module Store) relying_party (response ()) 400.) in
    refused && first && second
  in
  let lying =
    let module Lying = struct
      include Store
      let find d = Option.map (fun (r, b, _) -> (r, b, Seuil.hash_token "not the presented challenge")) (Store.find d)
    end in
    Store.consumed := false;
    is Seuil.Registration_challenge_mismatch (Seuil.registration_ceremony (module Lying) relying_party (response ()) 400.)
  in
  if replay && genuine && wrong_type && wrong_rp && no_presence && unverified && verified && unsupported && lying then exit 0
  else exit 1
|ocaml}

let registration_type_check_removed =
  {
    removal = "registration-type-check-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "    if client_type = \"webauthn.create\" then Ok () else Error Registration_client_data_type_mismatch\n";
          replace = "    Ok ()\n";
        };
      ];
    drives = registration_driver;
  }

let registration_rp_id_hash_ignored =
  {
    removal = "registration-rp-id-hash-ignored";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "  let* () = if rp_id_hash = sha256_raw relying_party.rp_id then Ok () else Error Registration_rp_id_mismatch in\n";
          replace = "  let* () = Ok () in\n";
        };
      ];
    drives = registration_driver;
  }

let registration_user_presence_ignored =
  {
    removal = "registration-user-presence-ignored";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "  let* () = if flags land user_present_flag <> 0 then Ok () else Error Registration_user_not_present in\n";
          replace = "  let* () = Ok () in\n";
        };
      ];
    drives = registration_driver;
  }

(* the guarded consumption's "no transition" answer treated as
   success, so an accepted registration response replays. *)
let registration_challenge_replay_permitted =
  {
    removal = "registration-challenge-replay-permitted";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "Not_consumed -> Error Registration_challenge_already_consumed in\n";
          replace = "Not_consumed -> Ok () in\n";
        };
      ];
    drives = registration_driver;
  }

(* consumption moved before the remaining checks, so a rejected
   response burns the pending challenge. *)
let registration_consumes_before_checks =
  {
    removal = "registration-consumes-before-checks";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  let* fmt, auth_data =\n";
          replace =
            "  let* consumed = storage (fun () -> Store.consume_challenge challenge_ref) in\n  let* () = match consumed with Consumed -> Ok () | Not_consumed -> Error Registration_challenge_already_consumed in\n  let* fmt, auth_data =\n";
        };
        {
          file = implementation_path;
          find = "  let* consumed = storage (fun () -> Store.consume_challenge challenge_ref) in\n  let* () = match consumed with Consumed -> Ok () | Not_consumed -> Error Registration_challenge_already_consumed in\n  Ok { credential_id";
          replace = "  Ok { credential_id";
        };
      ];
    drives = registration_driver;
  }

(* consumption moved to just after the user-presence check, so a
   refusal at user verification, algorithm or key parsing burns the challenge. *)
let registration_consumes_after_user_presence =
  let consume =
    "  let* consumed = storage (fun () -> Store.consume_challenge challenge_ref) in\n  let* () = match consumed with Consumed -> Ok () | Not_consumed -> Error Registration_challenge_already_consumed in\n"
  in
  {
    removal = "registration-consumes-after-user-presence";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "Error Registration_user_not_present in\n";
          replace = "Error Registration_user_not_present in\n" ^ consume;
        };
        { file = implementation_path; find = consume ^ "  Ok { credential_id"; replace = "  Ok { credential_id" };
      ];
    drives = registration_driver;
  }

let registration_user_verification_ignored =
  {
    removal = "registration-user-verification-ignored";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "      Error Registration_user_not_verified\n";
          replace = "      Ok ()\n";
        };
      ];
    drives = registration_driver;
  }

let assertion_user_verification_ignored =
  {
    removal = "assertion-user-verification-ignored";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    if relying_party.require_user_verification && flags land user_verified_flag = 0 then Error User_not_verified\n";
          replace = "    if false then Error User_not_verified\n";
        };
      ];
    drives = assertion_driver;
  }

let registration_unsupported_algorithm_accepted =
  {
    removal = "registration-unsupported-algorithm-accepted";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    | Some (Cbor_int algorithm) when algorithm <> cose_es256 -> Cose_unsupported algorithm\n";
          replace = "";
        };
      ];
    drives = registration_driver;
  }

(* A consumer that asks [ssh_verify_signature] for a bare
   [ssh-keygen] while a recording shim of that name sits first on [PATH]. The
   shipped library refuses before the directory is created, so the shim never
   runs; with the refusal gone the name is looked up on [PATH] and the shim
   runs, which the marker file records. *)
let ssh_keygen_path_lookup_driver =
  {ocaml|
let dir =
  let d = Filename.concat (Filename.get_temp_dir_name ()) (Printf.sprintf "seuil-ssh-driver-%d" (Unix.getpid ())) in
  Unix.mkdir d 0o700;
  d

let marker = Filename.concat dir "ran"

let () =
  let path = Filename.concat dir "ssh-keygen" in
  let oc = open_out_bin path in
  output_string oc (Printf.sprintf "#!/bin/sh\ntouch '%s'\nexit 1\n" marker);
  close_out oc;
  Unix.chmod path 0o755;
  Unix.putenv "PATH" (dir ^ ":" ^ (try Sys.getenv "PATH" with Not_found -> "/usr/bin:/bin"))

let denied =
  match
    Seuil.ssh_verify_signature ~ssh_keygen:"ssh-keygen" ~namespace:"seuil-test" ~principal:"alice"
      ~active_public_keys:[ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5driver" ] ~signed_data:"data"
      ~signature:"signature"
  with
  | Error Seuil.Denied -> true
  | Ok () -> false

let ran = Sys.file_exists marker

let () =
  (try Unix.unlink marker with Unix.Unix_error _ -> ());
  (try Unix.unlink (Filename.concat dir "ssh-keygen") with Unix.Unix_error _ -> ());
  (try Unix.rmdir dir with Unix.Unix_error _ -> ());
  if denied && not ran then exit 0 else exit 1
|ocaml}

(* The absolute-path refusal deleted: the arm stays, its condition is off. *)
let ssh_keygen_path_resolved_on_path =
  {
    removal = "ssh-keygen-resolved-on-path";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  | _ when Filename.is_relative ssh_keygen -> Error Denied\n";
          replace = "  | _ when false -> Error Denied\n";
        };
      ];
    drives = ssh_keygen_path_lookup_driver;
  }

(* A DSA key must be refused before an external verifier is started. The
   verifier is a recording shim so adding DSA to the accepted type list is
   an observable, compiling removal even though the shim itself denies. *)
let ssh_dss_driver =
  {ocaml|
let dir =
  let d = Filename.concat (Filename.get_temp_dir_name ())
      (Printf.sprintf "seuil-dsa-driver-%d" (Unix.getpid ())) in
  Unix.mkdir d 0o700;
  d

let marker = Filename.concat dir "ran"
let verifier = Filename.concat dir "ssh-keygen"

let () =
  let oc = open_out_bin verifier in
  output_string oc (Printf.sprintf "#!/bin/sh\ntouch '%s'\nexit 1\n" marker);
  close_out oc;
  Unix.chmod verifier 0o755

let denied =
  match
    Seuil.ssh_verify_signature ~ssh_keygen:verifier ~namespace:"seuil-test"
      ~principal:"alice" ~active_public_keys:[ "ssh-dss AAAAdriver" ]
      ~signed_data:"data" ~signature:"signature"
  with
  | Error Seuil.Denied -> true
  | Ok () -> false

let ran = Sys.file_exists marker

let () =
  (try Unix.unlink marker with Unix.Unix_error _ -> ());
  (try Unix.unlink verifier with Unix.Unix_error _ -> ());
  (try Unix.rmdir dir with Unix.Unix_error _ -> ());
  if denied && not ran then exit 0 else exit 1
|ocaml}

let ssh_dss_key_admitted =
  {
    removal = "ssh-dss-key-admitted";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    \"ssh-rsa\"; \"ssh-ed25519\"; \"ecdsa-sha2-nistp256\"; \"ecdsa-sha2-nistp384\";\n";
          replace = "    \"ssh-rsa\"; \"ssh-dss\"; \"ssh-ed25519\"; \"ecdsa-sha2-nistp256\"; \"ecdsa-sha2-nistp384\";\n";
        };
      ];
    drives = ssh_dss_driver;
  }

(* [hash_password] handed a below-floor count and an empty salt,
   each on its own; both must be refused with an [Error]. *)
let hash_password_floor_driver =
  {ocaml|
let parameters iterations =
  match Seuil.parameters ~iterations () with Ok p -> p | Error _ -> exit 2

let below_floor_refused =
  match Seuil.hash_password (parameters 1024) ~salt:"a-salt" ~password:"pw" with
  | Error (Seuil.Iterations_below_floor 1024) -> true
  | _ -> false

let empty_salt_refused =
  match Seuil.hash_password Seuil.default_parameters ~salt:"" ~password:"pw" with
  | Error Seuil.Salt_empty -> true
  | _ -> false

let () =
  match Sys.argv with
  | [| _ |] -> if below_floor_refused && empty_salt_refused then exit 0 else exit 1
  | _ -> exit 2
|ocaml}

let hash_password_floor_removed =
  {
    removal = "hash-password-iteration-floor-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  if parameters.iterations < iteration_floor then\n    Error (Iterations_below_floor parameters.iterations)\n";
          replace = "  if false then\n    Error (Iterations_below_floor parameters.iterations)\n";
        };
      ];
    drives = hash_password_floor_driver;
  }

let hash_password_empty_salt_accepted =
  {
    removal = "hash-password-empty-salt-accepted";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  else if salt = \"\" then Error Salt_empty\n";
          replace = "  else if false then Error Salt_empty\n";
        };
      ];
    drives = hash_password_floor_driver;
  }

(* A known identifier whose stored record sits below the guard's
   configured count, and an unknown one, each attempted once: the work the two
   spend must be equal and equal the configured count. The work is read from
   the counter, which the library only advances in the step that derives that
   many iterations, so the padding cannot be reduced to the count alone. *)
let uniform_cost_driver =
  {ocaml|
let legacy_iterations = 1024
let legacy =
  Seuil.hash_of_stored ~algorithm:"pbkdf2-hmac-sha256" ~salt:"legacy-salt" ~iterations:legacy_iterations
    ~derived_key:(Pbkdf.pbkdf2 ~prf:`SHA256 ~password:"right" ~salt:"legacy-salt" ~count:legacy_iterations ~dk_len:32l)

module Directory = struct
  type subject = string
  let lookup identifier = if identifier = "legacy" then Some ("legacy", legacy) else None
end

module Login = Seuil.Password (Directory)

let guard =
  match Login.create ~now:(fun () -> 0.) Seuil.default_parameters with Ok g -> g | Error _ -> exit 2

let work identifier =
  let before = Login.derivation_work guard in
  ignore (Login.authenticate guard ~identifier ~attempt_key:identifier ~password:"wrong");
  Login.derivation_work guard - before

let () =
  let unknown = work "nobody" in
  let known = work "legacy" in
  if unknown = Seuil.iterations Seuil.default_parameters && known = unknown then exit 0 else exit 1
|ocaml}

let derivation_padding_removed =
  {
    removal = "legacy-record-derivation-padding-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    let shortfall = t.parameters.iterations - iterations in\n";
          replace = "    let shortfall = 0 * (t.parameters.iterations - iterations) in\n";
        };
      ];
    drives = uniform_cost_driver;
  }

(* the non-finite expiry guards. Each driver issues or consumes
   only through the public interface and exits 0 when the guarantee holds, so
   removing the guard flips it. The store of [infinite_expiry_driver] answers
   [infinity] for every expiry, which nothing but [expiry_live]'s finiteness
   test can refuse: [now < infinity] is true. *)
let infinite_expiry_driver =
  {ocaml|
module Store = struct
  type binding = string
  type challenge_ref = int
  let digests : (Seuil.token_digest, int) Hashtbl.t = Hashtbl.create 4
  let insert ~digest ~binding:_ ~issued_at:_ ~expiry:_ =
    Hashtbl.replace digests digest 1;
    1
  let expiry _ = Some infinity
  let find digest = if Hashtbl.mem digests digest then Some (1, "ns", digest) else None
  let consume_challenge _ = Seuil.Consumed
end

module Challenge = Seuil.Challenge (Seuil.Namespace) (Store)

let () =
  let value = Result.get_ok (Challenge.issue ~now:(fun () -> 0.) ~binding:"ns" ~ttl:60.) in
  match Challenge.consume ~now:(fun () -> 1.) ~binding:"ns" value with
  | Error Seuil.Denied -> exit 0
  | Ok () -> exit 1
|ocaml}

let expiry_live_finiteness_removed =
  {
    removal = "expiry-live-finiteness-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "let expiry_live ~now expiry = Float.is_finite now && Float.is_finite expiry && now < expiry\n";
          replace = "let expiry_live ~now expiry = now < expiry\n";
        };
      ];
    drives = infinite_expiry_driver;
  }

(* the clock half. A finite stored expiry and a clock of
   [neg_infinity] make [now < expiry] true, so only [expiry_live]'s check on
   [now] itself refuses. *)
let expiry_live_clock_finiteness_removed =
  {
    removal = "expiry-live-clock-finiteness-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "let expiry_live ~now expiry = Float.is_finite now && Float.is_finite expiry && now < expiry\n";
          replace = "let expiry_live ~now expiry = Float.is_finite expiry && now < expiry\n";
        };
      ];
    drives =
      {ocaml|
module Store = struct
  type binding = string
  type challenge_ref = int
  let digests : (Seuil.token_digest, int) Hashtbl.t = Hashtbl.create 4
  let insert ~digest ~binding:_ ~issued_at:_ ~expiry:_ =
    Hashtbl.replace digests digest 1;
    1
  let expiry _ = Some 100.
  let find digest = if Hashtbl.mem digests digest then Some (1, "ns", digest) else None
  let consume_challenge _ = Seuil.Consumed
end

module Challenge = Seuil.Challenge (Seuil.Namespace) (Store)

let () =
  let value = Result.get_ok (Challenge.issue ~now:(fun () -> 0.) ~binding:"ns" ~ttl:60.) in
  match Challenge.consume ~now:(fun () -> neg_infinity) ~binding:"ns" value with
  | Error Seuil.Denied -> exit 0
  | Ok () -> exit 1
|ocaml};
  }

(* removals for the non-finite-float guards at the public API
   boundary. Each driver exits 0 only when the guard refuses; with the guard
   removed the NaN / infinite value flows into the comparison and the driver
   exits non-zero. *)
let window_driver =
  {ocaml|
let () =
  let control = Result.is_ok (Seuil.parameters ~window:900. ()) in
  let refused = List.for_all (fun window -> Result.is_error (Seuil.parameters ~window ()))
    [ nan; infinity; neg_infinity; 0.; -1. ] in
  if control && refused then exit 0 else exit 1
|ocaml}

let cool_down_driver =
  {ocaml|
let () =
  let control = Result.is_ok (Seuil.parameters ~cool_down:0. ()) in
  let refused = List.for_all (fun cool_down -> Result.is_error (Seuil.parameters ~cool_down ()))
    [ nan; infinity; neg_infinity; -1. ] in
  if control && refused then exit 0 else exit 1
|ocaml}

let counters_driver_prelude =
  {ocaml|
module S = Seuil.Memory_failure_counters (struct let live_key_bound = 8 end) ()
let lockout = Result.get_ok (Seuil.parameters ~attempts:2 ~window:1_000. ~cool_down:0. ())
let remain = Ok Seuil.Attempts_remain
let locked = Ok Seuil.Threshold_reached
let lock () =
  ignore (S.record_failure "k" ~now:0. lockout);
  ignore (S.record_failure "k" ~now:0. lockout)
let bad_clocks = [ nan; infinity; neg_infinity ]
|ocaml}

let standing_driver =
  counters_driver_prelude
  ^ {ocaml|
let () =
  lock ();
  let control = S.standing "k" ~now:1. lockout = locked in
  let refused = List.for_all (fun now -> S.standing "k" ~now lockout = locked) bad_clocks in
  if control && refused then exit 0 else exit 1
|ocaml}

let reserve_driver =
  counters_driver_prelude
  ^ {ocaml|
let () =
  let control = S.reserve "fresh" ~now:1. lockout = remain in
  let refused = List.for_all (fun now -> S.reserve "other" ~now lockout = locked) bad_clocks in
  if control && refused then exit 0 else exit 1
|ocaml}

let record_failure_driver =
  counters_driver_prelude
  ^ {ocaml|
let () =
  let control = S.record_failure "fresh" ~now:1. lockout = remain in
  let refused = List.for_all (fun now -> S.record_failure "other" ~now lockout = locked) bad_clocks in
  if control && refused then exit 0 else exit 1
|ocaml}

let sweep_driver =
  counters_driver_prelude
  ^ {ocaml|
let () =
  lock ();
  ignore (S.sweep ~now:1. lockout);
  let control = S.standing "k" ~now:1. lockout = locked in
  let kept = List.for_all (fun now ->
    ignore (S.sweep ~now lockout);
    S.standing "k" ~now:1. lockout = locked) bad_clocks in
  if control && kept then exit 0 else exit 1
|ocaml}

let eligible_driver ~from ~until =
  Printf.sprintf
    {ocaml|
let () =
  let control = Seuil.eligible_at ~now:5. { Seuil.from = 0.; until = 100. } in
  let refused = not (Seuil.eligible_at ~now:5. { Seuil.from = %s; until = %s }) in
  if control && refused then exit 0 else exit 1
|ocaml}
    from until

(* A consumer-supplied counter store that fails open and notes any non-finite
   instant it is handed: the library must refuse before it is ever called. *)
let permissive_counters_prelude =
  {ocaml|
let saw_non_finite = ref false
module Counters = struct
  type attempt_key = string
  let note now = if not (Float.is_finite now) then saw_non_finite := true
  let standing _ ~now _ = note now; Ok Seuil.Attempts_remain
  let reserve _ ~now _ = note now; Ok Seuil.Attempts_remain
  let record_failure _ ~now _ = note now; Ok Seuil.Attempts_remain
  let reset _ = Ok ()
  let sweep ~now _ = note now; Ok ()
end
let counters = (module Counters : Seuil.FAILURE_COUNTER_STORAGE with type attempt_key = string)
let bad_clocks = [ nan; infinity; neg_infinity ]
|ocaml}

let password_boundary_driver =
  permissive_counters_prelude
  ^ {ocaml|
module Directory = struct
  type subject = string
  let lookup _ = None
end
module Login = Seuil.Password (Directory)

let () =
  let refused_for now =
    match Login.create ~counters ~now:(fun () -> now) Seuil.default_parameters with
    | Error _ -> false
    | Ok guard ->
      (match Login.authenticate guard ~identifier:"ada" ~attempt_key:"ada" ~password:"x" with
       | Error _ -> true
       | Ok _ -> false)
  in
  let all_refused = List.for_all refused_for bad_clocks in
  if all_refused && not !saw_non_finite then exit 0 else exit 1
|ocaml}

let ssh_driver_prelude =
  permissive_counters_prelude
  ^ {ocaml|
module Store = struct
  type binding = string
  type challenge_ref = int
  let insert ~digest:_ ~binding:_ ~issued_at:_ ~expiry:_ = 1
  let expiry _ = Some 100.
  let find digest = Some (1, "ns", digest)
  let consume_challenge _ = Seuil.Consumed
end

let marker = Filename.temp_file "seuil-ssh" ".marker"
let script = Filename.temp_file "seuil-ssh" ".sh"
let () =
  Sys.remove marker;
  let oc = open_out script in
  output_string oc (Printf.sprintf "#!/bin/sh\ncat >/dev/null\ntouch %s\nexit 0\n" (Filename.quote marker));
  close_out oc;
  ignore (Sys.command ("chmod +x " ^ Filename.quote script))

let call ?timeout now =
  (try
    ignore
      (Seuil.ssh_authenticate ?timeout ~counters ~challenges:(module Store) ~now:(fun () -> now)
         Seuil.default_parameters ~ssh_keygen:script ~namespace:"ns" ~principal:"ada"
         ~active_public_keys:[ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholder test" ]
         ~signed_data:"x" ~signature:"-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----\n")
  with _ -> ());
  let spawned = Sys.file_exists marker in
  (try Sys.remove marker with Sys_error _ -> ());
  spawned
|ocaml}

let ssh_clock_boundary_driver =
  ssh_driver_prelude
  ^ {ocaml|
let () =
  let control = call 1. in
  let refused = List.for_all (fun now -> not (call now)) bad_clocks in
  if control && refused && not !saw_non_finite then exit 0 else exit 1
|ocaml}

let ssh_timeout_driver =
  ssh_driver_prelude
  ^ {ocaml|
let () =
  let control = call ~timeout:5. 1. in
  let refused = List.for_all (fun timeout -> not (call ~timeout 1.)) [ nan; infinity; neg_infinity; 0.; -5. ] in
  if control && refused then exit 0 else exit 1
|ocaml}

let parameters_window_finiteness_removed =
  {
    removal = "parameters-window-finiteness-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  else if not (Float.is_finite window && window > 0.) then Error (Window_not_positive window)\n";
          replace = "  else if window <= 0. then Error (Window_not_positive window)\n";
        };
      ];
    drives =
    window_driver;
  }

let parameters_cool_down_finiteness_removed =
  {
    removal = "parameters-cool-down-finiteness-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  else if not (Float.is_finite cool_down && cool_down >= 0.) then Error (Cool_down_negative cool_down)\n";
          replace = "  else if cool_down < 0. then Error (Cool_down_negative cool_down)\n";
        };
      ];
    drives =
    cool_down_driver;
  }

let counter_standing_clock_guard_removed =
  {
    removal = "counter-standing-clock-guard-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "        if not (usable ~now) then Ok Threshold_reached\n        else\n        match Hashtbl.find_opt table attempt_key with\n        | Some row when inside_window row ~now ~window -> Ok (standing_of";
          replace = "        if false then Ok Threshold_reached\n        else\n        match Hashtbl.find_opt table attempt_key with\n        | Some row when inside_window row ~now ~window -> Ok (standing_of";
        };
      ];
    drives =
    standing_driver;
  }

let counter_reserve_clock_guard_removed =
  {
    removal = "counter-reserve-clock-guard-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "        if not (usable ~now) then Ok Threshold_reached\n        else\n        match Hashtbl.find_opt table attempt_key with\n        | Some row when inside_window row ~now ~window ->\n          if row.failures >= threshold then";
          replace = "        if false then Ok Threshold_reached\n        else\n        match Hashtbl.find_opt table attempt_key with\n        | Some row when inside_window row ~now ~window ->\n          if row.failures >= threshold then";
        };
      ];
    drives =
    reserve_driver;
  }

let counter_record_failure_clock_guard_removed =
  {
    removal = "counter-record-failure-clock-guard-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "        if not (usable ~now) then Ok Threshold_reached\n        else\n        match Hashtbl.find_opt table attempt_key with\n        | Some row when inside_window row ~now ~window ->\n          let failures = min";
          replace = "        if false then Ok Threshold_reached\n        else\n        match Hashtbl.find_opt table attempt_key with\n        | Some row when inside_window row ~now ~window ->\n          let failures = min";
        };
      ];
    drives =
    record_failure_driver;
  }

let counter_sweep_clock_guard_removed =
  {
    removal = "counter-sweep-clock-guard-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "        if usable ~now then reclaim ~now ~window:parameters.window;\n";
          replace = "        if true then reclaim ~now ~window:parameters.window;\n";
        };
      ];
    drives =
    sweep_driver;
  }

let eligible_at_from_finiteness_removed =
  {
    removal = "eligible-at-from-finiteness-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  Float.is_finite now && Float.is_finite record.from && Float.is_finite record.until\n  && record.from <= now && now < record.until\n";
          replace = "  Float.is_finite now && Float.is_finite record.until\n  && record.from <= now && now < record.until\n";
        };
      ];
    drives =
    eligible_driver ~from:"neg_infinity" ~until:"100.";
  }

let eligible_at_until_finiteness_removed =
  {
    removal = "eligible-at-until-finiteness-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  Float.is_finite now && Float.is_finite record.from && Float.is_finite record.until\n  && record.from <= now && now < record.until\n";
          replace = "  Float.is_finite now && Float.is_finite record.from\n  && record.from <= now && now < record.until\n";
        };
      ];
    drives =
    eligible_driver ~from:"0." ~until:"infinity";
  }

let password_non_finite_clock_guard_removed =
  {
    removal = "password-non-finite-clock-guard-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    if not (Float.is_finite now) then refuse t Reason.Locked_out\n    else begin\n";
          replace = "    if false then refuse t Reason.Locked_out\n    else begin\n";
        };
      ];
    drives =
    password_boundary_driver;
  }

let ssh_non_finite_clock_guard_removed =
  {
    removal = "ssh-non-finite-clock-guard-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  if not (Float.is_finite now) then refuse Reason.Locked_out\n  else\n";
          replace = "  if false then refuse Reason.Locked_out\n  else\n";
        };
      ];
    drives =
    ssh_clock_boundary_driver;
  }

let ssh_timeout_validation_removed =
  {
    removal = "ssh-timeout-validation-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  if not (valid_ttl timeout) then refuse Reason.Invalid_credential\n";
          replace = "  if false then refuse Reason.Invalid_credential\n";
        };
      ];
    drives =
    ssh_timeout_driver;
  }

let issue_ttl_driver =
  {ocaml|
module Store = struct
  type binding = string
  type challenge_ref = int
  let insert ~digest:_ ~binding:_ ~issued_at:_ ~expiry:_ = 1
  let expiry _ = None
  let find _ = None
  let consume_challenge _ = Seuil.Not_consumed
end

module Challenge = Seuil.Challenge (Seuil.Namespace) (Store)

let refused = function Error Seuil.Denied -> true | Ok _ -> false

let () =
  let control = Result.is_ok (Challenge.issue ~now:(fun () -> 0.) ~binding:"ns" ~ttl:60.) in
  let bad_ttls = List.for_all (fun ttl -> refused (Challenge.issue ~now:(fun () -> 0.) ~binding:"ns" ~ttl))
    [ nan; infinity; neg_infinity; 0.; -5. ] in
  if control && bad_ttls then exit 0 else exit 1
|ocaml}

let issue_ttl_validation_removed =
  {
    removal = "challenge-issue-ttl-validation-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  if not (valid_ttl ttl) then Error Denied\n";
          replace = "  if false then Error Denied\n";
        };
      ];
    drives = issue_ttl_driver;
  }

let issue_expiry_finiteness_removed =
  {
    removal = "challenge-issue-expiry-finiteness-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    if not (Float.is_finite issued_at && Float.is_finite expiry) then Error Denied\n";
          replace = "    if false then Error Denied\n";
        };
      ];
    drives =
      {ocaml|
module Store = struct
  type binding = string
  type challenge_ref = int
  let insert ~digest:_ ~binding:_ ~issued_at:_ ~expiry:_ = 1
  let expiry _ = None
  let find _ = None
  let consume_challenge _ = Seuil.Not_consumed
end

module Challenge = Seuil.Challenge (Seuil.Namespace) (Store)

let () =
  let control = Result.is_ok (Challenge.issue ~now:(fun () -> 0.) ~binding:"ns" ~ttl:60.) in
  let infinite_clock = Challenge.issue ~now:(fun () -> infinity) ~binding:"ns" ~ttl:60. = Error Seuil.Denied in
  let nan_clock = Challenge.issue ~now:(fun () -> nan) ~binding:"ns" ~ttl:60. = Error Seuil.Denied in
  if control && infinite_clock && nan_clock then exit 0 else exit 1
|ocaml};
  }

(* the no-raise wrapper of [Challenge.issue] and
   [Challenge.consume]. Each driver makes one consumer-supplied call raise
   (a store call, or the injected clock) and exits 0 only when the call comes
   back as [Error Denied]; with the wrapper removed the exception escapes and
   the driver exits non-zero. *)
let raising_store_driver =
  {ocaml|
exception Boom

let raising : string ref = ref ""
let guard name v = if !raising = name then raise Boom else v

module Store = struct
  type binding = string
  type challenge_ref = int
  let insert ~digest:_ ~binding:_ ~issued_at:_ ~expiry:_ = guard "insert" 1
  let find d = guard "find" (Some (1, "ns", d))
  let expiry _ = guard "expiry" (Some 100.)
  let consume_challenge _ = guard "consume_challenge" Seuil.Consumed
end

module Challenge = Seuil.Challenge (Seuil.Namespace) (Store)

let now () = 1.
let denied f = match f () with Error Seuil.Denied -> true | Ok _ -> false | exception _ -> false

let () =
  let control = Challenge.consume ~now ~binding:"ns" "v" = Ok () in
  let issue_raises =
    raising := "insert";
    denied (fun () -> Challenge.issue ~now ~binding:"ns" ~ttl:60. |> Result.map ignore)
  in
  let consume_raises =
    List.for_all
      (fun name ->
        raising := name;
        denied (fun () -> Challenge.consume ~now ~binding:"ns" "v"))
      [ "find"; "expiry"; "consume_challenge" ]
  in
  if control && issue_raises && consume_raises then exit 0 else exit 1
|ocaml}

let raising_clock_driver =
  {ocaml|
module Store = struct
  type binding = string
  type challenge_ref = int
  let insert ~digest:_ ~binding:_ ~issued_at:_ ~expiry:_ = 1
  let find d = Some (1, "ns", d)
  let expiry _ = Some 100.
  let consume_challenge _ = Seuil.Consumed
end

module Challenge = Seuil.Challenge (Seuil.Namespace) (Store)

let denied f = match f () with Error Seuil.Denied -> true | Ok _ -> false | exception _ -> false

let () =
  let now () = failwith "clock" in
  let issue = denied (fun () -> Challenge.issue ~now ~binding:"ns" ~ttl:60. |> Result.map ignore) in
  let consume = denied (fun () -> Challenge.consume ~now ~binding:"ns" "v") in
  if issue && consume then exit 0 else exit 1
|ocaml}

let issue_no_raise_guard_removed =
  {
    removal = "challenge-issue-no-raise-guard-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "  challenge_total @@ fun () ->\n  if not (valid_ttl ttl) then Error Denied\n";
          replace = "  (fun f -> f ()) @@ fun () ->\n  if not (valid_ttl ttl) then Error Denied\n";
        };
      ];
    drives = raising_store_driver;
  }

let consume_no_raise_guard_removed =
  {
    removal = "challenge-consume-no-raise-guard-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "    challenge_total @@ fun () ->\n    let presented = hash_token value in\n";
          replace = "    (fun f -> f ()) @@ fun () ->\n    let presented = hash_token value in\n";
        };
      ];
    drives = raising_store_driver;
  }

let challenge_clock_no_raise_guard_removed =
  {
    removal = "challenge-clock-no-raise-guard-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "let challenge_total f = try f () with _ -> Error Denied\n";
          replace = "let challenge_total f = f ()\n";
        };
      ];
    drives = raising_clock_driver;
  }

let grant_issue_driver =
  {ocaml|
module Grants_store = struct
  type t = (Seuil.token_digest, Seuil.enrolment_grant) Hashtbl.t
  let insert (table : t) ~digest ~subject ~method_ ~expires_at =
    Hashtbl.replace table digest
      { Seuil.enrolment_grant_subject = subject; enrolment_grant_method = method_; enrolment_grant_expires_at = expires_at };
    Ok ()
  let atomically (table : t) f = Ok (f table)
  let committed_atomically (table : t) f = Ok (f table)
  let consume_enrolment_grant (table : t) digest = Hashtbl.find_opt table digest
end

let grants_module : (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Grants_store.t) = (module Grants_store)

module Member = struct
  type t = { member_id : string }
  type id = string
  let id m = m.member_id
  let is_global_administrator _ = true
end

module Project = struct
  type t = { project_id : string }
  type id = string
  type container_id = string
  type role = int
  let id p = p.project_id
  let container _ = "acme"
  let compare_role = Int.compare
  let administrative_role = 3
  let required_role _ = Some 3
end

module G = Seuil.Guard (Member) (Project) ()

let admin = { Member.member_id = "root" }

let issuance subject =
  {
    G.subject = admin;
    resource = { Project.project_id = "enrolment-grant/" ^ subject };
    roles = (fun _ _ -> Some 3);
    resource_role = (fun _ _ -> None);
    eligible = (fun _ _ -> Ok (Some { Seuil.from = -. max_float; until = max_float }));
    excluded = (fun _ _ -> Ok false);
  }

let proof = Result.get_ok (G.decide ~now:0. (issuance "ada"))

let issue ~now ttl =
  let table : Grants_store.t = Hashtbl.create 4 in
  G.issue_enrolment_grant proof ~issuance ~resource_name:Fun.id grants_module ~now ~ttl ~subject:"ada"
    ~method_:"password" table

let refused = function Error Seuil.Denied -> true | _ -> false
|ocaml}

let grant_issue_ttl_validation_removed =
  {
    removal = "grant-issue-ttl-validation-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "      if not (valid_ttl ttl && Float.is_finite (now +. ttl)) then Error Denied\n";
          replace = "      if not (Float.is_finite (now +. ttl)) then Error Denied\n";
        };
      ];
    drives =
      grant_issue_driver
      ^ {ocaml|
let () =
  let control = Result.is_ok (issue ~now:0. 60.) in
  if control && List.for_all (fun ttl -> refused (issue ~now:0. ttl)) [ nan; infinity; neg_infinity; 0.; -5. ]
  then exit 0 else exit 1
|ocaml};
  }

let grant_issue_expiry_finiteness_removed =
  {
    removal = "grant-issue-expiry-finiteness-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "      if not (valid_ttl ttl && Float.is_finite (now +. ttl)) then Error Denied\n";
          replace = "      if not (valid_ttl ttl) then Error Denied\n";
        };
      ];
    drives =
      grant_issue_driver
      ^ {ocaml|
let () =
  let control = Result.is_ok (issue ~now:0. 60.) in
   (* [decide] already denies a non-finite clock in [eligible_at], so
     it is a finite clock and ttl whose sum overflows to [infinity] — inside
     the window, valid ttl — that only the finiteness guard refuses. *)
  if control && refused (issue ~now:1e308 1e308) && refused (issue ~now:infinity 60.)
     && refused (issue ~now:nan 60.)
  then exit 0 else exit 1
|ocaml};
  }

(* the stored digest's re-comparison, removed at each of the
   three sites that trust a row a store returned. Each is killed by the
   driver's store that reports another digest for the row it found. *)
let challenge_consume_digest_recheck_removed =
  {
    removal = "challenge-consume-digest-recheck-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find = "      if not (token_matches presented stored_digest) then Error Denied\n";
          replace = "      if false then Error Denied\n";
        };
      ];
    drives = challenge_driver;
  }

let assertion_digest_recheck_removed =
  {
    removal = "assertion-digest-recheck-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "        if token_matches presented stored_digest && Relying_party.same binding relying_party then Ok challenge_ref\n\
            \        else Error Challenge_not_issued)\n";
          replace =
            "        if Relying_party.same binding relying_party then Ok challenge_ref\n\
            \        else Error Challenge_not_issued)\n";
        };
      ];
    drives = assertion_driver;
  }

let registration_digest_recheck_removed =
  {
    removal = "registration-digest-recheck-removed";
    guarantee = None;
    removes =
      [
        {
          file = implementation_path;
          find =
            "        if token_matches presented stored_digest && Relying_party.same binding relying_party then Ok challenge_ref\n\
            \        else Error Registration_challenge_mismatch)\n";
          replace =
            "        if Relying_party.same binding relying_party then Ok challenge_ref\n\
            \        else Error Registration_challenge_mismatch)\n";
        };
      ];
    drives = registration_driver;
  }

(* A storage or description callback may fail while an authentication or
   authorization decision is in progress. These removals compile, and their drivers require a typed
   denial rather than an escaping exception. *)
let password_callback_barrier_removed =
  {
    removal = "password-callback-barrier-removed";
    guarantee = None;
    removes =
      [
        { file = implementation_path;
          find = "  let authenticate t ~identifier ~attempt_key ~password =\n    try\n";
          replace = "  let authenticate t ~identifier ~attempt_key ~password =\n" };
        { file = implementation_path;
          find =
            "    end\n    with _ -> refusal_of_cause ~cool_down:t.parameters.cool_down Reason.Locked_out\nend\n\ntype storage_error";
          replace = "    end\nend\n\ntype storage_error" };
      ];
    drives =
      {ocaml|
module Store = struct
  type subject = string
  let lookup _ = raise Exit
end
module P = Seuil.Password (Store)
let denied f = match f () with Error { Seuil.denied = Seuil.Denied; _ } -> true
  | _ -> false | exception _ -> false
let () =
  let parameters = Result.get_ok (Seuil.parameters ()) in
  let guard = Result.get_ok (P.create ~now:(fun () -> raise Exit) parameters) in
  if denied (fun () -> P.authenticate guard ~identifier:"alice"
       ~attempt_key:"alice" ~password:"bad") then exit 0 else exit 1
|ocaml};
  }

let bearer_callback_barrier_removed =
  {
    removal = "bearer-callback-barrier-removed";
    guarantee = None;
    removes =
      [
        { file = implementation_path;
          find =
            "    (store : (module CREDENTIAL_STORAGE with type subject = subject)) ~now token =\n  try\n";
          replace =
            "    (store : (module CREDENTIAL_STORAGE with type subject = subject)) ~now token =\n" };
        { file = implementation_path;
          find = "  | _ -> Error Denied\n  with _ -> Error Denied\n\ntype consumed";
          replace = "  | _ -> Error Denied\n\ntype consumed" };
      ];
    drives =
      {ocaml|
module Store = struct
  type subject = string
  type credential_ref = int
  let lookup _ = raise Exit
  let revoke_credential _ _ = Error Seuil.Not_found
  let delete_expired ~before:_ = Ok 0
end
let denied f = match f () with Error Seuil.Denied -> true | _ -> false | exception _ -> false
let () =
  if denied (fun () -> Seuil.bearer_authenticate (module Store)
       ~now:(fun () -> 1.) "token") &&
     denied (fun () -> Seuil.bearer_authenticate (module Store)
       ~now:(fun () -> raise Exit) "token")
  then exit 0 else exit 1
|ocaml};
  }

let guard_description_barrier_removed =
  {
    removal = "guard-description-barrier-removed";
    guarantee = None;
    removes =
      [
        { file = implementation_path;
          find = "  let decide ~now request =\n    try\n";
          replace = "  let decide ~now request =\n" };
        { file = implementation_path;
          find = "        | Ok false -> decide_by_role request)\n    with _ -> Error Denied\n\n  let subject_id proof";
          replace = "        | Ok false -> decide_by_role request)\n\n  let subject_id proof" };
      ];
    drives =
      {ocaml|
module Subject = struct
  type t = string
  type id = string
  let id _ = raise Exit
  let is_global_administrator _ = false
end
module Resource = struct
  type t = string
  type id = string
  type container_id = string
  type role = int
  let id x = x
  let container x = x
  let compare_role = Int.compare
  let administrative_role = 2
  let required_role _ = Some 1
end
module G = Seuil.Guard (Subject) (Resource) ()
let denied f = match f () with Error Seuil.Denied -> true | _ -> false | exception _ -> false
let () =
  let request = G.{ subject = "alice"; resource = "doc";
    roles = (fun _ _ -> Some 1); resource_role = (fun _ _ -> None);
    eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 10. }));
    excluded = (fun _ _ -> Ok false) } in
  if denied (fun () -> G.decide ~now:1. request) then exit 0 else exit 1
|ocaml};
  }

let token_digest_serialization_corrupted =
  {
    removal = "token-digest-serialization-corrupted";
    guarantee = None;
    removes =
      [
        { file = implementation_path;
          find =
            "let token_digest_bytes digest =\n  Bytes.of_string (Digestif.SHA256.to_raw_string digest)\n";
          replace =
            "let token_digest_bytes _ = Bytes.make 32 '\\000'\n" };
      ];
    drives =
      {ocaml|
let () =
  let raw = Bytes.to_string (Seuil.token_digest_bytes (Seuil.hash_token "abc")) in
  if String.length raw = 32 &&
     Digestif.SHA256.to_hex (Digestif.SHA256.of_raw_string raw) =
       "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  then exit 0 else exit 1
|ocaml};
  }

let driven =
  [
    token_digest_serialization_corrupted;
    password_callback_barrier_removed;
    bearer_callback_barrier_removed;
    guard_description_barrier_removed;
    flag_short_circuits_the_decision;
    unclassified_resource_authorized_by_default;
    unknown_identifier_returns_early;
    retry_after_varies_with_the_denial_class;
    counter_value_resets_past_the_threshold;
    bound_pressure_stops_evicting;
    locked_row_evictable;
    locked_table_admits_past_the_bound;
    attempt_key_length_uncapped;
    attempt_key_forms_not_separated;
    reserve_admits_without_counting;
    password_reserve_replaced_by_a_read;
    password_success_refund_removed;
    ssh_reserve_replaced_by_a_read;
    ssh_success_refund_removed;
    single_use_challenge_replay_permitted;
    single_use_challenge_binding_ignored;
    challenge_expiry_ignored;
    ssh_challenge_not_consumed;
    challenge_consume_digest_recheck_removed;
    expired_token_authorizes;
    revoked_token_authorizes;
    attempt_key_derived_from_identifier;
    resource_role_lowers_the_container_role;
    exclusion_mandatory_field_check_removed;
    exclusion_stage_reordered_after_role_comparison;
    invitation_unknown_role_denial_removed;
    subject_pending_check_removed;
    assertion_signature_unverified;
    assertion_challenge_replay_permitted;
    assertion_challenge_expiry_ignored;
    assertion_challenge_binding_ignored;
    assertion_digest_recheck_removed;
    assertion_sign_count_check_removed;
    assertion_user_verification_ignored;
    registration_type_check_removed;
    registration_rp_id_hash_ignored;
    registration_user_presence_ignored;
    registration_user_verification_ignored;
    registration_challenge_replay_permitted;
    registration_digest_recheck_removed;
    registration_consumes_before_checks;
    registration_consumes_after_user_presence;
    registration_unsupported_algorithm_accepted;
    ssh_keygen_path_resolved_on_path;
    ssh_dss_key_admitted;
    hash_password_floor_removed;
    hash_password_empty_salt_accepted;
    derivation_padding_removed;
    expiry_live_finiteness_removed;
    expiry_live_clock_finiteness_removed;
    parameters_window_finiteness_removed;
    parameters_cool_down_finiteness_removed;
    counter_standing_clock_guard_removed;
    counter_reserve_clock_guard_removed;
    counter_record_failure_clock_guard_removed;
    counter_sweep_clock_guard_removed;
    eligible_at_from_finiteness_removed;
    eligible_at_until_finiteness_removed;
    password_non_finite_clock_guard_removed;
    ssh_non_finite_clock_guard_removed;
    ssh_timeout_validation_removed;
    issue_ttl_validation_removed;
    issue_expiry_finiteness_removed;
    issue_no_raise_guard_removed;
    consume_no_raise_guard_removed;
    challenge_clock_no_raise_guard_removed;
    grant_issue_ttl_validation_removed;
    grant_issue_expiry_finiteness_removed;
  ]

(* Build the library with [edits] applied, link [drives] against it, and hand
   the executable on. The two ways this can fail are kept apart from each
   other and from anything the executable then does: a library that did not
   build and a driver that did not build are each reported as such, because
   Law #7 refuses a mutant that does not compile as a kill, and a build
   failure reported as a non-zero exit is exactly that mutant counted. *)
let with_driver ~name ~edits ~drives f =
  with_sources ~name edits (function
    | Error output -> f (Error ("the library did not build:\n" ^ output))
    | Ok directory ->
      Support.with_fixture (fun scratch ->
          let source = Filename.concat scratch "driver.ml" in
          Support.write_file source drives;
          let executable = Filename.concat scratch "driver.exe" in
          match
            Support.run (Compile_fixture.findlib ())
              [
                "ocamlc"; "-package"; Compile_fixture.packages; "-linkpkg";
                "-w"; "-a"; "-I"; directory;
                Filename.concat directory "seuil.cmo"; source; "-o"; executable;
              ]
          with
          | 0, _ -> f (Ok executable)
          | _, output -> f (Error ("the driver did not build:\n" ^ output))))

(* Build the library, link the driver against it and run it once, with no
   arguments, and answer its exit code. *)
let outcome removal ~mutated =
  with_driver ~name:removal.removal
    ~edits:(if mutated then removal.removes else [])
    ~drives:removal.drives
    (function
      | Error message -> Error message
      | Ok executable -> Ok (fst (Support.run executable [])))
