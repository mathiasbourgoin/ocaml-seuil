(* the SUBJECT and RESOURCE signatures and the Guard functor.

   Four criteria, and none of them is a claim this file makes in prose:

   1. a proof from one instantiation, passed where another's is expected, does
      not compile — read off a real compiler, against a control fixture that
      does;
   2. a consumer instantiating once has exactly one [authorized] type and no
      separate administrative proof type — read off the shipped interface;
   3. the global administrative flag is an input raising the effective
      container role, with no parallel administrative query — driven through
      the single entry point, including the case that shows it raises the role
      rather than bypassing the comparison;
   4. an administrative-only route cannot be handed a project-scoped proof —
      because the route has no proof type to take, the guard is the only
      producer of the one type there is, and nothing exported turns a proof on
      one resource into a proof on another. *)

(* Synthetic organisations and projects with one guard instantiation over a
   single (SUBJECT, RESOURCE) pair. *)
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

  (* The role the global administrative flag raises a subject to. Deliberately
     not the top of the scale, so that "raises the role" and "bypasses the
     comparison" are two different answers and the suite can tell them apart. *)
  let administrative_role = 3
  let required_role p = p.needs
end

module Example_guard = Seuil.Guard (Member) (Project) ()

let member ?(administrator = false) name =
  { Member.member_id = name; global_administrator = administrator }

let project ?(organisation = "acme") ~needs name =
  { Project.project_id = name; organisation; needs }

(* A membership table, as a consumer's storage would answer it: the role
   [who] holds in [where], and [None] everywhere else. The guard asks it for
   one subject and one container — the container of the resource under
   decision — so a role granted somewhere else cannot reach this decision. *)
let holding ?(who = "bob") ?(where = "acme") role subject container =
  if subject = who && container = where then Some role else None

let nowhere _ _ = None
let always_eligible _ _ = Ok (Some { Seuil.from = -. max_float; until = max_float })
let never_excluded _ _ = Ok false

let request ?(roles = nowhere) ?(resource_role = nowhere) ?(eligible = always_eligible)
    ?(excluded = never_excluded) subject resource =
  { Example_guard.subject; resource; roles; resource_role; eligible; excluded }

let decision = function Ok _ -> "authorized" | Error Seuil.Denied -> "denied"

let check_decision name expected outcome =
  Alcotest.(check string) name expected (decision outcome)

(* ---------------------------------------------------------------- criterion 1 *)

(* Two consumers, two (SUBJECT, RESOURCE) pairs, and a route belonging to the
   second. [~proof] is the only thing that varies between the control and the
   fixture under test. *)
let two_instantiations ~proof =
  Printf.sprintf
    {ocaml|
module Member = struct
  type t = { member_id : string; global_administrator : bool }
  type id = string
  let id m = m.member_id
  let is_global_administrator m = m.global_administrator
end

module Project = struct
  type t = { project_id : string; organisation : string }
  type id = string
  type container_id = string
  type role = int
  let id p = p.project_id
  let container p = p.organisation
  let compare_role = Int.compare
  let administrative_role = 3
  let required_role _ = Some 1
end

module Account = struct
  type t = { account_id : string }
  type id = string
  let id a = a.account_id
  let is_global_administrator _ = false
end

module Note = struct
  type t = { note_id : string; folder : string }
  type id = string
  type container_id = string
  type role = int
  let id n = n.note_id
  let container n = n.folder
  let compare_role = Int.compare
  let administrative_role = 3
  let required_role _ = Some 1
end

module Example_guard = Seuil.Guard (Member) (Project) ()
module Notes = Seuil.Guard (Account) (Note) ()

(* A route of the second consumer, which accepts that consumer's proof. *)
let notes_route (proof : Notes.authorized) = Notes.resource_id proof

let carry (proof : %s) = notes_route proof
|ocaml}
    proof

(* One (SUBJECT, RESOURCE) pair, applied twice. Generativity is what makes
   these two applications different types; an applicative functor would make
   them the same one and this fixture would compile. *)
let one_pair_twice ~proof =
  Printf.sprintf
    {ocaml|
module Member = struct
  type t = { member_id : string; global_administrator : bool }
  type id = string
  let id m = m.member_id
  let is_global_administrator m = m.global_administrator
end

module Project = struct
  type t = { project_id : string; organisation : string }
  type id = string
  type container_id = string
  type role = int
  let id p = p.project_id
  let container p = p.organisation
  let compare_role = Int.compare
  let administrative_role = 3
  let required_role _ = Some 1
end

module First = Seuil.Guard (Member) (Project) ()
module Second = Seuil.Guard (Member) (Project) ()

let second_route (proof : Second.authorized) = Second.resource_id proof

let carry (proof : %s) = second_route proof
|ocaml}
    proof

let test_a_proof_does_not_travel_between_instantiations () =
  Compile_fixture.accepts "the second consumer's own proof"
    (two_instantiations ~proof:"Notes.authorized");
  Compile_fixture.rejects "a proof from the other instantiation"
    (two_instantiations ~proof:"Example_guard.authorized")
    ~expecting:"Example_guard.authorized"

let test_two_applications_of_one_pair_are_two_types () =
  Compile_fixture.accepts "the second application's own proof"
    (one_pair_twice ~proof:"Second.authorized");
  Compile_fixture.rejects "a proof from the first application"
    (one_pair_twice ~proof:"First.authorized")
    ~expecting:"First.authorized"

(* ---------------------------------------------------------------- criterion 2 *)

let interface () = Support.read_repository_file "lib/seuil.mli"

(* The text of [file] from the point [Guard] is introduced onwards. Both the
   signature and the implementation are asked about that region and not about
   the whole file: what a consumer supplies — [is_global_administrator] on its
   subject, [administrative_role] on its resource — is an input, declared
   above this point, while the questions below are about what the guard hands
   back and about what it does with those inputs. *)
let from_the_guard file =
  let text = Support.read_repository_file file in
  let marker = "module Guard " in
  let rec find i =
    if i + String.length marker > String.length text then
      Alcotest.failf "%s declares no %S" file marker
    else if String.sub text i (String.length marker) = marker then
      String.sub text i (String.length text - i)
    else find (i + 1)
  in
  find 0

let guard_signature () = from_the_guard "lib/seuil.mli"
let guard_implementation () = from_the_guard "lib/seuil.ml"
let lowercase = String.lowercase_ascii

let declared_of text keyword =
  Signature.declarations text
  |> List.filter (fun d -> d.Signature.keyword = keyword)
  |> List.map (fun d -> d.Signature.name)

let exported_values text = declared_of text "val"
let exported_types text = declared_of text "type"

let test_exactly_one_authorized_type_exists () =
  let signature = guard_signature () in
  let proof_types =
    Signature.declarations signature
    |> List.filter (fun d -> d.Signature.keyword = "type")
    |> List.map (fun d -> d.Signature.name)
    |> List.filter (fun name -> Support.contains ~needle:"authoriz" (lowercase name))
  in
  Alcotest.(check (list string))
    "the guard's signature declares one proof type and no other"
    [ "authorized" ] proof_types

let test_no_separate_administrative_proof_type_exists () =
  let signature = guard_signature () in
  let administrative =
    Signature.declarations signature
    |> List.filter (fun d ->
           let name = lowercase d.Signature.name in
           Support.contains ~needle:"admin" name)
    |> List.map (fun d -> d.Signature.keyword ^ " " ^ d.Signature.name)
  in
  Alcotest.(check (list string))
    "the guard exports no administrative type and no administrative query: \
     administrative privilege is an input, not a second path"
    [] administrative

(* The whole {e type} list of the guard, pinned, for the same reason the value
   list below is. Criterion 2 asks that exactly one [authorized] type exist and
   that no separate administrative proof type exist beside it, and the two
   filters above answer that by name — one on "authoriz", one on "admin". A
   second proof type is under no obligation to be called either: [Example_guard.ticket]
   passes both and is precisely the separate proof type the criterion rules
   out. Pinning the list can only be satisfied by declaring these two and
   nothing else, so any third type — whatever it is called — names itself
   here. *)
let test_the_guard_declares_the_proof_type_and_the_request_and_nothing_else () =
  Alcotest.(check (list string))
    "the proof type, the request the guard is asked about, and no third type — \
     so a separate administrative proof type cannot be declared under a name \
     no filter thought to look for"
    [ "authorized"; "request" ]
    (exported_types (guard_signature ()))

let test_the_type_pin_reports_a_planted_second_proof_type () =
  let assembling =
    "type authorized\n\
     type request = { subject : S.t }\n\
     type ticket = int\n\
     val decide : request -> (authorized, denial) result\n"
  in
  Alcotest.(check (list string))
    "a second proof type named nothing in particular is in the list, and so \
     fails the pin"
    [ "authorized"; "request"; "ticket" ]
    (exported_types assembling);
  Alcotest.(check (list string))
    "while the name filter criterion 2 also uses sees nothing at all" []
    (List.filter
       (fun name -> Support.contains ~needle:"admin" (lowercase name))
       (exported_types assembling))

(* Criterion 3's second half — "no parallel administrative query path exists" —
   is a claim about the guard's own code, not about its signature, and the
   signature checks above cannot reach it: a second consultation of the flag
   written inside [lib/seuil.ml] exports nothing and leaves every declaration
   list untouched. What the .mli claims is stronger and exact — the flag is an
   input to the effective container role "and to nothing else" — so the
   implementation is read for the flag and the occurrences are counted. One is
   the whole claim: the single call site in [effective_container_role]. *)
let test_the_flag_is_consulted_in_exactly_one_place () =
  let code = Signature.strip_comments (guard_implementation ()) in
  Alcotest.(check int)
    "the global administrative flag is consulted once by the guard — a second \
     consultation is the parallel administrative path criterion 3 rules out, \
     and it would be invisible to every check on the interface"
    1
    (Signature.occurrences code ~word:"is_global_administrator")

let test_the_counter_reports_a_planted_second_consultation () =
  let planted =
    "let effective r = if S.is_global_administrator r.subject then a else b\n\
     let shortcut r = S.is_global_administrator r.subject\n\
     (* a comment naming is_global_administrator means nothing *)\n"
  in
  Alcotest.(check int)
    "two consultations are counted as two"
    2
    (Signature.occurrences
       (Signature.strip_comments planted)
       ~word:"is_global_administrator");
  Alcotest.(check int)
    "an occurrence inside a longer identifier is not one"
    0
    (Signature.occurrences "let is_global_administrator_of x = x" ~word:"administrator");
  Alcotest.(check bool)
    "and the counter agrees with the reader it generalizes"
    (Signature.mentions "R.administrative_role" ~word:"administrative_role")
    (Signature.occurrences "R.administrative_role" ~word:"administrative_role" > 0)

(* The whole export list of the guard, pinned. The interface says in prose
   that a caller cannot assemble a decision out of pieces — no role check, no
   eligibility check, nothing returning a [bool]. A check on names containing
   "admin" cannot enforce that: [may_read] would pass it. Pinning the list can
   only be satisfied by exporting exactly these four and nothing else, so the
   day a partial check is added this test names it. [issue_enrolment_grant]
 is the fourth: it takes an [authorized] value as its own proof
   of the operator's authority (Law #3) rather than adding a way to assemble
   one, so it belongs on this list without weakening what the list proves. *)
let test_the_guard_exports_the_entry_point_two_readers_and_grant_issuance () =
  Alcotest.(check (list string))
    "the decision entry point, the two readers of a proof, the \
     authorized-gated grant issuer, and no fifth value"
    [ "decide"; "subject_id"; "resource_id"; "issue_enrolment_grant" ]
    (exported_values (guard_signature ()))

let test_the_guard_exports_nothing_returning_a_bool () =
  Alcotest.(check (list string))
    "no exported value of the guard answers part of the question on its own"
    []
    (Signature.values_returning (guard_signature ()) ~word:"bool")

let test_one_consumer_one_instantiation_one_proof_type () =
  (* Written against the instantiation this file makes: two routes of the same
     consumer, one ordinary and one administrative-only, take the same proof
     type because there is only one. *)
  let ordinary (proof : Example_guard.authorized) = Example_guard.resource_id proof in
  let reads_the_subject (proof : Example_guard.authorized) = Example_guard.subject_id proof in
  let subject = member ~administrator:true "ada" in
  let resource = project ~needs:(Some 1) "atlas" in
  match Example_guard.decide ~now:0. (request subject resource) with
  | Error Seuil.Denied -> Alcotest.fail "the administrator was denied"
  | Ok proof ->
    Alcotest.(check string) "the proof names its resource" "atlas" (ordinary proof);
    Alcotest.(check string)
      "the same proof is what the other route reads" "ada"
      (reads_the_subject proof)

(* ---------------------------------------------------------------- criterion 3 *)

let test_the_flag_raises_the_effective_container_role () =
  let resource = project ~needs:(Some 3) "atlas" in
  let ordinary = member "bob" and administrator = member ~administrator:true "bob" in
  check_decision "a container role of 1 is not enough for a resource needing 3"
    "denied"
    (Example_guard.decide ~now:0. (request ~roles:(holding 1) ordinary resource));
  check_decision "the same request with the flag is authorized" "authorized"
    (Example_guard.decide ~now:0. (request ~roles:(holding 1) administrator resource))

let test_the_flag_raises_the_role_rather_than_bypassing_the_comparison () =
  (* [administrative_role] is 3. A resource needing 4 is out of reach even for
     an administrator: the flag is an input to the role comparison, not a way
     around it. A mutation that turned the flag into a short-circuit "grant"
     would pass every other case in this suite and fail here. *)
  let resource = project ~needs:(Some 4) "vault" in
  check_decision "the flag does not reach beyond the administrative role"
    "denied"
    (Example_guard.decide ~now:0.
       (request ~roles:(holding 1) (member ~administrator:true "bob") resource))

let test_the_flag_never_lowers_a_higher_role () =
  let resource = project ~needs:(Some 5) "vault" in
  check_decision "a granted role above the administrative one survives the flag"
    "authorized"
    (Example_guard.decide ~now:0.
       (request ~roles:(holding 5) (member ~administrator:true "bob") resource))

let test_no_grant_and_no_flag_is_denied () =
  let resource = project ~needs:(Some 1) "atlas" in
  check_decision "a subject with no role in the container is denied" "denied"
    (Example_guard.decide ~now:0. (request (member "bob") resource))

(* The container is not decoration. [RESOURCE.container] is what the guard
   keys the role lookup on, so a role held in another organisation is not a
   role over this project — and neither is a role held by another member. A
   guard that asked for the role by any other key would pass the cases above
   and fail these two. *)
let test_a_role_held_in_another_container_does_not_count () =
  let resource = project ~organisation:"other" ~needs:(Some 1) "atlas" in
  check_decision "a role held in acme does not reach a project of other"
    "denied"
    (Example_guard.decide ~now:0. (request ~roles:(holding ~where:"acme" 5) (member "bob") resource));
  check_decision "and the same role held where the project is does" "authorized"
    (Example_guard.decide ~now:0. (request ~roles:(holding ~where:"other" 5) (member "bob") resource))

let test_a_role_held_by_another_subject_does_not_count () =
  let resource = project ~needs:(Some 1) "atlas" in
  check_decision "carol's role in acme does not authorize bob" "denied"
    (Example_guard.decide ~now:0. (request ~roles:(holding ~who:"carol" 5) (member "bob") resource));
  check_decision "and it does authorize carol" "authorized"
    (Example_guard.decide ~now:0. (request ~roles:(holding ~who:"carol" 5) (member "carol") resource))

let test_an_unclassified_resource_is_denied () =
  (* Law #4: the resource names no required role, so there is nothing to
     compare against and the answer is no — for an administrator too. *)
  let resource = project ~needs:None "unfiled" in
  check_decision "an unclassified resource is denied" "denied"
    (Example_guard.decide ~now:0. (request ~roles:(holding 5) (member "bob") resource));
  check_decision "an unclassified resource is denied to an administrator too"
    "denied"
    (Example_guard.decide ~now:0.
       (request ~roles:(holding 5) (member ~administrator:true "bob") resource))

(* ---------------------------------------------------------------- criterion 4 *)

let test_the_proof_has_exactly_one_producer () =
  let producers = Signature.values_returning (interface ()) ~word:"authorized" in
  Alcotest.(check (list string))
    "exactly one exported value has authorized in result position, and it is \
     the guard's decision entry point"
    [ "decide" ] producers

let test_no_exported_type_mentions_the_proof () =
  Alcotest.(check (list string))
    "no exported record, variant or tuple carries an authorized value out"
    []
    (Signature.types_mentioning (interface ()) ~word:"authorized")

(* Values with the word in an argument {e and} in the result: the shape of a
   function that takes a proof and hands back a proof. One of those would let
   a route hold a proof granted on a low-classification project and obtain
   from it a proof on the administrative one, which is exactly what criterion
   4 says cannot happen. *)
let values_relaying text ~word =
  Signature.declarations text
  |> List.filter (fun declaration ->
         declaration.Signature.keyword = "val"
         &&
         match
           List.rev (Signature.top_level_arrow_parts declaration.Signature.body)
         with
         | result :: arguments ->
           Signature.mentions result ~word
           && List.exists (fun a -> Signature.mentions a ~word) arguments
         | [] -> false)
  |> List.map (fun declaration -> declaration.Signature.name)

let test_the_reader_reports_a_planted_relay () =
  let relaying =
    "val decide : request -> (authorized, denial) result\n\
     val retarget : authorized -> resource -> authorized\n"
  in
  Alcotest.(check (list string))
    "a value taking a proof and returning one is reported" [ "retarget" ]
    (values_relaying relaying ~word:"authorized")

let test_no_exported_value_turns_one_proof_into_another () =
  Alcotest.(check (list string))
    "nothing exported takes an authorized value and hands back an authorized \
     value, so a proof granted on one resource cannot become a proof on \
     another"
    []
    (values_relaying (interface ()) ~word:"authorized")

let consumer ~body =
  Printf.sprintf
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

%s
|ocaml}
    body

(* ------------------------------------ the abstraction, read off the interface *)

(* Law #3's structural half. [authorized] is unforgeable because the shipped
   interface gives it no representation: no record to fill in, no constructor
   to apply, no alias to some type a consumer already has. That is a property
   of the declaration itself, and neither the producer list nor the export
   list can see it — both are satisfied by an interface that declares
   [type authorized = { granted_to : S.id; granted_on : R.id }] and exports
   exactly the same three values. *)
let test_the_proof_type_is_declared_with_no_representation () =
  Alcotest.(check bool)
    "the guard declares authorized abstract, so a consumer has no record, \
     variant or alias to build one out of"
    true
    (List.mem "authorized" (Signature.abstract_types (guard_signature ())))

let test_the_reader_reports_a_planted_representation () =
  let exposed =
    "type authorized = { granted_to : S.id; granted_on : R.id }\n\
     val decide : request -> (authorized, denial) result\n"
  in
  Alcotest.(check (list string))
    "a type given a representation is not reported abstract" []
    (Signature.abstract_types exposed);
  Alcotest.(check (list string))
    "and an alias is not either" []
    (Signature.abstract_types "type authorized = string\n");
  Alcotest.(check (list string))
    "while the declaration with no body is" [ "authorized" ]
    (Signature.abstract_types "type authorized\n(** the proof *)\n")

(* The representation the guard actually uses, read out of [lib/seuil.ml], so
   that the fixture below forges by the fields that exist rather than by
   fields chosen once and left to rot. A fixture naming fields the
   implementation dropped is refused for the wrong reason and proves
   nothing. *)
let representation_fields () =
  let declaration =
    Signature.declarations (Support.read_repository_file "lib/seuil.ml")
    |> List.find_opt (fun d ->
           d.Signature.keyword = "type" && d.Signature.name = "authorized")
  in
  match declaration with
  | None ->
    Alcotest.fail
      "lib/seuil.ml declares no type authorized: this fixture forges by the \
       proof's own representation and has nothing to forge with"
  | Some declaration -> (
    match Signature.record_fields declaration.Signature.body with
    | [] ->
      Alcotest.failf
        "the proof is no longer a record in lib/seuil.ml (its body is %S), so \
         this fixture must be rewritten against whatever it is now"
        declaration.Signature.body
    | fields -> fields)

(* The control declares the same record itself and fills it in; the fixture
   differs by one substitution, the module the record is read from. Against
   the shipped interface the fields are not there to name, and the compiler
   says so. *)
let forging_by_representation ~module_ =
  let fields = representation_fields () in
  let bindings =
    String.concat "; "
      (List.map (fun field -> Printf.sprintf "%s.%s = \"x\"" module_ field) fields)
  in
  let declaration =
    String.concat "; " (List.map (fun field -> field ^ " : string") fields)
  in
  consumer
    ~body:
      (Printf.sprintf
         "module Local = struct type authorized = { %s } end\n\
          let forged : %s.authorized = { %s }"
         declaration module_ bindings)

let test_the_proof_cannot_be_built_out_of_its_representation () =
  Compile_fixture.accepts "a record of the consumer's own"
    (forging_by_representation ~module_:"Local");
  Compile_fixture.rejects "the guard's proof, filled in field by field"
    (forging_by_representation ~module_:"Example_guard")
    ~expecting:"Unbound record field"

(* [decide]'s first top-level argument, read off the shipped interface rather
   than assumed to still be labelled [~now]: [Signature.declarations] gives
   back everything after the name, so the body of
   [val decide : now:float -> ...] starts with [" : now:float ..."], and
   trimming that leading colon before handing the rest to
   {!Signature.top_level_arrow_parts} isolates the labelled argument alone.
   Deriving it here means a future rename of [now] breaks this fixture for the
    reason it demonstrates (an arity mismatch) rather than being
   silently reproduced by a hand-typed label that no longer matches. *)
let decide_first_label () =
  let declaration =
    Signature.declarations (interface ())
    |> List.find_opt (fun d ->
           d.Signature.keyword = "val" && d.Signature.name = "decide")
  in
  match declaration with
  | None -> Alcotest.fail "lib/seuil.mli declares no val decide"
  | Some declaration -> (
    let body = String.trim declaration.Signature.body in
    let body =
      if String.length body > 0 && body.[0] = ':' then
        String.trim (String.sub body 1 (String.length body - 1))
      else body
    in
    match Signature.top_level_arrow_parts body with
    | first :: _ :: _ -> (
      match String.index_opt first ':' with
      | Some i -> String.sub first 0 i
      | None ->
        Alcotest.failf
          "decide's first argument (%S) carries no label to build the \
           fixture's call with"
          first)
    | _ ->
      Alcotest.failf
        "val decide has no top-level arrow in its body (%S): this fixture \
         cannot derive an argument shape from it"
        declaration.Signature.body)

let test_the_proof_is_produced_only_by_the_entry_point () =
  let label = decide_first_label () in
  Compile_fixture.accepts "asking the guard"
    (consumer
       ~body:
         (Printf.sprintf
            "let ask (r : Example_guard.request) : (Example_guard.authorized, Seuil.denial) \
             result = Example_guard.decide ~%s:0. r"
            label));
  Compile_fixture.rejects "building the proof as a record"
    (consumer
       ~body:
         "let forged (s : Member.t) (p : Project.t) : Example_guard.authorized = \
          { subject = s; resource = p }")
    ~expecting:"Unbound record field";
  Compile_fixture.rejects "passing the request off as the proof"
    (consumer ~body:"let forged (r : Example_guard.request) : Example_guard.authorized = r")
    ~expecting:"Example_guard.authorized"

(* There is no administrative proof type to name, so a route cannot be written
   over one. This is the half of criterion 4 that the compiler answers: not
   "the route refuses the value" but "the route the criterion worries about
   cannot be written at all". *)
let test_an_administrative_proof_type_cannot_even_be_named () =
  Compile_fixture.accepts "a route over the one proof type there is"
    (consumer
       ~body:"let route (proof : Example_guard.authorized) = Example_guard.resource_id proof");
  List.iter
    (fun name ->
      Compile_fixture.rejects
        (Printf.sprintf "a route over %s" name)
        (consumer
           ~body:(Printf.sprintf "let route (proof : %s) = proof" name))
        ~expecting:"Unbound type constructor")
    [ "Example_guard.administrative"; "Example_guard.admin_authorized"; "Example_guard.authorized_admin" ]

(* An administrative-only route in a consumer, written the only way seuil
   leaves open: the resource it guards is the one classified at the
   administrative role, and its authority is what the guard says about that
   resource. Its parameter is therefore a request, not a proof — so handing it
   a project-scoped proof is a type error, and [authorized] being abstract
   there is no coercion into a request either. *)
let administrative_route ~argument =
  consumer
    ~body:
      (Printf.sprintf
         "let console = { Project.project_id = \"console\"; organisation = \
          \"acme\"; needs = Some Project.administrative_role }\n\
          let administrative_only (r : Example_guard.request) = Example_guard.decide ~now:0. { \
          Example_guard.subject = r.Example_guard.subject; resource = console; roles = \
          r.Example_guard.roles; resource_role = r.Example_guard.resource_role; eligible = \
          r.Example_guard.eligible; excluded = r.Example_guard.excluded }\n\
          let call (x : %s) = administrative_only x"
         argument)

let test_an_administrative_route_cannot_be_handed_a_proof () =
  Compile_fixture.accepts "the request the route is written over"
    (administrative_route ~argument:"Example_guard.request");
  Compile_fixture.rejects "a project-scoped proof handed to the route"
    (administrative_route ~argument:"Example_guard.authorized")
    ~expecting:"Example_guard.request"

(* And the behaviour behind it: a project-scoped proof is not administrative
   reach, because reaching the administratively-classified resource is decided
   by the same comparison as everything else. The member who holds role 1 over
   atlas gets a proof on atlas and is refused on the console; only the flag,
   raising the effective container role, gets one there. *)
let test_a_project_scoped_proof_is_not_administrative_reach () =
  let atlas = project ~needs:(Some 1) "atlas" in
  let console = project ~needs:(Some Project.administrative_role) "console" in
  let roles = holding 1 in
  check_decision "the member is authorized on the project it has a role over"
    "authorized"
    (Example_guard.decide ~now:0. (request ~roles (member "bob") atlas));
  check_decision "and refused on the administratively-classified resource"
    "denied"
    (Example_guard.decide ~now:0. (request ~roles (member "bob") console));
  check_decision "which the flag reaches, by raising the role and nothing else"
    "authorized"
    (Example_guard.decide ~now:0. (request ~roles (member ~administrator:true "bob") console))

(* ------------------------------------- a denial reveals only its class *)

(* The [denial] type states, in the .mli, that a caller cannot tell an unknown
   subject from an insufficient role from an unclassified resource. That is a
   guarantee about the shape of a variant, and it is defeated in two ways: a
   second constructor names the cause, and a payload on the single constructor
   carries it. Pinning the constructor list — kept whole, payload included —
   rejects both, whatever the addition is called. A name filter could not: a
   cause spelled [Denied_because] passes any filter looking for a cause. *)
let test_a_denial_names_one_class_and_carries_nothing () =
  Alcotest.(check (list string))
    "the denial a caller sees is one constructor carrying nothing, so there is      no cause to read out of it"
    [ "Denied" ]
    (Signature.constructors (interface ()) ~type_:"denial")

let test_the_constructor_reader_reports_a_planted_cause () =
  Alcotest.(check (list string))
    "a second constructor is reported, whatever it is called"
    [ "Denied"; "Unfiled_resource" ]
    (Signature.constructors "type denial = Denied | Unfiled_resource\n"
       ~type_:"denial");
  Alcotest.(check (list string))
    "and so is a cause carried inside the one constructor"
    [ "Denied of string" ]
    (Signature.constructors "type denial = Denied of string\n" ~type_:"denial");
  Alcotest.(check (list string))
    "a record body declares no constructor" []
    (Signature.constructors "type denial = { cause : string }\n" ~type_:"denial");
  Alcotest.(check (list string))
    "neither does an alias" []
    (Signature.constructors "type denial = string\n" ~type_:"denial");
  Alcotest.(check (list string))
    "and a type of another name is not this type" []
    (Signature.constructors "type refusal = Denied\n" ~type_:"denial")

(* And the answer driven: three causes the guard keeps apart internally — no
   role at all, a role too low, a resource carrying no classification — reach
   the caller as one and the same value. The pin above is what keeps this from
   being vacuous: with a second constructor in the type these three could
   differ, and this case would be the one that noticed. *)
let test_three_causes_reach_the_caller_as_one_denial () =
  let denial name outcome =
    match outcome with
    | Ok _ -> Alcotest.failf "%s: the request was authorized" name
    | Error denial -> denial
  in
  let no_role =
    denial "no role in the container"
      (Example_guard.decide ~now:0. (request (member "bob") (project ~needs:(Some 1) "atlas")))
  in
  let too_low =
    denial "a role below the one required"
      (Example_guard.decide ~now:0.
         (request ~roles:(holding 1) (member "bob") (project ~needs:(Some 5) "vault")))
  in
  let unclassified =
    denial "a resource carrying no classification"
      (Example_guard.decide ~now:0.
         (request ~roles:(holding 5) (member "bob") (project ~needs:None "unfiled")))
  in
  Alcotest.(check bool)
    "the three causes are one denial, so a caller cannot tell them apart"
    true
    (no_role = too_low && too_low = unclassified)

let test_a_consumer_cannot_read_a_cause_out_of_a_denial () =
  Compile_fixture.accepts "the one class a denial has"
    (consumer ~body:"let seen (d : Seuil.denial) = match d with Seuil.Denied -> 0");
  Compile_fixture.rejects "a consumer asking which cause it was"
    (consumer
       ~body:
         "let seen (d : Seuil.denial) = match d with Seuil.Denied -> 0 | \
          Seuil.Unclassified_resource -> 1")
    ~expecting:"Unbound constructor"

(* ----------------------------- the proof Law #7 asks of a structural guarantee *)

(* Law #7 wants every security invariant proven by a mutation that removes the
   guarantee and makes the suite fail. For [authorized]-constructible-only-by-
   the-guard no value mutation can do that: the guarantee is the shape of a
   type and [mutaml]'s operators change expressions, so a per-change run over
   [lib/seuil.ml] kills mutants of the role comparison and proves nothing
   whatever about the abstraction. Reading such a kill as coverage is exactly
   how a coarse gate reports an invariant proven on the strength of unrelated
   work.

   So the mutation this invariant gets is a mutation of the interface, and it
   is run here rather than named here. *)

(* The two lists are pinned against each other by {e which guarantee credits
   which removal}, and not by name alone. A name-only pin is satisfied by a
   mutation filed under the wrong invariant: the gate would report
   [authorized-constructible-only-by-the-guard] proven by a removal that
   takes some other guarantee away, which is the coarse reading this whole
   mapping exists to prevent. Each mutation records the guarantee it removes,
   and that field is read here — a field nothing reads is a mapping nothing
   checks. *)
let mutation_credits mutations =
  List.sort compare
    (List.map
       (fun (m : Signature_mutation.t) ->
         (Seuil_mutation.Guarantee.name m.guarantee, m.name))
       mutations)

(* The driven removals proving one of the eight named guarantees, alongside
   the structural [t] list above — [Signature_mutation.driven] also carries
   removals proving requirements outside those eight guarantees, and those are [None] here rather
   than a pin's business. *)
let driven_credits driven =
  List.sort compare
    (List.filter_map
       (fun (d : Signature_mutation.driven) ->
         match d.guarantee with
         | None -> None
         | Some guarantee -> Some (Seuil_mutation.Guarantee.name guarantee, d.removal))
       driven)

let gate_credits mapping =
  let of_list get =
    List.concat_map
      (fun (guarantee, names) ->
        List.map (fun name -> (Seuil_mutation.Guarantee.name guarantee, name)) names)
      (get mapping)
  in
  List.sort compare
    (of_list Seuil_mutation.Guarantee.structural @ of_list Seuil_mutation.Guarantee.driven)

let test_the_signature_mutations_are_the_ones_the_gate_names () =
  Alcotest.(check (list (pair string string)))
    "every signature or driven mutation the mutation gate names is run by \
     this suite, under the guarantee the gate credits it to, and every \
     mutation this suite runs under a guarantee is named there — a name with \
     no mutation behind it proves nothing, a mutation nothing names is a \
     proof the gate cannot report, and a mutation filed under the wrong \
     invariant is a guarantee reported proven by the removal of a different \
     one"
    (gate_credits Seuil_mutation.Guarantee.mapping)
    (List.sort compare
       (mutation_credits Signature_mutation.all @ driven_credits Signature_mutation.driven))

(* And the pin's own negative control: refile one mutation under another
   invariant, with its name and every other field untouched, and the pin must
   report it. Without this, "the field is read" would itself be a claim in
   prose. *)
let test_the_pin_reports_a_miscredited_mutation () =
  match Signature_mutation.all with
  | [] -> Alcotest.fail "no signature mutation to refile"
  | mutation :: rest ->
    let miscredited =
      {
        mutation with
        Signature_mutation.guarantee =
          Seuil_mutation.Guarantee.Unclassified_resource_denied;
      }
    in
    Alcotest.(check bool)
      "a mutation filed under another guarantee no longer matches the gate — \
       and its name still does, so the name-only reading would pass it"
      true
      (mutation_credits (miscredited :: rest)
      <> gate_credits Seuil_mutation.Guarantee.mapping)

let test_the_structural_guarantee_is_not_claimed_by_the_value_mutation_gate () =
  (* Every currently credited value guarantee has its own named removal.
     A future By_mutation entry must not silently bypass the CI job's focused
     driven-removal proof: the per-change job runs this case and fails until
     that entry has its own explicitly wired evidence. *)
  Alcotest.(check (list string))
    "the per-change CI job has no untested generated-mutant credit"
    []
    (Seuil_mutation.Guarantee.mapping
    |> List.filter_map (function
         | guarantee, Seuil_mutation.Guarantee.By_mutation (_ :: _) ->
           Some (Seuil_mutation.Guarantee.name guarantee)
         | _ -> None));
  Alcotest.(check (list string))
    "and the three guarantees that live in the shape of a type are proven by \
     signature mutation instead"
    [
      Seuil_mutation.Guarantee.name
        Seuil_mutation.Guarantee.Authorized_constructible_only_by_the_guard;
      Seuil_mutation.Guarantee.name Seuil_mutation.Guarantee.No_plaintext_secret;
      Seuil_mutation.Guarantee.name
        Seuil_mutation.Guarantee.Denial_reveals_only_its_class;
    ]
    (Seuil_mutation.Guarantee.structural Seuil_mutation.Guarantee.mapping
    |> List.map (fun (guarantee, _) -> Seuil_mutation.Guarantee.name guarantee));
  Alcotest.(check (list string))
    "all four expressible value guarantees have independent driven removals"
    [
      Seuil_mutation.Guarantee.name Seuil_mutation.Guarantee.Single_use_challenge;
      Seuil_mutation.Guarantee.name Seuil_mutation.Guarantee.Revoked_eligibility_never_authorizes;
      Seuil_mutation.Guarantee.name Seuil_mutation.Guarantee.Monotone_role_resolution;
      Seuil_mutation.Guarantee.name
        Seuil_mutation.Guarantee.Unclassified_resource_denied;
    ]
    (Seuil_mutation.Guarantee.driven Seuil_mutation.Guarantee.mapping
    |> List.map (fun (guarantee, _) -> Seuil_mutation.Guarantee.name guarantee))

(* And the mutations themselves, each put to a real compiler in four steps:
   the check it defeats holds on the shipped interface and the forging
   consumer is refused there; the mutant compiles — a mutant that does not
   compile does not count as killed — the check fails on the mutated text, and
   the consumer that could not forge a proof now can. *)
let test_every_signature_mutation_compiles_and_is_killed () =
  List.iter
    (fun mutation ->
      let name = mutation.Signature_mutation.name in
      Alcotest.(check bool)
        (name ^ ": the check it defeats holds on the shipped interface")
        true
        (mutation.Signature_mutation.defeats (interface ()));
      Signature_mutation.with_library None (function
        | Error output ->
          Alcotest.failf
            "%s: the shipped library did not compile in the fixture, so \
             nothing below is a comparison against it:\n%s"
            name output
        | Ok include_directory ->
          Compile_fixture.rejects ~include_directory
            ?packages:mutation.Signature_mutation.packages
            (name ^ ": the forging consumer, against the shipped library")
            (consumer ~body:mutation.Signature_mutation.forges)
            ~expecting:mutation.Signature_mutation.refused_because);
      Alcotest.(check bool)
        (name ^ ": and no longer holds once the mutation removed it")
        false
        (mutation.Signature_mutation.defeats
           (Signature_mutation.mutated mutation ~file:"lib/seuil.mli"));
      Signature_mutation.with_library (Some mutation) (function
        | Error output ->
          Alcotest.failf
            "%s: the mutant does not compile, so per Law #7 it does not count \
             as killed and the guarantee still lacks its proof; give it a \
             different mutation:\n%s"
            name output
        | Ok include_directory ->
          Compile_fixture.accepts ~include_directory
            ?packages:mutation.Signature_mutation.packages
            (name
           ^ ": with the guarantee removed, the consumer forges a proof the \
              guard never granted")
            (consumer ~body:mutation.Signature_mutation.forges)))
    Signature_mutation.all

let test_plaintext_mutant_preserves_stored_digest_comparison () =
  let mutation =
    match List.find_opt (fun (m : Signature_mutation.t) ->
        m.name = "token-digest-plaintext-exported") Signature_mutation.all with
    | Some mutation -> mutation
    | None -> Alcotest.fail "plaintext mutation missing from the published list" in
  let driver = {ocaml|
let raw = Digestif.SHA256.(to_raw_string (digest_string "plaintext-mutant-fixture"))
let near = Bytes.of_string raw
let () =
  Bytes.set near 0 (Char.chr (Char.code (Bytes.get near 0) lxor 1));
  let presented = Seuil.hash_token "plaintext-mutant-fixture" in
  exit (if Seuil.token_digest_matches_stored_bytes presented ~stored_hash:raw
           && not (Seuil.token_digest_matches_stored_bytes presented ~stored_hash:(Bytes.to_string near))
           && not (Seuil.token_digest_matches_stored_bytes presented ~stored_hash:(String.sub raw 0 31))
        then 0 else 1)
|ocaml} in
  Signature_mutation.with_driver ~name:mutation.name ~edits:mutation.edits
    ~drives:driver (function
      | Error output -> Alcotest.failf "plaintext mutant did not compile: %s" output
      | Ok executable ->
        let status, output = Support.run executable [] in
        Alcotest.(check int) ("plaintext mutant preserves digest comparison: " ^ output)
          0 status)

(* --------------------------------------- the raising the .mli rules out *)

(* The interface says the entry point answers with a [result] and never with
   an exception of its own, naming the five constructs it rules out (Law #5).
   It deliberately does not say the entry point is total: [request.roles] and
   the functions [S] and [R] supply are the caller's, they are evaluated
   during the decision, and an exception out of one of them travels out of
   [decide]. A claim about those closures would be a claim no check here
   could make, which is the defect Law #8 names; what this repository can
   answer for is its own source, and that is what the .mli claims and what is
   checked below.

   A sentence cannot fail a build, so both library files are read for those
   five words — outside comments, where they mean what they say — and the day
   one appears this names it. The reader is the same one the signature checks
   use, so a comment quoting [failwith] is not a violation and a [failwith] a
   comment sits beside still is. *)
let test_the_library_neither_raises_nor_asserts_nor_fails () =
  let forbidden = [ "raise"; "raise_notrace"; "assert"; "failwith"; "invalid_arg" ] in
  let offences =
    List.concat_map
      (fun file ->
        let code = Signature.strip_comments (Support.read_repository_file file) in
        List.filter_map
          (fun word ->
            if Signature.mentions code ~word then Some (file ^ ": " ^ word) else None)
          forbidden)
      [ "lib/seuil.ml"; "lib/seuil.mli" ]
  in
  Alcotest.(check (list string))
    "no authorization code path raises, asserts or calls failwith (Law #5)" []
    offences

(* And the reader, on a source planted with each of them, so that an empty
   answer above is an answer and not a reader that looks at nothing. *)
let test_the_reader_reports_a_planted_raise () =
  let planted =
    "let f x = if x then raise Not_found else 0
     (* this comment says failwith and assert and means neither *)
"
  in
  let code = Signature.strip_comments planted in
  Alcotest.(check bool) "the raise in the code is found" true
    (Signature.mentions code ~word:"raise");
  Alcotest.(check bool) "the failwith in the comment is not" false
    (Signature.mentions code ~word:"failwith");
  Alcotest.(check bool) "and neither is the assert" false
    (Signature.mentions code ~word:"assert")

(* ------------------------------------------- the reader that answers 2 and 4 *)

(* Criteria 2 and 4 are answered by reading the shipped interface, so a defect
   in the reader is a defect in the answer — a reader that finds nothing
   reports a clean signature. These cases pin what it must find, and pin it on
   signatures planted to leak, not only on the real one. *)

let test_the_reader_splits_a_type_at_its_result () =
  Alcotest.(check (list string))
    "the result of an arrow type is its last part, not its first"
    [ ": request"; "(authorized, denial) result" ]
    (Signature.top_level_arrow_parts ": request -> (authorized, denial) result");
  Alcotest.(check (list string))
    "an arrow inside a parameter is not a top-level arrow"
    [ ": (int -> int)"; "authorized" ]
    (Signature.top_level_arrow_parts ": (int -> int) -> authorized")

let test_the_reader_matches_whole_identifiers () =
  Alcotest.(check bool) "authorized is found on its own" true
    (Signature.mentions "(authorized, denial) result" ~word:"authorized");
  Alcotest.(check bool) "and not inside a longer identifier" false
    (Signature.mentions "unauthorized_project" ~word:"authorized")

let test_the_reader_ignores_comments () =
  let text = "val decide : request -> denial\n(** returns an (* inner *) authorized value *)\n" in
  Alcotest.(check (list string))
    "a value named only in a comment does not count as a producer" []
    (Signature.values_returning text ~word:"authorized");
  Alcotest.(check int) "and the line count is unchanged"
    (List.length (String.split_on_char '\n' text))
    (List.length (String.split_on_char '\n' (Signature.strip_comments text)))

let test_the_reader_reports_a_planted_leak () =
  let leaking =
    "type authorized\n\
     val decide : request -> (authorized, denial) result\n\
     val of_string : string -> authorized\n\
     type ticket = { proof : authorized; issued : int }\n"
  in
  Alcotest.(check (list string))
    "a second producer is reported" [ "decide"; "of_string" ]
    (Signature.values_returning leaking ~word:"authorized");
  Alcotest.(check (list string))
    "a record carrying the proof out is reported" [ "ticket" ]
    (Signature.types_mentioning leaking ~word:"authorized")

(* And the export-list reader, on a signature planted with the very thing the
   pinned list exists to catch: a partial check whose name says nothing. *)
let test_the_reader_reports_a_planted_partial_check () =
  let assembling =
    "type authorized\n\
     val decide : request -> (authorized, denial) result\n\
     val may_read : S.t -> R.t -> bool\n"
  in
  Alcotest.(check (list string))
    "the added value is in the export list" [ "decide"; "may_read" ]
    (exported_values assembling);
  Alcotest.(check (list string))
    "and it is reported as answering part of the question on its own"
    [ "may_read" ]
    (Signature.values_returning assembling ~word:"bool")

(* --------------------------- the removal a run, and not a compiler, catches *)

(* Some guarantees here are behavioural because no reader or compiler can see
   the removal at all — the administrative flag turned into a short-circuit
   grant type-checks perfectly and leaves every declaration list untouched.
   Single-use consumption's own two removals are behavioural for a different
   reason: they *are* value mutations mutaml could apply, but crediting them
   from a kill anywhere in [lib/seuil.ml] would also credit the fail-closed
   guarantee sharing that module. Either way, the removal is applied to the
   shipped sources, the mutated library is built, and a program driving the
   guarantee is linked against it and run: it exits zero against the shipped
   library and non-zero against the mutant. That is what Law #7 asks — a
   mutation that removes the guarantee and makes the check fail — and the
   mutant compiling is required rather than hoped, because one that does not
   compile is not a kill. *)
(* Each removal builds the library twice and runs a driver against each build,
   which takes over a minute when done one after another. The builds are
   independent of each other, so each one runs in a child process of its own,
   a few at a time, and only the answers come back; every check below is
   still made here, in the suite's own process, in the order
   [Signature_mutation.driven] lists them. A child gets a temporary directory of its own before it builds
   anything: [Filename.temp_file]'s generator is inherited across [fork], and
   two children sharing it would race for the same fixture names. A child
   that dies without an answer has its item recomputed here, so whatever
   killed it is raised in the suite's process rather than lost. *)
let parallel_map ?(width = 8) f items =
  let items = Array.of_list items in
  let results = Array.make (Array.length items) None in
  let parent_temp = Filename.get_temp_dir_name () in
  let running = Hashtbl.create width in
  let spawn i =
    let scratch = Filename.temp_dir ~temp_dir:parent_temp "seuil-parallel" "" in
    let answer = Filename.concat scratch "answer" in
    flush_all ();
    match Unix.fork () with
    | 0 ->
      let code =
        try
          Filename.set_temp_dir_name scratch;
          let value = f items.(i) in
          let oc = open_out_bin answer in
          Marshal.to_channel oc value [];
          close_out oc;
          0
        with _ -> 1
      in
      Unix._exit code
    | pid -> Hashtbl.replace running pid (i, scratch, answer)
  in
  (* Whichever child finishes first frees its slot: one slow driver does not
     hold back the ones queued behind it. *)
  let collect () =
    let pid, status = Unix.wait () in
    match Hashtbl.find_opt running pid with
    | None -> ()
    | Some (i, scratch, answer) ->
      Hashtbl.remove running pid;
      (match status with
      | Unix.WEXITED 0 ->
        let ic = open_in_bin answer in
        results.(i) <- Some (Marshal.from_channel ic);
        close_in ic
      | _ -> ());
      Support.remove_tree scratch
  in
  Array.iteri
    (fun i _ ->
      while Hashtbl.length running >= width do collect () done;
      spawn i)
    items;
  while Hashtbl.length running > 0 do collect () done;
  Array.to_list
    (Array.mapi
       (fun i item -> match results.(i) with Some value -> value | None -> f item)
       items)

let test_the_driven_removal_is_applied_and_killed () =
  Alcotest.(check (list string))
    "the driven removals this suite applies, and no name with nothing behind it"
    [
      "administrative-flag-short-circuits-the-decision";
      "unclassified-resource-authorized-by-default";
      "unknown-identifier-returns-early";
      "retry-after-varies-with-the-denial-class";
      "counter-value-resets-past-the-threshold";
      "bound-pressure-stops-evicting";
      "locked-row-evictable";
      "locked-table-admits-past-the-bound";
      "attempt-key-length-uncapped";
      "attempt-key-forms-not-separated";
      "reserve-admits-without-counting";
      "password-reserve-replaced-by-a-read";
      "password-success-refund-removed";
      "ssh-reserve-replaced-by-a-read";
      "ssh-success-refund-removed";
      "single-use-challenge-replay-permitted";
      "single-use-challenge-binding-ignored";
      "challenge-expiry-ignored";
      "ssh-challenge-not-consumed";
      "challenge-consume-digest-recheck-removed";
      "expired-token-authorizes";
      "revoked-token-authorizes";
      "attempt-key-derived-from-identifier";
      "resource-role-lowers-the-container-role";
      "exclusion-mandatory-field-check-removed";
      "exclusion-stage-reordered-after-role-comparison";
      "invitation-unknown-role-denial-removed";
      "subject-pending-check-removed";
      "assertion-signature-unverified";
      "assertion-challenge-replay-permitted";
      "assertion-challenge-expiry-ignored";
      "assertion-challenge-binding-ignored";
      "assertion-digest-recheck-removed";
      "assertion-sign-count-check-removed";
      "assertion-user-verification-ignored";
      "registration-type-check-removed";
      "registration-rp-id-hash-ignored";
      "registration-user-presence-ignored";
      "registration-user-verification-ignored";
      "registration-challenge-replay-permitted";
      "registration-digest-recheck-removed";
      "registration-consumes-before-checks";
      "registration-consumes-after-user-presence";
      "registration-unsupported-algorithm-accepted";
      "ssh-keygen-resolved-on-path";
      "ssh-dss-key-admitted";
      "hash-password-iteration-floor-removed";
      "hash-password-empty-salt-accepted";
      "legacy-record-derivation-padding-removed";
      "expiry-live-finiteness-removed";
      "expiry-live-clock-finiteness-removed";
      "parameters-window-finiteness-removed";
      "parameters-cool-down-finiteness-removed";
      "counter-standing-clock-guard-removed";
      "counter-reserve-clock-guard-removed";
      "counter-record-failure-clock-guard-removed";
      "counter-sweep-clock-guard-removed";
      "eligible-at-from-finiteness-removed";
      "eligible-at-until-finiteness-removed";
      "password-non-finite-clock-guard-removed";
      "ssh-non-finite-clock-guard-removed";
      "ssh-timeout-validation-removed";
      "challenge-issue-ttl-validation-removed";
      "challenge-issue-expiry-finiteness-removed";
      "challenge-issue-no-raise-guard-removed";
      "challenge-consume-no-raise-guard-removed";
      "challenge-clock-no-raise-guard-removed";
      "grant-issue-ttl-validation-removed";
      "grant-issue-expiry-finiteness-removed";
    ]
    (List.map (fun d -> d.Signature_mutation.removal) Signature_mutation.driven);
  let outcomes =
    parallel_map
      (fun (removal, mutated) -> Signature_mutation.outcome removal ~mutated)
      (List.concat_map
         (fun removal -> [ (removal, false); (removal, true) ])
         Signature_mutation.driven)
  in
  let rec pairs = function
    | shipped :: mutant :: rest -> (shipped, mutant) :: pairs rest
    | _ -> []
  in
  List.iter2
    (fun removal (shipped, mutant) ->
      let name = removal.Signature_mutation.removal in
      (match shipped with
      | Error message ->
        Alcotest.failf
          "%s: the shipped library did not drive the two cases at all, so \
           nothing below is a comparison against it: %s"
          name message
      | Ok code ->
        Alcotest.(check int)
          (name
         ^ ": against the shipped library the administrator is denied both the \
            resource above the administrative role and the unclassified one")
          0 code);
      match mutant with
      | Error message ->
        Alcotest.failf
          "%s: the mutant does not build, so per Law #7 it does not count as \
           killed and the guarantee still lacks its proof: %s"
          name message
      | Ok code ->
        Alcotest.(check bool)
          (name ^ ": with the guarantee gone the driver fails, which is the kill")
          true (code <> 0))
    Signature_mutation.driven (pairs outcomes)

let test_per_change_proof_selection_fails_closed () =
  let script = Support.repository_path "scripts/per-change-proof.sh" in
  Support.with_fixture (fun root ->
      let build = Filename.concat root "_build" in
      let default = Filename.concat build "default" in
      let test = Filename.concat default "test" in
      Unix.mkdir build 0o755;
      Unix.mkdir default 0o755;
      Unix.mkdir test 0o755;
      let binary = Filename.concat test "test_security_proofs.exe" in
      let run () = Support.run "/bin/bash" [ script; root ] in
      let missing, _ = run () in
      Alcotest.(check bool) "missing proof binary is not a pass" true (missing <> 0);
      let listing =
        "#!/bin/sh\nif [ \"$1\" = list ]; then\n" ^
        "printf '%s\\n' 'guard and interface 32   the driven removal is applied and killed.' " ^
        "'guard and interface 33   the signature mutations are the ones the gate names.' " ^
        "'guard and interface 34   the pin reports a miscredited mutation.' " ^
        "'guard and interface 35   the structural guarantee is not claimed by the value-mutation gate.'\n" ^
        "exit 0\nfi\n"
      in
      Support.write_executable binary
        (listing ^ "printf '{\"success\": 0, \"failures\": 0, \"time\": 0.01}\\n'\n");
      let skipped, output = run () in
      Alcotest.(check bool) "a zero-case selection is not a pass" true
        (skipped <> 0 && String.contains output '0');
      Support.write_executable binary (listing ^ "exit 1\n");
      let failed, _ = run () in
      Alcotest.(check bool) "a failing control is not a pass" true (failed <> 0);
      Support.write_executable binary
        ("#!/bin/sh\nif [ \"$1\" = list ]; then\nprintf '%s\\n' 'guard and interface 32   the wrong case.'\nexit 0\nfi\n" ^
         "printf '{\"success\": 4, \"failures\": 0, \"time\": 0.01}\\n'\n");
      let moved, _ = run () in
      Alcotest.(check bool) "moved cases cannot masquerade as four passes" true
        (moved <> 0);
      Support.write_executable binary
        (listing ^
         "[ \"$*\" = 'test --json guard and interface 32-35' ] || exit 2\nprintf '{\"success\": 4, \"failures\": 0, \"time\": 0.01}\\n'\n");
      let selected, _ = run () in
      Alcotest.(check int) "only the four intended cases pass" 0 selected)

let declared_type source name =
  match
    Signature.declarations source
    |> List.find_opt (fun d -> d.Signature.keyword = "type" && d.name = name)
  with
  | Some declaration -> declaration.Signature.body
  | None -> Alcotest.failf "missing public type %s" name

let test_public_counter_and_secret_shapes () =
  let public = interface () and implementation = Support.read_repository_file "lib/seuil.ml" in
  let check_list label expected actual =
    Alcotest.(check (list string)) label expected actual
  in
  check_list "refusal fields" [ "denied"; "retry_after" ]
    (Signature.record_fields (declared_type public "refusal"));
  check_list "standing constructors" [ "Attempts_remain"; "Threshold_reached" ]
    (Signature.constructors public ~type_:"standing");
  check_list "counter error constructors" [ "Live_key_bound"; "Counters_unavailable" ]
    (Signature.constructors public ~type_:"counter_error");
  check_list "consumption constructors" [ "Consumed"; "Not_consumed" ]
    (Signature.constructors public ~type_:"consumed");
  check_list "revoke error constructors"
    [ "Last_credential"; "Non_atomic_storage"; "Not_found" ]
    (Signature.constructors public ~type_:"revoke_error");
  let hash_fields = [ "algorithm"; "salt"; "iterations"; "derived_key" ] in
  check_list "password hash fields" hash_fields
    (Signature.record_fields (declared_type implementation "hash"));
  check_list "stored password hash fields" hash_fields
    (Signature.record_fields (declared_type implementation "stored_hash"))

let test_counter_storage_signature_shape () =
  let body =
    match Signature.module_type_body (interface ()) ~name:"FAILURE_COUNTER_STORAGE" with
    | Some body -> body
    | None -> Alcotest.fail "missing counter storage signature"
  in
  let declarations = Signature.declarations body in
  Alcotest.(check (list string)) "counter storage members"
    [ "attempt_key"; "standing"; "reserve"; "record_failure"; "reset"; "sweep" ]
    (List.map (fun d -> d.Signature.name) declarations);
  List.iter
    (fun name ->
      match List.find_opt (fun d -> d.Signature.name = name) declarations with
      | None -> Alcotest.failf "missing guarded step %s" name
      | Some d ->
        let parts = Signature.top_level_arrow_parts d.Signature.body in
        let result = List.hd (List.rev parts) in
        Alcotest.(check bool) (name ^ " does not return a raw count") false
          (Signature.mentions result ~word:"int"))
    [ "reserve"; "record_failure" ]

let test_counter_bounds () =
  Alcotest.(check int) "default live key bound" 65_536 Seuil.default_live_key_bound;
  Alcotest.(check int) "maximum attempt key length" 256 Seuil.max_attempt_key_length;
  let module Default = Seuil.Memory_failure_counters (struct
    let live_key_bound = Seuil.default_live_key_bound
  end) () in
  for index = 0 to Seuil.default_live_key_bound - 1 do
    match Default.record_failure (string_of_int index) ~now:0. Seuil.default_parameters with
    | Ok _ -> ()
    | Error _ -> Alcotest.fail "default-bound store refused a free slot"
  done;
  Alcotest.(check int) "default-bound store is full" Seuil.default_live_key_bound
    (Default.live_keys ());
  (match Default.record_failure "one-more" ~now:0. Seuil.default_parameters with
   | Ok _ -> ()
   | Error _ -> Alcotest.fail "default-bound store failed to evict an unlocked row");
  Alcotest.(check int) "default-bound store stays bounded" Seuil.default_live_key_bound
    (Default.live_keys ());
  Alcotest.(check (option int)) "oldest unlocked row was evicted" None
    (Default.failures "0");
  let module Zero = Seuil.Memory_failure_counters (struct let live_key_bound = 0 end) () in
  ignore (Zero.record_failure "first" ~now:0. Seuil.default_parameters);
  ignore (Zero.record_failure "second" ~now:0. Seuil.default_parameters);
  Alcotest.(check int) "zero bound is raised to one" 1 (Zero.live_keys ());
  let module Huge = Seuil.Memory_failure_counters (struct let live_key_bound = 2 end) () in
  let prefix = String.make 4096 'x' in
  let key suffix = prefix ^ suffix in
  ignore (Huge.record_failure (key "a") ~now:0. Seuil.default_parameters);
  ignore (Huge.record_failure (key "b") ~now:0. Seuil.default_parameters);
  Alcotest.(check int) "distinct huge keys have distinct rows" 2 (Huge.live_keys ());
  for index = 0 to 20 do
    ignore (Huge.record_failure (key (string_of_int index)) ~now:0.
      Seuil.default_parameters)
  done;
  Alcotest.(check int) "huge-key flood stays bounded" 2 (Huge.live_keys ());
  let module Other = Seuil.Memory_failure_counters (struct let live_key_bound = 2 end) () in
  Alcotest.(check int) "independent instantiation starts empty" 0 (Other.live_keys ());
  ignore (Other.record_failure "first" ~now:0. Seuil.default_parameters);
  Alcotest.(check int) "independent instantiation has its own row" 1 (Other.live_keys ());
  Alcotest.(check (option int)) "other instantiation cannot see the first store"
    None (Other.failures "second")

let test_exclusion_constructors_are_structural () =
  let public = interface () and implementation = Support.read_repository_file "lib/seuil.ml" in
  List.iter
    (fun (name, control) ->
      Alcotest.(check bool) (name ^ " is abstract") true
        (List.mem name (Signature.abstract_types public));
      let fields = Signature.record_fields (declared_type implementation name) in
      Alcotest.(check bool) (name ^ " has a concrete internal record") true
        (fields <> []);
      Compile_fixture.accepts (name ^ " smart constructor") control;
      let record =
        fields |> List.map (fun field -> field ^ " = \"present\"")
        |> String.concat "; "
      in
      Compile_fixture.rejects (name ^ " cannot be forged")
        (Printf.sprintf "let forged : Seuil.%s = { %s }\n" name record)
        ~expecting:"Unbound record field")
    [
      ("exclusion", "let built = Seuil.exclusion ~revoked_by:\"actor\" ~reason_code:\"reason\"\n");
      ("invitation_revocation", "let built = Seuil.invitation_revocation ~revoked_by:\"actor\"\n");
    ]

let suite =
  [
    Alcotest.test_case "a proof does not travel between instantiations" `Quick
      test_a_proof_does_not_travel_between_instantiations;
    Alcotest.test_case "two applications of one pair are two types" `Quick
      test_two_applications_of_one_pair_are_two_types;
    Alcotest.test_case "exactly one authorized type exists" `Quick
      test_exactly_one_authorized_type_exists;
    Alcotest.test_case "no separate administrative proof type exists" `Quick
      test_no_separate_administrative_proof_type_exists;
    Alcotest.test_case "the guard declares the proof, the request, no third type"
      `Quick test_the_guard_declares_the_proof_type_and_the_request_and_nothing_else;
    Alcotest.test_case "the type pin reports a planted second proof type" `Quick
      test_the_type_pin_reports_a_planted_second_proof_type;
    Alcotest.test_case "the flag is consulted in exactly one place" `Quick
      test_the_flag_is_consulted_in_exactly_one_place;
    Alcotest.test_case "the counter reports a planted second consultation" `Quick
      test_the_counter_reports_a_planted_second_consultation;
    Alcotest.test_case "the guard exports the entry point, two readers, and grant issuance"
      `Quick test_the_guard_exports_the_entry_point_two_readers_and_grant_issuance;
    Alcotest.test_case "the guard exports nothing returning a bool" `Quick
      test_the_guard_exports_nothing_returning_a_bool;
    Alcotest.test_case "one consumer, one instantiation, one proof type" `Quick
      test_one_consumer_one_instantiation_one_proof_type;
    Alcotest.test_case "the flag raises the effective container role" `Quick
      test_the_flag_raises_the_effective_container_role;
    Alcotest.test_case "the flag raises the role, it does not bypass the rule"
      `Quick test_the_flag_raises_the_role_rather_than_bypassing_the_comparison;
    Alcotest.test_case "the flag never lowers a higher role" `Quick
      test_the_flag_never_lowers_a_higher_role;
    Alcotest.test_case "no grant and no flag is denied" `Quick
      test_no_grant_and_no_flag_is_denied;
    Alcotest.test_case "a role held in another container does not count" `Quick
      test_a_role_held_in_another_container_does_not_count;
    Alcotest.test_case "a role held by another subject does not count" `Quick
      test_a_role_held_by_another_subject_does_not_count;
    Alcotest.test_case "an unclassified resource is denied" `Quick
      test_an_unclassified_resource_is_denied;
    Alcotest.test_case "the proof type is declared with no representation"
      `Quick test_the_proof_type_is_declared_with_no_representation;
    Alcotest.test_case "the reader reports a planted representation" `Quick
      test_the_reader_reports_a_planted_representation;
    Alcotest.test_case "the proof cannot be built out of its representation"
      `Quick test_the_proof_cannot_be_built_out_of_its_representation;
    Alcotest.test_case "the proof has exactly one producer" `Quick
      test_the_proof_has_exactly_one_producer;
    Alcotest.test_case "no exported type mentions the proof" `Quick
      test_no_exported_type_mentions_the_proof;
    Alcotest.test_case "no exported value turns one proof into another" `Quick
      test_no_exported_value_turns_one_proof_into_another;
    Alcotest.test_case "the proof is produced only by the entry point" `Quick
      test_the_proof_is_produced_only_by_the_entry_point;
    Alcotest.test_case "an administrative proof type cannot even be named"
      `Quick test_an_administrative_proof_type_cannot_even_be_named;
    Alcotest.test_case "an administrative route cannot be handed a proof" `Quick
      test_an_administrative_route_cannot_be_handed_a_proof;
    Alcotest.test_case "a project-scoped proof is not administrative reach"
      `Quick test_a_project_scoped_proof_is_not_administrative_reach;
    Alcotest.test_case "a denial names one class and carries nothing" `Quick
      test_a_denial_names_one_class_and_carries_nothing;
    Alcotest.test_case "the constructor reader reports a planted cause" `Quick
      test_the_constructor_reader_reports_a_planted_cause;
    Alcotest.test_case "three causes reach the caller as one denial" `Quick
      test_three_causes_reach_the_caller_as_one_denial;
    Alcotest.test_case "a consumer cannot read a cause out of a denial" `Quick
      test_a_consumer_cannot_read_a_cause_out_of_a_denial;
    Alcotest.test_case "the driven removal is applied and killed" `Quick
      test_the_driven_removal_is_applied_and_killed;
    Alcotest.test_case "the signature mutations are the ones the gate names"
      `Quick test_the_signature_mutations_are_the_ones_the_gate_names;
    Alcotest.test_case "the pin reports a miscredited mutation" `Quick
      test_the_pin_reports_a_miscredited_mutation;
    Alcotest.test_case
      "the structural guarantee is not claimed by the value-mutation gate"
      `Quick test_the_structural_guarantee_is_not_claimed_by_the_value_mutation_gate;
    Alcotest.test_case "every signature mutation compiles and is killed" `Quick
      test_every_signature_mutation_compiles_and_is_killed;
    Alcotest.test_case "plaintext mutant preserves stored digest comparison" `Quick
      test_plaintext_mutant_preserves_stored_digest_comparison;
    Alcotest.test_case "the library neither raises nor asserts nor fails" `Quick
      test_the_library_neither_raises_nor_asserts_nor_fails;
    Alcotest.test_case "the reader reports a planted raise" `Quick
      test_the_reader_reports_a_planted_raise;
    Alcotest.test_case "the reader splits a type at its result" `Quick
      test_the_reader_splits_a_type_at_its_result;
    Alcotest.test_case "the reader matches whole identifiers" `Quick
      test_the_reader_matches_whole_identifiers;
    Alcotest.test_case "the reader ignores comments" `Quick
      test_the_reader_ignores_comments;
    Alcotest.test_case "the reader reports a planted leak" `Quick
      test_the_reader_reports_a_planted_leak;
    Alcotest.test_case "the reader reports a planted relay" `Quick
      test_the_reader_reports_a_planted_relay;
    Alcotest.test_case "the reader reports a planted partial check" `Quick
      test_the_reader_reports_a_planted_partial_check;
    Alcotest.test_case "the per-change proof selection fails closed" `Quick
      test_per_change_proof_selection_fails_closed;
    Alcotest.test_case "public counter and secret shapes are pinned" `Quick
      test_public_counter_and_secret_shapes;
    Alcotest.test_case "counter storage signature has no raw count" `Quick
      test_counter_storage_signature_shape;
    Alcotest.test_case "counter bounds are explicit and safe" `Quick
      test_counter_bounds;
    Alcotest.test_case "exclusion constructors remain private" `Quick
      test_exclusion_constructors_are_structural;
  ]
