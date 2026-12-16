(* Mutable descriptions are an adversarial consumer fixture. Every callback
   receives keys from the same observation, and neither a witness nor the
   required role may drift after a storage callback changes these records. *)
module Subject = struct
  type t = { mutable identity : string; mutable administrator : bool }
  type id = string
  let id subject = subject.identity
  let after_administrator = ref (fun () -> ())
  let is_global_administrator subject =
    let administrator = subject.administrator in
    !after_administrator ();
    administrator
end

module Resource = struct
  type t = {
    mutable identity : string;
    mutable container_identity : string;
    mutable required : int option;
  }
  type id = string
  type container_id = string
  type role = int
  let id resource = resource.identity
  let container resource = resource.container_identity
  let after_required = ref (fun () -> ())
  let required_role resource =
    let required = resource.required in
    !after_required ();
    required
  let administrative_role = 2
  let before_compare = ref (fun () -> ())
  let compare_role first second =
    !before_compare ();
    Int.compare first second
end

module Guard = Seuil.Guard (Subject) (Resource) ()

let fresh () =
  (Subject.{ identity = "alice"; administrator = false },
   Resource.{ identity = "document";
              container_identity = "container"; required = Some 2 })

let eligible subject resource =
  if subject = "alice" && resource = "document" then
    Ok (Some Seuil.{ from = 0.; until = 10. })
  else Ok None

let excluded subject resource =
  Ok (subject <> "alice" || resource <> "document")

let request subject resource ~roles ~resource_role = Guard.{
  subject; resource; roles; resource_role; eligible; excluded;
}

let denied = function Error Seuil.Denied -> true | Ok _ -> false

let identity_drift () =
  let subject, resource = fresh () in
  let seen = ref [] in
  let record stage subject_id target_id =
    seen := !seen @ [ (stage, subject_id, target_id) ] in
  let eligible sid rid =
    record "eligible" sid rid;
    let answer = eligible sid rid in
    subject.identity <- "bob";
    resource.identity <- "other-document";
    answer in
  let excluded sid rid =
    record "excluded" sid rid;
    Ok false in
  let roles sid container =
    record "roles" sid container;
    Some 2 in
  let resource_role sid rid =
    record "resource_role" sid rid;
    None in
  match Guard.decide ~now:1. Guard.{
    subject; resource; roles; resource_role; eligible; excluded;
  } with
  | Error _ -> Alcotest.fail "snapshot decision unexpectedly denied"
  | Ok proof ->
      Alcotest.(check string) "witness subject" "alice" (Guard.subject_id proof);
      Alcotest.(check string) "witness resource" "document" (Guard.resource_id proof);
      Alcotest.(check (list (triple string string string))) "lookup keys"
        [ ("eligible", "alice", "document");
          ("excluded", "alice", "document");
          ("roles", "alice", "container");
          ("resource_role", "alice", "document") ] !seen

let description_callback_drift () =
  let subject, resource = fresh () in
  let seen = ref None in
  Resource.after_required := (fun () ->
    subject.identity <- "bob";
    resource.identity <- "other-document");
  Fun.protect ~finally:(fun () -> Resource.after_required := (fun () -> ()))
    (fun () ->
      let eligible sid rid =
        seen := Some (sid, rid);
        Ok (Some Seuil.{ from = 0.; until = 10. }) in
      let result = Guard.decide ~now:1. Guard.{
        subject; resource; eligible;
        excluded = (fun _ _ -> Ok false);
        roles = (fun _ _ -> Some 2);
        resource_role = (fun _ _ -> None);
      } in
      Alcotest.(check bool) "description callback decision" true
        (Result.is_ok result);
      Alcotest.(check (option (pair string string))) "eligible keys"
        (Some ("alice", "document")) !seen)

let classification_drift () =
  let subject, resource = fresh () in
  let roles _ _ = resource.required <- Some 0; Some 0 in
  let resource_role _ _ = None in
  Alcotest.(check bool) "initial classification cannot be downgraded" true
    (denied (Guard.decide ~now:1.
      (request subject resource ~roles ~resource_role)))

let administrator_drift () =
  let subject, resource = fresh () in
  let roles _ _ = subject.administrator <- true; Some 0 in
  let resource_role _ _ = None in
  Alcotest.(check bool) "later administrator flag cannot raise this decision" true
    (denied (Guard.decide ~now:1.
      (request subject resource ~roles ~resource_role)))

let container_drift () =
  let subject, resource = fresh () in
  let roles _ container =
    if container = "other-container" then Some 2 else None in
  let resource_role _ _ = None in
  let eligible sid rid =
    resource.container_identity <- "other-container";
    eligible sid rid in
  Alcotest.(check bool) "later container cannot supply a role" true
    (denied (Guard.decide ~now:1. Guard.{
      subject; resource; roles; resource_role; eligible; excluded;
    }))

module Grant_store = struct
  type t = { mutable writes : int }
  let insert store ~digest:_ ~subject:_ ~method_:_ ~expires_at:_ =
    store.writes <- store.writes + 1; Ok ()
  let atomically store f = Ok (f store)
  let committed_atomically store f = Ok (f store)
  let consume_enrolment_grant _ _ = None
end

let grant_store :
    (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Grant_store.t) =
  (module Grant_store)

let grant_precheck_drift () =
  let subject, resource = fresh () in
  let proof =
    match Guard.decide ~now:1.
      (request subject resource ~roles:(fun _ _ -> Some 2)
        ~resource_role:(fun _ _ -> None)) with
    | Ok proof -> proof
    | Error _ -> Alcotest.fail "initial proof unexpectedly denied" in
  let store = Grant_store.{ writes = 0 } in
  let grant_resource = Resource.{ identity = "enrolment-grant/ada";
    container_identity = "container"; required = Some 2 } in
  let issuance _target = Guard.{
    subject;
    resource = grant_resource;
    roles = (fun _ _ -> Some 0);
    resource_role = (fun _ _ -> None);
    eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 10. }));
    excluded = (fun _ _ -> Ok false);
  } in
  let resource_name rid =
    grant_resource.required <- Some 0;
    rid in
  Alcotest.(check bool) "grant uses the prechecked classification" true
    (denied (Guard.issue_enrolment_grant proof ~issuance ~resource_name
      grant_store ~now:1. ~ttl:1. ~subject:"ada" ~method_:"passkey" store));
  Alcotest.(check int) "no grant write" 0 store.writes

let grant_precheck_inputs () =
  let subject, resource = fresh () in
  let proof =
    match Guard.decide ~now:1.
      (request subject resource ~roles:(fun _ _ -> Some 2)
        ~resource_role:(fun _ _ -> None)) with
    | Ok proof -> proof
    | Error _ -> Alcotest.fail "initial proof unexpectedly denied" in
  let check_case label subject resource mutate =
    let store = Grant_store.{ writes = 0 } in
    let issuance _target = Guard.{
      subject; resource;
      roles = (fun _ _ -> Some 2);
      resource_role = (fun _ _ -> None);
      eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 10. }));
      excluded = (fun _ _ -> Ok false);
    } in
    Subject.after_administrator := mutate;
    Fun.protect ~finally:(fun () ->
      Subject.after_administrator := (fun () -> ()))
      (fun () ->
        Alcotest.(check bool) label true
          (denied (Guard.issue_enrolment_grant proof ~issuance
            ~resource_name:Fun.id grant_store ~now:1. ~ttl:1.
            ~subject:"ada" ~method_:"passkey" store));
        Alcotest.(check int) (label ^ " writes") 0 store.writes) in
  let actor = Subject.{ identity = "alice"; administrator = false } in
  let grant = Resource.{ identity = "enrolment-grant/ada";
    container_identity = "container"; required = Some 0 } in
  check_case "precheck required classification" actor grant
    (fun () -> grant.required <- Some 2);
  let actor = Subject.{ identity = "alice"; administrator = false } in
  let grant = Resource.{ identity = "wrong";
    container_identity = "container"; required = Some 2 } in
  check_case "precheck resource name" actor grant
    (fun () -> grant.identity <- "enrolment-grant/ada");
  let actor = Subject.{ identity = "bob"; administrator = false } in
  let grant = Resource.{ identity = "enrolment-grant/ada";
    container_identity = "container"; required = Some 2 } in
  check_case "precheck proof subject" actor grant
    (fun () -> actor.identity <- "alice")

let grant_exception_barriers () =
  let subject, resource = fresh () in
  let proof =
    match Guard.decide ~now:1.
      (request subject resource ~roles:(fun _ _ -> Some 2)
        ~resource_role:(fun _ _ -> None)) with
    | Ok proof -> proof
    | Error _ -> Alcotest.fail "initial proof unexpectedly denied" in
  let check_case label ~on_description ~on_compare =
    let store = Grant_store.{ writes = 0 } in
    let issuance _target = Guard.{
      subject;
      resource = Resource.{ identity = "enrolment-grant/ada";
        container_identity = "container"; required = Some 2 };
      roles = (fun _ _ -> Some 2);
      resource_role = (fun _ _ -> None);
      eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 10. }));
      excluded = (fun _ _ -> Ok false);
    } in
    Resource.after_required := on_description;
    Resource.before_compare := on_compare;
    Fun.protect ~finally:(fun () ->
      Resource.after_required := (fun () -> ());
      Resource.before_compare := (fun () -> ()))
      (fun () ->
        Alcotest.(check bool) label true
          (denied (Guard.issue_enrolment_grant proof ~issuance
            ~resource_name:Fun.id grant_store ~now:1. ~ttl:1.
            ~subject:"ada" ~method_:"passkey" store));
        Alcotest.(check int) (label ^ " writes") 0 store.writes) in
  check_case "description exception denies"
    ~on_description:(fun () -> raise Exit) ~on_compare:(fun () -> ());
  check_case "precheck exception denies"
    ~on_description:(fun () -> ()) ~on_compare:(fun () -> raise Exit);
  let comparisons = ref 0 in
  check_case "decision exception denies"
    ~on_description:(fun () -> ())
    ~on_compare:(fun () -> incr comparisons;
      if !comparisons = 2 then raise Exit)

let () = Alcotest.run "Seuil Guard description snapshots" [
  "per-decision fields", [
    Alcotest.test_case "witness identity" `Quick identity_drift;
    Alcotest.test_case "required role" `Quick classification_drift;
    Alcotest.test_case "administrator" `Quick administrator_drift;
    Alcotest.test_case "container" `Quick container_drift;
    Alcotest.test_case "grant precheck" `Quick grant_precheck_drift;
    Alcotest.test_case "description callback" `Quick description_callback_drift;
    Alcotest.test_case "grant precheck inputs" `Quick grant_precheck_inputs;
    Alcotest.test_case "grant exception barriers" `Quick grant_exception_barriers;
  ]
]
