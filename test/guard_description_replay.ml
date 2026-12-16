(* Four generated Quint paths replayed through the published Guard API at
   this commit. This is a finite trace check, not a refinement theorem. *)
open Ocaml_quint_connect

module Subject = struct
  type t = { mutable identity : string; mutable administrator : bool }
  type id = string
  let id subject = subject.identity
  let is_global_administrator subject = subject.administrator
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
  let required_role resource = resource.required
  let administrative_role = 2
  let compare_role = Int.compare
end

module Guard = Seuil.Guard (Subject) (Resource) ()

module Driver = struct
  type t = {
    mutable scenario : int;
    mutable phase : int;
    mutable subject : Subject.t;
    mutable resource : Resource.t;
    mutable snap_subject : string;
    mutable snap_resource : string;
    mutable snap_container : string;
    mutable snap_required : int;
    mutable snap_administrator : bool;
    mutable accepted : bool;
    mutable witness_subject : string option;
    mutable witness_resource : string option;
    mutable held : int;
    mutable role_calls : int;
    mutable keys_ok : bool;
    mutable false_witness : bool;
    mutable false_required : bool;
    mutable false_administrator : bool;
    mutable false_container : bool;
  }

  let create () = {
    scenario = -1; phase = -1;
    subject = Subject.{ identity = "alice"; administrator = false };
    resource = Resource.{ identity = "document";
      container_identity = "container"; required = Some 2 };
    snap_subject = "alice"; snap_resource = "document";
    snap_container = "container"; snap_required = 2;
    snap_administrator = false;
    accepted = false; witness_subject = None; witness_resource = None;
    held = -2; role_calls = 0; keys_ok = true;
    false_witness = false; false_required = false;
    false_administrator = false; false_container = false;
  }

  let init t scenario =
    t.scenario <- scenario;
    t.phase <- 0;
    t.subject <- Subject.{ identity = "alice"; administrator = false };
    t.resource <- Resource.{ identity = "document";
      container_identity = "container"; required = Some 2 };
    t.snap_subject <- t.subject.identity;
    t.snap_resource <- t.resource.identity;
    t.snap_container <- t.resource.container_identity;
    t.snap_required <- (match t.resource.required with
      | Some value -> value | None -> -1);
    t.snap_administrator <- t.subject.administrator;
    t.accepted <- false;
    t.witness_subject <- None;
    t.witness_resource <- None;
    t.held <- -2;
    t.role_calls <- 0;
    t.keys_ok <- true;
    Ok ()

  let decide t =
    if t.phase <> 0 then Error "Guard decision outside phase zero"
    else
      let subject = t.subject and resource = t.resource in
      let eligible sid rid =
        t.keys_ok <- t.keys_ok && sid = "alice" && rid = "document";
        if t.scenario = 0 then (
          subject.identity <- "bob";
          resource.identity <- "other-document")
        else if t.scenario = 3 then
          resource.container_identity <- "other-container";
        Ok (if sid = "alice" && rid = "document"
            then Some Seuil.{ from = 0.; until = 10. } else None) in
      let roles _sid container =
        t.keys_ok <- t.keys_ok && _sid = "alice" && container = "container";
        t.role_calls <- t.role_calls + 1;
        let role = match t.scenario with
        | 0 -> Some 2
        | 1 -> resource.required <- Some 0; Some 0
        | 2 -> subject.administrator <- true; Some 0
        | 3 -> if container = "other-container" then Some 2 else None
        | _ -> None in
        t.held <- (match role with Some value -> value | None -> -1);
        role in
      let request = Guard.{ subject; resource; eligible;
        excluded = (fun sid rid ->
          t.keys_ok <- t.keys_ok && sid = "alice" && rid = "document";
          Ok false);
        roles; resource_role = (fun sid rid ->
          t.keys_ok <- t.keys_ok && sid = "alice" && rid = "document";
          None) } in
      let result = Guard.decide ~now:1. request in
      t.phase <- 1;
      (match result with
       | Ok proof ->
           t.accepted <- true;
           t.witness_subject <- Some (Guard.subject_id proof);
           t.witness_resource <- Some (Guard.resource_id proof)
       | Error Seuil.Denied ->
           t.accepted <- false;
           t.witness_subject <- None;
           t.witness_resource <- None);
      (* Deliberately wrong drivers check that both witness and denial fields
         are actually compared with the generated trace. *)
      if t.false_witness && t.scenario = 0 then (
        t.witness_subject <- Some subject.identity;
        t.witness_resource <- Some resource.identity);
      if t.false_required && t.scenario = 1 then (
        t.accepted <- true;
        t.witness_subject <- Some "alice";
        t.witness_resource <- Some "document");
      if t.false_administrator && t.scenario = 2 then (
        t.accepted <- true;
        t.witness_subject <- Some "alice";
        t.witness_resource <- Some "document");
      if t.false_container && t.scenario = 3 then (
        t.held <- 2;
        t.accepted <- true;
        t.witness_subject <- Some "alice";
        t.witness_resource <- Some "document");
      if not t.keys_ok then Error "Guard policy lookup used a changed key"
      else if t.role_calls <> 1 then
        Error "Guard did not perform exactly one container-role lookup"
      else Ok ()

  let publish t =
    if t.phase <> 1 then Error "decision published outside phase one"
    else (t.phase <- 2; Ok ())

  let step t (transition : Itf.Step.t) =
    match transition.action_name with
    | Some "initIdentity" -> init t 0
    | Some "initRequired" -> init t 1
    | Some "initAdministrator" -> init t 2
    | Some "initContainer" -> init t 3
    | Some "callbackMutates" -> decide t
    | Some "publishDecision" -> publish t
    | Some name -> Error ("unexpected model action: " ^ name)
    | None -> Error "trace has no model action"
end

module False_witness = struct
  include Driver
  let create () = let t = Driver.create () in t.false_witness <- true; t
end

module False_required = struct
  include Driver
  let create () = let t = Driver.create () in t.false_required <- true; t
end

module False_administrator = struct
  include Driver
  let create () = let t = Driver.create () in t.false_administrator <- true; t
end

module False_container = struct
  include Driver
  let create () = let t = Driver.create () in t.false_container <- true; t
end

let identity = function
  | "alice" | "document" | "container" -> 0
  | "bob" | "other-document" | "other-container" -> 1
  | value -> Alcotest.failf "unexpected identity in replay: %s" value

let witness = function None -> -1 | Some value -> identity value
let required = function None -> -1 | Some value -> value
let projection = Projection.[ ("s", fields [
  ("scenario", whole); ("phase", whole);
  ("snapSubject", whole); ("snapResource", whole);
  ("snapContainer", whole); ("snapRequired", whole);
  ("snapAdministrator", whole);
  ("liveSubject", whole); ("liveResource", whole);
  ("liveContainer", whole); ("liveRequired", whole);
  ("liveAdministrator", whole); ("held", whole);
  ("accepted", whole); ("witnessSubject", whole);
  ("witnessResource", whole) ]) ]

let abstraction (t : Driver.t) =
  [ ("s", Model_value.record [
      ("scenario", Model_value.int t.scenario);
      ("phase", Model_value.int t.phase);
      ("snapSubject", Model_value.int (identity t.snap_subject));
      ("snapResource", Model_value.int (identity t.snap_resource));
      ("snapContainer", Model_value.int (identity t.snap_container));
      ("snapRequired", Model_value.int t.snap_required);
      ("snapAdministrator", Model_value.bool t.snap_administrator);
      ("liveSubject", Model_value.int (identity t.subject.identity));
      ("liveResource", Model_value.int (identity t.resource.identity));
      ("liveContainer", Model_value.int (identity t.resource.container_identity));
      ("liveRequired", Model_value.int (required t.resource.required));
      ("liveAdministrator", Model_value.bool t.subject.administrator);
      ("held", Model_value.int (if t.phase = 2 then t.held else -2));
      ("accepted", Model_value.bool (t.phase = 2 && t.accepted));
      ("witnessSubject", Model_value.int (if t.phase = 2 then
        witness t.witness_subject else -1));
      ("witnessResource", Model_value.int (if t.phase = 2 then
        witness t.witness_resource else -1));
    ]) ]

let good = Any_check.projected_driver (module Driver) projection abstraction
let false_witness = Any_check.projected_driver
    (module False_witness) projection abstraction
let false_required = Any_check.projected_driver
    (module False_required) projection abstraction
let false_administrator = Any_check.projected_driver
    (module False_administrator) projection abstraction
let false_container = Any_check.projected_driver
    (module False_container) projection abstraction

let trace name =
  let directory = match Sys.getenv_opt "SEUIL_GUARD_TRACE_DIR" with
    | Some path -> path
    | None -> "../verification/guard/traces" in
  Filename.concat directory (name ^ ".itf.json")

let names = [ "identity"; "required"; "administrator"; "container" ]

let replay_all () =
  match Any_check.run_sources (List.map trace names) good with
  | Conformance.Checked reports ->
      Alcotest.(check int) "four generated paths" 4 (List.length reports);
      List.iter (fun (report : Conformance.verdict) ->
        match report.outcome with
        | Conformance.Conformant { steps = 3 } -> ()
        | Conformance.Failed { step; message } ->
            Alcotest.failf "Guard trace diverged at step %d: %s" step message
        | _ -> Alcotest.fail "Guard diverged from one generated path") reports
  | _ -> Alcotest.fail "generated Guard traces could not be read"

let diverges driver name =
  match Any_check.run_sources [ trace name ] driver with
  | Conformance.Checked [
      { outcome = Conformance.Failed { step = 2; message }; _ }
    ] when String.starts_with ~prefix:"projected state differs" message -> ()
  | _ -> Alcotest.failf "deliberate %s regression was accepted" name

let () = Alcotest.run "Seuil Guard description replay" [
  "generated traces", [
    Alcotest.test_case "four current Guard paths" `Quick replay_all;
    Alcotest.test_case "late witness diverges" `Quick
      (fun () -> diverges false_witness "identity");
    Alcotest.test_case "lowered classification diverges" `Quick
      (fun () -> diverges false_required "required");
    Alcotest.test_case "late administrator diverges" `Quick
      (fun () -> diverges false_administrator "administrator");
    Alcotest.test_case "late container diverges" `Quick
      (fun () -> diverges false_container "container");
  ]
]
