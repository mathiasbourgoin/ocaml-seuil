(* Compare every combination of three roles, all 13 total preorders on them,
   missing assignments, classification, eligibility, exclusion and global
   administration with the published Guard API. This is a finite boundary check,
   not a refinement proof for arbitrary consumer comparators. *)
let ranks = ref [| 0; 1; 2 |]
let compare_fails = ref false
let comparisons = ref 0
let rank role = (!ranks).(role)

module Subject = struct
  type t = { name : string; admin : bool }
  type id = string
  let id subject = subject.name
  let is_global_administrator subject = subject.admin
end

module Resource = struct
  type t = { name : string; required : int option }
  type id = string
  type container_id = string
  type role = int
  let id resource = resource.name
  let container _ = "container"
  let compare_role a b =
    incr comparisons;
    if !compare_fails then failwith "comparator unavailable";
    Int.compare (rank a) (rank b)
  let administrative_role = 2
  let required_role resource = resource.required
end

module Guard = Seuil.Guard (Subject) (Resource) ()

let role = function
  | 0 -> None
  | 1 -> Some 0
  | 2 -> Some 1
  | 3 -> Some 2
  | _ -> invalid_arg "role index outside the finite matrix"

let higher a b =
  match a, b with
  | None, other | other, None -> other
  | Some x, Some y -> Some (if rank y > rank x then y else x)

let expected ~container ~resource ~required ~eligible ~excluded ~admin =
  let sources =
    List.filter_map Fun.id
      [container; resource; (if admin then Some 2 else None)] in
  eligible && not excluded &&
  match required with
  | Some needed -> List.exists (fun held -> rank held >= rank needed) sources
  | None -> false

let hypothetical_lowering_override ~container ~resource ~required ~eligible
    ~excluded ~admin =
  let raised = if admin then higher container (Some 2) else container in
  let effective = match resource with Some _ -> resource | None -> raised in
  eligible && not excluded &&
  match required, effective with
  | Some needed, Some held -> rank held >= rank needed
  | _ -> false

let check_case ~container ~resource ~required ~eligible ~excluded ~admin =
  let subject = Subject.{ name = "alice"; admin } in
  let resource_value = Resource.{ name = "document"; required } in
  let request = Guard.{ subject; resource = resource_value;
    roles = (fun _ _ -> container);
    resource_role = (fun _ _ -> resource);
    eligible = (fun _ _ ->
      Ok (if eligible then Some Seuil.{ from = 0.; until = 10. } else None));
    excluded = (fun _ _ -> Ok excluded);
  } in
  let expected =
    expected ~container ~resource ~required ~eligible ~excluded ~admin in
  let actual =
    match Guard.decide ~now:1. request with
    | Ok proof ->
        Alcotest.(check string) "authorized subject" "alice"
          (Guard.subject_id proof);
        Alcotest.(check string) "authorized resource" "document"
          (Guard.resource_id proof);
        true
    | Error Seuil.Denied -> false
  in
  Alcotest.(check bool)
    (Printf.sprintf "guard c=%s r=%s need=%s eligible=%b excluded=%b admin=%b"
       (match container with None -> "none" | Some n -> string_of_int n)
       (match resource with None -> "none" | Some n -> string_of_int n)
       (match required with None -> "none" | Some n -> string_of_int n)
       eligible excluded admin)
    expected actual;
  (actual,
   actual <>
   hypothetical_lowering_override ~container ~resource ~required ~eligible
     ~excluded ~admin)

let canonical_order order =
  let present = List.sort_uniq Int.compare (Array.to_list order) in
  present = List.init (List.length present) Fun.id

let all_finite_decisions () =
  let grants = ref 0 and denials = ref 0 and override_disagreements = ref 0 in
  let order_count = ref 0 in
  for first = 0 to 2 do
    for second = 0 to 2 do
      for third = 0 to 2 do
        let order = [| first; second; third |] in
        if canonical_order order then (
          incr order_count;
          ranks := order;
          let module Declared_roles = struct
            type t = int
            let compare a b = Int.compare order.(a) order.(b)
            let all = [ 0; 1; 2 ]
            let peers a b = a <> b && order.(a) = order.(b)
          end in
          let module Ordering = Seuil.Ordering (Declared_roles) in
          (match Ordering.validated with
           | Ok _ -> ()
           | Error _ -> Alcotest.fail "a total preorder failed validation");
          for c = 0 to 3 do
            for r = 0 to 3 do
              for need = 0 to 3 do
                for flags = 0 to 7 do
                  let eligible = flags land 1 <> 0 in
                  let excluded = flags land 2 <> 0 in
                  let admin = flags land 4 <> 0 in
                  let actual, disagrees =
                    check_case ~container:(role c) ~resource:(role r)
                      ~required:(role need) ~eligible ~excluded ~admin in
                  if actual then incr grants else incr denials;
                  if disagrees then incr override_disagreements
                done
              done
            done
          done)
      done
    done
  done;
  Alcotest.(check int) "all 13 total preorders" 13 !order_count;
  Alcotest.(check int) "all 6656 cases exercised" 6656 (!grants + !denials);
  Alcotest.(check bool) "a grant is reachable" true (!grants > 0);
  Alcotest.(check bool) "a denial is reachable" true (!denials > 0);
  Alcotest.(check bool) "domain distinguishes a lowering override" true
    (!override_disagreements > 0)

let comparator_failure_denies () =
  ranks := [| 0; 1; 2 |];
  List.iter (fun (stage, admin, container_role, resource_role,
                  healthy_comparisons) ->
    let subject = Subject.{ name = "alice"; admin } in
    let resource = Resource.{ name = "document"; required = Some 1 } in
    let request = Guard.{ subject; resource;
      roles = (fun _ _ -> Some container_role);
      resource_role = (fun _ _ -> resource_role);
      eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 10. }));
      excluded = (fun _ _ -> Ok false);
    } in
    let before_healthy = !comparisons in
    Alcotest.(check bool) (stage ^ " succeeds with healthy comparator") true
      (match Guard.decide ~now:1. request with Ok _ -> true | Error _ -> false);
    Alcotest.(check int) (stage ^ " healthy comparison count")
      healthy_comparisons (!comparisons - before_healthy);
    let before_failure = !comparisons in
    compare_fails := true;
    let outcome = Fun.protect ~finally:(fun () -> compare_fails := false)
        (fun () -> Guard.decide ~now:1. request) in
    Alcotest.(check int) (stage ^ " first comparison failed")
      (before_failure + 1) !comparisons;
    Alcotest.(check bool) (stage ^ " comparison failure denies") true
      (match outcome with Error Seuil.Denied -> true | _ -> false))
    [ ("administrator raise", true, 0, None, 2);
      ("resource raise", false, 0, Some 2, 2);
      ("required role", false, 2, None, 1) ]

let keyed_callbacks_use_decision_ids () =
  ranks := [| 0; 1; 2 |];
  let calls = Array.make 4 0 in
  let require_key index actor key expected_key =
    calls.(index) <- calls.(index) + 1;
    if actor <> "alice" || key <> expected_key then
      failwith "Guard used the wrong callback key" in
  let request = Guard.{
    subject = Subject.{ name = "alice"; admin = false };
    resource = Resource.{ name = "document"; required = Some 1 };
    roles = (fun actor container ->
      require_key 0 actor container "container"; Some 2);
    resource_role = (fun actor resource ->
      require_key 1 actor resource "document"; None);
    eligible = (fun actor resource ->
      require_key 2 actor resource "document";
      Ok (Some Seuil.{ from = 0.; until = 10. }));
    excluded = (fun actor resource ->
      require_key 3 actor resource "document"; Ok false);
  } in
  Alcotest.(check bool) "the correctly keyed decision grants" true
    (match Guard.decide ~now:1. request with Ok _ -> true | Error _ -> false);
  Array.iteri (fun index count ->
    Alcotest.(check bool)
      (Printf.sprintf "callback %d was queried with the right key" index)
      true (count > 0)) calls

let () = Alcotest.run "Seuil Guard finite role matrix" [
  "role and policy facts", [
    Alcotest.test_case "all 6656 decisions" `Quick all_finite_decisions;
    Alcotest.test_case "comparator failure denies" `Quick
      comparator_failure_denies;
    Alcotest.test_case "callback keys match the decision" `Quick
      keyed_callbacks_use_decision_ids;
  ]
]
