(* Finite correspondence for the fresh decision performed when an old
   authorized witness is used to issue an enrolment grant. The initial proof
   is intentionally for an unrelated resource. *)
module Subject = struct
  type t = { identity : string }
  type id = string
  let id subject = subject.identity
  let is_global_administrator _ = false
end

module Resource = struct
  type t = { identity : string; required : int option }
  type id = string
  type container_id = string
  type role = int
  let id resource = resource.identity
  let container _ = "container"
  let required_role resource = resource.required
  let administrative_role = 2
  let compare_role = Int.compare
end

module Guard = Seuil.Guard (Subject) (Resource) ()

module Store = struct
  type t = {
    mutable writes : int;
    mutable row :
      (Seuil.token_digest * string * string * string option) option;
  }
  let insert store ~digest ~subject ~method_ ~expires_at =
    store.writes <- store.writes + 1;
    store.row <- Some (digest, subject, method_, expires_at);
    Ok ()
  let atomically store f = Ok (f store)
  let committed_atomically store f = Ok (f store)
  let consume_enrolment_grant _ _ = None
end

let grant_store :
    (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Store.t) =
  (module Store)

let eligibility = Seuil.{ from = 0.; until = 10. }

let old_proof =
  let request = Guard.{
    subject = Subject.{ identity = "operator" };
    resource = Resource.{ identity = "unrelated-document"; required = Some 1 };
    roles = (fun _ _ -> Some 1);
    resource_role = (fun _ _ -> None);
    eligible = (fun _ _ -> Ok (Some eligibility));
    excluded = (fun _ _ -> Ok false);
  } in
  match Guard.decide ~now:1. request with
  | Ok proof -> proof
  | Error _ -> failwith "unrelated initial proof did not grant"

let bit mask n = mask land (1 lsl n) <> 0

let run_case mask =
  let same_actor = bit mask 0
  and correct_name = bit mask 1
  and administrative_classification = bit mask 2
  and eligible_now = bit mask 3
  and not_excluded = bit mask 4
  and enough_role = bit mask 5
  and valid_ttl = bit mask 6 in
  let store = Store.{ writes = 0; row = None } in
  let issuance _target = Guard.{
    subject = Subject.{ identity =
      (if same_actor then "operator" else "other-operator") };
    resource = Resource.{
      identity = (if correct_name then "enrolment-grant/ada" else "wrong");
      required = Some (if administrative_classification then 2 else 1);
    };
    roles = (fun _ _ -> Some (if enough_role then 2 else 0));
    resource_role = (fun _ _ -> None);
    eligible = (fun _ _ ->
      Ok (if eligible_now then Some eligibility else None));
    excluded = (fun _ _ -> Ok (not not_excluded));
  } in
  let expected =
    same_actor && correct_name && administrative_classification &&
    eligible_now && not_excluded && enough_role && valid_ttl in
  let observed = Guard.issue_enrolment_grant old_proof ~issuance
      ~resource_name:Fun.id grant_store ~now:5.
      ~ttl:(if valid_ttl then 10. else 0.) ~subject:"ada"
      ~method_:"passkey" store in
  let granted = match observed with Ok _ -> true | Error _ -> false in
  Alcotest.(check bool) (Printf.sprintf "issuance mask %d" mask)
    expected granted;
  Alcotest.(check int) (Printf.sprintf "writes mask %d" mask)
    (if expected then 1 else 0) store.writes;
  (match observed, store.row with
   | Ok secret, Some (digest, subject, method_, expires_at) ->
       Alcotest.(check bool) "only matching digest stored" true
         (Seuil.token_matches digest (Seuil.hash_token secret));
       Alcotest.(check string) "target subject" "ada" subject;
       Alcotest.(check string) "method" "passkey" method_;
       Alcotest.(check (option (float 0.0001))) "expiry" (Some 15.)
         (Option.bind expires_at float_of_string_opt)
   | Error Seuil.Denied, None -> ()
   | _ -> Alcotest.fail "issuance result and persisted row disagree");
  granted

let finite_issuance_boundary () =
  let grants = ref 0 in
  for mask = 0 to 127 do
    if run_case mask then incr grants
  done;
  Alcotest.(check int) "only the all-true vector grants" 1 !grants

let fresh_decision_after_revocation () =
  let store = Store.{ writes = 0; row = None } in
  let issuance _target = Guard.{
    subject = Subject.{ identity = "operator" };
    resource = Resource.{
      identity = "enrolment-grant/ada"; required = Some 2 };
    roles = (fun _ _ -> Some 2);
    resource_role = (fun _ _ -> None);
    eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 5. }));
    excluded = (fun _ _ -> Ok false);
  } in
  Alcotest.(check bool) "old proof cannot outlive issuance eligibility" true
    (match Guard.issue_enrolment_grant old_proof ~issuance
       ~resource_name:Fun.id grant_store ~now:5. ~ttl:10.
       ~subject:"ada" ~method_:"passkey" store with
     | Error Seuil.Denied -> true | _ -> false);
  Alcotest.(check int) "no grant written after expiry" 0 store.writes

let () = Alcotest.run "Seuil grant issuance fresh-decision matrix" [
  "old proof and current policy", [
    Alcotest.test_case "128 Boolean combinations" `Quick
      finite_issuance_boundary;
    Alcotest.test_case "expiry at exact boundary" `Quick
      fresh_decision_after_revocation;
  ]
]
