module Subject = struct
  type t = string
  type id = string
  let id x = x
  let is_global_administrator _ = false
end

module Resource = struct
  type t = { id : string; required : int option }
  type id = string
  type container_id = string
  type role = int
  let id r = r.id
  let container _ = "scope"
  let compare_role = Int.compare
  let administrative_role = 10
  let required_role r = r.required
end

module Guard = Seuil.Guard (Subject) (Resource) ()

let callback_failure = ref ""
let fail_on name = if !callback_failure = name then raise Exit

module FailingSubject = struct
  type t = string
  type id = string
  let id x = fail_on "subject id"; x
  let is_global_administrator _ = fail_on "administrator"; false
end

module FailingResource = struct
  type t = Resource.t
  type id = string
  type container_id = string
  type role = int
  let id r = fail_on "resource id"; Resource.id r
  let container r = fail_on "container"; Resource.container r
  let compare_role a b = fail_on "role comparison"; Int.compare a b
  let administrative_role = 10
  let required_role r = fail_on "required role"; Resource.required_role r
end

module FailingGuard = Seuil.Guard (FailingSubject) (FailingResource) ()

let password_failure = ref ""
module PasswordCredentials = struct
  type subject = string
  let lookup _ = if !password_failure = "lookup" then raise Exit else None
end
module Password = Seuil.Password (PasswordCredentials)

let password_denied = function
  | Error { Seuil.denied = Seuil.Denied; retry_after = 1. } -> true
  | _ -> false

let expect label value = if not value then failwith label
let denied = function Error Seuil.Denied -> true | Ok _ -> false

let guard_case ?(required = Some 5) ?(container_role = Some 5)
    ?(resource_role = None) ?(eligible = Ok (Some Seuil.{ from = 0.; until = 100. }))
    ?(excluded = Ok false) () =
  let request = Guard.{ subject = "alice";
    resource = Resource.{ id = "document"; required };
    roles = (fun _ _ -> container_role);
    resource_role = (fun _ _ -> resource_role);
    eligible = (fun _ _ -> eligible);
    excluded = (fun _ _ -> excluded) } in
  Guard.decide ~now:50. request

module Credentials = struct
  type subject = string
  type credential_ref = int
  let row : (subject * Seuil.token_digest * float * Seuil.credential_status) option ref = ref None
  let lookup _ = !row
  let revoke_credential _ _ = Error Seuil.Not_found
  let delete_expired ~before:_ = Ok 0
end

module Binding = struct
  type t = string
  let same = String.equal
end

module Challenges = struct
  type binding = string
  type challenge_ref = int
  let row : (Seuil.token_digest * binding * float * bool ref) option ref = ref None
  let insert ~digest ~binding ~issued_at:_ ~expiry =
    row := Some (digest, binding, expiry, ref false); 1
  let find digest =
    match !row with
    | Some (stored, binding, _, _) when Seuil.token_matches digest stored ->
        Some (1, binding, stored)
    | _ -> None
  let expiry _ = match !row with Some (_, _, expiry, _) -> Some expiry | None -> None
  let consume_challenge _ =
    match !row with
    | Some (_, _, _, used) when not !used -> used := true; Seuil.Consumed
    | _ -> Seuil.Not_consumed
end

module Challenge = Seuil.Challenge (Binding) (Challenges)

let () =
  let parameters = Result.get_ok (Seuil.parameters ()) in
  let password_attempt guard =
    Password.authenticate guard ~identifier:"alice" ~attempt_key:"alice"
      ~password:"incorrect" in
  let clock_guard = Result.get_ok
      (Password.create ~now:(fun () -> raise Exit) parameters) in
  expect "raising password clock denies"
    (password_denied (password_attempt clock_guard));
  let audit_guard = Result.get_ok
      (Password.create ~audit:(fun _ -> raise Exit) ~now:(fun () -> infinity)
         parameters) in
  expect "raising password audit denies"
    (password_denied (password_attempt audit_guard));
  let lookup_guard = Result.get_ok
      (Password.create ~now:(fun () -> 1.) parameters) in
  password_failure := "lookup";
  expect "raising password lookup denies"
    (password_denied (password_attempt lookup_guard));
  password_failure := "";
  expect "classified valid request" (Result.is_ok (guard_case ()));
  expect "unclassified resource" (denied (guard_case ~required:None ()));
  expect "missing role" (denied (guard_case ~container_role:None ()));
  expect "missing eligibility" (denied (guard_case ~eligible:(Ok None) ()));
  expect "storage failure" (denied (guard_case ~eligible:(Error Seuil.Storage_unavailable) ()));
  expect "excluded" (denied (guard_case ~excluded:(Ok true) ()));
  expect "exclusion failure" (denied (guard_case ~excluded:(Error Seuil.Storage_unavailable) ()));
  expect "lower resource role cannot reduce scope role"
    (Result.is_ok (guard_case ~resource_role:(Some 1) ()));
  expect "higher resource role can grant"
    (Result.is_ok (guard_case ~container_role:(Some 1) ~resource_role:(Some 5) ()));
  expect "expired eligibility" (denied (guard_case ~eligible:(Ok (Some Seuil.{ from = 0.; until = 49. })) ()));
  let digest = Seuil.hash_token "test-token" in
  Credentials.row := Some ("alice", digest, 100., Seuil.Active);
  let authenticate token = Seuil.bearer_authenticate (module Credentials) ~now:(fun () -> 50.) token in
  expect "active token" (authenticate "test-token" = Ok "alice");
  expect "wrong token" (denied (authenticate "wrong-token"));
  Credentials.row := Some ("alice", digest, 50., Seuil.Active);
  expect "expired row still present" (denied (authenticate "test-token"));
  Credentials.row := Some ("alice", digest, 100., Seuil.Inactive);
  expect "revoked row still present" (denied (authenticate "test-token"));
  Credentials.row := None;
  expect "absent token" (denied (authenticate "test-token"));
  expect "raising clock denies bearer token"
    (denied (Seuil.bearer_authenticate (module Credentials)
               ~now:(fun () -> raise Exit) "test-token"));
  let module FailingCredentials = struct
    include Credentials
    let lookup _ = raise Exit
  end in
  expect "raising store denies bearer token"
    (denied (Seuil.bearer_authenticate (module FailingCredentials)
               ~now:(fun () -> 50.) "test-token"));
  let request = FailingGuard.{ subject = "alice";
    resource = Resource.{ id = "document"; required = Some 5 };
    roles = (fun _ _ -> Some 5);
    resource_role = (fun _ _ -> None);
    eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 100. }));
    excluded = (fun _ _ -> Ok false) } in
  expect "guard control succeeds" (Result.is_ok (FailingGuard.decide ~now:50. request));
  List.iter (fun callback ->
    callback_failure := callback;
    expect ("raising guard callback denies: " ^ callback)
      (denied (FailingGuard.decide ~now:50. request)))
    [ "subject id"; "resource id"; "container"; "administrator";
      "required role"; "role comparison" ];
  callback_failure := "";
  let now () = 50. in
  let token = match Challenge.issue ~now ~binding:"request-a" ~ttl:20. with
    | Ok value -> value | Error _ -> failwith "challenge issue" in
  expect "wrong binding denied"
    (denied (Challenge.consume ~now ~binding:"request-b" token));
  expect "first consumption" (Result.is_ok (Challenge.consume ~now ~binding:"request-a" token));
  expect "replay denied" (denied (Challenge.consume ~now ~binding:"request-a" token));
  let expired = match Challenge.issue ~now ~binding:"request-a" ~ttl:1. with
    | Ok value -> value | Error _ -> failwith "challenge issue" in
  expect "expired challenge" (denied (Challenge.consume ~now:(fun () -> 52.) ~binding:"request-a" expired))
