(* Storage fault witnesses for Guard.issue_enrolment_grant. *)
module Subject = struct
  type t = string
  type id = string
  let id x = x
  let is_global_administrator _ = false
end

module Resource = struct
  type t = { id : string; required : int }
  type id = string
  type container_id = string
  type role = int
  let id x = x.id
  let container _ = "container"
  let required_role x = Some x.required
  let administrative_role = 2
  let compare_role = Int.compare
end

module Guard = Seuil.Guard (Subject) (Resource) ()

module Store = struct
  type mode = Write_then_raise | Silent_failure | Transaction_raises | Success
  type t = { mode : mode; mutable rows : int; mutable transactions : int }

  let atomically store f =
    let before = store.rows in
    store.transactions <- store.transactions + 1;
    match f store with
    | Ok _ as result -> Ok result
    | Error _ as result -> store.rows <- before; Ok result
    | exception error -> store.rows <- before; raise error

  let committed_atomically store f =
    match store.mode with
    | Transaction_raises -> raise Exit
    | _ -> atomically store f

  let insert store ~digest:_ ~subject:_ ~method_:_ ~expires_at:_ =
    match store.mode with
    | Write_then_raise -> store.rows <- store.rows + 1; raise Exit
    | Silent_failure -> Error Seuil.Storage_unavailable
    | Transaction_raises -> failwith "transaction should have refused first"
    | Success -> store.rows <- store.rows + 1; Ok ()

  let consume_enrolment_grant _ _ = None
end

let storage : (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Store.t) =
  (module Store)

let request resource role = Guard.{
  subject = "operator";
  resource = Resource.{ id = resource; required = role };
  roles = (fun _ _ -> Some role);
  resource_role = (fun _ _ -> None);
  eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 10. }));
  excluded = (fun _ _ -> Ok false);
}

let old_proof =
  match Guard.decide ~now:1. (request "unrelated" 1) with
  | Ok proof -> proof
  | Error _ -> Alcotest.fail "initial unrelated proof denied"

let issue store =
  Guard.issue_enrolment_grant old_proof
    ~issuance:(fun _ -> request "enrolment-grant/ada" 2)
    ~resource_name:Fun.id storage ~now:5. ~ttl:10.
    ~subject:"ada" ~method_:"passkey" store

let write_then_raise () =
  let store = Store.{ mode = Write_then_raise; rows = 0; transactions = 0 } in
  Alcotest.(check bool) "insert fault returns a typed denial" true
    (match issue store with Error Seuil.Denied -> true | Ok _ -> false);
  Alcotest.(check int) "denial leaves no durable grant" 0 store.rows;
  Alcotest.(check int) "issuance used the storage transaction" 1 store.transactions

let silent_failure () =
  let store = Store.{ mode = Silent_failure; rows = 0; transactions = 0 } in
  Alcotest.(check bool) "insert refusal cannot return a secret" true
    (match issue store with Error Seuil.Denied -> true | Ok _ -> false);
  Alcotest.(check int) "no grant written" 0 store.rows;
  Alcotest.(check int) "issuance used the storage transaction" 1 store.transactions

let transaction_raises () =
  let store = Store.{ mode = Transaction_raises; rows = 0; transactions = 0 } in
  Alcotest.(check bool) "transaction exception returns a typed denial" true
    (match issue store with Error Seuil.Denied -> true | Ok _ -> false);
  Alcotest.(check int) "no grant written" 0 store.rows;
  Alcotest.(check int) "callback was never started" 0 store.transactions

let success () =
  let store = Store.{ mode = Success; rows = 0; transactions = 0 } in
  Alcotest.(check bool) "successful insertion returns its secret" true
    (match issue store with Ok _ -> true | Error _ -> false);
  Alcotest.(check int) "one grant written" 1 store.rows;
  Alcotest.(check int) "successful issuance used one transaction" 1 store.transactions

let () = Alcotest.run "Seuil grant issuance atomicity" [
  "store fault boundary", [
    Alcotest.test_case "write then raise" `Quick write_then_raise;
    Alcotest.test_case "silent failure" `Quick silent_failure;
    Alcotest.test_case "transaction raises before callback" `Quick transaction_raises;
    Alcotest.test_case "success" `Quick success;
  ];
]
