module Db = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema
module Prelogin = Seuil_id_store.Prelogin

let ok label = function
  | Ok value -> value
  | Error _ -> Alcotest.fail (label ^ " refused")

let with_database run =
  let path = Filename.temp_file "stateless-prelogin-" ".sqlite3" in
  Sys.remove path;
  Fun.protect ~finally:(fun () ->
    List.iter (fun suffix ->
      let file = path ^ suffix in
      if Sys.file_exists file then Sys.remove file)
      [""; "-wal"; "-shm"; "-journal"]) (fun () ->
    let c = ok "open fixture" (Db.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Db.close c)) (fun () ->
      ignore (ok "migrate fixture" (Schema.migrate c));
      run path c))

let data_version c =
  match ok "data version" (Db.select c "PRAGMA data_version" []) with
  | [[Some value]] -> value
  | _ -> Alcotest.fail "invalid data version"

let table_absent c =
  match ok "table inventory" (Db.select c
      "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='prelogin_contexts'" []) with
  | [[Some "0"]] -> ()
  | _ -> Alcotest.fail "legacy anonymous table remains"

let entropy_counter = ref 0
let entropy length =
  incr entropy_counter;
  Ok (String.init length (fun index ->
    Char.chr ((!entropy_counter + index) land 255)))

module Login = Seuil_id_store.Local_login.Make (struct
  let now () = 100.
  let mono_ns () = 100_000_000_000L
  let fresh_bytes = entropy
  let fresh_session () = Ok (String.make 64 's')
  let audit _ = ()
end)

let no_anonymous_write () = with_database (fun path c ->
  table_absent c;
  let login = ok "start login" (Login.start ~database:path
      ~rp_id:"id.example" ~origin:"https://id.example") in
  Fun.protect ~finally:(fun () -> ignore (Login.close login)) (fun () ->
    let before = data_version c in
    for _ = 1 to 40 do
      let context, csrf = ok "seal context"
          (Login.create_browser_context login
             ~fresh_csrf:(fun () -> Ok (String.make 64 'c'))) in
      ignore (ok "seal challenge"
        (Login.begin_browser_context login ~context ~csrf))
    done;
    Alcotest.(check string) "anonymous requests commit no SQLite write"
      before (data_version c);
    table_absent c))

let scoped_operations () = with_database (fun _ c ->
  let first = "challenge-one" and second = "challenge-two" in
  let hash token = Seuil_id_store.Adapters.digest_bytes (Seuil.hash_token token) in
  let insert token = ignore (ok "seed challenge" (Db.run c
      "INSERT INTO webauthn_challenges \
       (challenge_hash,rp_id,origin,require_uv,issued_at,expires_at) \
       VALUES (?1,'id.example','https://id.example',1,10,70)"
      [Db.Blob (hash token)])) in
  insert first;
  insert second;
  let module Store = (val Prelogin.scoped_storage c ~now:20.
      ~challenge_hash:(hash first)) in
  Alcotest.(check bool) "bound challenge visible" true
    (Option.is_some (Store.find (Seuil.hash_token first)));
  Alcotest.(check bool) "another challenge hidden" true
    (Option.is_none (Store.find (Seuil.hash_token second)));
  Alcotest.(check bool) "bound expiry visible" true
    (Option.is_some (Store.expiry (hash first)));
  Alcotest.(check bool) "another expiry hidden" true
    (Option.is_none (Store.expiry (hash second)));
  Alcotest.(check bool) "another challenge cannot be consumed" true
    (Store.consume_challenge (hash second) = Seuil.Not_consumed);
  Alcotest.(check bool) "bound challenge can be consumed" true
    (Store.consume_challenge (hash first) = Seuil.Consumed))

let () = Alcotest.run "stateless prelogin" [
  "browser boundary", [
    Alcotest.test_case "flood causes no durable write" `Quick no_anonymous_write;
    Alcotest.test_case "scoped store binds all operations" `Quick scoped_operations;
  ]
]
