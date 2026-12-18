(* Finite Quint paths checked through the public SQLite browser-login adapter.
   Invitation, grant and authenticated-session paths are checked separately by
   the service suite. These traces cover anonymous issuance, invalid assertions,
   forged contexts, valid signatures and replay. *)
open Ocaml_quint_connect
module Db = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema

let db label = function
  | Ok x -> x
  | Error e -> Alcotest.failf "%s: %s" label (Db.error_message e)
let wall = ref 1000.
let mono = ref 1_000_000_000_000L
let entropy_counter = ref 0
let entropy n =
  incr entropy_counter;
  Ok (String.init n (fun i -> Char.chr ((!entropy_counter + i) land 255)))
module Login = Seuil_id_store.Local_login.Make(struct
  let now () = !wall
  let mono_ns () = !mono
  let fresh_bytes = entropy
  let fresh_session () = Ok (String.make 64 's')
  let audit _ = ()
end)
let sha256 s = Digestif.SHA256.(to_raw_string (digest_string s))
let b64 s = Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet s
let rng = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)
let der_integer raw =
  let rec leading i =
    if i < String.length raw - 1 && raw.[i] = '\000' then leading (i + 1) else i in
  let start = leading 0 in
  let body = String.sub raw start (String.length raw - start) in
  let body = if Char.code body.[0] >= 128 then "\000" ^ body else body in
  "\002" ^ String.make 1 (Char.chr (String.length body)) ^ body
let der (r,s) =
  let body = der_integer r ^ der_integer s in
  "\048" ^ String.make 1 (Char.chr (String.length body)) ^ body
let assertion ~key ~challenge =
  let client_data_json =
    {|{"type":"webauthn.get","challenge":"|} ^ b64 challenge ^
    {|","origin":"https://id.example"}|} in
  let counter = Bytes.create 4 in
  Bytes.set_int32_be counter 0 1l;
  let authenticator_data = sha256 "id.example" ^ "\005" ^ Bytes.to_string counter in
  let signature = der (Mirage_crypto_ec.P256.Dsa.sign
      ~mask:(`Yes_with rng) ~key
      (sha256 (authenticator_data ^ sha256 client_data_json))) in
  Seuil.{client_data_json; authenticator_data; signature}
let one_int label c sql =
  match db label (Db.select c sql []) with
  | [[Some v]] -> int_of_string v
  | _ -> Alcotest.failf "%s malformed" label

module Driver = struct
  type t = {
    c: Db.t; observer: Db.t; path: string; dir: string; login: Login.t;
    key: Mirage_crypto_ec.P256.Dsa.priv;
    mutable floods: int; mutable writes: int; mutable last_write: bool;
    writer_begins: int ref; write_statements: int ref;
    mutable last_writer: bool;
    mutable invalid_assertions: int; mutable invalid_tokens: int;
    mutable last_action: int;
    mutable authority: int; mutable phase: int;
    mutable completed: (string * string * Seuil.assertion) option;
  }
  let cleanup t =
    ignore (Login.close t.login); ignore (Db.close t.observer); ignore (Db.close t.c);
    List.iter (fun suffix ->
      let file = t.path ^ suffix in
      if Sys.file_exists file then Sys.remove file)
      [""; "-wal"; "-shm"; "-journal"];
    Sys.rmdir t.dir
  let create () =
    let dir = Filename.temp_dir "seuil-prelogin-trace-" "" in
    let path = Filename.concat dir "db.sqlite3" in
    let c = db "open" (Db.open_ path) in
    (match Schema.migrate c with
     | Ok _ -> ()
     | Error e -> Alcotest.fail (Schema.refusal_message e));
    let key, public = Mirage_crypto_ec.P256.Dsa.generate ~g:rng () in
    ignore (db "credential" (Db.run c
      "INSERT INTO credentials (credential_id,subject,method,public_key,sign_count,active) VALUES (?1,'subject','passkey',?2,0,1)"
      [Db.Blob "credential"; Db.Blob (Mirage_crypto_ec.P256.Dsa.pub_to_octets public)]));
    let observer = db "observer" (Db.open_ path) in
    let login = match Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example" with
      | Ok x -> x | Error _ -> Alcotest.fail "login start" in
    let writer_begins = ref 0 and write_statements = ref 0 in
    ignore (db "observe login SQL" (Login.observe_sql login (fun sql ->
      if sql = "BEGIN IMMEDIATE" then incr writer_begins;
      if List.exists (fun prefix -> String.starts_with ~prefix sql)
          [ "INSERT "; "UPDATE "; "DELETE "; "REPLACE " ]
      then incr write_statements)));
    {c; observer; path; dir; login; key; floods=0; writes=0;
     writer_begins; write_statements; last_writer=false;
     invalid_assertions=0; invalid_tokens=0;
     last_action=0;
     last_write=false; authority=0; phase=0; completed=None}
  let version t = one_int "data version" t.observer "PRAGMA data_version"
  let start_context t = match Login.create_browser_context t.login
      ~fresh_csrf:(fun () -> Ok (String.make 64 'c')) with
    | Ok x -> x | Error _ -> Alcotest.fail "sealed context issuance"
  let begin_context t ~context ~csrf =
    match Login.begin_browser_context t.login ~context ~csrf with
    | Ok x -> x | Error _ -> Alcotest.fail "sealed challenge issuance"
  let step t (transition: Itf.Step.t) =
    let before = version t in
    let writer_before = !(t.writer_begins) in
    let writes_before = !(t.write_statements) in
    let invalid_once () =
      let context, csrf = start_context t in
      let challenge = begin_context t ~context ~csrf in
      let attacker, _ = Mirage_crypto_ec.P256.Dsa.generate ~g:rng () in
      let signed = assertion ~key:attacker ~challenge in
      match Login.finish_browser_context t.login ~context ~csrf
              ~credential_id:"credential" ~assertion:signed
              ~fresh_csrf:(fun () -> Ok (String.make 64 'd')) with
      | Error (Login.Finish_error.Assertion_refused Seuil.Signature_mismatch) ->
        t.invalid_assertions <- t.invalid_assertions + 1;
        t.last_action <- 1; Ok ()
      | _ -> Error "known credential invalid assertion did not refuse as expected" in
    let invalid_token_once () =
      let context, csrf = start_context t in
      let challenge = begin_context t ~context ~csrf in
      let forged = String.mapi (fun index char ->
        if index = 150 then (if char = 'A' then 'B' else 'A') else char) context in
      match Login.finish_browser_context t.login ~context:forged ~csrf
              ~credential_id:"credential"
              ~assertion:(assertion ~key:t.key ~challenge)
              ~fresh_csrf:(fun () -> Ok (String.make 64 'd')) with
      | Error Login.Finish_error.Context_refused ->
        t.invalid_tokens <- t.invalid_tokens + 1;
        t.last_action <- 2; Ok ()
      | _ -> Error "forged sealed token did not refuse as expected" in
    let outcome = match transition.action_name with
    | Some "init" -> Ok ()
    | Some "flood" ->
        let context, csrf = start_context t in
        ignore (begin_context t ~context ~csrf);
        t.floods <- t.floods + 1; t.authority <- 0; Ok ()
    | Some "signature" ->
        let context, csrf = start_context t in
        let challenge = begin_context t ~context ~csrf in
        let signed = assertion ~key:t.key ~challenge in
        (match Login.finish_browser_context t.login ~context ~csrf
                 ~credential_id:"credential" ~assertion:signed
                 ~fresh_csrf:(fun () -> Ok (String.make 64 'd')) with
         | Ok _ -> t.phase <- 1; t.authority <- 1;
                   t.last_action <- 3;
                   t.completed <- Some(context, csrf, signed); Ok ()
         | Error _ -> Error "valid signature refused")
    | Some "replay" ->
        (match t.completed with
         | None -> Error "no completed context"
         | Some (context, csrf, signed) ->
           (match Login.finish_browser_context t.login ~context ~csrf
                    ~credential_id:"credential" ~assertion:signed
                    ~fresh_csrf:(fun () -> Ok (String.make 64 'd')) with
            | Error _ -> t.phase <- 2; t.authority <- 0; Ok ()
            | Ok _ -> Error "replayed context accepted"))
    | Some "invalidAssertion" -> invalid_once ()
    | Some "invalidAssertionFlood" ->
        let rec repeat remaining =
          if remaining = 0 then Ok ()
          else match invalid_once () with
            | Ok () -> repeat (remaining - 1)
            | Error _ as refused -> refused in
        repeat 7
    | Some "invalidTokenFinish" -> invalid_token_once ()
    | Some "invalidTokenFlood" ->
        let rec repeat remaining =
          if remaining = 0 then Ok ()
          else match invalid_token_once () with
            | Ok () -> repeat (remaining - 1)
            | Error _ as refused -> refused in
        repeat 7
    | Some name -> Error ("unreplayed authority action: " ^ name)
    | None -> Error "unnamed action" in
    t.last_write <- before <> version t;
    t.last_writer <- writer_before <> !(t.writer_begins)
      || writes_before <> !(t.write_statements);
    if t.last_write then t.writes <- t.writes + 1;
    outcome
end

module False_flood = struct
  include Driver
  let step t transition =
    let before = Driver.version t in
    let result = Driver.step t transition in
    if transition.Itf.Step.action_name = Some "flood" then (
      ignore (db "false anonymous write" (Db.run t.c
        "INSERT INTO webauthn_challenges (challenge_hash,rp_id,origin,require_uv,issued_at,expires_at) VALUES (?1,'id.example','https://id.example',1,10,70)"
        [Db.Blob (String.make 32 'f')]));
      let changed = before <> Driver.version t in
      if changed && not t.last_write then t.writes <- t.writes + 1;
      t.last_write <- changed);
    result
end
let projection = Projection.[("s", fields [
  ("floods", whole); ("writes", whole); ("accepted", whole);
  ("lastWrite", whole); ("authority", whole); ("phase", whole)])]
let abstraction (t: Driver.t) =
  let sessions = one_int "sessions" t.observer "SELECT count(*) FROM sessions" in
  let scopes = one_int "scopes" t.observer
      "SELECT count(*) FROM consumed_prelogin_scopes" in
  if sessions <> scopes then Alcotest.fail "session and scope counts diverge";
  ["s", Model_value.record [
    "floods", Model_value.int t.floods;
    "writes", Model_value.int t.writes;
    "accepted", Model_value.int sessions;
    "lastWrite", Model_value.bool t.last_write;
    "authority", Model_value.int t.authority;
    "phase", Model_value.int t.phase]]
let good = Any_check.projected_driver ~close:Driver.cleanup
    (module Driver) projection abstraction
let false_flood = Any_check.projected_driver ~close:Driver.cleanup
    (module False_flood) projection abstraction
let adversary_projection = Projection.[("s", fields [
  ("invalidAssertions", whole); ("invalidTokens", whole);
  ("writerBegins", whole); ("accepted", whole);
  ("lastWriter", whole); ("lastAction", whole);
  ("holderEligible", whole); ("phase", whole)])]
let adversary_abstraction (t: Driver.t) =
  let accepted = one_int "sessions" t.observer "SELECT count(*) FROM sessions" in
  ["s", Model_value.record [
    "invalidAssertions", Model_value.int t.invalid_assertions;
    "invalidTokens", Model_value.int t.invalid_tokens;
    "writerBegins", Model_value.int !(t.writer_begins);
    "accepted", Model_value.int accepted;
    "lastWriter", Model_value.bool t.last_writer;
    "lastAction", Model_value.int t.last_action;
    "holderEligible", Model_value.bool (t.phase = 0);
    "phase", Model_value.int t.phase]]
let adversary_good = Any_check.projected_driver ~close:Driver.cleanup
    (module Driver) adversary_projection adversary_abstraction
module False_invalid_token = struct
  include Driver
  let step t transition =
    let result = Driver.step t transition in
    if transition.Itf.Step.action_name = Some "invalidTokenFinish" then (
      incr t.writer_begins; t.last_writer <- true);
    result
end
let adversary_false_writer = Any_check.projected_driver ~close:Driver.cleanup
    (module False_invalid_token) adversary_projection adversary_abstraction
let trace name =
  let dir = match Sys.getenv_opt "SEUIL_PRELOGIN_TRACE_DIR" with
    | Some x -> x | None -> "../../verification/prelogin/traces" in
  let dir = if String.starts_with ~prefix:"login_" name then
    Filename.concat (Filename.dirname dir) "login_traces" else dir in
  Filename.concat dir (name ^ ".itf.json")
let replay name () =
  match Any_check.run_sources [trace name] good with
  | Conformance.Checked [{outcome=Conformance.Conformant {steps=4}; _}] -> ()
  | _ -> Alcotest.failf "%s diverged from SQLite adapter" name
let catches_false_flood () =
  match Any_check.run_sources [trace "flood_signature"] false_flood with
  | Conformance.Checked [{outcome=Conformance.Failed {step=1; _}; _}] -> ()
  | _ -> Alcotest.fail "faulty anonymous writer was not detected"
let replay_adversary name () =
  match Any_check.run_sources [trace name] adversary_good with
  | Conformance.Checked [{outcome=Conformance.Conformant {steps=4}; _}] -> ()
  | _ -> Alcotest.failf "%s diverged from SQLite adapter" name
let catches_false_invalid_token () =
  match Any_check.run_sources [trace "login_invalid_token_flood_then_signature"]
      adversary_false_writer with
  | Conformance.Checked [{outcome=Conformance.Failed {step=1; _}; _}] -> ()
  | _ -> Alcotest.fail "faulty invalid-token writer was not detected"
let () = Alcotest.run "prelogin authority trace replay" [
  "SQLite browser boundary", [
    Alcotest.test_case "flood then valid signature" `Quick (replay "flood_signature");
    Alcotest.test_case "flood, signature, replay" `Quick (replay "flood_signature_replay");
    Alcotest.test_case "faulty flood diverges" `Quick catches_false_flood;
    Alcotest.test_case "known credential failures then holder" `Quick
      (replay_adversary "login_known_invalid_then_signature");
    Alcotest.test_case "invalid token finishes then holder" `Quick
      (replay_adversary "login_invalid_token_flood_then_signature");
    Alcotest.test_case "faulty invalid-token writer diverges" `Quick
      catches_false_invalid_token;
  ]]
