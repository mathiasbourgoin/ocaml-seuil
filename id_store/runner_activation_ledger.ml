module Token = Seuil_id_client.Token_v1
open Connection
type error = Invalid_configuration | Refused | Unavailable | Indeterminate
type verification_context = {
  database : string; issuer : string; audience : string; keys : Token.trusted_key list;
  domain : Domain.id; identity : unit ref;
  mutable custody : (string * int64) option;
  mutable activation_budget : ((unit -> Mtime.t) * Mtime.t) option;
}
type verified_principal = {
  context : unit ref; domain : Domain.id; registration : string; runner : string;
  token : string; claims : Token.claims;
}
let ( let* ) = Result.bind
let storage r = Result.map_error (fun _ -> Unavailable) r
let hash value = Adapters.digest_bytes (Seuil.hash_token value)
let generator = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)
let fresh () =
  try Ok (Mirage_crypto_rng.generate ~g:generator 16)
  with Unix.Unix_error _ | Mirage_crypto_rng.Unseeded_generator -> Error Unavailable
let printable limit s = s <> "" && String.length s <= limit
  && Seuil_id_client.Tlv.printable s
let valid_scopes scopes =
  let rec sorted = function [] | [_] -> true | a :: (b :: _ as rest) -> a < b && sorted rest in
  scopes <> [] && sorted scopes && List.for_all (printable 512) scopes
  && String.length (String.concat " " scopes) <= 512
let own (t:verification_context) = t.domain = Domain.self ()
let with_connection ?deadline (t:verification_context) operation =
  if not (own t) then Error Refused else
  let* location = Result.map_error (fun _ -> Refused)
    (Local_db.validate_existing ~path:t.database) in
  let deadline=match deadline with Some _->deadline|None->t.activation_budget in
  let busy_timeout_ms=if Option.is_some deadline then 2000 else 5000 in
  let* c = Result.map_error (fun _ -> Unavailable) (Local_db.open_current ~busy_timeout_ms ?deadline location) in
  Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () -> operation c)
let transaction c operation = match Connection.immediate c operation with
  | Ok result -> result | Error _ -> Error Indeterminate
let clock c =
  (* Sample inside our owned transaction, before the legacy injected-reader
     barrier: a fatal host-clock failure must not be converted into refusal. *)
  let observed = Unix.gettimeofday () in
  Result.map_error (fun _ -> Refused) (Recovery_clock.observe_with c ~now:(fun () -> observed))
let preflight c = transaction c (fun () -> let* _ = clock c in Ok ())
let read_preflight c =
  let observed = Unix.gettimeofday () in
  Result.map_error (fun _ -> Refused)
    (Recovery_clock.read_with c ~now:(fun () -> observed))
  |> Result.map (fun _ -> ())
let changed r = let* n = storage r in if n = 1 then Ok () else Error Refused
let configure_verifier_with_deadline ?deadline ~database ~issuer ~audience ~trusted_keys () =
  if not (printable 255 issuer && printable 255 audience) ||
     not (List.exists (fun key -> Token.issuer key = issuer) trusted_keys)
  then Error Invalid_configuration else
  let t = {database;issuer;audience;keys=trusted_keys;domain=Domain.self ();identity=ref ();custody=None;activation_budget=None} in
  let* () = with_connection ?deadline t (fun _ -> Ok ()) in Ok t
let configure_verifier ~database ~issuer ~audience ~trusted_keys =
  configure_verifier_with_deadline ~database ~issuer ~audience ~trusted_keys ()
let configure_verifier_before ~now ~deadline ~database ~issuer ~audience ~trusted_keys =
  configure_verifier_with_deadline ~deadline:(now,deadline)
    ~database ~issuer ~audience ~trusted_keys ()
let live c registration runner (claims:Token.claims) now =
  let* rows = storage (Connection.select c
    "SELECT r.issuer, r.client_id, r.delegator, r.runner_id, r.audience, r.scopes, t.issued_at, t.expires_at, t.scopes, s.authorized_at FROM runner_authorization_sessions s JOIN runner_credentials t ON t.registration_id = s.registration_id AND t.jti_hash = s.jti_hash JOIN runner_registrations r ON r.registration_id = t.registration_id WHERE s.sid_hash = ?1 AND s.registration_id = ?2 AND s.jti_hash = ?3 AND s.revoked = 0 AND t.revoked = 0 AND r.revoked = 0"
    [Blob (hash claims.sid); Text registration; Blob (hash claims.jti)]) in
  match rows with
  | [[Some issuer; Some client; Some delegator; Some registered_runner; Some aud;
      Some baseline; Some issued; Some expires; Some scopes; Some auth]] ->
    let baseline = String.split_on_char ' ' baseline in
    if issuer = claims.iss && client = claims.client_id && delegator = claims.sub
      && registered_runner = runner && aud = claims.aud
      && valid_scopes baseline && List.for_all (fun s -> List.mem s baseline) claims.scope
      && scopes = String.concat " " claims.scope && issued = string_of_int claims.iat
      && expires = string_of_int claims.exp && auth = string_of_int claims.auth_time
      && claims.auth_time = claims.iat && claims.iat <= now && now < claims.exp
    then Ok () else Error Refused
  | _ -> Error Refused
let verify_live_context t ~registration_id ~runner_id ~token =
  if not (own t && printable 128 registration_id && printable 128 runner_id)
  then Error Refused else
  with_connection t (fun c ->
    let* () = preflight c in
    transaction c (fun () ->
      let* observed = clock c in let now = observed / 1_000_000 in
      let* claims = Result.map_error (fun _ -> Refused)
        (Token.verify ~keys:t.keys ~audience:t.audience ~now token) in
      if claims.iss <> t.issuer then Error Refused else
      let* () = live c registration_id runner_id claims now in
      Ok {context=t.identity; domain=t.domain; registration=registration_id;
        runner=runner_id; token; claims}))

let remaining_milliseconds ~now ~deadline =
  let sampled=now() in
  if Mtime.compare sampled deadline>=0 then 0 else
  min 2000 (int_of_float(floor(Mtime.Span.to_float_ns(Mtime.span sampled deadline)/.1_000_000.)))

let verify_live_before t ~now ~deadline ~registration_id ~runner_id ~token =
  let expired () = Mtime.compare (now ()) deadline >= 0 in
  if not (own t && printable 128 registration_id && printable 128 runner_id) || expired ()
  then Error Refused else
  with_connection ~deadline:(now,deadline) t (fun c ->
    let milliseconds = remaining_milliseconds ~now ~deadline in
    if milliseconds<1 || expired () then Error Refused else
    let* () = storage (Connection.exec c ("PRAGMA busy_timeout=" ^ string_of_int (min 2000 milliseconds))) in
    let precommit ()=if expired () then Error Refused else Ok () in
    let preflight=Connection.immediate ~before_commit:precommit c (fun () ->
      if expired () then Error Refused else let* _=clock c in precommit ()) in
    let* ()=match preflight with Ok result -> result | Error _ -> Error Indeterminate in
    let outcome=match Connection.immediate ~before_commit:precommit c (fun () ->
      if expired () then Error Refused else
      let* observed=clock c in
      let wall=observed / 1_000_000 in
      let* claims=Result.map_error (fun _ -> Refused)
        (Token.verify ~keys:t.keys ~audience:t.audience ~now:wall token) in
      if claims.iss<>t.issuer then Error Refused else
      let* ()=live c registration_id runner_id claims wall in
      if expired () then Error Refused else
      Ok {context=t.identity;domain=t.domain;registration=registration_id;runner=runner_id;token;claims}) with
      | Ok result -> result | Error _ -> Error Indeterminate in
    if expired () then Error Indeterminate else outcome)

type activation_attempt = {
  owner_context : unit ref;
  principal : verified_principal;
  attempt_id : string;
  resource : string;
  incarnation : string;
  epoch : int64;
  expected_digest : Seuil.token_digest;
}
type activation_error = Ordinary of error | Sealed
let activation_epoch attempt = attempt.epoch
let activation_digest attempt = Adapters.digest_bytes attempt.expected_digest
let activation_storage result = Result.map_error (fun _ -> Ordinary Unavailable) result
let activation_changed result =
  let* count = activation_storage result in
  if count = 1 then Ok () else Error Sealed
let activation_clock c = Result.map_error (fun error -> Ordinary error) (clock c)
let bind_activation_deadline t ~now ~deadline=t.activation_budget<-Some(now,deadline)
let activation_budget t=match t.activation_budget with
  | None->Ok()
  | Some(now,deadline)->if Mtime.compare(now())deadline>=0 then Error(Ordinary Refused) else Ok()

let check_custody c t runner = match t.custody with
  | None -> Ok ()
  | Some (owned_runner,generation) when owned_runner=runner ->
    let* rows=activation_storage (Connection.select c
      "SELECT custody_generation FROM runner_activation_owners WHERE issuer=?1 AND audience=?2 AND runner_id=?3"
      [Text t.issuer;Text t.audience;Text runner]) in
    (match rows with [[Some stored]] when Int64.of_string_opt stored=Some generation -> Ok ()
     | _ -> Error Sealed)
  | Some _ -> Error Sealed

let take_custody t ~runner_id ~now ~deadline =
  let expired ()=Mtime.compare (now ()) deadline>=0 in
  if not (own t && printable 128 runner_id) || expired () then Error Refused
  else with_connection ~deadline:(now,deadline) t (fun c ->
    let precommit ()=if expired () then Error (Ordinary Refused) else Ok () in
    (match Connection.immediate ~before_commit:precommit c (fun () ->
      let* ()=precommit () in
      let key=[Text t.issuer;Text t.audience;Text runner_id] in
      let* rows=activation_storage (Connection.select c
        "SELECT custody_generation FROM runner_activation_owners WHERE issuer=?1 AND audience=?2 AND runner_id=?3" key) in
      let* generation=match rows with [] -> Ok 1L
        | [[Some value]] -> (match Int64.of_string_opt value with
            | Some old when old>0L && old<Int64.max_int -> Ok (Int64.succ old)
            | _ -> Error Sealed)
        | _ -> Error Sealed in
      let* ()=activation_changed (Connection.run c
        "INSERT INTO runner_activation_owners (issuer,audience,runner_id,custody_generation) VALUES (?1,?2,?3,?4) ON CONFLICT(issuer,audience,runner_id) DO UPDATE SET custody_generation=excluded.custody_generation"
        (key@[Text(Int64.to_string generation)])) in Ok generation) with
    | Ok (Ok generation) when not (expired ()) -> t.custody<-Some(runner_id,generation);Ok ()
    | Ok (Error error) -> Error error
    | _ -> Error (Ordinary Indeterminate))
    |> Result.map_error (function Ordinary error -> error | Sealed -> Refused))

(* Only blocking DB/crypto work belongs here; no Eio/network operation or
   checkpoint authority is available to this module. *)
let activation_transaction (t : verification_context) principal operation =
  if not (own t) || principal.domain <> Domain.self () || principal.context != t.identity
  then Error (Ordinary Refused) else
  let* location = Result.map_error (fun _ -> Ordinary Refused)
    (Local_db.validate_existing ~path:t.database) in
  let busy_timeout_ms=if Option.is_some t.activation_budget then 2000 else 5000 in
  let* c = Result.map_error (fun _ -> Ordinary Unavailable)
    (Local_db.open_current ~busy_timeout_ms ?deadline:t.activation_budget location) in
  Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
    let* ()=activation_budget t in
    let* ()=match t.activation_budget with
      |None->Result.map_error(fun error->Ordinary error)(preflight c)
      |Some(now,deadline)->
        let milliseconds=remaining_milliseconds ~now ~deadline in
        if milliseconds<1 then Error(Ordinary Refused) else
        let* ()=activation_storage(Connection.exec c
          ("PRAGMA busy_timeout="^string_of_int milliseconds)) in
        (match Connection.immediate ~before_commit:(fun()->activation_budget t) c (fun()->
          let* ()=activation_budget t in
          let* _=Result.map_error(fun error->Ordinary error)(clock c) in activation_budget t) with
        |Ok result->result|Error _->Error(Ordinary Indeterminate)) in
    match Connection.immediate ~before_commit:(fun()->activation_budget t) c (fun () ->
      let* () = activation_budget t in
      let* () = check_custody c t principal.runner in
      let* observed = activation_clock c in
      let now = observed / 1_000_000 in
      let* verified = Result.map_error (fun _ -> Ordinary Refused)
        (Token.verify ~keys:t.keys ~audience:t.audience ~now principal.token) in
      if verified <> principal.claims || verified.iss <> t.issuer then Error (Ordinary Refused)
      else
      let* () = Result.map_error (fun error -> Ordinary error)
        (live c principal.registration principal.runner verified now) in
      operation c observed)
    with Ok result -> (match activation_budget t with Ok()->result|Error _->Error(Ordinary Indeterminate))
      | Error _ -> Error (Ordinary Indeterminate))

let floor_key (t : verification_context) principal =
  [Text t.issuer; Text t.audience; Text principal.runner]
let initial_digest = String.make 32 '\000'
let read_floor c key =
  let* rows = activation_storage (Connection.select c
    "SELECT floor, digest FROM runner_activation_floors WHERE issuer = ?1 AND audience = ?2 AND runner_id = ?3"
    key) in
  match rows with
  | [] -> Ok (0L, initial_digest)
  | [[Some floor; Some digest]] ->
    (match Int64.of_string_opt floor with
    | Some floor when floor > 0L && String.length digest = 32 -> Ok (floor, digest)
    | _ -> Error Sealed)

  | _ -> Error Sealed

let read_activation_floor c t principal=read_floor c (floor_key t principal)

let activation_audit c attempt_id event observed = activation_changed (Connection.run c
  "INSERT INTO runner_activation_audit (attempt_id, event, observed_at) VALUES (?1, ?2, ?3)"
  [Blob attempt_id; Text event; Int observed])

let normal_predecessor_key ~local c key predecessor predecessor_digest =
  if predecessor = 0L then
    let* rows=activation_storage(Connection.select c
      ((if local then "SELECT state FROM runner_activation_attempts WHERE issuer=?1 AND audience=?2 AND runner_id=?3 UNION ALL " else "") ^
       "SELECT state FROM runner_online_activation_attempts WHERE issuer=?1 AND audience=?2 AND runner_id=?3 LIMIT 2") key) in
    if rows=[] then Ok() else Error Sealed
  else
  let* rows = activation_storage (Connection.select c
    ((if local then "SELECT state FROM runner_activation_attempts WHERE issuer = ?1 AND audience = ?2 AND runner_id = ?3 AND epoch = ?4 AND digest = ?5 UNION ALL " else "") ^
     "SELECT state FROM runner_online_activation_attempts WHERE issuer = ?1 AND audience = ?2 AND runner_id = ?3 AND epoch = ?4 AND digest = ?5")
    (key @ [Text (Int64.to_string predecessor); Blob predecessor_digest])) in
  match rows with
  | [[Some "active"]] | [[Some "terminal"]] -> Ok ()
  (* PREPARED remains unresolved even when its checkpoint CAS advanced. Only
     the separate actual operator recovery path can burn/adopt past it. *)
  | _ -> Error Sealed

let normal_predecessor c t principal predecessor predecessor_digest=
  normal_predecessor_key ~local:true c (floor_key t principal) predecessor predecessor_digest

let retire_active ?(local=true) c key observed =
  let retire table audit =
    let* audited = activation_storage (Connection.run c
      ("INSERT INTO " ^ audit ^ " (attempt_id, event, observed_at) SELECT attempt_id, 'terminal', ?4 FROM " ^ table ^ " WHERE issuer = ?1 AND audience = ?2 AND runner_id = ?3 AND state = 'active'")
      (key @ [Int observed])) in
    let* retired = activation_storage (Connection.run c
      ("UPDATE " ^ table ^ " SET state = 'terminal', terminal_at = ?4 WHERE issuer = ?1 AND audience = ?2 AND runner_id = ?3 AND state <> 'terminal'")
      (key @ [Int observed])) in
    if retired = audited then Ok audited else Error Sealed in
  let* local = if local then retire "runner_activation_attempts" "runner_activation_audit" else Ok 0 in
  let* online = retire "runner_online_activation_attempts" "runner_online_activation_audit" in
  if local + online <= 1 then Ok () else Error Sealed

let commitment ~issuer ~audience ~registration ~runner ~subject ~scopes
    ~jti_hash ~sid_hash ~resource ~incarnation ~epoch ~attempt_id ~predecessor_digest =
  let public_bytes value = Base64.encode_string ~pad:false
    ~alphabet:Base64.uri_safe_alphabet value in
  let material = "seuil-runner-activation-v1\000" ^
    Yojson.Safe.to_string (`List (List.map (fun value -> `String value)
    [issuer; audience; registration; runner; subject; scopes;
     public_bytes jti_hash; public_bytes sid_hash; resource; incarnation;
     Int64.to_string epoch; public_bytes attempt_id; public_bytes predecessor_digest])) in
  if String.length material > 4096 then Error (Ordinary Refused)
  else Ok (Seuil.hash_token material)

let prepare_activation_context (t : verification_context) principal ~resource ~incarnation
    ~checkpoint_floor ~checkpoint_digest =
  if not (printable 128 resource && printable 128 incarnation)
     || checkpoint_floor < 0L || String.length checkpoint_digest <> 32
  then Error (Ordinary Refused) else
  activation_transaction t principal (fun c observed ->
    let* predecessor, predecessor_digest = read_activation_floor c t principal in
    (* Checkpoint digests are public commitments, not secret material. *)
    if predecessor <> checkpoint_floor || predecessor_digest <> checkpoint_digest
       || predecessor = Int64.max_int then Error Sealed else
    let* () = normal_predecessor c t principal predecessor predecessor_digest in
    let epoch = Int64.succ predecessor in
    let* attempt_id = Result.map_error (fun error -> Ordinary error) (fresh ()) in
    let* expected_digest = commitment ~issuer:t.issuer ~audience:t.audience
      ~registration:principal.registration ~runner:principal.runner
      ~subject:principal.claims.sub ~scopes:(String.concat " " principal.claims.scope)
      ~jti_hash:(hash principal.claims.jti) ~sid_hash:(hash principal.claims.sid)
      ~resource ~incarnation ~epoch ~attempt_id ~predecessor_digest in
    let digest = Adapters.digest_bytes expected_digest in
    let* () = retire_active c (floor_key t principal) observed in
    let* () = activation_changed (Connection.run c
      "INSERT INTO runner_activation_attempts (attempt_id, registration_id, issuer, audience, runner_id, jti_hash, sid_hash, resource, incarnation, epoch, predecessor, predecessor_digest, digest, state, prepared_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'prepared', ?14)"
      [Blob attempt_id; Text principal.registration; Text t.issuer; Text t.audience;
       Text principal.runner; Blob (hash principal.claims.jti); Blob (hash principal.claims.sid);
       Text resource; Text incarnation; Text (Int64.to_string epoch);
       Text (Int64.to_string predecessor); Blob predecessor_digest; Blob digest; Int observed]) in
    let* () = activation_changed (Connection.run c
      "INSERT INTO runner_activation_floors (issuer, audience, runner_id, floor, digest, observed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT (issuer, audience, runner_id) DO UPDATE SET floor = excluded.floor, digest = excluded.digest, observed_at = excluded.observed_at WHERE runner_activation_floors.floor = ?7 AND runner_activation_floors.digest = ?8"
      (floor_key t principal @ [Text (Int64.to_string epoch); Blob digest; Int observed;
       Text (Int64.to_string predecessor); Blob predecessor_digest])) in
    let* () = activation_audit c attempt_id "prepared" observed in
    Ok {owner_context = t.identity; principal; attempt_id; resource; incarnation;
        epoch; expected_digest})

let matching_attempt c (t : verification_context) attempt state =
  let principal = attempt.principal in
  let* rows = activation_storage (Connection.select c
    "SELECT a.digest FROM runner_activation_attempts a JOIN runner_activation_floors f ON f.issuer = a.issuer AND f.audience = a.audience AND f.runner_id = a.runner_id AND f.floor = a.epoch AND f.digest = a.digest WHERE a.attempt_id = ?1 AND a.registration_id = ?2 AND a.issuer = ?3 AND a.audience = ?4 AND a.runner_id = ?5 AND a.jti_hash = ?6 AND a.sid_hash = ?7 AND a.resource = ?8 AND a.incarnation = ?9 AND a.epoch = ?10 AND a.state = ?11"
    [Blob attempt.attempt_id; Text principal.registration; Text t.issuer; Text t.audience;
     Text principal.runner; Blob (hash principal.claims.jti); Blob (hash principal.claims.sid);
     Text attempt.resource; Text attempt.incarnation; Text (Int64.to_string attempt.epoch); Text state]) in
  match rows with
  | [[Some digest]] when Seuil.token_digest_matches_stored_bytes
      attempt.expected_digest ~stored_hash:digest -> Ok ()
  | _ -> Error Sealed

let activation_owned (t : verification_context) attempt =
  own t && attempt.owner_context == t.identity
let activate_prepared_context t attempt ~checkpoint_floor ~checkpoint_digest =
  if not (activation_owned t attempt) then Error (Ordinary Refused)
  else if checkpoint_floor <> attempt.epoch ||
          not (Seuil.token_digest_matches_stored_bytes attempt.expected_digest
            ~stored_hash:checkpoint_digest) then Error Sealed else
  activation_transaction t attempt.principal (fun c observed ->
    let* () = matching_attempt c t attempt "prepared" in
    let* () = activation_changed (Connection.run c
      "UPDATE runner_activation_attempts SET state = 'active', activated_at = ?2 WHERE attempt_id = ?1 AND state = 'prepared'"
      [Blob attempt.attempt_id; Int observed]) in
    activation_audit c attempt.attempt_id "active" observed)

let check_activation_context t attempt =
  if not (activation_owned t attempt) then Error (Ordinary Refused) else
  activation_transaction t attempt.principal (fun c _observed ->
    let* () = matching_attempt c t attempt "active" in Ok attempt.principal)

let close_activation_context t attempt =
  if not (activation_owned t attempt) then Error (Ordinary Refused) else
  activation_transaction t attempt.principal (fun c observed ->
    let principal = attempt.principal in
    let* rows = activation_storage (Connection.select c
      "SELECT state, digest FROM runner_activation_attempts WHERE attempt_id = ?1 AND registration_id = ?2 AND issuer = ?3 AND audience = ?4 AND runner_id = ?5 AND jti_hash = ?6 AND sid_hash = ?7 AND resource = ?8 AND incarnation = ?9 AND epoch = ?10"
      [Blob attempt.attempt_id; Text principal.registration; Text t.issuer; Text t.audience;
       Text principal.runner; Blob (hash principal.claims.jti); Blob (hash principal.claims.sid);
       Text attempt.resource; Text attempt.incarnation; Text (Int64.to_string attempt.epoch)]) in
    match rows with
    | [[Some state; Some digest]] when Seuil.token_digest_matches_stored_bytes
        attempt.expected_digest ~stored_hash:digest ->
      (match state with
      | "terminal" -> Ok ()
      | "active" ->
        let* () = activation_changed (Connection.run c
          "UPDATE runner_activation_attempts SET state = 'terminal', terminal_at = ?2 WHERE attempt_id = ?1 AND state = 'active'"
          [Blob attempt.attempt_id; Int observed]) in
        activation_audit c attempt.attempt_id "terminal" observed
      | _ -> Error Sealed)
    | _ -> Error Sealed)

(* Runner-only layout recognition is exact, never inferred from a failed query. *)
let compact_sql sql =
  let quoted=ref false and output=Buffer.create(String.length sql) in
  String.iter(fun ch -> if ch='\'' then (quoted:=not !quoted;Buffer.add_char output ch)
    else if !quoted || not(List.mem ch [' ';'\t';'\r';'\n']) then Buffer.add_char output ch) sql;
  Buffer.contents output
let expected_table sql =
  match String.split_on_char ' ' sql with
  | "CREATE"::"TABLE"::name::_ -> Ok (name,compact_sql sql)
  | _ -> Error Refused
let expected_tables statements =
  let rec collect acc = function
    | [] -> Ok (List.sort compare acc)
    | statement::rest -> let* table=expected_table statement in collect (table::acc) rest
  in collect [] statements
let runner_layout c =
  let* rows=storage (Connection.select c
    "SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name LIMIT 128" []) in
  let* expected=expected_tables Runner_activation_schema.runner_statements in
  let actual=List.map (function [Some name;Some sql] -> name,compact_sql sql | _ -> "","") rows in
  if actual<>expected then Error Refused else
  let* marker=storage (Connection.select c "SELECT id,version FROM runner_activation_schema" []) in
  if marker=[[Some "1";Some "1"]] then Ok false else Error Refused
let online_layout c =
  match Schema.check_layout c with
  | Ok () ->
    let* rows=storage (Connection.select c
      "SELECT name,sql FROM sqlite_master WHERE name IN ('runner_activation_floors','runner_online_activation_attempts','runner_online_activation_audit','runner_activation_owners') ORDER BY name" []) in
    let* expected=expected_tables
      (Runner_activation_schema.floor_statement::Runner_activation_schema.online_statements) in
    let actual=List.map (function [Some name;Some sql] -> name,compact_sql sql | _ -> "","") rows in
    let* legacy=storage (Connection.select c
      "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('runner_activation_attempts','runner_activation_audit') ORDER BY name" []) in
    if actual=expected && legacy=[[Some "runner_activation_attempts"];[Some "runner_activation_audit"]]
    then Ok true else Error Refused
  | Error _ -> runner_layout c
let with_online_connection ~database ~now ~deadline operation =
  let* _=Result.map_error (fun _ -> Refused) (Local_db.validate_existing ~path:database) in
  let* inspected=storage (Connection.inspect ~busy_timeout_ms:2000 ~deadline:(now,deadline) database online_layout) in
  let* local=inspected in
  let* _=Result.map_error (fun _ -> Refused) (Local_db.validate_existing ~path:database) in
  let* c=storage (Connection.open_ ~busy_timeout_ms:2000 ~deadline:(now,deadline) database) in
  Fun.protect ~finally:(fun () -> ignore(Connection.close c)) (fun () ->
    let* current=online_layout c in
    if current<>local then Error Refused else operation c local)

type migration_error = Migration_deadline | Migration_error of error
let migrate_online_database ~database ~now ~deadline =
  let readonly_deadline=ref false in
  let implementation () =
  let expired ()=Mtime.compare(now())deadline>=0 in
  if expired() then Error Refused else
  let* _=Result.map_error(fun _ -> Refused)(Local_db.validate_existing ~path:database) in
  let inspect c =
    let* rows=match Connection.select c "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' LIMIT 128" [] with
      |Error Connection.Deadline->readonly_deadline:=true;Error Unavailable
      |result->storage result in
    if rows=[] then Ok true else Result.map(fun _ -> false)(runner_layout c) in
  let* inspected=match Connection.inspect ~busy_timeout_ms:2000 ~deadline:(now,deadline) database inspect with
    |Error Connection.Deadline->readonly_deadline:=true;Error Unavailable
    |Error _ when expired()->readonly_deadline:=true;Error Unavailable
    |Ok(Error Unavailable) when expired()->readonly_deadline:=true;Error Unavailable
    |result->storage result in
  let* empty=inspected in
  if not empty then if expired() then Error Refused else Ok () else
  let* _=Result.map_error(fun _ -> Refused)(Local_db.validate_existing ~path:database) in
  let* c=storage(Connection.open_ ~busy_timeout_ms:2000 ~deadline:(now,deadline) database) in
  Fun.protect ~finally:(fun () -> ignore(Connection.close c)) (fun () ->
    let gate()=if expired() then Error Refused else Ok () in
    let milliseconds=remaining_milliseconds ~now ~deadline in
    if milliseconds<1 then Error Refused else
    let* ()=storage(Connection.exec c ("PRAGMA busy_timeout="^string_of_int(min 2000 milliseconds))) in
    let result=match Connection.immediate ~before_commit:gate c (fun () ->
      let* ()=gate() in let* still_empty=inspect c in
      if not still_empty then Error Refused else
      let* ()=List.fold_left(fun previous sql -> let* ()=previous in storage(Connection.exec c sql))
        (Ok ()) Runner_activation_schema.runner_statements in
      storage(Connection.exec c "INSERT INTO runner_activation_schema(id,version) VALUES(1,1)")) with
      | Ok result -> result | Error _ -> Error Indeterminate in
    if expired() then Error Indeterminate else result) in
  if Mtime.compare(now())deadline>=0 then Error Migration_deadline else
  Result.map_error(fun error->if !readonly_deadline then Migration_deadline else Migration_error error)(implementation())

type online_context = {verification:verification_context; local:bool;
  now:unit -> Mtime.t; runner:string}
type online_identity = {registration_id:string;client_id:string;subject:string;
  scopes:string list;jti_hash:string;sid_hash:string}
type online_attempt = {online_owner:unit ref;online_id:online_identity;
  online_attempt_id:string;online_resource:string;online_incarnation:string;
  online_epoch:int64;online_digest:Seuil.token_digest}
let configure_online ~database ~issuer ~audience ~runner_id ~now ~deadline =
  if not(printable 255 issuer && printable 255 audience && printable 128 runner_id)
    || Mtime.compare(now())deadline>=0 then Error Refused else
  with_online_connection ~database ~now ~deadline (fun c local ->
    let verification={database;issuer;audience;keys=[];domain=Domain.self();identity=ref();custody=None;activation_budget=None} in
    let gate()=if Mtime.compare(now())deadline>=0 then Error Refused else Ok() in
    let milliseconds=remaining_milliseconds ~now ~deadline in
    if milliseconds<1 then Error Refused else
    let* ()=storage(Connection.exec c("PRAGMA busy_timeout="^string_of_int(min 2000 milliseconds))) in
    let result=match Connection.immediate ~before_commit:gate c(fun () ->
      let* ()=gate() in
      let key=[Text issuer;Text audience;Text runner_id] in
      let* rows=storage(Connection.select c "SELECT custody_generation FROM runner_activation_owners WHERE issuer=?1 AND audience=?2 AND runner_id=?3" key) in
      let* generation=match rows with []->Ok 1L
        | [[Some value]]->(match Int64.of_string_opt value with Some old when old>0L && old<Int64.max_int ->Ok(Int64.succ old)|_->Error Refused)
        | _->Error Refused in
      let* ()=changed(Connection.run c
        "INSERT INTO runner_activation_owners(issuer,audience,runner_id,custody_generation) VALUES(?1,?2,?3,?4) ON CONFLICT(issuer,audience,runner_id) DO UPDATE SET custody_generation=excluded.custody_generation"
        (key@[Text(Int64.to_string generation)])) in Ok generation) with
      | Ok result->result|Error _->Error Indeterminate in
    let* generation=if Mtime.compare(now())deadline>=0 then Error Indeterminate else result in
    verification.custody<-Some(runner_id,generation);
    Ok{verification;local;now;runner=runner_id})

let online_transaction t ~deadline operation =
  let expired()=Mtime.compare(t.now())deadline>=0 in
  if not(own t.verification) || expired() then Error(Ordinary Refused) else
  let result=with_online_connection ~database:t.verification.database ~now:t.now ~deadline(fun c local ->
    if local<>t.local then Error Refused else
    let milliseconds=remaining_milliseconds ~now:t.now ~deadline in
    if milliseconds<1 then Error Refused else
    let* ()=storage(Connection.exec c("PRAGMA busy_timeout="^string_of_int(min 2000 milliseconds))) in
    let gate()=if expired() then Error(Ordinary Refused) else check_custody c t.verification t.runner in
    let result=match Connection.immediate ~before_commit:gate c(fun () ->
      let* ()=gate() in
      let observed=int_of_float(floor(Unix.gettimeofday()*.1_000_000.)) in
      if observed<0 then Error(Ordinary Refused) else operation c observed) with
      | Ok result->result|Error _->Error(Ordinary Indeterminate) in
    Ok result) in
  if expired() then Error(Ordinary Indeterminate) else
  match result with Ok result->result|Error error->Error(Ordinary error)

let online_epoch attempt=attempt.online_epoch
let online_digest attempt=Adapters.digest_bytes attempt.online_digest

let prepare_online t ~deadline identity ~resource ~incarnation ~checkpoint_floor ~checkpoint_digest =
  if not(printable 128 identity.registration_id && printable 128 identity.client_id
    && printable 128 identity.subject && valid_scopes identity.scopes
    && String.length identity.jti_hash=32 && String.length identity.sid_hash=32
    && printable 128 resource && printable 128 incarnation)
    || checkpoint_floor<0L || String.length checkpoint_digest<>32 then Error(Ordinary Refused) else
  online_transaction t ~deadline(fun c observed ->
    let verification=t.verification in
    let key=[Text verification.issuer;Text verification.audience;Text t.runner] in
    let* predecessor,predecessor_digest=read_floor c key in
    if predecessor<>checkpoint_floor || predecessor_digest<>checkpoint_digest || predecessor=Int64.max_int
    then Error Sealed else
    let* ()=normal_predecessor_key ~local:t.local c key predecessor predecessor_digest in
    let* online_attempt_id=Result.map_error(fun error->Ordinary error)(fresh()) in
    let online_epoch=Int64.succ predecessor in
    let* online_digest=commitment ~issuer:verification.issuer ~audience:verification.audience
      ~registration:identity.registration_id ~runner:t.runner ~subject:identity.subject
      ~scopes:(String.concat " " identity.scopes) ~jti_hash:identity.jti_hash ~sid_hash:identity.sid_hash
      ~resource ~incarnation ~epoch:online_epoch ~attempt_id:online_attempt_id ~predecessor_digest in
    let digest=Adapters.digest_bytes online_digest in
    let* ()=retire_active ~local:t.local c key observed in
    let* ()=activation_changed(Connection.run c
      "INSERT INTO runner_online_activation_attempts(attempt_id,registration_id,issuer,audience,runner_id,jti_hash,sid_hash,resource,incarnation,epoch,predecessor,predecessor_digest,digest,state,prepared_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'prepared',?14)"
      [Blob online_attempt_id;Text identity.registration_id;Text verification.issuer;Text verification.audience;
       Text t.runner;Blob identity.jti_hash;Blob identity.sid_hash;Text resource;Text incarnation;
       Text(Int64.to_string online_epoch);Text(Int64.to_string predecessor);Blob predecessor_digest;Blob digest;Int observed]) in
    let* ()=activation_changed(Connection.run c
      "INSERT INTO runner_activation_floors(issuer,audience,runner_id,floor,digest,observed_at) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(issuer,audience,runner_id) DO UPDATE SET floor=excluded.floor,digest=excluded.digest,observed_at=excluded.observed_at WHERE runner_activation_floors.floor=?7 AND runner_activation_floors.digest=?8"
      (key@[Text(Int64.to_string online_epoch);Blob digest;Int observed;Text(Int64.to_string predecessor);Blob predecessor_digest])) in
    let* ()=activation_changed(Connection.run c
      "INSERT INTO runner_online_activation_audit(attempt_id,event,observed_at) VALUES(?1,'prepared',?2)"
      [Blob online_attempt_id;Int observed]) in
    Ok{online_owner=verification.identity;online_id=identity;online_attempt_id;
      online_resource=resource;online_incarnation=incarnation;online_epoch;online_digest})

let matching_online c t attempt state =
  let id=attempt.online_id and verification=t.verification in
  if attempt.online_owner!=verification.identity then Error(Ordinary Refused) else
  let* rows=activation_storage(Connection.select c
    "SELECT a.digest FROM runner_online_activation_attempts a JOIN runner_activation_floors f ON f.issuer=a.issuer AND f.audience=a.audience AND f.runner_id=a.runner_id AND f.floor=a.epoch AND f.digest=a.digest WHERE a.attempt_id=?1 AND a.registration_id=?2 AND a.issuer=?3 AND a.audience=?4 AND a.runner_id=?5 AND a.jti_hash=?6 AND a.sid_hash=?7 AND a.resource=?8 AND a.incarnation=?9 AND a.epoch=?10 AND a.state=?11"
    [Blob attempt.online_attempt_id;Text id.registration_id;Text verification.issuer;Text verification.audience;
     Text t.runner;Blob id.jti_hash;Blob id.sid_hash;Text attempt.online_resource;Text attempt.online_incarnation;
     Text(Int64.to_string attempt.online_epoch);Text state]) in
  match rows with [[Some digest]] when Seuil.token_digest_matches_stored_bytes attempt.online_digest ~stored_hash:digest ->Ok()
    | _->Error Sealed
let activate_online t ~deadline attempt ~checkpoint_floor ~checkpoint_digest =
  if checkpoint_floor<>attempt.online_epoch || not(Seuil.token_digest_matches_stored_bytes attempt.online_digest ~stored_hash:checkpoint_digest)
  then Error Sealed else online_transaction t ~deadline(fun c observed ->
    let* ()=matching_online c t attempt "prepared" in
    let* ()=activation_changed(Connection.run c "UPDATE runner_online_activation_attempts SET state='active',activated_at=?2 WHERE attempt_id=?1 AND state='prepared'"
      [Blob attempt.online_attempt_id;Int observed]) in
    activation_changed(Connection.run c "INSERT INTO runner_online_activation_audit(attempt_id,event,observed_at) VALUES(?1,'active',?2)"
      [Blob attempt.online_attempt_id;Int observed]))
let check_online t ~deadline attempt identity =
  if identity<>attempt.online_id then Error(Ordinary Refused) else
  online_transaction t ~deadline(fun c _ -> matching_online c t attempt "active")

let close_online t ~deadline attempt = online_transaction t ~deadline(fun c observed ->
  let* ()=matching_online c t attempt "active" in
  let* ()=activation_changed(Connection.run c "UPDATE runner_online_activation_attempts SET state='terminal',terminal_at=?2 WHERE attempt_id=?1 AND state='active'"
    [Blob attempt.online_attempt_id;Int observed]) in
  activation_changed(Connection.run c "INSERT INTO runner_online_activation_audit(attempt_id,event,observed_at) VALUES(?1,'terminal',?2)"
    [Blob attempt.online_attempt_id;Int observed]))
