open Connection
module Token = Seuil_id_client.Token_v1
type binding = { registration_id:string; issuer:string; client_id:string;
  delegator:string; runner_id:string; audience:string; scopes:string list }
type credential = { registration_id:string; jti:string; issued_at:int;
  expires_at:int; scopes:string list }
type error = Invalid_input | Refused | Path_refusal of Local_db.error
  | Unavailable | Indeterminate
let ( let* ) = Result.bind
let storage result = Result.map_error (fun _ -> Unavailable) result
let printable bound value = String.length value > 0 && String.length value <= bound
  && String.for_all (fun c -> c >= '\x21' && c <= '\x7e') value
let valid_scopes scopes =
  let rec ordered = function [] | [_] -> true | a::(b::_ as rest) -> a < b && ordered rest in
  scopes <> [] && List.for_all (printable 512) scopes
  && String.length (String.concat " " scopes) <= 512 && ordered scopes
let valid_id = printable 128
let valid_binding (b:binding) = valid_id b.registration_id && printable 255 b.issuer
  && valid_id b.client_id && valid_id b.delegator && valid_id b.runner_id
  && printable 255 b.audience && valid_scopes b.scopes
let valid_time now = now >= 0 && now <= Token.max_time
let valid_credential now (c:credential) = valid_id c.registration_id
  && String.length c.jti = 16 && valid_time now && valid_time c.issued_at
  && valid_time c.expires_at && c.issued_at <= now && now < c.expires_at
  && c.expires_at > c.issued_at
  && c.expires_at - c.issued_at <= Token.max_lifetime_seconds && valid_scopes c.scopes
let hash jti = Adapters.digest_bytes (Seuil.hash_token jti)
let changed result = let* count = storage result in if count = 1 then Ok () else Error Refused
let mutate database operation =
  try
    let* location = Result.map_error (fun e -> Path_refusal e)
      (Local_db.validate_existing ~path:database) in
    let* c = Result.map_error (fun e -> Path_refusal e) (Local_db.open_current location) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
      (* The generic transaction reports outer commit/rollback failure separately.
         Treat it conservatively as indeterminate, never retry automatically. *)
      match Connection.immediate c (fun () -> operation c) with
      | Ok result -> result | Error _ -> Error Indeterminate)
  with _ -> Error Unavailable
let audit c registration_id event jti_hash =
  changed (Connection.run c
    "INSERT INTO runner_audit (registration_id, actor, event, jti_hash) VALUES (?1, 'host-operator', ?2, ?3)"
    [Text registration_id; Text event; jti_hash])
let register_operation c (b:binding) =
    let* () = changed (Connection.run c
      "INSERT INTO runner_registrations (registration_id, issuer, client_id, delegator, runner_id, audience, scopes) \
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
      [Text b.registration_id; Text b.issuer; Text b.client_id; Text b.delegator;
       Text b.runner_id; Text b.audience; Text (String.concat " " b.scopes)]) in
    audit c b.registration_id "registered" Null
let register ~database (b:binding) =
  if not (valid_binding b) then Error Invalid_input
  else mutate database (fun c -> register_operation c b)

let register_before ~now ~deadline ~database (b:binding) =
  let clock () = try now () with _ -> deadline in
  let gate () = if Mtime.compare (clock ()) deadline < 0 then Ok () else Error Refused in
  let outcome () =
    let* () = gate () in
    if not (valid_binding b) then Error Invalid_input else
    let* location = Result.map_error (fun e -> Path_refusal e)
      (Local_db.validate_existing ~path:database) in
    let* () = gate () in
    let* c = Result.map_error (fun e -> Path_refusal e)
      (Local_db.open_current ~deadline:(clock, deadline) location) in
    let committed = ref false in
    let result =
      try
        let result =
          let* () = gate () in
          match Connection.immediate ~before_commit:gate c
            (fun () -> register_operation c b) with
          | Ok (Ok ()) -> committed := true;
              (match gate () with Ok () -> Ok () | Error _ -> Error Indeterminate)
          | Ok (Error e) -> Error e
          | Error _ -> Error Indeterminate
        in
        result
      with _ -> Error Indeterminate
    in
    match Connection.close c with
    | Ok () -> result
    | Error _ -> if !committed || result = Error Indeterminate
        then Error Indeterminate else Error Unavailable
  in
  let result =
    try outcome () with
    | Unix.Unix_error _ | Sys_error _ -> Error Unavailable
    | _ -> Error Indeterminate
  in
  result
let record_credential ~database ~now (token:credential) =
  if not (valid_credential now token) then Error Invalid_input else mutate database (fun c ->
    let* rows = storage (Connection.select c
      "SELECT scopes FROM runner_registrations WHERE registration_id = ?1 AND revoked = 0"
      [Text token.registration_id]) in
    let* baseline = match rows with [[Some value]] -> Ok (String.split_on_char ' ' value)
      | _ -> Error Refused in
    let* () = if valid_scopes baseline && List.for_all (fun s -> List.mem s baseline) token.scopes
      then Ok () else Error Refused in
    let digest = hash token.jti in
    let* () = changed (Connection.run c
      "INSERT INTO runner_credentials (registration_id, jti_hash, issued_at, expires_at, scopes) \
       SELECT registration_id, ?2, ?3, ?4, ?5 FROM runner_registrations \
       WHERE registration_id = ?1 AND revoked = 0"
      [Text token.registration_id; Blob digest; Int token.issued_at; Int token.expires_at;
       Text (String.concat " " token.scopes)]) in
    audit c token.registration_id "credential-recorded" (Blob digest))
let revoke ~database ~registration_id jti =
  if not (valid_id registration_id) || Option.fold ~none:false ~some:(fun s -> String.length s <> 16) jti
  then Error Invalid_input else mutate database (fun c ->
    let table, where, values, event, digest = match jti with
      | None -> "runner_registrations", "registration_id = ?1", [Text registration_id], "registration-revoked", Null
      | Some jti -> let digest = hash jti in
        "runner_credentials", "registration_id = ?1 AND jti_hash = ?2",
        [Text registration_id; Blob digest], "credential-revoked", Blob digest in
    let* rows = storage (Connection.select c ("SELECT revoked FROM " ^ table ^ " WHERE " ^ where) values) in
    match rows with
    | [[Some "1"]] -> Ok ()
    | [[Some "0"]] ->
      let* () = changed (Connection.run c ("UPDATE " ^ table ^ " SET revoked = 1 WHERE " ^ where ^ " AND revoked = 0") values) in
      audit c registration_id event digest
    | _ -> Error Refused)
let revoke_credential ~database ~registration_id ~jti = revoke ~database ~registration_id (Some jti)
let revoke_registration ~database ~registration_id = revoke ~database ~registration_id None
let check c ~registration_id ~runner_id ~(claims:Token.claims) ~now =
  try
    let status_credential = {registration_id; jti=claims.jti; issued_at=claims.iat;
      expires_at=claims.exp; scopes=claims.scope} in
    if not (valid_id runner_id && valid_credential now status_credential)
      || claims.nbf < claims.iat || claims.nbf > now then Error Refused else
    let* rows = storage (Connection.select c
      "SELECT r.issuer, r.client_id, r.delegator, r.runner_id, r.audience, r.scopes, \
       t.issued_at, t.expires_at, t.scopes FROM runner_registrations r \
       JOIN runner_credentials t ON t.registration_id = r.registration_id \
       WHERE r.registration_id = ?1 AND t.jti_hash = ?2 AND r.revoked = 0 AND t.revoked = 0"
      [Text registration_id; Blob (hash claims.jti)]) in
    match rows with
    | [[Some issuer; Some client; Some delegator; Some runner; Some audience;
        Some baseline; Some issued; Some expires; Some scopes]] ->
      let baseline = String.split_on_char ' ' baseline in
      if issuer = claims.iss && client = claims.client_id && delegator = claims.sub
        && runner = runner_id && audience = claims.aud
        && valid_scopes baseline && List.for_all (fun s -> List.mem s baseline) claims.scope
        && scopes = String.concat " " claims.scope
        && issued = string_of_int claims.iat && expires = string_of_int claims.exp
      then Ok () else Error Refused
    | _ -> Error Refused
  with _ -> Error Unavailable
