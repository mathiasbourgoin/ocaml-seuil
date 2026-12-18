module Token = Seuil_id_client.Token_v1
module Registry = Seuil_id_client_registry.Client_registry_v1
module Ed25519 = Mirage_crypto_ec.Ed25519
open Connection
type error = Runner_activation_ledger.error = Invalid_configuration | Refused | Unavailable | Indeterminate
type verification_context = Runner_activation_ledger.verification_context
type issuer_context = {
  verification : verification_context; registry : Registry.t;
  signing_key : Ed25519.priv; kid : string;
}
type verified_principal = Runner_activation_ledger.verified_principal
open Runner_activation_ledger
let subject p = p.claims.sub
let client_id p = p.claims.client_id
let runner_id p = p.runner
let audience p = p.claims.aud
let scopes p = p.claims.scope
let ( let* ) = Result.bind
let storage = Runner_activation_ledger.storage
let hash = Runner_activation_ledger.hash
let printable = Runner_activation_ledger.printable
let valid_scopes = Runner_activation_ledger.valid_scopes
let own = Runner_activation_ledger.own
let with_connection = Runner_activation_ledger.with_connection
let transaction = Runner_activation_ledger.transaction
let clock = Runner_activation_ledger.clock
let preflight = Runner_activation_ledger.preflight
let changed = Runner_activation_ledger.changed
let configure_verifier = Runner_activation_ledger.configure_verifier
let configure_with_deadline ?deadline ~database ~issuer ~audience ~registry ~signing_key ~trusted_keys () =
  let encoding = Ed25519.pub_to_octets (Ed25519.pub_of_priv signing_key) in
  let kid = Token.kid_of_public_key encoding in
  if not (printable 255 issuer && printable 255 audience) ||
     not (List.exists (fun key -> Token.issuer key = issuer
       && Token.kid key = kid && Token.public_key key = encoding) trusted_keys)
  then Error Invalid_configuration else
  let* verification = match deadline with
    | None -> configure_verifier ~database ~issuer ~audience ~trusted_keys
    | Some (now,deadline) -> configure_verifier_before ~now ~deadline
        ~database ~issuer ~audience ~trusted_keys in
  Ok {verification;registry;signing_key;kid}
let configure ~database ~issuer ~audience ~registry ~signing_key ~trusted_keys =
  configure_with_deadline ~database ~issuer ~audience ~registry ~signing_key ~trusted_keys ()
let configure_before ~now ~deadline ~database ~issuer ~audience ~registry ~signing_key ~trusted_keys =
  configure_with_deadline ~deadline:(now,deadline)
    ~database ~issuer ~audience ~registry ~signing_key ~trusted_keys ()
let binding c (t:issuer_context) registration client requested =
  let* rows = storage (Connection.select c
    "SELECT issuer, client_id, delegator, runner_id, audience, scopes FROM runner_registrations WHERE registration_id = ?1 AND revoked = 0"
    [Text registration]) in
  match rows with
  | [[Some issuer; Some id; Some delegator; Some runner; Some aud; Some baseline]] ->
    let baseline = String.split_on_char ' ' baseline in
    if issuer <> t.verification.issuer || id <> Registry.client_id client || aud <> t.verification.audience
       || not (printable 128 delegator && printable 128 runner && valid_scopes baseline)
       || not (List.for_all (fun s -> List.mem s baseline) requested)
    then Error Refused else Ok (delegator, runner)
  | _ -> Error Refused
let generator = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)
let fresh () =
  try Ok (Mirage_crypto_rng.generate ~g:generator 16)
  with Unix.Unix_error _ | Mirage_crypto_rng.Unseeded_generator -> Error Unavailable
let be64 n = String.init 8 (fun i -> Char.chr ((n lsr (8 * (7-i))) land 255))
let element tag value =
  let n = String.length value in
  let length = if n < 128 then String.make 1 (Char.chr n)
    else String.init 2 (function 0 -> Char.chr ((n land 127) lor 128) | _ -> Char.chr (n lsr 7)) in
  String.make 1 (Char.chr tag) ^ length ^ value
let signed (t:issuer_context) (claims:Token.claims) =
  let values = [claims.iss; claims.sub; claims.aud; be64 claims.exp;
    be64 claims.iat; be64 claims.nbf; claims.jti; String.concat " " claims.scope;
    claims.client_id; be64 claims.auth_time; claims.sid] in
  let payload = String.concat "" (List.mapi (fun i value -> element (i+1) value) values) in
  let signature = Ed25519.sign ~key:t.signing_key (Token.domain_prefix ^ t.kid ^ payload) in
  Token.text_prefix ^ Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet
    (t.kid ^ payload ^ signature)
let compatible_browser_profile t ~database ~issuer =
  own t.verification && database = t.verification.database
  && issuer = t.verification.issuer

let browser_issuance_per_minute = 60

let browser_budget c ~session_hash ~observed =
  let since = if observed < 60_000_000 then 0 else observed - 60_000_000 + 1 in
  let* rows = storage (Connection.select c
    "SELECT COUNT(*) FROM runner_issuance_audit WHERE browser_session_hash = ?1 AND observed_at >= ?2"
    [Blob session_hash; Int since]) in
  match rows with
  | [[Some count]] ->
    (match int_of_string_opt count with
    | Some n when n >= 0 && n < browser_issuance_per_minute -> Ok ()
    | Some _ -> Error Refused
    | None -> Error Unavailable)
  | _ -> Error Unavailable

let issue_with_deadline ?deadline ?browser ?expected t ~client ~registration_id ~scopes ~lifetime_seconds =
  let expired () = match deadline with
    | None -> false
    | Some (now,limit) -> Mtime.compare (now ()) limit >= 0 in
  let gate () = if expired () then Error Refused else Ok () in
  let* () = gate () in
  if not (own t.verification && Registry.authenticated_by t.registry client
      && printable 128 registration_id && valid_scopes scopes)
     || lifetime_seconds < 1 || lifetime_seconds > Token.max_lifetime_seconds
  then Error Refused else
  let* baseline = match Registry.grant client ~audience:t.verification.audience with
    | Some baseline when List.for_all (fun s -> List.mem s baseline) scopes -> Ok baseline
    | _ -> Error Refused in
  let _ = baseline in
  let outcome = with_connection ?deadline t.verification (fun c ->
    let* () = gate () in
    let* () = match browser with
      | None -> preflight c
      | Some _ -> Runner_activation_ledger.read_preflight c in
    let* () = gate () in
    let transact operation = match deadline with
      | None -> transaction c operation
      | Some _ -> (match Connection.immediate ~before_commit:gate c operation with
        | Ok result -> result | Error _ -> Error Indeterminate) in
    transact (fun () ->
      let* () = gate () in
      let* observed = clock c in
      let now = observed / 1_000_000 in
      if now > Token.max_time - lifetime_seconds then Error Refused else
      let* delegator, _runner = binding c t registration_id client scopes in
      let* () = match expected with
        | None -> Ok ()
        | Some (subject, runner) ->
          if subject <> delegator then Error Refused
          else if runner <> _runner then Error Refused else Ok () in
      let* () = match browser with
        | None -> Ok ()
        | Some (runner, owner, origin, session, csrf, headers) ->
          if runner <> _runner || owner <> delegator then Error Refused else
          let* sealed = storage (Connection.select c
            "SELECT subject,rp_id,origin,closed_at FROM owner_bootstrap_state WHERE id = 1" []) in
          let* () = match sealed with
            | [[Some subject;Some rp;Some configured_origin;Some _]]
              when subject=owner && configured_origin=origin
                && "https://" ^ rp = origin -> Ok ()
            | _ -> Error Refused in
          let* () = Result.map_error (fun _ -> Refused)
            (Browser_request.check ~issuer:origin ~headers ~csrf_token:(Some csrf)
              ~lookup:(Browser_session.lookup c ~now)) in
          (match Session.authenticate c ~session ~now ~idle_timeout:43_200 with
          | Ok (Session.Authenticated subject) when subject = owner ->
            browser_budget c ~session_hash:(hash session) ~observed
          | Ok _ -> Error Refused
          | Error _ -> Error Unavailable) in
      let* () = gate () in
      let* jti = fresh () in let* sid = fresh () in
      let* () = gate () in
      let claims : Token.claims = {iss=t.verification.issuer; sub=delegator; aud=t.verification.audience;
        iat=now; nbf=now; exp=now+lifetime_seconds; jti; scope=scopes;
        client_id=Registry.client_id client; auth_time=now; sid} in
      let token = signed t claims in
      let* () = gate () in
      let* verified = Result.map_error (fun _ -> Refused)
        (Token.verify ~keys:t.verification.keys ~audience:t.verification.audience ~now token) in
      if verified <> claims then Error Refused else
      let* () = gate () in
      let jti_hash = hash jti in
      let* () = changed (Connection.run c
        "INSERT INTO runner_credentials (registration_id, jti_hash, issued_at, expires_at, scopes) VALUES (?1, ?2, ?3, ?4, ?5)"
        [Text registration_id; Blob jti_hash; Int now; Int claims.exp; Text (String.concat " " scopes)]) in
      let* () = changed (Connection.run c
        "INSERT INTO runner_authorization_sessions (sid_hash, registration_id, jti_hash, authorized_at) VALUES (?1, ?2, ?3, ?4)"
        [Blob (hash sid); Text registration_id; Blob jti_hash; Int now]) in
      let browser_session_hash = match browser with
        | None -> Null
        | Some (_, _, _, session, _, _) -> Blob (hash session) in
      let* () = changed (Connection.run c
        "INSERT INTO runner_issuance_audit (registration_id, jti_hash, event, observed_at, browser_session_hash) VALUES (?1, ?2, 'credential-issued', ?3, ?4)"
        [Text registration_id; Blob jti_hash; Int observed; browser_session_hash]) in
      Ok token)) in
  match outcome with
  | Ok _ when expired () -> Error Indeterminate
  | result -> result
let issue t ~client ~registration_id ~scopes ~lifetime_seconds =
  issue_with_deadline t ~client ~registration_id ~scopes ~lifetime_seconds
let issue_before ~now ~deadline t ~client ~registration_id ~scopes ~lifetime_seconds =
  issue_with_deadline ~deadline:(now,deadline) t ~client ~registration_id ~scopes ~lifetime_seconds
let issue_expected_before ~now ~deadline t ~client ~registration_id ~expected_subject
    ~expected_runner_id ~scopes ~lifetime_seconds =
  if not (printable 128 expected_subject && printable 128 expected_runner_id)
  then Error Refused else
  issue_with_deadline ~deadline:(now,deadline) ~expected:(expected_subject,expected_runner_id)
    t ~client ~registration_id ~scopes ~lifetime_seconds
let issue_session_before ~now ~deadline t ~client ~registration_id ~runner_id
    ~owner_subject ~browser_origin ~session ~csrf ~headers ~scopes ~lifetime_seconds =
  let paired = Browser_request.session_context_cookies headers in
  let origins = List.filter_map (fun (name,value) ->
    if String.lowercase_ascii name = "origin" then Some value else None) headers in
  if not (printable 128 runner_id && printable 128 owner_subject)
     || browser_origin <> t.verification.issuer
     || origins <> [browser_origin]
     || paired <> Some (session,csrf)
     || not (scopes = ["runner:create"] || scopes = ["pty:read";"pty:write"]
             || scopes = ["runner:publish"])
  then Error Refused else
  issue_with_deadline ~deadline:(now,deadline)
    ~browser:(runner_id,owner_subject,browser_origin,session,csrf,headers)
    t ~client ~registration_id ~scopes ~lifetime_seconds
let live = Runner_activation_ledger.live
let verify_live_context = Runner_activation_ledger.verify_live_context
let recheck_context t principal =
  if not (own t) || principal.domain <> Domain.self () || principal.context != t.identity
  then Error Refused else
  let* _ = verify_live_context t ~registration_id:principal.registration ~runner_id:principal.runner
    ~token:principal.token in Ok ()

type activation_attempt = Runner_activation_ledger.activation_attempt
type activation_error = Runner_activation_ledger.activation_error = Ordinary of error | Sealed
let activation_epoch = Runner_activation_ledger.activation_epoch
let activation_digest = Runner_activation_ledger.activation_digest
let prepare_activation_context = Runner_activation_ledger.prepare_activation_context
let activate_prepared_context = Runner_activation_ledger.activate_prepared_context
let check_activation_context = Runner_activation_ledger.check_activation_context
let close_activation_context = Runner_activation_ledger.close_activation_context

let verify_live t = verify_live_context t.verification
let recheck t = recheck_context t.verification
let prepare_activation t = prepare_activation_context t.verification
let activate_prepared t = activate_prepared_context t.verification
let check_activation t = check_activation_context t.verification
let close_activation t = close_activation_context t.verification

module Verifier = struct
  type t = verification_context
  let configure = configure_verifier
  let verify_live = verify_live_context
  let recheck = recheck_context
  let prepare_activation = prepare_activation_context
  let activate_prepared = activate_prepared_context
  let check_activation = check_activation_context
  let close_activation = close_activation_context
end
