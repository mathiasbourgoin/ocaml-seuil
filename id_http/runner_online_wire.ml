type operation = Activate | Check
type request = { operation : operation; correlation : string; registration : string;
  runner : string; binding_digest : string; token : string; budget_ms : int }
type observation = { operation : operation; correlation : string; request_digest : string;
  binding_digest : string; issuer : string; audience : string; registration : string;
  runner : string; client_id : string; subject : string; scopes : string;
  token_identity : string }
type response = Observed of observation | Refused of string | Unavailable of string

let b64 value = Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet value
let canonical_b64 bytes value =
  match Base64.decode ~pad:false ~alphabet:Base64.uri_safe_alphabet value with
  | Ok raw -> String.length raw = bytes && String.equal (b64 raw) value
  | Error _ -> false
let digest value = b64 Digestif.SHA256.(to_raw_string (digest_string value))
let token_identity ~jti_hash ~sid_hash =
  if String.length jti_hash = 32 && String.length sid_hash = 32
  then Ok (b64 (jti_hash ^ sid_hash)) else Error ()
let binding_digest ~issuer ~audience ~runner ~registration ~resource ~incarnation ~token =
  let values = [issuer; audience; runner; registration; resource; incarnation; digest token] in
  digest ("seuil-runner-observe-binding-v1\000" ^
    Yojson.Safe.to_string (`List (List.map (fun s -> `String s) values)))
let text max s = String.length s > 0 && String.length s <= max &&
  Seuil_id_client.Tlv.printable s
let claim name value =
  List.exists (fun (field : Seuil_id_client.Tlv.field) ->
    field.name = name && String.length value >= field.min_length &&
    String.length value <= field.max_length && field.valid value)
    Seuil_id_client.Token_v1.claim_table
let operation_string = function Activate -> "activate" | Check -> "check"
let operation = function "activate" -> Some Activate | "check" -> Some Check | _ -> None
let fields names body =
  if String.length body > 4096 then None else
  try match Yojson.Safe.from_string body with
  | `Assoc pairs when List.length pairs = List.length names &&
      List.for_all (fun name -> List.length (List.filter (fun (k,_) -> k = name) pairs) = 1) names ->
      let rec collect = function
      | [] -> Some []
      | name :: rest ->
          (match List.assoc_opt name pairs, collect rest with
           | Some (`String value), Some tail -> Some (value :: tail)
           | _ -> None)
      in collect names
  | _ -> None
  with Yojson.Json_error _ -> None
let json pairs = Yojson.Safe.to_string (`Assoc (List.map (fun (k,v) -> k, `String v) pairs))
let budget s = match int_of_string_opt s with
  | Some n when n >= 1 && n <= 2000 && string_of_int n = s -> Some n
  | _ -> None
let request_names = ["version"; "operation"; "correlation"; "registration"; "runner";
  "bindingDigest"; "token"; "budgetMs"]
let decode_request body =
  match fields request_names body with
  | Some ["1"; op; correlation; registration; runner; binding_digest; token; ms] ->
      (match operation op, budget ms with
       | Some operation, Some budget_ms when canonical_b64 32 correlation &&
           canonical_b64 32 binding_digest && text 128 registration && text 128 runner &&
           text Seuil_id_client.Token_v1.max_token_chars token ->
           Ok {operation; correlation; registration; runner; binding_digest; token; budget_ms}
       | _ -> Error ())
  | _ -> Error ()
let encode_request (r : request) =
  let body = json ["version","1"; "operation",operation_string r.operation;
    "correlation",r.correlation; "registration",r.registration; "runner",r.runner;
    "bindingDigest",r.binding_digest; "token",r.token; "budgetMs",string_of_int r.budget_ms] in
  match decode_request body with Ok _ -> Ok body | Error () -> Error ()
let observation_names = ["version"; "operation"; "correlation"; "requestDigest";
  "bindingDigest"; "issuer"; "audience"; "registration"; "runner"; "clientId";
  "subject"; "scopes"; "tokenIdentity"]
let decode_response body =
  match fields observation_names body with
  | Some ["1"; op; correlation; request_digest; binding_digest; issuer; audience;
      registration; runner; client_id; subject; scopes; token_identity] ->
      (match operation op with
       | Some operation when canonical_b64 32 correlation && canonical_b64 32 request_digest &&
           canonical_b64 32 binding_digest && canonical_b64 64 token_identity &&
           claim "iss" issuer && claim "aud" audience && claim "client_id" client_id &&
           claim "sub" subject && claim "scope" scopes && text 128 registration && text 128 runner ->
           Ok (Observed {operation; correlation; request_digest; binding_digest; issuer;
             audience; registration; runner; client_id; subject; scopes; token_identity})
       | _ -> Error ())
  | _ ->
      (match fields ["version"; "correlation"; "result"] body with
       | Some ["1"; c; "refused"] when canonical_b64 32 c -> Ok (Refused c)
       | Some ["1"; c; "unavailable"] when canonical_b64 32 c -> Ok (Unavailable c)
       | _ -> Error ())
let encode_response response =
  let body = match response with
  | Refused c -> json ["version","1"; "correlation",c; "result","refused"]
  | Unavailable c -> json ["version","1"; "correlation",c; "result","unavailable"]
  | Observed o -> json ["version","1"; "operation",operation_string o.operation;
      "correlation",o.correlation; "requestDigest",o.request_digest; "bindingDigest",o.binding_digest;
      "issuer",o.issuer; "audience",o.audience; "registration",o.registration; "runner",o.runner;
      "clientId",o.client_id; "subject",o.subject; "scopes",o.scopes; "tokenIdentity",o.token_identity]
  in match decode_response body with Ok _ -> Ok body | Error () -> Error ()
let check_response ~(request : request) ~request_body ~issuer ~audience ?expected_token_identity response =
  match decode_request request_body with
  | Error () -> Error ()
  | Ok decoded when decoded <> request -> Error ()
  | Ok _ ->
      let valid = match response with
      | Refused c | Unavailable c -> c = request.correlation
      | Observed o -> o.operation = request.operation && o.correlation = request.correlation &&
          o.request_digest = digest request_body && o.binding_digest = request.binding_digest &&
          o.issuer = issuer && o.audience = audience && o.registration = request.registration &&
          o.runner = request.runner &&
          (match expected_token_identity with None -> true | Some identity -> o.token_identity = identity)
      in if valid then (match encode_response response with Ok _ -> Ok response | Error () -> Error ())
      else Error ()
let server_deadline ~ingress ~budget_ms =
  if budget_ms < 1 || budget_ms > 2000 then Error () else
  match Mtime.add_span ingress (Mtime.Span.of_uint64_ns (Int64.mul (Int64.of_int budget_ms) 1_000_000L)) with
  | Some deadline -> Ok deadline | None -> Error ()
let remaining_budget_ms ~now ~deadline =
  if Mtime.compare now deadline >= 0 then None else
  let ns = Mtime.Span.to_uint64_ns (Mtime.span now deadline) in
  let bounded = if Int64.unsigned_compare ns 2_000_000_000L >= 0 then 2000
    else Int64.to_int (Int64.div ns 1_000_000L) in
  if bounded < 1 then None else Some bounded
