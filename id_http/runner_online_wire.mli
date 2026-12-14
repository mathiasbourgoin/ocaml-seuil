(** Private bounded observation codec; decoding alone confers no authority. *)
type operation = Activate | Check
type request = { operation : operation; correlation : string; registration : string;
  runner : string; binding_digest : string; token : string; budget_ms : int }
type observation = { operation : operation; correlation : string; request_digest : string;
  binding_digest : string; issuer : string; audience : string; registration : string;
  runner : string; client_id : string; subject : string; scopes : string;
  token_identity : string }
type response = Observed of observation | Refused of string | Unavailable of string
val encode_request : request -> (string, unit) result
val decode_request : string -> (request, unit) result
val encode_response : response -> (string, unit) result
val decode_response : string -> (response, unit) result
val check_response : request:request -> request_body:string -> issuer:string ->
  audience:string -> ?expected_token_identity:string -> response -> (response, unit) result
val digest : string -> string
val binding_digest : issuer:string -> audience:string -> runner:string ->
  registration:string -> resource:string -> incarnation:string -> token:string -> string
val token_identity : jti_hash:string -> sid_hash:string -> (string, unit) result
val server_deadline : ingress:Mtime.t -> budget_ms:int -> (Mtime.t, unit) result
val remaining_budget_ms : now:Mtime.t -> deadline:Mtime.t -> int option
