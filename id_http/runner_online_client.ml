module Wire=Runner_online_wire
type error = Refused | Unavailable | Unknown | Busy | Deadline
type observation = Observation of Wire.observation
type t = {domain:Domain.id;mutable closed:bool;mutable busy:bool;
  issuer:string;audience:string;runner:string;now:unit -> Mtime.t;
  exchange:deadline:Mtime.t -> string -> (string,error) result;
  mutable cancel_flow:unit -> unit}
let bounded mono_clock deadline operation = Eio.Fiber.first operation (fun () ->
  Eio.Time.Mono.sleep_until mono_clock deadline;raise Eio.Time.Timeout)
let configure ~sw net ~mono_clock ~deadline ~address ~tls ~issuer ~audience ~runner_id =
  let valid limit value=value<>"" && String.length value<=limit && Seuil_id_client.Tlv.printable value in
  if not (valid 255 issuer && valid 255 audience && valid 128 runner_id)
    || Mtime.compare (Eio.Time.Mono.now mono_clock) deadline>=0 then Error Refused else
  let current_close=ref (fun () -> ()) in
  let exchange ~deadline body =
    let submitted=ref false in
    try bounded mono_clock deadline (fun () -> Eio.Switch.run (fun owned ->
      let socket=Eio.Net.connect ~sw:owned net address in
      current_close:=(fun () -> Eio.Resource.close socket);
      Fun.protect ~finally:(fun () -> (!current_close) ();current_close:=(fun () -> ())) (fun () ->
        Runner_online_tls.prepare_socket ~address socket;
        match Runner_online_tls.connect tls socket with
        | Error () -> Error Refused
        | Ok flow ->
          current_close:=(fun () -> Eio.Resource.close flow);
          (* Once any request write is attempted, no failure can cause replay. *)
          submitted:=true;
          Runner_online_service.write_request flow body;
          let reader=Eio.Buf_read.of_flow flow ~max_size:4097 in
          match Runner_online_service.read_response reader with
          | Ok response -> Ok response | Error () -> Error Unknown)))
    with
    | Eio.Time.Timeout -> Error (if !submitted then Unknown else Deadline)
    | Eio.Io _ | End_of_file -> Error (if !submitted then Unknown else Unavailable) in
  let t={domain=Domain.self ();closed=false;busy=false;issuer;audience;runner=runner_id;
    now=(fun () -> Eio.Time.Mono.now mono_clock);exchange;cancel_flow=(fun () -> (!current_close) ())} in
  Eio.Switch.on_release sw (fun () -> t.closed<-true; t.cancel_flow ());
  Ok t
let generator=Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)
let fresh () = try Ok (Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet
  (Mirage_crypto_rng.generate ~g:generator 32))
  with Unix.Unix_error _ | Mirage_crypto_rng.Unseeded_generator -> Error Unavailable
let observe t ~deadline ~operation ~registration ~token ~binding_digest ?expected_token_identity () =
  if t.domain<>Domain.self () || t.closed then Error Refused
  else if t.busy then Error Busy else
  match Wire.remaining_budget_ms ~now:(t.now ()) ~deadline with
  | None -> Error Deadline
  | Some budget_ms ->
    t.busy<-true;
    Fun.protect ~finally:(fun () -> t.busy<-false) (fun () ->
      match fresh () with Error error -> Error error | Ok correlation ->
      let request={Wire.operation;correlation;registration;runner=t.runner;
        binding_digest;token;budget_ms} in
      match Wire.encode_request request with Error () -> Error Refused | Ok body ->
      match t.exchange ~deadline body with
      | Error error -> if error=Unknown then t.closed<-true; Error error
      | Ok response_body ->
        if t.closed || Mtime.compare (t.now ()) deadline>=0 then Error Deadline else
        match Wire.decode_response response_body with
        | Error () -> t.closed<-true; Error Unknown
        | Ok response -> match Wire.check_response ~request ~request_body:body
            ~issuer:t.issuer ~audience:t.audience ?expected_token_identity response with
          | Error () -> t.closed<-true;Error Refused
          | Ok (Wire.Refused _) -> Error Refused
          | Ok (Wire.Unavailable _) -> Error Unavailable
          | Ok (Wire.Observed observation) ->
            if t.closed || Mtime.compare (t.now ()) deadline>=0 then Error Deadline
            else Ok (Observation observation))
let facts (Observation facts)=facts
let close t = if t.domain=Domain.self () then (t.closed<-true;t.cancel_flow ())
