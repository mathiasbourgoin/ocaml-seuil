module B = Seuil_id_store.Local_bootstrap
module Request = Cohttp.Request.Private.Make (Cohttp_eio.Private.IO)
module Response = Cohttp.Response.Private.Make (Cohttp_eio.Private.IO)

type t = {
  location : Seuil_id_store.Local_db.location;
  subject : string; rp_id : string; origin : string; peer_uid : int;
  owner : Domain.id;
  mutable custody : B.t option;
  mutable generation : int;
  mutable timer_stop : unit Eio.Promise.u option;
}
let configure location ~owner_subject ~rp_id ~origin ~peer_uid =
  if peer_uid < 0 then Error () else
  match B.configure location ~owner_subject ~rp_id ~origin with
  | Error _ -> Error ()
  | Ok custody ->
    match B.check_available custody with
    | Error _ -> B.close custody; Error ()
    | Ok () ->
    Ok {location; subject = owner_subject; rp_id; origin; peer_uid;
      owner = Domain.self (); custody = Some custody; generation = 0; timer_stop = None}
let cancel_timer t =
  let old = t.timer_stop in t.timer_stop <- None;
  Option.iter (fun resolver -> Eio.Promise.resolve resolver ()) old
let close t = if Domain.self () = t.owner then (
  cancel_timer t; Option.iter B.close t.custody; t.custody <- None)

let exact keys fields = List.sort String.compare (List.map fst fields) = List.sort String.compare keys
let encode value = Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet value
let decode ~max_bytes value =
  if value = "" || String.length value > (max_bytes * 4 + 2) / 3 ||
     not (String.for_all (function 'a'..'z' | 'A'..'Z' | '0'..'9' | '-' | '_' -> true | _ -> false) value)
  then None else match Base64.decode ~pad:false ~alphabet:Base64.uri_safe_alphabet value with
  | Ok raw when String.length raw <= max_bytes && encode raw = value -> Some raw
  | _ -> None
let values key headers = List.filter_map (fun (k,v) ->
  if String.lowercase_ascii k = key then Some v else None) headers
let write output status fields =
  let body = Yojson.Safe.to_string (`Assoc fields) in
  let headers = Http.Header.of_list ["Content-Length", string_of_int (String.length body);
    "Content-Type", "application/json"; "Connection", "close"; "Cache-Control", "no-store"] in
  Response.write ~flush:false (fun writer -> Response.write_body writer body)
    (Cohttp.Response.make ~headers ~status:(Http.Status.of_int status) ()) output;
  Eio.Buf_write.flush output
let refused output = write output 403 ["error", `String "Request refused"]
let deadline ~sw ~mono_clock t generation =
  cancel_timer t;
  let expires = Mtime.add_span (Eio.Time.Mono.now mono_clock)
    (Mtime.Span.of_uint64_ns 600_000_000_000L) in
  let stopped, resolver = Eio.Promise.create () in
  t.timer_stop <- Some resolver;
  Eio.Fiber.fork ~sw (fun () ->
    let outcome = Eio.Fiber.first
      (fun () -> Option.iter (Eio.Time.Mono.sleep_until mono_clock) expires; `Expired)
      (fun () -> Eio.Promise.await stopped; `Stopped) in
    if outcome = `Expired && Domain.self () = t.owner && t.generation = generation then (
      (* Always release RAM custody, including stopped/rollback wall clocks.
         Reconfiguration uses the existing audited restart invalidation. *)
      t.timer_stop <- None;
      let expired = match t.custody with Some custody -> B.expire_pending custody | None -> Error B.Refused in
      Option.iter B.close t.custody; t.custody <- None;
      match expired with Error _ -> () | Ok () ->
      match B.configure t.location ~owner_subject:t.subject ~rp_id:t.rp_id ~origin:t.origin with
      | Ok custody -> t.custody <- Some custody
      | Error _ -> ()))
let route ~sw ~mono_clock t output path body =
  match t.custody with None -> refused output | Some custody ->
  let respond result f = match result with
    | Ok value -> f value
    | Error B.Indeterminate -> close t
    | Error _ -> refused output in
  if path = "/bootstrap/approve" && body = "" then
    respond (B.approve custody) (fun approval ->
      t.generation <- t.generation + 1;
      deadline ~sw ~mono_clock t t.generation;
      write output 200 ["binding", `String approval.binding; "csrf", `String approval.csrf])
  else match String_fields.parse body with
  | None -> refused output
  | Some fields ->
    let get key = List.assoc key fields in
    if path = "/bootstrap/begin" && exact ["binding"; "csrf"] fields then
      respond (B.begin_ custody ~binding:(get "binding") ~csrf:(get "csrf")) (fun begun ->
        write output 200 ["context", `String (encode begun.context); "challenge", `String (encode begun.challenge)])
    else if path = "/bootstrap/finish" &&
      exact ["binding"; "csrf"; "context"; "clientDataJSON"; "attestationObject"] fields then
      (match decode ~max_bytes:32 (get "context"), decode ~max_bytes:4096 (get "clientDataJSON"),
             decode ~max_bytes:8192 (get "attestationObject") with
      | Some context, Some client_data_json, Some attestation_object when String.length context = 32 ->
        let response : Seuil.registration_response = {client_data_json; attestation_object} in
        respond (B.finish custody ~binding:(get "binding") ~csrf:(get "csrf") ~context ~response)
          (fun _ -> t.generation <- t.generation + 1;
            cancel_timer t;
            write output 200 ["registered", `Bool true])
      | _ -> refused output)
    else refused output

let serve ~sw ~clock ~mono_clock t connection =
  if Private_socket.peer_matches ~uid:t.peer_uid connection then
  Eio.Buf_write.with_flow connection (fun output ->
    let input = Eio.Buf_read.of_flow ~max_size:32768 connection in
    try Eio.Time.with_timeout_exn clock 5. (fun () ->
      match Request.read input with
      | `Eof -> () | `Invalid _ -> refused output
      | `Ok request ->
        let headers = Http.Header.to_list (Http.Request.headers request) in
        let valid = Http.Request.version request = `HTTP_1_1 && Http.Request.meth request = `POST &&
          values "host" headers = ["seuil-bootstrap"] && values "transfer-encoding" headers = [] &&
          values "content-type" headers = ["application/json"] &&
          List.for_all (fun (key,_) -> List.mem (String.lowercase_ascii key)
            ["host"; "content-length"; "content-type"; "connection"]) headers in
        let length = match values "content-length" headers with
          | [raw] when raw <> "" && String.for_all (function '0'..'9' -> true | _ -> false) raw -> int_of_string_opt raw
          | _ -> None in
        match valid, length with
        | true, Some n when n <= 16384 ->
          let body = Eio.Buf_read.take n input in
          route ~sw ~mono_clock t output (Http.Request.resource request) body
        | _ -> refused output)
    with Eio.Time.Timeout | Eio.Buf_read.Buffer_limit_exceeded -> ())
let run ?stop ?(on_listening = fun () -> ()) ~clock ~mono_clock ~sw t ~path =
  if Domain.self () <> t.owner then invalid_arg "bootstrap domain refused";
  match Private_socket.listen ~sw ~path ~uid:(Unix.geteuid ()) with
  | Error () -> invalid_arg "bootstrap private socket refused"
  | Ok socket ->
    on_listening ();
    Fun.protect ~finally:(fun () -> close t) (fun () ->
      Eio.Net.run_server ?stop ~max_connections:4 ~on_error:(function
        | (Sys.Break | Out_of_memory) as fatal -> raise fatal
        | _ -> ()) socket
        (fun connection _ -> serve ~sw ~clock ~mono_clock t connection))
