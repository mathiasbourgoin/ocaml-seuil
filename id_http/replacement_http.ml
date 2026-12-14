module R = Seuil_id_store.Local_replacement
module W = Activation_worker
module Request = Cohttp.Request.Private.Make (Cohttp_eio.Private.IO)
module Response = Cohttp.Response.Private.Make (Cohttp_eio.Private.IO)
type t = {location:Seuil_id_store.Local_db.location;subject:string;rp_id:string;
  origin:string;operator_uid:int;browser_uid:int;owner:Domain.id}
let configure location ~owner_subject ~rp_id ~origin ~operator_uid ~browser_uid =
  if operator_uid < 0 || browser_uid < 0 || owner_subject = "" then Error ()
  else Ok {location;subject=owner_subject;rp_id;origin;operator_uid;browser_uid;owner=Domain.self ()}
let exact keys fields = List.sort String.compare (List.map fst fields) = List.sort String.compare keys
let encode raw = Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet raw
let decode max_bytes value =
  if value = "" || String.length value > (max_bytes*4+2)/3 then None
  else match Base64.decode ~pad:false ~alphabet:Base64.uri_safe_alphabet value with
  | Ok raw when String.length raw <= max_bytes && encode raw = value -> Some raw
  | _ -> None
let values key headers = List.filter_map (fun (k,v) ->
  if String.lowercase_ascii k = key then Some v else None) headers
let write output status fields =
  let body = Yojson.Safe.to_string (`Assoc fields) in
  let headers = Http.Header.of_list ["Content-Length",string_of_int (String.length body);
    "Content-Type","application/json";"Connection","close";"Cache-Control","no-store"] in
  Response.write ~flush:false (fun writer -> Response.write_body writer body)
    (Cohttp.Response.make ~headers ~status:(Http.Status.of_int status) ()) output;
  Eio.Buf_write.flush output
let refused output = write output 403 ["error",`String "Request refused"]
let later clock now seconds = Mtime.add_span now (Mtime.Span.of_uint64_ns seconds)
let options (begun:R.begin_result) = `Assoc [
  "challenge",`String (encode begun.challenge);
  "rp",`Assoc ["id",`String begun.rp_id;"name",`String begun.rp_name];
  "user",`Assoc ["id",`String (encode begun.user_id);"name",`String begun.user_name;
    "displayName",`String begun.user_display_name];
  "pubKeyCredParams",`List [`Assoc ["type",`String "public-key";"alg",`Int (-7)]];
  "authenticatorSelection",`Assoc ["residentKey",`String "required";"userVerification",`String "required"];
  "timeout",`Int 60000]
let status_fields = function
  | R.Unknown -> ["status",`String "unknown"]
  | R.Prepared -> ["status",`String "prepared"]
  | R.Custody_lost -> ["status",`String "custody-lost"]
  | R.Pending {expires_at;stage} -> ["status",`String "pending";"expiresAt",`Int expires_at;
      "stage",`String (match stage with R.Approved -> "approved" | R.Begun -> "begun")]
  | R.Completed {completed_at;active_passkeys} -> ["status",`String "completed";
      "completedAt",`Int completed_at;"activePasskeys",`Int active_passkeys]
  | R.Terminal reason -> ["status",`String "terminal";"reason",`String
      (match reason with R.Expired -> "expired" | R.Cancelled -> "cancelled" | R.Custody_replaced -> "custody-replaced")]
let run ?stop ?(on_listening=fun () -> ()) ~clock ~mono_clock ~sw t ~path =
  if Domain.self () <> t.owner then invalid_arg "replacement domain refused";
  let start = Eio.Time.Mono.now mono_clock in
  let initial_deadline = match later mono_clock start 5_000_000_000L with
    | Some value -> value | None -> invalid_arg "replacement clock refused" in
  let worker = match W.configure ~sw ~mono_clock ~deadline:initial_deadline
    ~initialize:(fun () -> R.configure ~deadline:initial_deadline
      ~mono_clock:(fun () -> Eio.Time.Mono.now mono_clock) t.location
      ~owner_subject:t.subject ~rp_id:t.rp_id ~origin:t.origin)
    ~dispose:(function Ok custody -> ignore (R.close custody) | Error _ -> ()) with
    | Ok worker -> worker | Error _ -> invalid_arg "replacement worker refused" in
  (match W.with_job worker ~mono_clock ~deadline:initial_deadline (fun job ->
    W.submit job ~mono_clock ~deadline:initial_deadline Result.is_ok) with
  | Ok (Ok true) -> () | _ -> invalid_arg "replacement startup refused");
  let approved = ref false in
  let expired = ref false in
  let timer_stop, resolve_timer_stop = Eio.Promise.create () in
  Eio.Switch.on_release sw (fun () ->
    if Eio.Promise.peek timer_stop=None then Eio.Promise.resolve resolve_timer_stop ());
  let route ~operator ~browser ~ingress ~deadline output path body =
    match String_fields.parse ~max_fields:6 body with None -> refused output | Some fields ->
    let get key = List.assoc key fields in
    let execute operation respond =
      match W.with_job worker ~mono_clock ~deadline (fun job ->
        W.submit job ~mono_clock ~deadline (fun state -> match state with
          | Error error -> Error error | Ok custody -> operation custody)) with
      | Ok (Ok (Ok value)) when Mtime.compare (Eio.Time.Mono.now mono_clock) deadline < 0
          && (path = "/replacement/status" || not !expired) -> respond value
      | Ok (Ok (Ok _)) -> ()
      | Ok (Ok (Error R.Indeterminate)) -> ()
      | Error W.Deadline | Ok (Error W.Deadline) -> ()
      | _ -> refused output in
    if !expired && path <> "/replacement/status" then refused output else
    if path = "/replacement/prepare" && operator && exact [] fields then
      execute (R.prepare ~deadline) (fun operation ->
        write output 200 ["operationId",`String (R.operation_id_to_string operation)])
    else if exact ["operationId"] fields && operator && path = "/replacement/status" then
      (match R.operation_id_of_string (get "operationId") with
      | Error _ -> refused output | Ok operation ->
        execute (fun _ -> R.status t.location ~operation_id:operation) (fun status ->
          write output 200 (("operationId",`String (R.operation_id_to_string operation))::status_fields status)))
    else match List.assoc_opt "operationId" fields with
    | None -> refused output | Some raw ->
      match R.operation_id_of_string raw with Error _ -> refused output | Ok operation ->
      let id = "operationId",`String (R.operation_id_to_string operation) in
      if path = "/replacement/approve" && operator && exact ["operationId"] fields then
        execute (fun custody -> R.approve ~deadline custody ~operation_id:operation) (fun approval ->
          if not !approved then (
            approved := true;
            Option.iter (fun expiry -> Eio.Fiber.fork ~sw (fun () ->
              Eio.Fiber.first (fun () -> ignore (Eio.Promise.await timer_stop)) (fun () ->
                Eio.Time.Mono.sleep_until mono_clock expiry;
                expired := true;
                ignore (W.after_current worker (function
                  | Ok custody -> ignore (R.close custody) | Error _ -> ())))))
              (later mono_clock ingress 600_000_000_000L));
          write output 200 [id;"binding",`String (encode approval.binding);"csrf",`String (encode approval.csrf)])
      else if browser && (path = "/replacement/begin" || path = "/replacement/finish") then
        let keys = if path = "/replacement/begin" then ["operationId";"binding";"csrf"]
          else ["operationId";"binding";"csrf";"context";"clientDataJSON";"attestationObject"] in
        if not (exact keys fields) then refused output else
        match decode 32 (get "binding"),decode 32 (get "csrf") with
        | Some binding,Some csrf when String.length binding=32 && String.length csrf=32 ->
          if path = "/replacement/begin" then
            execute (fun custody -> R.begin_ ~deadline custody ~operation_id:operation ~binding ~csrf)
              (fun begun -> write output 200 [id;"context",`String (encode begun.context);"publicKey",options begun])
          else (match decode 32 (get "context"),decode 4096 (get "clientDataJSON"),decode 8192 (get "attestationObject") with
            | Some context,Some client_data_json,Some attestation_object when String.length context=32 ->
              let response : Seuil.registration_response = {client_data_json;attestation_object} in
              execute (fun custody -> R.finish ~deadline custody ~operation_id:operation ~binding ~csrf ~context ~response)
                (fun () -> write output 200 [id;"completed",`Bool true])
            | _ -> refused output)
        | _ -> refused output
      else refused output in
  let serve connection =
    let operator = Private_socket.peer_matches ~uid:t.operator_uid connection
    and browser = Private_socket.peer_matches ~uid:t.browser_uid connection in
    if operator || browser then Eio.Buf_write.with_flow connection (fun output ->
      let ingress = Eio.Time.Mono.now mono_clock in
      match later mono_clock ingress 5_000_000_000L with None -> () | Some deadline ->
      let input = Eio.Buf_read.of_flow ~max_size:32768 connection in
      try Eio.Time.with_timeout_exn clock 5. (fun () ->
        match Request.read input with `Eof -> () | `Invalid _ -> refused output | `Ok request ->
        let headers = Http.Header.to_list (Http.Request.headers request) in
        let valid = Http.Request.version request = `HTTP_1_1 && Http.Request.meth request = `POST
          && values "host" headers = ["seuil-replacement"] && values "transfer-encoding" headers = []
          && values "content-type" headers = ["application/json"]
          && List.for_all (fun (key,_) -> List.mem (String.lowercase_ascii key)
            ["host";"content-length";"content-type";"connection"]) headers in
        let length = match values "content-length" headers with
          | [raw] when raw<>"" && String.for_all (function '0'..'9' -> true | _ -> false) raw -> int_of_string_opt raw
          | _ -> None in
        match valid,length with true,Some n when n<=16384 ->
          let body = Eio.Buf_read.take n input in route ~operator ~browser ~ingress ~deadline output (Http.Request.resource request) body
        | _ -> refused output)
      with Eio.Time.Timeout | Eio.Buf_read.Buffer_limit_exceeded -> ()) in
  match Private_socket.listen ~sw ~path ~uid:(Unix.geteuid ()) with
  | Error () -> invalid_arg "replacement private socket refused"
  | Ok socket -> on_listening ();
    Fun.protect ~finally:(fun () ->
      if Eio.Promise.peek timer_stop=None then Eio.Promise.resolve resolve_timer_stop ()) (fun () ->
    Eio.Net.run_server ?stop ~max_connections:4 ~on_error:(function
      | (Sys.Break | Out_of_memory) as fatal -> raise fatal | _ -> ()) socket
      (fun connection _ -> serve connection))
