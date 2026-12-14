module Make (Dependencies : Seuil_id_store.Local_login.DEPENDENCIES) = struct
  module Routes = Seuil_id_store.Browser_routes.Make (Dependencies)
  module Wire_request = Cohttp.Request.Private.Make (Cohttp_eio.Private.IO)
  module Wire_response = Cohttp.Response.Private.Make (Cohttp_eio.Private.IO)

  type t = {
    routes : Routes.t;
    host : string;
    mono_clock : (unit -> Mtime.t) option;
  }

  let start_config ~enable_enrolment ~database ~issuer ~rp_id ~host =
    let started =
      if enable_enrolment then
        Routes.start_with_enrolment ~database ~issuer ~rp_id ~host
      else Routes.start ~database ~issuer ~rp_id ~host
    in
    match started with
    | Error () -> Error ()
    | Ok routes -> Ok { routes; host; mono_clock = None }

  let start ~database ~issuer ~rp_id ~host =
    start_config ~enable_enrolment:false ~database ~issuer ~rp_id ~host

  let start_with_enrolment ~database ~issuer ~rp_id ~host =
    start_config ~enable_enrolment:true ~database ~issuer ~rp_id ~host

  let start_with_passkey_add ~database ~issuer ~rp_id ~host ~owner_subject
      ~mono_clock =
    match
      Routes.start_with_passkey_add ~database ~issuer ~rp_id ~host
        ~owner_subject ~mono_clock
    with
    | Error () -> Error ()
    | Ok routes -> Ok { routes; host; mono_clock = Some mono_clock }

  type runner_target = Routes.runner_target = {
    alias:string; registration_id:string; runner_id:string;
    launch_scopes:string list; pty_scopes:string list;
    publish_scopes:string list; lifetime_seconds:int }
  let start_with_runner_issuance ~database ~issuer ~rp_id ~host ~owner_subject
      ~mono_clock ~deadline ~context ~client ~targets =
    match Routes.start_with_runner_issuance ~database ~issuer ~rp_id ~host
      ~owner_subject ~mono_clock ~deadline ~context ~client ~targets with
    | Error () -> Error ()
    | Ok routes -> Ok {routes;host;mono_clock=Some mono_clock}

  let close t = Routes.close t.routes
  let start_with_onboarding ~database ~issuer ~rp_id ~host ~mono_clock =
    match Routes.start_with_onboarding ~database ~issuer ~rp_id ~host ~mono_clock with
    | Error () -> Error ()
    | Ok routes -> Ok {routes;host;mono_clock=Some mono_clock}

  let listen ~sw net t ~port =
    let address =
      match t.host with
      | "127.0.0.1" -> Eio.Net.Ipaddr.V4.loopback
      | "::1" -> Eio.Net.Ipaddr.V6.loopback
      | _ -> invalid_arg "browser HTTP requires a literal loopback address"
    in
    Eio.Net.listen ~sw ~backlog:32 net (`Tcp (address, port))

  let refusal status : Seuil_id_store.Browser_routes.response =
    {
      status;
      headers =
        [ ("Cache-Control", "no-store"); ("X-Content-Type-Options", "nosniff") ];
      body = "Request refused";
    }

  (* Read Cohttp's framed body to completion. Continue draining after the cap
     so a later request on a healthy keep-alive connection stays aligned. *)
  let read_bounded reader =
    let limit = 16_384 in
    let buffer = Buffer.create 1024 in
    let rec loop total oversized =
      match Wire_request.read_body_chunk reader with
      | Cohttp.Transfer.Done ->
          if oversized then Error () else Ok (Buffer.contents buffer)
      | Cohttp.Transfer.Chunk data | Cohttp.Transfer.Final_chunk data ->
          let total = total + String.length data in
          let oversized = oversized || total > limit in
          if not oversized then Buffer.add_string buffer data;
          loop total oversized
    in
    loop 0 false

  let valid_percent_encoding value =
    let hex = function
      | '0' .. '9' | 'a' .. 'f' | 'A' .. 'F' -> true
      | _ -> false
    in
    let rec scan i =
      if i = String.length value then true
      else if value.[i] = '%' then
        i + 2 < String.length value
        && hex value.[i + 1]
        && hex value.[i + 2]
        && scan (i + 3)
      else scan (i + 1)
    in
    scan 0

  let decode_form_component value =
    if not (valid_percent_encoding value) then None
    else
      Some (Uri.pct_decode (String.map (function '+' -> ' ' | c -> c) value))

  let parse_form body =
    if body = "" then Some []
    else
      let segments = String.split_on_char '&' body in
      if List.length segments > 5 then None
      else
        let field segment =
          match String.index_opt segment '=' with
          | None -> None
          | Some i -> (
              let key = String.sub segment 0 i in
              let value =
                String.sub segment (i + 1) (String.length segment - i - 1)
              in
              match
                (decode_form_component key, decode_form_component value)
              with
              | Some key, Some value -> Some (key, value)
              | _ -> None)
        in
        let parsed = List.map field segments in
        if List.for_all Option.is_some parsed then
          Some (List.map Option.get parsed)
        else None

  let parse_json_fields = String_fields.parse

  let header_values name headers =
    List.filter_map
      (fun (key, value) ->
        if String.lowercase_ascii key = name then Some value else None)
      headers

  let decimal value =
    value <> ""
    && String.for_all (function '0' .. '9' -> true | _ -> false) value

  let expected_host t port =
    (if t.host = "::1" then "[::1]" else t.host) ^ ":" ^ string_of_int port

  let max_connections = 32
  let max_requests_per_connection = 32
  let max_parser_bytes = 32_768
  let max_drain_bytes = 65_536
  let request_deadline_seconds = 5.0

  let write_response output ~keep_alive
      (response : Seuil_id_store.Browser_routes.response) =
    let body = response.body in
    let headers =
      Http.Header.of_list
        (response.headers
        @ [
            ("Content-Length", string_of_int (String.length response.body));
            ("Connection", if keep_alive then "keep-alive" else "close");
          ])
    in
    let response =
      Cohttp.Response.make ~headers
        ~status:(Http.Status.of_int response.status)
        ()
    in
    Wire_response.write ~flush:false
      (fun writer -> Wire_response.write_body writer body)
      response output;
    Eio.Buf_write.flush output

  let route ?deadline t request headers body fields =
    let req : Seuil_id_store.Browser_routes.request =
      {
        method_ = Http.Method.to_string (Http.Request.meth request);
        path = Http.Request.resource request;
        headers;
        fields;
        body_bytes = String.length body;
      }
    in
    Routes.handle ?deadline t.routes req

  let preflight t ~port request headers =
    let host_ok = header_values "host" headers = [ expected_host t port ] in
    let content_length = header_values "content-length" headers in
    let transfer_encoding = header_values "transfer-encoding" headers in
    if
      Http.Request.version request <> `HTTP_1_1
      || (not host_ok) || transfer_encoding <> []
    then Error 400
    else
      match (Http.Request.meth request, content_length) with
      | `GET, [] -> Ok `No_body
      | `POST, [ value ] when decimal value -> (
          match int_of_string_opt value with
          | Some n when n <= max_drain_bytes -> Ok `Form_body
          | _ -> Error 413)
      | `POST, _ | `GET, _ -> Error 400
      | _, [] -> Error 404
      | _, _ -> Error 400

  let handle_one ?deadline t ~port input output request count =
    let write_response output ~keep_alive response =
      let response = match deadline,t.mono_clock with
        | Some deadline,Some now when response.Seuil_id_store.Browser_routes.status=200
            && (Cohttp.Request.resource request="/runner/issue"
                || Cohttp.Request.resource request="/session/logout")
            && Mtime.compare (now ()) deadline>=0 ->
            {Seuil_id_store.Browser_routes.status=409;
             headers=["Cache-Control","no-store";"Content-Type","application/json";
               "X-Content-Type-Options","nosniff"];
             body="{\"status\":\"indeterminate\"}"}
        | _ -> response in
      write_response output ~keep_alive response in
    let headers = Http.Header.to_list (Http.Request.headers request) in
    let keep_alive =
      Http.Request.is_keep_alive request
      && count + 1 < max_requests_per_connection
    in
    match preflight t ~port request headers with
    | Error status ->
        write_response output ~keep_alive:false (refusal status);
        false
    | Ok `No_body ->
        let response = route ?deadline t request headers "" [] in
        write_response output ~keep_alive response;
        keep_alive
    | Ok `Form_body ->
        let reader = Wire_request.make_body_reader request input in
        let response =
          match read_bounded reader with
          | Error () -> refusal 413
          | Ok body -> (
              let content_type = header_values "content-type" headers in
              let parsed =
                if content_type = [ "application/json" ] then
                  if
                    Option.is_some t.mono_clock
                    && Http.Request.meth request = `POST
                    && Http.Request.resource request = "/passkeys/add/authorize"
                  then parse_json_fields ~max_fields:7 body
                  else parse_json_fields body
                else parse_form body
              in
              match parsed with
              | None -> refusal 400
              | Some fields -> route ?deadline t request headers body fields)
        in
        write_response output ~keep_alive response;
        keep_alive

  let serve ?stop ~clock socket t ~port =
    Eio.Net.run_server ?stop ~max_connections
      ~on_error:(fun _ -> ())
      socket
      (fun connection _peer ->
        Eio.Buf_write.with_flow connection @@ fun output ->
        let input =
          Eio.Buf_read.of_flow ~max_size:max_parser_bytes connection
        in
        let rec loop count =
          if count < max_requests_per_connection then
            let continue =
              try
                let deadline =
                  Option.map
                    (fun mono ->
                      match
                        Mtime.add_span (mono ())
                          (Mtime.Span.of_uint64_ns 5_000_000_000L)
                      with
                      | Some deadline -> deadline
                      | None -> invalid_arg "browser ingress deadline")
                    t.mono_clock
                in
                Eio.Time.with_timeout_exn clock request_deadline_seconds
                  (fun () ->
                    match Wire_request.read input with
                    | `Eof -> false
                    | `Invalid _ ->
                        write_response output ~keep_alive:false (refusal 400);
                        false
                    | `Ok request ->
                        handle_one ?deadline t ~port input output request count)
              with Eio.Time.Timeout | Eio.Buf_read.Buffer_limit_exceeded ->
                false
            in
            if continue then loop (count + 1)
        in
        loop 0)

  let run ?stop ?(on_listening = fun () -> ()) ~clock ~sw net t ~port =
    let socket = listen ~sw net t ~port in
    on_listening ();
    serve ?stop ~clock socket t ~port
end
