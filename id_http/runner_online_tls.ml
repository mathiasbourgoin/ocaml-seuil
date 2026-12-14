type server_profile = Tls.Config.server
type client_profile = { config:Tls.Config.client; host:[`host] Domain_name.t; pin:string }
let alpn="seuil-runner-id-v1"
let prepare_socket ~address socket =
  match address with
  | `Tcp _ -> Eio.Net.setsockopt socket Eio.Net.Sockopt.TCP_NODELAY true
  | `Unix _ -> ()
let valid_pin value = String.length value=64 &&
  String.for_all (function '0'..'9'|'a'..'f' -> true | _ -> false) value
let pin certificate = Digestif.SHA256.to_hex (Digestif.SHA256.of_raw_string
  (X509.Certificate.fingerprint `SHA256 certificate))
let filter_tracing () =
  let reporter=Logs.reporter () in
  let report source level ~over k msgf =
    if Logs.Src.name source="tls.tracing" then (over (); k ())
    else reporter.Logs.report source level ~over k msgf in
  Logs.set_reporter {Logs.report};
  List.iter (fun source -> if Logs.Src.name source="tls.tracing"
    then Logs.Src.set_level source None) (Logs.Src.list ())
let matching_key chain key = match chain with
  | [] -> false
  | certificate::_ ->
    X509.Public_key.fingerprint (X509.Certificate.public_key certificate)=
    X509.Public_key.fingerprint (X509.Private_key.public key)
let authenticator cas = X509.Authenticator.chain_of_trust
  ~time:(fun () -> Some (Ptime_clock.now ())) cas
let server_profile ~certificate_chain ~private_key ~trusted_runner_cas =
  if trusted_runner_cas=[] || not (matching_key certificate_chain private_key)
  then Error () else (
    filter_tracing ();
    Result.map_error (fun _ -> ()) (Tls.Config.server
      ~certificates:(`Single (certificate_chain,private_key))
      ~authenticator:(authenticator trusted_runner_cas)
      ~version:(`TLS_1_3,`TLS_1_3) ~reneg:false
      ~session_cache:(fun _ -> None) ~zero_rtt:0l ~alpn_protocols:[alpn] ()))
let client_profile ~certificate_chain ~private_key ~trusted_id_cas
    ~id_dns_name ~id_certificate_sha256 =
  if trusted_id_cas=[] || not (matching_key certificate_chain private_key)
    || not (valid_pin id_certificate_sha256) then Error () else
  match Result.bind (Domain_name.of_string id_dns_name) Domain_name.host with
  | Error _ -> Error ()
  | Ok host ->
    filter_tracing ();
    Result.map_error (fun _ -> ()) (Tls.Config.client
      ~certificates:(`Single (certificate_chain,private_key))
      ~authenticator:(authenticator trusted_id_cas)
      ~version:(`TLS_1_3,`TLS_1_3) ~reneg:false ~alpn_protocols:[alpn] ())
    |> Result.map (fun config -> {config;host;pin=id_certificate_sha256})
let peer flow = match Tls_eio.epoch flow with
  | Ok epoch when epoch.state=`Established && epoch.protocol_version=`TLS_1_3
    && epoch.alpn_protocol=Some alpn -> epoch.peer_certificate
  | _ -> None
let ordinary operation = try operation () with
  | Eio.Io _ | End_of_file | Tls_eio.Tls_alert _ | Tls_eio.Tls_failure _ -> Error ()
let accept profile socket = ordinary (fun () ->
  let flow=Tls_eio.server_of_flow profile socket in
  match peer flow with
  | Some certificate -> Ok (flow,pin certificate)
  | None -> Eio.Resource.close flow; Error ())
let connect profile socket = ordinary (fun () ->
  let flow=Tls_eio.client_of_flow profile.config ~host:profile.host socket in
  match peer flow with
  | Some certificate when pin certificate=profile.pin -> Ok flow
  | _ -> Eio.Resource.close flow; Error ())
