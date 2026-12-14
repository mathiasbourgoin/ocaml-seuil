module Registry = Seuil_id_client_registry.Client_registry_v1
module Token = Seuil_id_client.Token_v1
module Ed25519 = Mirage_crypto_ec.Ed25519

type target = {
  alias : string;
  registration_id : string;
  runner_id : string;
  lifetime_seconds : int;
}

type t = {
  issuer : Runner_issuance.issuer_context;
  client : Registry.authenticated_confidential;
  owner_subject : string;
  targets : target list;
}

let issuer t = t.issuer
let client t = t.client
let owner_subject t = t.owner_subject
let targets t = t.targets
let ( let* ) = Result.bind
let closed r = Result.map_error (fun _ -> ()) r

let private_read = Private_profile_file.read

let object_ names = function
  | `Assoc fields
    when List.sort String.compare (List.map fst fields)
         = List.sort String.compare names ->
      Ok fields
  | _ -> Error ()

let string fields name =
  match List.assoc name fields with
  | `String value when value <> "" -> Ok value
  | _ -> Error ()

let printable limit value =
  value <> ""
  && String.length value <= limit
  && Seuil_id_client.Tlv.printable value

let load_before ~now ~deadline ~database ~issuer ~rp_id ~host ~path =
  let callback_failure = ref None in
  let now () =
    match !callback_failure with
    | Some _ -> deadline
    | None -> match Connection.Foreign_primary.capture now with
      | Ok value -> value
      | Error primary ->
        callback_failure := Some primary;
        deadline
  in
  let outcome =
    try
      let gate () =
        if Mtime.compare (now ()) deadline < 0 then Ok () else Error ()
      in
      let* () = gate () in
      if not (Browser_routes.valid_configuration ~issuer ~rp_id ~host) then
        Error ()
      else
        let* raw = private_read ~gate ~limit:8192 path in
        let* fields =
          object_
            [
              "registry";
              "signing_key";
              "client_secret";
              "client_id";
              "audience";
              "owner_subject";
              "targets";
            ]
            (Yojson.Safe.from_string raw)
        in
        let* registry_path = string fields "registry" in
        let* key_path = string fields "signing_key" in
        let* secret_path = string fields "client_secret" in
        let* client_id = string fields "client_id" in
        let* audience = string fields "audience" in
        let* owner_subject = string fields "owner_subject" in
        if
          not
            (printable 128 client_id
            && printable 128 owner_subject
            && printable 255 audience)
        then Error ()
        else
          let parse_target json =
            let* fields =
              object_
                [ "alias"; "registration_id"; "runner_id"; "lifetime_seconds" ]
                json
            in
            let* alias = string fields "alias" in
            let* registration_id = string fields "registration_id" in
            let* runner_id = string fields "runner_id" in
            match List.assoc "lifetime_seconds" fields with
            | `Int lifetime_seconds
              when lifetime_seconds >= 1 && lifetime_seconds <= 300
                   && printable 64 alias
                   && printable 128 registration_id
                   && printable 128 runner_id ->
                Ok { alias; registration_id; runner_id; lifetime_seconds }
            | _ -> Error ()
          in
          let* targets =
            match List.assoc "targets" fields with
            | `List [ a ] ->
                let* a = parse_target a in
                Ok [ a ]
            | `List [ a; b ] ->
                let* a = parse_target a in
                let* b = parse_target b in
                if a.alias = b.alias then Error () else Ok [ a; b ]
            | _ -> Error ()
          in
          let* registry = closed (Registry.load ~path:registry_path) in
          let* () = gate () in
          let* secret = private_read ~gate ~limit:43 secret_path in
          let* seed = private_read ~gate ~limit:32 key_path in
          if String.length secret <> 43 || String.length seed <> 32 then
            Error ()
          else
            let* decoded =
              closed
                (Base64.decode ~pad:false ~alphabet:Base64.uri_safe_alphabet
                   secret)
            in
            if
              String.length decoded <> 32
              || Base64.encode_string ~pad:false
                   ~alphabet:Base64.uri_safe_alphabet decoded
                 <> secret
            then Error ()
            else
              let* client =
                closed
                  (Registry.authenticate_confidential registry
                     {
                       authorization =
                         Some
                           ("Basic "
                           ^ Base64.encode_string (client_id ^ ":" ^ secret));
                       form_client_id = None;
                       form_client_secret = None;
                     })
              in
              let* signing_key = closed (Ed25519.priv_of_octets seed) in
              let* trusted =
                closed
                  (Token.trusted_key ~issuer
                     (Ed25519.pub_to_octets (Ed25519.pub_of_priv signing_key)))
              in
              let* context =
                closed
                  (Runner_issuance.configure_before ~now ~deadline ~database
                     ~issuer ~audience ~registry ~signing_key
                     ~trusted_keys:[ trusted ])
              in
              let* () = gate () in
              Ok { issuer = context; client; owner_subject; targets }
    with Unix.Unix_error _ | Yojson.Json_error _ -> Error ()
  in
  match !callback_failure with Some primary -> Connection.Foreign_primary.propagate primary | None -> outcome
