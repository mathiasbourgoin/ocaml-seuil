module Seal = Seuil_id_store.Sealed_prelogin

let ok label = function
  | Ok value -> value
  | Error _ -> Alcotest.fail (label ^ " refused")

let refused = function Error Seal.Refused -> true | _ -> false
let fresh byte length = Ok (String.make length byte)
let time = 1_000_000_000_000L
let second = 1_000_000_000L
let csrf = String.make 32 'c'
let rp = Seuil.{ rp_id = "id.example"; origin = "https://id.example";
                 require_user_verification = true }

let ring () = ok "keyring" (Seal.create_keyring ~fresh:(fresh 'k'))
let cookie keys = ok "context" (Seal.seal_context keys ~now_ns:time
    ~fresh:(fresh 'h') ~relying_party:rp ~csrf)
let context keys token = ok "open context" (Seal.open_context keys ~now_ns:time
    ~relying_party:rp ~csrf token)
let challenge keys ctx = ok "challenge" (Seal.seal_challenge keys
    ~now_ns:(Int64.add time second) ~fresh:(fresh 'n')
    ~relying_party:rp ~context:ctx)

let decode token = match Base64.decode ~pad:false
    ~alphabet:Base64.uri_safe_alphabet token with
  | Ok raw -> raw
  | Error _ -> Alcotest.fail "fixture cookie failed to decode"

let encode raw = Base64.encode_string ~pad:false
    ~alphabet:Base64.uri_safe_alphabet raw

let flipped raw offset =
  let bytes = Bytes.of_string raw in
  Bytes.set bytes offset (Char.chr (Char.code (Bytes.get bytes offset) lxor 1));
  Bytes.to_string bytes

let u16 value =
  String.init 2 (function 0 -> Char.chr ((value lsr 8) land 255)
                        | _ -> Char.chr (value land 255))

let retag ~key ~domain ~rp raw =
  let payload = String.sub raw 0 (String.length raw - 32) in
  let framed = String.concat ""
    [ domain; u16 (String.length rp.Seuil.rp_id); rp.rp_id;
      u16 (String.length rp.origin); rp.origin;
      (if rp.require_user_verification then "\001" else "\000"); payload ] in
  let mac = Digestif.SHA256.hmac_string ~key framed in
  payload ^ Digestif.SHA256.to_raw_string mac

let context_domain = "seuil-id/context/v1\000"
let challenge_domain = "seuil-id/challenge/v1\000"

let round_trip () =
  let keys = ring () in
  let token = cookie keys in
  Alcotest.(check int) "canonical cookie length" 162 (String.length token);
  let raw = decode token in
  Alcotest.(check int) "raw context length" 121 (String.length raw);
  let ctx = context keys token in
  Alcotest.(check int) "context digest length" 32
    (String.length (Seal.context_hash ctx));
  let browser_challenge = challenge keys (Some ctx) in
  Alcotest.(check int) "raw challenge length" 122
    (String.length browser_challenge);
  Alcotest.(check bool) "browser challenge opens" true
    (Seal.open_challenge keys ~now_ns:(Int64.add time second)
       ~relying_party:rp ~context:(Some ctx) browser_challenge = Ok ());
  let standalone = challenge keys None in
  Alcotest.(check bool) "context-free challenge opens" true
    (Seal.open_challenge keys ~now_ns:(Int64.add time second)
       ~relying_party:rp ~context:None standalone = Ok ())

let wrong_key_and_policy () =
  let keys = ring () in
  let other = ok "other keyring" (Seal.create_keyring ~fresh:(fresh 'x')) in
  let token = cookie keys in
  let ctx = context keys token in
  let issued = challenge keys (Some ctx) in
  let wrong_origin = { rp with origin = "https://other.example" } in
  let wrong_rp = { rp with rp_id = "other.example" } in
  let wrong_uv = { rp with require_user_verification = false } in
  Alcotest.(check bool) "other instance refuses context" true
    (refused (Seal.open_context other ~now_ns:time ~relying_party:rp
       ~csrf token));
  Alcotest.(check bool) "other instance cannot seal from foreign context" true
    (Seal.seal_challenge other ~now_ns:time ~fresh:(fresh 'n')
       ~relying_party:rp ~context:(Some ctx) = Error Seal.Invalid_input);
  Alcotest.(check bool) "wrong CSRF refuses context" true
    (refused (Seal.open_context keys ~now_ns:time ~relying_party:rp
       ~csrf:(String.make 32 'w') token));
  List.iter (fun policy ->
    Alcotest.(check bool) "policy-bound context" true
      (refused (Seal.open_context keys ~now_ns:time
         ~relying_party:policy ~csrf token));
    Alcotest.(check bool) "policy-bound challenge" true
      (refused (Seal.open_challenge keys ~now_ns:(Int64.add time second)
         ~relying_party:policy ~context:(Some ctx) issued)))
    [ wrong_origin; wrong_rp; wrong_uv ]

let altered_fields_and_lengths () =
  let keys = ring () in
  let token = cookie keys in
  let raw = decode token in
  List.iter (fun offset ->
    Alcotest.(check bool) "altered context field refuses" true
      (refused (Seal.open_context keys ~now_ns:time ~relying_party:rp
         ~csrf (encode (flipped raw offset)))))
    [ 0; 1; 17; 25; 57; 89; 120 ];
  List.iter (fun malformed ->
    Alcotest.(check bool) "malformed context refuses" true
      (refused (Seal.open_context keys ~now_ns:time ~relying_party:rp
         ~csrf malformed)))
    [ String.sub token 0 (String.length token - 1); token ^ "A"; token ^ "=" ];
  let ctx = context keys token in
  let issued = challenge keys (Some ctx) in
  List.iter (fun offset ->
    Alcotest.(check bool) "altered challenge field refuses" true
      (refused (Seal.open_challenge keys ~now_ns:(Int64.add time second)
         ~relying_party:rp ~context:(Some ctx) (flipped issued offset))))
    [ 0; 1; 17; 25; 26; 58; 90; 121 ];
  List.iter (fun malformed ->
    Alcotest.(check bool) "malformed challenge refuses" true
      (refused (Seal.open_challenge keys ~now_ns:(Int64.add time second)
         ~relying_party:rp ~context:(Some ctx) malformed)))
    [ String.sub issued 0 121; issued ^ "x" ]

let signed_wrong_versions () =
  let keys = ring () in
  let token = cookie keys in
  let raw = decode token in
  let wrong = encode (retag ~key:(String.make 32 'k')
      ~domain:context_domain ~rp (flipped raw 0)) in
  Alcotest.(check bool) "valid MAC cannot excuse context version" true
    (refused (Seal.open_context keys ~now_ns:time ~relying_party:rp
       ~csrf wrong));
  let ctx = context keys token in
  let issued = challenge keys (Some ctx) in
  let wrong = retag ~key:(String.make 32 'k') ~domain:challenge_domain
      ~rp (flipped issued 0) in
  Alcotest.(check bool) "valid MAC cannot excuse challenge version" true
    (refused (Seal.open_challenge keys ~now_ns:(Int64.add time second)
       ~relying_party:rp ~context:(Some ctx) wrong))

let time_bounds () =
  let keys = ring () in
  let token = cookie keys in
  let before = Int64.pred time in
  let context_expiry = Int64.add time 300_000_000_000L in
  Alcotest.(check bool) "future context refuses" true
    (refused (Seal.open_context keys ~now_ns:before ~relying_party:rp
       ~csrf token));
  Alcotest.(check bool) "expired context refuses" true
    (refused (Seal.open_context keys ~now_ns:context_expiry
       ~relying_party:rp ~csrf token));
  let ctx = context keys token in
  let issued = challenge keys (Some ctx) in
  let challenge_expiry = Int64.add time 61_000_000_000L in
  Alcotest.(check bool) "future challenge refuses" true
    (refused (Seal.open_challenge keys ~now_ns:time
       ~relying_party:rp ~context:(Some ctx) issued));
  Alcotest.(check bool) "expired challenge refuses" true
    (refused (Seal.open_challenge keys ~now_ns:challenge_expiry
       ~relying_party:rp ~context:(Some ctx) issued));
  let near_context_expiry = Int64.sub context_expiry second in
  let late_challenge = ok "late challenge" (Seal.seal_challenge keys
      ~now_ns:near_context_expiry ~fresh:(fresh 'n')
      ~relying_party:rp ~context:(Some ctx)) in
  Alcotest.(check bool) "expired context denies a live challenge" true
    (refused (Seal.open_challenge keys ~now_ns:context_expiry
       ~relying_party:rp ~context:(Some ctx) late_challenge))

let context_binding () =
  let keys = ring () in
  let first = context keys (cookie keys) in
  let second_token = ok "second context" (Seal.seal_context keys
      ~now_ns:time ~fresh:(fresh 'q') ~relying_party:rp ~csrf) in
  let second_ctx = context keys second_token in
  let issued = challenge keys (Some first) in
  Alcotest.(check bool) "another context cannot open challenge" true
    (refused (Seal.open_challenge keys ~now_ns:(Int64.add time second)
       ~relying_party:rp ~context:(Some second_ctx) issued));
  Alcotest.(check bool) "standalone mode cannot open browser challenge" true
    (refused (Seal.open_challenge keys ~now_ns:(Int64.add time second)
       ~relying_party:rp ~context:None issued));
  let before_context = Bytes.of_string issued in
  Bytes.set_int64_be before_context 17 (Int64.pred time);
  let signed_early = retag ~key:(String.make 32 'k')
      ~domain:challenge_domain ~rp (Bytes.to_string before_context) in
  Alcotest.(check bool) "challenge predating context refuses" true
    (refused (Seal.open_challenge keys ~now_ns:(Int64.add time second)
       ~relying_party:rp ~context:(Some first) signed_early))

let rotation_and_restart () =
  let keys = ring () in
  let token = cookie keys in
  let retired = Int64.add time (Int64.mul 10L second) in
  let rotated = ok "rotation" (Seal.rotate keys ~now_ns:retired
      ~fresh:(fresh 'r')) in
  Alcotest.(check bool) "previous key during overlap" true
    (match Seal.open_context rotated ~now_ns:retired
       ~relying_party:rp ~csrf token with Ok _ -> true | _ -> false);
  let new_token = ok "rotated context" (Seal.seal_context rotated
      ~now_ns:retired ~fresh:(fresh 'h') ~relying_party:rp ~csrf) in
  let rotated_twice = ok "second rotation" (Seal.rotate rotated
      ~now_ns:(Int64.add retired second) ~fresh:(fresh 's')) in
  Alcotest.(check bool) "second rotation drops the oldest key" true
    (refused (Seal.open_context rotated_twice
       ~now_ns:(Int64.add retired second) ~relying_party:rp ~csrf token));
  Alcotest.(check bool) "second rotation retains the last active key" true
    (match Seal.open_context rotated_twice
       ~now_ns:(Int64.add retired second) ~relying_party:rp ~csrf new_token
     with Ok _ -> true | _ -> false);
  let reused_id length = Ok (String.make length 'k') in
  Alcotest.(check bool) "key ID collision refuses" true
    (Seal.rotate keys ~now_ns:retired ~fresh:reused_id
     = Error Seal.Entropy_unavailable);
  let previous_id length =
    Ok (String.make length (if length = 16 then 'k' else 'z')) in
  Alcotest.(check bool) "previous key ID collision refuses" true
    (Seal.rotate rotated ~now_ns:retired ~fresh:previous_id
     = Error Seal.Entropy_unavailable);
  let raw = decode token |> Bytes.of_string in
  let later = Int64.add retired (Int64.mul 250L second) in
  Bytes.set_int64_be raw 17 later;
  let later_token = encode (retag ~key:(String.make 32 'k')
      ~domain:context_domain ~rp (Bytes.to_string raw)) in
  let after_overlap = Int64.add retired (Int64.mul 301L second) in
  Alcotest.(check bool) "retired key is rejected after overlap" true
    (refused (Seal.open_context rotated ~now_ns:after_overlap
       ~relying_party:rp ~csrf later_token));
  let restarted = ok "new instance" (Seal.create_keyring ~fresh:(fresh 'x')) in
  Alcotest.(check bool) "restart invalidates pending context" true
    (refused (Seal.open_context restarted ~now_ns:retired
       ~relying_party:rp ~csrf token))

let invalid_entropy () =
  let short n = Ok (String.make (max 0 (n - 1)) 's') in
  Alcotest.(check bool) "short key refused" true
    (Seal.create_keyring ~fresh:short = Error Seal.Entropy_unavailable);
  let keys = ring () in
  Alcotest.(check bool) "short handle refused" true
    (Seal.seal_context keys ~now_ns:time ~fresh:short
       ~relying_party:rp ~csrf = Error Seal.Entropy_unavailable);
  Alcotest.(check bool) "short nonce refused" true
    (Seal.seal_challenge keys ~now_ns:time ~fresh:short
       ~relying_party:rp ~context:None = Error Seal.Entropy_unavailable)

let client_data_extraction () =
  let issued = challenge (ring ()) None in
  let encoded = encode issued in
  let json challenge =
    {|{"type":"webauthn.get","challenge":"|} ^ challenge ^
    {|","origin":"https://id.example"}|} in
  Alcotest.(check bool) "exact challenge extracted" true
    (Seal.challenge_from_client_data (json encoded) = Some issued);
  let duplicate =
    {|{"type":"webauthn.get","challenge":"|} ^ encoded ^
    {|","origin":"https://id.example","challenge":"|} ^ encoded ^ {|"}|} in
  Alcotest.(check bool) "duplicate challenge refused" true
    (Seal.challenge_from_client_data duplicate = None);
  let duplicate_type =
    {|{"type":"webauthn.get","challenge":"|} ^ encoded ^
    {|","origin":"https://id.example","type":"webauthn.get"}|} in
  Alcotest.(check bool) "duplicate type refused" true
    (Seal.challenge_from_client_data duplicate_type = None);
  let duplicate_origin =
    {|{"type":"webauthn.get","challenge":"|} ^ encoded ^
    {|","origin":"https://id.example","origin":"https://id.example"}|} in
  Alcotest.(check bool) "duplicate origin refused" true
    (Seal.challenge_from_client_data duplicate_origin = None);
  Alcotest.(check bool) "trailing data refused" true
    (Seal.challenge_from_client_data (json encoded ^ "x") = None);
  Alcotest.(check bool) "noncanonical challenge refused" true
    (Seal.challenge_from_client_data (json (encoded ^ "=")) = None)

let () = Alcotest.run "sealed prelogin" [
  "tokens", [
    Alcotest.test_case "round trip and exact lengths" `Quick round_trip;
    Alcotest.test_case "wrong key and relying party" `Quick wrong_key_and_policy;
    Alcotest.test_case "altered fields and lengths" `Quick altered_fields_and_lengths;
    Alcotest.test_case "signed wrong versions" `Quick signed_wrong_versions;
    Alcotest.test_case "future and expiry" `Quick time_bounds;
    Alcotest.test_case "context and mode binding" `Quick context_binding;
    Alcotest.test_case "rotation and restart" `Quick rotation_and_restart;
    Alcotest.test_case "invalid entropy" `Quick invalid_entropy;
    Alcotest.test_case "client data extraction" `Quick client_data_extraction;
  ];
]
