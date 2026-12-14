module C = Seuil_channel_crypto

let hex s =
  Bytes.init
    (String.length s / 2)
    (fun i -> Char.chr (int_of_string ("0x" ^ String.sub s (2 * i) 2)))

let secret =
  hex "1120ac99fb1fccc1e8230502d245719d1b217fe20505c7648795139d177f0de9"

let receiver_secret =
  hex "d929ab4be2e59f6954d6bedd93e638f02d4046cef21115b00cdda2acb2a4440e"

let sender_public =
  hex
    "04a817a0902bf28e036d66add5d544cc3a0457eab150f104285df1e293b5c10eef8651213e43d9cd9086c80b309df22cf37609f58c1127f7607e85f210b2804f73"

let receiver_public =
  hex
    "04423e363e1cd54ce7b7573110ac121399acbc9ed815fae03b72ffbd4c18b01836835c5a09513f28fc971b7266cfde2e96afe84bb0f266920e82c4f53b36e1a78d"

let info = Bytes.of_string "native qualification"

(* RFC 9180 test-vectors-5f503c5.json, Auth/P-256/HKDF-SHA256/AES-128-GCM,
   first encryption. The complete source fixture has SHA-256
   61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6. *)
let rfc_info = hex "4f6465206f6e2061204772656369616e2055726e"

let rfc_enc =
  hex
    "042224f3ea800f7ec55c03f29fc9865f6ee27004f818fcbdc6dc68932c1e52e15b79e264a98f2c535ef06745f3d308624414153b22c7332bc1e691cb4af4d53454"

let rfc_aad = hex "436f756e742d30"

let rfc_ciphertext =
  hex
    "82ffc8c44760db691a07c5627e5fc2c08e7a86979ee79b494a17cc3405446ac2bdb8f265db4a099ed3289ffe19"

let rfc_plaintext =
  hex "4265617574792069732074727574682c20747275746820626561757479"

let get = function
  | Ok x -> x
  | Error _ -> failwith "unexpected fixed-category engine error"

let as_hex bytes =
  String.concat ""
    (List.init (Bytes.length bytes) (fun i ->
         Printf.sprintf "%02x" (Char.code (Bytes.get bytes i))))

let sender_key () = get (C.key_pair ~secret ~public:sender_public)

let recipient_key () =
  get (C.key_pair ~secret:receiver_secret ~public:receiver_public)

let () =
  if Array.length Sys.argv = 2 then
    let info = hex "4f6465206f6e2061204772656369616e2055726e" in
    if Sys.argv.(1) = "seal" then (
      let s, enc =
        get (C.sender ~key:(sender_key ()) ~recipient:receiver_public ~info)
      in
      let pt = Bytes.of_string "OCaml to Chrome\n\000\255\128" in
      let aad =
        Bytes.of_string "qualification/direction=runner-to-client/epoch=1"
      in
      let ct = get (C.seal s ~aad pt) in
      List.iter (fun x -> print_endline (as_hex x)) [ enc; ct; pt; aad ];
      assert (C.close s = Ok ());
      exit 0)
    else if Sys.argv.(1) = "open" then (
      let enc = hex (read_line ()) in
      let ct = hex (read_line ()) in
      let pt = hex (read_line ()) in
      let aad = hex (read_line ()) in
      let make sender context =
        get (C.receiver ~key:(recipient_key ()) ~sender ~enc ~info:context)
      in
      let r = make sender_public info in
      assert (get (C.open_ r ~aad ct) = pt);
      let altered = Bytes.copy ct in
      Bytes.set altered 0 (Char.chr (Char.code (Bytes.get altered 0) lxor 1));
      assert (
        C.open_ (make sender_public info) ~aad altered
        = Error C.Authentication_failed);
      assert (
        C.open_ (make sender_public info) ~aad:(Bytes.of_string "wrong") ct
        = Error C.Authentication_failed);
      assert (
        C.open_ (make sender_public (Bytes.of_string "wrong")) ~aad ct
        = Error C.Authentication_failed);
      assert (
        C.open_ (make receiver_public info) ~aad ct
        = Error C.Authentication_failed);
      assert (C.close r = Ok ());
      print_endline "CHROME_TO_OCAML_NATIVE_PASS";
      exit 0)
    else failwith "unknown test operation"

let () =
  let rfc_receiver =
    get
      (C.receiver ~key:(recipient_key ()) ~sender:sender_public ~enc:rfc_enc
         ~info:rfc_info)
  in
  assert (get (C.open_ rfc_receiver ~aad:rfc_aad rfc_ciphertext) = rfc_plaintext);
  assert (C.close rfc_receiver = Ok ());
  let invalid = Bytes.make 32 '\000' in
  assert (
    C.key_pair ~secret:invalid ~public:receiver_public = Error C.Invalid_key);
  assert (C.key_pair ~secret ~public:receiver_public = Error C.Invalid_key);
  let generated, public = get (C.generate_key ()) in
  assert (Bytes.length public = 65);
  assert (get (C.public_point generated) = public);
  let imported = sender_key () in
  let owned, owned_enc = get (C.sender ~key:imported ~recipient:public ~info) in
  assert (C.close_key imported = Ok ());
  assert (C.close_key imported = Ok ());
  assert (C.sender ~key:imported ~recipient:public ~info = Error C.Retired);
  Gc.full_major ();
  let generated_receiver =
    get (C.receiver ~key:generated ~sender:sender_public ~enc:owned_enc ~info)
  in
  assert (C.close_key generated = Ok ());
  assert (C.public_point generated = Error C.Retired);
  let owned_payload =
    Bytes.of_string "key-close is not context-close\000\255\128"
  in
  let owned_ct = get (C.seal owned ~aad:Bytes.empty owned_payload) in
  assert (
    get (C.open_ generated_receiver ~aad:Bytes.empty owned_ct) = owned_payload);
  assert (C.close owned = Ok ());
  assert (C.close generated_receiver = Ok ());
  let s, enc =
    get (C.sender ~key:(sender_key ()) ~recipient:receiver_public ~info)
  in
  let r =
    get (C.receiver ~key:(recipient_key ()) ~sender:sender_public ~enc ~info)
  in
  let payload = Bytes.of_string "native\n\000\255\128" in
  let aad = Bytes.of_string "bound direction" in
  let ct = get (C.seal s ~aad payload) in
  Gc.full_major ();
  assert (get (C.open_ r ~aad ct) = payload);
  let wrong =
    get (C.receiver ~key:(recipient_key ()) ~sender:receiver_public ~enc ~info)
  in
  assert (C.open_ wrong ~aad ct = Error C.Authentication_failed);
  assert (C.open_ wrong ~aad ct = Error C.Retired);
  assert (
    C.sender ~key:(sender_key ()) ~recipient:receiver_public
      ~info:(Bytes.make 1025 '\000')
    = Error C.Bound_exceeded);
  assert (
    C.seal s ~aad:(Bytes.make 65537 '\000') payload = Error C.Bound_exceeded);
  assert (C.seal s ~aad (Bytes.make 65537 '\000') = Error C.Bound_exceeded);
  assert (
    C.open_ r ~aad (Bytes.make 65553 '\000') = Error C.Bound_exceeded);
  assert (C.close s = Ok ());
  assert (C.close s = Ok ());
  assert (C.seal s ~aad payload = Error C.Retired);
  Gc.full_major ();
  assert (C.open_ r ~aad ct = Error C.Authentication_failed);
  assert (C.open_ r ~aad ct = Error C.Retired);
  let shared, _ =
    get (C.sender ~key:(sender_key ()) ~recipient:receiver_public ~info)
  in
  let busy = Atomic.make 0 in
  let domains =
    Array.init 8 (fun _ ->
        Domain.spawn (fun () ->
            for _ = 1 to 100 do
              match C.seal shared ~aad (Bytes.make 65536 '\000') with
              | Ok _ -> ()
              | Error C.Busy -> Atomic.incr busy
              | Error _ -> failwith "unexpected concurrent result"
            done))
  in
  Array.iter Domain.join domains;
  assert (Atomic.get busy > 0);
  assert (C.close shared = Ok ());
  for _ = 1 to 100 do
    ignore
      (get (C.sender ~key:(sender_key ()) ~recipient:receiver_public ~info))
  done;
  Gc.full_major ();
  Gc.full_major ();
  print_endline
    "NATIVE_BOUNDARY_BYTES_GC_RETIRE_DOUBLE_CLOSE_BOUNDS_AUTH_BUSY_PASS"
