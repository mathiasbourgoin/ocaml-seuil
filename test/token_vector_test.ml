module Token = Seuil_id_client.Token_v1

let expect label value = if not value then failwith label

let raw_hex value =
  expect "hex byte count" (String.length value mod 2 = 0);
  String.init (String.length value / 2) (fun index ->
      let byte = String.sub value (index * 2) 2 in
      Char.chr (int_of_string ("0x" ^ byte)))

let key text =
  match String.split_on_char ':' text with
  | kid :: public :: issuer_parts when issuer_parts <> [] ->
      let issuer = String.concat ":" issuer_parts in
      let key = match Token.trusted_key ~issuer (raw_hex public) with
        | Ok key -> key | Error _ -> failwith "vector key rejected" in
      expect "vector kid matches derived kid" (Token.kid key = raw_hex kid);
      key
  | _ -> failwith "malformed vector key"

let vectors () =
  let path = "../conformance/token-v1-vectors.txt" in
  let channel = open_in path in
  Fun.protect ~finally:(fun () -> close_in channel) (fun () ->
      let rec read acc = match input_line channel with
        | line when line = "" || line.[0] = '#' -> read acc
        | line -> read (line :: acc)
        | exception End_of_file -> List.rev acc
      in read [])

let () =
  let accepted = ref 0 and denied = ref 0 in
  let all = vectors () in
  expect "complete checked-in vector set" (List.length all = 87);
  List.iter
    (fun line ->
      match String.split_on_char ' ' line with
      | [ name; outcome; now; audience; keys; _claims; token ] ->
          let keys = if keys = "-" then []
            else List.map key (String.split_on_char ',' keys) in
          let actual = Token.verify ~keys ~audience ~now:(int_of_string now) token in
          if outcome = "accepted" then (
            incr accepted;
            match actual with
            | Ok claims ->
                expect (name ^ ": audience") (claims.aud = audience);
                expect (name ^ ": subject") (claims.sub <> "")
            | Error error ->
                failwith (name ^ ": accepted vector denied as " ^ Token.string_of_denial error))
          else (
            incr denied;
            match actual with
            | Error error ->
                expect (name ^ ": denial class")
                  (Token.string_of_denial error = outcome)
            | Ok _ -> failwith (name ^ ": refused vector accepted"))
      | _ -> failwith "malformed token vector")
    all;
  expect "accepted control vectors" (!accepted > 0);
  expect "refusal vectors" (!denied > 0)

let read_file path =
  let channel = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in channel) (fun () ->
      really_input_string channel (in_channel_length channel))

let () =
  let rows =
    String.split_on_char '\n'
      (read_file "../conformance/token-v1-manifest.txt")
    |> List.filter (fun line -> line <> "" && line.[0] <> '#')
  in
  expect "four manifest entries" (List.length rows = 4);
  List.iter
    (fun row ->
      match String.split_on_char ' ' row with
      | [ expected; path ] ->
          let actual =
            Digestif.SHA256.(to_hex (digest_string (read_file ("../" ^ path))))
          in
          expect (path ^ ": manifest digest") (actual = expected)
      | _ -> failwith "malformed token manifest row")
    rows
