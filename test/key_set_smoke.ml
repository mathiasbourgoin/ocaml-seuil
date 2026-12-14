module Key_set = Seuil_id_client.Key_set_v1
module Token = Seuil_id_client.Token_v1

let expect label value = if not value then failwith label

let raw_hex value =
  String.init (String.length value / 2) (fun i ->
      Char.chr (int_of_string ("0x" ^ String.sub value (2 * i) 2)))

let uint64 value =
  String.init 8 (fun i -> Char.chr ((value lsr (8 * (7 - i))) land 0xff))

let field tag value =
  String.make 1 (Char.chr tag)
  ^ String.make 1 (Char.chr (String.length value)) ^ value

let issuer = "https://id.example"

let public_key =
  raw_hex "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

let key_record =
  match Token.trusted_key ~issuer public_key with
  | Error _ -> failwith "RFC 8032 public key refused"
  | Ok key -> Token.kid key ^ public_key ^ "\x01"

let bytes ~generation ~deadline =
  Key_set.prefix ^ field 1 issuer ^ field 2 (uint64 generation)
  ^ field 3 (uint64 deadline) ^ field 4 key_record

let entry kind owner mode : Key_set.entry = { kind; owner; mode }

let opened bytes : Key_set.opened =
  {
    directories = [ entry Directory 0 0o755 ];
    file = entry Regular 0 0o644;
    bytes;
  }

let load ~persisted ~now bytes = Key_set.load ~persisted ~now (opened bytes)

let accepted, persisted =
  match load ~persisted:Key_set.nothing_persisted ~now:100
          (bytes ~generation:1 ~deadline:1000) with
  | Error denial ->
    failwith ("valid key set refused: " ^ Key_set.string_of_denial denial)
  | Ok result -> result

let () =
  expect "issuer" (Key_set.issuer accepted = issuer);
  expect "generation" (Key_set.generation accepted = 1);
  expect "one key" (List.length (Key_set.keys accepted) = 1);
  expect "expires at deadline"
    (load ~persisted:Key_set.nothing_persisted ~now:1000
       (bytes ~generation:1 ~deadline:1000) = Error Key_set.Key_set_expired);
  let newer = bytes ~generation:2 ~deadline:1000 in
  let _, persisted_newer =
    match load ~persisted ~now:100 newer with
    | Ok value -> value
    | Error _ -> failwith "new generation refused"
  in
  expect "generation rollback"
    (load ~persisted:persisted_newer ~now:100
       (bytes ~generation:1 ~deadline:1000) = Error Key_set.Generation_rollback);
  expect "generation reuse with changed bytes"
    (load ~persisted ~now:100
       (bytes ~generation:1 ~deadline:2000) = Error Key_set.Generation_reused);
  expect "untrusted owner"
    (Key_set.load ~persisted:Key_set.nothing_persisted ~now:100
       { (opened newer) with file = entry Regular 1000 0o644 }
     = Error Key_set.Untrusted_key_set_file);
  expect "relative path"
    (Key_set.open_file "relative-key-set" = Error Key_set.Relative_path);
  let target = Filename.temp_file "seuil-key-set-" ".bin" in
  let link = target ^ ".link" in
  Fun.protect
    ~finally:(fun () ->
      (try Unix.unlink link with Unix.Unix_error _ -> ());
      (try Unix.unlink target with Unix.Unix_error _ -> ()))
    (fun () ->
      Unix.symlink target link;
      match Key_set.open_file link with
      | Ok { file = { kind = Symbolic_link; _ }; _ } -> ()
      | _ -> failwith "symbolic link was followed")
