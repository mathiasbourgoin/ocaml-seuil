module C = Seuil_channel_crypto
module K = Seuil_channel_keyfile

external key_close_calls : unit -> int = "seuil_channel_test_key_close_calls"
external io_faults : int -> unit = "seuil_channel_test_keyfile_io_faults"
external retire_failure : bool -> unit
  = "seuil_channel_test_keyfile_retire_failure"

external key_hold : C.key -> int = "seuil_channel_test_key_hold"
external key_hold_entered : unit -> bool
  = "seuil_channel_test_key_hold_entered"

external key_hold_release : unit -> unit
  = "seuil_channel_test_key_hold_release"

let get = function Ok value -> value | Error _ -> failwith "unexpected error"

let with_temp_file action =
  let path = Filename.temp_file "seuil-keyfile-" ".der" in
  Fun.protect ~finally:(fun () -> Sys.remove path) (fun () -> action path)

let open_rw path =
  Unix.openfile path [ Unix.O_CREAT; Unix.O_TRUNC; Unix.O_RDWR ] 0o600

let read_file path =
  let channel = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in channel) (fun () ->
      really_input_string channel (in_channel_length channel))

let write_file path contents =
  let channel = open_out_bin path in
  Fun.protect ~finally:(fun () -> close_out channel) (fun () ->
      output_string channel contents)

let retired key public =
  C.sender ~key ~recipient:public ~info:Bytes.empty = Error C.Retired

let generated_der () =
  with_temp_file (fun path ->
      let fd = open_rw path in
      let public = get (K.generate_to_fd fd) in
      Unix.close fd;
      (read_file path, public))

let find_substring haystack needle =
  let rec search offset =
    if offset + String.length needle > String.length haystack then None
    else if String.sub haystack offset (String.length needle) = needle then
      Some offset
    else search (offset + 1)
  in
  search 0

let expect_keyfile_error expected path =
  let fd = Unix.openfile path [ Unix.O_RDONLY ] 0 in
  let called = ref false in
  let result = K.with_key_fd fd (fun _ -> called := true; Ok ()) in
  ignore (Unix.fstat fd);
  Unix.close fd;
  assert (not !called);
  if result <> Error (K.Keyfile_error expected) then
    failwith "unexpected keyfile refusal category"

let child_generate key_path public_path =
  let fd = open_rw key_path in
  let public = get (K.generate_to_fd fd) in
  ignore (Unix.fstat fd);
  Unix.close fd;
  write_file public_path (Bytes.to_string public)

let child_roundtrip key_path public_path =
  let recipient_public = Bytes.of_string (read_file public_path) in
  let fd = Unix.openfile key_path [ Unix.O_RDONLY ] 0 in
  let result =
    K.with_key_fd fd (fun recipient_key ->
        let sender_key, sender_public = get (C.generate_key ()) in
        let sender, enc =
          get
            (C.sender ~key:sender_key ~recipient:recipient_public
               ~info:(Bytes.of_string "keyfile/fresh-process"))
        in
        let receiver =
          get
            (C.receiver ~key:recipient_key ~sender:sender_public ~enc
               ~info:(Bytes.of_string "keyfile/fresh-process"))
        in
        let plaintext = Bytes.of_string "fresh process\000\255" in
        let ciphertext = get (C.seal sender ~aad:Bytes.empty plaintext) in
        assert (get (C.open_ receiver ~aad:Bytes.empty ciphertext) = plaintext);
        assert (C.close sender = Ok ());
        assert (C.close receiver = Ok ());
        assert (C.close_key sender_key = Ok ());
        Ok ())
  in
  ignore (Unix.fstat fd);
  Unix.close fd;
  assert (result = Ok ())

let run_child arguments =
  let argv = Array.of_list (Sys.executable_name :: arguments) in
  let pid =
    Unix.create_process Sys.executable_name argv Unix.stdin Unix.stdout
      Unix.stderr
  in
  assert (Unix.waitpid [] pid = (pid, Unix.WEXITED 0))

let ordinary_tests () =
  with_temp_file (fun path ->
      let fd = open_rw path in
      ignore (Unix.write_substring fd "prefix" 0 6);
      let public = get (K.generate_to_fd fd) in
      assert (Bytes.length public = 65);
      ignore (Unix.fstat fd);
      Unix.close fd;
      let contents = read_file path in
      assert (String.sub contents 0 6 = "prefix");
      let callback_key = ref None in
      let fd = Unix.openfile path [ Unix.O_RDONLY ] 0 in
      assert (Unix.lseek fd 6 Unix.SEEK_SET = 6);
      let closes = key_close_calls () in
      assert (
        K.with_key_fd fd (fun key -> callback_key := Some key; Ok 17) = Ok 17);
      assert (key_close_calls () = closes + 1);
      ignore (Unix.fstat fd);
      Unix.close fd;
      assert (retired (Option.get !callback_key) public);
      assert (C.public_point (Option.get !callback_key) = Error C.Retired));
  let der, encoded_public = generated_der () in
  with_temp_file (fun path ->
      write_file path der;
      let fd = Unix.openfile path [ Unix.O_RDONLY ] 0 in
      let retained = ref None in
      let result =
        K.with_key_fd fd (fun key ->
            retained := Some key;
            let derived = get (C.public_point key) in
            assert (derived = encoded_public);
            let wrong = Bytes.copy encoded_public in
            Bytes.set wrong 64 (Char.chr (Char.code (Bytes.get wrong 64) lxor 1));
            assert (derived <> wrong);
            assert (Bytes.length derived <> 64);
            let holder = Domain.spawn (fun () -> assert (key_hold key = 0)) in
            while not (key_hold_entered ()) do
              Domain.cpu_relax ()
            done;
            let while_held = C.public_point key in
            key_hold_release ();
            Domain.join holder;
            assert (while_held = Error C.Busy);
            assert (get (C.public_point key) = encoded_public);
            Ok derived)
      in
      ignore (Unix.fstat fd);
      Unix.close fd;
      assert (result = Ok encoded_public);
      assert (C.public_point (Option.get !retained) = Error C.Retired));
  with_temp_file (fun path ->
      write_file path der;
      let retained = ref None in
      let fd = Unix.openfile path [ Unix.O_RDONLY ] 0 in
      let closes = key_close_calls () in
      assert (
        K.with_key_fd fd (fun key -> retained := Some key; Error `Callback)
        = Error (K.Callback_error `Callback));
      assert (key_close_calls () = closes + 1);
      Unix.close fd;
      let _, public = get (C.generate_key ()) in
      assert (retired (Option.get !retained) public));
  with_temp_file (fun path ->
      write_file path der;
      let retained = ref None in
      let fd = Unix.openfile path [ Unix.O_RDONLY ] 0 in
      let marker = Failure "callback marker" in
      let closes = key_close_calls () in
      let raised =
        try
          ignore
            (K.with_key_fd fd (fun key ->
                 retained := Some key;
                 raise marker));
          false
        with exn -> exn == marker
      in
      assert (key_close_calls () = closes + 1);
      ignore (Unix.fstat fd);
      Unix.close fd;
      assert raised;
      let _, public = get (C.generate_key ()) in
      assert (retired (Option.get !retained) public));
  List.iter
    (fun contents ->
      with_temp_file (fun path ->
          write_file path contents;
          expect_keyfile_error K.Invalid_encoding path))
    [ ""; "not DER"; "\x30\x01\x00";
      String.sub der 0 (String.length der - 1); der ^ "x" ];
  with_temp_file (fun path ->
      write_file path "\x30\x82\x10\x00";
      expect_keyfile_error K.Bound_exceeded path);
  with_temp_file (fun path ->
      let _, other_public = generated_der () in
      let offset =
        Option.get (find_substring der (Bytes.to_string encoded_public))
      in
      let mismatched = Bytes.of_string der in
      Bytes.blit other_public 0 mismatched offset 65;
      write_file path (Bytes.to_string mismatched);
      expect_keyfile_error K.Wrong_key path);
  with_temp_file (fun path ->
      let command =
        Printf.sprintf
          "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -outform DER -out %s 2>/dev/null"
          (Filename.quote path)
      in
      assert (Sys.command command = 0);
      expect_keyfile_error K.Wrong_key path);
  with_temp_file (fun path ->
      let command =
        Printf.sprintf
          "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -outform DER -out %s 2>/dev/null"
          (Filename.quote path)
      in
      assert (Sys.command command = 0);
      expect_keyfile_error K.Wrong_key path);
  with_temp_file (fun path ->
      write_file path der;
      let write_only = Unix.openfile path [ Unix.O_WRONLY ] 0 in
      assert (
        K.with_key_fd write_only (fun _ -> Ok ())
        = Error (K.Keyfile_error K.Io_error));
      ignore (Unix.fstat write_only);
      Unix.close write_only;
      let read_only = Unix.openfile path [ Unix.O_RDONLY ] 0 in
      assert (K.generate_to_fd read_only = Error K.Io_error);
      ignore (Unix.fstat read_only);
      Unix.close read_only);
  with_temp_file (fun path ->
      let fd = open_rw path in
      io_faults 12;
      let public = get (K.generate_to_fd fd) in
      io_faults 0;
      assert (Bytes.length public = 65);
      ignore (Unix.lseek fd 0 Unix.SEEK_SET);
      io_faults 3;
      assert (K.with_key_fd fd (fun _ -> Ok ()) = Ok ());
      io_faults 0;
      Unix.close fd);
  let stream_case ~trailing descriptor writer =
    let retained = ref None in
    let closes = key_close_calls () in
    let result =
      K.with_key_fd descriptor (fun key -> retained := Some key; Ok ())
    in
    ignore (Unix.fstat descriptor);
    if trailing then assert (result = Error (K.Keyfile_error K.Invalid_encoding))
    else (
      assert (result = Ok ());
      assert (key_close_calls () = closes + 1));
    Unix.close descriptor;
    Unix.close writer
  in
  let read_end, write_end = Unix.pipe () in
  ignore (Unix.write_substring write_end der 0 (String.length der));
  stream_case ~trailing:false read_end write_end;
  let read_end, write_end = Unix.pipe () in
  ignore (Unix.write_substring write_end (der ^ "x") 0 (String.length der + 1));
  stream_case ~trailing:true read_end write_end;
  let left, right = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  ignore (Unix.write_substring right der 0 (String.length der));
  stream_case ~trailing:false left right;
  let left, right = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  ignore (Unix.write_substring right (der ^ "x") 0 (String.length der + 1));
  stream_case ~trailing:true left right;
  with_temp_file (fun path ->
      Sys.remove path;
      Unix.mkfifo path 0o600;
      let fifo = Unix.openfile path [ Unix.O_RDWR ] 0 in
      ignore (Unix.write_substring fifo der 0 (String.length der));
      assert (K.with_key_fd fifo (fun _ -> Ok ()) = Ok ());
      ignore (Unix.fstat fifo);
      Unix.close fifo);
  with_temp_file (fun path ->
      Sys.remove path;
      Unix.mkfifo path 0o600;
      let fifo = Unix.openfile path [ Unix.O_RDWR ] 0 in
      ignore (Unix.write_substring fifo (der ^ "x") 0 (String.length der + 1));
      assert (
        K.with_key_fd fifo (fun _ -> Ok ())
        = Error (K.Keyfile_error K.Invalid_encoding));
      ignore (Unix.fstat fifo);
      Unix.close fifo);
  let read_end, write_end = Unix.pipe () in
  let writer =
    Domain.spawn (fun () ->
        for offset = 0 to String.length der - 1 do
          ignore (Unix.write_substring write_end der offset 1)
        done)
  in
  assert (K.with_key_fd read_end (fun _ -> Ok ()) = Ok ());
  Domain.join writer;
  ignore (Unix.fstat read_end);
  Unix.close read_end;
  Unix.close write_end;
  with_temp_file (fun path ->
      write_file path der;
      let fd = Unix.openfile path [ Unix.O_RDONLY ] 0 in
      let retained = ref None in
      let closes = key_close_calls () in
      retire_failure true;
      assert (
        K.with_key_fd fd (fun key -> retained := Some key; Ok ())
        = Error (K.Keyfile_error K.Retirement_failed));
      retire_failure false;
      assert (key_close_calls () = closes + 1);
      let _, public = get (C.generate_key ()) in
      assert (retired (Option.get !retained) public);
      Unix.close fd);
  with_temp_file (fun key_path ->
      with_temp_file (fun public_path ->
          run_child [ "--generate"; key_path; public_path ];
          assert (String.length (read_file public_path) = 65);
          run_child [ "--roundtrip"; key_path; public_path ]));
  print_endline "KEYFILE_PKCS8_FRESH_PROCESS_RETIREMENT_REFUSAL_PASS"

let () =
  match Array.to_list Sys.argv with
  | [ _; "--generate"; key_path; public_path ] ->
      child_generate key_path public_path
  | [ _; "--roundtrip"; key_path; public_path ] ->
      child_roundtrip key_path public_path
  | [ _ ] -> ordinary_tests ()
  | _ -> invalid_arg "keyfile test arguments"
