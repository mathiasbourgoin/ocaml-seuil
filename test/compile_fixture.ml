(* Type-checking consumer fixtures against the library dune built, so that a
   compile-fail claim is read off a compiler rather than asserted. *)

let resolve_library_include_directory () =
  let root = Support.repository_path "." in
  let build =
    match Sys.getenv_opt "DUNE_BUILD_DIR" with
    | None | Some "" -> Filename.concat root "_build"
    | Some path when Filename.is_relative path -> Filename.concat root path
    | Some path -> path
  in
  let path = Filename.concat build "default/lib/.seuil.objs/byte" in
  let valid =
    try
      (Unix.stat path).Unix.st_kind = Unix.S_DIR
      && (Unix.stat (Filename.concat path "seuil.cmi")).Unix.st_kind
         = Unix.S_REG
    with Unix.Unix_error _ -> false
  in
  if valid then Ok (Unix.realpath path) else Error path

let library_include_directory () =
  match resolve_library_include_directory () with
  | Ok path -> path
  | Error path ->
      Alcotest.failf
        "the compiled interface of lib/ is not at %s: the fixtures have \
         nothing to compile against"
        path

let compiler () =
  match Seuil_guard.Probe.(which real_environment "ocamlc") with
  | Some path -> path
  | None ->
      Alcotest.fail
        "no ocamlc on PATH: the compile-fail fixtures cannot be judged (the \
         switch guard reports which switch is resolved)"

(* Run bytecode fixtures through the runtime resolved beside the compiler.
   This also works when a switch has moved since the executable was built. *)
let runtime () =
  match Seuil_guard.Probe.(which real_environment "ocamlrun") with
  | Some path -> path
  | None ->
      Alcotest.fail
        "no ocamlrun on PATH: a compiled bytecode fixture cannot be executed"

let run_bytecode executable arguments =
  Support.run (runtime ()) (executable :: arguments)

(* The library's own dependencies, as [ocamlfind] names them. A fixture build
   of [lib/] is a build of the same sources against the same packages, so the
   packages are read from one place here rather than spelled out at each call
   site and left to drift from [lib/dune]. *)
let packages =
  "digestif.c,kdf.pbkdf,mirage-crypto-rng,mirage-crypto-rng.unix,mirage-crypto-ec"

let findlib () =
  match Seuil_guard.Probe.(which real_environment "ocamlfind") with
  | Some path -> path
  | None ->
      Alcotest.fail
        "no ocamlfind on PATH: a fixture build of the library cannot resolve \
         the packages it depends on (the switch guard reports which switch is \
         resolved)"

let compile ?include_directory ?packages source =
  let include_directory =
    match include_directory with
    | Some directory -> directory
    | None -> library_include_directory ()
  in
  Support.with_fixture (fun directory ->
      let unit = Filename.concat directory "consumer.ml" in
      Support.write_file unit source;
      let output = Filename.concat directory "consumer.cmo" in
      match packages with
      | None ->
          Support.run (compiler ())
            [ "-c"; "-w"; "-a"; "-I"; include_directory; "-o"; output; unit ]
      | Some packages ->
          Support.run (findlib ())
            [
              "ocamlc";
              "-package";
              packages;
              "-c";
              "-w";
              "-a";
              "-I";
              include_directory;
              "-o";
              output;
              unit;
            ])

let accepts ?include_directory ?packages name source =
  match compile ?include_directory ?packages source with
  | 0, _ -> ()
  | code, output ->
      Alcotest.failf
        "%s: the control fixture must compile, so that its rejected twin is \
         refused for the substitution and not for a defect of its own; ocamlc \
         exited %d:\n\
         %s"
        name code output

let rejects ?include_directory ?packages name source ~expecting =
  match compile ?include_directory ?packages source with
  | 0, _ ->
      Alcotest.failf
        "%s: the fixture compiled, so the type it was supposed to be refused \
         by accepted it"
        name
  | _, output ->
      Support.check_contains
        (Printf.sprintf "%s: refused, but not for the expected reason" name)
        ~needle:expecting output
