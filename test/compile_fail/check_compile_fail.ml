(* The compile-fail driver. Thin on purpose: everything it decides is decided
   in [Fixture], which the suite exercises directly; what this program adds is
   the command line and the exit codes the dune rules are written against.

   It never raises. Every failure it can meet is a value out of [Fixture] —
   a file that cannot be read, a fixture with no forbidden line, a compiler
   that cannot be started or that was killed before it judged — and each ends
   in [unusable]: a message under this program's name on standard error and
   exit code [Fixture.exit_unusable], which no rule accepts. The suite drives
   every one of those cases against this binary. *)

open Seuil_compile_fail

let usage =
  "usage:\n\
  \  check_compile_fail.exe control FIXTURE\n\
  \  check_compile_fail.exe compile --compiler OCAMLC --against LIBRARY SOURCE\n\
  \  check_compile_fail.exe judge FIXTURE OBSERVED"

let unusable message =
  prerr_endline ("check_compile_fail: " ^ message);
  exit Fixture.exit_unusable

let fixture path =
  match Fixture.read path with
  | Error message -> unusable ("cannot read the fixture: " ^ message)
  | Ok text -> (
    match Fixture.forbidden ~file:path text with
    | Error unreadable -> unusable (Fixture.unreadable_message unreadable)
    | Ok forbidden -> (text, forbidden))

let control path =
  let text, forbidden = fixture path in
  print_string (Fixture.control forbidden text);
  exit Fixture.exit_compiled

(* [--against] names the shipped interface, as a file dune resolved
   (%{lib:seuil:seuil.cmi}) or as the directory holding it; the compiler
   wants the directory. *)
let include_directory against =
  if Sys.file_exists against && Sys.is_directory against then against
  else Filename.dirname against

let compile ~compiler ~against source =
  if not (Sys.file_exists source) then
    unusable ("no such source file: " ^ source);
  (* Dune's package build can request colored compiler diagnostics even when
     stdout is captured. Keep the fixture protocol independent of ANSI codes. *)
  Unix.putenv "OCAML_COLOR" "never";
  match
    Fixture.compile ~compiler ~against:(include_directory against) source
  with
  | Error message -> unusable ("the compiler could not be run: " ^ message)
  | Ok (Fixture.Exited 0, output) ->
    print_string output;
    exit Fixture.exit_compiled
  | Ok (Fixture.Exited _, output) ->
    print_string output;
    exit Fixture.exit_refused
  | Ok (Fixture.Signaled signal, output) ->
    (* The compiler judged nothing: whatever it wrote before dying goes where
       the reason goes, and the exit code is the one no rule accepts. *)
    prerr_string output;
    unusable
      (Printf.sprintf
         "the compiler %s was killed by %s before it judged %s" compiler
         (Fixture.signal_name signal) source)

let judge fixture_path observed_path =
  let _, forbidden = fixture fixture_path in
  match Fixture.read observed_path with
  | Error message -> unusable ("cannot read the captured output: " ^ message)
  | Ok observed -> (
    match Fixture.judge ~file:fixture_path forbidden ~compiled:false observed with
    | Fixture.Refused_as_expected -> exit 0
    | verdict ->
      prerr_endline (Fixture.verdict_message ~file:fixture_path verdict);
      prerr_string observed;
      exit 1)

let () =
  match Array.to_list Sys.argv with
  | [ _; "control"; path ] -> control path
  | [ _; "compile"; "--compiler"; compiler; "--against"; against; source ] ->
    compile ~compiler ~against source
  | [ _; "judge"; fixture_path; observed_path ] -> judge fixture_path observed_path
  | _ -> unusable usage
