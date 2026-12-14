(* The mutation harness on the command line — what CI runs, and what an
 * auditor runs by hand.
 *
 *   check_mutation.exe --tier per-change|full [--project DIR]
 *       [--test-alias ALIAS]
 *       [--minimum-score PERCENT]
 *   check_mutation.exe --self-check
 *   check_mutation.exe --audit [--project DIR] [--test-alias ALIAS]
 *
 * The full tier evaluates the generated mutants and prints a classified
 * report. The per-change tier runs precise named source-removal proofs when
 * no guarantee credits an arbitrary generated-mutant kill. Only per-change
 * has a measured ceiling; the full tier is deliberately unbounded.
 *
 * --self-check builds a throwaway project carrying the same instrumentation
 * stanza as lib/ and requires a real classified report out of it: this is the
 * criterion "the tool is run over a trivial module and produces a mutant
 * report rather than a build or instrumentation error", run as a command
 * instead of described in a document.
 *
 * --audit is the manual
 * pre-release audit, run by a human and never by CI, over the complete
 * generated-mutant surface with no ceiling. It fails on any uncovered
 * module-keyed guarantee, and
 * additionally on any surviving mutant with no written reason recorded in
 * Seuil_mutation.Equivalence. *)

open Seuil_mutation

exception Command_failure

let out text =
  if not (Cli_output.write Unix.stdout text) then (
    ignore (Cli_output.write Unix.stderr "mutation output unavailable\n");
    (* [self_check] owns a temporary project under [Fun.protect]. *)
    raise Command_failure)

let out_line text = out (text ^ "\n")

let err_line text =
  ignore (Cli_output.write Unix.stderr (text ^ "\n"))

let outf format = Printf.ksprintf out format

let mutaml_environment = [ ("MUTAML_MUT_RATE", "100"); ("MUTAML_SEED", "42") ]

let die message =
  err_line message;
  raise Command_failure

let dune () =
  match Seuil_guard.Probe.which Seuil_guard.Probe.real_environment "dune" with
  | Some path -> path
  | None -> die "no dune on PATH"

let rec remove_tree path =
  match Unix.lstat path with
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> ()
  | { Unix.st_kind = Unix.S_DIR; _ } ->
    Array.iter (fun e -> remove_tree (Filename.concat path e)) (Sys.readdir path);
    Unix.rmdir path
  | _ -> Unix.unlink path

let write path content =
  let oc = open_out_bin path in
  Fun.protect ~finally:(fun () -> close_out oc) (fun () -> output_string oc content)

let bounded_or_die = function
  | Ok value -> value
  | Error error -> die (Harness.execution_error_message error)

let instrumented_build_with_deadline ?deadline ~dune ~project () =
  (* The mutant name is immaterial to the discovery build: the instrumented
     module carries every mutation and selects one at run time. *)
  match deadline with
  | None ->
    Harness.dune_runner ~dune ~project ~env:mutaml_environment Harness.Build ""
  | Some deadline ->
    Harness.dune_runner_bounded ~deadline ~dune ~project ~env:mutaml_environment
      Harness.Build "" |> bounded_or_die

let instrumented_build ~dune ~project =
  instrumented_build_with_deadline ~dune ~project ()

(* Evaluate every mutant of [project], timed. *)
let evaluate_with_deadline ?deadline ?started ?(scope = Harness.Whole_project)
    ~dune ~project ~mutants () =
  let started = Option.value started ~default:(Unix.gettimeofday ()) in
  let evaluations =
    match deadline with
    | None ->
      let runner = Harness.dune_runner_with_scope ~scope ~dune ~project ~env:mutaml_environment in
      Harness.evaluate_all ~runner mutants
    | Some deadline ->
      let runner =
        Harness.dune_runner_bounded_with_scope ~scope ~deadline ~dune ~project ~env:mutaml_environment
      in
      Harness.evaluate_all_bounded ~runner mutants |> bounded_or_die
  in
  let elapsed = Unix.gettimeofday () -. started in
  (evaluations, elapsed)

let evaluate_with_scope ~scope ~dune ~project ~mutants =
  evaluate_with_deadline ~scope ~dune ~project ~mutants ()

let evaluate ~dune ~project ~mutants =
  evaluate_with_scope ~scope:Harness.Whole_project ~dune ~project ~mutants

let report_of evaluations =
  match Report.of_evaluations evaluations with
  | Ok report -> report
  | Error e -> die (Outcome.error_message e)

(* No mutant is two different situations and only one of them is a defect.
   If dune kept no preprocessed source at all, the instrumentation never ran
   and the report would be a report about nothing. If it kept some and none
   carries a mutation, the ppx ran and its operators found no expression to
   change — which is the true state of a library holding one constant, and
   not something to fail a nightly job over. *)
type discovery = Mutants of string list | Nothing_to_mutate | Not_instrumented

let discover ~project =
  let build_context = Filename.concat project "_build/default" in
  match Harness.discover ~build_context with
  | Ok mutants -> Mutants mutants
  | Error _ ->
    if Harness.instrumented_sources ~build_context = [] then Not_instrumented
    else Nothing_to_mutate

let mutants_or_die ~project =
  match discover ~project with
  | Mutants mutants -> mutants
  | Nothing_to_mutate -> []
  | Not_instrumented ->
    die
      (Printf.sprintf
         "%s was built with no instrumentation at all: dune kept no \
          preprocessed source, so the mutation backend never ran"
         project)

(* --- the tiers ----------------------------------------------------------- *)

let of_the_mutated_surface mutants =
  let surface = Guarantee.mutated_surface Guarantee.mapping in
  List.filter
    (fun mutant -> List.mem (Report.module_of_mutant mutant) surface)
    mutants

let run_tier_with_scope ?minimum_score ~scope tier ~project =
  let started = Unix.gettimeofday () in
  let deadline =
    match Tier.ceiling_seconds tier with
    | None -> None
    | Some seconds ->
      match Harness.deadline_after ~seconds with
      | Ok deadline -> Some deadline
      | Error message -> die message
  in
  let dune = dune () in
  if instrumented_build_with_deadline ?deadline ~dune ~project () <> 0 then
    die
      (Printf.sprintf
         "the instrumented build of %s failed: run `dune build \
          --instrument-with mutaml` to see why"
         project);
  (* Said plainly rather than passed over: a guarantee no module carries yet
     is unproven, and it is listed in full so the absence is visible in the
     log of every run and not only in the run that finally fails on it. *)
  let report_outstanding () =
    match Tier.outstanding Guarantee.mapping with
    | [] -> ()
    | outstanding ->
      out_line
        "per-change mutation gate: these invariants remain unproven because \
         no module in this repository carries them yet:";
      List.iter
        (fun g ->
          out_line
            ("  - " ^ Guarantee.coverage_failure_message (Guarantee.Unmapped g)))
        outstanding
  in
  (* And said plainly too: a guarantee no value mutation can express is not
     covered by this run and is not counted by it. Printing what proves it
     instead is the difference between a gate that reports what it measured
     and one that reports an invariant proven on the strength of kills in
     unrelated code. *)
  let report_structural () =
    match Tier.structurally_proven Guarantee.mapping with
    | [] -> ()
    | structural ->
      out_line
        "per-change mutation gate: these invariants are proven elsewhere, and \
         nothing this run kills is evidence about them:";
      List.iter
        (fun (guarantee, names) ->
          out_line ("  - " ^ Guarantee.structural_message guarantee names))
        structural
  in
  (* A value guarantee is credited only by its own named source removal,
     never by another mutation in the same large module. *)
  let report_driven () =
    match Tier.driven_proven Guarantee.mapping with
    | [] -> ()
    | driven ->
      out_line
        "per-change mutation gate: these invariants have independent named \
         source removals; no unrelated generated kill is credited for them:";
      List.iter
        (fun (guarantee, names) ->
          out_line ("  - " ^ Guarantee.driven_message guarantee names))
        driven
  in
  if tier = Tier.Per_change then report_outstanding ();
  if tier = Tier.Per_change then report_structural ();
  if tier = Tier.Per_change then report_driven ();
  if tier = Tier.Per_change && Tier.nothing_to_mutate Guarantee.mapping then begin
    (match minimum_score with
     | Some _ ->
       die "--minimum-score requires a generated-mutant report; use --tier full"
     | None -> ());
    out_line
      "per-change mutation gate: no guarantee is credited from an arbitrary \
       generated-mutant kill; running the named shipped-source proofs.";
    let deadline =
      match deadline with
      | Some deadline -> deadline
      | None -> die "per-change named proofs require the shared deadline"
    in
    let status =
      Harness.named_proof_runner_bounded ~deadline ~project |> bounded_or_die
    in
    if status <> 0 then
      die "per-change named source-removal proofs failed or were unavailable";
    outf "\nwall clock: %.1fs (ceiling %.0fs)\n"
      (Unix.gettimeofday () -. started) Tier.per_change_ceiling_seconds;
    out_line "\nverdict: pass";
    exit 0
  end;
  let mutants = mutants_or_die ~project in
  let mutants =
    match tier with
    | Tier.Per_change -> of_the_mutated_surface mutants
    | Tier.Full -> mutants
  in
  let evaluations, elapsed =
    match deadline with
    | None -> evaluate_with_scope ~scope ~dune ~project ~mutants
    | Some _ -> evaluate_with_deadline ?deadline ~started ~scope ~dune ~project ~mutants ()
  in
  let report = report_of evaluations in
  (match tier with
   | Tier.Per_change -> out (Tier.render tier report ~mapping:Guarantee.mapping)
   | Tier.Full ->
     (* Full is the reusable runner's generic mode: it makes no Seuil
        guarantee claim about another project's mutants. *)
     out (Report.render report ~list_survivors:true));
  outf "\nwall clock: %.1fs%s\n" elapsed
    (match Tier.ceiling_seconds tier with
     | Some ceiling -> Printf.sprintf " (ceiling %.0fs)" ceiling
     | None -> " (no ceiling)");
  let tier_verdict =
    match tier with
    | Tier.Per_change -> Tier.verdict tier report ~mapping:Guarantee.mapping ~elapsed
    | Tier.Full -> Ok ()
  in
  let score_verdict =
    match minimum_score with
    | None -> Ok ()
    | Some minimum -> Score_gate.verdict ~minimum report
  in
  match (tier_verdict, score_verdict) with
  | Ok (), Ok () -> out_line "\nverdict: pass"
  | Error failures, _ ->
    err_line "\nverdict: fail";
    List.iter
      (fun failure ->
        err_line (Tier.failure_message failure);
        List.iter (fun r -> err_line ("  remedy: " ^ r)) (Tier.remedies failure))
      failures;
    exit 1
  | Ok (), Error failure ->
    err_line "\nverdict: fail";
    err_line (Score_gate.failure_message failure);
    exit 1

(* --- the pre-release audit ------------------------------------------------ *)

let run_tier ?minimum_score tier ~project =
  run_tier_with_scope ?minimum_score ~scope:Harness.Whole_project tier ~project

let run_audit_with_scope ~scope ~project =
  let dune = dune () in
  if instrumented_build ~dune ~project <> 0 then
    die
      (Printf.sprintf
         "the instrumented build of %s failed: run `dune build \
          --instrument-with mutaml` to see why"
         project);
  (* The manual audit remains deliberately broad even though the per-change
     gate credits only exact removals. No mapping edit may turn this audit
     into an empty success. *)
  let mutants = mutants_or_die ~project in
  let evaluations, elapsed = evaluate_with_scope ~scope ~dune ~project ~mutants in
  let report = report_of evaluations in
  out (Report.render report ~list_survivors:true);
  outf "\nwall clock: %.1fs (no ceiling)\n" elapsed;
  match Audit.verdict report ~mapping:Guarantee.mapping ~equivalences:Equivalence.all with
  | Ok () -> out_line "\nverdict: pass"
  | Error failures ->
    err_line "\nverdict: fail";
    List.iter (fun failure -> err_line (Audit.failure_message failure)) failures;
    err_line ("\ntriage rule for a surviving mutant: " ^ Audit.triage_rule);
    exit 1

(* --- the self-check ------------------------------------------------------ *)

let run_audit ~project = run_audit_with_scope ~scope:Harness.Whole_project ~project

let self_check () =
  let dune = dune () in
  let root = Filename.temp_file "seuil-mutation-self-check" "" in
  Sys.remove root;
  Unix.mkdir root 0o755;
  let cleanup_failed = ref false in
  Fun.protect
    ~finally:(fun () ->
      try remove_tree root
      with _ ->
        cleanup_failed := true;
        err_line "temporary mutation project cleanup failed")
    (fun () ->
      write (Filename.concat root "dune-project") "(lang dune 3.24)\n";
      write (Filename.concat root "dune")
        "(library\n\
        \ (name mutated)\n\
        \ (modules mutated)\n\
        \ (instrumentation\n\
        \  (backend mutaml)))\n\n\
         (test\n\
        \ (name run_tests)\n\
        \ (modules run_tests)\n\
        \ (libraries mutated))\n";
      write (Filename.concat root "mutated.ml")
        "let add a b = a + b\n\
         let describe n = if n > 10 then \"big\" else \"small\"\n";
      write (Filename.concat root "run_tests.ml")
        "let () = assert (Mutated.add 2 3 = 5)\n\
         let () = assert (Mutated.describe 20 = \"big\")\n";
      if instrumented_build ~dune ~project:root <> 0 then
        die "the instrumented build of the trivial module failed";
      let mutants = mutants_or_die ~project:root in
      let evaluations, elapsed = evaluate ~dune ~project:root ~mutants in
      let report = report_of evaluations in
      out (Report.render report ~list_survivors:true);
      outf "\nwall clock: %.1fs\n" elapsed;
      if Report.killed report = [] then
        die
          "the tool ran but the suite killed nothing: the harness never \
           observed a failing suite, which is the one thing it exists to \
           observe");
  if !cleanup_failed then raise Command_failure;
  out_line "\nself-check: the mutation tool runs and the report classifies"

(* --- arguments ----------------------------------------------------------- *)

let minimum_score value =
  match Score_gate.minimum_of_string value with Ok score -> score | Error message -> die message

let main () =
  let tier = ref None and project = ref "." and self = ref false and audit = ref false
  and minimum = ref None and selected_alias = ref None in
  let rec parse = function
    | [] -> ()
    | "--self-check" :: rest -> self := true; parse rest
    | "--audit" :: rest -> audit := true; parse rest
    | "--tier" :: "per-change" :: rest -> tier := Some Tier.Per_change; parse rest
    | "--tier" :: "full" :: rest -> tier := Some Tier.Full; parse rest
    | "--project" :: directory :: rest -> project := directory; parse rest
    | "--test-alias" :: value :: rest ->
      if !selected_alias <> None then die "duplicate --test-alias";
      (match Harness.test_alias value with
       | Ok alias -> selected_alias := Some alias
       | Error message -> die message);
      parse rest
    | "--minimum-score" :: value :: rest -> minimum := Some (minimum_score value); parse rest
    | argument :: _ -> die (Printf.sprintf "unrecognized argument %S" argument)
  in
  parse (List.tl (Array.to_list Sys.argv));
  let scope = match !selected_alias with
    | None -> Harness.Whole_project | Some alias -> Harness.Alias alias in
  match (!self, !audit, !tier) with
  | true, false, None when !minimum = None && !selected_alias = None -> self_check ()
  | true, _, _ ->
    die "usage: --self-check cannot be combined with --audit, --tier or --test-alias"
  | false, true, None when !minimum = None -> run_audit_with_scope ~scope ~project:!project
  | false, true, None ->
    die "usage: --minimum-score only applies to --tier full"
  | false, true, Some _ ->
    die "usage: --audit cannot be combined with --tier"
  | false, false, Some Tier.Per_change when !minimum <> None ->
    die "usage: --minimum-score only applies to --tier full"
  | false, false, Some tier -> run_tier_with_scope ?minimum_score:!minimum ~scope tier ~project:!project
  | false, false, None ->
    die
      "usage: seuil-mutation --tier per-change|full [--project DIR] [--test-alias ALIAS] \
       [--minimum-score PERCENT] | \
       --self-check | --audit [--project DIR] [--test-alias ALIAS]"

let () = try main () with Command_failure -> exit 1
