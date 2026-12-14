type classified = {
  mutant : string;
  outcome : Outcome.t;
  build_exit : int;
  test_exit : int option;
}

type t = classified list

type score = {
  killed : int;
  survived : int;
  considered : int;
  ratio : float option;
}

let of_evaluations evaluations =
  let rec go acc = function
    | [] -> Ok (List.rev acc)
    | ({ Outcome.mutant; build_exit; test_exit } as evaluation) :: rest -> (
      match Outcome.classify evaluation with
      | Error e -> Error e
      | Ok outcome -> go ({ mutant; outcome; build_exit; test_exit } :: acc) rest)
  in
  go [] evaluations

let classified report = report

let with_outcome report outcome =
  report
  |> List.filter (fun c -> c.outcome = outcome)
  |> List.map (fun c -> c.mutant)

let killed report = with_outcome report Outcome.Killed
let survivors report = with_outcome report Outcome.Survived
let not_compiled report = with_outcome report Outcome.Not_compiled

let score report =
  let count outcome = List.length (with_outcome report outcome) in
  let killed = count Outcome.Killed and survived = count Outcome.Survived in
  let considered = killed + survived in
  let ratio =
    if considered = 0 then None else Some (float_of_int killed /. float_of_int considered)
  in
  { killed; survived; considered; ratio }

(* A mutant is named by its source's path under the build context, so the
   module it belongs to is the basename of what precedes the number: the
   guarantee mapping names module stems, not paths, and [lib/seuil:0] and
   [seuil:0] are the same module. *)
let module_of_mutant mutant =
  match String.rindex_opt mutant ':' with
  | Some i -> Filename.basename (String.sub mutant 0 i)
  | None -> Filename.basename mutant

let killed_modules report =
  killed report |> List.map module_of_mutant |> List.sort_uniq Stdlib.compare

let not_compiled_rate report module_ =
  let of_module =
    List.filter (fun c -> module_of_mutant c.mutant = module_) report
  in
  match of_module with
  | [] -> None
  | mutants ->
    let failed =
      List.length (List.filter (fun c -> c.outcome = Outcome.Not_compiled) mutants)
    in
    Some (float_of_int failed /. float_of_int (List.length mutants))

let bullets names =
  names |> List.map (fun name -> "  - " ^ name ^ "\n") |> String.concat ""

let render report ~list_survivors =
  let s = score report in
  let not_compiled = not_compiled report in
  let buffer = Buffer.create 512 in
  Printf.bprintf buffer "mutation report over %d mutants\n" (List.length report);
  Printf.bprintf buffer "  KILLED        %d\n" s.killed;
  Printf.bprintf buffer "  SURVIVED      %d\n" s.survived;
  Printf.bprintf buffer "  NOT_COMPILED  %d  (excluded from the score, Law #7)\n"
    (List.length not_compiled);
  Printf.bprintf buffer "  considered    %d\n" s.considered;
  (match s.ratio with
   | Some ratio -> Printf.bprintf buffer "  score         %.1f%% of the mutants that compiled\n" (100. *. ratio)
   | None when report = [] ->
     Buffer.add_string buffer
       "  score         none: the operators produced no mutant here, so there \
        was nothing to put to the suite\n"
   | None ->
     Buffer.add_string buffer
       "  score         none: no mutant compiled, so the suite was never put \
        to the question\n");
  Printf.bprintf buffer "\nNOT_COMPILED (%d) — not a kill, and not a survivor:\n"
    (List.length not_compiled);
  if not_compiled = [] then Buffer.add_string buffer "  (none)\n"
  else Buffer.add_string buffer (bullets not_compiled);
  if list_survivors then begin
    let survivors = survivors report in
    Printf.bprintf buffer "\nSURVIVED (%d) — for triage:\n" (List.length survivors);
    if survivors = [] then Buffer.add_string buffer "  (none)\n"
    else Buffer.add_string buffer (bullets survivors)
  end;
  Buffer.contents buffer
