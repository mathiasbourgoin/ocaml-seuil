type failure =
  | Guarantee_gap of Guarantee.coverage_failure list
  | Unexplained_survivors of string list
  | Malformed_equivalences of string list

let is_uncovered = function
  | Guarantee.Uncovered _ -> true
  | Guarantee.Unmapped _ -> false

let verdict report ~mapping ~equivalences =
  let gap =
    match Guarantee.coverage mapping ~killed_modules:(Report.killed_modules report) with
    | Ok () -> []
    | Error failures -> (
      match List.filter is_uncovered failures with
      | [] -> []
      | uncovered -> [ Guarantee_gap uncovered ])
  in
  let malformed =
    match Equivalence.well_formed equivalences with
    | Ok () -> []
    | Error offenders -> [ Malformed_equivalences offenders ]
  in
  let unexplained =
    match Equivalence.unexplained equivalences ~survivors:(Report.survivors report) with
    | [] -> []
    | survivors -> [ Unexplained_survivors survivors ]
  in
  match gap @ malformed @ unexplained with [] -> Ok () | failures -> Error failures

let failure_message = function
  | Guarantee_gap failures ->
    String.concat "\n"
      ("the pre-release audit is per-invariant coverage, and these are unproven \
        by a module that exists to prove them:"
      :: List.map (fun f -> "  - " ^ Guarantee.coverage_failure_message f) failures)
  | Unexplained_survivors mutants ->
    String.concat "\n"
      ("no mutant may survive unexplained, and these have no recorded \
        equivalence reason:"
      :: List.map (fun m -> "  - " ^ m) mutants)
  | Malformed_equivalences mutants ->
    String.concat "\n"
      ("a written equivalence record must name each mutant once with a \
        non-blank reason, and these do not:"
      :: List.map (fun m -> "  - " ^ m) mutants)

let triage_rule =
  "kill it with a new test, record it as equivalent with a written reason, \
   or -- if it touches a location designated for one of the eight invariants \
   -- treat it as a defect in that invariant's proof and fix the proof"
