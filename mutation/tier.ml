type t = Per_change | Full

let all = [ Per_change; Full ]
let name = function Per_change -> "per-change" | Full -> "full"

let per_change_ceiling_seconds = 600.

let ceiling_seconds = function
  | Per_change -> Some per_change_ceiling_seconds
  | Full -> None

let lists_survivors = function Per_change -> false | Full -> true

let nothing_to_mutate mapping = Guarantee.mutated_surface mapping = []
let outstanding mapping = Guarantee.unmapped mapping
let structurally_proven mapping = Guarantee.structural mapping
let driven_proven mapping = Guarantee.driven mapping

let is_uncovered = function
  | Guarantee.Uncovered _ -> true
  | Guarantee.Unmapped _ -> false

type signal =
  | Guarantee_not_expressible of {
      guarantee : Guarantee.t;
      module_ : string;
      not_compiled : int;
      total : int;
    }

let not_compiled_signal_threshold = 0.5

let triage report ~mapping =
  List.concat_map
    (fun (guarantee, _) ->
      List.filter_map
        (fun module_ ->
          match Report.not_compiled_rate report module_ with
          | None -> None
          | Some rate when rate <= not_compiled_signal_threshold -> None
          | Some _ ->
            let of_module =
              Report.classified report
              |> List.filter (fun c ->
                     Report.module_of_mutant c.Report.mutant = module_)
            in
            let not_compiled =
              List.length
                (List.filter
                   (fun c -> c.Report.outcome = Outcome.Not_compiled)
                   of_module)
            in
            Some
              (Guarantee_not_expressible
                 {
                   guarantee;
                   module_;
                   not_compiled;
                   total = List.length of_module;
                 }))
        (Guarantee.modules mapping guarantee))
    mapping

let signal_message
    (Guarantee_not_expressible { guarantee; module_; not_compiled; total }) =
  Printf.sprintf
    "%s: %d of %d mutants did not compile, so the mutation operator cannot \
     express removal of %s. This is a signal, not noise: per Law #7 the \
     invariant still lacks its proof and must be given a different mutation \
     or a compile-fail fixture."
    module_ not_compiled total (Guarantee.name guarantee)

type failure =
  | Overran of { tier : t; elapsed : float; ceiling : float }
  | Guarantee_gap of Guarantee.coverage_failure list

let verdict tier report ~mapping ~elapsed =
  let overrun =
    match ceiling_seconds tier with
    | Some ceiling when elapsed > ceiling -> [ Overran { tier; elapsed; ceiling } ]
    | Some _ | None -> []
  in
  let gap =
    match tier with
    | Full -> []
    | Per_change -> (
      match
        Guarantee.coverage mapping ~killed_modules:(Report.killed_modules report)
      with
      | Ok () -> []
      | Error failures -> (
        (* A guarantee no module carries yet is unproven, and [outstanding]
           reports it in full on every run so the absence stays visible. It is
           not, however, a defect in the change under test: there is nothing to
           mutate for it, and a gate failing on it would fail every build from
           here until the last implementation lands, which is a gate nobody can act on
           and everybody learns to ignore. What fails here is the other kind —
           a guarantee whose modules exist and whose mutants the suite let
           live. *)
        match List.filter is_uncovered failures with
        | [] -> []
        | uncovered -> [ Guarantee_gap uncovered ]))
  in
  match overrun @ gap with [] -> Ok () | failures -> Error failures

let failure_message = function
  | Overran { tier; elapsed; ceiling } ->
    Printf.sprintf
      "the %s tier took %.1fs, past its hard ceiling of %.1fs. This is a \
       defect to fix, never a reason to raise the ceiling: %s."
      (name tier) elapsed ceiling
      (String.concat ", or "
         [ "narrow the mutated surface"; "speed up the suite" ])
  | Guarantee_gap failures ->
    String.concat "\n"
      ("the per-change gate is per-guarantee coverage, and these are unproven \
        by a module that exists to prove them:"
      :: List.map
           (fun f -> "  - " ^ Guarantee.coverage_failure_message f)
           failures)

let remedies = function
  | Overran _ -> [ "narrow the mutated surface"; "speed up the suite" ]
  | Guarantee_gap _ ->
    [
      "give the invariant a mutation the suite kills";
      "give it a compile-fail fixture";
    ]

let render tier report ~mapping =
  let buffer = Buffer.create 1024 in
  Buffer.add_string buffer
    (Printf.sprintf "%s mutation tier\n\n" (String.capitalize_ascii (name tier)));
  Buffer.add_string buffer
    (Report.render report ~list_survivors:(lists_survivors tier));
  List.iter
    (fun signal -> Buffer.add_string buffer ("\n" ^ signal_message signal ^ "\n"))
    (triage report ~mapping);
  Buffer.contents buffer
