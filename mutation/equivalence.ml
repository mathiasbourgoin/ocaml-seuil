type t = { mutant : string; reason : string }

(* No mutant of this repository's own mutated surface is equivalent yet: the
   fail-closed guarantee's own designated mutant is killed outright (see
   [Guarantee.mapping]), and nothing else names a module the per-change gate
   mutates. A first genuine entry is added the day a real audit finds a
   survivor no test can tell apart from the original. *)
let all = []

let mutants equivalences = List.map (fun e -> e.mutant) equivalences

let reason_for equivalences ~mutant =
  List.find_map (fun e -> if e.mutant = mutant then Some e.reason else None) equivalences

let well_formed equivalences =
  let duplicated =
    let seen = Hashtbl.create 16 in
    List.filter_map
      (fun e ->
        if Hashtbl.mem seen e.mutant then Some e.mutant
        else begin
          Hashtbl.add seen e.mutant ();
          None
        end)
      equivalences
  in
  let blank =
    List.filter_map
      (fun e -> if String.trim e.reason = "" then Some e.mutant else None)
      equivalences
  in
  match duplicated @ blank with [] -> Ok () | offenders -> Error offenders

let unexplained equivalences ~survivors =
  List.filter (fun mutant -> reason_for equivalences ~mutant = None) survivors
