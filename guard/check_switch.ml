(* The switch guard as a standalone command, so CI can run it as its first
   step, before any build or test. Exit code 0 when the switch context is
   correct, 1 when it is not, 2 when the repository root cannot be located. *)
let () =
  match Seuil_guard.Repo.root () with
  | Error msg ->
    prerr_endline ("switch guard: " ^ msg);
    exit 2
  | Ok repo_root ->
    let result =
      Seuil_guard.Switch_guard.check ~repo_root
        ~probe:Seuil_guard.Probe.default
    in
    print_string (Seuil_guard.Switch_guard.report result);
    (match result with Ok () -> () | Error _ -> exit 1)
