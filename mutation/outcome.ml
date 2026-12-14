type t = Not_compiled | Killed | Survived

type evaluation = { mutant : string; build_exit : int; test_exit : int option }

type error = Test_not_run of string

let all = [ Not_compiled; Killed; Survived ]

let to_string = function
  | Not_compiled -> "NOT_COMPILED"
  | Killed -> "KILLED"
  | Survived -> "SURVIVED"

let classify { mutant; build_exit; test_exit } =
  if build_exit <> 0 then Ok Not_compiled
  else
    match test_exit with
    | None -> Error (Test_not_run mutant)
    | Some 0 -> Ok Survived
    | Some _ -> Ok Killed

let error_message (Test_not_run mutant) =
  Printf.sprintf
    "%s: the build succeeded and the suite was never run, so the mutant has no \
     outcome"
    mutant

let counts_towards_a_score = function
  | Not_compiled -> false
  | Killed | Survived -> true
