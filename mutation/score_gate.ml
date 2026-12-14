type failure =
  | No_score
  | Below_minimum of { minimum : float; actual : float }

let minimum_of_string value =
  match float_of_string_opt value with
  | Some score when score >= 0. && score <= 100. -> Ok score
  | _ -> Error "--minimum-score must be a percentage from 0 to 100"

let verdict ~minimum report =
  match (Report.score report).Report.ratio with
  | None -> Error No_score
  | Some ratio ->
    let actual = 100. *. ratio in
    if actual >= minimum then Ok () else Error (Below_minimum { minimum; actual })

let failure_message = function
  | No_score ->
    "minimum score gate: no score is available because no mutant compiled; \
     NOT_COMPILED mutants are excluded from the score"
  | Below_minimum { minimum; actual } ->
    Printf.sprintf
      "minimum score gate: %.1f%% is below the required %.1f%%; NOT_COMPILED \
       mutants are excluded from the score"
      actual minimum
