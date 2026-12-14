module R = Seuil_id_store.Runner_registration
type profile = { database:string; binding:R.binding }
type error = Refused | Deadline
let ( let* ) = Result.bind
let load_before ~now ~deadline ~path =
  let expired = ref false in
  let gate () =
    let time = try now () with _ -> deadline in
    if Mtime.compare time deadline < 0 then Ok ()
    else (expired := true; Error ()) in
  let parse raw =
    let* fields = match Yojson.Safe.from_string raw with
      | `Assoc fields when List.sort String.compare (List.map fst fields) =
          List.sort String.compare ["v";"kind";"database";"registration_id";
            "issuer";"client_id";"delegator";"runner_id";"audience";"scopes"] -> Ok fields
      | _ -> Error () in
    let string name bound = match List.assoc name fields with
      | `String value when String.length value > 0 && String.length value <= bound
          && String.for_all (fun c -> c >= '!' && c <= '~') value -> Ok value
      | _ -> Error () in
    let* () = if List.assoc "v" fields = `Int 1
      && List.assoc "kind" fields = `String "runner-registration-v1" then Ok () else Error () in
    let* database = string "database" 4096 in
    let* registration_id = string "registration_id" 128 in
    let* issuer = string "issuer" 255 in
    let* client_id = string "client_id" 128 in
    let* delegator = string "delegator" 128 in
    let* runner_id = string "runner_id" 128 in
    let* audience = string "audience" 255 in
    let* scopes = match List.assoc "scopes" fields with
      | `List values when values <> [] && List.length values <= 256 ->
          List.fold_right (fun value rest -> let* rest = rest in
            match value with
            | `String value when value <> "" && String.length value <= 512
                && String.for_all (fun c -> c >= '!' && c <= '~') value -> Ok (value::rest)
            | _ -> Error ()) values (Ok [])
      | _ -> Error () in
    let rec ordered = function [] | [_] -> true | a::(b::_ as rest) -> a < b && ordered rest in
    let* () = if ordered scopes && String.length (String.concat " " scopes) <= 512
      then Ok () else Error () in
    let* () = gate () in
    Ok {database;binding={registration_id;issuer;client_id;delegator;runner_id;audience;scopes}} in
  let result = try
      let* raw = Private_profile_file.read ~gate ~limit:32768 path in parse raw
    with _ -> Error () in
  Result.map_error (fun () -> if !expired then Deadline else Refused) result
let register_before ~now ~deadline profile =
  R.register_before ~now ~deadline ~database:profile.database profile.binding
let command argv =
  ignore (Unix.umask 0o077);
  let deadline = Mtime.add_span (Mtime_clock.now ()) (Mtime.Span.of_uint64_ns 5_000_000_000L) in
  let result = match deadline, Array.to_list argv with
    | Some deadline, [_;"--profile";path] ->
        (match load_before ~now:Mtime_clock.now ~deadline ~path with
        | Error _ -> Error R.Refused
        | Ok profile -> register_before ~now:Mtime_clock.now ~deadline profile)
    | _ -> Error R.Refused in
  match result with
  | Ok () ->
      if Seuil_id_store.Cli_output.line Unix.stdout "seuil-runner-register: registered"
      then 0
      else Seuil_id_store.Cli_output.report 75 "seuil-runner-register: indeterminate"
  | Error R.Indeterminate ->
      Seuil_id_store.Cli_output.report 75 "seuil-runner-register: indeterminate"
  | Error _ -> Seuil_id_store.Cli_output.report 78 "seuil-runner-register: refused"
