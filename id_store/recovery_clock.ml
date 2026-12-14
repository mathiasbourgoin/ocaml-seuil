(* A wall-clock rollback cannot extend a persisted recovery grant. Keep the
   test clock at this storage boundary, never on a production issuer API. *)

type error = Invalid_time | Rollback_detected | Corrupt_clock | Unavailable of Connection.error

let error_message = function
  | Invalid_time -> "the host recovery clock is invalid"
  | Rollback_detected -> "the host recovery clock moved behind its durable marker"
  | Corrupt_clock -> "the durable recovery clock is missing or malformed"
  | Unavailable e -> Connection.error_message e

let ( let* ) = Result.bind

let micros now =
  try
    let seconds = now () in
    let scaled = seconds *. 1_000_000. in
    if not (Float.is_finite seconds) || seconds < 0. || not (Float.is_finite scaled)
       || scaled >= float_of_int max_int
    then Error Invalid_time
    else Ok (int_of_float scaled)
  with _ -> Error Invalid_time

let read_marker c =
  match Connection.query c "SELECT high_water_us FROM recovery_clock WHERE id = 1" with
  | Error e -> Error (Unavailable e)
  | Ok [ [ Some raw ] ] -> (
    match int_of_string_opt raw with
    | Some value when value >= 0 -> Ok value
    | _ -> Error Corrupt_clock)
  | Ok _ -> Error Corrupt_clock

let observe_with c ~now =
  let* observed = micros now in
  let* high_water = read_marker c in
  if observed < high_water then Error Rollback_detected
  else
    match
      Connection.run c
        "UPDATE recovery_clock SET high_water_us = ?1 WHERE id = 1 AND high_water_us <= ?1"
        [ Connection.Int observed ]
    with
    | Error e -> Error (Unavailable e)
    | Ok 1 -> Ok observed
    | Ok _ -> Error Corrupt_clock

let observe c = observe_with c ~now:Unix.gettimeofday

let read_with c ~now =
  let* observed = micros now in
  let* high_water = read_marker c in
  if observed < high_water then Error Rollback_detected else Ok observed

let read c = read_with c ~now:Unix.gettimeofday

let preflight_with c ~now =
  match Connection.immediate c (fun () -> Result.map (fun _ -> ()) (observe_with c ~now)) with
  | Ok result -> result
  | Error e -> Error (Unavailable e)

let preflight c = preflight_with c ~now:Unix.gettimeofday
