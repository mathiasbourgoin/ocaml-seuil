module O = Seuil_content_device_online.Runner_authority
module A = Seuil_id_http.Runner_online_authority
module G = Seuil_content_device.Grant
module R = Core
module J = Join.Make (O)

type t = J.t
type recipient = R.recipient

let ( let* ) = Result.bind
let recipient_before = J.recipient_before

let bind_before ~now ~deadline ~path ~id ~context ~authority ~binding =
  let* online = O.bind_before ~now ~deadline ~context ~authority ~binding in
  let* reader = R.configure_before ~now ~deadline ~path ~id in
  J.admit_before ~now ~deadline ~reader ~online

let binding = R.binding
let public_key = R.public_key

let online_error = function
  | A.Deadline -> G.Deadline
  | A.Refused -> G.Refused
  | A.Unavailable | A.Unknown | A.Busy -> G.Unavailable

let inventory_before ~now ~deadline ~path ~capacity ~context ~authority =
  if capacity < 1 || capacity > 256 then Error G.Invalid_input
  else if Mtime.compare (now ()) deadline >= 0 then Error G.Deadline
  else
    let* checked =
      Result.map_error online_error (A.Lanes.check context ~deadline authority)
    in
    let facts = A.Lanes.checked_facts checked in
    if not (List.mem "pty:read" (A.scopes facts)) then Error G.Refused
    else
      let same_lane current =
        A.subject current = A.subject facts
        && A.runner_id current = A.runner_id facts
        && A.resource current = A.resource facts
        && A.incarnation current = A.incarnation facts
        && A.epoch current = A.epoch facts
        && List.mem "pty:read" (A.scopes current)
      in
      let check_lane () =
        let* fresh =
          Result.map_error online_error
            (A.Lanes.check context ~deadline authority)
        in
        if same_lane (A.Lanes.checked_facts fresh) then Ok fresh
        else Error G.Refused
      in
      let* candidates =
        R.inventory_before ~now ~deadline ~path ~capacity
          ~subject:(A.subject facts) ~runner:(A.runner_id facts)
          ~resource:(A.resource facts) ~incarnation:(A.incarnation facts)
      in
      let* fresh = check_lane () in
      let rec retain seen = function
        | [] ->
            if Mtime.compare (now ()) deadline >= 0 then Error G.Deadline
            else Ok (List.rev seen)
        | (reader, binding) :: rest ->
            let* online =
              O.bind_checked_read ~context ~authority ~checked:fresh ~binding
            in
            let handle =
              J.retain_snapshot ~deadline ~reader ~online ~binding
            in
            retain (handle :: seen) rest
      in
      retain [] candidates
