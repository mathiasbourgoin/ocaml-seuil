module G = Seuil_content_device.Grant
module R = Seuil_id_http.Runner_online_authority
type t = {
  context : R.Lanes.t;
  authority : R.Lanes.authority;
  binding : G.binding;
  epoch : int64;
  required_scopes : G.scope list;
}

let ( let* ) = Result.bind

let budget ~now ~deadline =
  if Mtime.compare (now ()) deadline >= 0 then Error G.Deadline else Ok ()

let map_error = function
  | R.Deadline -> G.Deadline
  | R.Refused -> G.Refused
  | R.Unavailable | R.Unknown | R.Busy -> G.Unavailable

let matches ~required_scopes binding facts =
  let f = G.fields binding in
  f.subject = R.subject facts
  && f.runner = R.runner_id facts
  && f.resource = R.resource facts
  && f.incarnation = R.incarnation facts
  && List.for_all
       (fun scope ->
         List.mem
           (match scope with
           | G.Read -> "pty:read"
           | G.Input -> "pty:write"
           | G.Restore -> "runner:create")
           (R.scopes facts))
       required_scopes

let observe ~now ~deadline context authority binding required_scopes =
  let* () = budget ~now ~deadline in
  let* checked =
    Result.map_error map_error (R.Lanes.check context ~deadline authority)
  in
  let facts = R.Lanes.checked_facts checked in
  let* () = budget ~now ~deadline in
  if matches ~required_scopes binding facts then Ok facts else Error G.Refused

let bind_before ~now ~deadline ~context ~authority ~binding =
  let required_scopes = (G.fields binding).scopes in
  let* facts = observe ~now ~deadline context authority binding required_scopes in
  Ok { context; authority; binding; epoch = R.epoch facts; required_scopes }

let bind_checked_read ~context ~authority ~checked ~binding =
  let facts = R.Lanes.checked_facts checked in
  let required_scopes = [ G.Read ] in
  if List.mem G.Read (G.fields binding).scopes
     && matches ~required_scopes binding facts then
    Ok { context; authority; binding; epoch = R.epoch facts; required_scopes }
  else Error G.Refused

let check_before ~now ~deadline t =
  let* facts =
    observe ~now ~deadline t.context t.authority t.binding t.required_scopes
  in
  if Epoch_guard.equal ~observed:(R.epoch facts) ~bound:t.epoch then Ok t.binding
  else Error G.Refused

let epoch t = t.epoch
