module A = Seuil_id_http.Runner_online_authority
module G = Seuil_content_device.Grant
module R = Core

let ( let* ) = Result.bind

let online_error = function
  | A.Deadline -> G.Deadline
  | A.Refused -> G.Refused
  | A.Unavailable | A.Unknown | A.Busy -> G.Unavailable

let budget ~now ~deadline =
  if Mtime.compare (now ()) deadline >= 0 then Error G.Deadline else Ok ()

let checked_publish ~deadline ~context ~authority =
  let* checked = Result.map_error online_error (A.Lanes.check context ~deadline authority) in
  if A.Lanes.checked_purpose checked <> A.Lanes.Publish then Error G.Refused
  else
    let facts = A.Lanes.checked_facts checked in
    if A.scopes facts = [ "runner:publish" ] then Ok facts else Error G.Refused

let same_principal before after =
  A.subject before = A.subject after
  && A.runner_id before = A.runner_id after
  && A.epoch before = A.epoch after

let key_before ~now ~deadline ~path ~capacity ~context ~authority ~resource
    ~incarnation ~device ~suite ~key_sha256 =
  if capacity < 1 || capacity > 256 || suite = "" || String.length key_sha256 <> 64
     || not (String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) key_sha256)
  then Error G.Invalid_input
  else
    let* () = budget ~now ~deadline in
    let* before = checked_publish ~deadline ~context ~authority in
    let* candidates = R.inventory_before ~now ~deadline ~path ~capacity
      ~subject:(A.subject before) ~runner:(A.runner_id before) ~resource ~incarnation in
    let* () = budget ~now ~deadline in
    let matching = List.filter (fun (_, binding) ->
      let fields = G.fields binding in
      fields.device = device && fields.suite = suite && List.mem G.Read fields.scopes
      && fields.subject = A.subject before && fields.runner = A.runner_id before
      && fields.resource = resource && fields.incarnation = incarnation) candidates in
    match matching with
    | [reader,binding] ->
      let* recipient = R.read_before ~now ~deadline reader binding in
      let key = R.public_key recipient in
      if Digestif.SHA256.(to_hex (digest_string key)) <> key_sha256 then Error G.Refused
      else
        let* after = checked_publish ~deadline ~context ~authority in
        let* () = budget ~now ~deadline in
        if same_principal before after then Ok key else Error G.Refused
    | _ -> Error G.Refused
