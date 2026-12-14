module G = Seuil_content_device.Grant

module type ONLINE = sig
  type t

  val check_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    (G.binding, G.error) result
end

module Make (Online : ONLINE) = struct
  type t = {
    reader : Core.t;
    online : Online.t;
    binding : G.binding;
    original_deadline : Mtime.t;
  }

  let ( let* ) = Result.bind

  let recipient_before ~now ~deadline t =
    let deadline =
      if Mtime.compare deadline t.original_deadline < 0 then deadline
      else t.original_deadline
    in
    let* binding = Online.check_before ~now ~deadline t.online in
    let* () = if G.equal binding t.binding then Ok () else Error G.Refused in
    let* recipient = Core.read_before ~now ~deadline t.reader t.binding in
    let* checked = Online.check_before ~now ~deadline t.online in
    if G.equal checked t.binding && G.equal checked (Core.binding recipient) then
      Ok recipient
    else Error G.Refused

  let retain_snapshot ~deadline ~reader ~online ~binding =
    { reader; online; binding; original_deadline = deadline }

  let admit_before ~now ~deadline ~reader ~online =
    let* binding = Online.check_before ~now ~deadline online in
    let t = retain_snapshot ~deadline ~reader ~online ~binding in
    let* _ = recipient_before ~now ~deadline t in
    Ok t
end
