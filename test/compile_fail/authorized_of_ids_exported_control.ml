(* Positive control for [authorized_of_ids_exported.ml]: the same
   instantiation, reading an [authorized] value through the guard's own
   exported [subject_id] instead of forging one, must compile. *)
module Member = struct
  type t = { member_id : string; global_administrator : bool }
  type id = string

  let id m = m.member_id
  let is_global_administrator m = m.global_administrator
end

module Project = struct
  type t = { project_id : string; organisation : string; needs : int option }
  type id = string
  type container_id = string
  type role = int

  let id p = p.project_id
  let container p = p.organisation
  let compare_role = Int.compare
  let administrative_role = 3
  let required_role p = p.needs
end

module Proof = Seuil.Guard (Member) (Project) ()

let subject_of (a : Proof.authorized) = Proof.subject_id a
