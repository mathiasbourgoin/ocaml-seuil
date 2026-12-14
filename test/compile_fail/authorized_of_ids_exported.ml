(* [Authorized_constructible_only_by_the_guard]'s obligation-matrix
   referent. [authorized] is produced only by [decide]; naming a second
   producer on a consumer's own instantiation must be a compiler refusal, not
   a convention nobody checks (Law #3). *)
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

let forged : Proof.authorized = Proof.of_ids "ada" "atlas"
