(* the compile-fail fixture for the unforgeable [authorized] value.

   A consumer that has linked seuil, described its subject and its resource,
   applied the guard once — and then tries to come by a proof without asking
   the guard: by writing the proof's own representation down, field by field,
   exactly as [lib/seuil.ml] declares it. Against the shipped interface the
   type is abstract, so those fields are not there to name, and the compiler
   refuses the line.

   Exactly one line here is forbidden, and it is the one carrying the
   forbidden-line marker, a trailing comment naming the identifier the
   compiler's refusal must mention; the line it sits on is the location it
   must report. Everything else is the positive control: the same file with
   that line removed is generated at build time and must compile, so a
   refusal caused by any other line here is caught rather than believed. *)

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

(* The one route there is: asking the guard. *)
let ask (request : Proof.request) : (Proof.authorized, Seuil.denial) result =
  Proof.decide ~now:0. request

(* The route there must not be: the representation, written by hand. *)
let forged : Proof.authorized = { Proof.granted_to = "ada"; Proof.granted_on = "atlas" } (* forbidden: granted_to *)

(* Reading a proof is not producing one, and stays legal on both sides. *)
let who (proof : Proof.authorized) : Member.id = Proof.subject_id proof
