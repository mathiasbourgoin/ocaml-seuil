(* The consumer-admitted public view of the shared onboarding coordinator. *)
include Onboarding_core

let configure = configure_consumer
let issue = issue_consumer
