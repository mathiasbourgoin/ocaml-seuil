module Service = Activation_service
type t = Activation_service.t
type facts = Service.evidence
type authority = Authority of Service.evidence
type checked = Checked of Service.evidence
type error = Activation_service.error = Refused | Unavailable | Unknown | Busy | Deadline
let configure = Activation_service.configure
let configure_verifier = Activation_service.configure_verifier
let activate t ~deadline ~registration_id ~runner_id ~token ~resource ~incarnation =
  Result.map (fun evidence -> Authority evidence)
    (Service.activate_evidence t ~deadline ~registration_id ~runner_id ~token ~resource ~incarnation)
let check t ~deadline (Authority evidence) =
  Result.map (fun evidence -> Checked evidence) (Service.check_evidence t ~deadline evidence)
let facts (Authority evidence) = evidence
let checked_facts (Checked evidence) = evidence
let subject = Service.subject
let client_id = Service.client_id
let audience = Service.audience
let scopes = Service.scopes
let runner_id = Service.runner_id
let resource = Service.resource
let incarnation = Service.incarnation
let epoch = Service.epoch
let close = Activation_service.close
