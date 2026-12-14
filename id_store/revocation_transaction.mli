(** Private access-cascade steps, joining a caller-owned transaction. *)
type counts = { sessions:int; refresh_families:int; authorization_codes:int;
  runner_sessions:int; runner_credentials:int; runner_registrations:int }
val steps : Connection.t -> subject:string -> (counts,Connection.error) result
(** No BEGIN/COMMIT or audit callback. Caller must roll back on ANY error. *)
