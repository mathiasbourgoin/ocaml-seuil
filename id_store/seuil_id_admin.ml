(* See seuil_id_admin.mli. *)

open Seuil_id_store

let usage =
  "usage: seuil-id-admin migrate <database> | revoke-all <database> <subject> | \
   issue-recovery-grant <database> <subject> | \
   issue-onboarding-invitation <database> <subject> <rp-id> <origin>"

let migrate path =
  match Connection.open_ path with
  | Error e ->
    Cli_output.failure (Schema.refusal_message (Schema.Unavailable e))
  | Ok c -> (
    let outcome = Schema.migrate c in
    ignore (Connection.close c);
    match outcome with
    | Ok { Schema.from_version = Some found; to_version } when found = to_version ->
      Cli_output.success
        (Printf.sprintf "%s: already at schema_version %d, nothing to apply" path to_version)
    | Ok { Schema.from_version; to_version } ->
      Cli_output.success
        (Printf.sprintf "%s: migrated from schema_version %s to %d" path
           (match from_version with Some v -> string_of_int v | None -> "(absent)")
           to_version)
    | Error r ->
      Cli_output.failure (Schema.refusal_message r))

let revoke_all path subject =
  match Schema.open_for_service path with
  | Error refusal ->
    Cli_output.failure (Schema.refusal_message refusal)
  | Ok c ->
    let outcome = Issuance.revoke_all c ~audit:ignore ~subject in
    let closed = Connection.close c in
    (match (outcome, closed) with
    | Ok { Issuance.sessions; refresh_families; authorization_codes }, Ok () ->
      Cli_output.success
        (Printf.sprintf "%d sessions, %d refresh families and %d authorization codes revoked" sessions
           refresh_families authorization_codes)
    | Error e, Ok () ->
      Cli_output.failure (Connection.error_message e)
    | _, Error e ->
      Cli_output.failure (Connection.error_message e))

let issue_recovery_grant path subject =
  match Local_recovery.issue ~database:path ~subject with
  | Ok secret -> Cli_output.deliver_secret secret
  | Error error ->
    Cli_output.failure (Local_recovery.error_message error)

let issue_onboarding path subject rp_id origin =
  let clock = Mtime_clock.now in
  let deadline = Mtime.add_span (clock ()) (Mtime.Span.of_uint64_ns 5_000_000_000L) in
  let outcome =
    match deadline with
    | None -> Error Local_onboarding.Clock_refused
    | Some deadline ->
      (match Local_db.validate_existing ~path with
       | Error _ -> Error Local_onboarding.Refused
       | Ok location ->
         match Local_onboarding.configure location ~rp_id ~origin
           ~now:Unix.gettimeofday ~mono_clock:clock with
         | Error error -> Error error
         | Ok coordinator -> Local_onboarding.issue ~deadline coordinator ~subject) in
  match outcome with
  | Ok _ when (match deadline with None -> true | Some bound -> Mtime.compare (clock ()) bound >= 0) ->
    Cli_output.indeterminate ()
  | Ok secret ->
    (* No recovery path prints this secret again. This trusted local synchronous
       output can block or partially deliver; neither permits another issue. *)
    Cli_output.deliver_secret secret
  | Error Local_onboarding.Indeterminate -> Cli_output.indeterminate ()
  | Error _ -> Cli_output.failure "Issue refused"

let () =
  (* Set this once before any SQLite operation, rather than changing a
     process-wide setting inside Local_db.open_current. *)
  ignore (Unix.umask 0o077);
  exit
    (match Array.to_list Sys.argv with
    | [ _; "migrate"; path ] -> migrate path
    | [ _; "revoke-all"; path; subject ] -> revoke_all path subject
    | [ _; "issue-recovery-grant"; path; subject ] -> issue_recovery_grant path subject
    | [ _; "issue-onboarding-invitation"; path; subject; rp_id; origin ] ->
        issue_onboarding path subject rp_id origin
    | _ -> Cli_output.usage usage)
