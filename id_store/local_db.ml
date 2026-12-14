type location = Private_local_file.location

type error = Invalid_path | Unsafe_path of string | Schema_refusal of Schema.refusal

let ( let* ) = Result.bind

let error_message = function
  | Invalid_path -> "the database path must be absolute and canonical"
  | Unsafe_path reason -> "the database path is unsafe: " ^ reason
  | Schema_refusal refusal -> Schema.refusal_message refusal

let unsafe reason = Error (Unsafe_path reason)

let owner_matches = Private_local_file.owner_matches

let map_error = function
  | Private_local_file.Invalid_path -> Invalid_path
  | Private_local_file.Unsafe_path reason -> Unsafe_path reason

let validate_existing ~path =
  Result.map_error map_error
    (Private_local_file.validate_existing ~profile:Private_local_file.Service ~path)

let open_current ?busy_timeout_ms ?deadline (location : location) =
  let* before = validate_existing ~path:location.path in
  if before.device <> location.device || before.inode <> location.inode then
    unsafe "the database identity changed before open"
  else
    let* connection = Result.map_error (fun e -> Schema_refusal e) (Schema.open_for_service ?busy_timeout_ms ?deadline location.path) in
    match validate_existing ~path:location.path with
    | Ok after when after.device = before.device && after.inode = before.inode -> Ok connection
    | Ok _ | Error _ as outcome ->
      ignore (Connection.close connection);
      (match outcome with
      | Error error -> Error error
      | Ok _ -> unsafe "the database identity changed during open")
