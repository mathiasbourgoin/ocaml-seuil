type error =
  | Invalid_encoding
  | Bound_exceeded
  | Wrong_key
  | Io_error
  | Unavailable
  | Retirement_failed

type 'callback_error use_error =
  | Keyfile_error of error
  | Callback_error of 'callback_error

external generate : Unix.file_descr -> int * bytes
  = "seuil_channel_key_generate_to_fd"

external load : Unix.file_descr -> int * Seuil_channel_crypto.key
  = "seuil_channel_key_load_from_fd"

external retire : Seuil_channel_crypto.key -> int
  = "seuil_channel_keyfile_key_close"

let native_error = function
  | 1 -> Invalid_encoding
  | 3 -> Bound_exceeded
  | 7 -> Io_error
  | 8 -> Wrong_key
  | _ -> Unavailable

let generate_to_fd fd =
  let code, public = generate fd in
  if code = 0 then Ok public else Error (native_error code)

let with_key_fd fd callback =
  let code, key = load fd in
  if code <> 0 then Error (Keyfile_error (native_error code))
  else
    match callback key with
    | result -> (
        match retire key with
        | code when code <> 0 -> Error (Keyfile_error Retirement_failed)
        | _ -> (
            match result with
            | Ok value -> Ok value
            | Error callback_error -> Error (Callback_error callback_error)))
    | exception exn ->
        let backtrace = Printexc.get_raw_backtrace () in
        ignore (retire key);
        Printexc.raise_with_backtrace exn backtrace
