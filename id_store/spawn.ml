(* See spawn.mli. *)

let observer = Atomic.make (fun (_ : string list) -> ())
let observe f = Atomic.set observer f

let run program arguments =
  (Atomic.get observer) (program :: arguments);
  match Unix.create_process program (Array.of_list (program :: arguments)) Unix.stdin Unix.stdout Unix.stderr with
  | exception Unix.Unix_error (error, _, _) -> Error (Unix.error_message error)
  | pid -> (
    match Unix.waitpid [] pid with
    | exception Unix.Unix_error (error, _, _) -> Error (Unix.error_message error)
    | _, Unix.WEXITED code -> Ok code
    | _, (Unix.WSIGNALED n | Unix.WSTOPPED n) -> Error (Printf.sprintf "stopped by signal %d" n))
