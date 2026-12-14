let line descriptor message =
  (* No OCaml channel buffer may retain bytes for [exit] to flush again. *)
  ignore (Sys.signal Sys.sigpipe Sys.Signal_ignore);
  let bytes = Bytes.of_string (message ^ "\n") in
  let length = Bytes.length bytes in
  let rec write offset =
    if offset = length then true
    else
      try
        let count = Unix.write descriptor bytes offset (length - offset) in
        count > 0 && write (offset + count)
      with Unix.Unix_error _ -> false
  in
  write 0

let report code message =
  ignore (line Unix.stderr message);
  code

let failure message = report 1 message

let usage message = report 2 message

let indeterminate () = failure "Issue indeterminate"

let success message =
  if line Unix.stdout message then 0
  else failure "Output indeterminate"

let deliver_secret secret =
  if line Unix.stdout secret then 0 else indeterminate ()
