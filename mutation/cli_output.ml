let write descriptor text =
  ignore (Sys.signal Sys.sigpipe Sys.Signal_ignore);
  let bytes = Bytes.of_string text in
  let length = Bytes.length bytes in
  let rec loop offset =
    if offset = length then true
    else
      try
        let count = Unix.write descriptor bytes offset (length - offset) in
        count > 0 && loop (offset + count)
      with Unix.Unix_error _ -> false
  in
  loop 0
