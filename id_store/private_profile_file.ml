let ( let* ) = Result.bind
let closed result = Result.map_error (fun _ -> ()) result

let read ~gate ~limit path =
  let* () = gate () in
  if limit < 0 || limit = max_int then Error ()
  else
    let* location =
      closed
        (Private_local_file.validate_existing
           ~profile:Private_local_file.Service ~path)
    in
    let fd =
      Unix.openfile path [ Unix.O_RDONLY; Unix.O_CLOEXEC; Unix.O_NONBLOCK ] 0
    in
    let outcome =
      Connection.Foreign_primary.capture (fun () ->
           let* () = gate () in
           let before = Unix.fstat fd in
           if
             before.Unix.st_kind <> Unix.S_REG
             || before.st_nlink <> 1
             || before.st_dev <> location.device
             || before.st_ino <> location.inode
             || before.st_uid <> location.uid
             || before.st_perm <> 0o600 || before.st_size > limit
           then Error ()
           else
             let bytes = Bytes.create (limit + 1) in
             let rec read offset =
               let* () = gate () in
               if offset > limit then Error ()
               else
                 match Unix.read fd bytes offset (limit + 1 - offset) with
                 | 0 -> Ok (Bytes.sub_string bytes 0 offset)
                 | count -> read (offset + count)
             in
             let* value = read 0 in
             let* _ =
               closed
                 (Private_local_file.revalidate
                    ~profile:Private_local_file.Service location)
             in
             let after = Unix.fstat fd in
             if
               after.st_dev <> before.st_dev
               || after.st_ino <> before.st_ino
               || after.st_uid <> before.st_uid
               || after.st_perm <> before.st_perm
               || after.st_nlink <> before.st_nlink
               || after.st_size <> before.st_size
               || after.st_mtime <> before.st_mtime
               || after.st_ctime <> before.st_ctime
             then Error ()
             else
               let* () = gate () in
               Ok value)
    in
    let cleanup =
      Connection.Foreign_primary.capture (fun () -> Unix.close fd)
    in
    match (outcome, cleanup) with
    | Error captured, _ -> Connection.Foreign_primary.propagate captured
    | Ok (Error ()), _ -> Error ()
    | Ok (Ok _), Error _ -> Error ()
    | Ok (Ok value), Ok () ->
        let* () = gate () in
        Ok value
