let race first second =
  let prepared = Atomic.make 0 and released = Atomic.make false in
  let contender prepare () =
    let action = match prepare () with action -> Ok action | exception e -> Error e in
    Atomic.incr prepared;
    while not (Atomic.get released) do
      Domain.cpu_relax ()
    done;
    match action with Ok action -> action () | Error e -> raise e
  in
  let a = Domain.spawn (contender first) in
  let b = Domain.spawn (contender second) in
  while Atomic.get prepared < 2 do
    Domain.cpu_relax ()
  done;
  Atomic.set released true;
  let joined domain = match Domain.join domain with v -> Ok v | exception e -> Error e in
  let a = joined a in
  let b = joined b in
  match (a, b) with
  | Ok a, Ok b -> (a, b)
  | Error e, _ | _, Error e -> raise e
