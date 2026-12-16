(* See connection.mli. *)

type captured_primary = { exception_ : exn; backtrace : Printexc.raw_backtrace }

type t = {
  db : Sqlite3.db;
  owner : Domain.id;
  owner_thread : int;
  mutable closed : bool;
  mutable quarantined : bool;
  mutable observer : string -> unit;
  mutable busy : bool;
  mutable in_transaction : bool;
  busy_timeout_ms : int;
  deadline : ((unit -> Mtime.t) * Mtime.t) option;
  clock_primary : captured_primary option ref;
}

type error =
  | Open_failed of string
  | Pragma_mismatch of { pragma : string; expected : string; actual : string }
  | Unknown_pragma of string
  | Foreign_domain
  | Foreign_thread
  | Reentrant
  | Closed
  | Deadline
  | Sqlite of string

type pragma = { name : string; setting : string; expected : string }

module Foreign_primary = struct
  type t = captured_primary
  let capture callback =
    try Ok (callback ()) with exception_ ->
      Error { exception_; backtrace = Printexc.get_raw_backtrace () }
  let propagate primary =
    Printexc.raise_with_backtrace primary.exception_ primary.backtrace
  let after_cleanup primary cleanup =
    ignore (capture cleanup);
    propagate primary
end

let pragmas =
  [ { name = "journal_mode"; setting = "WAL"; expected = "wal" };
    { name = "synchronous"; setting = "FULL"; expected = "2" };
    { name = "busy_timeout"; setting = "5000"; expected = "5000" };
    { name = "foreign_keys"; setting = "ON"; expected = "1" };
    { name = "secure_delete"; setting = "ON"; expected = "1" } ]

let error_message = function
  | Open_failed reason -> "the database could not be opened: " ^ reason
  | Pragma_mismatch { pragma; expected; actual } ->
    Printf.sprintf "PRAGMA %s reads back %S, not %S: connection refused" pragma actual expected
  | Unknown_pragma name -> Printf.sprintf "PRAGMA %s is not one connection setup fixes" name
  | Foreign_domain -> "the connection was used from a domain other than the one that opened it"
  | Foreign_thread -> "the connection was used from a thread other than the one that opened it"
  | Reentrant -> "the connection was re-entered while an operation was in progress"
  | Closed -> "the connection is closed"
  | Deadline -> "the original operation budget is exhausted"
  | Sqlite reason -> "SQLite: " ^ reason

let same_domain t = Domain.self () = t.owner
let same_thread t = Thread.id (Thread.self ()) = t.owner_thread
let owned_here t = same_domain t && same_thread t
let budget_exhausted t = match t.deadline with
  |None->false
  |Some(now,deadline)->let sampled=now() in
    Mtime.compare sampled deadline>=0 ||
    Mtime.Span.to_float_ns(Mtime.span sampled deadline)<1_000_000.
let exhausted_lock t =
  (match Sqlite3.errcode t.db with Sqlite3.Rc.BUSY|Sqlite3.Rc.LOCKED->true|_->false)
  && budget_exhausted t

let with_handle ?(check_primary=true) ?(allow_quarantined=false) t f =
  if not (same_domain t) then Error Foreign_domain
  else if not (same_thread t) then Error Foreign_thread
  else if t.closed then Error Closed
  else if t.quarantined && not allow_quarantined then
    Error (Sqlite "the connection is quarantined after failed rollback")
  else if t.busy then Error Reentrant
  else
    (t.busy <- true;
     Fun.protect ~finally:(fun () -> t.busy <- false) (fun () ->
       let outcome = match f t.db with
         | Error (Sqlite _) when check_primary && exhausted_lock t -> `Result (Error Deadline)
         | result -> `Result result
         | exception (Sys.Break | Out_of_memory as fatal) -> `Fatal fatal
         | exception e -> `Result (if check_primary && exhausted_lock t then
             Error Deadline else Error (Sqlite (Printexc.to_string e))) in
       match outcome with
       | `Fatal fatal -> raise fatal
       | `Result result ->
           (match (if check_primary then !(t.clock_primary) else None) with
           | Some primary -> Foreign_primary.propagate primary
           | None -> result)))

let close t =
  with_handle ~check_primary:false ~allow_quarantined:true t (fun db ->
      if Sqlite3.db_close db then (
        t.closed <- true;
        Ok ())
      else Error (Sqlite "the handle is busy and was not closed"))

let statement_available t db sql =
  if sql="ROLLBACK" then true else match t.deadline with
    |None->true
    |Some(now,deadline)->
      let sampled=now() in
      if Mtime.compare sampled deadline>=0 then false else (
        let remaining=int_of_float(floor(Mtime.Span.to_float_ns(Mtime.span sampled deadline)/.1_000_000.)) in
        if remaining<1 then false else (
          if not(String.starts_with ~prefix:"PRAGMA busy_timeout" sql) then
            Sqlite3.busy_timeout db (min t.busy_timeout_ms remaining);
          true))

(* A statement, seen by the observer before it runs. *)
let with_statement ?(notify=true) t sql f = with_handle t (fun db ->
  if not (statement_available t db sql) then Error Deadline
  else (if notify then t.observer sql; f db))

(* Transfer the already validated startup handle to a long-lived service. The
   original remains bounded and unusable after transfer; ordinary opens never
   opt in. Restore the normal busy timeout after the last bounded statement. *)
let release_startup_deadline t =
  with_handle t (fun db ->
    match t.deadline with
    | None -> Error Deadline
    | Some _ when t.in_transaction -> Error (Sqlite "startup transaction still open")
    | Some _ when budget_exhausted t -> Error Deadline
    | Some _ ->
        Sqlite3.busy_timeout db t.busy_timeout_ms;
        if budget_exhausted t then Error Deadline
        else (
          let service = { t with deadline = None; closed = false; busy = false } in
          t.closed <- true;
          Ok service))

let observe t f =
  if not (same_domain t) then Error Foreign_domain
  else if not (same_thread t) then Error Foreign_thread
  else if t.closed then Error Closed
  else if t.busy then Error Reentrant
  else (t.observer <- f; Ok ())

let failed db rc = Error (Sqlite (Sqlite3.Rc.to_string rc ^ ": " ^ Sqlite3.errmsg db))

let rows db sql =
  let acc = ref [] in
  match Sqlite3.exec db ~cb:(fun row _ -> acc := Array.to_list row :: !acc) sql with
  | Sqlite3.Rc.OK -> Ok (List.rev !acc)
  | rc -> failed db rc

let query t sql = with_statement t sql (fun db -> rows db sql)

let exec_statement ?(notify=true) t sql =
  with_statement ~notify t sql (fun db -> match Sqlite3.exec db sql with Sqlite3.Rc.OK -> Ok () | rc -> failed db rc)

let exec t sql = exec_statement t sql
let rollback t = exec_statement ~notify:false t "ROLLBACK"

type value = Int of int | Int64 of int64 | Real of float | Text of string | Blob of string | Null

let data = function
  | Int i -> Sqlite3.Data.INT (Int64.of_int i)
  | Int64 i -> Sqlite3.Data.INT i
  | Real f -> Sqlite3.Data.FLOAT f
  | Text s -> Sqlite3.Data.TEXT s
  | Blob s -> Sqlite3.Data.BLOB s
  | Null -> Sqlite3.Data.NULL

(* [sql] prepared on [db] with [values] bound, handed to [f], and finalized
   whatever [f] does. *)
let prepared db sql values f =
  let stmt = Sqlite3.prepare db sql in
  Fun.protect
    ~finally:(fun () -> ignore (Sqlite3.finalize stmt))
    (fun () ->
      let expected = Sqlite3.bind_parameter_count stmt in
      if expected <> List.length values then
        Error
          (Sqlite
             (Printf.sprintf "%d values for a statement with %d parameters: not run"
                (List.length values) expected))
      else
        let rec bind i = function
          | [] -> f stmt
          | v :: rest -> (
            match Sqlite3.bind stmt i (data v) with
            | Sqlite3.Rc.OK -> bind (i + 1) rest
            | rc -> failed db rc)
        in
        bind 1 values)

let rec stepped db stmt acc =
  match Sqlite3.step stmt with
  | Sqlite3.Rc.ROW ->
    let row =
      List.init (Sqlite3.data_count stmt) (fun i ->
          match Sqlite3.column stmt i with
          | Sqlite3.Data.NULL -> None
          (* Seventeen significant digits: float_of_string reads back the
             very float stored, where the binding's own coercion keeps
             twelve. *)
          | Sqlite3.Data.FLOAT f -> Some (Printf.sprintf "%.17g" f)
          | d -> Some (Sqlite3.Data.to_string_coerce d))
    in
    stepped db stmt (row :: acc)
  | Sqlite3.Rc.DONE -> Ok (List.rev acc)
  | rc -> failed db rc

let run t sql values =
  with_statement t sql (fun db ->
      prepared db sql values (fun stmt ->
          match stepped db stmt [] with Ok _ -> Ok (Sqlite3.changes db) | Error e -> Error e))

let run_with_clock t sql ~values ~now =
  with_handle t (fun db ->
      let sampled = now () in
      (* Keep the connection busy from the sample through sqlite3_step: the
         clock and observer cannot re-enter it to alter the guarded row. *)
      if not (statement_available t db sql) then Error Deadline else (
        t.observer sql;
        prepared db sql (values sampled) (fun stmt ->
            match stepped db stmt [] with
            | Ok _ -> Ok (Sqlite3.changes db)
            | Error e -> Error e)))

let select t sql values = with_statement t sql (fun db -> prepared db sql values (fun stmt -> stepped db stmt []))

let quarantine t =
  t.quarantined <- true;
  ignore (close t)

(* SQLite can roll a transaction back before reporting an I/O error, or a
   defective adapter can report success without ending it. Probe the actual
   state with a deferred transaction, then dispose of that empty transaction.
   Keep both statements inside one owner-checked operation and do not expose
   them to the observer or the expired startup budget. Any uncertain result
   requires quarantine. *)
let transaction_ended t =
  match with_handle ~check_primary:false t (fun db ->
    match Sqlite3.exec db "BEGIN" with
    | Sqlite3.Rc.OK -> Ok (Sqlite3.exec db "ROLLBACK" = Sqlite3.Rc.OK)
    | _ -> Ok false) with
  | Ok ended -> ended
  | Error _ -> false

let rollback_or_quarantine t =
  try
    let result = rollback t in
    if transaction_ended t then result
    else (
      quarantine t;
      match result with
      | Error _ -> result
      | Ok () -> Error (Sqlite "rollback completion could not be verified"))
  with (Sys.Break | Out_of_memory as fatal) ->
    (* A cleanup interrupt must not replace the original fatal exception. *)
    (try quarantine t with _ -> ());
    raise fatal
  | e ->
      quarantine t;
      Error (Sqlite (Printexc.to_string e))

let rolled_back t e =
  ignore (rollback_or_quarantine t);
  Error e

type transaction_failure = Before_begin of error | After_begin of error

let immediate_classified ?(before_commit=(fun () -> Ok ())) t f =
  match exec t "BEGIN IMMEDIATE" with
  | Error e -> Error (Before_begin e)
  | Ok () -> (
    t.in_transaction <- true;
    Fun.protect ~finally:(fun () -> t.in_transaction <- false) (fun () ->
      try
      match f () with
      | Ok v -> (match before_commit () with
        | Error r -> (match rollback_or_quarantine t with Ok () -> Ok (Error r) | Error e -> Error (After_begin e))
        | Ok () -> (match exec t "COMMIT" with Ok () -> Ok (Ok v) | Error e -> Result.map_error (fun error -> After_begin error) (rolled_back t e)))
      | Error r -> ( match rollback_or_quarantine t with Ok () -> Ok (Error r) | Error e -> Error (After_begin e))
      with
      | (Sys.Break | Out_of_memory as fatal) ->
        (* Best-effort rollback must not replace the original fatal identity. *)
        (try ignore (rollback_or_quarantine t) with Sys.Break | Out_of_memory -> ());
        raise fatal
      | e -> Result.map_error (fun error -> After_begin error) (rolled_back t (Sqlite (Printexc.to_string e)))
    ))

let immediate ?before_commit t f =
  Result.map_error
    (function Before_begin error | After_begin error -> error)
    (immediate_classified ?before_commit t f)

let joined t f =
  if t.in_transaction && owned_here t && not t.closed && not t.quarantined
  then Ok (f ()) else immediate t f

let read_pragma t name =
  if not (List.exists (fun p -> p.name = name) pragmas) then Error (Unknown_pragma name)
  else
    match query t ("PRAGMA " ^ name) with
    | Ok ([ Some value ] :: _) -> Ok value
    | Ok _ -> Error (Sqlite ("PRAGMA " ^ name ^ " returned no value"))
    | Error e -> Error e

let rec each f = function
  | [] -> Ok ()
  | x :: rest -> ( match f x with Ok () -> each f rest | Error e -> Error e)

let set_up t =
  let configured=List.map(fun p->if p.name="busy_timeout" then
    {p with setting=string_of_int t.busy_timeout_ms;expected=string_of_int t.busy_timeout_ms} else p) pragmas in
  let busy, others = List.partition (fun p -> p.name = "busy_timeout") configured in
  match each (fun p -> exec t (Printf.sprintf "PRAGMA %s = %s" p.name p.setting)) (busy @ others) with
  | Error e -> Error e
  | Ok () ->
    each
      (fun p ->
        let prepared=if p.name="busy_timeout" then exec t
          ("PRAGMA busy_timeout = "^p.setting) else Ok() in
        match prepared with Error error->Error error|Ok()->
        match read_pragma t p.name with
        | Ok actual when actual = p.expected -> Ok ()
        | Ok actual -> Error (Pragma_mismatch { pragma = p.name; expected = p.expected; actual })
        | Error e -> Error e)
      configured

(* A supplied clock can be sampled inside [with_handle], which converts an
   ordinary exception to [Sqlite] and may sample the clock again while
   classifying a lock. Keep the first callback primary outside that boundary.
   Returning the exhausted deadline stops SQL before it runs; the opener below
   closes its owned handle and propagates the captured primary. *)
let protected_deadline deadline =
  let primary = ref None in
  let deadline = Option.map (fun (now, limit) ->
    let clock () = match !primary with
      | Some _ -> limit
      | None -> match Foreign_primary.capture now with
        | Ok sampled -> sampled
        | Error captured -> primary := Some captured; limit in
    (clock, limit)) deadline in
  (deadline, primary)

let opened_result t primary operation =
  let outcome =
    try Ok (operation ()) with error ->
      Error (error, Printexc.get_raw_backtrace ()) in
  match !primary with
  | Some captured ->
      Foreign_primary.after_cleanup captured (fun () -> ignore (close t))
  | None -> (match outcome with
      | Ok result -> result
      | Error (error, backtrace) ->
          (* This is owned setup, not a supplied callback. Ordinary failures
             become a typed refusal; fatal interruption remains fatal. *)
          let cleanup = try ignore (close t); None with cleanup_error ->
            Some (cleanup_error, Printexc.get_raw_backtrace ()) in
          (match error with
          | Sys.Break | Out_of_memory ->
              Printexc.raise_with_backtrace error backtrace
          | _ -> (match cleanup with
              | Some ((Sys.Break | Out_of_memory as fatal), trace) ->
                  Printexc.raise_with_backtrace fatal trace
              | _ -> Error (Open_failed "connection setup failed"))))

let inspect ?(busy_timeout_ms=5000) ?deadline path f =
  if busy_timeout_ms<0 || busy_timeout_ms>5000 then Error(Open_failed "invalid busy timeout") else
  match Sqlite3.db_open ~mode:`NO_CREATE ~cache:`PRIVATE path with
  | exception e -> Error (Open_failed (Printexc.to_string e))
  | db -> (
    let deadline, primary = protected_deadline deadline in
    let t = { db; owner = Domain.self (); owner_thread = Thread.id (Thread.self ()); closed = false; quarantined = false; observer = ignore; busy = false; in_transaction = false;busy_timeout_ms;deadline;clock_primary=primary } in
    opened_result t primary (fun () ->
    let looked =
      match each (exec t) [ "PRAGMA busy_timeout = "^string_of_int busy_timeout_ms; "PRAGMA query_only = ON" ] with
      | Ok () -> (match Foreign_primary.capture (fun () -> f t) with
          | Ok value -> Ok value
          | Error captured ->
              (match !primary with None -> primary := Some captured | Some _ -> ());
              Error (Open_failed "inspection callback interrupted"))
      | Error e -> Error e
    in
    match close t with
    | Ok () -> looked
    | Error e -> Error e))

let open_ ?(busy_timeout_ms=5000) ?deadline path =
  if busy_timeout_ms<0 || busy_timeout_ms>5000 then Error(Open_failed "invalid busy timeout") else
  match Sqlite3.db_open ~cache:`PRIVATE path with
  | exception e -> Error (Open_failed (Printexc.to_string e))
  | db -> (
    let deadline, primary = protected_deadline deadline in
    let t = { db; owner = Domain.self (); owner_thread = Thread.id (Thread.self ()); closed = false; quarantined = false; observer = ignore; busy = false; in_transaction = false;busy_timeout_ms;deadline;clock_primary=primary } in
    opened_result t primary (fun () -> match set_up t with
    | Ok () -> Ok t
    | Error e ->
      ignore (close t);
      Error e))

let open_for_provision ?(busy_timeout_ms=5000) ?deadline path =
  if busy_timeout_ms<0 || busy_timeout_ms>5000 then Error(Open_failed "invalid busy timeout") else
  match Sqlite3.db_open ~mode:`NO_CREATE ~cache:`PRIVATE path with
  | exception _ -> Error(Open_failed "provisioning open refused")
  | db ->
    let deadline, primary = protected_deadline deadline in
    let t = {db;owner=Domain.self();owner_thread=Thread.id (Thread.self ());closed=false;quarantined=false;observer=ignore;busy=false;
      in_transaction=false;busy_timeout_ms;deadline;clock_primary=primary} in
    (* These are connection-local. Do not select WAL or mutate the header before
       the store's authoritative empty predicate in its immediate transaction. *)
    opened_result t primary (fun () -> match each (exec t) ["PRAGMA busy_timeout = "^string_of_int busy_timeout_ms;
      "PRAGMA synchronous = FULL"] with
    | Ok () -> Ok t
    | Error error -> ignore(close t);Error error)

let empty_for_provision t =
  if not t.in_transaction then Error(Sqlite "provisioning requires immediate transaction") else
  let ( let* ) = Result.bind in
  let* main = select t "SELECT name FROM main.sqlite_schema" [] in
  let* temp = select t "SELECT name FROM temp.sqlite_schema" [] in
  let* databases = select t "PRAGMA database_list" [] in
  let names=List.map(function [_;Some name;_]->name|_->"") databases in
  let rec check = function
    | [] -> Ok true
    | (name,values)::rest ->
      let* rows=select t ("PRAGMA "^name) [] in
      if List.mem rows values then check rest else Ok false in
  if main<>[] || temp<>[] || List.exists(fun name->name<>"main" && name<>"temp")names
  then Ok false else
  check ["user_version",[[[Some "0"]]];
    "application_id",[[[Some "0"]]];"auto_vacuum",[[[Some "0"]]];
    "freelist_count",[[[Some "0"]]];"encoding",[[[Some "UTF-8"]]];
    "page_size",[[[Some "4096"]]];"page_count",[[[Some "0"]];[[Some "1"]]];
    "journal_mode",[[[Some "delete"]]]]

let finish_provision t =
  if t.in_transaction then Error(Sqlite "provisioning transaction not completed")
  else set_up t
