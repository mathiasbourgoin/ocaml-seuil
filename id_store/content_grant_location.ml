type t = Private_local_file.location
type error = Refused | Deadline | Unavailable

let schema_statements =
  [
    "CREATE TABLE content_grant_version (version INTEGER NOT NULL \
     CHECK(version=2))";
    "CREATE TABLE content_grant_approvals (id TEXT PRIMARY KEY NOT NULL \
     CHECK(length(id) BETWEEN 1 AND 64), subject TEXT NOT NULL \
     CHECK(length(subject) BETWEEN 1 AND 128), device TEXT NOT NULL \
     CHECK(length(device) BETWEEN 1 AND 64), runner TEXT NOT NULL \
     CHECK(length(runner) BETWEEN 1 AND 64), resource TEXT NOT NULL \
     CHECK(length(resource) BETWEEN 1 AND 64), incarnation TEXT NOT NULL \
     CHECK(length(incarnation) BETWEEN 1 AND 64), suite TEXT NOT NULL \
     CHECK(length(suite) BETWEEN 1 AND 64), commitment BLOB NOT NULL \
     CHECK(length(commitment)=32), public_key BLOB NOT NULL \
     CHECK(length(public_key) BETWEEN 1 AND 8192), scopes INTEGER NOT NULL \
     CHECK(scopes BETWEEN 1 AND 7), generation INTEGER NOT NULL \
     CHECK(typeof(generation)='integer' AND generation BETWEEN 1 AND \
     9007199254740991), issued_us INTEGER NOT NULL \
     CHECK(typeof(issued_us)='integer' AND issued_us>=0), expires_us INTEGER \
     NOT NULL CHECK(typeof(expires_us)='integer' AND expires_us>issued_us AND \
     expires_us-issued_us<=60000000), consumed INTEGER NOT NULL DEFAULT 0 \
     CHECK(consumed IN (0,1)), revoked INTEGER NOT NULL DEFAULT 0 \
     CHECK(revoked IN (0,1)))";
    "CREATE TABLE content_grants (id TEXT PRIMARY KEY NOT NULL \
     CHECK(length(id) BETWEEN 1 AND 64), approval TEXT UNIQUE NOT NULL \
     REFERENCES content_grant_approvals(id), revoked INTEGER NOT NULL DEFAULT \
     0 CHECK(revoked IN (0,1)))";
    "CREATE TABLE content_grant_audit (number INTEGER PRIMARY KEY, approval \
     TEXT NOT NULL, action TEXT NOT NULL CHECK(action IN \
     ('approved','consumed','revoked')), actor_uid INTEGER NOT NULL)";
    "CREATE TABLE recovery_clock (id INTEGER PRIMARY KEY CHECK(id=1), \
     high_water_us INTEGER NOT NULL CHECK(typeof(high_water_us)='integer' AND \
     high_water_us>=0))";
    "CREATE TABLE content_lifecycle_state (id INTEGER PRIMARY KEY NOT NULL \
     CHECK(id=1), generation INTEGER NOT NULL CHECK(typeof(generation)='integer' \
     AND generation>=0), client_version INTEGER NOT NULL \
     CHECK(typeof(client_version)='integer' AND client_version>=0), \
     sender_key_epoch INTEGER NOT NULL CHECK(typeof(sender_key_epoch)='integer' \
     AND sender_key_epoch>=0), recovery_counter INTEGER NOT NULL \
     CHECK(typeof(recovery_counter)='integer' AND recovery_counter>=0))";
    "CREATE TABLE content_lifecycle_actors (runner TEXT NOT NULL, resource TEXT \
     NOT NULL, incarnation TEXT NOT NULL, owner_subject TEXT NOT NULL, \
     PRIMARY KEY(runner,resource,incarnation,owner_subject))";
    "CREATE TABLE content_lifecycle_intents (id TEXT PRIMARY KEY NOT NULL \
     CHECK(length(id) BETWEEN 1 AND 64), canonical BLOB UNIQUE NOT NULL, \
     digest BLOB UNIQUE NOT NULL CHECK(length(digest)=32), operation TEXT NOT \
     NULL CHECK(operation IN ('add','revoke','recover')), owner_subject TEXT NOT \
     NULL CHECK(length(owner_subject) BETWEEN 1 AND 128), runner TEXT NOT NULL \
     CHECK(length(runner) BETWEEN 1 AND 64), resource TEXT NOT NULL \
     CHECK(length(resource) BETWEEN 1 AND 64), incarnation TEXT NOT NULL \
     CHECK(length(incarnation) BETWEEN 1 AND 64), device TEXT NOT NULL \
     CHECK(length(device) BETWEEN 1 AND 64), key_digest BLOB NOT NULL \
     CHECK(length(key_digest)=32), predecessor_generation INTEGER NOT NULL, \
     predecessor_version INTEGER NOT NULL, predecessor_epoch INTEGER NOT NULL, \
     proposed_generation INTEGER NOT NULL, proposed_version INTEGER NOT NULL, \
     proposed_epoch INTEGER NOT NULL, old_counter INTEGER, new_counter INTEGER, \
     offer_digest BLOB NOT NULL CHECK(length(offer_digest)=32), expires_us \
     INTEGER NOT NULL, delivery_claims INTEGER NOT NULL DEFAULT 0 \
     CHECK(delivery_claims BETWEEN 0 AND 16), phase TEXT NOT NULL \
     CHECK(phase IN ('pending','committed','aborted')), created_us INTEGER NOT \
     NULL, terminal_us INTEGER)";
    "CREATE TABLE content_lifecycle_audit (number INTEGER PRIMARY KEY, intent \
     TEXT NOT NULL, action TEXT NOT NULL CHECK(action IN \
     ('prepared','delivered','committed','revoked','aborted','compacted')), \
     at_us INTEGER NOT NULL CHECK(typeof(at_us)='integer' AND at_us>=0))";
  ]

let v1_version_statement =
  "CREATE TABLE content_grant_version (version INTEGER NOT NULL \
   CHECK(version=1))"

let lifecycle_statement sql =
  String.starts_with ~prefix:"CREATE TABLE content_lifecycle_" sql

let v1_schema_statements =
  v1_version_statement
  :: List.filter
       (fun sql ->
         not (String.starts_with ~prefix:"CREATE TABLE content_grant_version" sql)
         && not (lifecycle_statement sql))
       schema_statements

let validate ~path =
  Result.map_error
    (fun _ -> Refused)
    (Private_local_file.validate_existing ~profile:Content_grant ~path)

let owner_uid (t : t) = t.uid

let revalidate t =
  Result.map
    (fun _ -> ())
    (Result.map_error
       (fun _ -> Refused)
       (Private_local_file.revalidate ~profile:Content_grant t))

let map_connection = function
  | Connection.Deadline -> Deadline
  | _ -> Unavailable

let budget ~now ~deadline =
  if Mtime.compare (now ()) deadline >= 0 then Error Deadline else Ok ()

let with_open ~now ~deadline opener (t : t) =
  match budget ~now ~deadline with
  | Error e -> Error e
  | Ok () -> (
      match Private_local_file.open_pinned ~profile:Content_grant t with
      | Error _ -> Error Refused
      | Ok pinned -> (
          let opened =
            Fun.protect
              ~finally:(fun () -> Private_local_file.close_pinned pinned)
              (fun () ->
                opener ~deadline:(now, deadline)
                  (Private_local_file.pinned_path pinned))
          in
          match opened with
          | Error e -> Error (map_connection e)
          | Ok connection ->
              let transferred = ref false in
              let completed = ref false in
              Fun.protect
                ~finally:(fun () ->
                  if not !transferred then
                    if !completed then ignore (Connection.close connection)
                    else try ignore (Connection.close connection) with _ -> ())
                (fun () ->
                  let outcome =
                    match revalidate t with
                    | Error e -> Error e
                    | Ok () -> (
                        match Connection.Foreign_primary.capture now with
                        | Error primary ->
                            Connection.Foreign_primary.propagate primary
                        | Ok sampled when Mtime.compare sampled deadline >= 0 ->
                            Error Deadline
                        | Ok _ ->
                            let accepted = Ok connection in
                            transferred := true;
                            accepted)
                  in
                  completed := true;
                  outcome)))

let exact_schema c =
  let expected = List.sort compare schema_statements in
  match
    Connection.select c
      "SELECT sql FROM sqlite_master WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY \
       sql"
      []
  with
  | Ok rows when rows = List.map (fun sql -> [ Some sql ]) expected -> (
      match
        Connection.select c "SELECT version FROM content_grant_version" []
      with
      | Ok [ [ Some "2" ] ] -> Ok ()
      | _ -> Error Refused)
  | _ -> Error Refused

let exact_v1_schema c =
  let expected = List.sort compare v1_schema_statements in
  match
    Connection.select c
      "SELECT sql FROM sqlite_master WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY \
       sql"
      []
  with
  | Ok rows when rows = List.map (fun sql -> [ Some sql ]) expected -> (
      match Connection.select c "SELECT version FROM content_grant_version" [] with
      | Ok [ [ Some "1" ] ] -> Ok ()
      | _ -> Error Refused)
  | _ -> Error Refused

let migrate_v1_to_v2_before ~now ~deadline t =
  match
    with_open ~now ~deadline
      (fun ~deadline path -> Connection.open_ ~deadline path)
      t
  with
  | Error error -> Error error
  | Ok connection ->
         Fun.protect
           ~finally:(fun () -> ignore (Connection.close connection))
           (fun () ->
             match exact_schema connection with
             | Ok () -> Ok ()
             | Error _ -> (
                 match exact_v1_schema connection with
                 | Error _ -> Error Refused
                 | Ok () ->
                     let migrate () =
                       let statements =
                         [
                           "ALTER TABLE content_grant_version RENAME TO \
                            content_grant_version_v1";
                           List.hd schema_statements;
                           "INSERT INTO content_grant_version(version) VALUES (2)";
                           "DROP TABLE content_grant_version_v1";
                         ]
                         @ List.filter lifecycle_statement schema_statements
                         @ [
                             "INSERT INTO content_lifecycle_state(id,generation,client_version,sender_key_epoch,recovery_counter) SELECT 1,COALESCE(MAX(generation),0),0,0,0 FROM content_grant_approvals";
                           ]
                       in
                       List.fold_left
                         (fun result sql ->
                           Result.bind result (fun () ->
                               Result.bind (budget ~now ~deadline) (fun () ->
                                   Result.map_error map_connection
                                     (Connection.exec connection sql))))
                         (Ok ()) statements
                     in
                     (match
                        Connection.immediate
                          ~before_commit:(fun () -> budget ~now ~deadline)
                          connection migrate
                      with
                     | Error error -> Error (map_connection error)
                     | Ok (Error error) -> Error error
                     | Ok (Ok ()) -> exact_schema connection)))

let open_empty_before ~now ~deadline t =
  with_open ~now ~deadline
    (fun ~deadline path -> Connection.open_for_provision ~deadline path)
    t

let open_before ~now ~deadline (t : t) =
  match revalidate t with
  | Error e -> Error e
  | Ok () -> (
      match Private_local_file.open_pinned ~profile:Content_grant t with
      | Error _ -> Error Refused
      | Ok pinned -> (
          let inspected =
            Fun.protect
              ~finally:(fun () -> Private_local_file.close_pinned pinned)
              (fun () ->
                Connection.inspect ~deadline:(now, deadline)
                  (Private_local_file.pinned_path pinned)
                  exact_schema)
          in
          match inspected with
          | Error e -> Error (map_connection e)
          | Ok (Error e) -> Error e
          | Ok (Ok ()) -> (
              match revalidate t with
              | Error e -> Error e
              | Ok () ->
                  with_open ~now ~deadline
                    (fun ~deadline path -> Connection.open_ ~deadline path)
                    t)))
