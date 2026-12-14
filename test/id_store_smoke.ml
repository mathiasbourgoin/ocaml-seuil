module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema

let expect label value = if not value then failwith label

let () =
  let path = Filename.temp_file "seuil-id-schema-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () ->
      List.iter
        (fun suffix ->
          let file = path ^ suffix in
          if Sys.file_exists file then Sys.remove file)
        [ ""; "-wal"; "-shm" ])
    (fun () ->
      let db = match Connection.open_ path with
        | Ok db -> db | Error _ -> failwith "open new SQLite database" in
      Fun.protect
        ~finally:(fun () -> ignore (Connection.close db))
        (fun () ->
          let first = match Schema.migrate db with
            | Ok change -> change | Error _ -> failwith "migrate new database" in
          expect "initial migration starts without a version"
            (first.from_version = None);
          expect "initial migration reaches the current version"
            (first.to_version = Schema.current_version);
          expect "schema validates after migration" (Schema.check db = Ok ());
          expect "schema layout validates after migration"
            (Schema.check_layout db = Ok ());
          let second = match Schema.migrate db with
            | Ok change -> change | Error _ -> failwith "repeat migration" in
          expect "migration is idempotent"
            (second.from_version = Some Schema.current_version
             && second.to_version = Schema.current_version)))
