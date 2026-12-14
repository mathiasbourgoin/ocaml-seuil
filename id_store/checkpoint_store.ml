type snapshot = { floor : int64; digest : string }
type error = Refused | Unavailable | Unknown | Sealed
type t = {
  location : Private_local_file.location;
  issuer : string; audience : string; runner : string;
  domain : Domain.id; uid : int; mutable closed : bool;
}

let ( let* ) = Result.bind
let ddl = {|CREATE TABLE checkpoint_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version INTEGER NOT NULL CHECK (version = 1),
  issuer TEXT NOT NULL, audience TEXT NOT NULL, runner_id TEXT NOT NULL,
  floor INTEGER NOT NULL CHECK (floor >= 0),
  digest BLOB NOT NULL CHECK (length(digest) = 32)
) STRICT|}

let normalized sql =
  sql |> String.split_on_char '\n' |> String.concat " "
  |> String.split_on_char ' ' |> List.filter ((<>) "") |> String.concat " "

let schema connection =
  match Connection.select connection
    "SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name" [] with
  | Ok [[Some "checkpoint_state"; Some sql]] when normalized sql = normalized ddl -> Ok ()
  | Ok _ -> Error Sealed
  | Error _ -> Error Unavailable

let digest_equal left right =
  String.length left = 32 && String.length right = 32 &&
  Digestif.SHA256.equal (Digestif.SHA256.of_raw_string left)
    (Digestif.SHA256.of_raw_string right)

let identity value = String.length value > 0 && String.length value <= 2048 &&
  not (String.contains value '\000')

let open_checked location =
  (* Inspect the existing file only after validating its hot journal and
     siblings. Inspection cannot initialize or migrate a missing store. *)
  let* _ = Result.map_error (fun _ -> Unavailable)
    (Private_local_file.revalidate ~profile:Private_local_file.Checkpoint location) in
  let* () = match Connection.inspect location.Private_local_file.path schema with
    | Ok outcome -> outcome | Error _ -> Error Unavailable in
  let* connection = Result.map_error (fun _ -> Unavailable)
    (Private_local_file.open_existing ~profile:Private_local_file.Checkpoint location) in
  let transferred = ref false in
  Fun.protect ~finally:(fun () ->
    if not !transferred then ignore (Connection.close connection)) (fun () ->
    match schema connection with
    | Ok () -> transferred := true; Ok connection
    | Error error -> Error error)

let current connection t =
  match Connection.select connection
    "SELECT version,issuer,audience,runner_id,floor,digest FROM checkpoint_state WHERE id=1" [] with
  | Ok [[Some "1"; Some issuer; Some audience; Some runner; Some floor; Some digest]]
    when issuer = t.issuer && audience = t.audience && runner = t.runner ->
    (match Int64.of_string_opt floor with
    | Some floor when floor >= 0L && String.length digest = 32 &&
        (floor <> 0L || digest_equal digest (String.make 32 '\000')) -> Ok {floor; digest}
    | _ -> Error Sealed)
  | Ok _ -> Error Sealed
  | Error _ -> Error Unavailable

let owned t = not t.closed && t.uid = Unix.geteuid () && t.domain = Domain.self ()

let with_connection t operation =
  if not (owned t) then Error Refused else
  let* connection = open_checked t.location in
  Fun.protect ~finally:(fun () -> ignore (Connection.close connection))
    (fun () -> operation connection)

let configure ~database ~issuer ~audience ~runner_id =
  if not (identity issuer && identity audience && identity runner_id) then Error Refused else
  let* location = Result.map_error (fun _ -> Unavailable)
    (Private_local_file.validate_existing ~profile:Private_local_file.Checkpoint ~path:database) in
  let t = {location; issuer; audience; runner=runner_id; domain=Domain.self ();
           uid=Unix.geteuid (); closed=false} in
  let* _ = with_connection t (fun connection -> current connection t) in Ok t

let read t = with_connection t (fun connection -> current connection t)

let advance t ~expected ~digest =
  if expected.floor < 0L || expected.floor = Int64.max_int ||
    String.length expected.digest <> 32 || String.length digest <> 32 then Error Refused else
  with_connection t (fun connection ->
    match Connection.immediate connection (fun () ->
      let* before = current connection t in
      if before.floor <> expected.floor || not (digest_equal before.digest expected.digest)
      then Error Sealed else
      let floor = Int64.succ before.floor in
      match Connection.run connection
        "UPDATE checkpoint_state SET floor=?1,digest=?2 WHERE id=1 AND floor=?3 AND digest=?4"
        [Connection.Text (Int64.to_string floor); Connection.Blob digest;
         Connection.Text (Int64.to_string before.floor); Connection.Blob before.digest] with
      | Ok 1 -> Ok {floor; digest}
      | Ok _ -> Error Sealed
      | Error _ -> Error Unavailable) with
    | Ok outcome -> outcome
    | Error _ -> Error Unknown)

let close t = if t.domain = Domain.self () && t.uid = Unix.geteuid () then t.closed <- true

module Lanes = struct
  type owner = { generation:int64; digest:string; max_lanes:int }
  type lane = { owner_generation:int64; key:string; floor:int64; digest:string }
  type error = Refused | Busy | Unavailable | Unknown | Sealed
  type t = { location:Private_local_file.location; issuer:string; audience:string;
             runner:string; domain:Domain.id; uid:int; mutable closed:bool;
             custody:Private_custody.t option; conversion:string option;
             retirement:bool; frontier:(int64 * string) option }
  type conversion_context={store:t;converted:bool}
  let owner_ddl = {|CREATE TABLE checkpoint_lane_owner (
    id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version=2),
    issuer TEXT NOT NULL, audience TEXT NOT NULL, runner_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation>=0),
    digest BLOB NOT NULL CHECK (length(digest)=32),
    max_lanes INTEGER NOT NULL CHECK (max_lanes BETWEEN 1 AND 256)
  ) STRICT|}
  let lanes_ddl = {|CREATE TABLE checkpoint_lanes (
    lane_key BLOB PRIMARY KEY CHECK (length(lane_key)=32),
    floor INTEGER NOT NULL CHECK (floor>0),
    digest BLOB NOT NULL CHECK (length(digest)=32)
  ) STRICT|}
  let custody_ddl = {|CREATE TABLE checkpoint_custody_profile (
    id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version=3),
    issuer TEXT NOT NULL, audience TEXT NOT NULL, runner_id TEXT NOT NULL,
    conversion BLOB NOT NULL CHECK (length(conversion)=32)
  ) STRICT|}
  let retirement_custody_ddl = {|CREATE TABLE checkpoint_custody_profile (
    id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version=4),
    issuer TEXT NOT NULL, audience TEXT NOT NULL, runner_id TEXT NOT NULL,
    conversion BLOB NOT NULL CHECK (length(conversion)=32)
  ) STRICT|}
  let storage outcome=Result.map_error (fun _->Unavailable) outcome
  let changed=function Ok 1->Ok() | Ok _->Error Sealed | Error _->Error Unavailable
  let schema connection =
    let* rows=storage(Connection.select connection
      "SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name" []) in
    let expected=["checkpoint_lane_owner",owner_ddl;"checkpoint_lanes",lanes_ddl;
                  "checkpoint_state",ddl] in
    let actual=List.map(fun (name,sql)->[Some name;Some(normalized sql)]) expected in
    if List.map(List.map(Option.map normalized)) rows=actual then Ok() else Error Sealed
  let owned t=not t.closed && t.domain=Domain.self() && t.uid=Unix.geteuid()
  let custody_schema ~retirement ~issuer ~audience ~runner ~conversion connection =
      let* rows=storage(Connection.select connection
        "SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name" []) in
      let profile_ddl=if retirement then retirement_custody_ddl else custody_ddl in
      let expected=["checkpoint_custody_profile",profile_ddl;
        "checkpoint_lane_owner",owner_ddl;"checkpoint_lanes",lanes_ddl;
        "checkpoint_state",ddl] @ (if retirement then
          ["runner_retired_keys",Runner_activation_schema.retirement_statement;
           "runner_retirement_frontier",Runner_activation_schema.retirement_frontier_statement]
          else []) in
      let actual=List.map(fun(name,sql)->[Some name;Some(normalized sql)])expected in
      if List.map(List.map(Option.map normalized))rows<>actual then Error Sealed else
      let* marker=storage(Connection.select connection
        "SELECT version,issuer,audience,runner_id,conversion FROM checkpoint_custody_profile WHERE id=1" []) in
      if marker=[[Some(if retirement then "4" else "3");Some issuer;Some audience;Some runner;Some conversion]]
      then Ok() else Error Sealed
  let schema_for t connection = match t.conversion with
    |None -> schema connection
    |Some conversion -> custody_schema ~retirement:t.retirement ~issuer:t.issuer
      ~audience:t.audience ~runner:t.runner ~conversion connection
  let retirement_frontier connection =
    let* rows=storage(Connection.select connection
      "SELECT sequence,digest,paired FROM runner_retirement_frontier WHERE id=1" []) in
    match rows with
    |[[Some sequence;Some digest;Some("0"|"1" as paired)]] ->
      (match Int64.of_string_opt sequence with
      |Some sequence when sequence>=0L && String.length digest=32 &&
        (sequence<>0L || digest=String.make 32 '\000')->Ok((sequence,digest),paired="1")
      |_->Error Sealed)
    |_->Error Sealed
  let runtime_frontier t connection = match t.frontier with
    |None->Ok()
    |Some expected ->
      let* actual,paired=retirement_frontier connection in
      if actual=expected && paired then Ok() else Error Sealed
  let cold_digest ~issuer ~audience ~runner_id (expected:snapshot) max_lanes =
    Digestif.SHA256.(to_raw_string(digest_string("seuil-runner-lane-cold-v2\000" ^
      Yojson.Safe.to_string(`List(List.map(fun value->`String value)
        [issuer;audience;runner_id;Int64.to_string expected.floor;
         Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet expected.digest;
         string_of_int max_lanes])))))
  let budget now deadline=if Mtime.compare(now())deadline<0 then Ok() else Error Refused
  let with_connection t ~now ~deadline operation =
    if not(owned t) then Error Refused else
    let* ()=match t.custody with
      |None->Ok()
      |Some custody->Result.map_error(fun _->Refused)(Private_custody.advance_revision custody) in
    let primary=ref None in
    (* Connection's legacy open/inspect do not protect a fatal clock raised
       during setup. Exhaust its SQL budget instead, then rethrow the exact
       recorded primary only after that owned handle has been closed. *)
    let clock()=match !primary with Some _->deadline|None->
      match Connection.Foreign_primary.capture now with
      |Ok value->value|Error captured->primary:=Some captured;deadline in
    let check()=let result=budget clock deadline in
      match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->
      let* ()=result in
      match t.custody with
      |None->Ok()
      |Some custody->
        let* ()=Result.map_error(fun _->Refused)(Private_custody.check custody) in
        let result=budget clock deadline in
        match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->result in
    let* ()=check() in
    let* _=Result.map_error(fun _->Unavailable)
      (Private_local_file.revalidate ~profile:Private_local_file.Checkpoint t.location) in
    let* ()=match Connection.inspect ~deadline:(clock,deadline) t.location.path (schema_for t) with
      |Ok result->(match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->result)
      |Error _->(match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->Error Unavailable) in
    let* connection=match Connection.open_ ~deadline:(clock,deadline) t.location.path with
      |Ok connection->Ok connection
      |Error _->(match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->Error Unavailable) in
    let perform () =
      let* _=Result.map_error(fun _->Unavailable)
        (Private_local_file.revalidate ~profile:Private_local_file.Checkpoint t.location) in
      let* ()=schema_for t connection in
      match Connection.immediate ~before_commit:check connection (fun()->
        let* ()=check() in
        let* ()=runtime_frontier t connection in operation connection) with
      |Ok result->result
      |Error _->(match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->Error Unknown) in
    let outcome=match Connection.Foreign_primary.capture perform with
      |Error captured->Connection.Foreign_primary.after_cleanup captured
          (fun()->ignore(Connection.close connection))
      |Ok outcome->ignore(Connection.close connection);outcome in
    (match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->());
    match outcome with Error _->outcome |Ok _->(match check() with Ok()->outcome|Error _->Error Unknown)
  let current connection t =
    let* rows=storage(Connection.select connection
      "SELECT generation,digest,max_lanes FROM checkpoint_lane_owner WHERE id=1 AND version=2 AND issuer=?1 AND audience=?2 AND runner_id=?3"
      [Connection.Text t.issuer;Connection.Text t.audience;Connection.Text t.runner]) in
    match rows with
    |[[Some generation;Some digest;Some capacity]]->
      (match Int64.of_string_opt generation,int_of_string_opt capacity with
      |Some generation,Some max_lanes when generation>=0L && String.length digest=32 &&
        max_lanes>=1 && max_lanes<=256->
        if generation<>0L then Ok {generation;digest;max_lanes} else
        let* legacy=storage(Connection.select connection
          "SELECT floor,digest FROM checkpoint_state WHERE id=1 AND version=1 AND issuer=?1 AND audience=?2 AND runner_id=?3"
          [Connection.Text t.issuer;Connection.Text t.audience;Connection.Text t.runner]) in
        (match legacy with
        |[[Some floor;Some prior_digest]]->(match Int64.of_string_opt floor with
          |Some floor when floor>=0L && String.length prior_digest=32 &&
            digest_equal digest (cold_digest ~issuer:t.issuer ~audience:t.audience ~runner_id:t.runner
              {floor;digest=prior_digest} max_lanes)->Ok {generation;digest;max_lanes}
          |_->Error Sealed)
        |_->Error Sealed)
      |_->Error Sealed)
    |_->Error Sealed
  let same_owner (a:owner) (b:owner)=a.generation=b.generation && a.max_lanes=b.max_lanes &&
    digest_equal a.digest b.digest
  let check_owner connection t expected=
    let* actual=current connection t in
    if same_owner actual expected then Ok() else Error Sealed
  let configure ~database ~issuer ~audience ~runner_id ~now ~deadline =
    if not(identity issuer && identity audience && identity runner_id) then Error Refused else
    let* location=Result.map_error(fun _->Unavailable)
      (Private_local_file.validate_existing ~profile:Private_local_file.Checkpoint ~path:database) in
    let t={location;issuer;audience;runner=runner_id;domain=Domain.self();uid=Unix.geteuid();closed=false;
      custody=None;conversion=None;retirement=false;frontier=None} in
    let* _=with_connection t ~now ~deadline(fun connection->current connection t) in Ok t
  let guarded_location ~database ~issuer ~audience ~runner_id ~custody ~conversion =
    if not(identity issuer && identity audience && identity runner_id) ||
      (match conversion with Some value->String.length value<>32|None->false)
    then Error Refused else
    let* ()=Result.map_error(fun _->Refused)(Private_custody.check custody) in
    let* location=Result.map_error(fun _->Unavailable)
      (Private_local_file.validate_existing ~profile:Private_local_file.Checkpoint ~path:database) in
    Ok{location;issuer;audience;runner=runner_id;domain=Domain.self();uid=Unix.geteuid();closed=false;
      custody=Some custody;conversion;retirement=false;frontier=None}
  let configure_custodied ~database ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline =
    let* t=guarded_location ~database ~issuer ~audience ~runner_id ~custody ~conversion:(Some conversion) in
    let* _=with_connection t ~now ~deadline(fun connection->current connection t) in Ok t
  let configure_retirement ~database ~issuer ~audience ~runner_id ~custody ~conversion
      ~frontier ~now ~deadline =
    let sequence,digest=frontier in
    if sequence<0L || String.length digest<>32 then Error Refused else
    let* t=guarded_location ~database ~issuer ~audience ~runner_id ~custody ~conversion:(Some conversion) in
    let t={t with retirement=true;frontier=Some frontier} in
    let* _=with_connection t ~now ~deadline(fun connection->current connection t) in Ok t
  let configure_conversion ~database ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline =
    let guarded=configure_custodied ~database ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline in
    match guarded with
    |Ok store->Ok({store;converted=true},true)
    |Error Sealed->
      let* store=guarded_location ~database ~issuer ~audience ~runner_id ~custody ~conversion:None in
      let* _=with_connection store ~now ~deadline(fun connection->current connection store) in
      Ok({store;converted=false},false)
    |Error error->Error error
  let convert_custodied ~database ~issuer ~audience ~runner_id ~custody ~conversion ~(expected:owner) ~now ~deadline =
    if String.length conversion<>32 then Error Refused else
    let* t=guarded_location ~database ~issuer ~audience ~runner_id ~custody ~conversion:None in
    with_connection t ~now ~deadline(fun connection->
      let* actual=current connection t in
      if actual<>expected then Error Sealed else
      let* ()=storage(Connection.exec connection custody_ddl) in
      changed(Connection.run connection
        "INSERT INTO checkpoint_custody_profile(id,version,issuer,audience,runner_id,conversion) VALUES(1,3,?1,?2,?3,?4)"
        [Connection.Text issuer;Connection.Text audience;Connection.Text runner_id;Connection.Blob conversion]))
  let read_owner t ~now ~deadline=with_connection t ~now ~deadline(fun connection->current connection t)
  let conversion_owner context ~now ~deadline=read_owner context.store ~now ~deadline
  let dispose_conversion context=
    let store=context.store in if owned store then store.closed<-true
  let advance_owner t ~expected ~digest ~now ~deadline =
    if expected.generation=Int64.max_int || String.length digest<>32 then Error Sealed else
    with_connection t ~now ~deadline(fun connection->
      let* ()=check_owner connection t expected in
      let generation=Int64.succ expected.generation in
      let* ()=changed(Connection.run connection
        "UPDATE checkpoint_lane_owner SET generation=?1,digest=?2 WHERE id=1 AND generation=?3 AND digest=?4"
        [Connection.Text(Int64.to_string generation);Connection.Blob digest;
         Connection.Text(Int64.to_string expected.generation);Connection.Blob expected.digest]) in
      Ok {expected with generation;digest})
  let lane_current ?(retirement=false) connection (owner:owner) key =
    let* ()=if not retirement then Ok() else
      let* rows=storage(Connection.select connection
        "SELECT 1 FROM runner_retired_keys WHERE lane_key=?1" [Connection.Blob key]) in
      if rows=[] then Ok() else Error Sealed in
    let* rows=storage(Connection.select connection
      "SELECT floor,digest FROM checkpoint_lanes WHERE lane_key=?1" [Connection.Blob key]) in
    match rows with
    |[]->Ok {owner_generation=owner.generation;key;floor=0L;digest=String.make 32 '\000'}
    |[[Some floor;Some digest]]->(match Int64.of_string_opt floor with
      |Some floor when floor>0L && String.length digest=32->
        Ok {owner_generation=owner.generation;key;floor;digest}
      |_->Error Sealed)
    |_->Error Sealed
  let read_lane t ~owner ~key ~now ~deadline =
    if String.length key<>32 then Error Refused else
    with_connection t ~now ~deadline(fun connection->
      let* ()=check_owner connection t owner in lane_current ~retirement:t.retirement connection owner key)
  let advance_lane t ~owner ~expected ~digest ~now ~deadline =
    if String.length expected.key<>32 || String.length expected.digest<>32 ||
       String.length digest<>32 || expected.floor<0L || expected.floor=Int64.max_int ||
       owner.generation<=0L || expected.owner_generation<>owner.generation then Error Refused else
    with_connection t ~now ~deadline(fun connection->
      let* ()=check_owner connection t owner in
      let* actual=lane_current ~retirement:t.retirement connection owner expected.key in
      if actual.floor<>expected.floor || not(digest_equal actual.digest expected.digest)
      then Error Sealed else
      let floor=Int64.succ expected.floor in
      let* ()=if expected.floor=0L then (
        let count_sql=if t.retirement then
          "SELECT count(*) FROM checkpoint_lanes AS k WHERE NOT EXISTS (SELECT 1 FROM runner_retired_keys AS r WHERE r.lane_key=k.lane_key)"
          else "SELECT count(*) FROM checkpoint_lanes" in
        let* rows=storage(Connection.select connection count_sql []) in
        match rows with
        |[[Some count]]->(match int_of_string_opt count with
          |Some count when count>=0 && count<owner.max_lanes->changed(Connection.run connection
            "INSERT INTO checkpoint_lanes(lane_key,floor,digest) VALUES(?1,?2,?3)"
            [Connection.Blob expected.key;Connection.Text(Int64.to_string floor);Connection.Blob digest])
          |Some count when count>=owner.max_lanes->Error Busy |_->Error Sealed)
        |_->Error Sealed)
      else changed(Connection.run connection
        "UPDATE checkpoint_lanes SET floor=?1,digest=?2 WHERE lane_key=?3 AND floor=?4 AND digest=?5"
        [Connection.Text(Int64.to_string floor);Connection.Blob digest;Connection.Blob expected.key;
         Connection.Text(Int64.to_string expected.floor);Connection.Blob expected.digest]) in
      Ok {expected with floor;digest})
  let provision_empty_custodied ~database ~issuer ~audience ~runner_id ~max_lanes
      ~custody ~conversion ~now ~deadline =
    let printable value=String.for_all(fun c->Char.code c>=32 && Char.code c<=126)value in
    if not(identity issuer && identity audience && identity runner_id && String.length runner_id<=128
      && printable issuer && printable audience && printable runner_id)
      || max_lanes<1 || max_lanes>256 || String.length conversion<>32 then Error Refused else
    let original_now=now and primary=ref None in
    let now()=match !primary with Some _->deadline|None->
      match Connection.Foreign_primary.capture original_now with
      |Ok value->value|Error captured->primary:=Some captured;deadline in
    let checked result=match !primary with None->result
      |Some captured->Connection.Foreign_primary.propagate captured in
    let* location=Result.map_error(fun _->Refused)
      (Private_local_file.validate_existing ~profile:Private_local_file.Checkpoint ~path:database) in
    let sidecars_absent ()=
      let rec loop=function []->Ok()|suffix::rest->
        match Unix.lstat(database^suffix) with
        |_->Error Refused
        |exception Unix.Unix_error(Unix.ENOENT,_,_)->loop rest
        |exception Unix.Unix_error _->Error Unavailable in
      loop["-journal";"-wal";"-shm"] in
    let gate ()=
      if Mtime.compare(now())deadline>=0 then checked(Error Refused) else
      let* ()=Result.map_error(fun _->Refused)(Private_custody.check custody) in
      let* _=Result.map_error(fun _->Refused)
        (Private_local_file.revalidate ~profile:Private_local_file.Checkpoint location) in
      checked(if Mtime.compare(now())deadline>=0 then Error Refused else Ok()) in
    let* ()=gate() in let* ()=sidecars_absent() in
    let* ()=Result.map_error(fun _->Refused)(Private_custody.advance_revision custody) in
    let* connection=Result.map_error(fun _->Unavailable)
      (checked(Connection.open_for_provision ~deadline:(now,deadline) database)) in
    let wrote=ref false in
    let body ()=
      let* ()=gate() in let* ()=sidecars_absent() in
      let result=Connection.immediate ~before_commit:gate connection(fun()->
        let* ()=gate() in
        let* empty=Result.map_error(fun _->Unavailable)(Connection.empty_for_provision connection) in
        if not empty then Error Refused else
        let rec create=function []->Ok()|sql::rest->wrote:=true;
          let* ()=storage(Connection.exec connection sql) in create rest in
        let* ()=create[ddl;owner_ddl;lanes_ddl;custody_ddl] in
        let* ()=changed(Connection.run connection
          "INSERT INTO checkpoint_state(id,version,issuer,audience,runner_id,floor,digest) VALUES(1,1,?1,?2,?3,0,?4)"
          [Connection.Text issuer;Connection.Text audience;Connection.Text runner_id;Connection.Blob(String.make 32 '\000')]) in
        let* ()=changed(Connection.run connection
          "INSERT INTO checkpoint_lane_owner(id,version,issuer,audience,runner_id,generation,digest,max_lanes) VALUES(1,2,?1,?2,?3,0,?4,?5)"
          [Connection.Text issuer;Connection.Text audience;Connection.Text runner_id;
           Connection.Blob(cold_digest ~issuer ~audience ~runner_id {floor=0L;digest=String.make 32 '\000'} max_lanes);
           Connection.Int max_lanes]) in
        changed(Connection.run connection
          "INSERT INTO checkpoint_custody_profile(id,version,issuer,audience,runner_id,conversion) VALUES(1,3,?1,?2,?3,?4)"
          [Connection.Text issuer;Connection.Text audience;Connection.Text runner_id;Connection.Blob conversion])) in
      let* ()=checked(match result with Ok result->result|Error _->Error(if !wrote then Unknown else Unavailable)) in
      let* ()=Result.map_error(fun _->Unknown)(gate()) in
      let* ()=Result.map_error(fun _->Unknown)(checked(Connection.finish_provision connection)) in
      let* ()=Result.map_error(fun _->Unknown)(gate()) in
      let verify ()=
        let* ()=custody_schema ~retirement:false ~issuer ~audience ~runner:runner_id ~conversion connection in
        let* legacy=storage(Connection.select connection
          "SELECT id,version,issuer,audience,runner_id,floor,digest FROM checkpoint_state" []) in
        let* owner=storage(Connection.select connection
          "SELECT id,version,issuer,audience,runner_id,generation,digest,max_lanes FROM checkpoint_lane_owner" []) in
        let* lanes=storage(Connection.select connection "SELECT count(*) FROM checkpoint_lanes" []) in
        if legacy=[[Some "1";Some "1";Some issuer;Some audience;Some runner_id;Some "0";Some(String.make 32 '\000')]]
          && owner=[[Some "1";Some "2";Some issuer;Some audience;Some runner_id;Some "0";
            Some(cold_digest ~issuer ~audience ~runner_id {floor=0L;digest=String.make 32 '\000'} max_lanes);
            Some(string_of_int max_lanes)]] && lanes=[[Some "0"]]
        then Ok() else Error Sealed in
      let* ()=Result.map_error(fun _->Unknown)(checked(verify())) in
      Result.map_error(fun _->Unknown)(gate()) in
    let outcome=Connection.Foreign_primary.capture body in
    let closed=try Connection.close connection with _->Error Connection.Closed in
    match outcome with Error captured->Connection.Foreign_primary.propagate captured
    |Ok result->checked(if Result.is_error closed then Error(if !wrote then Unknown else Unavailable) else result)

  let migrate_cold ~database ~issuer ~audience ~runner_id ~(expected:snapshot) ~max_lanes ~now ~deadline =
    if max_lanes<1 || max_lanes>256 || expected.floor<0L || String.length expected.digest<>32 ||
       not(identity issuer && identity audience && identity runner_id) then Error Refused else
    let primary=ref None in
    let clock()=match !primary with Some _->deadline|None->
      match Connection.Foreign_primary.capture now with
      |Ok value->value|Error captured->primary:=Some captured;deadline in
    let storage outcome=Result.map_error(fun _->Unavailable)outcome in
    let* ()=let result=budget clock deadline in
      match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->result in
    let* location=Result.map_error(fun _->Unavailable)
      (Private_local_file.validate_existing ~profile:Private_local_file.Checkpoint ~path:database) in
    (* Only the original exact v1 layout is eligible; v2 never silently resets. *)
    let legacy_schema connection=
      let* rows=storage(Connection.select connection
        "SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name" []) in
      if List.map(List.map(Option.map normalized))rows=
        [[Some "checkpoint_state";Some(normalized ddl)]] then Ok() else Error Sealed in
    let* ()=match Connection.inspect ~deadline:(clock,deadline) database legacy_schema with
      |Ok outcome->(match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->outcome)
      |Error _->(match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->Error Unavailable) in
    let* connection=match Connection.open_ ~deadline:(clock,deadline) database with
      |Ok connection->Ok connection
      |Error _->(match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->Error Unavailable) in
    let perform () =
      let* _=Result.map_error(fun _->Unavailable)
        (Private_local_file.revalidate ~profile:Private_local_file.Checkpoint location) in
      match Connection.immediate ~before_commit:(fun()->budget clock deadline) connection(fun()->
        let* ()=legacy_schema connection in
        let* rows=storage(Connection.select connection
          "SELECT floor,digest FROM checkpoint_state WHERE id=1 AND version=1 AND issuer=?1 AND audience=?2 AND runner_id=?3"
          [Connection.Text issuer;Connection.Text audience;Connection.Text runner_id]) in
        if rows<>[[Some(Int64.to_string expected.floor);Some expected.digest]] then Error Sealed else
        let* ()=storage(Connection.exec connection owner_ddl) in
        let* ()=storage(Connection.exec connection lanes_ddl) in
        changed(Connection.run connection
          "INSERT INTO checkpoint_lane_owner(id,version,issuer,audience,runner_id,generation,digest,max_lanes) VALUES(1,2,?1,?2,?3,0,?4,?5)"
          [Connection.Text issuer;Connection.Text audience;Connection.Text runner_id;
           Connection.Blob(cold_digest ~issuer ~audience ~runner_id expected max_lanes);Connection.Int max_lanes])) with
      |Ok result->result |Error _->(match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->Error Unknown) in
    let outcome=match Connection.Foreign_primary.capture perform with
      |Error captured->Connection.Foreign_primary.after_cleanup captured
          (fun()->ignore(Connection.close connection))
      |Ok outcome->ignore(Connection.close connection);outcome in
    (match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->());
    match outcome with Error _->outcome |Ok()->
      let delivery=budget clock deadline in
      (match !primary with Some captured->Connection.Foreign_primary.propagate captured|None->());
      (match delivery with Ok()->Ok()|Error _->Error Unknown)
  let close t=if t.domain=Domain.self() && t.uid=Unix.geteuid() then t.closed<-true

  module ColdRetirement = struct
    type context = {store:t}
    type predecessor = {retained:bool;floor:int64;digest:string}
    type frontier = {sequence:int64;digest:string}
    type operation = {
      key:string;owner:owner;frontier:frontier;local:predecessor;
      checkpoint:predecessor;nonce:string;commitment:string;next:frontier;
    }
    let operation ~key ~(owner:owner) ~(frontier:frontier)
        ~(local:predecessor) ~(checkpoint:predecessor) ~nonce =
      let valid (value:predecessor)=value.floor>=0L && String.length value.digest=32 &&
        (value.retained || (value.floor=0L && value.digest=String.make 32 '\000')) in
      if String.length key<>32 || String.length nonce<>16 || owner.generation<0L ||
         String.length owner.digest<>32 || owner.max_lanes<1 || owner.max_lanes>256 ||
         frontier.sequence<0L || frontier.sequence=Int64.max_int || String.length frontier.digest<>32 ||
         not(valid local && valid checkpoint) || not(local.retained || checkpoint.retained)
      then Error Refused else
      let encode=Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet in
      let hash domain values=Digestif.SHA256.(to_raw_string(digest_string
        (domain ^ "\000" ^ Yojson.Safe.to_string(`List(List.map(fun value->`String value)values))))) in
      let predecessor (value:predecessor)=[(if value.retained then "1" else "0");
        Int64.to_string value.floor;encode value.digest] in
      let commitment=hash "seuil-runner-retirement-operation-v4"
        ([encode key;Int64.to_string owner.generation;encode owner.digest;
          string_of_int owner.max_lanes;Int64.to_string frontier.sequence;encode frontier.digest;encode nonce]
         @ predecessor local @ predecessor checkpoint) in
      let next={sequence=Int64.succ frontier.sequence;digest=hash "seuil-runner-retirement-frontier-v4"
        [Int64.to_string(Int64.succ frontier.sequence);encode frontier.digest;encode commitment]} in
      Ok{key;owner;frontier;local;checkpoint;nonce;commitment;next}

    let facts operation=operation.commitment,operation.next
    let original operation=operation.owner,operation.frontier,operation.local,
      operation.checkpoint,operation.nonce
    let configure ~database ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline =
      let* store=guarded_location ~database ~issuer ~audience ~runner_id ~custody ~conversion:(Some conversion) in
      let store={store with retirement=true} in
      let* _=with_connection store ~now ~deadline (fun connection->
        let* _=current connection store in retirement_frontier connection) in
      Ok{store}
    let upgrade ~database ~issuer ~audience ~runner_id ~custody ~conversion
        ~(expected:owner) ~now ~deadline =
      let* store=configure_custodied ~database ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline in
      with_connection store ~now ~deadline (fun connection->
        let* owner=current connection store in
        if owner<>expected then Error Sealed else
        let* ()=storage(Connection.exec connection "DROP TABLE checkpoint_custody_profile") in
        let* ()=storage(Connection.exec connection retirement_custody_ddl) in
        let* ()=changed(Connection.run connection
          "INSERT INTO checkpoint_custody_profile VALUES(1,4,?1,?2,?3,?4)"
          [Connection.Text issuer;Connection.Text audience;Connection.Text runner_id;Connection.Blob conversion]) in
        let* ()=storage(Connection.exec connection Runner_activation_schema.retirement_frontier_statement) in
        let* ()=storage(Connection.exec connection Runner_activation_schema.retirement_statement) in
        changed(Connection.run connection "INSERT INTO runner_retirement_frontier VALUES(1,0,?1,0)"
          [Connection.Blob(String.make 32 '\000')]))
    let owner context ~now ~deadline=read_owner context.store ~now ~deadline
    let frontier context ~now ~deadline=with_connection context.store ~now ~deadline (fun connection->
      let* (sequence,digest),paired=retirement_frontier connection in Ok({sequence;digest},paired))
    let target connection key =
      let* retired=storage(Connection.select connection
        "SELECT 1 FROM runner_retired_keys WHERE lane_key=?1" [Connection.Blob key]) in
      if retired<>[] then Error Sealed else
      let* rows=storage(Connection.select connection
        "SELECT floor,digest FROM checkpoint_lanes WHERE lane_key=?1" [Connection.Blob key]) in
      match rows with
      |[]->Ok{retained=false;floor=0L;digest=String.make 32 '\000'}
      |[[Some floor;Some digest]]->(match Int64.of_string_opt floor with
        |Some floor when floor>0L && String.length digest=32->Ok{retained=true;floor;digest}
        |_->Error Sealed)
      |_->Error Sealed
    let predecessor context ~key ~now ~deadline =
      if String.length key<>32 then Error Refused else
      with_connection context.store ~now ~deadline (fun connection->target connection key)
    let usable_capacity context ~now ~deadline=with_connection context.store ~now ~deadline (fun connection->
      let* rows=storage(Connection.select connection
        "SELECT count(*) FROM checkpoint_lanes AS k WHERE NOT EXISTS (SELECT 1 FROM runner_retired_keys AS r WHERE r.lane_key=k.lane_key)" []) in
      match rows with [[Some count]]->(match int_of_string_opt count with
        |Some count when count>=0->Ok count|_->Error Sealed)|_->Error Sealed)
    let persisted operation =
      let int value=Some(Int64.to_string value) and blob value=Some value in
      [blob operation.commitment;int operation.next.sequence;blob operation.frontier.digest;
       blob operation.next.digest;int operation.owner.generation;blob operation.owner.digest;
       Some(string_of_int operation.owner.max_lanes);blob operation.nonce;
       Some(if operation.local.retained then "1" else "0");int operation.local.floor;blob operation.local.digest;
       Some(if operation.checkpoint.retained then "1" else "0");int operation.checkpoint.floor;blob operation.checkpoint.digest]
    let marker_rows connection key=storage(Connection.select connection
      "SELECT operation,sequence,predecessor,frontier,owner_generation,owner_digest,max_lanes,nonce,retained,floor,digest,checkpoint_retained,checkpoint_floor,checkpoint_digest FROM runner_retired_keys WHERE lane_key=?1"
      [Connection.Blob key])
    let history context ~key ~now ~deadline =
      if String.length key<>32 then Error Refused else
      with_connection context.store ~now ~deadline (fun connection ->
        let* rows=marker_rows connection key in
        match rows with
        |[]->Ok None
        |[[Some commitment;Some sequence;Some prior;Some next;
           Some generation;Some owner_digest;Some capacity;Some nonce;
           Some retained;Some floor;Some digest;
           Some checkpoint_retained;Some checkpoint_floor;Some checkpoint_digest]]->
          (match Int64.of_string_opt sequence,Int64.of_string_opt generation,
             int_of_string_opt capacity,Int64.of_string_opt floor,
             Int64.of_string_opt checkpoint_floor with
          |Some sequence,Some generation,Some max_lanes,Some floor,Some checkpoint_floor
            when sequence>0L && List.mem retained ["0";"1"] &&
              List.mem checkpoint_retained ["0";"1"] ->
            let owner={generation;digest=owner_digest;max_lanes} in
            let frontier={sequence=Int64.pred sequence;digest=prior} in
            let local={retained=retained="1";floor;digest} in
            let checkpoint={retained=checkpoint_retained="1";
              floor=checkpoint_floor;digest=checkpoint_digest} in
            let* reconstructed=operation ~key ~owner ~frontier ~local ~checkpoint ~nonce in
            if reconstructed.commitment<>commitment || reconstructed.next.digest<>next ||
               rows<>[persisted reconstructed] then Error Sealed
            else Ok(Some reconstructed)
          |_->Error Sealed)
        |_->Error Sealed)
    let checked context connection expected=
      let* owner=current connection context.store in
      if owner<>expected.owner then Error Sealed else
      let* actual=operation ~key:expected.key ~owner ~frontier:expected.frontier
        ~local:expected.local ~checkpoint:expected.checkpoint ~nonce:expected.nonce in
      if persisted actual=persisted expected then Ok() else Error Sealed
    let commit context ~now ~deadline expected=with_connection context.store ~now ~deadline (fun connection->
      let* ()=checked context connection expected in
      let* rows=marker_rows connection expected.key in
      match rows with
      |[row] when row=persisted expected->Ok expected.next
      |[]->
        let* (sequence,digest),paired=retirement_frontier connection in
        if sequence<>expected.frontier.sequence || digest<>expected.frontier.digest || not paired
        then Error Sealed else
        let* checkpoint=target connection expected.key in
        if checkpoint<>expected.checkpoint then Error Sealed else
        let numeric value=Connection.Text(Int64.to_string value) in
        let* ()=changed(Connection.run connection
          "INSERT INTO runner_retired_keys VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)"
          [Connection.Blob expected.key;Connection.Blob expected.commitment;numeric expected.next.sequence;
           Connection.Blob expected.frontier.digest;Connection.Blob expected.next.digest;
           numeric expected.owner.generation;Connection.Blob expected.owner.digest;
           Connection.Int expected.owner.max_lanes;Connection.Blob expected.nonce;
           Connection.Int(if expected.local.retained then 1 else 0);numeric expected.local.floor;Connection.Blob expected.local.digest;
           Connection.Int(if checkpoint.retained then 1 else 0);numeric checkpoint.floor;Connection.Blob checkpoint.digest]) in
        let* ()=changed(Connection.run connection
          "UPDATE runner_retirement_frontier SET sequence=?1,digest=?2,paired=0 WHERE id=1 AND sequence=?3 AND digest=?4 AND paired=1"
          [numeric expected.next.sequence;Connection.Blob expected.next.digest;numeric sequence;Connection.Blob digest]) in
        Ok expected.next
      |_->Error Sealed)
    let complete context ~now ~deadline expected=with_connection context.store ~now ~deadline (fun connection->
      let* ()=checked context connection expected in
      let* rows=marker_rows connection expected.key in
      let* (sequence,digest),paired=retirement_frontier connection in
      if rows<>[persisted expected] || sequence<>expected.next.sequence || digest<>expected.next.digest
      then Error Sealed else if paired then Ok() else
      changed(Connection.run connection
        "UPDATE runner_retirement_frontier SET paired=1 WHERE id=1 AND sequence=?1 AND digest=?2 AND paired=0"
        [Connection.Text(Int64.to_string sequence);Connection.Blob digest]))
    let pair_empty context ~now ~deadline ~(expected:owner)=with_connection context.store ~now ~deadline (fun connection->
      let* ()=check_owner connection context.store expected in
      let* (sequence,digest),paired=retirement_frontier connection in
      let* markers=storage(Connection.select connection "SELECT 1 FROM runner_retired_keys LIMIT 1" []) in
      if sequence<>0L || digest<>String.make 32 '\000' || markers<>[] then Error Sealed
      else if paired then Ok() else
      changed(Connection.run connection
        "UPDATE runner_retirement_frontier SET paired=1 WHERE id=1 AND sequence=0 AND digest=?1 AND paired=0"
        [Connection.Blob digest]))
    let dispose context=close context.store
  end
end
