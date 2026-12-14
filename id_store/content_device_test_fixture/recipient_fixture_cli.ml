(* Installed only by seuil-id-test-fixtures. This executable is deliberately
   separate from the production recipient library and accepts fixture data
   solely on stdin, never in process arguments or an HTTP request. *)
module G = Seuil_content_device.Grant

exception Invalid_fixture

let object_ = function
  | `Assoc fields ->
      let names = List.map fst fields in
      if List.length names <> List.length (List.sort_uniq String.compare names)
      then raise Invalid_fixture;
      fields
  | _ -> raise Invalid_fixture

let field name fields =
  match List.assoc_opt name fields with
  | Some value -> value
  | None -> raise Invalid_fixture

let string = function `String value -> value | _ -> raise Invalid_fixture
let text name fields = string (field name fields)

let id name fields =
  let value = text name fields in
  if String.length value = 0 || String.length value > 64
     || not
          (String.for_all
             (function
               | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' -> true
               | _ -> false)
             value)
  then raise Invalid_fixture;
  value

let scopes = function
  | `List values ->
      List.map
        (function
          | `String "read" -> G.Read
          | `String "input" -> G.Input
          | `String "restore" -> G.Restore
          | _ -> raise Invalid_fixture)
        values
  | _ -> raise Invalid_fixture

let read_request () =
  let buffer = Buffer.create 512 in
  let rec loop remaining =
    if remaining = 0 then raise Invalid_fixture;
    match input_char stdin with
    | '\n' -> ()
    | char -> Buffer.add_char buffer char; loop (remaining - 1)
    | exception End_of_file -> ()
  in
  loop 8192;
  try Yojson.Basic.from_string (Buffer.contents buffer) |> object_
  with Yojson.Json_error _ -> raise Invalid_fixture

let deadline () =
  match
    Mtime.add_span (Mtime_clock.now ())
      (Mtime.Span.of_uint64_ns 5_000_000_000L)
  with
  | Some value -> value
  | None -> raise Invalid_fixture

let create_or_add ~add request =
  let fields = object_ (field "binding" request) in
  let public_key =
    match Base64.decode (text "public_key_base64" request) with
    | Ok value when String.length value > 0 && String.length value <= 4096 ->
        value
    | _ -> raise Invalid_fixture
  in
  let generation =
    try Int64.of_string (text "generation" fields)
    with Failure _ -> raise Invalid_fixture
  in
  let binding : G.fields =
    {
      subject = text "subject" fields;
      device = text "device" fields;
      runner = text "runner" fields;
      resource = text "resource" fields;
      incarnation = text "incarnation" fields;
      suite = text "suite" fields;
      commitment =
        Digestif.SHA256.(to_raw_string (digest_string public_key));
      scopes = scopes (field "scopes" fields);
      generation;
    }
  in
  let binding =
    match G.binding binding with
    | Ok value -> value
    | Error _ -> raise Invalid_fixture
  in
  let action =
    if add then Recipient_grant_fixture.add else Recipient_grant_fixture.create
  in
  action ~now:Mtime_clock.now ~deadline:(deadline ())
    ~path:(text "path" request) ~id:(id "id" request) ~public_key binding

let revoke request =
  (match field "revoked" request with
  | `Bool true -> ()
  | _ -> raise Invalid_fixture);
  Recipient_grant_fixture.revoke ~path:(text "path" request)
    ~id:(id "id" request)

let () =
  try
    let request = read_request () in
    (match field "version" request with
    | `Int 1 -> ()
    | _ -> raise Invalid_fixture);
    (match text "action" request with
    | "create" -> create_or_add ~add:false request
    | "add" -> create_or_add ~add:true request
    | "revoke" -> revoke request
    | _ -> raise Invalid_fixture);
    exit (Seuil_id_store.Cli_output.success "ok")
  with
  | Invalid_fixture ->
      exit (Seuil_id_store.Cli_output.report 2 "invalid test fixture request")
  | _ ->
      exit (Seuil_id_store.Cli_output.failure "test fixture operation failed")
