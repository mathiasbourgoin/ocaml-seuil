type scope = Read | Input | Restore

type fields = {
  subject : string;
  device : string;
  runner : string;
  resource : string;
  incarnation : string;
  suite : string;
  commitment : string;
  scopes : scope list;
  generation : int64;
}

type binding = Binding of fields
type error = Invalid_input | Refused | Deadline | Unavailable | Indeterminate

let valid_id s =
  String.length s > 0
  && String.length s <= 64
  && String.for_all
       (function
         | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' -> true | _ -> false)
       s

let binding f =
  if
    String.length f.subject > 0
    && String.length f.subject <= 128
    && Seuil_id_client.Tlv.printable f.subject
    && List.for_all valid_id
         [ f.device; f.runner; f.resource; f.incarnation; f.suite ]
    && String.length f.commitment = 32
    && f.generation > 0L
    && f.generation <= 9007199254740991L
    && f.scopes <> []
    && List.sort_uniq compare f.scopes = f.scopes
  then Ok (Binding f)
  else Error Invalid_input

let fields (Binding f) = f
let equal a b = a = b

module type AUTHORITY = sig
  type t

  val check_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> (binding, error) result
end

module type STORE = sig
  type approval
  type grant

  val approval_binding : approval -> binding

  val consume_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    approval ->
    (grant, error) result

  val check_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    grant ->
    (binding, error) result
end

module Make (A : AUTHORITY) (S : STORE) = struct
  type admitted = { grant : S.grant; binding : binding }

  let budget ~now ~deadline =
    if Mtime.compare (now ()) deadline >= 0 then Error Deadline else Ok ()

  let ( let* ) = Result.bind

  let admit_before ~now ~deadline ~authority ~approval =
    let* () = budget ~now ~deadline in
    let* actual = A.check_before ~now ~deadline authority in
    let expected = S.approval_binding approval in
    let* () = if equal actual expected then Ok () else Error Refused in
    let* () = budget ~now ~deadline in
    let* grant = S.consume_before ~now ~deadline approval in
    (* Consumption may have committed. A late, failed or mismatched follow-up
     cannot promise that nothing happened, nor authorize automatic retry. *)
    match budget ~now ~deadline with
    | Error _ -> Error Indeterminate
    | Ok () -> (
        match S.check_before ~now ~deadline grant with
        | Error _ -> Error Indeterminate
        | Ok stored when not (equal stored expected) -> Error Indeterminate
        | Ok _ -> (
            match budget ~now ~deadline with
            | Error _ -> Error Indeterminate
            | Ok () -> Ok { grant; binding = expected }))

  let check_before ~now ~deadline ~authority admitted =
    let* () = budget ~now ~deadline in
    let* actual = A.check_before ~now ~deadline authority in
    let* stored = S.check_before ~now ~deadline admitted.grant in
    let* () = budget ~now ~deadline in
    if equal actual admitted.binding && equal stored admitted.binding then
      Ok stored
    else Error Refused

  let recover_before ~now ~deadline ~authority ~grant =
    let* () = budget ~now ~deadline in
    let* actual = A.check_before ~now ~deadline authority in
    let* stored = S.check_before ~now ~deadline grant in
    let* () = budget ~now ~deadline in
    if equal actual stored then Ok { grant; binding = stored }
    else Error Refused
end
