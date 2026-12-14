module Tlv = Seuil_id_client.Tlv

type load_denial =
  | Invalid_path | Unreadable_registry | Untrusted_client_registry_file
  | Client_registry_too_large | Unsupported_version | No_client
  | Too_many_clients | Non_minimal_record_length | Record_length_out_of_bounds
  | Truncated_record | Unknown_tag | Duplicate_tag | Out_of_order_tag
  | Non_minimal_length | Claim_length_out_of_bounds | Truncated_element
  | Invalid_claim_value | Trailing_bytes | Missing_claim | Client_type_mismatch
  | Confidential_redirect_not_https | Out_of_order_client

type authentication_denial =
  | Secret_in_body | Malformed_basic_credentials | Client_id_conflict
  | No_client_id | Unknown_client | Secret_for_public_client
  | Missing_client_authentication | Malformed_client_secret | Wrong_client_secret
  | Public_client_not_confidential

type credentials = {
  authorization : string option;
  form_client_id : string option;
  form_client_secret : string option;
}

type client = { id : string; confidential : bool;
                grants : (string * string list) list; digest : string }
type t = client list
type authenticated_confidential = client
type confidential_entry = {
  client_id : string; display_name : string; redirect : string;
  audience : string; scopes : string list; secret_digest : string;
}
let client_id c = c.id
let grant c ~audience = List.assoc_opt audience c.grants
let authenticated_by registry proof = List.exists (fun client -> client == proof) registry
let ( let* ) = Result.bind
let prefix = "suite-clients-v1\x00"
let max_bytes = 24369
let starts prefix s = String.starts_with ~prefix s
let drop prefix s = String.sub s (String.length prefix) (String.length s - String.length prefix)
let digit c = c >= '0' && c <= '9'
let lower c = c >= 'a' && c <= 'z'
let alpha c = lower c || (c >= 'A' && c <= 'Z')
let port s = s <> "" && String.length s <= 5 && s.[0] <> '0'
             && String.for_all digit s && int_of_string s <= 65535
let path s = s <> "" && s.[0] = '/'
             && String.for_all (fun c -> alpha c || digit c || String.contains "-._~/" c) s
let label s = let n = String.length s in n >= 1 && n <= 63
              && s.[0] <> '-' && s.[n-1] <> '-'
              && String.for_all (fun c -> lower c || digit c || c = '-') s
let dns s = match String.split_on_char '.' s with
  | _ :: _ :: _ as labels -> List.for_all label labels
      && (match List.rev labels with last :: _ -> lower last.[0] | [] -> false)
  | _ -> false
let split_path s = match String.index_opt s '/' with
  | None -> None
  | Some i -> Some (String.sub s 0 i, String.sub s i (String.length s - i))
let https s = starts "https://" s &&
  match split_path (drop "https://" s) with
  | None -> false
  | Some (host, p) -> path p && (match String.index_opt host ':' with
      | None -> dns host
      | Some i -> dns (String.sub host 0 i)
          && port (String.sub host (i+1) (String.length host-i-1)))
let loopback s = List.exists (fun host ->
    let prefix = "http://" ^ host ^ ":" in
    starts prefix s && match split_path (drop prefix s) with
      | Some (v,p) -> port v && path p | None -> false) ["127.0.0.1"; "[::1]"]
let ascending xs =
  let rec go = function a :: (b :: _ as rest) -> String.compare a b < 0 && go rest | _ -> true in go xs
let grants s =
  let one s = match String.index_opt s ' ' with
    | None -> None
    | Some i -> let resource = String.sub s 0 i in
        let scopes = String.split_on_char ' ' (String.sub s (i+1) (String.length s-i-1)) in
        if https resource && ascending scopes
           && List.for_all (fun s -> s <> "" && Tlv.printable s) scopes
        then Some (resource, scopes) else None in
  let rec go acc = function
    | [] -> let values = List.rev acc in
        if ascending (List.map fst values) then Some values else None
    | s :: rest -> match one s with None -> None | Some g -> go (g::acc) rest in
  go [] (String.split_on_char '\n' s)
let display s = s <> "" && s.[0] <> ' ' && s.[String.length s-1] <> ' '
                && String.for_all (fun c -> c >= '\x20' && c <= '\x7e') s
let redirect s = match s.[0] with
  | '\x01' -> let p = String.sub s 1 (String.length s-1) in https p || loopback p
  | '\x02' -> path (String.sub s 1 (String.length s-1))
  | _ -> false
let fields =
  let f tag name min_length max_length valid = {Tlv.tag; name; min_length; max_length; valid} in
  [ f 1 "client_id" 1 128 Tlv.printable; f 2 "display_name" 1 64 display;
    f 3 "client_type" 1 1 (fun s -> s = "\x01" || s = "\x02");
    f 4 "redirect_rule" 2 256 redirect;
    f 5 "grants" 1 1024 (fun s -> Option.is_some (grants s));
    f 6 "secret_digest" 0 32 (fun s -> s = "" || String.length s = 32) ]
let tlv_denial : Tlv.error -> load_denial = function
  | Unknown_tag -> Unknown_tag | Duplicate_tag -> Duplicate_tag
  | Out_of_order_tag -> Out_of_order_tag | Non_minimal_length -> Non_minimal_length
  | Claim_length_out_of_bounds -> Claim_length_out_of_bounds
  | Truncated_element -> Truncated_element | Invalid_claim_value -> Invalid_claim_value
  | Trailing_bytes -> Trailing_bytes | Missing_claim -> Missing_claim
let decode bytes =
  let n = String.length bytes and p = String.length prefix in
  if n > max_bytes then Error Client_registry_too_large
  else if not (starts prefix bytes) then Error Unsupported_version
  else if n = p then Error No_client
  else
    let rec records off count previous acc =
      if off = n then Ok (List.rev acc)
      else if count = 16 then Error Too_many_clients
      else
        let first = Char.code bytes.[off] in
        let* length, next =
          if first land 128 = 0 then Ok (first, off+1)
          else if off+1 >= n then Error Truncated_record
          else let second = Char.code bytes.[off+1] in
            if second = 0 then Error Non_minimal_record_length
            else if second land 128 <> 0 then Error Record_length_out_of_bounds
            else Ok ((first land 127) lor (second lsl 7), off+2) in
        if length > 1520 then Error Record_length_out_of_bounds
        else if length > n-next then Error Truncated_record
        else
          let* values = Result.map_error tlv_denial (Tlv.decode fields (String.sub bytes next length)) in
          match values with
          | [id; _display; kind; rule; baseline; digest] ->
              let confidential = kind = "\x02" in
              if confidential = (digest = "") then Error Client_type_mismatch
              else if confidential && (rule.[0] <> '\x01' || not (https (String.sub rule 1 (String.length rule-1))))
              then Error Confidential_redirect_not_https
              else if Option.fold ~none:false ~some:(fun prev -> String.compare id prev <= 0) previous
              then Error Out_of_order_client
              else (match grants baseline with
                | None -> Error Invalid_claim_value
                | Some grants -> records (next+length) (count+1) (Some id)
                    ({id; confidential; grants; digest}::acc))
          | _ -> Error Missing_claim in
    records p 0 None []

let encode_confidential entry =
  if String.length entry.secret_digest <> 32 || entry.scopes = []
     || List.length entry.scopes > 256 || not (ascending entry.scopes)
     || not (List.for_all (fun scope -> scope <> "" && Tlv.printable scope) entry.scopes)
  then Error Invalid_claim_value else
  let values = [entry.client_id; entry.display_name; "\x02";
    "\x01" ^ entry.redirect; entry.audience ^ " " ^ String.concat " " entry.scopes;
    entry.secret_digest] in
  if not (List.for_all2 (fun field value -> String.length value >= field.Tlv.min_length
      && String.length value <= field.max_length && field.valid value) fields values)
  then Error Invalid_claim_value else
  let length n = if n < 128 then String.make 1 (Char.chr n)
    else String.init 2 (function 0 -> Char.chr ((n land 127) lor 128)
      | _ -> Char.chr (n lsr 7)) in
  let record = String.concat "" (List.map2 (fun field value ->
    String.make 1 (Char.chr field.Tlv.tag) ^ length (String.length value) ^ value) fields values) in
  let bytes = prefix ^ length (String.length record) ^ record in
  Result.map (fun _ -> bytes) (decode bytes)

let canonical path =
  not (Filename.is_relative path) && path <> "/" &&
  match String.split_on_char '/' path with
  | "" :: components -> List.for_all (fun s -> s <> "" && s <> "." && s <> ".."
      && not (String.contains s '\x00')) components
  | _ -> false
let root_kind kind (st : Unix.stats) = st.st_kind = kind && st.st_uid = 0 && st.st_perm land 0o022 = 0
let identity (a : Unix.stats) (b : Unix.stats) = a.st_dev = b.st_dev && a.st_ino = b.st_ino
let parents path =
  let rec go p acc = if p = "/" then "/"::acc else go (Filename.dirname p) (p::acc) in
  go (Filename.dirname path) []
let load ~path =
  if not (canonical path) then Error Invalid_path
  else try
    let ancestors = List.map (fun p -> p, Unix.lstat p) (parents path) in
    let examined = Unix.lstat path in
    if not (List.for_all (fun (_, st) -> root_kind Unix.S_DIR st) ancestors)
       || not (root_kind Unix.S_REG examined) then Error Untrusted_client_registry_file
    else
      let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
      Fun.protect ~finally:(fun () -> try Unix.close fd with Unix.Unix_error _ -> ()) (fun () ->
        let actual = Unix.fstat fd in
        let same_ancestors = List.for_all (fun (p, before) ->
          let after = Unix.lstat p in root_kind Unix.S_DIR after && identity before after) ancestors in
        let leaf_now = Unix.lstat path in
        if not (root_kind Unix.S_REG actual && identity examined actual
                && root_kind Unix.S_REG leaf_now && identity actual leaf_now && same_ancestors)
        then Error Untrusted_client_registry_file
        else
          let buffer = Bytes.create (max_bytes+1) in
          let rec read off = if off = Bytes.length buffer then off else
            match Unix.read fd buffer off (Bytes.length buffer-off) with
            | 0 -> off | count -> read (off+count)
            | exception Unix.Unix_error (Unix.EINTR, _, _) -> read off in
          let size = read 0 in decode (Bytes.sub_string buffer 0 size))
  with Unix.Unix_error _ -> Error Unreadable_registry

let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
let basic_decode s =
  let n = String.length s in
  if n = 0 || n mod 4 <> 0 then None else
  let padding = if s.[n-1] = '=' then if s.[n-2] = '=' then 2 else 1 else 0 in
  let size = n/4*3-padding in
  if size > 514 then None else
  let value i = String.index_opt alphabet s.[i] in
  let body = n-padding in
  let rec valid i = i = body || (Option.is_some (value i) && valid (i+1)) in
  if not (valid 0) then None else
  let digit i = match value i with Some v -> v | None -> 0 in
  if (padding = 1 && digit (body-1) land 3 <> 0)
     || (padding = 2 && digit (body-1) land 15 <> 0) then None
  else Some (String.init size (fun i ->
      let bit = i*8 in let a = bit/6 and shift = bit mod 6 in
      let v = (digit a lsl 12) lor (digit (a+1) lsl 6)
              lor (if a+2 < body then digit (a+2) else 0) in
      Char.chr ((v lsr (10-shift)) land 255)))

type decoded = Value of string | Too_long
let hex = function '0'..'9' as c -> Some (Char.code c-48)
  | 'a'..'f' as c -> Some (Char.code c-87)
  | 'A'..'F' as c -> Some (Char.code c-55) | _ -> None
let form ~limit s =
  let buffer = Bytes.create limit in
  let rec go i count =
    if i = String.length s then Some (if count > limit then Too_long else Value (Bytes.sub_string buffer 0 count))
    else
      let next = match s.[i] with
        | '%' when i+2 < String.length s -> (match hex s.[i+1], hex s.[i+2] with
            | Some a, Some b -> Some (Char.chr (a*16+b),i+3) | _ -> None)
        | '%' -> None | '+' -> Some (' ',i+1) | c -> Some (c,i+1) in
      match next with None -> None | Some (c,next) ->
        if count < limit then Bytes.set buffer count c;
        go next (count+1) in
  go 0 0
let parse_header header =
  if String.length header > 694 || not (starts "Basic " header) then None else
  match basic_decode (drop "Basic " header) with
  | None -> None
  | Some decoded -> match String.index_opt decoded ':' with
    | None -> None
    | Some i -> match form ~limit:128 (String.sub decoded 0 i),
                     form ~limit:43 (String.sub decoded (i+1) (String.length decoded-i-1)) with
        | Some (Value id), Some secret -> Some (id, secret)
        | _ -> None
let authenticate_confidential registry cr =
  if Option.is_some cr.form_client_secret then Error Secret_in_body
  else
    let* header = match cr.authorization with
      | None -> Ok None
      | Some h -> (match parse_header h with Some v -> Ok (Some v) | None -> Error Malformed_basic_credentials) in
    if (match header, cr.form_client_id with Some (id,_), Some form -> not (String.equal id form) | _ -> false)
    then Error Client_id_conflict
    else
      let id = match header with Some (id,_) -> Some id | None -> cr.form_client_id in
      match id with
      | None -> Error No_client_id
      | Some id ->
          (* Overlong form IDs cannot be registered and need no scan or copy. *)
          let found = if String.length id > 128 then None else List.find_opt (fun c -> String.equal c.id id) registry in
          match found with
          | None -> Error Unknown_client
          | Some c -> match c.confidential, header with
            | false, Some _ -> Error Secret_for_public_client
            | false, None -> Error Public_client_not_confidential
            | true, None -> Error Missing_client_authentication
            | true, Some (_, Too_long) -> Error Malformed_client_secret
            | true, Some (_, Value secret) ->
                if String.length secret <> 43
                   || not (String.for_all (fun c -> alpha c || digit c || c = '-' || c = '_') secret)
                then Error Malformed_client_secret
                else if Seuil.token_digest_matches_stored_bytes (Seuil.hash_token secret) ~stored_hash:c.digest
                then Ok c else Error Wrong_client_secret
