let prefix = "suite-keyset-v1\x00"
let max_key_set_bytes = 689
let max_generation = 4611686018427387903
let key_record_bytes = Token_v1.kid_bytes + 32 + 1
let digest_bytes = 32

(* ---- the file as it is opened ---------------------------------------- *)

type kind = Directory | Regular | Symbolic_link | Changed | Other
type entry = { kind : kind; owner : int; mode : int }
type opened = { directories : entry list; file : entry; bytes : string }
type open_error = Relative_path | Unreadable of string

let entry_of (st : Unix.stats) =
  {
    kind =
      (match st.st_kind with
      | Unix.S_DIR -> Directory
      | S_REG -> Regular
      | S_LNK -> Symbolic_link
      | S_CHR | S_BLK | S_FIFO | S_SOCK -> Other);
    owner = st.st_uid;
    mode = st.st_perm;
  }

(* "/" and every directory below it down to the one holding [path]. *)
let directories_above path =
  let components = List.filter (fun c -> c <> "") (String.split_on_char '/' path) in
  let parents = List.filteri (fun i _ -> i < List.length components - 1) components in
  let _, rev =
    List.fold_left
      (fun (above, acc) c ->
        let d = above ^ "/" ^ c in
        (d, d :: acc))
      ("", []) parents
  in
  "/" :: List.rev rev

(* Reads at most [limit] bytes from [fd]. *)
let read_up_to fd limit =
  let buf = Bytes.create limit in
  let rec fill off =
    if off >= limit then off
    else match Unix.read fd buf off (limit - off) with 0 -> off | k -> fill (off + k)
  in
  Bytes.sub_string buf 0 (fill 0)

let open_file ?(before_open = ignore) path =
  if Filename.is_relative path then Error Relative_path
  else
    try
      let directories = List.map (fun d -> entry_of (Unix.lstat d)) (directories_above path) in
      let examined = Unix.lstat path in
      if examined.st_kind <> Unix.S_REG then Ok { directories; file = entry_of examined; bytes = "" }
      else
        let () = before_open () in
        let fd = Unix.openfile path [ Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC ] 0 in
        Fun.protect
          ~finally:(fun () -> try Unix.close fd with Unix.Unix_error _ -> ())
          (fun () ->
            let st = Unix.fstat fd in
            if st.st_dev <> examined.st_dev || st.st_ino <> examined.st_ino then
              Ok { directories; file = { (entry_of st) with kind = Changed }; bytes = "" }
            else Ok { directories; file = entry_of st; bytes = read_up_to fd (max_key_set_bytes + 1) })
    with
    | Unix.Unix_error (e, _, _) -> Error (Unreadable (Unix.error_message e))
    (* [before_open] is the caller's: an exception out of it is an unreadable
       file, not an exception out of this function. *)
    | _ -> Error (Unreadable "the file could not be opened")

(* ---- loading ---------------------------------------------------------- *)

type denial =
  | Clock_out_of_range
  | Untrusted_key_set_file
  | Key_set_too_large
  | Unsupported_version
  | Unknown_tag
  | Duplicate_tag
  | Out_of_order_tag
  | Non_minimal_length
  | Claim_length_out_of_bounds
  | Truncated_element
  | Invalid_claim_value
  | Trailing_bytes
  | Missing_claim
  | Malformed_key_record
  | Unknown_key_status
  | Noncanonical_public_key
  | Small_order_public_key
  | Invalid_public_key
  | Kid_mismatch
  | Out_of_order_key
  | Invalid_key_statuses
  | Generation_rollback
  | Generation_reused
  | Key_set_expired

let string_of_denial = function
  | Clock_out_of_range -> "Clock_out_of_range"
  | Untrusted_key_set_file -> "Untrusted_key_set_file"
  | Key_set_too_large -> "Key_set_too_large"
  | Unsupported_version -> "Unsupported_version"
  | Unknown_tag -> "Unknown_tag"
  | Duplicate_tag -> "Duplicate_tag"
  | Out_of_order_tag -> "Out_of_order_tag"
  | Non_minimal_length -> "Non_minimal_length"
  | Claim_length_out_of_bounds -> "Claim_length_out_of_bounds"
  | Truncated_element -> "Truncated_element"
  | Invalid_claim_value -> "Invalid_claim_value"
  | Trailing_bytes -> "Trailing_bytes"
  | Missing_claim -> "Missing_claim"
  | Malformed_key_record -> "Malformed_key_record"
  | Unknown_key_status -> "Unknown_key_status"
  | Noncanonical_public_key -> "Noncanonical_public_key"
  | Small_order_public_key -> "Small_order_public_key"
  | Invalid_public_key -> "Invalid_public_key"
  | Kid_mismatch -> "Kid_mismatch"
  | Out_of_order_key -> "Out_of_order_key"
  | Invalid_key_statuses -> "Invalid_key_statuses"
  | Generation_rollback -> "Generation_rollback"
  | Generation_reused -> "Generation_reused"
  | Key_set_expired -> "Key_set_expired"

let denial_of_tlv : Tlv.error -> denial = function
  | Unknown_tag -> Unknown_tag
  | Duplicate_tag -> Duplicate_tag
  | Out_of_order_tag -> Out_of_order_tag
  | Non_minimal_length -> Non_minimal_length
  | Claim_length_out_of_bounds -> Claim_length_out_of_bounds
  | Truncated_element -> Truncated_element
  | Invalid_claim_value -> Invalid_claim_value
  | Trailing_bytes -> Trailing_bytes
  | Missing_claim -> Missing_claim

let denial_of_key_error : Token_v1.key_error -> denial = function
  | Noncanonical_public_key -> Noncanonical_public_key
  | Small_order_public_key -> Small_order_public_key
  | Invalid_public_key -> Invalid_public_key

type status = Current | Next | Retiring

let status_of_byte = function 0x01 -> Some Current | 0x02 -> Some Next | 0x03 -> Some Retiring | _ -> None

type t = { iss : string; generation : int; not_after : int; keys : (Token_v1.trusted_key * status) list }

let issuer set = set.iss
let generation set = set.generation
let not_after set = set.not_after
let keys set = set.keys

(* One entry per issuer: [load] and [restore_persisted] both keep it so. *)
type persisted = (string * (int * string)) list

let nothing_persisted = []
let persisted_generation p ~issuer = List.assoc_opt issuer p
let persisted_entries p = List.map (fun (issuer, (g, d)) -> (issuer, g, d)) p

type restore_error = Duplicate_issuer of string | Invalid_persisted_generation of string

let restore_persisted entries =
  let rec go acc = function
    | [] -> Ok (List.rev acc)
    | (issuer, g, d) :: rest ->
      if List.mem_assoc issuer acc then Error (Duplicate_issuer issuer)
      else if g < 1 || g > max_generation || String.length d <> digest_bytes then
        Error (Invalid_persisted_generation issuer)
      else go ((issuer, (g, d)) :: acc) rest
  in
  go [] entries

let field_table : Tlv.field list =
  let field tag name min_length max_length valid = { Tlv.tag; name; min_length; max_length; valid } in
  let generation_valid v = match Tlv.uint_be ~max:max_generation v with Some g -> g >= 1 | None -> false in
  [
    field 0x01 "iss" 1 255 Tlv.printable;
    field 0x02 "generation" 8 8 generation_valid;
    field 0x03 "not_after" 8 8 (fun v -> Option.is_some (Tlv.uint_be ~max:Token_v1.max_time v));
    field 0x04 "keys" key_record_bytes (key_record_bytes * 8) (fun _ -> true);
  ]

let root_only e = e.owner = 0 && e.mode land 0o022 = 0

let trusted o =
  o.file.kind = Regular && root_only o.file
  && List.for_all (fun d -> d.kind = Directory && root_only d) o.directories

let ( let* ) = Result.bind

(* Steps 15 to 20, record by record in file order. *)
let records ~iss keys =
  let count = String.length keys / key_record_bytes in
  let rec go i previous acc =
    if i = count then Ok (List.rev acc)
    else
      let r = String.sub keys (i * key_record_bytes) key_record_bytes in
      let kid = String.sub r 0 Token_v1.kid_bytes in
      let encoding = String.sub r Token_v1.kid_bytes 32 in
      match status_of_byte (Char.code r.[key_record_bytes - 1]) with
      | None -> Error Unknown_key_status
      | Some status -> (
        match Token_v1.trusted_key ~issuer:iss encoding with
        | Error e -> Error (denial_of_key_error e)
        | Ok key ->
          if not (String.equal kid (Token_v1.kid key)) then Error Kid_mismatch
          else if (match previous with Some p -> String.compare kid p <= 0 | None -> false) then
            Error Out_of_order_key
          else go (i + 1) (Some kid) ((key, status) :: acc))
  in
  go 0 None []

let load ~persisted ~now o =
  let bytes = o.bytes in
  let n = String.length bytes and p = String.length prefix in
  if now < 0 || now > Token_v1.max_time then Error Clock_out_of_range
  else if not (trusted o) then Error Untrusted_key_set_file
  else if n > max_key_set_bytes then Error Key_set_too_large
  else if n < p || not (String.equal (String.sub bytes 0 p) prefix) then Error Unsupported_version
  else
    let* values = Result.map_error denial_of_tlv (Tlv.decode field_table (String.sub bytes p (n - p))) in
    match values with
    | [ iss; generation; not_after; keys ] -> (
      if String.length keys mod key_record_bytes <> 0 then Error Malformed_key_record
      else
        let* keys = records ~iss keys in
        let with_status s = List.length (List.filter (fun (_, st) -> st = s) keys) in
        if with_status Current <> 1 || with_status Next > 1 then Error Invalid_key_statuses
        else
          (* Both values passed the field table's own bounds, so the
             fallbacks are never taken. *)
          let generation = Option.value (Tlv.uint_be ~max:max_generation generation) ~default:0 in
          let not_after = Option.value (Tlv.uint_be ~max:Token_v1.max_time not_after) ~default:0 in
          let digest = Digestif.SHA256.(to_raw_string (digest_string bytes)) in
          let previous = List.assoc_opt iss persisted in
          match previous with
          | Some (h, _) when generation < h -> Error Generation_rollback
          | Some (h, d) when generation = h && not (String.equal digest d) -> Error Generation_reused
          | _ ->
            if now >= not_after then Error Key_set_expired
            else
              let persisted =
                match previous with
                | Some (h, _) when generation <= h -> persisted
                | _ -> (iss, (generation, digest)) :: List.remove_assoc iss persisted
              in
              Ok ({ iss; generation; not_after; keys }, persisted))
    | _ -> Error Missing_claim

(* ---- verifying a token under a loaded set ------------------------------ *)

type token_denial = Key_set_expired | Token of Token_v1.denial

let string_of_token_denial = function
  | Key_set_expired -> "Key_set_expired"
  | Token d -> Token_v1.string_of_denial d

let verify_token set ~audience ~now token =
  if now < 0 || now > Token_v1.max_time then Error (Token Token_v1.Clock_out_of_range)
  else if now >= set.not_after then Error Key_set_expired
  else
    Token_v1.verify ~keys:(List.map fst set.keys) ~audience ~now token
    |> Result.map_error (fun d -> Token d)
