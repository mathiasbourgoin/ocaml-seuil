type joined_tuple = {
  membership_generation : int64;
  client_version : int64;
  sender_key_epoch : int64;
}

type operation = Add | Revoke | Recover
type counters = { old_value : int64; new_value : int64 }
type opaque_offer = Offer of string

type intent = {
  id : string;
  operation : operation;
  runner : string;
  resource : string;
  incarnation : string;
  owner_subject : string;
  device : string;
  key_digest : string;
  predecessor : joined_tuple;
  proposed : joined_tuple;
  scopes : Grant.scope list;
  counters : counters option;
  offer_digest : string;
  expires_at_us : int64;
  canonical : string;
  digest : string;
}

type relay_metadata = {
  intent_id : string;
  intent_digest : string;
  expires_at_us : int64;
}

type status =
  | Missing
  | Pending of status_fields
  | Committed of status_fields
  | Expired of status_fields
  | Revoked of status_fields
  | Aborted of status_fields

and status_fields = {
  operation : operation;
  intent_digest : string;
  joined : joined_tuple;
  key_digest : string;
  counters : counters option;
}

type error = Invalid_input | Conflict | Refused | Deadline | Unavailable | Indeterminate

let max_offer_bytes_v1 = 65_536
let max_offer_lifetime_us_v1 = 604_800_000_000L
let max_pending_per_owner_runner_v1 = 32
let max_pending_store_v1 = 200
let max_delivery_claims_v1 = 16
let terminal_retention_us_v1 = 2_592_000_000_000L
let audit_retention_us_v1 = 31_536_000_000_000L
let max_audit_rows_v1 = 65_536

let offer bytes =
  if String.length bytes = 0 || String.length bytes > max_offer_bytes_v1 then
    Error Invalid_input
  else Ok (Offer bytes)

let valid_id max s =
  String.length s > 0 && String.length s <= max
  && String.for_all
       (function
         | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' | '.' | ':' -> true
         | _ -> false)
       s

let nonnegative value = Int64.compare value 0L >= 0

let successor before after =
  Int64.compare before Int64.max_int < 0 && after = Int64.succ before

let scope_byte = function
  | Grant.Read -> '\001'
  | Input -> '\002'
  | Restore -> '\003'

let add_u32 buffer value =
  Buffer.add_char buffer (Char.chr ((value lsr 24) land 0xff));
  Buffer.add_char buffer (Char.chr ((value lsr 16) land 0xff));
  Buffer.add_char buffer (Char.chr ((value lsr 8) land 0xff));
  Buffer.add_char buffer (Char.chr (value land 0xff))

let add_field buffer value =
  add_u32 buffer (String.length value);
  Buffer.add_string buffer value

let add_u64 buffer value =
  for shift = 7 downto 0 do
    Buffer.add_char buffer
      (Char.chr
         (Int64.to_int
            (Int64.logand 0xffL (Int64.shift_right_logical value (shift * 8)))))
  done

let add_tuple buffer tuple =
  add_u64 buffer tuple.membership_generation;
  add_u64 buffer tuple.client_version;
  add_u64 buffer tuple.sender_key_epoch

let sha256 value = Digestif.SHA256.(to_raw_string (digest_string value))

let offer_matches intent (Offer bytes) =
  String.equal intent.offer_digest (sha256 bytes)

let canonical ~id ~operation ~runner ~resource ~incarnation ~owner_subject
    ~device ~key_digest ~predecessor ~proposed ~scopes ~counters ~offer_digest
    ~expires_at_us =
  let buffer = Buffer.create 256 in
  Buffer.add_string buffer "seuil.content-device-lifecycle.intent.v1\000";
  add_field buffer id;
  Buffer.add_char buffer
    (match operation with Add -> '\001' | Revoke -> '\002' | Recover -> '\003');
  List.iter (add_field buffer)
    [ runner; resource; incarnation; owner_subject; device; key_digest ];
  add_tuple buffer predecessor;
  add_tuple buffer proposed;
  add_u32 buffer (List.length scopes);
  List.iter (fun scope -> Buffer.add_char buffer (scope_byte scope)) scopes;
  (match counters with
  | None -> Buffer.add_char buffer '\000'
  | Some value ->
      Buffer.add_char buffer '\001';
      add_u64 buffer value.old_value;
      add_u64 buffer value.new_value);
  add_field buffer offer_digest;
  add_u64 buffer expires_at_us;
  Buffer.contents buffer

let valid_tuple t =
  nonnegative t.membership_generation && nonnegative t.client_version
  && nonnegative t.sender_key_epoch

let valid_transition operation predecessor proposed =
  match operation with
  | Add ->
      successor predecessor.membership_generation proposed.membership_generation
      && predecessor.client_version = proposed.client_version
      && predecessor.sender_key_epoch = proposed.sender_key_epoch
  | Revoke | Recover ->
      successor predecessor.membership_generation proposed.membership_generation
      && successor predecessor.client_version proposed.client_version
      && successor predecessor.sender_key_epoch proposed.sender_key_epoch

let intent ~id ~operation ~runner ~resource ~incarnation ~owner_subject ~device
    ~key_digest ~predecessor ~proposed ~scopes ~counters ~offer:(Offer offer_bytes)
    ~expires_at_us =
  let counters_valid =
    match (operation, counters) with
    | Recover, Some c -> nonnegative c.old_value && successor c.old_value c.new_value
    | (Add | Revoke), None -> true
    | _ -> false
  in
  if
    not
      (valid_id 64 id && valid_id 64 runner && valid_id 64 resource
      && valid_id 64 incarnation && valid_id 128 owner_subject
      && valid_id 64 device && String.length key_digest = 32
      && valid_tuple predecessor && valid_tuple proposed
      && valid_transition operation predecessor proposed && counters_valid
      && scopes <> [] && List.sort_uniq compare scopes = scopes
      && nonnegative expires_at_us)
  then Error Invalid_input
  else
    let offer_digest = sha256 offer_bytes in
    let canonical =
      canonical ~id ~operation ~runner ~resource ~incarnation ~owner_subject
        ~device ~key_digest ~predecessor ~proposed ~scopes ~counters
        ~offer_digest ~expires_at_us
    in
    Ok
      {
        id;
        operation;
        runner;
        resource;
        incarnation;
        owner_subject;
        device;
        key_digest;
        predecessor;
        proposed;
        scopes;
        counters;
        offer_digest;
        expires_at_us;
        canonical;
        digest = sha256 canonical;
      }

let intent_id intent = intent.id
let intent_digest intent = intent.digest
let metadata intent = { intent_id = intent.id; intent_digest = intent.digest; expires_at_us = intent.expires_at_us }
let operation (intent : intent) = intent.operation
let predecessor (intent : intent) = intent.predecessor
let proposed (intent : intent) = intent.proposed
let key_digest (intent : intent) = intent.key_digest
let counters (intent : intent) = intent.counters
let runner (intent : intent) = intent.runner
let resource (intent : intent) = intent.resource
let incarnation (intent : intent) = intent.incarnation
let owner_subject (intent : intent) = intent.owner_subject
let device (intent : intent) = intent.device
let scopes (intent : intent) = intent.scopes
let offer_digest (intent : intent) = intent.offer_digest
let expires_at_us (intent : intent) = intent.expires_at_us
let canonical_bytes (intent : intent) = intent.canonical
let equal_intent left right = String.equal left.canonical right.canonical

let activation_matches ~expected = function
  | Committed actual -> actual = expected
  | Missing | Pending _ | Expired _ | Revoked _ | Aborted _ -> false
