(** Immutable root-installed client registry. This library establishes client
    authentication only, not runner delegation or token issuance. *)
type t
type authenticated_confidential

type confidential_entry = {
  client_id : string; display_name : string; redirect : string;
  audience : string; scopes : string list; secret_digest : string;
}
(** One operator-approved confidential client. [secret_digest] is exactly32
    SHA256 bytes, never a plaintext client secret. Existing v1 bounds apply. *)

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

val load : path:string -> (t, load_denial) result
(** Load an actual canonical absolute regular root-owned file and root-owned
    ancestors without group/other writes. Checks authority and descriptor
    identity before bounded reading. Expected failures have fixed categories;
    cancellation and fatal exceptions are not swallowed. No path is logged. *)
val encode_confidential : confidential_entry -> (string, load_denial) result
(** Encode one canonical confidential record using the production v1 schema.
    Only metadata and a digest enter this API; it creates no authenticated proof. *)
val authenticate_confidential :
  t -> credentials -> (authenticated_confidential, authentication_denial) result
(** Apply documented denial precedence, bounded canonical Basic/form decoding
    and existing constant-time digest comparison. Public identity never yields
    this abstract proof. *)
val client_id : authenticated_confidential -> string
(** The exact authenticated client identity. *)
val grant : authenticated_confidential -> audience:string -> string list option
(** Exact registered audience baseline only. An issuer must separately join
    the proof to an active exact durable delegator/runner registration. *)
val authenticated_by : t -> authenticated_confidential -> bool
(** Exact immutable loaded-instance provenance, by physical membership of the
    privately authenticated client record. Another load, even of identical
    bytes and IDs, does not authenticate this proof for this instance. *)
