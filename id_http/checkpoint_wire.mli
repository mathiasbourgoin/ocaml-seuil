(** Private bounded protocol codec; decoded snapshots are ordinary data. *)
type snapshot = { floor : int64; digest : string }
type identity = { issuer : string; audience : string; runner_id : string }
type response = { identity : identity; snapshot : snapshot }
type request = Read | Advance of snapshot * string
val request : path:string -> string -> request option
val response : string -> response option
val request_body : request -> string
val response_body : identity -> snapshot -> string
val valid_identity : identity -> bool
val request_length : version:Http.Version.t -> meth:Http.Method.t ->
  headers:(string * string) list -> int option
val response_length : version:Http.Version.t -> headers:(string * string) list -> int option

module Lanes : sig
  type owner = { generation:int64; digest:string; max_lanes:int }
  type lane = { key:string; generation:int64; floor:int64; digest:string }
  type request = Read_owner | Advance_owner of owner * string |
    Read_lane of string * string | Advance_lane of string * snapshot * string * string
  type response = Owner of string * owner | Lane of lane
  val owner_key : identity -> string
  val owner_proof : identity -> owner -> string
  val request : path:string -> string -> request option
  val request_path : request -> string
  val request_body : request -> string
  val response : string -> response option
  val owner_body : identity -> owner -> string
  val lane_body : lane -> string
end

module Retirement : sig
  type frontier = { sequence : int64; digest : string }
  type target = { key : string; retained : bool; floor : int64; digest : string }
  type commit = {
    challenge : string;
    owner : Lanes.owner;
    frontier : frontier;
    target : target;
    local : target;
    nonce : string;
    operation : string;
    next_digest : string;
  }
  type pair={pair_challenge:string;pair_operation:string;pair_frontier:frontier;
    pair_key:string;pair_identity:string;pair_owner:Lanes.owner;pair_activation_lease:string}
  type request = Inspect of string | History of string | Commit of commit | Pair of pair
  type response = { owner_key:string; owner:Lanes.owner; challenge:string;
    frontier:frontier; target:target; paired:bool }
  val initial_pair_commitment : identity:identity -> conversion:string -> Lanes.owner -> string
  (** Stable initial-pair commitment; fresh custody observations are separate. *)
  val response_body : identity:identity -> conversion:string -> response -> string
  (** Bounded current cold observations bind the configured tuple and actual
      checkpoint lease cycle, separately from the persisted operation. *)
  val response : conversion:string -> string -> response option
  (** Strict comparison data only; fresh server checks remain mandatory. *)
  val path : request -> string
  (** Separate strict version-four cold retirement routes, never v3 conversion. *)
  val request_body : conversion:string -> request -> string
  (** Stable operation commitment and fresh lease challenge remain distinct. *)
  val request : conversion:string -> path:string -> string -> request option
  (** Closed bounded grammar rejects duplicate fields and noncanonical values. *)
end

module Custodied : sig
  val request_path : Lanes.request -> string
  (** Distinct strict version-three endpoint; old paths are never reinterpreted. *)
  val request_body : conversion:string -> Lanes.request -> string
  (** Bounded string envelope binds the immutable conversion commitment. *)
  val request : conversion:string -> path:string -> string -> Lanes.request option
  (** Exact envelope and inner version-two data grammar; duplicates refuse. *)
  val response_body : conversion:string -> string -> string
  (** Wrap the existing bounded comparison projection, not a new authority. *)
  val response : conversion:string -> string -> Lanes.response option
  (** Old unwrapped responses and foreign conversion commitments refuse. *)
end

module RuntimeRetirement : sig
  type proof = { identity:string; owner:Lanes.owner; prepared:bool;
    frontier:Retirement.frontier; challenge:string; activation_lease:string }
  type request=Ready|Operation of proof * Lanes.request
  val readiness_body : conversion:string -> string
  (** Fixed comparison-only startup request; never an owner/lane effect. *)
  val request_path : Lanes.request -> string
  (** Strict opt-in v4 paths, never reinterpreting older routes. *)
  val request_body : conversion:string -> proof -> Lanes.request -> string
  (** Closed bounded request binds comparison facts and both current lease cycles. *)
  val request : conversion:string -> path:string -> string -> request option
  (** Ordinary decoded data requires fresh actual server/SQL validation. *)
  val response_body : conversion:string -> proof -> string -> string
  (** Echo only a proof validated against the current owned checkpoint context. *)
  val response : conversion:string -> string -> (proof * Lanes.response) option
  (** Retained response data cannot authorize another operation. *)
end

module Cold : sig
  type request=Inspect|Commit of string * Lanes.owner
  type response={key:string;owner:Lanes.owner;challenge:string;converted:bool}
  val request_body : conversion:string -> request -> string
  (** Strict bounded cold-only request, never a normal authority action. *)
  val path : request -> string
  (** Separate explicit cold endpoints; ordinary v3 endpoints never reconcile. *)
  val request : conversion:string -> path:string -> string -> request option
  (** Exact grammar binds configured conversion and fresh owned challenge. *)
  val response_body : identity:identity -> conversion:string -> challenge:string ->
    converted:bool -> Lanes.owner -> string
  (** Comparison/readiness facts, not a reusable authority capability. *)
  val response : conversion:string -> string -> response option
  (** Strict tuple key and versioned predecessor projection. *)
end
