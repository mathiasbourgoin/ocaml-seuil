(** PRIVATE immutable activation DDL shared by full-ID and runner-only stores. *)
let online_statements = [
{|CREATE TABLE runner_online_activation_attempts (
            attempt_id BLOB PRIMARY KEY CHECK (length(attempt_id) = 16),
            registration_id TEXT NOT NULL CHECK (length(registration_id) BETWEEN 1 AND 128),
            issuer TEXT NOT NULL CHECK (length(issuer) BETWEEN 1 AND 255),
            audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 255),
            runner_id TEXT NOT NULL CHECK (length(runner_id) BETWEEN 1 AND 128),
            jti_hash BLOB NOT NULL CHECK (length(jti_hash) = 32),
            sid_hash BLOB NOT NULL CHECK (length(sid_hash) = 32),
            resource TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 128),
            incarnation TEXT NOT NULL CHECK (length(incarnation) BETWEEN 1 AND 128),
            epoch INTEGER NOT NULL CHECK (epoch > 0),
            predecessor INTEGER NOT NULL CHECK (predecessor >= 0 AND predecessor < 9223372036854775807
              AND epoch = predecessor + 1),
            predecessor_digest BLOB NOT NULL CHECK (length(predecessor_digest) = 32),
            digest BLOB NOT NULL CHECK (length(digest) = 32),
            state TEXT NOT NULL CHECK (state IN ('prepared', 'active', 'terminal')),
            prepared_at INTEGER NOT NULL CHECK (prepared_at >= 0),
            activated_at INTEGER CHECK (activated_at >= prepared_at),
            terminal_at INTEGER CHECK (terminal_at >= prepared_at),
            CHECK ((state = 'prepared' AND activated_at IS NULL AND terminal_at IS NULL) OR
                   (state = 'active' AND activated_at IS NOT NULL AND terminal_at IS NULL) OR
                   (state = 'terminal' AND terminal_at IS NOT NULL)),
            UNIQUE (issuer, audience, runner_id, epoch)
          ) STRICT|};
{|CREATE TABLE runner_online_activation_audit (
            id INTEGER PRIMARY KEY,
            attempt_id BLOB NOT NULL REFERENCES runner_online_activation_attempts (attempt_id)
              CHECK (length(attempt_id) = 16),
            event TEXT NOT NULL CHECK (event IN ('prepared', 'active', 'terminal')),
            observed_at INTEGER NOT NULL CHECK (observed_at >= 0)
          ) STRICT|};
{|CREATE TABLE runner_activation_owners (
            issuer TEXT NOT NULL CHECK (length(issuer) BETWEEN 1 AND 255),
            audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 255),
            runner_id TEXT NOT NULL CHECK (length(runner_id) BETWEEN 1 AND 128),
            custody_generation INTEGER NOT NULL CHECK (custody_generation > 0),
            PRIMARY KEY (issuer, audience, runner_id)
          ) STRICT|}
]
let floor_statement = {|CREATE TABLE runner_activation_floors (
            issuer TEXT NOT NULL CHECK (length(issuer) BETWEEN 1 AND 255),
            audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 255),
            runner_id TEXT NOT NULL CHECK (length(runner_id) BETWEEN 1 AND 128),
            floor INTEGER NOT NULL CHECK (floor > 0),
            digest BLOB NOT NULL CHECK (length(digest) = 32),
            observed_at INTEGER NOT NULL CHECK (observed_at >= 0),
            PRIMARY KEY (issuer, audience, runner_id)
          ) STRICT|}
let marker_statement = {|CREATE TABLE runner_activation_schema (id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version=1)) STRICT|}
let runner_statements = floor_statement :: online_statements @ [marker_statement]

(* Version two retains the legacy tables as cold history. Neither their floor
   nor their custody generation is reset or reused as a lane generation. *)
let lane_statements = [
{|CREATE TABLE runner_lane_owner (
  id INTEGER PRIMARY KEY CHECK (id=1),
  issuer TEXT NOT NULL, audience TEXT NOT NULL, runner_id TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK (generation >= 0),
  digest BLOB NOT NULL CHECK (length(digest)=32),
  max_lanes INTEGER NOT NULL CHECK (max_lanes BETWEEN 1 AND 256),
  state TEXT NOT NULL CHECK (state IN ('prepared','active','sealed'))
) STRICT|};
{|CREATE TABLE runner_lane_keys (
  lane_key BLOB PRIMARY KEY CHECK (length(lane_key)=32),
  registration_id TEXT NOT NULL CHECK (length(registration_id) BETWEEN 1 AND 128),
  purpose TEXT NOT NULL CHECK (purpose IN ('launch','pty')),
  resource TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 128),
  incarnation TEXT NOT NULL CHECK (length(incarnation) BETWEEN 1 AND 128),
  floor INTEGER NOT NULL CHECK (floor >= 0),
  digest BLOB NOT NULL CHECK (length(digest)=32),
  state TEXT NOT NULL CHECK (state IN ('prepared','active','terminal','sealed')),
  UNIQUE (registration_id,purpose,resource,incarnation)
) STRICT|};
{|CREATE TABLE runner_lane_attempts (
  attempt_id BLOB PRIMARY KEY CHECK (length(attempt_id)=16),
  lane_key BLOB NOT NULL REFERENCES runner_lane_keys(lane_key),
  owner_generation INTEGER NOT NULL CHECK (owner_generation > 0),
  epoch INTEGER NOT NULL CHECK (epoch > 0),
  predecessor INTEGER NOT NULL CHECK (predecessor >= 0 AND predecessor < 9223372036854775807
    AND epoch=predecessor+1),
  predecessor_digest BLOB NOT NULL CHECK (length(predecessor_digest)=32),
  digest BLOB NOT NULL CHECK (length(digest)=32),
  jti_hash BLOB NOT NULL CHECK (length(jti_hash)=32),
  sid_hash BLOB NOT NULL CHECK (length(sid_hash)=32),
  state TEXT NOT NULL CHECK (state IN ('prepared','active','terminal','sealed')),
  UNIQUE(lane_key,epoch)
) STRICT|}
]

let lane_marker_statement = {|CREATE TABLE runner_activation_schema (id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version=2)) STRICT|}
let lane_runner_statements = floor_statement :: online_statements @ lane_statements @ [lane_marker_statement]

let custody_statement = {|CREATE TABLE runner_custody_profile (
  id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version=3),
  issuer TEXT NOT NULL, audience TEXT NOT NULL, runner_id TEXT NOT NULL,
  conversion BLOB NOT NULL CHECK (length(conversion)=32)
) STRICT|}

let custody_marker_statement = {|CREATE TABLE runner_activation_schema (id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version=3)) STRICT|}

let custody_runner_statements = floor_statement :: online_statements @ lane_statements
  @ [custody_statement; custody_marker_statement]

(* Retirement is not a lane state transition. Existing rows and attempts remain
   byte-for-byte history; an independent permanent marker forbids their reuse. *)
let retirement_frontier_statement = {|CREATE TABLE runner_retirement_frontier (
  id INTEGER PRIMARY KEY CHECK (id=1),
  sequence INTEGER NOT NULL CHECK (sequence>=0),
  digest BLOB NOT NULL CHECK (length(digest)=32),
  paired INTEGER NOT NULL CHECK (paired IN (0,1))
) STRICT|}

let retirement_statement = {|CREATE TABLE runner_retired_keys (
  lane_key BLOB PRIMARY KEY CHECK (length(lane_key)=32),
  operation BLOB NOT NULL UNIQUE CHECK (length(operation)=32),
  sequence INTEGER NOT NULL UNIQUE CHECK (sequence>0),
  predecessor BLOB NOT NULL CHECK (length(predecessor)=32),
  frontier BLOB NOT NULL CHECK (length(frontier)=32),
  owner_generation INTEGER NOT NULL CHECK (owner_generation>=0),
  owner_digest BLOB NOT NULL CHECK (length(owner_digest)=32),
  max_lanes INTEGER NOT NULL CHECK (max_lanes BETWEEN 1 AND 256),
  nonce BLOB NOT NULL CHECK (length(nonce)=16),
  retained INTEGER NOT NULL CHECK (retained IN (0,1)),
  floor INTEGER NOT NULL CHECK (floor>=0),
  digest BLOB NOT NULL CHECK (length(digest)=32),
  checkpoint_retained INTEGER NOT NULL CHECK (checkpoint_retained IN (0,1)),
  checkpoint_floor INTEGER NOT NULL CHECK (checkpoint_floor>=0),
  checkpoint_digest BLOB NOT NULL CHECK (length(checkpoint_digest)=32),
  CHECK (retained=1 OR (floor=0 AND digest=zeroblob(32))),
  CHECK (checkpoint_retained=1 OR (checkpoint_floor=0 AND checkpoint_digest=zeroblob(32))),
  CHECK (retained=1 OR checkpoint_retained=1)
) STRICT|}

let retirement_custody_statement = {|CREATE TABLE runner_custody_profile (
  id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version=4),
  issuer TEXT NOT NULL, audience TEXT NOT NULL, runner_id TEXT NOT NULL,
  conversion BLOB NOT NULL CHECK (length(conversion)=32)
) STRICT|}

let retirement_marker_statement = {|CREATE TABLE runner_activation_schema (id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL CHECK (version=4)) STRICT|}

let retirement_runner_statements = floor_statement :: online_statements
  @ lane_statements @ [retirement_custody_statement;
    retirement_frontier_statement; retirement_statement; retirement_marker_statement]
