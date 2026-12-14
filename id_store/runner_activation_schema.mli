(** PRIVATE fixed schema statements; no authority or generic SQL factory. *)
val online_statements : string list
(** Fixed statements for online activation attempts, their event audit and
    runner custody generations, in creation order. They contain no ID
    credential or authorization-session tables. *)

val floor_statement : string
(** Fixed statement for the activation floor and digest keyed by issuer,
    audience and runner. The full-ID and runner-only stores share this layout. *)

val marker_statement : string
(** Fixed statement for the runner-only schema marker: its sole permitted row
    has identifier 1 and version 1. This statement creates the table, not a row. *)

val runner_statements : string list
(** Complete runner-only schema statements: the shared floor first, then
    {!online_statements}, then {!marker_statement}. Executing or committing
    these statements remains the migration caller's responsibility. *)

val lane_statements : string list
(** Version-two owner custody, retained lane keys and versioned attempts.
    Terminal and sealed keys remain present and count against capacity. *)

val lane_marker_statement : string
(** Explicit version-two runner-only marker. Never an identity migration. *)

val lane_runner_statements : string list
(** Exact version-two runner-only layout, retaining version-one tables as
    cold history. Creation or cold conversion requires an owned transaction. *)

val custody_statement : string
(** Strict version-three conversion identity; no retained history is removed. *)

val custody_marker_statement : string
(** Explicit guarded runner marker, refused by older exact-layout readers. *)

val custody_runner_statements : string list
(** Fixed guarded layout preserving all version-two tables and histories. *)

val retirement_frontier_statement : string
(** Permanent monotone retirement frontier. An incomplete pair refuses runtime
    authority until explicit reconciliation completes the exact operation. *)

val retirement_statement : string
(** Irreversible full-key tombstones retain original owner and predecessor facts.
    No lane or attempt is removed, and historical storage growth is unbounded. *)

val retirement_custody_statement : string
(** Strict version-four custody identity; older exact-layout readers refuse it. *)

val retirement_marker_statement : string
(** Explicit version-four activation marker; never an automatic upgrade. *)

val retirement_runner_statements : string list
(** Complete version-four activation layout retaining all legacy history and
    adding permanent retirement markers and paired-frontier readiness. *)
