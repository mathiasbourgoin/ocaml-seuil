let warning_window_seconds = 72 * 3600

type config = { key_set_path : string; audience : string; reload_interval : int }
type config_error = Relative_key_set_path | Reload_interval_not_positive

let config ~key_set_path ~audience ~reload_interval =
  if Filename.is_relative key_set_path then Error Relative_key_set_path
  else if reload_interval < 1 then Error Reload_interval_not_positive
  else Ok { key_set_path; audience; reload_interval }

let key_set_path c = c.key_set_path
let reload_interval c = c.reload_interval

type failure = Unreadable of Key_set_v1.open_error | Refused of Key_set_v1.denial

(* The set and the persisted state are one value, replaced by one write, so
   no reader ever sees one of them updated and not the other. *)
type state = { set : Key_set_v1.t; persisted : Key_set_v1.persisted }

type t = {
  config : config;
  clock : unit -> int;
  read : string -> (Key_set_v1.opened, Key_set_v1.open_error) result;
  state : state Atomic.t;
  last_triggered : int option Atomic.t;
      (** when an unknown kid last triggered a reload *)
}

(* The clock and the reader are the consumer's, and an exception out of
   either must not leave the reloader (Law #5). A raising clock reads as an
   instant before 0, outside [0, MAX_TIME], so every answer that depends on it
   is Clock_out_of_range; a raising reader reads as an unreadable file. *)
let instant clock = try clock () with _ -> -1

let reader_raised = Key_set_v1.Unreadable "the key-set reader raised"
let guarded_read read path = try read path with _ -> Error reader_raised

(* Every read goes through here, with the configured path and no other. *)
let load_configured ~config ~read ~now ~persisted =
  match guarded_read read config.key_set_path with
  | Error e -> Error (Unreadable e)
  | Ok opened -> (
    match Key_set_v1.load ~persisted ~now opened with
    | Error d -> Error (Refused d)
    | Ok (set, persisted) -> Ok { set; persisted })

let create ?(read = fun path -> Key_set_v1.open_file path) ~clock ~persisted config =
  match load_configured ~config ~read ~now:(instant clock) ~persisted with
  | Error f -> Error f
  | Ok state -> Ok { config; clock; read; state = Atomic.make state; last_triggered = Atomic.make None }

let current r = (Atomic.get r.state).set
let persisted r = (Atomic.get r.state).persisted

(* The new state replaces the one it was loaded against, and only that one:
   when another reload landed in between, the file is loaded again against
   what that reload persisted, so two concurrent reloads cannot leave the
   lower of two generations in place. *)
let rec reload r =
  let old = Atomic.get r.state in
  match load_configured ~config:r.config ~read:r.read ~now:(instant r.clock) ~persisted:old.persisted with
  | Error f -> Error f
  | Ok state -> if Atomic.compare_and_set r.state old state then Ok state.set else reload r

type status =
  | Valid
  | Deadline_approaching of { not_after : int; seconds_left : int }
  | Expired
  | Clock_out_of_range

let status r =
  let now = instant r.clock in
  let not_after = Key_set_v1.not_after (current r) in
  if now < 0 || now > Token_v1.max_time then Clock_out_of_range
  else if now >= not_after then Expired
  else if now >= not_after - warning_window_seconds then
    Deadline_approaching { not_after; seconds_left = not_after - now }
  else Valid

(* Claims the one reload an interval allows. The compare-and-set makes two
   concurrent verifications claim it once between them; a clock that went
   backwards claims nothing until it is past the last claim again. *)
let claim_reload r ~now =
  let last = Atomic.get r.last_triggered in
  let interval = r.config.reload_interval in
  let due = match last with None -> true | Some last -> now - last >= interval in
  due && Atomic.compare_and_set r.last_triggered last (Some now)

let verify r token =
  let now = instant r.clock in
  let audience = r.config.audience in
  match Key_set_v1.verify_token (current r) ~audience ~now token with
  | Error (Key_set_v1.Token Token_v1.Unknown_kid) when claim_reload r ~now ->
    ignore (reload r);
    Key_set_v1.verify_token (current r) ~audience ~now token
  | result -> result
