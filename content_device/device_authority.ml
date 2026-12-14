type error = Grant.error =
  | Invalid_input
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate

type sessions = Include_future | Existing of string list

type descriptor = {
  subject : string;
  runner : string;
  runner_identity : string;
  device : string;
  suite : string;
  commitment : string;
  scopes : Grant.scope list;
  project : string option;
  sessions : sessions;
}

type key = { subject : string; runner : string; device : string }
type snapshot = { descriptor : descriptor; generation : int64; active : bool }
type mutation = Approve | Replace | Revoke

type intent = {
  mutation : mutation;
  predecessor : int64;
  descriptor : descriptor;
  digest : string;
}

let ( let* ) = Result.bind
let maximum = 9007199254740991L

let valid_id s =
  String.length s > 0
  && String.length s <= 64
  && String.for_all
       (function
         | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' -> true | _ -> false)
       s

let valid_scopes scopes = scopes <> [] && List.sort_uniq compare scopes = scopes

let valid_descriptor (d : descriptor) =
  String.length d.subject > 0
  && String.length d.subject <= 128
  && Seuil_id_client.Tlv.printable d.subject
  && List.for_all valid_id [ d.runner; d.device; d.suite ]
  && String.length d.runner_identity = 32
  && String.length d.commitment = 32
  && valid_scopes d.scopes
  && Option.fold ~none:true ~some:valid_id d.project
  &&
  match d.sessions with
  | Include_future -> true
  | Existing ids ->
      ids <> []
      && List.length ids <= 256
      && List.for_all valid_id ids
      && List.sort_uniq String.compare ids = ids

let key (d : descriptor) : key =
  { subject = d.subject; runner = d.runner; device = d.device }

let snapshot descriptor ~generation ~active =
  if valid_descriptor descriptor && generation > 0L && generation <= maximum
  then Ok { descriptor; generation; active }
  else Error Invalid_input

let field b s =
  Buffer.add_string b (string_of_int (String.length s));
  Buffer.add_char b ':';
  Buffer.add_string b s

let scope = function Grant.Read -> "r" | Input -> "i" | Restore -> "s"

let descriptor_bytes (d : descriptor) =
  let b = Buffer.create 256 in
  List.iter (field b)
    [
      d.subject;
      d.runner;
      d.runner_identity;
      d.device;
      d.suite;
      d.commitment;
      String.concat "" (List.map scope d.scopes);
    ];
  (match d.project with
  | None -> field b "0"
  | Some p ->
      field b "1";
      field b p);
  (match d.sessions with
  | Include_future -> field b "f"
  | Existing ids ->
      field b "e";
      field b (string_of_int (List.length ids));
      List.iter (field b) ids);
  Buffer.contents b

let hash s = Digestif.SHA256.(to_raw_string (digest_string s))

let intent ~mutation ~predecessor descriptor =
  if
    (not (valid_descriptor descriptor))
    || predecessor < 0L || predecessor >= maximum
    || (mutation = Approve && predecessor <> 0L)
    || (mutation <> Approve && predecessor = 0L)
  then Error Invalid_input
  else
    let b = Buffer.create 256 in
    field b "seuil.device-authority.owner-intent.v1";
    field b
      (match mutation with
      | Approve -> "approve"
      | Replace -> "replace"
      | Revoke -> "revoke");
    field b (Int64.to_string predecessor);
    field b (descriptor_bytes descriptor);
    Ok { mutation; predecessor; descriptor; digest = hash (Buffer.contents b) }

let intent_digest i = i.digest
let intent_descriptor i = i.descriptor

let encode_snapshot (s : snapshot) =
  let* _ = snapshot s.descriptor ~generation:s.generation ~active:s.active in
  let b = Buffer.create 256 in
  List.iter (field b)
    [
      "seuil.device-authority.snapshot.v1";
      Int64.to_string s.generation;
      (if s.active then "1" else "0");
      descriptor_bytes s.descriptor;
    ];
  Ok (Buffer.contents b)

(* A bounded total parser: malformed external persistence never raises. *)
let take s position =
  let n = String.length s in
  let rec digits i value count =
    if i >= n || count > 8 then Error Invalid_input
    else
      match s.[i] with
      | ':' when count > 0 && value <= n - i - 1 ->
          Ok (String.sub s (i + 1) value, i + 1 + value)
      | '0' .. '9' as c ->
          digits (i + 1) ((value * 10) + Char.code c - 48) (count + 1)
      | _ -> Error Invalid_input
  in
  digits position 0 0

let decode_snapshot bytes =
  if String.length bytes > 65536 then Error Invalid_input
  else
    let pos = ref 0 in
    let next () =
      let* s, p = take bytes !pos in
      pos := p;
      Ok s
    in
    let* version = next () in
    let* gen = next () in
    let* active = next () in
    let* encoded = next () in
    if
      version <> "seuil.device-authority.snapshot.v1"
      || !pos <> String.length bytes
      || (active <> "0" && active <> "1")
    then Error Invalid_input
    else
      let* generation =
        match Int64.of_string_opt gen with
        | Some g when Int64.to_string g = gen -> Ok g
        | _ -> Error Invalid_input
      in
      let pos = ref 0 in
      let next () =
        let* s, p = take encoded !pos in
        pos := p;
        Ok s
      in
      let* subject = next () in
      let* runner = next () in
      let* runner_identity = next () in
      let* device = next () in
      let* suite = next () in
      let* commitment = next () in
      let* ss = next () in
      let rec scopes i acc =
        if i = String.length ss then Ok (List.rev acc)
        else
          let* s =
            match ss.[i] with
            | 'r' -> Ok Grant.Read
            | 'i' -> Ok Grant.Input
            | 's' -> Ok Grant.Restore
            | _ -> Error Invalid_input
          in
          scopes (i + 1) (s :: acc)
      in
      let* scopes = scopes 0 [] in
      let* p = next () in
      let* project =
        match p with
        | "0" -> Ok None
        | "1" ->
            let* p = next () in
            Ok (Some p)
        | _ -> Error Invalid_input
      in
      let* mode = next () in
      let* sessions =
        match mode with
        | "f" -> Ok Include_future
        | "e" -> (
            let* count = next () in
            match int_of_string_opt count with
            | Some n when n > 0 && n <= 256 && string_of_int n = count ->
                let rec loop n acc =
                  if n = 0 then Ok (Existing (List.rev acc))
                  else
                    let* s = next () in
                    loop (n - 1) (s :: acc)
                in
                loop n []
            | _ -> Error Invalid_input)
        | _ -> Error Invalid_input
      in
      if !pos <> String.length encoded then Error Invalid_input
      else
        let* decoded =
          snapshot
            {
              subject;
              runner;
              runner_identity;
              device;
              suite;
              commitment;
              scopes;
              project;
              sessions;
            }
            ~generation ~active:(active = "1")
        in
        let* canonical = encode_snapshot decoded in
        if canonical = bytes then Ok decoded else Error Invalid_input

type runner_facts = {
  owner : string;
  runner_id : string;
  identity : string;
  inventory : (string * string option) list;
}

type device_facts = {
  device_id : string;
  device_suite : string;
  key_commitment : string;
}

type target_facts = {
  target_owner : string;
  target_runner : string;
  target_identity : string;
  logical_id : string;
  target_project : string option;
  resource : string;
  incarnation : string;
}

module type AUTHORITY = sig
  type owner
  type runner
  type device
  type target

  val runner_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    runner ->
    (runner_facts, error) result

  val owner_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    digest:string ->
    owner ->
    (string, error) result

  (* Consume a fresh authenticated approval of precisely this digest. *)
  val device_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    challenge:string ->
    device ->
    (device_facts, error) result

  (* Consume fresh possession bound to this operation-specific challenge. *)
  val target_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    target ->
    (target_facts, error) result
end

module type STORE = sig
  type t
  type transaction

  val with_transaction_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    (transaction -> ('a, error) result) ->
    ('a, error) result

  (* Serialize all writers and effects across processes. The handle must refuse
      use outside this callback. Any uncertain commit returns Indeterminate. *)
  val lookup_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    transaction ->
    key:key ->
    (snapshot option, error) result

  val compare_and_set_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    transaction ->
    key:key ->
    expected:int64 ->
    replacement:snapshot ->
    (unit, error) result
  (* Zero means absent. Retain tombstones so generation never resets. *)
end

let challenge operation (s : snapshot) extra =
  let b = Buffer.create 256 in
  List.iter (field b)
    [
      "seuil.device-authority.device-proof.v1";
      operation;
      Int64.to_string s.generation;
      descriptor_bytes s.descriptor;
      extra;
    ];
  hash (Buffer.contents b)

let recovery_challenge (s : snapshot) =
  let* _ = snapshot s.descriptor ~generation:s.generation ~active:s.active in
  Ok (challenge "recover" s "")

let derive_challenge (s : snapshot) ~target:t ~scopes =
  let* _ = snapshot s.descriptor ~generation:s.generation ~active:s.active in
  if
    (not (valid_scopes scopes))
    || (not
          (valid_id t.logical_id && valid_id t.resource
         && valid_id t.incarnation))
    || (not (Option.fold ~none:true ~some:valid_id t.target_project))
    || String.length t.target_owner < 1
    || String.length t.target_owner > 128
    || (not (Seuil_id_client.Tlv.printable t.target_owner))
    || (not (valid_id t.target_runner))
    || String.length t.target_identity <> 32
  then Error Invalid_input
  else
    let b = Buffer.create 128 in
    List.iter (field b)
      [
        t.logical_id;
        Option.value ~default:"" t.target_project;
        t.resource;
        t.incarnation;
        String.concat "" (List.map scope scopes);
      ];
    Ok (challenge "derive" s (Buffer.contents b))

module Make (A : AUTHORITY) (S : STORE) = struct
  type context = { store : S.t; identity : unit ref }

  type child = {
    context : unit ref;
    parent : snapshot;
    target : target_facts;
    scopes : Grant.scope list;
    expires : Mtime.t;
  }

  let create store = { store; identity = ref () }

  let budget ~now ~deadline =
    if Mtime.compare (now ()) deadline >= 0 then Error Deadline else Ok ()

  let runner_matches (d : descriptor) (r : runner_facts) =
    d.subject = r.owner && d.runner = r.runner_id
    && d.runner_identity = r.identity

  let target_matches (d : descriptor) (t : target_facts) =
    t.target_owner = d.subject && t.target_runner = d.runner
    && t.target_identity = d.runner_identity
    && valid_id t.logical_id && valid_id t.resource && valid_id t.incarnation
    && Option.fold ~none:true
         ~some:(fun p -> t.target_project = Some p)
         d.project
    &&
    match d.sessions with
    | Include_future -> true
    | Existing ids -> List.mem t.logical_id ids

  let approved_inventory (d : descriptor) (r : runner_facts) =
    match d.sessions with
    | Include_future -> true
    | Existing ids ->
        List.for_all
          (fun id ->
            List.exists
              (fun (logical, p) ->
                logical = id
                && Option.fold ~none:true
                     ~some:(fun expected -> p = Some expected)
                     d.project)
              r.inventory)
          ids

  let load ~now ~deadline tx requested =
    let* s = S.lookup_before ~now ~deadline tx ~key:requested in
    match s with
    | Some s when s.active && requested = key s.descriptor ->
        let* _ =
          snapshot s.descriptor ~generation:s.generation ~active:s.active
        in
        Ok s
    | _ -> Error Refused

  let device_matches (d : descriptor) f =
    d.device = f.device_id && d.suite = f.device_suite
    && d.commitment = f.key_commitment

  let mutate_before ~now ~deadline context ~intent:i ~owner ~runner =
    let* () = budget ~now ~deadline in
    let touched = ref false in
    let result =
      S.with_transaction_before ~now ~deadline context.store (fun tx ->
          let* () = budget ~now ~deadline in
          let* r = A.runner_before ~now ~deadline runner in
          let* () =
            if
              runner_matches i.descriptor r
              && (i.mutation = Revoke || approved_inventory i.descriptor r)
            then Ok ()
            else Error Refused
          in
          let* previous =
            S.lookup_before ~now ~deadline tx ~key:(key i.descriptor)
          in
          let* () =
            match (i.mutation, previous) with
            | Approve, None when i.predecessor = 0L -> Ok ()
            | (Replace | Revoke), Some p
              when p.generation = i.predecessor
                   && key p.descriptor = key i.descriptor ->
                (* Even a revoked tombstone retains its owner, runner and device key. *)
                if
                  p.descriptor.runner_identity = i.descriptor.runner_identity
                  && p.descriptor.suite = i.descriptor.suite
                  && p.descriptor.commitment = i.descriptor.commitment
                then Ok ()
                else Error Refused
            | _ -> Error Refused
          in
          let* subject = A.owner_before ~now ~deadline ~digest:i.digest owner in
          let* () =
            if subject = i.descriptor.subject && subject = r.owner then Ok ()
            else Error Refused
          in
          let* () = budget ~now ~deadline in
          let replacement =
            {
              descriptor = i.descriptor;
              generation = Int64.succ i.predecessor;
              active = i.mutation <> Revoke;
            }
          in
          touched := true;
          let* () =
            S.compare_and_set_before ~now ~deadline tx ~key:(key i.descriptor)
              ~expected:i.predecessor ~replacement
          in
          let* () = budget ~now ~deadline in
          Ok replacement)
    in
    match result with
    | Error _ when !touched -> Error Indeterminate
    | Ok _ when Mtime.compare (now ()) deadline >= 0 -> Error Indeterminate
    | other -> other

  let derive_before ~now ~deadline context ~key:requested ~scopes ~lease ~runner
      ~device ~target =
    let* () = budget ~now ~deadline in
    if
      (not (valid_scopes scopes))
      || Mtime.Span.compare lease Mtime.Span.zero <= 0
      || Mtime.Span.compare lease (Mtime.Span.of_uint64_ns 60000000000L) > 0
    then Error Invalid_input
    else
      let* child =
        S.with_transaction_before ~now ~deadline context.store (fun tx ->
            let* () = budget ~now ~deadline in
            let* parent = load ~now ~deadline tx requested in
            let d = parent.descriptor in
            let* r = A.runner_before ~now ~deadline runner in
            let* t = A.target_before ~now ~deadline target in
            let* () =
              if
                runner_matches d r && target_matches d t
                && List.for_all (fun scope -> List.mem scope d.scopes) scopes
              then Ok ()
              else Error Refused
            in
            let* challenge = derive_challenge parent ~target:t ~scopes in
            let* f = A.device_before ~now ~deadline ~challenge device in
            let* () = if device_matches d f then Ok () else Error Refused in
            let* () = budget ~now ~deadline in
            match Mtime.add_span (now ()) lease with
            | None -> Error Invalid_input
            | Some expires ->
                Ok
                  {
                    context = context.identity;
                    parent;
                    target = t;
                    scopes;
                    expires;
                  })
      in
      let* () = budget ~now ~deadline in
      Ok child

  let effect_before ~now ~deadline context callback =
    let started = ref false in
    let result =
      S.with_transaction_before ~now ~deadline context.store (fun tx ->
          callback tx started)
    in
    match result with
    | Error _ when !started -> Error Indeterminate
    | Ok _ when Mtime.compare (now ()) deadline >= 0 -> Error Indeterminate
    | other -> other

  let with_child_before ~now ~deadline context child ~runner ~target action =
    let* () = budget ~now ~deadline in
    if context.identity != child.context then Error Refused
    else
      effect_before ~now ~deadline context (fun tx started ->
          let* () = budget ~now ~deadline in
          let* parent = load ~now ~deadline tx (key child.parent.descriptor) in
          let* () =
            if
              parent.generation = child.parent.generation
              && parent.descriptor = child.parent.descriptor
            then Ok ()
            else Error Refused
          in
          let* r = A.runner_before ~now ~deadline runner in
          let* t = A.target_before ~now ~deadline target in
          let* () =
            if
              runner_matches parent.descriptor r
              && target_matches parent.descriptor t
              && t = child.target
              && List.for_all
                   (fun s -> List.mem s parent.descriptor.scopes)
                   child.scopes
            then Ok ()
            else Error Refused
          in
          let* binding =
            Grant.binding
              {
                subject = parent.descriptor.subject;
                device = parent.descriptor.device;
                runner = parent.descriptor.runner;
                resource = t.resource;
                incarnation = t.incarnation;
                suite = parent.descriptor.suite;
                commitment = parent.descriptor.commitment;
                scopes = child.scopes;
                generation = parent.generation;
              }
          in
          let sampled = now () in
          if Mtime.compare sampled deadline >= 0 then Error Deadline
          else if Mtime.compare sampled child.expires >= 0 then Error Refused
          else (
            started := true;
            let* result = action binding in
            let* () = budget ~now ~deadline in
            Ok result))

  let recover_before ~now ~deadline context ~key:requested ~runner ~device
      action =
    let* () = budget ~now ~deadline in
    effect_before ~now ~deadline context (fun tx started ->
        let* () = budget ~now ~deadline in
        let* parent = load ~now ~deadline tx requested in
        let* r = A.runner_before ~now ~deadline runner in
        let* () =
          if runner_matches parent.descriptor r then Ok () else Error Refused
        in
        let* challenge = recovery_challenge parent in
        let* f = A.device_before ~now ~deadline ~challenge device in
        let* () =
          if device_matches parent.descriptor f then Ok () else Error Refused
        in
        let* () = budget ~now ~deadline in
        started := true;
        let* result = action parent.descriptor in
        let* () = budget ~now ~deadline in
        Ok result)
end
