type credential = { subject : string; digest : Seuil.token_digest; expiry : float; mutable active : bool }
type challenge = { expired : bool; mutable consumed : bool }
type invitation = { invitation : Seuil.invitation; mutable redeemed : bool }
type grant = { grant : Seuil.enrolment_grant; mutable grant_redeemed : bool }

type database = {
  lock : Mutex.t;
  mutable next : int;
  credentials : (int, credential) Hashtbl.t;
  challenges : (int, challenge) Hashtbl.t;
  invitations : (Seuil.token_digest, invitation) Hashtbl.t;
  mutable pending : int;
  grants : (Seuil.token_digest, grant) Hashtbl.t;
}

(* [undo] is [Some log] exactly while this connection is inside
   [atomically]: the lock is then already held, and every write records how
   to take itself back. *)
type connection = { database : database; mutable undo : (unit -> unit) list option }

let create () =
  {
    lock = Mutex.create ();
    next = 0;
    credentials = Hashtbl.create 16;
    challenges = Hashtbl.create 16;
    invitations = Hashtbl.create 16;
    pending = 0;
    grants = Hashtbl.create 16;
  }

let connect database = { database; undo = None }

let locked connection f =
  match connection.undo with
  | Some _ -> f ()
  | None -> (
    Mutex.lock connection.database.lock;
    match f () with
    | outcome ->
      Mutex.unlock connection.database.lock;
      outcome
    | exception e ->
      Mutex.unlock connection.database.lock;
      raise e)

let on_undo connection step =
  match connection.undo with Some log -> connection.undo <- Some (step :: log) | None -> ()

let atomically connection f =
  locked connection (fun () ->
      let outer = connection.undo in
      connection.undo <- Some [];
      let undo () = Option.iter (List.iter (fun step -> step ())) connection.undo in
      let finish () =
        (* A nested call hands its log on to the enclosing one. *)
        match (outer, connection.undo) with
        | Some outer, Some inner -> connection.undo <- Some (inner @ outer)
        | _ -> connection.undo <- outer
      in
      match f connection with
      | Ok _ as committed ->
        finish ();
        committed
      | Error _ as failed ->
        undo ();
        connection.undo <- outer;
        failed
      | exception e ->
        undo ();
        connection.undo <- outer;
        raise e)

let fresh_ref connection =
  let database = connection.database in
  database.next <- database.next + 1;
  database.next

module Credentials = struct
  let register connection ~subject ~method_:_ ~digest ~expiry =
    locked connection (fun () ->
        let r = fresh_ref connection in
        Hashtbl.replace connection.database.credentials r { subject; digest; expiry; active = true };
        r)

  let active_locked connection subject =
    Hashtbl.fold
      (fun _ row n -> if row.subject = subject && row.active then n + 1 else n)
      connection.database.credentials 0

  let active_credentials connection subject = locked connection (fun () -> active_locked connection subject)

  let storage connection =
    (module struct
      type subject = string
      type credential_ref = int

      let lookup digest =
        locked connection (fun () ->
            Hashtbl.fold
              (fun _ row found ->
                match found with
                | Some _ -> found
                | None ->
                  if Seuil.token_matches digest row.digest then
                    Some (row.subject, row.digest, row.expiry, if row.active then Seuil.Active else Seuil.Inactive)
                  else None)
              connection.database.credentials None)

      let revoke_credential subject credential_ref =
        locked connection (fun () ->
            match Hashtbl.find_opt connection.database.credentials credential_ref with
            | Some row when row.subject = subject && row.active ->
              if active_locked connection subject <= 1 then Error Seuil.Last_credential
              else begin
                row.active <- false;
                Ok Seuil.Revoked
              end
            | _ -> Error Seuil.Not_found)

      let delete_expired ~before =
        locked connection (fun () ->
            let table = connection.database.credentials in
            let doomed = Hashtbl.fold (fun r row d -> if row.expiry <= before then r :: d else d) table [] in
            List.iter (Hashtbl.remove table) doomed;
            Ok (List.length doomed))
    end : Seuil.CREDENTIAL_STORAGE
      with type subject = string
       and type credential_ref = int)
end

module Challenges = struct
  let register connection ~expired =
    locked connection (fun () ->
        let r = fresh_ref connection in
        Hashtbl.replace connection.database.challenges r { expired; consumed = false };
        r)

  let storage connection =
    (module struct
      type challenge_ref = int

      let consume_challenge challenge_ref =
        locked connection (fun () ->
            match Hashtbl.find_opt connection.database.challenges challenge_ref with
            | Some row when not (row.consumed || row.expired) ->
              row.consumed <- true;
              Seuil.Consumed
            | _ -> Seuil.Not_consumed)
    end : Seuil.CHALLENGE_STORAGE
      with type challenge_ref = int)
end

module Redemptions = struct
  type t = connection
  type credential = int
  type registration_error = |

  let atomically = atomically

  let insert_invitation connection (invitation : Seuil.invitation) =
    locked connection (fun () ->
        let table = connection.database.invitations in
        Hashtbl.replace table invitation.token_digest { invitation; redeemed = false };
        on_undo connection (fun () -> Hashtbl.remove table invitation.token_digest))

  let consume_invitation connection digest =
    locked connection (fun () ->
        match Hashtbl.find_opt connection.database.invitations digest with
        | Some row when not row.redeemed ->
          row.redeemed <- true;
          on_undo connection (fun () -> row.redeemed <- false);
          Some row.invitation
        | _ -> None)

  let register_pending_credential connection ~scopes:_ =
    locked connection (fun () ->
        let database = connection.database in
        database.pending <- database.pending + 1;
        on_undo connection (fun () -> database.pending <- database.pending - 1);
        Ok database.pending)

  let pending_credentials connection = locked connection (fun () -> connection.database.pending)
end

module Enrolment_grants = struct
  type t = connection

  let atomically connection f =
    try Ok (atomically connection f) with _ -> Error Seuil.Storage_unavailable

  let committed_atomically connection f =
    if Option.is_some connection.undo then Error Seuil.Storage_unavailable
    else atomically connection f

  let insert connection ~digest ~subject ~method_ ~expires_at =
    let grant =
      Seuil.
        {
          enrolment_grant_subject = subject;
          enrolment_grant_method = method_;
          enrolment_grant_expires_at = expires_at;
        }
    in
    let () = locked connection (fun () ->
        let table = connection.database.grants in
        Hashtbl.replace table digest { grant; grant_redeemed = false };
        on_undo connection (fun () -> Hashtbl.remove table digest)) in
    Ok ()

  let consume_enrolment_grant connection digest =
    locked connection (fun () ->
        match Hashtbl.find_opt connection.database.grants digest with
        | Some row when not row.grant_redeemed ->
          row.grant_redeemed <- true;
          on_undo connection (fun () -> row.grant_redeemed <- false);
          Some row.grant
        | _ -> None)
end
