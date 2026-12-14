(* Test-only store fixture for the genuine runner-lane integration proof. The
   public recipient library deliberately does not expose these writes. *)
module G = Seuil_content_device.Grant
module S = Seuil_content_device_store.Local_grants
module C = Seuil_id_store.Connection

let get = function Ok value -> value | Error _ -> failwith "recipient fixture"
let ( let* ) = Result.bind

let with_store path f =
  let db = get (C.open_ path) in
  Fun.protect ~finally:(fun () -> ignore (C.close db)) (fun () -> f db)

let mask scopes =
  List.fold_left
    (fun bits -> function
      | G.Read -> bits lor 1 | G.Input -> bits lor 2 | G.Restore -> bits lor 4)
    0 scopes

let insert ~path ~id ~public_key binding =
  let fields = G.fields binding in
  with_store path (fun db ->
      let inserted =
        C.immediate db (fun () ->
            let* approval =
              C.run db
              "INSERT INTO \
               content_grant_approvals(id,subject,device,runner,resource,incarnation,suite,commitment,public_key,scopes,generation,issued_us,expires_us,consumed,revoked)VALUES \
               (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)"
              [
                C.Text id;
                C.Text fields.subject;
                C.Text fields.device;
                C.Text fields.runner;
                C.Text fields.resource;
                C.Text fields.incarnation;
                C.Text fields.suite;
                C.Blob fields.commitment;
                C.Blob public_key;
                C.Int (mask fields.scopes);
                C.Int (Int64.to_int fields.generation);
                C.Int 1;
                C.Int 2;
                C.Int 1;
                C.Int 0;
              ]
            in
            if approval <> 1 then Error (C.Sqlite "fixture approval count")
            else
              let* grant =
                C.run db "INSERT INTO content_grants(id,approval) VALUES (?1,?2)"
                  [ C.Text id; C.Text id ]
              in
              if grant = 1 then Ok ()
              else Error (C.Sqlite "fixture grant count"))
      in
      ignore (get (get inserted)))

let add ~now ~deadline ~path ~id ~public_key binding =
  ignore (get (S.configure_before ~now ~deadline ~path));
  insert ~path ~id ~public_key binding

let create ~now ~deadline ~path ~id ~public_key binding =
  let fd =
    Unix.openfile path [ Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL ] 0o600
  in
  Unix.close fd;
  get (S.provision_before ~now ~deadline ~path);
  insert ~path ~id ~public_key binding

let set_grant_revoked ~path ~id revoked =
  with_store path (fun db ->
      let changed =
        get
          (C.run db "UPDATE content_grants SET revoked=?1 WHERE id=?2"
             [ C.Int (if revoked then 1 else 0); C.Text id ])
      in
      if changed <> 1 then failwith "recipient fixture row not found")
