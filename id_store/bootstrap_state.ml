open Connection
let ( let* ) = Result.bind

let seal c ~subject =
  let* rows = Connection.select c
    "SELECT count(*) FROM owner_bootstrap_state WHERE id = 1 AND subject = ?1 AND closed_at IS NULL"
    [Text subject] in
  if rows = [[Some "0"]] then Ok () else
    let* observed = Result.map_error (fun _ -> Sqlite "bootstrap clock refused")
      (Recovery_clock.observe c) in
    let* _ = Connection.run c
      "UPDATE owner_bootstrap_state SET closed_at = ?1, close_reason = 'registered' \
       WHERE id = 1 AND subject = ?2 AND closed_at IS NULL"
      [Int (observed / 1_000_000); Text subject] in
    Ok ()
