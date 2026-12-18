let storage c ~keyring ~relying_party ~context ~candidate ~now ~mono_ns =
  if String.length candidate <> 122 then Error () else
  let candidate_digest = Digestif.SHA256.(to_raw_string (digest_string candidate)) in
  let scope_hash, key_id, scope_expiry =
    match context with
    | Some opened ->
      (Sealed_prelogin.context_hash opened,
       Sealed_prelogin.context_key_id opened,
       Sealed_prelogin.context_expires_ns opened)
    | None ->
      (candidate_digest, String.sub candidate 1 16,
       Int64.add (String.get_int64_be candidate 17) 60_000_000_000L) in
  let challenge_expiry =
    Int64.add (String.get_int64_be candidate 17) 60_000_000_000L in
  let expiry_ns =
    if Int64.unsigned_compare challenge_expiry scope_expiry < 0 then
      challenge_expiry else scope_expiry in
  let valid () =
    try Sealed_prelogin.open_challenge keyring ~now_ns:(mono_ns ())
          ~relying_party ~context candidate = Ok ()
    with _ -> false in
  let module Store = struct
    type challenge_ref = string
    type binding = Seuil.relying_party

    let find presented =
      if Seuil.token_digest_matches_stored_bytes presented
           ~stored_hash:candidate_digest && valid () then
        Some (candidate, relying_party, presented)
      else None

    let expiry reference =
      if reference <> candidate || not (valid ()) then None
      else
        try
          let sampled = mono_ns () in
          if Int64.unsigned_compare expiry_ns sampled <= 0 then None
          else
            let remaining = Int64.sub expiry_ns sampled in
            let expiry = now +. (Int64.to_float remaining /. 1_000_000_000.) in
            if Float.is_finite expiry && expiry > now then Some expiry else None
        with _ -> None

    let consume_challenge reference =
      if reference <> candidate || not (valid ()) then Seuil.Not_consumed
      else
        match Consumed_scope.insert_with_purge c ~scope_hash ~key_id
                ~expires_ns:scope_expiry ~now_ns:(mono_ns ()) with
        | Ok () -> Seuil.Consumed
        | Error _ -> Seuil.Not_consumed
  end in
  Ok (module Store : Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE
    with type challenge_ref = string)
