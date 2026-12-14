type denial =
  | Invalid_origin
  | Origin_mismatch
  | Unknown_session
  | Missing_csrf
  | Csrf_mismatch
  | Unavailable

let header name headers =
  List.filter_map
    (fun (key, value) ->
      if String.equal (String.lowercase_ascii key) name then Some value
      else None)
    headers

let trim = String.trim

let cookies_named cookie_name headers =
  header "cookie" headers
  |> List.concat_map (String.split_on_char ';')
  |> List.filter_map (fun part ->
      match String.index_opt part '=' with
      | None -> if String.equal (trim part) cookie_name then Some "" else None
      | Some i ->
          let name = String.sub part 0 i |> trim in
          if String.equal name cookie_name then
            Some (String.sub part (i + 1) (String.length part - i - 1) |> trim)
          else None)

let session_cookies headers = cookies_named "__Host-id_session" headers

let session_context_cookies headers =
  let token value =
    value <> ""
    && String.length value <= 8_192
    && String.for_all
         (function
           | 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '_' | '-' -> true
           | _ -> false)
         value
  in
  match (session_cookies headers, cookies_named "__Host-id_csrf" headers) with
  | [ session ], [ csrf ] when token session && token csrf ->
      Some (session, csrf)
  | _ -> None

let check ~issuer ~headers ~csrf_token ~lookup =
  let origin =
    match header "origin" headers with
    | [ value ] when issuer <> "" && String.equal value issuer -> Ok ()
    | [ _ ] -> Error Origin_mismatch
    | _ -> Error Invalid_origin
  in
  match origin with
  | Error _ as refused -> refused
  | Ok () -> (
      let session =
        match session_cookies headers with
        | [ value ] when value <> "" -> Ok value
        | _ -> Error Unknown_session
      in
      match session with
      | Error _ as refused -> refused
      | Ok session -> (
          match csrf_token with
          | None | Some "" -> Error Missing_csrf
          | Some token -> (
              let stored =
                try Some (lookup ~session_hash:(Issuance.hash session)) with
                | (Sys.Break | Out_of_memory) as fatal -> raise fatal
                | _ -> None
              in
              match stored with
              | None | Some (Error _) -> Error Unavailable
              | Some (Ok None) -> Error Unknown_session
              | Some (Ok (Some bytes)) -> (
                  if String.length bytes <> 32 then Error Unavailable
                  else
                    try
                      let digest = Digestif.SHA256.of_raw_string bytes in
                      if
                        Digestif.SHA256.equal
                          (Digestif.SHA256.digest_string token)
                          digest
                      then Ok ()
                      else Error Csrf_mismatch
                    with
                    | (Sys.Break | Out_of_memory) as fatal -> raise fatal
                    | _ -> Error Unavailable))))
