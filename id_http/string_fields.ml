let parse ?(max_fields = 5) body =
  if
    max_fields < 0 || max_fields > 7
    || not (String.for_all (fun c -> Char.code c < 128) body)
  then None
  else
    try
      match Yojson.Safe.from_string body with
      | `Assoc pairs
        when List.length pairs <= max_fields
             && List.for_all
                  (function _, `String _ -> true | _ -> false)
                  pairs ->
          Some
            (List.filter_map
               (function key, `String value -> Some (key, value) | _ -> None)
               pairs)
      | _ -> None
    with Yojson.Json_error _ -> None
