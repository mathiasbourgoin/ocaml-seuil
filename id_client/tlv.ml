type field = { tag : int; name : string; min_length : int; max_length : int; valid : string -> bool }

type error =
  | Unknown_tag
  | Duplicate_tag
  | Out_of_order_tag
  | Non_minimal_length
  | Claim_length_out_of_bounds
  | Truncated_element
  | Invalid_claim_value
  | Trailing_bytes
  | Missing_claim

let ( let* ) = Result.bind

let printable value = String.for_all (fun c -> c >= '\x21' && c <= '\x7e') value

let uint_be ~max value =
  let n = String.length value in
  if n = 0 || n > 8 || Char.code value.[0] >= 0x40 then None
  else
    let v = String.fold_left (fun acc c -> (acc lsl 8) lor Char.code c) 0 value in
    if v <= max then Some v else None

(* A length below 128 is one byte; from 128 to 16383 it is two, the low seven
   bits with the high bit set, then the rest. A second byte of zero encodes a
   value one byte would hold; a second byte with its high bit set would need a
   third, which no field's bound admits. *)
let read_length input pos =
  let n = String.length input in
  if pos >= n then Error Truncated_element
  else
    let b0 = Char.code input.[pos] in
    if b0 < 0x80 then Ok (b0, pos + 1)
    else if pos + 1 >= n then Error Truncated_element
    else
      let b1 = Char.code input.[pos + 1] in
      if b1 = 0 then Error Non_minimal_length
      else if b1 >= 0x80 then Error Claim_length_out_of_bounds
      else Ok (b0 land 0x7f lor (b1 lsl 7), pos + 2)

let decode table input =
  let n = String.length input in
  let last_tag = List.fold_left (fun acc f -> max acc f.tag) 0 table in
  let expected = List.length table in
  let rec element pos previous count acc =
    if pos >= n then if count = expected then Ok (List.rev acc) else Error Missing_claim
    else
      let tag = Char.code input.[pos] in
      match List.find_opt (fun f -> f.tag = tag) table with
      | None -> Error Unknown_tag
      | Some field -> (
        match previous with
        | Some p when tag = p -> Error Duplicate_tag
        | Some p when tag < p -> Error Out_of_order_tag
        | _ ->
          let* length, pos = read_length input (pos + 1) in
          if length < field.min_length || length > field.max_length then Error Claim_length_out_of_bounds
          else if pos + length > n then Error Truncated_element
          else
            let value = String.sub input pos length in
            if not (field.valid value) then Error Invalid_claim_value
            else if tag = last_tag && pos + length < n then Error Trailing_bytes
            else element (pos + length) (Some tag) (count + 1) (value :: acc))
  in
  element 0 None 0 []
