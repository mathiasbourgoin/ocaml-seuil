(* A small reader for OCaml signatures as they are shipped: enough to ask
   which values return a given type and which types mention it, and no more.
   Nothing here raises. *)

(* Comments are found the way OCaml's lexer finds them: a string, quoted
   string or character literal is read as one token, in code and inside a
   comment alike, so the comment opener inside an SQL "count(*)" opens
   nothing and the closer inside a string quoted in a comment, "*)", closes
   nothing. *)
let strip_comments text =
  let length = String.length text in
  let buffer = Bytes.of_string text in
  let blank_from index stop depth =
    if depth > 0 then
      for i = index to min stop length - 1 do
        if text.[i] <> '\n' then Bytes.set buffer i ' '
      done
  in
  (* The index just past the string that opens at [index]'s quote. *)
  let rec string_end index =
    if index >= length then length
    else if text.[index] = '\\' then string_end (index + 2)
    else if text.[index] = '"' then index + 1
    else string_end (index + 1)
  in
  (* [{id|], with [id] lower-case letters and underscores, opens a quoted
     string closed by [|id}]. *)
  let quoted_string_opener index =
    let rec id_end i =
      if i < length && (match text.[i] with 'a' .. 'z' | '_' -> true | _ -> false) then id_end (i + 1) else i
    in
    if text.[index] <> '{' then None
    else
      let stop = id_end (index + 1) in
      if stop < length && text.[stop] = '|' then Some (String.sub text (index + 1) (stop - index - 1), stop + 1)
      else None
  in
  let rec quoted_string_end closer index =
    let n = String.length closer in
    if index + n > length then length
    else if String.sub text index n = closer then index + n
    else quoted_string_end closer (index + 1)
  in
  (* A character literal: ['c'], or an escape such as ['\''] or ['\065']. A
     type variable such as ['a] is not one, nor the prime ending an
     identifier such as [x']. *)
  let character_end index =
    let after_identifier =
      index > 0 && (match text.[index - 1] with 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '\'' -> true | _ -> false)
    in
    if after_identifier then None
    else if index + 2 < length && text.[index + 1] <> '\\' && text.[index + 2] = '\'' then Some (index + 3)
    else if index + 3 < length && text.[index + 1] = '\\' then
      let rec close i = if i >= length || i > index + 6 then None else if text.[i] = '\'' then Some (i + 1) else close (i + 1) in
      close (index + 3)
    else None
  in
  let rec go index depth =
    if index >= length then ()
    else if index + 1 < length && text.[index] = '(' && text.[index + 1] = '*' then begin
      blank_from index (index + 2) (depth + 1);
      go (index + 2) (depth + 1)
    end
    else if depth > 0 && index + 1 < length && text.[index] = '*' && text.[index + 1] = ')' then begin
      blank_from index (index + 2) depth;
      go (index + 2) (depth - 1)
    end
    else if text.[index] = '"' then begin
      let stop = string_end (index + 1) in
      blank_from index stop depth;
      go stop depth
    end
    else
      match quoted_string_opener index with
      | Some (id, body) ->
        let stop = quoted_string_end ("|" ^ id ^ "}") body in
        blank_from index stop depth;
        go stop depth
      | None -> (
        match if text.[index] = '\'' then character_end index else None with
        | Some stop ->
          blank_from index stop depth;
          go stop depth
        | None ->
          blank_from index (index + 1) depth;
          go (index + 1) depth)
  in
  go 0 0;
  Bytes.to_string buffer

type declaration = { keyword : string; name : string; body : string }

let is_identifier_char c =
  match c with 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '\'' -> true | _ -> false

(* The words that open a new declaration and therefore close the previous
   one. A body that ran past them would carry its neighbour's type and report
   a leak in the wrong declaration, or hide one in the right one. *)
let openers = [ "val"; "type"; "module"; "end"; "include"; "exception"; "external" ]

let first_word line =
  let trimmed = String.trim line in
  match String.index_opt trimmed ' ' with
  | Some i -> String.sub trimmed 0 i
  | None -> trimmed

let declarations text =
  let lines = String.split_on_char '\n' (strip_comments text) in
  let flush current accumulated =
    match current with
    | None -> accumulated
    | Some (keyword, name, reversed_body) ->
      { keyword; name; body = String.concat "\n" (List.rev reversed_body) }
      :: accumulated
  in
  let rec go lines current accumulated =
    match lines with
    | [] -> List.rev (flush current accumulated)
    | line :: rest ->
      let word = first_word line in
      if word = "val" || word = "type" then begin
        let trimmed = String.trim line in
        let after = String.sub trimmed (String.length word) (String.length trimmed - String.length word) in
        let after = String.trim after in
        let name_length =
          let rec count i = if i < String.length after && is_identifier_char after.[i] then count (i + 1) else i in
          count 0
        in
        let name = String.sub after 0 name_length in
        let body =
          String.sub after name_length (String.length after - name_length)
        in
        go rest (Some (word, name, [ body ])) (flush current accumulated)
      end
      else if List.mem word openers then go rest None (flush current accumulated)
      else
        match current with
        | Some (keyword, name, reversed_body) ->
          go rest (Some (keyword, name, line :: reversed_body)) accumulated
        | None -> go rest None accumulated
  in
  go lines None []

let top_level_arrow_parts body =
  let length = String.length body in
  let parts = ref [] and start = ref 0 and depth = ref 0 and index = ref 0 in
  while !index < length do
    (match body.[!index] with
    | '(' | '[' | '{' -> incr depth
    | ')' | ']' | '}' -> decr depth
    | _ -> ());
    if
      !depth = 0 && !index + 1 < length && body.[!index] = '-'
      && body.[!index + 1] = '>'
    then begin
      parts := String.sub body !start (!index - !start) :: !parts;
      index := !index + 2;
      start := !index
    end
    else incr index
  done;
  parts := String.sub body !start (length - !start) :: !parts;
  List.rev !parts |> List.map String.trim

let occurrences text ~word =
  let n = String.length word and h = String.length text in
  let rec go i count =
    if i + n > h then count
    else if
      String.sub text i n = word
      && (i = 0 || not (is_identifier_char text.[i - 1]))
      && (i + n = h || not (is_identifier_char text.[i + n]))
    then go (i + n) (count + 1)
    else go (i + 1) count
  in
  if n = 0 then 0 else go 0 0

(* One reader, so that "does it appear" and "how many times" cannot drift into
   two different ideas of what an occurrence is. *)
let mentions text ~word = occurrences text ~word > 0

(* The constructors of a variant body, split on the bars that no parenthesis,
   bracket or brace encloses, each part kept whole. A payload is part of what a
   caller learns, so [Denied of string] is one constructor and not the name
   [Denied]; a body declaring no variant — a record, an alias, an abstract
   declaration — has no part beginning with a capitalised identifier and yields
   nothing. *)
let variant_constructors body =
  let body = String.trim body in
  if String.length body = 0 || body.[0] <> '=' then []
  else begin
    let body = String.sub body 1 (String.length body - 1) in
    let length = String.length body in
    let parts = ref [] and start = ref 0 and depth = ref 0 in
    for index = 0 to length - 1 do
      (match body.[index] with
      | '(' | '[' | '{' -> incr depth
      | ')' | ']' | '}' -> decr depth
      | _ -> ());
      if !depth = 0 && body.[index] = '|' then begin
        parts := String.sub body !start (index - !start) :: !parts;
        start := index + 1
      end
    done;
    parts := String.sub body !start (length - !start) :: !parts;
    List.rev !parts
    |> List.filter_map (fun part ->
           let part = String.trim part in
           if part = "" then None
           else
             match part.[0] with
             | 'A' .. 'Z' -> Some (String.concat " " (String.split_on_char '\n' part |> List.map String.trim |> List.filter (fun w -> w <> "")))
             | _ -> None)
  end

let constructors text ~type_ =
  declarations text
  |> List.filter (fun declaration ->
         declaration.keyword = "type" && declaration.name = type_)
  |> List.concat_map (fun declaration -> variant_constructors declaration.body)

let values_returning text ~word =
  declarations text
  |> List.filter (fun declaration ->
         declaration.keyword = "val"
         &&
         match List.rev (top_level_arrow_parts declaration.body) with
         | result :: _ -> mentions result ~word
         | [] -> false)
  |> List.map (fun declaration -> declaration.name)

let types_mentioning text ~word =
  declarations text
  |> List.filter (fun declaration ->
         declaration.keyword = "type" && declaration.name <> word
         && mentions declaration.body ~word)
  |> List.map (fun declaration -> declaration.name)

let abstract_types text =
  declarations text
  |> List.filter (fun declaration ->
         declaration.keyword = "type" && String.trim declaration.body = "")
  |> List.map (fun declaration -> declaration.name)

let word_at text index word =
  let n = String.length word in
  index + n <= String.length text
  && String.sub text index n = word
  && (index = 0 || not (is_identifier_char text.[index - 1]))
  && (index + n = String.length text || not (is_identifier_char text.[index + n]))

let module_type_body text ~name =
  let text = strip_comments text in
  let marker = "module type " ^ name in
  let length = String.length text in
  let rec find_marker i =
    if i + String.length marker > length then None
    else if word_at text i marker then Some (i + String.length marker)
    else find_marker (i + 1)
  in
  let rec find_sig i =
    if i >= length then None
    else if word_at text i "sig" then Some (i + 3)
    else find_sig (i + 1)
  in
  let rec find_end i depth =
    if i >= length then None
    else if word_at text i "end" then
      if depth = 0 then Some i else find_end (i + 3) (depth - 1)
    else if word_at text i "sig" then find_end (i + 3) (depth + 1)
    else find_end (i + 1) depth
  in
  match find_marker 0 with
  | None -> None
  | Some after_name -> (
    match find_sig after_name with
    | None -> None
    | Some body_start -> (
      match find_end body_start 0 with
      | None -> None
      | Some body_end -> Some (String.sub text body_start (body_end - body_start))))

(* The fields of a record body, read between the outermost braces. A field is
   what stands before its colon, with [mutable] dropped; anything that is not
   a record — an alias, a variant, an abstract declaration — yields nothing. *)
let record_fields body =
  match (String.index_opt body '{', String.rindex_opt body '}') with
  | Some opening, Some closing when closing > opening ->
    String.sub body (opening + 1) (closing - opening - 1)
    |> String.split_on_char ';'
    |> List.filter_map (fun field ->
           match String.index_opt field ':' with
           | None -> None
           | Some colon -> (
             let before = String.trim (String.sub field 0 colon) in
             match String.rindex_opt before ' ' with
             | Some space ->
               Some (String.trim (String.sub before (space + 1)
                                    (String.length before - space - 1)))
             | None -> if before = "" then None else Some before))
  | _ -> []
