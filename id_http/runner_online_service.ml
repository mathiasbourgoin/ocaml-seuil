let canonical_length value = match int_of_string_opt value with
  | Some n when n>=1 && n<=4096 && string_of_int n=value -> Some n
  | _ -> None
let headers reader =
  let buffer=Buffer.create 256 in
  let rec read previous =
    if Buffer.length buffer>=4096 then Error () else
    let c=Eio.Buf_read.any_char reader in
    if (c='\n' && previous<>'\r') || (previous='\r' && c<>'\n') then Error () else (
      Buffer.add_char buffer c;
      let n=Buffer.length buffer in
      if n>=4 && Buffer.sub buffer (n-4) 4="\r\n\r\n" then
        let lines=String.split_on_char '\n' (Buffer.contents buffer) in
        if List.length lines>9 then Error () else
        Ok (List.filter_map (fun line ->
          if line="" || line="\r" then None else
          if String.ends_with ~suffix:"\r" line then
            Some (String.sub line 0 (String.length line-1)) else Some line) lines)
      else read c) in
  read '\000'
let parse reader first_line request =
  try match headers reader with
  | Error () -> Error ()
  | Ok (first::fields) when first=first_line ->
    let parsed=List.map (fun line -> match String.index_opt line ':' with
      | Some index -> String.lowercase_ascii (String.sub line 0 index),
        String.trim (String.sub line (index+1) (String.length line-index-1))
      | None -> "","") fields in
    let expected=if request then ["host";"content-length";"content-type"]
      else ["content-length";"content-type"] in
    if List.sort String.compare (List.map fst parsed)<>List.sort String.compare expected
      || List.assoc_opt "content-type" parsed<>Some "application/json"
      || (request && List.assoc_opt "host" parsed<>Some "seuil-runner-id")
    then Error () else
    (match Option.bind (List.assoc_opt "content-length" parsed) canonical_length with
    | None -> Error () | Some size ->
      let body=Eio.Buf_read.take size reader in
      if Eio.Buf_read.buffered_bytes reader>0
        || (not request && not(Eio.Buf_read.at_end_of_input reader)) then Error () else Ok body)
  | _ -> Error ()
  with End_of_file | Eio.Buf_read.Buffer_limit_exceeded -> Error ()
let read_request reader = parse reader "POST /runner/observe HTTP/1.1" true
let read_response reader = parse reader "HTTP/1.1 200 OK" false
let write_request flow body = Eio.Flow.copy_string
  ("POST /runner/observe HTTP/1.1\r\nHost: seuil-runner-id\r\nContent-Type: application/json\r\nContent-Length: "^
    string_of_int (String.length body)^"\r\n\r\n"^body) flow
let write_response flow body = Eio.Flow.copy_string
  ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "^
    string_of_int (String.length body)^"\r\n\r\n"^body) flow
