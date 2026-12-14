let is_digit c = c >= '0' && c <= '9'

let components version =
  String.split_on_char '.' version
  |> List.map (fun part ->
         let value = ref 0 and index = ref 0 in
         while !index < String.length part && is_digit part.[!index] do
           value := (!value * 10) + (Char.code part.[!index] - Char.code '0');
           incr index
         done;
         !value)

let looks_like_a_version version = version <> "" && is_digit version.[0]

let rec compare_components left right =
  match (left, right) with
  | [], [] -> 0
  | [], right -> compare_components [ 0 ] right
  | left, [] -> compare_components left [ 0 ]
  | l :: left, r :: right ->
    if l <> r then Stdlib.compare l r else compare_components left right

let compare left right = compare_components (components left) (components right)
let at_least ~minimum version = compare version minimum >= 0

let on_series ~series version =
  let rec is_prefix series version =
    match (series, version) with
    | [], _ -> true
    | _, [] -> false
    | s :: series, v :: version -> s = v && is_prefix series version
  in
  looks_like_a_version version
  && is_prefix (components series) (components version)
