type mechanism = Killed_mutant | Compile_fail_fixture | Trace_replay

let mechanisms = [ Killed_mutant; Compile_fail_fixture; Trace_replay ]

let mechanism_to_string = function
  | Killed_mutant -> "killed-mutant"
  | Compile_fail_fixture -> "compile-fail-fixture"
  | Trace_replay -> "trace-replay"

let mechanism_of_string = function
  | "killed-mutant" -> Ok Killed_mutant
  | "compile-fail-fixture" -> Ok Compile_fail_fixture
  | "trace-replay" -> Ok Trace_replay
  | other ->
    Error
      (Printf.sprintf
         "%S is not one of the closed set {killed-mutant, compile-fail-fixture, \
          trace-replay}"
         other)

type referent = Mutant of { id : string; location : string } | Fixture of string | Trace of string

type entry = { invariant : string; mechanism : mechanism; referent : referent; raw : string }

let expected_invariants = List.map Guarantee.name Guarantee.all

(* --- a minimal s-expression reader, just enough for this file's own grammar:
   parenthesised lists, bare atoms, and double-quoted atoms for a location
   that may contain spaces or punctuation. Comments run from [;] to the end
   of a line, the same convention every other s-expression file (dune's own)
   in this repository already uses. *)

type sexp = Atom of string | Slist of sexp list

let is_space c = c = ' ' || c = '\t' || c = '\n' || c = '\r'

let rec skip_ws text i =
  let n = String.length text in
  if i >= n then i
  else if is_space text.[i] then skip_ws text (i + 1)
  else if text.[i] = ';' then
    let rec skip_line i = if i >= n || text.[i] = '\n' then i else skip_line (i + 1) in
    skip_ws text (skip_line i)
  else i

let rec parse_one text i =
  let i = skip_ws text i in
  let n = String.length text in
  if i >= n then Error "unexpected end of input"
  else if text.[i] = '(' then parse_list text (i + 1) []
  else if text.[i] = '"' then parse_string text (i + 1) (Buffer.create 16)
  else if text.[i] = ')' then Error "unexpected ')'"
  else parse_atom text i

and parse_list text i acc =
  let i = skip_ws text i in
  if i >= String.length text then Error "unterminated list"
  else if text.[i] = ')' then Ok (Slist (List.rev acc), i + 1)
  else
    match parse_one text i with
    | Error e -> Error e
    | Ok (sexp, i') -> parse_list text i' (sexp :: acc)

and parse_string text i buf =
  let n = String.length text in
  if i >= n then Error "unterminated string"
  else if text.[i] = '"' then Ok (Atom (Buffer.contents buf), i + 1)
  else if text.[i] = '\\' && i + 1 < n then (
    Buffer.add_char buf text.[i + 1];
    parse_string text (i + 2) buf)
  else (
    Buffer.add_char buf text.[i];
    parse_string text (i + 1) buf)

and parse_atom text i =
  let n = String.length text in
  let rec go j =
    if j >= n || is_space text.[j] || text.[j] = '(' || text.[j] = ')' || text.[j] = ';' then j
    else go (j + 1)
  in
  let j = go i in
  if j = i then Error (Printf.sprintf "unexpected character %C" text.[i])
  else Ok (Atom (String.sub text i (j - i)), j)

let rec parse_forms text i acc =
  let i = skip_ws text i in
  if i >= String.length text then Ok (List.rev acc)
  else
    match parse_one text i with
    | Error e -> Error (Printf.sprintf "%s (at byte offset %d)" e i)
    | Ok (sexp, i') ->
      let raw = String.trim (String.sub text i (i' - i)) in
      parse_forms text i' ((sexp, raw) :: acc)

let parse_forms text = parse_forms text 0 []

(* --- decoding one top-level form into an entry -------------------------- *)

let decode_referent ~mechanism ~raw sexp =
  match (mechanism, sexp) with
  | Killed_mutant, Slist [ Atom "mutant"; Atom id; Atom "location"; Atom location ] ->
    Ok (Mutant { id; location })
  | Compile_fail_fixture, Slist [ Atom "fixture"; Atom name ] -> Ok (Fixture name)
  | Trace_replay, Slist [ Atom "trace"; Atom name ] -> Ok (Trace name)
  | Killed_mutant, _ ->
    Error
      (Printf.sprintf
         "entry %S: a killed-mutant referent must be (mutant <id> location <text>)" raw)
  | Compile_fail_fixture, _ ->
    Error (Printf.sprintf "entry %S: a compile-fail-fixture referent must be (fixture <name>)" raw)
  | Trace_replay, _ -> Error (Printf.sprintf "entry %S: a trace-replay referent must be (trace <name>)" raw)

let decode_entry (sexp, raw) =
  match sexp with
  | Slist
      [
        Atom "invariant"; Atom invariant; Atom "mechanism"; Atom mechanism_text;
        Atom "referent"; referent_sexp;
      ] -> (
    match mechanism_of_string mechanism_text with
    | Error e -> Error (Printf.sprintf "entry %S: %s" invariant e)
    | Ok mechanism -> (
      match decode_referent ~mechanism ~raw referent_sexp with
      | Error e -> Error e
      | Ok referent -> Ok { invariant; mechanism; referent; raw }))
  | _ ->
    Error
      (Printf.sprintf
         "malformed entry, expected (invariant <name> mechanism <mechanism> referent \
          <referent>): %s"
         raw)

let entries_of_text text =
  match parse_forms text with
  | Error e -> Error [ e ]
  | Ok forms -> (
    let results = List.map decode_entry forms in
    let errors = List.filter_map (function Error e -> Some e | Ok _ -> None) results in
    match errors with
    | [] -> Ok (List.filter_map (function Ok e -> Some e | Error _ -> None) results)
    | errors -> Error errors)

(* --- structural checks (points 1 and 4) ---------------------------------- *)

let count_violations entries =
  let names = List.map (fun e -> e.invariant) entries in
  let uniq_names = List.sort_uniq String.compare names in
  let duplicates =
    List.filter (fun n -> List.length (List.filter (String.equal n) names) > 1) uniq_names
  in
  let missing = List.filter (fun n -> not (List.mem n names)) expected_invariants in
  let unexpected = List.filter (fun n -> not (List.mem n expected_invariants)) uniq_names in
  (if List.length entries = List.length expected_invariants then []
   else
     [
       Printf.sprintf "expected exactly %d entries, found %d" (List.length expected_invariants)
         (List.length entries);
     ])
  @ List.map (Printf.sprintf "duplicate invariant entry: %s") duplicates
  @ List.map (Printf.sprintf "missing invariant: %s") missing
  @ List.map (Printf.sprintf "unexpected invariant, not one of the fixed eight: %s") unexpected

let contains_ci ~needle haystack =
  let needle = String.lowercase_ascii needle in
  let haystack = String.lowercase_ascii haystack in
  let nl = String.length needle and hl = String.length haystack in
  let rec go i = i + nl <= hl && (String.sub haystack i nl = needle || go (i + 1)) in
  nl > 0 && go 0

let banned_word_violations entries =
  List.filter_map
    (fun e ->
      if contains_ci ~needle:"documented" e.raw || contains_ci ~needle:"documenté" e.raw then
        Some
          (Printf.sprintf
             "%s: the entry contains the banned word \"documented\"/\"documenté\"" e.invariant)
      else None)
    entries

(* --- the generated, human-readable rendering ----------------------------- *)

let referent_to_string = function
  | Mutant { id; location } -> Printf.sprintf "mutant `%s` at %s" id location
  | Fixture name -> Printf.sprintf "compile-fail fixture `%s`" name
  | Trace name -> Printf.sprintf "trace `%s`" name

let render_markdown entries =
  let row invariant =
    match List.find_opt (fun e -> e.invariant = invariant) entries with
    | None -> Printf.sprintf "| %s | (unmapped) | (unmapped) |" invariant
    | Some e ->
      Printf.sprintf "| %s | %s | %s |" invariant (mechanism_to_string e.mechanism)
        (referent_to_string e.referent)
  in
  String.concat "\n"
    ([
       "<!-- Generated from security obligation entries. -->";
       "";
       "# Obligation matrix";
       "";
       "| Invariant | Mechanism | Referent |";
       "|---|---|---|";
     ]
    @ List.map row expected_invariants
    @ [ "" ])
