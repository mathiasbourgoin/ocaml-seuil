module Subject = struct
  type t = string
  type id = string
  let id x = x
  let is_global_administrator _ = false
end

module Resource = struct
  type t = { id : string; required : int option }
  type id = string
  type container_id = string
  type role = int
  let id r = r.id
  let container _ = "container"
  let compare_role = Int.compare
  let administrative_role = 10
  let required_role r = r.required
end

module G = Seuil.Guard (Subject) (Resource) ()

let request ?(eligible = Ok (Some Seuil.{ from = 0.; until = 100. }))
    ?(excluded = Ok false) resource =
  G.{ subject = "subject"; resource;
      roles = (fun _ _ -> Some 10);
      resource_role = (fun _ _ -> None);
      eligible = (fun _ _ -> eligible);
      excluded = (fun _ _ -> excluded) }

let check condition description =
  if not condition then failwith description

let () =
  let digest = Seuil.hash_token "secret" in
  check (Seuil.token_matches digest (Seuil.hash_token "secret"))
    "matching token digests must match";
  check (not (Seuil.token_matches digest (Seuil.hash_token "different")))
    "different token digests must not match";
  let classified = Resource.{ id = "resource"; required = Some 1 } in
  let unclassified = Resource.{ id = "resource"; required = None } in
  check (Result.is_ok (G.decide ~now:50. (request classified)))
    "valid classified request must authorize";
  check (Result.is_error (G.decide ~now:50. (request unclassified)))
    "unclassified resource must deny";
  check (Result.is_error
           (G.decide ~now:50. (request ~eligible:(Error Seuil.Storage_unavailable) classified)))
    "eligibility store failure must deny";
  check (Result.is_error (G.decide ~now:101. (request classified)))
    "expired eligibility must deny";
  check (Result.is_error (G.decide ~now:50. (request ~excluded:(Ok true) classified)))
    "active exclusion must deny"
