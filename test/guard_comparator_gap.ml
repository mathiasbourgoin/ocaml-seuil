(* Trust-boundary witness: validating one comparator does not constrain the
   comparator a consumer supplies to a separate Guard instantiation. *)
module Role = struct
  type t = int
  let compare = Int.compare
  let all = [ 0; 1; 2 ]
  let peers _ _ = false
end

module Ordering = Seuil.Ordering (Role)

module Subject = struct
  type t = string
  type id = string
  let id subject = subject
  let is_global_administrator _ = false
end

module Resource = struct
  type t = unit
  type id = string
  type container_id = string
  type role = int
  let id () = "document"
  let container () = "container"
  let compare_role a b = Int.compare b a
  let administrative_role = 2
  let required_role () = Some 2
end

module Guard = Seuil.Guard (Subject) (Resource) ()
module Ascending_resource = struct
  include Resource
  let compare_role = Int.compare
end
module Ascending_guard = Seuil.Guard (Subject) (Ascending_resource) ()

let validated_order_does_not_bind_guard () =
  Alcotest.(check bool) "the declared ascending order validates" true
    (match Ordering.validated with Ok _ -> true | Error _ -> false);
  let request = Guard.{ subject = "alice"; resource = ();
    roles = (fun _ _ -> Some 0);
    resource_role = (fun _ _ -> None);
    eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 10. }));
    excluded = (fun _ _ -> Ok false);
  } in
  Alcotest.(check bool) "reversed Guard comparator grants role 0 for role 2" true
    (match Guard.decide ~now:1. request with Ok _ -> true | Error _ -> false);
  let ascending_request = Ascending_guard.{ subject = "alice"; resource = ();
    roles = (fun _ _ -> Some 0);
    resource_role = (fun _ _ -> None);
    eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 10. }));
    excluded = (fun _ _ -> Ok false);
  } in
  Alcotest.(check bool) "ascending Guard comparator denies the same facts" true
    (match Ascending_guard.decide ~now:1. ascending_request with
     | Error Seuil.Denied -> true | Ok _ -> false)

let () = Alcotest.run "Seuil Guard consumer comparator trust boundary" [
  "ordering witness", [
    Alcotest.test_case "a separate Guard can use another order" `Quick
      validated_order_does_not_bind_guard;
  ]
]
