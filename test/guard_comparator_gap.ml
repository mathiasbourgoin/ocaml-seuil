(* Counterexample to treating Ordering.validated as a Guard capability.
   A consumer may validate one comparator and supply another to Guard. *)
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
    (match Guard.decide ~now:1. request with Ok _ -> true | Error _ -> false)

let () = Alcotest.run "Seuil Guard comparator gap counterexample" [
  "ordering witness", [
    Alcotest.test_case "validated order is not bound to Guard" `Quick
      validated_order_does_not_bind_guard;
  ]
]
