From SeuilRoles Require GenericRoleOrder NatRankOrder NatRankResolution.

Check (eq_refl : @GenericRoleOrder.choose =
  (fun (role : Type) (compare_positive : role -> role -> bool)
       (first second : role) =>
     if compare_positive first second then first else second)).

Check (eq_refl : @GenericRoleOrder.dominates =
  (fun (role : Type) (at_least : role -> role -> Prop)
       (effective held : option role) =>
     match held, effective with
     | None, _ => True
     | Some h, Some e => at_least e h
     | Some _, None => False
     end)).

Check (eq_refl : @GenericRoleOrder.raise_by_resource =
  (fun (role : Type) (compare_positive : role -> role -> bool)
       (container resource : option role) =>
     match container, resource with
     | None, None => None
     | None, Some _ => resource
     | Some _, None => container
     | Some c, Some r =>
         Some (if compare_positive r c then r else c)
     end)).

Check (eq_refl : @GenericRoleOrder.admin_raise =
  (fun (role : Type) (compare_positive : role -> role -> bool)
       (held : option role) (is_admin : bool) (admin_role : role) =>
     if is_admin then
       match held with
       | None => Some admin_role
       | Some h => Some (if compare_positive h admin_role then h else admin_role)
       end
     else held)).

Check (eq_refl : @GenericRoleOrder.effective =
  (fun (role : Type) (compare_positive : role -> role -> bool)
       (held resource : option role) (is_admin : bool) (admin_role : role) =>
     GenericRoleOrder.raise_by_resource role compare_positive
       (GenericRoleOrder.admin_raise role compare_positive
          held is_admin admin_role) resource)).

Check (eq_refl : @NatRankOrder.at_least =
  (fun (rank : nat -> nat) (first second : nat) =>
     rank second <= rank first)).

Check (eq_refl : @NatRankOrder.compare_positive =
  (fun (rank : nat -> nat) (first second : nat) =>
     Nat.leb (S (rank second)) (rank first))).

Check (eq_refl : @NatRankResolution.ranked_effective =
  (fun (rank : nat -> nat) (held resource : option nat)
       (is_admin : bool) (admin_role : nat) =>
     GenericRoleOrder.effective nat (NatRankOrder.compare_positive rank)
       held resource is_admin admin_role)).

Check (GenericRoleOrder.effective_preserves_container :
  forall (role : Type) (at_least : role -> role -> Prop)
         (compare_positive : role -> role -> bool),
    (forall r : role, at_least r r) ->
    (forall a b c : role, at_least a b -> at_least b c -> at_least a c) ->
    (forall a b : role, compare_positive a b = true -> at_least a b) ->
    (forall a b : role, compare_positive a b = false -> at_least b a) ->
    forall (held resource : option role) (is_admin : bool)
           (admin_role : role),
      GenericRoleOrder.dominates role at_least
        (GenericRoleOrder.effective role compare_positive
          held resource is_admin admin_role) held).

Check (GenericRoleOrder.effective_preserves_resource :
  forall (role : Type) (at_least : role -> role -> Prop)
         (compare_positive : role -> role -> bool),
    (forall r : role, at_least r r) ->
    (forall a b : role, compare_positive a b = false -> at_least b a) ->
    forall (held resource : option role) (is_admin : bool)
           (admin_role : role),
      GenericRoleOrder.dominates role at_least
        (GenericRoleOrder.effective role compare_positive
          held resource is_admin admin_role) resource).

Check (GenericRoleOrder.effective_preserves_administrator :
  forall (role : Type) (at_least : role -> role -> Prop)
         (compare_positive : role -> role -> bool),
    (forall r : role, at_least r r) ->
    (forall a b c : role, at_least a b -> at_least b c -> at_least a c) ->
    (forall a b : role, compare_positive a b = true -> at_least a b) ->
    forall (held resource : option role) (admin_role : role),
      GenericRoleOrder.dominates role at_least
        (GenericRoleOrder.effective role compare_positive
          held resource true admin_role) (Some admin_role)).

Check (GenericRoleOrder.effective_has_source :
  forall (role : Type) (compare_positive : role -> role -> bool)
         (held resource : option role) (is_admin : bool)
         (admin_role : role),
    GenericRoleOrder.effective role compare_positive
      held resource is_admin admin_role = held \/
    GenericRoleOrder.effective role compare_positive
      held resource is_admin admin_role = resource \/
    (is_admin = true /\
     GenericRoleOrder.effective role compare_positive
       held resource is_admin admin_role = Some admin_role)).

Check (NatRankResolution.ranked_effective_preserves_container :
  forall (rank : nat -> nat) (held resource : option nat)
         (is_admin : bool) (admin_role : nat),
    GenericRoleOrder.dominates nat (NatRankOrder.at_least rank)
      (NatRankResolution.ranked_effective
        rank held resource is_admin admin_role) held).

Check (NatRankResolution.ranked_effective_preserves_resource :
  forall (rank : nat -> nat) (held resource : option nat)
         (is_admin : bool) (admin_role : nat),
    GenericRoleOrder.dominates nat (NatRankOrder.at_least rank)
      (NatRankResolution.ranked_effective
        rank held resource is_admin admin_role) resource).
