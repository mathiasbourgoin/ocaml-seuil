(* Contract for the consumer-supplied role comparator in Guard. This proves
   the resolution algorithm under its ordering laws; it does not prove that
   any particular consumer supplies a comparator satisfying those laws. *)
Section Roles.
  Variable role : Type.
  Variable at_least : role -> role -> Prop.
  (* This Boolean is the model of [R.compare_role first second > 0] in the
     OCaml Guard. Its relation to a concrete callback is still an obligation. *)
  Variable compare_positive : role -> role -> bool.

  Hypothesis at_least_refl : forall r, at_least r r.
  Hypothesis at_least_trans : forall a b c,
      at_least a b -> at_least b c -> at_least a c.
  Hypothesis positive_comparison_sound : forall a b,
      compare_positive a b = true -> at_least a b.
  Hypothesis nonpositive_comparison_sound : forall a b,
      compare_positive a b = false -> at_least b a.

  Definition choose (first second : role) : role :=
    if compare_positive first second then first else second.

  Lemma choose_preserves_first : forall first second,
      at_least (choose first second) first.
  Proof.
    intros first second. unfold choose.
    destruct (compare_positive first second) eqn:H.
    - apply at_least_refl.
    - apply nonpositive_comparison_sound. exact H.
  Qed.

  Lemma choose_preserves_second : forall first second,
      at_least (choose first second) second.
  Proof.
    intros first second. unfold choose.
    destruct (compare_positive first second) eqn:H.
    - apply positive_comparison_sound. exact H.
    - apply at_least_refl.
  Qed.

  Definition dominates (effective held : option role) : Prop :=
    match held, effective with
    | None, _ => True
    | Some h, Some e => at_least e h
    | Some _, None => False
    end.

  Lemma dominates_trans : forall a b c,
      dominates a b -> dominates b c -> dominates a c.
  Proof.
    intros [a|] [b|] [c|]; simpl; intros Hab Hbc;
      try contradiction; try exact I.
    eapply at_least_trans; eassumption.
  Qed.

  Definition raise_by_resource (container resource : option role) : option role :=
    match container, resource with
    | None, None => None
    | None, Some _ => resource
    | Some _, None => container
    | Some c, Some r => Some (choose r c)
    end.

  Lemma resource_raise_preserves_container : forall container resource,
      dominates (raise_by_resource container resource) container.
  Proof.
    intros [c|] [r|]; simpl; try exact I; try apply at_least_refl.
    apply choose_preserves_second.
  Qed.

  Lemma resource_raise_preserves_resource : forall container resource,
      dominates (raise_by_resource container resource) resource.
  Proof.
    intros [c|] [r|]; simpl; try exact I; try apply at_least_refl.
    apply choose_preserves_first.
  Qed.

  Lemma resource_raise_has_source : forall container resource,
      raise_by_resource container resource = container \/
      raise_by_resource container resource = resource.
  Proof.
    intros [c|] [r|]; simpl; try (left; reflexivity);
      try (right; reflexivity).
    unfold choose. destruct (compare_positive r c);
      [right | left]; reflexivity.
  Qed.

  Definition admin_raise (held : option role) (is_admin : bool)
      (admin_role : role) : option role :=
    if is_admin then
      match held with
      | None => Some admin_role
      | Some h => Some (choose h admin_role)
      end
    else held.

  Lemma admin_raise_preserves_held : forall held is_admin admin_role,
      dominates (admin_raise held is_admin admin_role) held.
  Proof.
    intros [h|] [|] admin_role; simpl; try exact I;
      try apply at_least_refl.
    apply choose_preserves_first.
  Qed.

  Lemma admin_raise_has_source : forall held is_admin admin_role,
      admin_raise held is_admin admin_role = held \/
      (is_admin = true /\
       admin_raise held is_admin admin_role = Some admin_role).
  Proof.
    intros [h|] [|] admin_role; simpl; try (left; reflexivity);
      try (right; split; reflexivity).
    unfold choose. destruct (compare_positive h admin_role);
      [left | right]; simpl; auto.
  Qed.

  Definition effective (held resource : option role) (is_admin : bool)
      (admin_role : role) : option role :=
    raise_by_resource (admin_raise held is_admin admin_role) resource.

  Theorem effective_preserves_container : forall held resource is_admin admin_role,
      dominates (effective held resource is_admin admin_role) held.
  Proof.
    intros. unfold effective.
    eapply dominates_trans.
    - apply resource_raise_preserves_container.
    - apply admin_raise_preserves_held.
  Qed.

  Theorem effective_preserves_resource : forall held resource is_admin admin_role,
      dominates (effective held resource is_admin admin_role) resource.
  Proof.
    intros. unfold effective. apply resource_raise_preserves_resource.
  Qed.

  Theorem effective_preserves_administrator : forall held resource admin_role,
      dominates (effective held resource true admin_role) (Some admin_role).
  Proof.
    intros. unfold effective.
    eapply dominates_trans.
    - apply resource_raise_preserves_container.
    - unfold admin_raise. destruct held as [h|]; simpl.
      + apply choose_preserves_second.
      + apply at_least_refl.
  Qed.

  Theorem effective_has_source : forall held resource is_admin admin_role,
      effective held resource is_admin admin_role = held \/
      effective held resource is_admin admin_role = resource \/
      (is_admin = true /\
       effective held resource is_admin admin_role = Some admin_role).
  Proof.
    intros. unfold effective.
    destruct (resource_raise_has_source
      (admin_raise held is_admin admin_role) resource) as [Hcontainer|Hresource].
    - destruct (admin_raise_has_source held is_admin admin_role)
        as [Hheld|[Hadmin Hrole]].
      + left. congruence.
      + right; right. split; [exact Hadmin | congruence].
    - right; left. exact Hresource.
  Qed.
End Roles.
