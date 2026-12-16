(* Instantiate generic role resolution with natural-number ranks.
   This remains a theorem about the Rocq model, not OCaml refinement. *)
From SeuilRoles Require Import GenericRoleOrder NatRankOrder.

Section RankedRoles.
  Variable rank : nat -> nat.

  Definition ranked_effective
      (held resource : option nat) (is_admin : bool) (admin_role : nat) :=
    GenericRoleOrder.effective nat
      (NatRankOrder.compare_positive rank)
      held resource is_admin admin_role.

  Theorem ranked_effective_preserves_container :
    forall held resource is_admin admin_role,
      GenericRoleOrder.dominates nat (NatRankOrder.at_least rank)
        (ranked_effective held resource is_admin admin_role) held.
  Proof.
    intros held resource is_admin admin_role.
    unfold ranked_effective.
    eapply GenericRoleOrder.effective_preserves_container.
    - apply NatRankOrder.at_least_refl.
    - apply NatRankOrder.at_least_trans.
    - apply NatRankOrder.positive_comparison_sound.
    - apply NatRankOrder.nonpositive_comparison_sound.
  Qed.

  Theorem ranked_effective_preserves_resource :
    forall held resource is_admin admin_role,
      GenericRoleOrder.dominates nat (NatRankOrder.at_least rank)
        (ranked_effective held resource is_admin admin_role) resource.
  Proof.
    intros held resource is_admin admin_role.
    unfold ranked_effective.
    eapply GenericRoleOrder.effective_preserves_resource.
    - apply NatRankOrder.at_least_refl.
    - apply NatRankOrder.nonpositive_comparison_sound.
  Qed.
End RankedRoles.
