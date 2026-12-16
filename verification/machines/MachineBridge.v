(* Abstract fail-closed boundary model using rocq-machines. These theorems
   concern this transition system, not the OCaml Guard implementation. *)
From RocqMachines Require Import Machine.

Record boundary := {
  classified : bool;
  excluded : bool;
  granted : bool
}.

Inductive label := Classify | Unclassify | Exclude | ClearExclusion | Decide.

Definition initial : boundary :=
  {| classified := false; excluded := false; granted := false |}.

Definition transition (s : boundary) (a : label) : option boundary :=
  match a with
  | Classify => Some {| classified := true; excluded := excluded s;
                       granted := false |}
  | Unclassify => Some {| classified := false; excluded := excluded s;
                         granted := false |}
  | Exclude => Some {| classified := classified s; excluded := true;
                      granted := false |}
  | ClearExclusion => Some {| classified := classified s; excluded := false;
                             granted := false |}
  | Decide => Some {| classified := classified s; excluded := excluded s;
                     granted := classified s && negb (excluded s) |}
  end.

Definition boundary_machine : Machine :=
  {| State := boundary;
     Label := label;
     init := fun s => s = initial;
     step := transition |}.

Definition safe (s : boundary) : Prop :=
  granted s = true -> classified s = true /\ excluded s = false.

Theorem safe_inductive : inductive_invariant boundary_machine safe.
Proof.
  split.
  - intros s Hinit. cbn in Hinit. subst s.
    unfold safe, initial. simpl. discriminate.
  - intros [c e g] a s' _ Hstep.
    destruct a; simpl in Hstep; inversion Hstep; subst; simpl;
      intros Hgrant; try discriminate.
    destruct c, e; simpl in Hgrant; try discriminate;
      split; reflexivity.
Qed.

Theorem every_reachable_decision_is_safe :
  forall s, reachable boundary_machine s -> safe s.
Proof.
  apply invariant_reachable.
  exact safe_inductive.
Qed.

Example grant_witness :
  exists classified_state granted_state,
    transition initial Classify = Some classified_state /\
    transition classified_state Decide = Some granted_state /\
    granted granted_state = true.
Proof.
  eexists; eexists; repeat split; reflexivity.
Qed.
