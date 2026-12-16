(* Concrete natural-number rank instance of the generic comparator laws.
   This mathematical instance does not validate any OCaml callback. *)

Definition at_least (rank : nat -> nat) (first second : nat) : Prop :=
  rank second <= rank first.

Definition compare_positive (rank : nat -> nat) (first second : nat) : bool :=
  Nat.leb (S (rank second)) (rank first).

Lemma le_trans_local : forall first second third,
    first <= second -> second <= third -> first <= third.
Proof.
  intros first second third Hfirst Hsecond.
  induction Hsecond.
  - exact Hfirst.
  - apply le_S. exact IHHsecond.
Qed.

Lemma leb_true_le : forall first second,
    Nat.leb first second = true -> first <= second.
Proof.
  induction first as [|first IH]; intros [|second] H; simpl in H.
  - apply le_n.
  - apply le_0_n.
  - discriminate H.
  - apply le_n_S. apply IH. exact H.
Qed.

Lemma leb_false_gt : forall first second,
    Nat.leb first second = false -> second < first.
Proof.
  induction first as [|first IH]; intros [|second] H; simpl in H.
  - discriminate H.
  - discriminate H.
  - unfold lt. apply le_n_S. apply le_0_n.
  - unfold lt. apply le_n_S. apply IH. exact H.
Qed.

Lemma at_least_refl : forall rank role,
    at_least rank role role.
Proof.
  intros rank role. unfold at_least. apply le_n.
Qed.

Lemma at_least_trans : forall rank first second third,
    at_least rank first second ->
    at_least rank second third ->
    at_least rank first third.
Proof.
  intros rank first second third Hfirst Hsecond.
  unfold at_least in *. eapply le_trans_local; eassumption.
Qed.

Lemma positive_comparison_sound : forall rank first second,
    compare_positive rank first second = true ->
    at_least rank first second.
Proof.
  intros rank first second H.
  unfold compare_positive in H.
  apply leb_true_le in H.
  unfold at_least.
  eapply le_trans_local.
  - apply le_S. apply le_n.
  - exact H.
Qed.

Lemma nonpositive_comparison_sound : forall rank first second,
    compare_positive rank first second = false ->
    at_least rank second first.
Proof.
  intros rank first second H.
  unfold compare_positive in H.
  apply leb_false_gt in H.
  unfold at_least, lt in *. apply le_S_n in H. exact H.
Qed.
