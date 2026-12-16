(* Abstract writer lock with arbitrary clock ticks and external write
   attempts after A samples the clock. The lock rule is a premise of this
   machine; no theorem here proves SQLite itself implements that rule. *)

Inductive event := Tick | WriterAttempt.

Record state := {
  clock : nat;
  deadline : nat;
  sampled_at : nat;
  writer_lock : bool;
  writer_allowed : bool
}.

Definition initial (sample expiry : nat) (immediate : bool) : state :=
  {| clock := sample;
     deadline := expiry;
     sampled_at := sample;
     writer_lock := immediate;
     writer_allowed := false |}.

Definition step (s : state) (e : event) : state :=
  match e with
  | Tick =>
      {| clock := S (clock s);
         deadline := deadline s;
         sampled_at := sampled_at s;
         writer_lock := writer_lock s;
         writer_allowed := writer_allowed s |}
  | WriterAttempt =>
      {| clock := clock s;
         deadline := if writer_lock s then deadline s else 3;
         sampled_at := sampled_at s;
         writer_lock := writer_lock s;
         writer_allowed := negb (writer_lock s) |}
  end.

Fixpoint run (events : list event) (s : state) : state :=
  match events with
  | nil => s
  | cons e tail => run tail (step s e)
  end.

Definition accepts (s : state) : Prop :=
  sampled_at s < deadline s.

Lemma locked_step_preserves : forall s e,
    writer_lock s = true ->
    writer_allowed s = false ->
    writer_lock (step s e) = true /\
    deadline (step s e) = deadline s /\
    sampled_at (step s e) = sampled_at s /\
    writer_allowed (step s e) = false.
Proof.
  intros s e Hlock Hrefused; destruct e; unfold step; simpl;
    rewrite ?Hlock; simpl; repeat split; try assumption; try reflexivity.
Qed.

Theorem arbitrary_locked_history : forall events s,
    writer_lock s = true ->
    writer_allowed s = false ->
    writer_lock (run events s) = true /\
    deadline (run events s) = deadline s /\
    sampled_at (run events s) = sampled_at s /\
    writer_allowed (run events s) = false.
Proof.
  induction events as [|e tail IH]; intros s Hlock Hrefused; simpl.
  - repeat split; try assumption; reflexivity.
  - destruct (locked_step_preserves s e Hlock Hrefused)
      as [Hlock1 [Hdeadline1 [Hsample1 Hrefused1]]].
    specialize (IH (step s e) Hlock1 Hrefused1).
    destruct IH as [Hlockn [Hdeadlinen [Hsamplen Hrefusedn]]].
    repeat split; try assumption.
    + rewrite Hdeadlinen, Hdeadline1. reflexivity.
    + rewrite Hsamplen, Hsample1. reflexivity.
Qed.

Theorem immediate_acceptance_requires_live_sample :
  forall events sample expiry,
    accepts (run events (initial sample expiry true)) ->
    sample < expiry.
Proof.
  intros events sample expiry Haccept.
  pose proof (arbitrary_locked_history events
      (initial sample expiry true) eq_refl eq_refl) as H.
  destruct H as [_ [Hdeadline [Hsample _]]].
  unfold accepts in Haccept.
  rewrite Hdeadline, Hsample in Haccept.
  simpl in Haccept.
  exact Haccept.
Qed.

Theorem immediate_external_writer_refused :
  forall events sample expiry,
    writer_allowed (run events (initial sample expiry true)) = false.
Proof.
  intros events sample expiry.
  pose proof (arbitrary_locked_history events
      (initial sample expiry true) eq_refl eq_refl) as H.
  destruct H as [_ [_ [_ Hrefused]]]. exact Hrefused.
Qed.

Example deferred_expired_sample_can_be_accepted :
  accepts (run (cons WriterAttempt nil) (initial 0 0 false)).
Proof. unfold accepts; simpl; repeat constructor. Qed.

Example sample_time_can_precede_expiry_at_return :
  accepts (run (cons Tick (cons Tick nil)) (initial 0 1 true)) /\
  deadline (run (cons Tick (cons Tick nil)) (initial 0 1 true)) <
  clock (run (cons Tick (cons Tick nil)) (initial 0 1 true)).
Proof. split; unfold accepts; simpl; repeat constructor. Qed.
