(* Abstract two-connection writer-lock machine. SQLite's single-writer rule
   is an assumption encoded by [worker_attempt]: an external writer cannot
   alter the row while A holds the lock. This file does not prove that every
   SQLite history implements the transition rule. *)

Record state := {
  writer_lock : bool;
  sampled_live : bool;
  row_live : bool;
  worker_allowed : bool;
  retry_allowed : bool;
  accepted : bool
}.

Definition initial (immediate live : bool) : state :=
  {| writer_lock := immediate;
     sampled_live := live;
     row_live := live;
     worker_allowed := false;
     retry_allowed := false;
     accepted := false |}.

Definition worker_attempt (s : state) : state :=
  {| writer_lock := writer_lock s;
     sampled_live := sampled_live s;
     row_live := if writer_lock s then row_live s else true;
     worker_allowed := negb (writer_lock s);
     retry_allowed := retry_allowed s;
     accepted := accepted s |}.

Fixpoint attempts (n : nat) (s : state) : state :=
  match n with
  | O => s
  | S k => attempts k (worker_attempt s)
  end.

Definition finish (s : state) : state :=
  {| writer_lock := false;
     sampled_live := sampled_live s;
     row_live := row_live s;
     worker_allowed := worker_allowed s;
     retry_allowed := retry_allowed s;
     accepted := row_live s |}.

Definition retry (s : state) : state :=
  {| writer_lock := writer_lock s;
     sampled_live := sampled_live s;
     row_live := row_live s;
     worker_allowed := worker_allowed s;
     retry_allowed := negb (writer_lock s);
     accepted := accepted s |}.

Lemma locked_attempt_preserves : forall s,
    writer_lock s = true ->
    writer_lock (worker_attempt s) = true /\
    row_live (worker_attempt s) = row_live s /\
    sampled_live (worker_attempt s) = sampled_live s /\
    worker_allowed (worker_attempt s) = false.
Proof.
  intros s Hlock; unfold worker_attempt; simpl.
  rewrite Hlock; simpl; repeat split; reflexivity.
Qed.

Lemma arbitrary_locked_attempts : forall n s,
    writer_lock s = true ->
    worker_allowed s = false ->
    writer_lock (attempts n s) = true /\
    row_live (attempts n s) = row_live s /\
    sampled_live (attempts n s) = sampled_live s /\
    worker_allowed (attempts n s) = false.
Proof.
  induction n as [|n IH]; intros s Hlock Hrefused; simpl.
  - repeat split; try assumption; reflexivity.
  - destruct (locked_attempt_preserves s Hlock)
      as [Hlock1 [Hrow1 [Hsample1 Hrefused1]]].
    specialize (IH (worker_attempt s) Hlock1 Hrefused1).
    destruct IH as [Hlockn [Hrown [Hsamplen Hrefusedn]]].
    repeat split; try assumption.
    rewrite Hrown, Hrow1. reflexivity.
Qed.

Theorem immediate_attempts_preserve_sample : forall n live,
    row_live (attempts n (initial true live)) = live /\
    sampled_live (attempts n (initial true live)) = live.
Proof.
  intros n live.
  pose proof (arbitrary_locked_attempts n (initial true live)
      eq_refl eq_refl) as H.
  destruct H as [_ [Hrow [Hsample _]]].
  split; simpl in *; assumption.
Qed.

Theorem immediate_worker_never_allowed : forall n live,
    worker_allowed (attempts n (initial true live)) = false.
Proof.
  intros n live.
  pose proof (arbitrary_locked_attempts n (initial true live)
      eq_refl eq_refl) as H.
  destruct H as [_ [_ [_ Hrefused]]].
  exact Hrefused.
Qed.

Theorem immediate_accept_requires_live_sample : forall n live,
    accepted (finish (attempts n (initial true live))) = true ->
    live = true.
Proof.
  intros n live Haccepted.
  unfold finish in Haccepted; simpl in Haccepted.
  destruct (immediate_attempts_preserve_sample n live) as [Hrow _].
  rewrite Hrow in Haccepted; exact Haccepted.
Qed.

Theorem immediate_live_progress : forall n,
    accepted (finish (attempts n (initial true true))) = true.
Proof.
  intro n; unfold finish; simpl.
  destruct (immediate_attempts_preserve_sample n true) as [Hrow _].
  exact Hrow.
Qed.

Theorem writer_can_retry_after_finish : forall n live,
    retry_allowed
      (retry (finish (attempts n (initial true live)))) = true.
Proof.
  intros n live; reflexivity.
Qed.

Example deferred_expired_row_can_be_accepted :
    accepted (finish (worker_attempt (initial false false))) = true.
Proof. reflexivity. Qed.
