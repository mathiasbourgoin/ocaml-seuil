(* Unbounded abstract statement-boundary proof. The locked sample is already
   taken when [initial] is constructed. A full guard refuses same-handle
   writes in three modeled windows: after sample, after prepare, before step.
   ObserverReturns is a passive event.
   The theorem is conditional on that guard behavior. It does not model callbacks inside sqlite3_step,
   other handles, clock truth, or SQLite failure modes. *)
Inductive event :=
| ObserverReturns
| AfterSampleWrites
| AfterPrepareWrites
| BeforeStepWrites
| Update.

Inductive events := NoEvents | More (head : event) (tail : events).

Record state := {
  full_guard : bool;
  sampled_live : bool;
  row_live : bool;
  accepted : bool
}.

Definition initial (guard live : bool) : state :=
  {| full_guard := guard; sampled_live := live;
     row_live := live; accepted := false |}.

(* Installing a guard after a write cannot undo the write in the gap.
   This activation is outside [event], so [trace_safe] does not range over it. *)
Definition activate_statement_guard (s : state) : state :=
  {| full_guard := true; sampled_live := sampled_live s;
     row_live := row_live s; accepted := false |}.

Definition next (s : state) (e : event) : state :=
  match e with
  | ObserverReturns =>
      {| full_guard := full_guard s; sampled_live := sampled_live s;
         row_live := row_live s; accepted := false |}
  | AfterSampleWrites | AfterPrepareWrites | BeforeStepWrites =>
      {| full_guard := full_guard s; sampled_live := sampled_live s;
         row_live := if full_guard s then row_live s else true;
         accepted := false |}
  | Update =>
      {| full_guard := full_guard s; sampled_live := sampled_live s;
         row_live := row_live s; accepted := row_live s |}
  end.

Fixpoint run (trace : events) (s : state) : state :=
  match trace with
  | NoEvents => s
  | More e rest => run rest (next s e)
  end.

Definition safe (s : state) : Prop :=
  full_guard s = true ->
    row_live s = sampled_live s /\
    (accepted s = true -> sampled_live s = true).

Lemma initial_safe : forall live, safe (initial true live).
Proof.
  intros live; unfold safe, initial; simpl.
  intros _; split; [reflexivity | discriminate].
Qed.

Lemma next_safe : forall s e, safe s -> safe (next s e).
Proof.
  intros [guard sample row verdict] e Hsafe.
  unfold safe in *; simpl in *.
  destruct e; simpl; intros Hg;
    destruct (Hsafe Hg) as [Hrow _]; try rewrite Hg; simpl;
    split; try exact Hrow;
    try discriminate.
  intros Haccepted.
  rewrite Hrow in Haccepted.
  exact Haccepted.
Qed.

Lemma trace_safe : forall trace s,
    safe s -> safe (run trace s).
Proof.
  induction trace as [|e rest IH]; simpl; intros s Hsafe.
  - exact Hsafe.
  - apply IH. now apply next_safe.
Qed.

Lemma sampled_live_unchanged : forall trace s,
    sampled_live (run trace s) = sampled_live s.
Proof.
  induction trace as [|e rest IH]; simpl; intros s.
  - reflexivity.
  - rewrite IH. destruct e; reflexivity.
Qed.

Lemma full_guard_unchanged : forall trace s,
    full_guard (run trace s) = full_guard s.
Proof.
  induction trace as [|e rest IH]; simpl; intros s.
  - reflexivity.
  - rewrite IH. destruct e; reflexivity.
Qed.

Theorem guarded_acceptance_requires_live_sample :
  forall trace live,
    accepted (run trace (initial true live)) = true ->
    live = true.
Proof.
  intros trace live Haccepted.
  pose proof (trace_safe trace (initial true live) (initial_safe live)) as Hsafe.
  unfold safe in Hsafe.
  assert (Hguard : full_guard (run trace (initial true live)) = true).
  { rewrite full_guard_unchanged. reflexivity. }
  destruct (Hsafe Hguard) as [_ Hpermit].
  specialize (Hpermit Haccepted).
  rewrite sampled_live_unchanged in Hpermit.
  exact Hpermit.
Qed.

Theorem guarded_write_preserves_row :
  forall s e, full_guard s = true -> row_live (next s e) = row_live s.
Proof.
  intros s e Hguard.
  destruct e; simpl; try reflexivity; now rewrite Hguard.
Qed.

Example unguarded_after_prepare_can_accept_expired :
  accepted (next (next (initial false false) AfterPrepareWrites) Update) = true.
Proof. reflexivity. Qed.

Example late_guard_after_sample_gap_can_accept_expired :
  accepted
    (next
      (activate_statement_guard
        (next (initial false false) AfterSampleWrites))
      Update) = true.
Proof. reflexivity. Qed.

Example unguarded_before_step_can_accept_expired :
  accepted (next (next (initial false false) BeforeStepWrites) Update) = true.
Proof. reflexivity. Qed.

Example full_guard_allows_live_progress :
  accepted (next (initial true true) Update) = true.
Proof. reflexivity. Qed.
