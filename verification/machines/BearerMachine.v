(* Abstract fail-closed bearer boundary. This models the facts supplied by a
   consumer store and clock, not the OCaml implementation of either callback. *)
From RocqMachines Require Import Machine.

Record facts := {
  row_active : bool;
  digest_matches : bool;
  clock_finite : bool;
  expiry_finite : bool;
  before_expiry : bool;
  clock_returns : bool;
  lookup_returns : bool
}.

Record bearer_state := {
  current : facts;
  granted : bool
}.

Inductive label := Configure (f : facts) | Authenticate.

Definition initial_facts : facts :=
  {| row_active := false; digest_matches := false;
     clock_finite := false; expiry_finite := false;
     before_expiry := false; clock_returns := false;
     lookup_returns := false |}.

Definition initial : bearer_state :=
  {| current := initial_facts; granted := false |}.

Definition permit (f : facts) : bool :=
  row_active f && digest_matches f && clock_finite f &&
  expiry_finite f && before_expiry f && clock_returns f &&
  lookup_returns f.

Definition valid (f : facts) : Prop :=
  row_active f = true /\ digest_matches f = true /\
  clock_finite f = true /\ expiry_finite f = true /\
  before_expiry f = true /\ clock_returns f = true /\
  lookup_returns f = true.

Definition transition (s : bearer_state) (a : label) : option bearer_state :=
  match a with
  | Configure f => Some {| current := f; granted := false |}
  | Authenticate =>
      Some {| current := current s; granted := permit (current s) |}
  end.

Definition bearer_machine : Machine :=
  {| State := bearer_state;
     Label := label;
     init := fun s => s = initial;
     step := transition |}.

Definition safe (s : bearer_state) : Prop :=
  granted s = true -> valid (current s).

Lemma permit_requires_every_fact :
  forall f, permit f = true -> valid f.
Proof.
  intros [a d c e b r l] H.
  unfold permit in H. cbn in H.
  destruct a, d, c, e, b, r, l; cbn in H; try discriminate;
    unfold valid; cbn; repeat split; reflexivity.
Qed.

Theorem safe_inductive : inductive_invariant bearer_machine safe.
Proof.
  split.
  - intros s Hinit. cbn in Hinit. subst s.
    unfold safe. cbn. discriminate.
  - intros [f g] a s' _ Hstep.
    destruct a as [f'|]; cbn in Hstep; inversion Hstep; subst;
      unfold safe; cbn; intros Hgrant.
    + discriminate.
    + now apply permit_requires_every_fact.
Qed.

Theorem every_reachable_grant_is_valid :
  forall s, reachable bearer_machine s -> safe s.
Proof.
  apply invariant_reachable.
  exact safe_inductive.
Qed.

Definition valid_facts_witness : facts :=
  {| row_active := true; digest_matches := true;
     clock_finite := true; expiry_finite := true;
     before_expiry := true; clock_returns := true;
     lookup_returns := true |}.

Example grant_witness :
  exists configured_state granted_state,
    transition initial (Configure valid_facts_witness) = Some configured_state /\
    transition configured_state Authenticate = Some granted_state /\
    granted granted_state = true.
Proof.
  eexists; eexists; repeat split; reflexivity.
Qed.
