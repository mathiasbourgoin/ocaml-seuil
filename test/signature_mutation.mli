(** Removing a structural guarantee from the shipped interface, and watching
    the check that proves it fail.

    Law #7 asks that every security invariant be proven by a mutation that
    removes the guarantee and makes the suite fail, and that a mutant which
    does not compile not count as killed. For [seuil]'s central invariant — the
    guard is the only thing that constructs an [authorized] value — no value
    mutation can do that. The guarantee is the shape of a type, and [mutaml]'s
    operators change expressions: a per-change run over [lib/seuil.ml] kills
    mutants of the role comparison and proves nothing whatever about the
    abstraction. Reading such a kill as coverage is how a coarse gate comes to
    report an invariant proven on the strength of unrelated work.

    The mutation this invariant needs is a mutation of the interface. Each
    value below is one: an edit of the library's shipped sources that takes the
    guarantee away, a consumer that forges a proof once it is gone, and the
    reader-level check the removal defeats. The suite compiles the mutated
    library with a real compiler and requires four things of it — the check
    holds on the shipped interface, the forging consumer is refused there, the
    mutant {e compiles}, and with the guarantee gone the same consumer is
    accepted.

    The names are published as {!Seuil_mutation.Guarantee.signature_mutations}
    and the suite pins the two lists against each other, so a name recorded
    there with no mutation behind it fails the build, and so does a mutation
    run here that nothing names, and so does one run here under a guarantee
    other than the one crediting it. *)

type edit = { file : string; find : string; replace : string }
(** One substitution in one of the library's shipped sources, [file] being its
    path from the working tree root. [find] must occur exactly once: a mutation
    that no longer applies is reported by name rather than skipped, because a
    mutation nobody applies proves nothing and a suite that quietly skips it
    says nothing either. *)

type t = {
  name : string;
      (** as {!Seuil_mutation.Guarantee.signature_mutations} names it *)
  guarantee : Seuil_mutation.Guarantee.t;
      (** the invariant it removes, which
          {!Seuil_mutation.Guarantee.mapping} must be the one crediting it.
          The pin is over this field and {!field:name} together, not over the
          name alone: a mutation filed under another invariant keeps its name
          and would pass a name-only reading, while the gate reports the
          guarantee it does not remove as proven by it. *)
  edits : edit list;  (** how it is removed *)
  forges : string;
      (** the body of a consumer that constructs a proof without asking the
          guard. It is refused against the shipped library and accepted against
          the mutated one; without both halves a fixture broken in some
          unrelated way would pass as proof of the property it stopped
          exercising. *)
  refused_because : string;
      (** what the compiler must say when that consumer is put to the shipped
          library, so a refusal for an unrelated defect is not read as the
          guarantee holding *)
  defeats : string -> bool;
      (** the interface-level check the removal defeats: [true] on a text in
          which the guarantee still holds. It must hold on the shipped
          interface and fail on the mutated one — a removal no check notices is
          a guarantee nothing proves. *)
  packages : string option;
      (** the package set {!field:forges} needs to compile, when it names a
          module of its own rather than only the shipped library's exports —
          [Some Compile_fixture.packages] for a consumer that writes
          [Digestif.SHA256....] directly, [None] for every mutation whose
          forging consumer names nothing outside [Seuil]. Passed to
          {!Compile_fixture.accepts} and {!Compile_fixture.rejects} as
          [?packages]. *)
}

val all : t list
(** Every signature mutation this repository runs. *)

type driven = {
  removal : string;
  guarantee : Seuil_mutation.Guarantee.t option;
      (** [Some] when this removal is one of {!Seuil_mutation.Guarantee.driven}'s
          own, which {!Seuil_mutation.Guarantee.mapping} must credit it under —
          the pin is over this field and {!field:removal} together, the same
          way a structural {!t}'s [guarantee] is pinned against its [name].
          [None] for a removal proving a requirement outside the eight named
          guarantees, which is not this pin's
          business — and also [None] for a removal naming a guarantee whose
          own credit in {!Seuil_mutation.Guarantee.mapping} is already
          {!Seuil_mutation.Guarantee.By_mutation}: that credit belongs to the
          per-change gate's own module-keyed coverage, not to this pin, and
          the removal exists only to give the obligation matrix a
          concrete, checked-in referent that gate cannot — [mutaml] names its
          own mutants per run, and the manual audit that runs it
          commits none of them. *)
  removes : edit list;
  drives : string;
}
(** A removal whose effect is behavioural rather than structural, and which is
    therefore killed by {e running} a consumer instead of by compiling one.

    "The administrative flag raises the effective container role rather than
    bypassing the comparison" is not the shape of a type and not a leak in a
    signature: an edit that turns the flag into a short-circuit grant type-checks
    perfectly, and every reader in this suite reports the interface unchanged.
    What tells the two apart is what the guard {e answers}, so [drives] is a
    whole program — a consumer of the library that exits zero while the
    guarantee holds and non-zero once it is gone — and [removes] is the edit
    that takes the guarantee away.

    Single-use consumption is proven this same way for a different
    reason: the removal — turning [Not_consumed] into [Consumed], or disabling
    the binding-equality check — {e is} an expression a value mutation could
    make, but its module already carries the fail-closed guarantee, and a kill
    credited to both would prove neither on its own. *)

val driven : driven list
(** Every driven removal this repository applies. Published and pinned for the
    reason every list here is: a removal named in prose and applied nowhere
    proves nothing at all. *)

val with_driver :
  name:string ->
  edits:edit list ->
  drives:string ->
  ((string, string) result -> 'a) ->
  'a
(** [with_driver ~name ~edits ~drives f] compiles the library with [edits]
    applied to copies of its shipped sources — none, for the shipped library —
    links the program [drives] against it, and calls [f] with the path of the
    resulting executable, or with the compiler's output when either half did
    not build. Both the copies and the executable are removed afterwards.

    This is {!outcome}'s own apparatus, published so that a removal whose
    driver needs a harness around its run — an argument naming a fixture, a
    command placed first on its [PATH], a resource limit, a file pre-created
    where it must be refused — can be built the same way and then run by the
    test that knows how to observe it, rather than once, argument-less, for an
    exit code alone. [name] is what a build failure is reported under, and the
    two failures are kept apart from anything the executable then does, for
    Law #7's reason: a mutant that does not compile is not a kill. *)

val outcome : driven -> mutated:bool -> (int, string) result
(** [outcome removal ~mutated] compiles the library — shipped when [mutated] is
    [false], with the removal's edits applied when it is [true] — links
    {!field:drives} against it, runs it, and answers with its exit code.

    [Error] is a library or a driver that did not build, and the two are kept
    apart from a non-zero exit on purpose: Law #7 refuses a mutant that does not
    compile as a kill, so a mutated library that fails to build must be reported
    as a guarantee still lacking its proof and never as one the driver caught. *)

val mutated : t -> file:string -> string
(** [mutated mutation ~file] is the shipped text of [file] with the mutation's
    edits for that file applied, and [file] unchanged when the mutation has no
    edit for it. Fails the running test — naming the mutation, the file and the
    text it looked for — when an edit no longer applies exactly once. *)

val apply : name:string -> edit list -> file:string -> string
(** Apply uniquely located substitutions to one shipped source, including
    consumer-side storage adapters. An absent or ambiguous edit fails rather
    than silently weakening a mutation proof. *)

val with_library : t option -> ((string, string) result -> 'a) -> 'a
(** [with_library mutation f] compiles the library — shipped when [None],
    mutated when [Some] — into a directory of its own and calls [f] with that
    directory to compile consumers against, or with the compiler's output when
    it did not build. The directory is removed afterwards.

    Telling those two apart is Law #7's other half: a mutant that does not
    compile does not count as killed, so an interface edit that fails to build
    must be reported as a guarantee still lacking its proof rather than as one
    the compiler refused. *)
