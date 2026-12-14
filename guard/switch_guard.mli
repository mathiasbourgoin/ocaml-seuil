(** The switch guard: mechanical enforcement of "one opam switch, at the
    repository root".

    Worktrees share the repository's root switch. A local switch or a symlink
    inside a worktree can silently resolve a different toolchain, so the guard
    checks the directory layout and the resolved compiler and dependencies.

    The guard asserts, in one pass and reporting every violation it finds:

    - exactly one [_opam] exists in the repository tree, it is at the
      repository root, and it is a real directory rather than a symbolic link;
    - no [_opam] exists inside any [.seuil-worktrees/<branch>/];
    - the resolved toolchain really is the root switch — the realpath of the
      prefix behind [ocamlfind]/[ocamlc] equals [<repo-root>/_opam], which is
      what catches the case where no local [_opam] exists at all and the
      ambient switch silently wins;
    - the resolved [mirage-crypto] satisfies {!minimum_mirage_crypto};
    - the resolved compiler is on the pinned {!supported_ocaml_series}.

    What the guard learns about the ambient toolchain is read through a
    {!Probe.t}, which is a parameter rather than a fixed call, so the failure
    modes this guard exists to catch can themselves be tested without
    installing a broken switch. *)

type failure =
  | Root_opam_missing of string
      (** No [_opam] at the repository root; the path that was expected. *)
  | Opam_is_symlink of { path : string; target : string }
      (** An [_opam] is a symbolic link, named together with its target. *)
  | Opam_not_a_directory of string
      (** An [_opam] exists but is neither a directory nor a symbolic link —
          a regular file standing in for a switch is not a switch. *)
  | Opam_in_worktree of string list
      (** Every offending [.seuil-worktrees/<branch>/_opam], sorted. *)
  | Opam_outside_root of string list
      (** Every [_opam] found elsewhere in the tree, sorted. *)
  | Toolchain_unresolvable of string
      (** Neither [ocamlfind]/[ocamlc] nor [opam var prefix] answered. *)
  | Toolchain_prefix_mismatch of { resolved : string; expected : string }
      (** The build resolves against a switch that is not the root switch. *)
  | Ocaml_version_unresolvable of string
  | Ocaml_version_unsupported of { found : string; expected : string }
  | Mirage_crypto_unresolvable of string
  | Mirage_crypto_too_old of { found : string; minimum : string }

val minimum_mirage_crypto : string
(** ["1.0.0"] — the boundary below which the Cstruct API and
    [Mirage_crypto.Hash] still exist and [kdf] cannot be used. *)

val supported_ocaml_series : string
(** ["5.3"] — the newest series on which the mutation tool solves from the
    package repository. *)

val not_descended : string list
(** [[".git"; "_build"]] — the directories {!opam_directories}
    declines to enter, and the only ones. [_build] holds dune's sandbox copies
    of this tree; scanning those copies would report switches that are not
    part of the checkout.

    It is published rather than kept private because the other half of that
    rule is the one that rots: every further name here is a place a second
    switch could sit unreported, invisible to a reader of this interface. A
    test that plants an [_opam] under a sample of unexempt names cannot see a
    fourth entry it did not think to sample, so the suite reads this value and
    requires it to be those two exactly. *)

val opam_directories : repo_root:string -> string list
(** [opam_directories ~repo_root] lists every path named [_opam] in the
    repository tree, sorted. Symbolic links are recorded but never followed,
    and the directories of {!not_descended} are not descended into. *)

val check : repo_root:string -> probe:Probe.t -> (unit, failure list) result
(** [check ~repo_root ~probe] runs every assertion and returns all failures,
    not just the first, so one run names every cause. *)

val explain : failure -> string
(** A one-line message naming the failed condition and the path or version
    that triggered it. *)

val report : (unit, failure list) result -> string
(** A multi-line, human-readable rendering of a {!check} result. *)
