(** Compiling a consumer against the library as built, to see it refused.

    Law #3's guarantee is that a proof cannot travel: the compiler, not a
    convention, must stop an [authorized] value from one [Guard] instantiation
    where another's is expected. A test can only observe that by handing a
    real consumer module to a real compiler and reading the verdict, so this
    module type-checks fixture sources against the [.cmi] files [dune] built
    for [lib/].

    A refusal on its own proves nothing — a fixture with a misspelt identifier
    is refused too, and a compile-fail test that has never been seen to
    compile is vacuous. So the fixtures come in pairs: {!accepts} runs the
    control that must build, {!rejects} runs the same consumer with one
    substitution and requires both a failure and the reason for it. Nothing
    here silently accepts a setup failure: a missing compiler or build directory is an
    Alcotest failure naming the path it looked for. *)

val resolve_library_include_directory : unit -> (string, string) result
(** Resolve the selected build's interface directory. Unset or empty
    [DUNE_BUILD_DIR] selects the source root's [_build]; relative paths resolve
    against the validated source root, absolute paths stay absolute. An
    absent directory or non-regular [seuil.cmi] returns [Error attempted_path]
    without falling back to another build. This performs no compilation. *)

val library_include_directory : unit -> string
(** The directory holding the compiled interface of [lib/], as [dune] leaves
    it under the selected [DUNE_BUILD_DIR], defaulting to [_build]. A refusal
    from {!resolve_library_include_directory} retains the existing Alcotest
    failure naming the attempted directory. This is the shipped library and not a copy of its
    sources: a fixture compiled against a copy proves something about the
    copy. *)

val compiler : unit -> string
(** The [ocamlc] resolved on the ambient [PATH], or an Alcotest failure saying
    there is none — the switch guard is what reports {e which} switch was
    resolved. Published because a fixture compiled against a library built by
    one compiler and read by another proves nothing about either. *)

val runtime : unit -> string
(** The [ocamlrun] resolved from the same ambient [PATH] as {!compiler}, or an
    Alcotest failure saying there is none.  Fixture bytecode is invoked through
    this path because a reviewed switch may be relocated after compilation,
    making the build-time shebang intentionally unavailable. *)

val run_bytecode : string -> string list -> int * string
(** [run_bytecode executable arguments] runs a compiled bytecode fixture
    through {!runtime} and captures its exit code and output.  It never relies
    on [executable]'s build-time runtime shebang. *)

val packages : string
(** The [ocamlfind] package set [lib/] is built against, as one comma-separated
    argument. Published so that a fixture build of the library and [lib/dune]
    name the same dependencies rather than two lists that drift apart. *)

val findlib : unit -> string
(** The [ocamlfind] resolved on the ambient [PATH], or an Alcotest failure
    saying there is none. A fixture build of the library needs it: the library
    derives with [kdf] and compares with [digestif], and those have to be found
    where the switch put them. *)

val compile : ?include_directory:string -> ?packages:string -> string -> int * string
(** [compile source] type-checks [source] as a standalone consumer module
    against {!library_include_directory}, in a directory of its own that is
    removed afterwards, and returns the compiler's exit code together with
    everything it wrote to its output. [~include_directory] puts it to another
    build of the library instead — a mutated one, whose whole purpose is to be
    different from the shipped library. [~packages] compiles through
    {!findlib} with that comma-separated package set instead of a bare
    [ocamlc], for a consumer that names a module of its own — [Digestif], say
    — rather than only names the shipped library exports; omitted, the
    consumer is compiled exactly as before. *)

val accepts : ?include_directory:string -> ?packages:string -> string -> string -> unit
(** [accepts name source] fails the running test unless [source] compiles,
    quoting the compiler's output. This is the control half of a pair. *)

val rejects :
  ?include_directory:string -> ?packages:string -> string -> string -> expecting:string -> unit
(** [rejects name source ~expecting] fails the running test unless [source] is
    refused {e and} the compiler's output contains [expecting]. Without the
    second half a fixture broken in some unrelated way would pass as a proof
    of the property it no longer exercises. *)
