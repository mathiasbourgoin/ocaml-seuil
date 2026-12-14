(** Reading the switch the build actually resolves against.

    The guard compares the repository tree against the ambient toolchain, and
    everything it learns about that toolchain comes from here: which
    [ocamlfind]/[ocamlc] is on [PATH], which prefix that binary belongs to,
    which compiler it is, and which [mirage-crypto] the switch has installed.

    Both the search path and the external commands are taken from an
    {!environment} rather than read directly, so every fallback and every
    failure this module can report is exercised against fixture switches
    instead of only against whichever switch the machine happens to have. No
    function here raises: an unanswerable question is an [Error] (Law #5). *)

type environment = {
  path : unit -> string list;
      (** The directories to search, in order — the entries of [PATH]. *)
  run : string -> string list -> (string, string) result;
      (** [run program arguments] is the trimmed output of [program], run
          directly and never through a shell, or [Error msg]. *)
}

type t = {
  toolchain_prefix : unit -> (string, string) result;
      (** Prefix of the switch the build would resolve against. *)
  ocaml_version : unit -> (string, string) result;
  mirage_crypto_version : unit -> (string, string) result;
}
(** The three questions the guard asks about the resolved switch. *)

val real_environment : environment
(** [PATH] as this process sees it, and commands run through [Unix]. *)

val which : environment -> string -> string option
(** [which env program] is the first executable regular file named [program]
    in [env.path ()], in order, or [None]. Missing directories are skipped. *)

val prefix_of_binary : string -> string
(** [prefix_of_binary path] is the switch prefix owning [<prefix>/bin/<prog>],
    resolved through symbolic links first, so a switch reached through a link
    is judged by where it really is. *)

val installed_version : prefix:string -> string -> (string, string) result
(** [installed_version ~prefix package] reads the version from the switch's own
    package records under [<prefix>/.opam-switch/packages]. This is preferred
    to [ocamlfind]'s [META], which answers ["unspecified"] for some packages.
    [Error msg] names the package and the prefix when it is not installed, the
    unreadable directory when the switch keeps no records, and every candidate
    when more than one matches. *)

val resolved_prefix : environment -> (string, string) result
(** [resolved_prefix env] is the prefix behind [ocamlfind], then [ocamlc],
    falling back to [opam var prefix]. [Error msg] names both attempts. *)

val resolved_ocaml_version : environment -> (string, string) result
(** [resolved_ocaml_version env] is what [ocamlc -version] answers, rejected as
    an [Error] when it is not a version. *)

val resolved_mirage_crypto_version : environment -> (string, string) result
(** [resolved_mirage_crypto_version env] is the version recorded by the
    resolved switch, falling back to what [ocamlfind] would link. *)

val of_environment : environment -> t
(** The three probes, all reading [env]. *)

val default : t
(** [of_environment real_environment] — what the guard uses in production. *)
