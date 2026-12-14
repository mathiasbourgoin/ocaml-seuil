(** Where the mutation tool in the resolved switch actually came from.

    The criterion is that it installs from the public opam package repository
    {e with no development-branch pin}. [seuil.opam] declaring [mutaml] with
    no [pin-depends] is one half of that and the easy half: a declaration says
    what was asked for, not what the switch received. The other half is
    written down in the switch itself, under
    [<prefix>/.opam-switch] — the package's own opam record, carrying the
    [url] the source came from and its checksums, and the switch state,
    carrying the pin list.

    Three things are read, and each is what a development install would break
    on its own: the package is not pinned in the switch, its source is a
    released archive rather than a repository or a branch, and that source is
    checksummed. Anything else is a defect naming what it found. Nothing here
    raises (Law #5). *)

type t = {
  package : string;
  version : string;
  source : string;  (** the [url.src] the switch recorded *)
  checksums : string list;
}

type defect =
  | Pinned_in_the_switch of { package : string; prefix : string }
  | Unknown_package of { package : string; prefix : string; reason : string }
  | No_recorded_source of { package : string; prefix : string }
  | Development_branch of { package : string; source : string }
  | Unchecksummed_source of { package : string; source : string }

val vcs_prefixes : string list
(** The opam version-control URL prefixes, published so the list itself can be
    read by the suite rather than sampled. *)

val looks_like_a_development_branch : string -> bool
(** A version-control prefix, a [.git] suffix, or a [#branch] fragment. Each
    of the three is a spelling of the same install and each is exercised. *)

val from_the_package_repository : prefix:string -> string -> (t, defect) result
(** [from_the_package_repository ~prefix package] reads the switch at [prefix]
    and answers what it recorded, or the first defect that disqualifies it.
    The pin list is read before the url: a pinned package's url is the pin's
    own source and may perfectly well be a released tarball. *)

val defect_message : defect -> string
(** A message naming the package, what the switch recorded, and the value that
    disqualified it — the pin, the version-control url, or the absence of a
    checksum — rather than only that the provenance was refused. *)
