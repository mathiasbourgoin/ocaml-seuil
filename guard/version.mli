(** Comparing the versions the guard reads out of the resolved switch.

    Two verdicts depend on this module: whether the installed [mirage-crypto]
    is new enough — the exact symptom that made a consumer unassemblable —
    and whether the resolved compiler is on the pinned series. Both are decided
    on the leading numeric components, never on text order, so [0.11.3] is
    above [0.9.0] and [5.30] is not on the [5.3] series.

    Nothing here raises: an answer that is not a version is reported as one
    (Law #5). *)

val components : string -> int list
(** [components version] is the leading numeric value of each dot-separated
    part: ["2.4.1"] is [[2; 4; 1]] and ["1.1.1+dune"] is [[1; 1; 1]]. A part
    with no leading digit counts as zero. *)

val looks_like_a_version : string -> bool
(** [looks_like_a_version answer] is [true] when [answer] starts with a digit.
    It is what distinguishes a real answer from ["unspecified"], which
    [ocamlfind] returns for packages whose [META] declares no version, and from
    an error line captured as output. *)

val compare : string -> string -> int
(** [compare left right] orders two versions component-wise, a missing
    component counting as zero, so ["1.0"] and ["1.0.0"] are equal. *)

val at_least : minimum:string -> string -> bool
(** [at_least ~minimum version] is [true] when [version] is [minimum] or
    above. Inclusive at the boundary. *)

val on_series : series:string -> string -> bool
(** [on_series ~series version] is [true] when [version] is a real version
    whose components start with those of [series]: ["5.3"] accepts [5.3.0] and
    [5.3.1], and rejects [5.4.0], [5.30.0] and ["5"]. *)
