(** Reading a shipped [.mli] as a signature rather than as text.

    Law #3 requires that only the [Guard] functor construct an [authorized]
    value, and that the enforcement be structural. The structure lives in
    {!Seuil}'s interface file: a type with no public representation, and
    exactly one exported value that can produce one. A grep for the word
    [authorized] cannot tell a declaration from a mention, an argument from a
    result, or a comment from code, so it cannot decide that question — it
    passes on a signature that leaks the value through a second exported
    function whose name it did not think to look for.

    This module is the small parser that can decide it. It strips comments,
    collects the [type] and [val] declarations of a signature with their
    bodies, and splits a value's type at its top-level arrows so the result
    position can be asked about on its own. Everything is pure over text and
    nothing raises. *)

val strip_comments : string -> string
(** [strip_comments text] replaces every [(* ... *)] block — nesting included,
    so a documentation comment quoting an [(* *)] pair does not end the block
    early — with spaces of the same length, so line and column numbers of what
    remains are unchanged. Comments are where the word [authorized] appears
    most often and where it means least.

    String literals, quoted strings [{id|...|id}] and character literals are
    read as single tokens, in code and in comments, as OCaml's lexer reads
    them: a comment opener inside an SQL string's "count(*)" opens nothing,
    and the rest of the module stays visible to every scan. The test
    suite checks this on planted sources and checks that every [.ml] and
    [.mli] under [id_store/] and [lib/] is read to its end. *)

type declaration = { keyword : string; name : string; body : string }
(** One [type] or [val] declaration of a signature: its keyword, the name it
    declares, and the text of its body — everything after the name, up to the
    next declaration. *)

val declarations : string -> declaration list
(** [declarations text] is every [type] and [val] declaration of [text], at any
    indentation, comments removed. Indentation is deliberately ignored: the
    declarations this module is asked about live inside the [Guard] functor's
    result signature, which is exactly where a leak would be written. *)

val top_level_arrow_parts : string -> string list
(** [top_level_arrow_parts body] splits a value's type on the arrows that are
    not enclosed in parentheses or brackets, so that
    [request -> (authorized, denial) result] is two parts and not three. The
    last part is the result position. *)

val occurrences : string -> word:string -> int
(** [occurrences text ~word] is how many times [word] occurs in [text] as a
    whole identifier. Presence is not always the question: a guarantee such as
    "the global administrative flag is an input to the effective container role
    and to nothing else" is a claim about {e how many} places consult it, and a
    predicate answering "at least one" is satisfied by the second consultation
    it exists to forbid. Count the occurrences of the empty word as zero rather
    than as one per position, and never overlap two of them. *)

val mentions : string -> word:string -> bool
(** [mentions text ~word] is whether [word] occurs in [text] as a whole
    identifier: [authorized] does not match inside [unauthorized] or
    [authorized_project], because a check that cannot tell those apart reports
    a leak that is not there and, worse, is one edit away from being weakened
    until it reports nothing. It is {!val:occurrences} asked for presence, so
    the two cannot come to disagree about what an occurrence is. *)

val abstract_types : string -> string list
(** [abstract_types text] names every exported type of [text] declared with no
    representation at all — no record, no variant, no alias. That is what
    makes a type unforgeable outside the module declaring it, and it is
    invisible to every other reader here: an interface that declares
    [type authorized = { granted_to : S.id; granted_on : R.id }] exports the
    same values, returns the proof from the same one function and mentions it
    in no other type, so the producer list and the export list are satisfied
    while a consumer fills the record in by hand. *)

val module_type_body : string -> name:string -> string option
(** [module_type_body text ~name] is the text between [sig] and its matching
    [end] for [module type name = sig ... end] in [text], or [None] when no
    such declaration is found. {!val:declarations} already collects [type]
    and [val] entries at any indentation, nested ones included — which is
    exactly right for asking about {!module:Guard}'s result signature, where
    every declaration lives inside one functor's [sig]. It is exactly wrong
    for pinning one *named* sub-signature's own member list in isolation,
    because two sub-signatures declaring a same-named field — [t], [id] — are
    otherwise indistinguishable in the flattened list. This isolates the
    named declaration's own text first, so {!val:declarations} run on the
    result answers about that sub-signature alone. Nesting is tracked only on
    the [sig] / [end] pair, which is what every module type in this library's
    interface is written with. *)

val record_fields : string -> string list
(** [record_fields body] names the fields of a record type's body, in order,
    and is empty when the body declares no record. It is what lets a
    compile-fail fixture forge a value out of the representation the
    implementation actually has, instead of out of field names chosen once
    and left to rot. *)

val constructors : string -> type_:string -> string list
(** [constructors text ~type_] names the constructors of the variant type
    [type_] declared in [text], in order, each kept whole — so
    [type denial = Denied | Cause of string] reads as
    [["Denied"; "Cause of string"]] — and is empty when [text] declares no such
    variant, a record and an alias among the bodies that declare none.

    The payload is kept on purpose. "A denial does not reveal more about the
    resource than its class" is defeated in two ways, and a reader answering
    with bare names would see only one of them: a second constructor tells a
    caller which of the causes it was, and a payload on the single constructor
    carries the cause inside it. Pinning this list rejects both, whatever the
    added constructor or the added payload is called. *)

val values_returning : string -> word:string -> string list
(** [values_returning text ~word] names every exported value of [text] whose
    result position mentions [word]. For [authorized] this list must hold
    exactly the guard's decision entry point. *)

val types_mentioning : string -> word:string -> string list
(** [types_mentioning text ~word] names every exported type of [text] whose
    body mentions [word], excluding the declaration of [word] itself. A record
    field, a variant argument or a tuple component of type [authorized] is a
    route by which a value escapes without any function returning one, so this
    list must be empty. *)
