(** The compile-fail driver: the program the rules of [test/compile_fail/dune]
    run, under [dune build @compile-fail].

    Three subcommands, one per rule:

    {v
    check_compile_fail.exe control FIXTURE
    check_compile_fail.exe compile --compiler OCAMLC --against LIBRARY SOURCE
    check_compile_fail.exe judge FIXTURE OBSERVED
    v}

    [control] prints the positive control of [FIXTURE] — the same text with
    its one forbidden line removed — on standard output, for a rule to write
    to a file. [compile] type-checks [SOURCE] with [OCAMLC] against [LIBRARY],
    the directory holding the compiled interface of the shipped library or a
    file inside it, prints the compiler's output and nothing else on standard
    output, and exits {!Fixture.exit_compiled} when the source compiled or
    {!Fixture.exit_refused} when it was refused — so a rule wrapping it in
    [with-accepted-exit-codes 1] expects a refusal and fails the build on a
    consumer that compiled. [judge] reads [OBSERVED], the captured output of
    such a compile, and exits zero only when it names the forbidden
    identifier at the forbidden line, saying on standard error what it lacks
    otherwise.

    A driver that could not do its job at all exits {!Fixture.exit_unusable},
    which no rule accepts, with the reason on standard error under the
    program's own name: an argument list it does not understand, a fixture or
    a captured output that cannot be read, a fixture with no forbidden line or
    several, a source that is not there, a compiler that cannot be started or
    nowhere to write its output, and a compiler killed by a signal — which
    judged nothing and is therefore not a refusal, whatever [ocamlc]'s exit
    codes make of [128 + n].

    Nothing here raises, and the promise is driven rather than stated: the
    acceptance suite puts the built binary to each case above and
    requires the code, the message under this name, and no uncaught
    exception — an OCaml program dying of one exits [2] too, so the code
    alone could not tell the contract from a crash. *)
