(** The switch guard as a standalone command, so CI can run it as its first
    step — before any build, any test, and any decision taken on a resolution
    that may be the wrong one.

    {[ check_switch.exe ]}

    It locates the repository root from the working directory, runs
    {!Seuil_guard.Switch_guard.check} against the live toolchain, and prints
    the report on stdout whether it passed or failed: a guard that says only
    {e failed} sends the reader back to run the checks by hand, so what it
    found is printed in either case.

    {2 Exit codes}

    [0] when the switch context is correct — exactly one [_opam], at the root,
    a real directory; none inside any worktree; the realpath of the resolved
    prefix equal to that root switch; [mirage-crypto] at [1.0.0] or above; and
    a compiler on the 5.3 series.

    [1] when any of those fails, with every violation listed rather than the
    first, so one run tells the whole story.

    [2] when the repository root cannot be located at all. That is not the
    same failure and it is not reported as one: there is no root to check
    against, so the guard has no verdict to give rather than a negative one.

    This module exports nothing. It is a command, its behaviour is its exit
    code, and the guarantees it enforces are stated and structurally enforced
    in {!Seuil_guard.Switch_guard}. *)
