(** Locating the directories the switch guard and the repository tests inspect.

    Two roots exist and they are not interchangeable. The {e repository root}
    is the directory holding the shared [.git]; it is the same for the main
    checkout and for every [.seuil-worktrees/<branch>/] worktree, and it is the
    tree that must contain exactly one [_opam]. The {e worktree root} is the
    working tree the current process was started from; it is where the source
    files of the branch under construction live. *)

val root : unit -> (string, string) result
(** [root ()] is the absolute path of the repository root, derived from git's
    common directory so that it is identical from the main checkout and from
    every worktree. [Error msg] when git cannot answer. *)

val worktree_root : unit -> (string, string) result
(** [worktree_root ()] is the absolute path of the working tree the current
    process runs in. [Error msg] when git cannot answer. *)

val read_file : string -> (string, string) result
(** [read_file path] is the whole content of [path], or [Error msg] naming
    [path] and the reason. Only a regular file has content: a directory, a
    device or a socket is refused as what it is rather than answered with the
    empty string, because an empty answer and an unread path are the same value
    to every caller that searches the result for a needle. Nothing here
    raises. *)

val current_branch : unit -> (string, string) result
(** [current_branch ()] is the name of the branch HEAD is checked out on, via
    [git rev-parse --abbrev-ref HEAD]. [Error msg] when git cannot answer. A
    detached HEAD answers [Ok "HEAD"] rather than [Error] — [--abbrev-ref]'s
    own literal stand-in for "no branch" — which this function passes through
    unexamined: a name comparison against this answer can never equal a real
    branch name from a detached checkout, {e even when that checkout sits at
    that very branch's own commit}. A caller who needs to tell those two
    states apart — "not on this branch by name" versus "not showing this
    branch's content at all" — cannot use this function alone; it must
    additionally compare {!current_commit} against {!commit_of_branch}. *)

val current_commit : unit -> (string, string) result
(** [current_commit ()] is the full SHA of the commit HEAD points at, via
    [git rev-parse HEAD]. [Error msg] when git cannot answer. Unlike
    {!current_branch}, this resolves to the same value whether HEAD is
    attached to a named branch or detached: checking out a branch by name and
    checking out that branch's own tip commit detached report the identical
    SHA here, which is what lets a caller compare content rather than merely
    a name. *)

val branch_exists : string -> bool
(** [branch_exists name] is whether [name] resolves as a real local branch —
    [git rev-parse --verify --quiet refs/heads/<name>] succeeding. Never
    raises, and never distinguishes "no such branch" from "git could not be
    asked at all": both answer [false], which is the only distinction every
    caller of this existence check needs. *)

val commit_of_branch : string -> (string, string) result
(** [commit_of_branch name] is the full SHA [name] resolves to, via
    [git rev-parse --verify --quiet refs/heads/<name>] — the same commit
    {!current_commit} reports when [name] is the checked-out branch, whether
    that checkout is attached to [name] or detached at its tip. [Error msg]
    when [name] does not resolve as a real local branch or git cannot be
    asked; never raises. *)
