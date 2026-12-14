type t =
  | No_path_to_authorized
  | Authorized_constructible_only_by_the_guard
  | Single_use_challenge
  | No_plaintext_secret
  | Revoked_eligibility_never_authorizes
  | Monotone_role_resolution
  | Unclassified_resource_denied
  | Denial_reveals_only_its_class

let all =
  [
    No_path_to_authorized;
    Authorized_constructible_only_by_the_guard;
    Single_use_challenge;
    No_plaintext_secret;
    Revoked_eligibility_never_authorizes;
    Monotone_role_resolution;
    Unclassified_resource_denied;
    Denial_reveals_only_its_class;
  ]

let name = function
  | No_path_to_authorized -> "no-path-to-authorized"
  | Authorized_constructible_only_by_the_guard ->
    "authorized-constructible-only-by-the-guard"
  | Single_use_challenge -> "single-use-challenge"
  | No_plaintext_secret -> "no-plaintext-secret"
  | Revoked_eligibility_never_authorizes -> "revoked-eligibility-never-authorizes"
  | Monotone_role_resolution -> "monotone-role-resolution"
  | Unclassified_resource_denied -> "unclassified-resource-denied"
  | Denial_reveals_only_its_class -> "denial-reveals-only-its-class"

let statement = function
  | No_path_to_authorized ->
    "no path leads from an absent, invalid, expired or revoked credential to \
     an authorized value"
  | Authorized_constructible_only_by_the_guard ->
    "the authorized value is constructible only by the guard functor, \
     enforced structurally by the module signature"
  | Single_use_challenge ->
    "a challenge, SSH or WebAuthn, is single-use even under concurrent replay"
  | No_plaintext_secret ->
    "a plaintext secret is never persisted, logged, or passed in argv"
  | Revoked_eligibility_never_authorizes ->
    "expired or revoked eligibility never authorizes, including for a grant \
     created before the revocation"
  | Monotone_role_resolution ->
    "role resolution is monotone: adding a membership never removes a right"
  | Unclassified_resource_denied ->
    "an unclassified resource is denied, and no configuration omission turns \
     a safe default into an unsafe one"
  | Denial_reveals_only_its_class ->
    "a denial does not reveal more about the resource than its class"

type proof =
  | By_mutation of string list
  | By_signature_mutation of string list
  | By_driven_mutation of string list
  | Unproven

type mapping = (t * proof) list

(* Every guarantee, and what proves it.

   [lib/seuil.ml] is the first module in this repository to carry any of them,
   and it carries five — but not in the same way, which is the whole reason
   this is a proof and not a module list.

   The fail-closed answer is a [bool] written so an operator can turn its
   [false] into [true]. Crediting any generated kill in [lib/seuil.ml] was
   too broad and made the per-change suite exceed its shared deadline. Its
   checked-in removal [unclassified-resource-authorized-by-default] changes
   precisely that branch in the shipped source, then compiles and drives both
   the positive control and mutant. No unrelated kill can credit it.

   Single-use consumption is a value mutation too: an operator can
   turn [Challenge.consume]'s guarded storage step's [Not_consumed] into
   [Consumed], or its binding-equality check into one that always agrees.
   But it lives in the same module, and [mutaml]'s own accounting is per
   module, not per invariant: naming ["seuil"] for either would let an
   unrelated kill count as proof. So this guarantee is filed as
   [By_driven_mutation]: two removals of its own — turning
   [Not_consumed] into [Consumed], and disabling the binding-equality check —
   each applied directly to the shipped sources, compiled, linked against a
   driver and run, outside module-keyed coverage.
   The behavioural apparatus is the same one [By_signature_mutation] already
   uses for a guarantee no compiler-visible check can see; what differs is
   *why* a module-level kill cannot credit it: an unrelated mutation in the
   same large module says nothing about this guarantee.

   "Only the guard constructs an [authorized] value" is not a value at all. It
   is the absence of a representation in the shipped interface, and no
   expression-level operator can take it away. Naming the module for it would
   have made every kill in the role comparison read as coverage of the
   abstraction — an invariant reported proven on the strength of unrelated
   work. Its removals are named here instead, and the test suite applies them
   to the shipped sources, compiles the result and watches the check that
   holds on the shipped interface fail on the mutated one.

   "A denial reveals only its class" is the same kind of thing one type
   further on, and it has two shapes. [denial] is a variant with one
   constructor carrying nothing, so an unknown subject, a role too low and an
   unclassified resource reach the caller as one value; and [reason], the
   library's own seven-case vocabulary, is exported with no representation at
   all, so consumer code cannot name a cause let alone match one. Widening the
   first and giving the second its constructors back are edits of the shipped
   sources and not expressions an operator can flip, so both are named here.

   "A plaintext secret is never persisted, logged or passed in argv" is the
   fourth, and what this repository can answer for is the half that lives in
   its own sources: the stored hash keeps the salt and the derived digest and
   no field a password could sit in, and nothing exported takes a hash and
   hands back a string; the bearer-token digest, an abstract lookup
   key, is the same shape one type further on, and gets two removals of its
   own. [token-digest-plaintext-exported] adds the field and the reader
   together, the shape [plaintext-secret-exported] already takes on [hash].
   [token-digest-representation-exposed] is the other half, Law #3's own
   pattern ([authorized-representation-exposed]) applied here instead: the
   bare type equation [type token_digest = Digestif.SHA256.t], which needs no
   added field at all — any [Digestif.SHA256.t] a consumer comes by through
   that module's own operations, [of_raw_string] on attacker-controlled bytes
   included, becomes usable wherever a [token_digest] is expected, with no
   route through [hash_token]. What no signature can decide is what a
   consumer does with a password or a token of its own, and the mapping does
   not claim it.

   Bearer-token expiry and revocation are another case: an
   operator can turn [bearer_authenticate]'s expiry comparison into an
   unconditional [true], authorizing a token whose row has not been deleted
   and whose expiry has already passed, and separately can drop the
   comparison against the row's own [credential_status], authorizing a token
   a store reports [Inactive] while the row itself stays present — the
   guarantee's statement is a disjunction, "expired {e or} revoked", and each
   half owns its own removal so a kill of one is never read as proof of the
   other. Both removals live in the same module as the fail-closed guarantee
   too, for the same reason single-use consumption's do, so they are filed as
   [By_driven_mutation] rather than crediting them from any kill naming
   ["seuil"].

   Monotone hierarchical resolution is a sixth: turning
   [raise_by_resource]'s "whichever role is greater" into "the resource role,
   whenever one is assigned" reintroduces the very downward override the
   guarantee forbids — a low resource-level role would then lower a high
   container role instead of leaving it untouched. That edit is a value
   mutation an operator could make, but an arbitrary kill in the same large
   [lib/seuil.ml] could be unrelated. Like the other value guarantees, it is
   filed as [By_driven_mutation] with its own exact removal.

   [no-path-to-authorized] names nothing because no module implements it yet;
   that is the state of the repository rather than a gap in this table, and
   [coverage] reports it as an unproven invariant instead of a satisfied one.
   The authentication path added here does not change that: it produces a
   consumer's own subject and never an [authorized] value, and the wiring
   that would connect a credential to a proof belongs to the design that
   specifies it. *)
let proof_of = function
  | Unclassified_resource_denied ->
    By_driven_mutation [ "unclassified-resource-authorized-by-default" ]
  | Single_use_challenge ->
    By_driven_mutation
      [ "single-use-challenge-binding-ignored"; "single-use-challenge-replay-permitted" ]
  | Revoked_eligibility_never_authorizes ->
    By_driven_mutation [ "expired-token-authorizes"; "revoked-token-authorizes" ]
  | Authorized_constructible_only_by_the_guard ->
    By_signature_mutation
      [ "authorized-representation-exposed"; "authorized-constructor-exported" ]
  | Denial_reveals_only_its_class ->
    By_signature_mutation [ "denial-cause-revealed"; "denial-reason-exported" ]
  | No_plaintext_secret ->
    By_signature_mutation
      [
        "plaintext-secret-exported"; "token-digest-plaintext-exported";
        "token-digest-representation-exposed";
      ]
  | Monotone_role_resolution ->
    By_driven_mutation [ "resource-role-lowers-the-container-role" ]
  | No_path_to_authorized -> Unproven

let mapping = List.map (fun guarantee -> (guarantee, proof_of guarantee)) all

let proof mapping guarantee =
  match List.assoc_opt guarantee mapping with Some proof -> proof | None -> Unproven

let modules mapping guarantee =
  match proof mapping guarantee with
  | By_mutation modules -> modules
  | By_signature_mutation _ | By_driven_mutation _ | Unproven -> []

let mutated_surface mapping =
  List.concat_map (fun (guarantee, _) -> modules mapping guarantee) mapping
  |> List.sort_uniq Stdlib.compare

let unmapped mapping =
  mapping
  |> List.filter (fun (_, proof) ->
         match proof with
         | Unproven -> true
         | By_mutation modules -> modules = []
         | By_signature_mutation _ | By_driven_mutation _ -> false)
  |> List.map fst

let structural mapping =
  List.filter_map
    (fun (guarantee, proof) ->
      match proof with
      | By_signature_mutation names -> Some (guarantee, names)
      | By_mutation _ | By_driven_mutation _ | Unproven -> None)
    mapping

let driven mapping =
  List.filter_map
    (fun (guarantee, proof) ->
      match proof with
      | By_driven_mutation names -> Some (guarantee, names)
      | By_mutation _ | By_signature_mutation _ | Unproven -> None)
    mapping

let signature_mutations mapping =
  (structural mapping @ driven mapping)
  |> List.concat_map snd |> List.sort_uniq Stdlib.compare

let structural_message guarantee names =
  Printf.sprintf
    "%s: no value mutation can express its removal — it is the shape of a \
     type, not an expression — so this gate proves nothing about it. It is \
     proven by the signature %s %s, which the test suite applies to the \
     shipped sources and puts to a real compiler. — %s"
    (name guarantee)
    (match names with [ _ ] -> "mutation" | _ -> "mutations")
    (String.concat " and " (List.map (Printf.sprintf "%S") names))
    (statement guarantee)

let driven_message guarantee names =
  Printf.sprintf
    "%s: a kill elsewhere in its module is not evidence for this invariant. \
     Its own named %s %s %s applied directly to the shipped sources, compiled, \
     linked against a driver and run with a positive control. — %s"
    (name guarantee)
    (match names with [ _ ] -> "mutation" | _ -> "mutations")
    (String.concat " and " (List.map (Printf.sprintf "%S") names))
    (match names with [ _ ] -> "is" | _ -> "are")
    (statement guarantee)

type coverage_failure = Unmapped of t | Uncovered of t

let coverage mapping ~killed_modules =
  let failures =
    List.filter_map
      (fun (guarantee, proof) ->
        match proof with
        | By_signature_mutation _ | By_driven_mutation _ -> None
        | Unproven -> Some (Unmapped guarantee)
        | By_mutation [] -> Some (Unmapped guarantee)
        | By_mutation modules ->
          if List.exists (fun m -> List.mem m killed_modules) modules then None
          else Some (Uncovered guarantee))
      mapping
  in
  match failures with [] -> Ok () | failures -> Error failures

let coverage_failure_message = function
  | Unmapped guarantee ->
    Printf.sprintf
      "%s: no module carries this guarantee yet, so no mutation can prove it — \
       %s"
      (name guarantee) (statement guarantee)
  | Uncovered guarantee ->
    Printf.sprintf
      "%s: no mutation of its modules was killed by the suite, so the \
       guarantee is unproven — %s"
      (name guarantee) (statement guarantee)
