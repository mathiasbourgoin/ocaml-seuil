(** Pure sealed browser contexts and WebAuthn challenges. The caller supplies
    cryptographic entropy and a monotonic nanosecond clock. Keys remain in
    service-instance memory; this module neither reads nor writes files or SQL.
    A new instance therefore refuses tokens issued by a previous one. *)

type denial = Invalid_input | Entropy_unavailable | Refused
(** Typed, secret-free outcomes. All failed token openings return [Refused]. *)

type keyring
(** An active 32-byte HMAC-SHA256 key and at most one retiring key. *)

type context
(** An authenticated context, bound to one keyring, RP, Origin, UV policy and
    CSRF. A different service instance cannot reuse this object to issue a
    challenge. *)

val create_keyring :
  fresh:(int -> (string, unit) result) -> (keyring, denial) result
(** Draw a 32-byte key and a distinct 16-byte public key identifier. Invalid
    draws refuse. The key is never persisted or passed in argv. *)

val rotate :
  keyring -> now_ns:int64 -> fresh:(int -> (string, unit) result) ->
  (keyring, denial) result
(** Draw a new active key. The former active key remains acceptable for less
    than 300 monotonic seconds, subject to each token's own expiry. Another
    rotation discards any older key. Key-ID collisions refuse. *)

val seal_context :
  keyring -> now_ns:int64 -> fresh:(int -> (string, unit) result) ->
  relying_party:Seuil.relying_party -> csrf:string -> (string, denial) result
(** Return a canonical, unpadded base64url cookie token with the exact v1
    layout in [docs/prelogin-stateless.md]. The context includes a fresh
    32-byte handle and the SHA-256 digest of a distinct, at-least-32-byte
    CSRF secret. No database state is created. *)

val open_context :
  keyring -> now_ns:int64 -> relying_party:Seuil.relying_party ->
  csrf:string -> string -> (context, denial) result
(** Authenticate a canonical cookie and its CSRF for an age below 300 seconds.
    An unknown key still receives a full HMAC and constant-time tag check.
    Unsupported versions, future issue times and expired tokens refuse. *)

val context_hash : context -> string
(** The 32-byte SHA-256 digest of the complete raw context token, suitable as
    a scope key in a later single-use store. It is not the raw secret. *)

val context_key_id : context -> string
(** The public 16-byte identifier of the key which authenticated the context. *)

val active_key_id : keyring -> string
(** The public identifier of the newly generated active key, for refusing a
    startup collision with a consumed digest from an earlier instance. *)

val context_expires_ns : context -> int64
(** The exclusive monotonic expiry of this context. *)

val challenge_from_client_data : string -> string option
(** Parse the complete WebAuthn client JSON and extract its exact 122-byte
    canonical challenge. Duplicate type, challenge or origin fields refuse.
    The core ceremony still parses and verifies the signed JSON independently;
    an extractor disagreement can only refuse, never grant. *)

val seal_challenge :
  keyring -> now_ns:int64 -> fresh:(int -> (string, unit) result) ->
  relying_party:Seuil.relying_party -> context:context option ->
  (string, denial) result
(** Return the raw 122-byte challenge token delivered to WebAuthn. [None]
    selects the context-free in-process assertion mode. A browser challenge
    binds the complete authenticated context token and its remaining age. *)

val open_challenge :
  keyring -> now_ns:int64 -> relying_party:Seuil.relying_party ->
  context:context option -> string -> (unit, denial) result
(** Authenticate the exact raw challenge, its mode and its context binding
    for an age below 60 seconds. A browser context must still be live. *)
