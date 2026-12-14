type t
type key

type error =
  | Invalid_key
  | Authentication_failed
  | Bound_exceeded
  | Retired
  | Busy
  | Unavailable

external create_key : bytes -> bytes -> bool -> int * key * bytes
  = "seuil_channel_key"

external retire_key : key -> int = "seuil_channel_key_close"

external key_public : key -> int * bytes = "seuil_channel_key_public"

external create : key * bytes * bytes * bytes -> bool -> int * t * bytes
  = "seuil_channel_create"

external apply : t -> bytes -> bytes -> bool -> int * bytes * int
  = "seuil_channel_apply"

external retire : t -> int = "seuil_channel_close"

let error = function
  | 1 -> Invalid_key
  | 2 -> Authentication_failed
  | 3 -> Bound_exceeded
  | 4 -> Retired
  | 5 -> Busy
  | _ -> Unavailable

let key_pair ~secret ~public =
  let code, key, _ = create_key secret public false in
  if code = 0 then Ok key else Error (error code)

let generate_key () =
  let code, key, public = create_key Bytes.empty Bytes.empty true in
  if code = 0 then Ok (key, public) else Error (error code)

let close_key key =
  let code = retire_key key in
  if code = 0 then Ok () else Error (error code)

let public_point key =
  let code, public = key_public key in
  if code = 0 then Ok public else Error (error code)

let sender ~key ~recipient ~info =
  let code, handle, enc = create (key, recipient, info, Bytes.empty) false in
  if code = 0 then Ok (handle, enc) else Error (error code)

let receiver ~key ~sender ~enc ~info =
  let code, handle, _ = create (key, sender, info, enc) true in
  if code = 0 then Ok handle else Error (error code)

let operation handle ~aad data seal =
  let code, out, length = apply handle aad data seal in
  if code = 0 then Ok (Bytes.sub out 0 length) else Error (error code)

let seal handle ~aad data = operation handle ~aad data true
let open_ handle ~aad data = operation handle ~aad data false

let close handle =
  let code = retire handle in
  if code = 0 then Ok () else Error (error code)
