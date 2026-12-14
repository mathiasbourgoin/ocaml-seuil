(** Private fixed TLS profile; no arbitrary authenticated-flow adopter. *)
type server_profile
type client_profile
val prepare_socket : address:Eio.Net.Sockaddr.stream ->
  [> `Socket] Eio.Resource.t -> unit
(** Disable Nagle on owned TCP sockets before TLS; Unix sockets are unchanged.
    Socket-option errors propagate through the existing transport error path. *)
val server_profile : certificate_chain:X509.Certificate.t list ->
  private_key:X509.Private_key.t -> trusted_runner_cas:X509.Certificate.t list ->
  (server_profile,unit) result
val client_profile : certificate_chain:X509.Certificate.t list ->
  private_key:X509.Private_key.t -> trusted_id_cas:X509.Certificate.t list ->
  id_dns_name:string -> id_certificate_sha256:string -> (client_profile,unit) result
val accept : server_profile ->
  [> Eio.Flow.two_way_ty | Eio.Resource.close_ty] Eio.Resource.t ->
  (Tls_eio.t * string,unit) result
(** Perform real mutual handshake, return canonical authenticated client leaf pin. *)
val connect : client_profile ->
  [> Eio.Flow.two_way_ty | Eio.Resource.close_ty] Eio.Resource.t ->
  (Tls_eio.t,unit) result
(** Real chain and exact DNS AND leaf pin; TLS1.3/ALPN required. *)
