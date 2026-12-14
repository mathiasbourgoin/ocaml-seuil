(** Private bootstrap transport authority. Checks use actual filesystem and
    connected kernel descriptors, never caller-provided peer metadata. *)
val peer_matches : uid:int -> _ Eio.Resource.t -> bool
(** Unsupported kernels/descriptors refuse; fatal exceptions propagate. *)
val listen : sw:Eio.Switch.t -> path:string -> uid:int ->
  ([`Generic | `Unix] Eio.Net.listening_socket_ty Eio.Resource.t, unit) result
(** Require a canonical absolute path in an existing UID-owned 0700 directory.
    Refuse every existing socket path; create a UID-owned 0600 socket. Cleanup
    removes only the same inode created here. No directories are created. *)
val connect : sw:Eio.Switch.t -> [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t -> path:string -> uid:int ->
  ('a Eio.Net.stream_socket_ty Eio.Resource.t, unit) result
(** Validate directory/socket ownership and exact modes, connect, revalidate the
    inode, then require the server's kernel peer UID before returning the flow. *)

type checkpoint_channel
(** Separate additive cross-UID profile; never accepted by bootstrap functions. *)
val checkpoint_channel : checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
  (checkpoint_channel, unit) result
(** Trusted fixed configuration, distinct nonnegative UIDs and an existing GID.
    This metadata alone constructs no authenticated peer or checkpoint authority. *)
val listen_checkpoint : sw:Eio.Switch.t -> path:string -> checkpoint_channel ->
  ([`Generic | `Unix] Eio.Net.listening_socket_ty Eio.Resource.t, unit) result
(** Caller must be checkpoint UID and an actual channel-group member. Existing
    canonical parent must be checkpoint-owned0710/channel GID; new socket is
    checkpoint-owned0660/channel GID. Parent is not group writable. Cleanup
    removes only the created inode. No directory/group/account is created. *)
val connect_checkpoint : sw:Eio.Switch.t ->
  [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t -> path:string ->
  checkpoint_channel -> ('a Eio.Net.stream_socket_ty Eio.Resource.t, unit) result
(** Actual caller must be service UID/group member. Revalidate exact socket
    mode/owner/group/inode, then require actual kernel checkpoint peer UID.
    Servers must separately call {!checkpoint_service_matches} before parsing. *)
val checkpoint_service_matches : checkpoint_channel -> _ Eio.Resource.t -> bool
(** Actual connected service UID; a valid group never substitutes for identity. *)
