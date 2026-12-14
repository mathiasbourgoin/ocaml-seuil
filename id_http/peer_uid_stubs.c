#define _GNU_SOURCE
#include <sys/types.h>
#include <sys/socket.h>
#include <errno.h>
#include <caml/mlvalues.h>
#include <caml/unixsupport.h>

CAMLprim value seuil_peer_uid(value fd)
{
#if defined(__linux__) && defined(SO_PEERCRED)
  struct ucred peer;
  socklen_t size = sizeof(peer);
  if (getsockopt(Int_val(fd), SOL_SOCKET, SO_PEERCRED, &peer, &size) == -1)
    uerror("peer credentials", Nothing);
  if (size != sizeof(peer)) { errno = EINVAL; uerror("peer credentials", Nothing); }
  return Val_long(peer.uid);
#else
  errno = ENOSYS;
  uerror("peer credentials", Nothing);
#endif
}
