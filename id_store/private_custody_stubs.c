#include <caml/mlvalues.h>
#include <caml/memory.h>
#include <caml/alloc.h>
#include <caml/custom.h>
#include <caml/unixsupport.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/file.h>

/* Closing the descriptor, never LOCK_UN, preserves fork-shared ownership. */
static void custody_finalize(value handle) {
  int *fd = (int *)Data_custom_val(handle);
  if (*fd >= 0) { int owned = *fd; *fd = -1; close(owned); }
}
static struct custom_operations custody_ops = {
  "seuil.private_custody", custody_finalize, custom_compare_default,
  custom_hash_default, custom_serialize_default, custom_deserialize_default,
  custom_compare_ext_default, custom_fixed_length_default
};
CAMLprim value seuil_custody_allocate(value unit) {
  CAMLparam1(unit);
  CAMLlocal1(handle);
  handle = caml_alloc_custom(&custody_ops, sizeof(int), 0, 1);
  *((int *)Data_custom_val(handle)) = -1;
  CAMLreturn(handle);
}
CAMLprim value seuil_custody_lock(value handle, value path) {
  CAMLparam2(handle, path);
#ifdef __linux__
  int fd = open(String_val(path), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) CAMLreturn(Val_int(2));
  *((int *)Data_custom_val(handle)) = fd;
  if (flock(fd, LOCK_EX | LOCK_NB) == 0) CAMLreturn(Val_int(0));
  int code = (errno == EWOULDBLOCK || errno == EAGAIN) ? 1 : 2;
  custody_finalize(handle);
  CAMLreturn(Val_int(code));
#else
  CAMLreturn(Val_int(3));
#endif
}
CAMLprim value seuil_custody_descriptor(value handle) {
  CAMLparam1(handle);
  CAMLreturn(Val_int(*((int *)Data_custom_val(handle))));
}
CAMLprim value seuil_custody_close(value handle) {
  CAMLparam1(handle);
  int *fd = (int *)Data_custom_val(handle);
  if (*fd < 0) CAMLreturn(Val_true);
  int owned = *fd; *fd = -1;
  CAMLreturn(Val_bool(close(owned) == 0));
}
CAMLprim value seuil_file_descr_number(value descriptor) {
  CAMLparam1(descriptor);
  CAMLreturn(Val_int(Int_val(descriptor)));
}
CAMLprim value seuil_open_no_follow(value path) {
  CAMLparam1(path);
#ifdef __linux__
  int fd = open(String_val(path), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) uerror("open", path);
  CAMLreturn(Val_int(fd));
#else
  caml_failwith("O_NOFOLLOW custody requires Linux");
#endif
}

#ifdef SEUIL_CUSTODY_TEST
#include <unistd.h>
#include <caml/fail.h>
#include <dirent.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/stat.h>

/* The chrooted proof cannot read procfs. Establish an exhaustive, small FD
   domain before entering it: no inherited high descriptor, and no new one
   can be allocated after the soft limit is lowered. */
static void custody_test_restrict_fd_census(void) {
  DIR *directory = opendir("/proc/self/fd");
  if (directory == NULL) caml_failwith("FD census preflight needs procfs");
  int census_fd = dirfd(directory);
  if (census_fd < 0) {
    closedir(directory);
    caml_failwith("FD census preflight cannot identify directory FD");
  }
  for (;;) {
    errno = 0;
    struct dirent *next = readdir(directory);
    if (next == NULL) {
      int failed = errno != 0;
      closedir(directory);
      if (failed) caml_failwith("FD census preflight read failure");
      break;
    }
    if (strcmp(next->d_name, ".") == 0 || strcmp(next->d_name, "..") == 0)
      continue;
    char *end = NULL;
    errno = 0;
    long parsed = strtol(next->d_name, &end, 10);
    if (errno != 0 || end == next->d_name || *end != '\0' ||
        parsed < 0 || parsed > INT_MAX) {
      closedir(directory);
      caml_failwith("FD census preflight malformed entry");
    }
    if (parsed >= 1024 && parsed != census_fd) {
      closedir(directory);
      caml_failwith("FD census preflight inherited high descriptor");
    }
  }
  struct rlimit limit;
  if (getrlimit(RLIMIT_NOFILE, &limit))
    caml_failwith("FD census cannot read descriptor limit");
  if (limit.rlim_cur > 1024) {
    limit.rlim_cur = 1024;
    if (setrlimit(RLIMIT_NOFILE, &limit))
      caml_failwith("FD census cannot bound descriptor limit");
  }
}

CAMLprim value seuil_custody_test_fd_count(value unit) {
  CAMLparam1(unit);
  CAMLlocal5(entries, entry, cell, device, inode);
  entries = Val_emptylist;
  struct rlimit limit;
  if (getrlimit(RLIMIT_NOFILE, &limit) || limit.rlim_cur == RLIM_INFINITY ||
      limit.rlim_cur > 1048576) caml_failwith("FD census unsupported bound");
  for (rlim_t fd = 0; fd < limit.rlim_cur; ++fd) {
    if (fcntl((int)fd, F_GETFD) == -1) {
      if (errno != EBADF) caml_failwith("FD census fcntl failure");
    } else {
      struct stat observed;
      if (fstat((int)fd, &observed)) caml_failwith("FD census fstat failure");
      device = caml_copy_int64((int64_t)observed.st_dev);
      inode = caml_copy_int64((int64_t)observed.st_ino);
      entry = caml_alloc_tuple(4);
      Store_field(entry, 0, Val_long(fd));
      Store_field(entry, 1, device);
      Store_field(entry, 2, inode);
      Store_field(entry, 3, Val_long(observed.st_mode));
      cell = caml_alloc_small(2, 0);
      Store_field(cell, 0, entry); Store_field(cell, 1, entries);
      entries = cell;
    }
  }
  CAMLreturn(entries);
}
CAMLprim value seuil_custody_test_fork_exec(value owned) {
  CAMLparam1(owned);
  value native = Field(owned, 0);
  int fd = *((int *)Data_custom_val(native));
  int flags = fcntl(fd, F_GETFD);
  if (flags < 0 || !(flags & FD_CLOEXEC)) CAMLreturn(Val_int(-2));
  pid_t pid = fork();
  if (pid == 0) {
    /* Only async-signal-safe operations occur before exec; no OCaml child code. */
    if (close(fd) != 0 || fcntl(fd, F_GETFD) != -1 || errno != EBADF) _exit(3);
    execl("/probe", "/probe", (char *)NULL);
    _exit(4);
  }
  CAMLreturn(Val_int(pid));
}
CAMLprim value seuil_custody_test_enter(value path) {
  CAMLparam1(path);
  custody_test_restrict_fd_census();
  if (chroot(String_val(path)) || chdir("/") || setgid(1000) || setuid(1000))
    caml_failwith("private fixture identity setup");
  CAMLreturn(Val_unit);
}
#endif
