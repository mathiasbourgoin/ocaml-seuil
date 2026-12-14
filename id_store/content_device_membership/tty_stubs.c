#include <caml/mlvalues.h>
#include <caml/memory.h>
#include <caml/alloc.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <linux/tty.h>
#include <dirent.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

CAMLprim value seuil_membership_tty_device(value descriptor) {
  CAMLparam1(descriptor);
  dev_t device = 0;
  if (ioctl(Int_val(descriptor), TIOCGDEV, &device) != 0)
    CAMLreturn(caml_copy_int64(0));
  CAMLreturn(caml_copy_int64((int64_t)device));
}

CAMLprim value seuil_membership_tty_owner(value descriptor) {
  CAMLparam1(descriptor);
  dev_t device = 0;
  if (ioctl(Int_val(descriptor), TIOCGDEV, &device) != 0)
    CAMLreturn(Val_int(-1));
  DIR *directory = opendir("/dev/pts");
  if (directory == NULL) CAMLreturn(Val_int(-1));
  int owner = -1;
  struct dirent *entry;
  while ((entry = readdir(directory)) != NULL) {
    if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
    char path[256];
    if (snprintf(path, sizeof(path), "/dev/pts/%s", entry->d_name) <= 0)
      continue;
    struct stat observed;
    if (lstat(path, &observed) == 0 && S_ISCHR(observed.st_mode) &&
        observed.st_rdev == device) {
      owner = (int)observed.st_uid;
      break;
    }
  }
  closedir(directory);
  CAMLreturn(Val_int(owner));
}
