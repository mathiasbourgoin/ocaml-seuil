#include "openssl_engine.h"
#include <errno.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <poll.h>
#include <sched.h>
#include <stdatomic.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#if OPENSSL_VERSION_NUMBER < 0x30200000L
#error "Optional HPKE boundary requires OpenSSL 3.2 or newer"
#else
#include <openssl/hpke.h>
#include <openssl/param_build.h>
#include <pthread.h>
#include <string.h>
enum {
  INVALID = 1,
  AUTH = 2,
  BOUND = 3,
  RETIRED = 4,
  BUSY = 5,
  UNAVAILABLE = 6,
  IO_ERROR = 7,
  WRONG_KEY = 8
};
#define KEYFILE_MAX_DER 4096
#ifdef SEUIL_TEST_HOOKS
static _Atomic int keyfile_io_faults = 0;
static _Atomic int keyfile_read_calls = 0;
static _Atomic int keyfile_write_calls = 0;
static _Atomic bool keyfile_retire_failure = false;
static _Atomic bool key_test_hold_entered = false;
static _Atomic bool key_test_hold_release = false;

void seuil_keyfile_test_io_faults(int faults) {
  atomic_store_explicit(&keyfile_io_faults, faults, memory_order_relaxed);
  atomic_store_explicit(&keyfile_read_calls, 0, memory_order_relaxed);
  atomic_store_explicit(&keyfile_write_calls, 0, memory_order_relaxed);
}
void seuil_keyfile_test_retire_failure(bool enabled) {
  atomic_store_explicit(&keyfile_retire_failure, enabled,
                        memory_order_relaxed);
}
#endif
static ssize_t keyfile_read(int fd, void *buffer, size_t length) {
#ifdef SEUIL_TEST_HOOKS
  int call = atomic_fetch_add_explicit(&keyfile_read_calls, 1,
                                       memory_order_relaxed);
  int faults = atomic_load_explicit(&keyfile_io_faults, memory_order_relaxed);
  if ((faults & 1) && call == 0) {
    errno = EINTR;
    return -1;
  }
  if ((faults & 2) && length > 7)
    length = 7;
#endif
  return read(fd, buffer, length);
}
static ssize_t keyfile_write(int fd, const void *buffer, size_t length) {
#ifdef SEUIL_TEST_HOOKS
  int call = atomic_fetch_add_explicit(&keyfile_write_calls, 1,
                                       memory_order_relaxed);
  int faults = atomic_load_explicit(&keyfile_io_faults, memory_order_relaxed);
  if ((faults & 4) && call == 0) {
    errno = EINTR;
    return -1;
  }
  if ((faults & 8) && length > 7)
    length = 7;
#endif
  return write(fd, buffer, length);
}
static int read_exact(int fd, unsigned char *buffer, size_t length) {
  size_t used = 0;
  while (used < length) {
    ssize_t got = keyfile_read(fd, buffer + used, length - used);
    if (got > 0)
      used += (size_t)got;
    else if (got == 0)
      return INVALID;
    else if (errno != EINTR)
      return IO_ERROR;
  }
  return 0;
}
static int write_exact(int fd, const unsigned char *buffer, size_t length) {
  size_t used = 0;
  while (used < length) {
    ssize_t wrote = keyfile_write(fd, buffer + used, length - used);
    if (wrote > 0)
      used += (size_t)wrote;
    else if (wrote == 0)
      return IO_ERROR;
    else if (errno != EINTR)
      return IO_ERROR;
  }
  return 0;
}
static int already_available_trailing(int fd) {
  struct stat metadata;
  if (fstat(fd, &metadata) < 0)
    return IO_ERROR;
  if (S_ISREG(metadata.st_mode)) {
    off_t offset = lseek(fd, 0, SEEK_CUR);
    if (offset < 0)
      return IO_ERROR;
    return offset < metadata.st_size ? INVALID : 0;
  }
  int available = 0;
  if (ioctl(fd, FIONREAD, &available) == 0)
    return available > 0 ? INVALID : 0;
  struct pollfd descriptor = {.fd = fd, .events = POLLIN, .revents = 0};
  int ready;
  do {
    ready = poll(&descriptor, 1, 0);
  } while (ready < 0 && errno == EINTR);
  if (ready < 0)
    return IO_ERROR;
  return ready > 0 && (descriptor.revents & POLLIN) ? INVALID : 0;
}
static const OSSL_HPKE_SUITE suite = {16, 1, 1};
typedef struct {
  pthread_mutex_t lock;
  EVP_PKEY *key;
} key_handle;
typedef struct {
  pthread_mutex_t lock;
  OSSL_HPKE_CTX *context;
  bool receiver;
} context_handle;
static int lock(pthread_mutex_t *m) {
  int rc = pthread_mutex_trylock(m);
  return rc == 0 ? 0 : rc == EBUSY ? BUSY : UNAVAILABLE;
}
static int wrap_key(EVP_PKEY *k, void **out) {
  key_handle *h = OPENSSL_zalloc(sizeof(*h));
  if (!h) {
    EVP_PKEY_free(k);
    return UNAVAILABLE;
  }
  if (pthread_mutex_init(&h->lock, NULL)) {
    OPENSSL_free(h);
    EVP_PKEY_free(k);
    return UNAVAILABLE;
  }
  h->key = k;
  *out = h;
  return 0;
}
int seuil_key_import(const unsigned char *secret, const unsigned char *pub,
                     void **out) {
  EVP_PKEY *k = NULL;
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
  OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
  OSSL_PARAM *p = NULL;
  BIGNUM *n = BN_bin2bn(secret, 32, NULL);
  int rc = INVALID;
  if (!c || !b || !n) {
    rc = UNAVAILABLE;
    goto done;
  }
  if (!OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, "P-256",
                                       0) ||
      !OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, n) ||
      !OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pub, 65)) {
    rc = UNAVAILABLE;
    goto done;
  }
  p = OSSL_PARAM_BLD_to_param(b);
  if (!p) {
    rc = UNAVAILABLE;
    goto done;
  }
  if (EVP_PKEY_fromdata_init(c) <= 0 ||
      EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p) <= 0)
    goto done;
  EVP_PKEY_CTX *v = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
  if (!v) {
    rc = UNAVAILABLE;
    goto done;
  }
  int valid = EVP_PKEY_pairwise_check(v);
  EVP_PKEY_CTX_free(v);
  if (valid != 1)
    goto done;
  rc = wrap_key(k, out);
  k = NULL;
done:
  EVP_PKEY_free(k);
  EVP_PKEY_CTX_free(c);
  if (p) {
    OSSL_PARAM *private = OSSL_PARAM_locate(p, OSSL_PKEY_PARAM_PRIV_KEY);
    if (private)
      OPENSSL_cleanse(private->data, private->data_size);
  }
  OSSL_PARAM_free(p);
  OSSL_PARAM_BLD_free(b);
  BN_clear_free(n);
  return rc;
}
int seuil_key_generate(void **out, unsigned char *pub) {
  EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
  if (!k)
    return UNAVAILABLE;
  size_t n = 0;
  if (!EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, pub, 65,
                                       &n) ||
      n != 65) {
    EVP_PKEY_free(k);
    return UNAVAILABLE;
  }
  return wrap_key(k, out);
}
int seuil_key_public(void *ptr, unsigned char *pub) {
  key_handle *h = ptr;
  int rc = lock(&h->lock);
  if (rc)
    return rc;
  if (!h->key) {
    pthread_mutex_unlock(&h->lock);
    return RETIRED;
  }
  size_t n = 0;
  int ok = EVP_PKEY_get_octet_string_param(
      h->key, OSSL_PKEY_PARAM_PUB_KEY, pub, 65, &n);
  pthread_mutex_unlock(&h->lock);
  return ok && n == 65 ? 0 : UNAVAILABLE;
}
#ifdef SEUIL_TEST_HOOKS
int seuil_key_test_hold_lock(void *ptr) {
  key_handle *h = ptr;
  if (pthread_mutex_lock(&h->lock))
    return UNAVAILABLE;
  atomic_store_explicit(&key_test_hold_release, false, memory_order_relaxed);
  atomic_store_explicit(&key_test_hold_entered, true, memory_order_release);
  while (!atomic_load_explicit(&key_test_hold_release, memory_order_acquire))
    sched_yield();
  atomic_store_explicit(&key_test_hold_entered, false, memory_order_release);
  pthread_mutex_unlock(&h->lock);
  return 0;
}
int seuil_key_test_hold_entered(void) {
  return atomic_load_explicit(&key_test_hold_entered, memory_order_acquire);
}
void seuil_key_test_hold_release(void) {
  atomic_store_explicit(&key_test_hold_release, true, memory_order_release);
}
#endif
int seuil_key_generate_to_fd(int fd, unsigned char *pub) {
  EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
  if (!k)
    return UNAVAILABLE;
  size_t n = 0;
  int rc = UNAVAILABLE;
  PKCS8_PRIV_KEY_INFO *info = NULL;
  unsigned char *der = NULL;
  size_t der_length = 0;
  if (!EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, pub, 65,
                                       &n) ||
      n != 65)
    goto done;
  info = EVP_PKEY2PKCS8(k);
  if (!info) {
    rc = UNAVAILABLE;
    goto done;
  }
  int length = i2d_PKCS8_PRIV_KEY_INFO(info, NULL);
  if (length <= 0 || length > KEYFILE_MAX_DER) {
    rc = UNAVAILABLE;
    goto done;
  }
  der = OPENSSL_malloc((size_t)length);
  if (!der) {
    rc = UNAVAILABLE;
    goto done;
  }
  unsigned char *cursor = der;
  der_length = (size_t)length;
  if (i2d_PKCS8_PRIV_KEY_INFO(info, &cursor) != length) {
    rc = UNAVAILABLE;
    goto done;
  }
  rc = write_exact(fd, der, (size_t)length);
done:
  if (der)
    OPENSSL_clear_free(der, der_length);
  PKCS8_PRIV_KEY_INFO_free(info);
  EVP_PKEY_free(k);
  return rc;
}
int seuil_key_load_from_fd(int fd, void **out) {
  unsigned char der[KEYFILE_MAX_DER];
  int rc = INVALID;
  EVP_PKEY *k = NULL;
  PKCS8_PRIV_KEY_INFO *info = NULL;
  rc = read_exact(fd, der, 2);
  if (rc)
    goto done;
  if (der[0] != 0x30 || der[1] == 0x80 || der[1] > 0x82)
    goto invalid;
  size_t header = 2;
  size_t content = der[1];
  if (der[1] & 0x80) {
    size_t octets = der[1] & 0x7f;
    rc = read_exact(fd, der + 2, octets);
    if (rc)
      goto done;
    header += octets;
    content = 0;
    for (size_t i = 0; i < octets; i++)
      content = (content << 8) | der[2 + i];
    if ((octets == 1 && content < 128) || (octets == 2 && content < 256))
      goto invalid;
  }
  if (content > KEYFILE_MAX_DER - header) {
    rc = BOUND;
    goto done;
  }
  rc = read_exact(fd, der + header, content);
  if (rc)
    goto done;
  size_t used = header + content;
  rc = already_available_trailing(fd);
  if (rc)
    goto done;
  rc = INVALID;
  const unsigned char *cursor = der;
  info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &cursor, (long)used);
  if (!info || cursor != der + used)
    goto done;
  k = EVP_PKCS82PKEY(info);
  if (!k)
    goto done;
  if (EVP_PKEY_base_id(k) != EVP_PKEY_EC) {
    rc = WRONG_KEY;
    goto done;
  }
  char group[16];
  size_t group_length = 0;
  if (!EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_GROUP_NAME, group,
                                      sizeof(group), &group_length) ||
      strcmp(group, "prime256v1") != 0) {
    rc = WRONG_KEY;
    goto done;
  }
  EVP_PKEY_CTX *validation = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
  if (!validation) {
    rc = UNAVAILABLE;
    goto done;
  }
  int valid = EVP_PKEY_pairwise_check(validation);
  EVP_PKEY_CTX_free(validation);
  if (valid != 1) {
    rc = WRONG_KEY;
    goto done;
  }
  rc = wrap_key(k, out);
  k = NULL;
  goto done;
invalid:
  rc = INVALID;
done:
  EVP_PKEY_free(k);
  PKCS8_PRIV_KEY_INFO_free(info);
  OPENSSL_cleanse(der, sizeof(der));
  return rc;
}
int seuil_key_close(void *ptr) {
  key_handle *h = ptr;
  int rc = lock(&h->lock);
  if (rc)
    return rc;
  EVP_PKEY_free(h->key);
  h->key = NULL;
  pthread_mutex_unlock(&h->lock);
  return 0;
}
int seuil_key_close_wait(void *ptr) {
  key_handle *h = ptr;
  if (pthread_mutex_lock(&h->lock))
    return UNAVAILABLE;
  EVP_PKEY_free(h->key);
  h->key = NULL;
  pthread_mutex_unlock(&h->lock);
#ifdef SEUIL_TEST_HOOKS
  return atomic_load_explicit(&keyfile_retire_failure, memory_order_relaxed)
             ? UNAVAILABLE : 0;
#else
  return 0;
#endif
}
void seuil_key_free(void *ptr) {
  if (!ptr)
    return;
  key_handle *h = ptr;
  EVP_PKEY_free(h->key);
  pthread_mutex_destroy(&h->lock);
  OPENSSL_clear_free(h, sizeof(*h));
}
int seuil_crypto_create(void *key, const unsigned char *peer,
                        const unsigned char *enc, const unsigned char *info,
                        size_t n, bool receiver, void **out,
                        unsigned char *enc_out) {
  if (n > 1024)
    return BOUND;
  key_handle *k = key;
  int rc = lock(&k->lock);
  if (rc)
    return rc;
  if (!k->key) {
    pthread_mutex_unlock(&k->lock);
    return RETIRED;
  }
  OSSL_HPKE_CTX *c = OSSL_HPKE_CTX_new(2, suite, receiver ? 1 : 0, NULL, NULL);
  if (!c) {
    pthread_mutex_unlock(&k->lock);
    return UNAVAILABLE;
  }
  int ok;
  size_t en = 65;
  if (receiver)
    ok = OSSL_HPKE_CTX_set1_authpub(c, peer, 65) &&
         OSSL_HPKE_decap(c, enc, 65, k->key, info, n);
  else
    ok = OSSL_HPKE_CTX_set1_authpriv(c, k->key) &&
         OSSL_HPKE_encap(c, enc_out, &en, peer, 65, info, n) && en == 65;
  pthread_mutex_unlock(&k->lock);
  if (!ok) {
    OSSL_HPKE_CTX_free(c);
    return AUTH;
  }
  context_handle *h = OPENSSL_zalloc(sizeof(*h));
  if (!h) {
    OSSL_HPKE_CTX_free(c);
    return UNAVAILABLE;
  }
  if (pthread_mutex_init(&h->lock, NULL)) {
    OPENSSL_free(h);
    OSSL_HPKE_CTX_free(c);
    return UNAVAILABLE;
  }
  h->context = c;
  h->receiver = receiver;
  *out = h;
  return 0;
}
int seuil_crypto_apply(void *ptr, const unsigned char *data, size_t n,
                       const unsigned char *aad, size_t a, bool seal,
                       unsigned char *out, size_t *outn) {
  if (n > 65552 || a > 65536 || (seal && n > 65536))
    return BOUND;
  context_handle *h = ptr;
  int rc = lock(&h->lock);
  if (rc)
    return rc;
  if (!h->context) {
    pthread_mutex_unlock(&h->lock);
    return RETIRED;
  }
  if (seal == h->receiver) {
    pthread_mutex_unlock(&h->lock);
    return INVALID;
  }
  int ok = seal ? OSSL_HPKE_seal(h->context, out, outn, aad, a, data, n)
                : OSSL_HPKE_open(h->context, out, outn, aad, a, data, n);
  /* A failed stateful operation gives us no reusable sequence guarantee. */
  if (!ok) {
    OSSL_HPKE_CTX_free(h->context);
    h->context = NULL;
  }
  pthread_mutex_unlock(&h->lock);
  return ok ? 0 : AUTH;
}
int seuil_crypto_close(void *ptr) {
  context_handle *h = ptr;
  int rc = lock(&h->lock);
  if (rc)
    return rc;
  OSSL_HPKE_CTX_free(h->context);
  h->context = NULL;
  pthread_mutex_unlock(&h->lock);
  return 0;
}
void seuil_crypto_free(void *ptr) {
  if (!ptr)
    return;
  context_handle *h = ptr;
  OSSL_HPKE_CTX_free(h->context);
  pthread_mutex_destroy(&h->lock);
  OPENSSL_clear_free(h, sizeof(*h));
}
#endif
