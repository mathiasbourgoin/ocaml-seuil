#include <stdbool.h>
#include <stddef.h>
int seuil_key_import(const unsigned char *, const unsigned char *, void **);
int seuil_key_generate(void **, unsigned char *);
int seuil_key_public(void *, unsigned char *);
#ifdef SEUIL_TEST_HOOKS
int seuil_key_test_hold_lock(void *);
int seuil_key_test_hold_entered(void);
void seuil_key_test_hold_release(void);
#endif
int seuil_key_generate_to_fd(int, unsigned char *);
int seuil_key_load_from_fd(int, void **);
int seuil_key_close(void *);
int seuil_key_close_wait(void *);
#ifdef SEUIL_TEST_HOOKS
void seuil_keyfile_test_io_faults(int);
void seuil_keyfile_test_retire_failure(bool);
#endif
void seuil_key_free(void *);
int seuil_crypto_create(void *, const unsigned char *, const unsigned char *,
                        const unsigned char *, size_t, bool, void **,
                        unsigned char *);
int seuil_crypto_apply(void *, const unsigned char *, size_t,
                       const unsigned char *, size_t, bool, unsigned char *,
                       size_t *);
int seuil_crypto_close(void *);
void seuil_crypto_free(void *);
