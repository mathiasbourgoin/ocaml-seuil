#include "openssl_engine.h"
#include <caml/alloc.h>
#include <caml/custom.h>
#include <caml/memory.h>
#include <caml/mlvalues.h>
#include <caml/threads.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#define HANDLE(v) (*(void **)Data_custom_val(v))
#ifdef SEUIL_TEST_HOOKS
static _Atomic size_t key_close_calls = 0;
#endif
static void finalize(value v) {
  seuil_crypto_free(HANDLE(v));
  HANDLE(v) = NULL;
}
static struct custom_operations ops = {
    "seuil.channel_crypto.v1",  finalize,
    custom_compare_default,     custom_hash_default,
    custom_serialize_default,   custom_deserialize_default,
    custom_compare_ext_default, custom_fixed_length_default};
static void key_finalize(value v) {
  seuil_key_free(HANDLE(v));
  HANDLE(v) = NULL;
}
static struct custom_operations key_ops = {
    "seuil.channel_crypto.key.v1", key_finalize,
    custom_compare_default,        custom_hash_default,
    custom_serialize_default,      custom_deserialize_default,
    custom_compare_ext_default,    custom_fixed_length_default};
static void erase(void *p, size_t n) {
  volatile unsigned char *q = p;
  while (n--)
    *q++ = 0;
}
CAMLprim value seuil_channel_key(value secret, value pub, value generate) {
  CAMLparam3(secret, pub, generate);
  CAMLlocal3(key, public_out, result);
  key = caml_alloc_custom(&key_ops, sizeof(void *), 1024, 1048576);
  HANDLE(key) = NULL;
  public_out = caml_alloc_string(65);
  result = caml_alloc_tuple(3);
  int code = 1;
  if (Bool_val(generate)) {
    void *p = NULL;
    unsigned char bytes[65];
    caml_enter_blocking_section();
    code = seuil_key_generate(&p, bytes);
    caml_leave_blocking_section();
    HANDLE(key) = p;
    if (code == 0)
      memcpy(Bytes_val(public_out), bytes, 65);
  } else if (caml_string_length(secret) == 32 &&
             caml_string_length(pub) == 65) {
    unsigned char copy[97];
    memcpy(copy, Bytes_val(secret), 32);
    memcpy(copy + 32, Bytes_val(pub), 65);
    void *p = NULL;
    caml_enter_blocking_section();
    code = seuil_key_import(copy, copy + 32, &p);
    erase(copy, sizeof(copy));
    caml_leave_blocking_section();
    HANDLE(key) = p;
    if (code == 0)
      memcpy(Bytes_val(public_out), Bytes_val(pub), 65);
  }
  Store_field(result, 0, Val_int(code));
  Store_field(result, 1, key);
  Store_field(result, 2, public_out);
  CAMLreturn(result);
}
CAMLprim value seuil_channel_key_close(value key) {
  CAMLparam1(key);
  void *p = HANDLE(key);
  int code;
#ifdef SEUIL_TEST_HOOKS
  atomic_fetch_add_explicit(&key_close_calls, 1, memory_order_relaxed);
#endif
  caml_enter_blocking_section();
  code = seuil_key_close(p);
  caml_leave_blocking_section();
  CAMLreturn(Val_int(code));
}
CAMLprim value seuil_channel_key_public(value key) {
  CAMLparam1(key);
  CAMLlocal2(public_out, result);
  public_out = caml_alloc_string(65);
  result = caml_alloc_tuple(2);
  unsigned char public_bytes[65] = {0};
  void *p = HANDLE(key);
  int code;
  caml_enter_blocking_section();
  code = seuil_key_public(p, public_bytes);
  caml_leave_blocking_section();
  if (code == 0)
    memcpy(Bytes_val(public_out), public_bytes, sizeof(public_bytes));
  erase(public_bytes, sizeof(public_bytes));
  Store_field(result, 0, Val_int(code));
  Store_field(result, 1, public_out);
  CAMLreturn(result);
}
#ifdef SEUIL_TEST_HOOKS
CAMLprim value seuil_channel_test_key_hold(value key) {
  CAMLparam1(key);
  void *p = HANDLE(key);
  int code;
  caml_enter_blocking_section();
  code = seuil_key_test_hold_lock(p);
  caml_leave_blocking_section();
  CAMLreturn(Val_int(code));
}
CAMLprim value seuil_channel_test_key_hold_entered(value unit) {
  (void)unit;
  return Val_bool(seuil_key_test_hold_entered());
}
CAMLprim value seuil_channel_test_key_hold_release(value unit) {
  (void)unit;
  seuil_key_test_hold_release();
  return Val_unit;
}
CAMLprim value seuil_channel_test_key_close_calls(value unit) {
  (void)unit;
  return Val_long(atomic_load_explicit(&key_close_calls, memory_order_relaxed));
}
CAMLprim value seuil_channel_test_keyfile_io_faults(value faults) {
  seuil_keyfile_test_io_faults(Int_val(faults));
  return Val_unit;
}
CAMLprim value seuil_channel_test_keyfile_retire_failure(value enabled) {
  seuil_keyfile_test_retire_failure(Bool_val(enabled));
  return Val_unit;
}
#endif
CAMLprim value seuil_channel_keyfile_key_close(value key) {
  CAMLparam1(key);
  void *p = HANDLE(key);
  int code;
#ifdef SEUIL_TEST_HOOKS
  atomic_fetch_add_explicit(&key_close_calls, 1, memory_order_relaxed);
#endif
  caml_enter_blocking_section();
  code = seuil_key_close_wait(p);
  caml_leave_blocking_section();
  CAMLreturn(Val_int(code));
}
CAMLprim value seuil_channel_key_generate_to_fd(value fd) {
  CAMLparam1(fd);
  CAMLlocal2(public_out, result);
  public_out = caml_alloc_string(65);
  result = caml_alloc_tuple(2);
  unsigned char public_bytes[65] = {0};
  int descriptor = Int_val(fd);
  int code;
  caml_enter_blocking_section();
  code = seuil_key_generate_to_fd(descriptor, public_bytes);
  caml_leave_blocking_section();
  if (code == 0)
    memcpy(Bytes_val(public_out), public_bytes, sizeof(public_bytes));
  Store_field(result, 0, Val_int(code));
  Store_field(result, 1, public_out);
  CAMLreturn(result);
}
CAMLprim value seuil_channel_key_load_from_fd(value fd) {
  CAMLparam1(fd);
  CAMLlocal2(key, result);
  key = caml_alloc_custom(&key_ops, sizeof(void *), 1024, 1048576);
  HANDLE(key) = NULL;
  result = caml_alloc_tuple(2);
  void *p = NULL;
  int descriptor = Int_val(fd);
  int code;
  caml_enter_blocking_section();
  code = seuil_key_load_from_fd(descriptor, &p);
  caml_leave_blocking_section();
  HANDLE(key) = p;
  Store_field(result, 0, Val_int(code));
  Store_field(result, 1, key);
  CAMLreturn(result);
}
CAMLprim value seuil_channel_create(value args, value receive) {
  CAMLparam2(args, receive);
  CAMLlocal3(handle, enc, result);
  handle = caml_alloc_custom(&ops, sizeof(void *), 1024, 1048576);
  HANDLE(handle) = NULL;
  enc = caml_alloc_string(65);
  result = caml_alloc_tuple(3);
  value key = Field(args, 0), peer = Field(args, 1), info = Field(args, 2),
        input_enc = Field(args, 3);
  size_t n = caml_string_length(info);
  int code = 3;
  if (caml_string_length(peer) == 65 && n <= 1024 &&
      (!Bool_val(receive) || caml_string_length(input_enc) == 65)) {
    size_t total = 65 + 65 + n;
    unsigned char *copy = malloc(total);
    if (copy) {
      memcpy(copy, Bytes_val(peer), 65);
      memset(copy + 65, 0, 65);
      if (Bool_val(receive))
        memcpy(copy + 65, Bytes_val(input_enc), 65);
      memcpy(copy + 130, Bytes_val(info), n);
      void *p = NULL;
      unsigned char enc_copy[65] = {0};
      bool r = Bool_val(receive);
      void *k = HANDLE(key);
      caml_enter_blocking_section();
      code = seuil_crypto_create(k, copy, copy + 65, copy + 130, n, r, &p,
                                 enc_copy);
      erase(copy, total);
      free(copy);
      caml_leave_blocking_section();
      HANDLE(handle) = p;
      if (code == 0)
        memcpy(Bytes_val(enc), enc_copy, 65);
    } else
      code = 6;
  } else if (caml_string_length(peer) != 65)
    code = 1;
  Store_field(result, 0, Val_int(code));
  Store_field(result, 1, handle);
  Store_field(result, 2, enc);
  CAMLreturn(result);
}
CAMLprim value seuil_channel_apply(value handle, value aad, value data,
                                   value seal) {
  CAMLparam4(handle, aad, data, seal);
  CAMLlocal2(out, result);
  size_t n = caml_string_length(data), a = caml_string_length(aad),
         capacity = 0;
  int code = 3;
  bool allowed = n <= 65552 && a <= 65536 && (!Bool_val(seal) || n <= 65536);
  if (allowed)
    capacity = Bool_val(seal) ? n + 16 : (n >= 16 ? n - 16 : 0);
  size_t length = capacity;
  out = caml_alloc_string(capacity);
  result = caml_alloc_tuple(3);
  if (allowed) {
    unsigned char *copy = malloc(n + a + capacity + 1);
    if (copy) {
      memcpy(copy, Bytes_val(data), n);
      memcpy(copy + n, Bytes_val(aad), a);
      void *p = HANDLE(handle);
      bool s = Bool_val(seal);
      caml_enter_blocking_section();
      code =
          seuil_crypto_apply(p, copy, n, copy + n, a, s, copy + n + a, &length);
      caml_leave_blocking_section();
      if (code == 0 && length <= capacity)
        memcpy(Bytes_val(out), copy + n + a, length);
      else if (code == 0)
        code = 6;
      erase(copy, n + a + capacity + 1);
      free(copy);
    } else
      code = 6;
  }
  Store_field(result, 0, Val_int(code));
  Store_field(result, 1, out);
  Store_field(result, 2, Val_long(length));
  CAMLreturn(result);
}
CAMLprim value seuil_channel_close(value handle) {
  CAMLparam1(handle);
  void *p = HANDLE(handle);
  int code;
  caml_enter_blocking_section();
  code = seuil_crypto_close(p);
  caml_leave_blocking_section();
  CAMLreturn(Val_int(code));
}
