#define _GNU_SOURCE
#include <dlfcn.h>
#include <sqlite3.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static atomic_int rollback_calls = 0;
static atomic_int close_injected = 0;
static atomic_int begin_injected = 0;

int sqlite3_exec(sqlite3 *db, const char *sql, sqlite3_callback callback,
                 void *context, char **error_message) {
  static int (*real_exec)(sqlite3 *, const char *, sqlite3_callback, void *,
                          char **) = NULL;
  if (real_exec == NULL)
    real_exec = dlsym(RTLD_NEXT, "sqlite3_exec");
  if (strcmp(sql, "ROLLBACK") == 0) {
    int number = atomic_fetch_add(&rollback_calls, 1);
    if (number == 1 && getenv("SEUIL_TEST_FAIL_PROBE_CLEANUP") != NULL) {
      const char message[] = "SEUIL_SHIM_PROBE_CLEANUP_REFUSED\n";
      (void)write(STDERR_FILENO, message, sizeof(message) - 1);
      return SQLITE_IOERR;
    }
    if (number != 0)
      return real_exec(db, sql, callback, context, error_message);
    if (getenv("SEUIL_TEST_FAIL_ROLLBACK") != NULL) {
      const char message[] = "SEUIL_SHIM_ROLLBACK_REFUSED\n";
      (void)write(STDERR_FILENO, message, sizeof(message) - 1);
      return SQLITE_IOERR;
    }
    if (getenv("SEUIL_TEST_AUTO_ROLLBACK_ERROR") != NULL) {
      const char message[] = "SEUIL_SHIM_ROLLBACK_EXECUTED_ERROR\n";
      (void)write(STDERR_FILENO, message, sizeof(message) - 1);
      int rc = real_exec(db, sql, callback, context, error_message);
      return rc == SQLITE_OK ? SQLITE_IOERR : rc;
    }
    if (getenv("SEUIL_TEST_FALSE_ROLLBACK_SUCCESS") != NULL) {
      const char message[] = "SEUIL_SHIM_ROLLBACK_FALSE_SUCCESS\n";
      (void)write(STDERR_FILENO, message, sizeof(message) - 1);
      return SQLITE_OK;
    }
  }
  if (getenv("SEUIL_TEST_FAIL_PROBE_BEGIN") != NULL &&
      strcmp(sql, "BEGIN") == 0 && atomic_exchange(&begin_injected, 1) == 0) {
    const char message[] = "SEUIL_SHIM_PROBE_BEGIN_REFUSED\n";
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    return SQLITE_IOERR;
  }
  return real_exec(db, sql, callback, context, error_message);
}

int sqlite3_close_v2(sqlite3 *db) {
  static int (*real_close)(sqlite3 *) = NULL;
  if (real_close == NULL)
    real_close = dlsym(RTLD_NEXT, "sqlite3_close_v2");
  if (getenv("SEUIL_TEST_INTERRUPT_CLOSE") != NULL &&
      atomic_exchange(&close_injected, 1) == 0) {
    const char message[] = "SEUIL_SHIM_CLOSE_INTERRUPT\n";
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    (void)raise(SIGUSR1);
  }
  if (getenv("SEUIL_TEST_FAIL_CLOSE") != NULL &&
      atomic_exchange(&close_injected, 1) == 0) {
    const char message[] = "SEUIL_SHIM_CLOSE_REFUSED\n";
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    return SQLITE_BUSY;
  }
  return real_close(db);
}
