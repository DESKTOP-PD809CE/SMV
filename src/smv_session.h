/*
 * SMV session core API used by the GUI.
 *
 * By default everything is in-process and volatile.  The core owns the
 * ciphertext and key page; callers only ever receive a rendered, read-only
 * preview string that is wiped by smv_session_free_view().  Explicit export
 * and tool integration APIs below write plaintext only when the caller asks.
 *
 * Import and view operate in place inside the already-locked vault data
 * region.  This avoids a second full-size lock allocation; the data region
 * is briefly plaintext during those operations and is re-encrypted before
 * control returns to the caller.
 */
#ifndef SMV_SESSION_H
#define SMV_SESSION_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SMV_SESSION_ITEM SMV_SESSION_ITEM;

/*
 * Return nonzero if SeLockMemoryPrivilege can be enabled in the current
 * process token.  The privilege may be enabled as a side effect.
 */
int smv_session_lock_pages_ready(void);

/* Write the current Windows user's string SID (S-1-5-...). */
int smv_session_get_user_sid(wchar_t* out, size_t cap, char* err, size_t errcap);

/*
 * Add the "Lock pages in memory" user right to sid_text.  Requires an
 * elevated Administrator token.  A sign-out/sign-in is still required before
 * the right appears in a user's logon token.
 */
int smv_session_grant_lock_pages(const wchar_t* sid_text, char* err, size_t errcap);

/*
 * Read path_w into a new session item.  allow_unlocked permits [VirtualLock]
 * to fail and leaves the item in degraded pageable memory; 0 keeps strict
 * locking.  Returns NULL and fills err on failure.
 */
SMV_SESSION_ITEM* smv_session_open(const wchar_t* path_w, int allow_unlocked,
                                   char* err, size_t errcap);

/* Destroy the item, wipe its vault and release all key material. */
void smv_session_close(SMV_SESSION_ITEM* item);

const wchar_t* smv_session_name(const SMV_SESSION_ITEM* item);
uint64_t smv_session_size(const SMV_SESSION_ITEM* item);
/* SHA-256 of the original imported plaintext (64 lowercase hex characters). */
const wchar_t* smv_session_sha256(const SMV_SESSION_ITEM* item);

/* Total bytes currently pinned with VirtualLock in this process. */
uint64_t smv_session_locked_bytes(void);

/* Short content-based type marker, e.g. "PE32+ x64", "ELF64 x86-64", "ZIP". */
const wchar_t* smv_session_type(const SMV_SESSION_ITEM* item);

/* One-line header-analysis summary, e.g. machine/section/subsystem fields. */
const wchar_t* smv_session_detail(const SMV_SESSION_ITEM* item);

/*
 * First bytes captured from the plaintext during import (up to 64 bytes).
 * The returned memory belongs to the item and is wiped when it is closed.
 */
const uint8_t* smv_session_header(const SMV_SESSION_ITEM* item, size_t* out_len);

/*
 * Decrypt in place, render a read-only preview (owned by the caller), then
 * re-encrypt the vault with a fresh nonce before returning.  A second view
 * is valid and must produce the same preview.
 */
int smv_session_build_view(SMV_SESSION_ITEM* item, wchar_t** out, size_t* out_len,
                           char* err, size_t errcap);

typedef int (*SMV_SESSION_SINK)(void* ctx, const unsigned char* data, size_t len);

/*
 * Decrypt in place, hand the entire plaintext to sink, then re-encrypt before
 * returning.  The sink returns nonzero on success.  Re-encryption happens even
 * when the sink fails.  This is used for in-memory packaging via a pipe.
 */
int smv_session_stream_plaintext(SMV_SESSION_ITEM* item, SMV_SESSION_SINK sink,
                                 void* ctx, char* err, size_t errcap);

/* Explicitly export the original plaintext to path_w (user-confirmed disk output). */
int smv_session_export_plaintext(SMV_SESSION_ITEM* item, const wchar_t* path_w,
                                 char* err, size_t errcap);

/* Wipe and free a preview returned by smv_session_build_view. */
void smv_session_free_view(wchar_t* text, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SMV_SESSION_H */
