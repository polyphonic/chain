#ifndef CHAIN_AUDIT_H
#define CHAIN_AUDIT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct ChainAuditStore ChainAuditStore;
int32_t chain_audit_append_chainpass(const ChainAuditStore *store, const uint8_t *event, size_t event_len,
                                    const uint8_t *tool, size_t tool_len);
int32_t chain_audit_append_granted_read(const ChainAuditStore *store, const uint8_t *event, size_t event_len,
                                        const uint8_t *field, size_t field_len, const uint8_t grant[16], bool on_use);
/* Vault and item identifiers are 16 UUID bytes in network order. key is 32
 * bytes of device-protected key material. All strings are length-delimited
 * UTF-8. The host owns and serializes the handle, including close. All inputs
 * live for the call and do not overlap outputs. A failed open clears *out. */
enum ChainAuditStatus {
    CHAIN_AUDIT_OK = 0, CHAIN_AUDIT_INVALID = 1, CHAIN_AUDIT_UNAVAILABLE = 2,
    CHAIN_AUDIT_MISSING = 3, CHAIN_AUDIT_EXISTS = 4, CHAIN_AUDIT_UNSAFE = 5,
    CHAIN_AUDIT_WRONG_STORE = 6, CHAIN_AUDIT_DENIED = 7, CHAIN_AUDIT_STALE = 8,
    CHAIN_AUDIT_EXPIRED = 9, CHAIN_AUDIT_UNSUPPORTED = 10
};
int32_t chain_audit_open(const uint8_t *private_dir, size_t len, const uint8_t vault[16],
    const uint8_t key[32], uint32_t create_new, ChainAuditStore **out);
void chain_audit_close(ChainAuditStore *store);

/* Stable names for existing Apple receipt stores. Both fill exactly 64
 * lowercase ASCII hex bytes (no terminator). Empty group means no access group.
 * Resolving and authorizing the native location remains the host's job. */
int32_t chain_audit_apple_scope(const uint8_t *group, size_t group_len,
    const uint8_t *name_space, size_t namespace_len, uint8_t out[64]);
int32_t chain_audit_apple_key_account(const uint8_t *location, size_t location_len,
    const uint8_t vault[16], uint8_t out[64]);

#ifdef __APPLE__
/* The host resolves/authorizes private_root and selects the existing Keychain
 * account. Synchronous callbacks read or store exactly 33 bytes: phase and key.
 * read returns OK, MISSING, or UNAVAILABLE. save adds a new key for phase 0
 * and updates an existing key for phase 1. Neither callback retains pointers.
 * On success the caller owns *out. No unencrypted history is removed. */
int32_t chain_audit_apple_enroll(const uint8_t *private_root, size_t root_len,
    const uint8_t *scope, size_t scope_len, const uint8_t vault[16], void *context,
    int32_t (*read_key)(void *, uint8_t state[33]),
    int32_t (*save_key)(void *, const uint8_t state[33]), ChainAuditStore **out);

/* Per-vault enrollment state in a private SQLCipher catalog. The two callbacks
 * are for the *catalog* key, kept outside the database. account is 64 hex bytes.
 * write=0 fills state; MISSING means only that this account has no catalog row.
 * write=1 inserts pending state or activates the same pending key. */
int32_t chain_audit_apple_catalog_state(const uint8_t *private_root, size_t root_len,
    const uint8_t scope[64], const uint8_t account[64], uint32_t write, uint8_t state[33], void *context,
    int32_t (*read_root_key)(void *, uint8_t state[33]),
    int32_t (*save_root_key)(void *, const uint8_t state[33]));
#endif

/* Append one canonical Chain AuditEvent JSON from an existing trusted host.
 * The specialized owner read below records its own purpose and field. */
int32_t chain_audit_append(ChainAuditStore *store, const uint8_t *event, size_t event_len);

/* Owner host only. Query JSON accepts limit (1..100), actor, itemID, outcome,
 * since/until (Unix seconds), optional ascending, before:{time, sequence}. The synchronous callback
 * receives a complete JSON page {rows:[{event,action,fields,grantID,approval}],
 * next:{time,sequence}|null}. Do not expose this owner API as an MCP tool. */
int32_t chain_audit_owner_page(ChainAuditStore *store, const uint8_t *query, size_t len,
    void *context, void (*receive)(void *, const uint8_t *, size_t));

int32_t chain_audit_checkpoint(const ChainAuditStore *store);
/* Owner maintenance only. An increase requires native authentication by the host. */
int32_t chain_audit_capacity(const ChainAuditStore *store, int64_t *allocated_bytes, int64_t *limit_mib);
int32_t chain_audit_increase_capacity(const ChainAuditStore *store, int64_t limit_mib);
int32_t chain_audit_repair_marker(const ChainAuditStore *store, const uint8_t *source, size_t len, bool authorize);
/* Owner replication: complete metadata, ordered by local commit sequence. */
int32_t chain_audit_export_batch(const ChainAuditStore *store, int64_t after, int64_t end, int64_t *through,
    void *context, void (*receive)(void *, const uint8_t *, size_t));
int32_t chain_audit_merge_batch(const ChainAuditStore *store, const uint8_t *batch, size_t len);

typedef struct ChainAuditOwner {
    void *context;
    /* Called before custody access and again before release. Verify the live
     * authenticated owner, selected vault and the current item revision.
     * Return OK, DENIED, STALE, MISSING or EXPIRED. */
    int32_t (*check)(void *, const uint8_t vault[16], const uint8_t item[16],
                     const uint8_t *revision, size_t revision_len);
    /* Return current Chain SecretItem JSON after the start receipt commits.
     * Its bytes must remain valid until the next callback or return from
     * chain_audit_owner_read. Rust borrows and decodes them synchronously. */
    int32_t (*read)(void *, const uint8_t item[16], const uint8_t **bytes, size_t *len);
    /* Called once on success only. Copy any needed bytes in the callback.
     * OTP: name_len=0, bytes=decimal code, expires_at=Unix seconds.
     * File: name=safe suggested leaf, bytes=original data, expires_at=0.
     * The host owns UI presentation, expiry, and any temporary-file cleanup. */
    void (*deliver)(void *, const uint8_t *name, size_t name_len,
                    const uint8_t *bytes, size_t len, double expires_at);
} ChainAuditOwner;
/* Call per newly displayed code or explicit preview/share. All callbacks are
 * synchronous and may neither reenter/close the handle nor unwind across C. */
enum ChainAuditPurpose { CHAIN_LIVE_CODE = 1, CHAIN_ATTACHMENT_PREVIEW = 2, CHAIN_ATTACHMENT_SHARE = 3 };
int32_t chain_audit_owner_read(ChainAuditStore *store, const ChainAuditOwner *owner,
    uint32_t purpose, const uint8_t item[16], const uint8_t *revision, size_t revision_len,
    const uint8_t *field, size_t field_len);
#ifdef __cplusplus
}
#endif
#endif
