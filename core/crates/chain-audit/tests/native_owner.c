/* Standalone ABI smoke test using an isolated directory and synthetic inputs. */
#include "ChainAudit.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef CHAIN_TEST_APPLE_PACKAGE
#include "ChainRustEngine.h"
#include <sqlite3.h>

/* The native app may use Apple's SQLite for its own data alongside Chain. */
static void check_host_sqlite(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    assert(chain_engine_abi_version() == 1);
    assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
    assert(sqlite3_prepare_v2(db, "PRAGMA cipher_version", -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_DONE);
    assert(sqlite3_finalize(stmt) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
}
#endif

static const uint8_t vault_id[16] = {1}, item_id[16] = {2}, key[32] = {3};
static const char revision[] = "00000000-0000-0000-0000-000000000004";
static const char record[] =
    "{\"schemaVersion\":2,\"summary\":{\"id\":\"02000000-0000-0000-0000-000000000000\","
    "\"label\":\"Synthetic\",\"category\":\"password\",\"createdAt\":\"2026-01-01T00:00:00Z\","
    "\"updatedAt\":\"2026-01-01T00:00:00Z\",\"revision\":\"00000000-0000-0000-0000-000000000004\"},"
    "\"fields\":{\"password\":\"synthetic\",\"otp\":\"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\","
    "\"file\":\"{\\\"name\\\":\\\"fixture.bin\\\",\\\"data\\\":\\\"AAEC/w==\\\"}\"},"
    "\"fieldTypes\":{\"file\":\"attachment\",\"otp\":\"mfa\"},\"tags\":[]}";
typedef struct { int locked, reads, deliveries; } Fixture;

static int32_t check(void *ctx, const uint8_t *vault, const uint8_t *item,
                     const uint8_t *rev, size_t n) {
    assert(!memcmp(vault, vault_id, 16) && !memcmp(item, item_id, 16));
    assert(n == strlen(revision) && !memcmp(rev, revision, n));
    return ((Fixture *)ctx)->locked ? CHAIN_AUDIT_DENIED : CHAIN_AUDIT_OK;
}
static int32_t read_item(void *ctx, const uint8_t *item, const uint8_t **buf, size_t *len) {
    assert(!memcmp(item, item_id, 16));
    ((Fixture *)ctx)->reads++;
    *buf = (const uint8_t *)record;
    *len = strlen(record);
    return CHAIN_AUDIT_OK;
}
static void deliver(void *ctx, const uint8_t *name, size_t nn, const uint8_t *data,
                    size_t n, double expiry) {
    if (expiry > 0) {
        assert(expiry > (double)time(NULL) && nn == 0 && n == 6);
        for (size_t i = 0; i < n; i++) assert(data[i] >= '0' && data[i] <= '9');
    } else {
        const uint8_t expected[] = {0,1,2,255};
        assert(nn == strlen("fixture.bin") && !memcmp(name, "fixture.bin", nn));
        assert(n == sizeof(expected) && !memcmp(data, expected, n));
    }
    ((Fixture *)ctx)->deliveries++;
}
static void page(void *context, const uint8_t *data, size_t len) {
    char out[4096];
    assert(len < sizeof(out));
    memcpy(out, data, len);
    out[len] = 0;
    assert(strstr(out, "\"action\":\"attachmentShare\"") && strstr(out, "\"outcome\":\"denied\""));
    assert(!strstr(out, "fixture.bin") && !strstr(out, "AAEC/w=="));
    *(int *)context += 1;
}
static int32_t append_pass(ChainAuditStore *db, const char *actor, const char *operation,
                           const char *item, const char *tool) {
    char event[512];
    int len = snprintf(event, sizeof(event),
        "{\"id\":\"00000000-1111-4111-8111-111111111111\",\"time\":\"2026-01-02T03:04:05Z\","
        "\"actor\":\"%s\",\"operation\":\"%s\",\"itemID\":%s,\"outcome\":\"started\","
        "\"requestID\":\"00000000-2222-4222-8222-222222222222\"}", actor, operation, item);
    assert(len > 0 && (size_t)len < sizeof(event));
    return chain_audit_append_chainpass(db, (const uint8_t *)event, (size_t)len,
        (const uint8_t *)tool, strlen(tool));
}
static void pass_page(void *context, const uint8_t *data, size_t len) {
    char out[4096];
    assert(len < sizeof(out));
    memcpy(out, data, len);
    out[len] = 0;
    assert(strstr(out, "\"fields\":[\"chainpass_aws_identity\"]") && strstr(out, "\"grantID\":null"));
    assert(!strstr(out, "chainpass_https_basic") && !strstr(out, "synthetic-private"));
    *(int *)context += 1;
}
int main(int argc, char **argv) {
    assert(argc == 2);
#ifdef CHAIN_TEST_APPLE_PACKAGE
    check_host_sqlite();
#endif
    const uint8_t *dir = (const uint8_t *)argv[1];
    ChainAuditStore *db = NULL;
    assert(chain_audit_open(dir, strlen(argv[1]), vault_id, key, 1, &db) == CHAIN_AUDIT_OK);
    Fixture ctx = {0};
    ChainAuditOwner owner = {&ctx, check, read_item, deliver};
    for (uint32_t p = CHAIN_LIVE_CODE; p <= CHAIN_ATTACHMENT_SHARE; p++) {
        const char *field = p == CHAIN_LIVE_CODE ? "otp" : "file";
        int rc = chain_audit_owner_read(db, &owner, p, item_id, (const uint8_t *)revision,
            strlen(revision), (const uint8_t *)field, strlen(field));
        /* A period can roll over during the synchronous commit. A new display
         * request may fetch the next period. */
        if (p == CHAIN_LIVE_CODE && rc == CHAIN_AUDIT_EXPIRED)
            rc = chain_audit_owner_read(db, &owner, p, item_id, (const uint8_t *)revision,
                strlen(revision), (const uint8_t *)field, strlen(field));
        assert(rc == CHAIN_AUDIT_OK);
    }
    int reads = ctx.reads;
    ctx.locked = 1;
    assert(chain_audit_owner_read(db, &owner, CHAIN_ATTACHMENT_SHARE, item_id, (const uint8_t *)revision,
        strlen(revision), (const uint8_t *)"file", 4) == CHAIN_AUDIT_DENIED);
    assert(ctx.deliveries == 3 && ctx.reads == reads);
    const char *actor = "agent:proof", *op = "authentication", *tool = "chainpass_aws_identity";
    const char *item = "\"02000000-0000-0000-0000-000000000000\"";
    assert(append_pass(db, "human", op, item, tool) == CHAIN_AUDIT_INVALID);
    assert(append_pass(db, actor, "read", item, tool) == CHAIN_AUDIT_INVALID);
    assert(append_pass(db, actor, op, "null", tool) == CHAIN_AUDIT_INVALID);
    assert(append_pass(db, actor, op, item, "synthetic-private") == CHAIN_AUDIT_INVALID);
    assert(append_pass(db, actor, op, item, tool) == CHAIN_AUDIT_OK);
    /* A second append cannot change the original receipt's operation details. */
    assert(append_pass(db, actor, op, item, "chainpass_https_basic") != CHAIN_AUDIT_OK);
    chain_audit_close(db);
    assert(chain_audit_open(dir, strlen(argv[1]), vault_id, key, 0, &db) == CHAIN_AUDIT_OK);
    const char *query = "{\"limit\":1,\"outcome\":\"denied\"}";
    int pages = 0;
    assert(chain_audit_owner_page(db, (const uint8_t *)query, strlen(query), &pages, page) == CHAIN_AUDIT_OK);
    assert(pages == 1);
    query = "{\"limit\":2,\"actor\":\"agent:proof\"}";
    assert(chain_audit_owner_page(db, (const uint8_t *)query, strlen(query), &pages, pass_page) == CHAIN_AUDIT_OK);
    assert(pages == 2);
    chain_audit_close(db);
}
