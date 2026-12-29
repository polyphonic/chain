#ifndef CHAIN_RUST_ENGINE_H
#define CHAIN_RUST_ENGINE_H
#include <stddef.h>
#include <stdint.h>

uint32_t chain_engine_abi_version(void);
/* Owner wire version and vocabulary, independent of engine ABI and MCP.
 * Index from zero, mutating 0/1; NULL ends a list. length receives byte count.
 * Returned immutable UTF-8 bytes live for the lifetime of the library.
 * Use initialize on the actual owner session to negotiate available methods. */
uint32_t chain_engine_owner_protocol_version(void);
const uint8_t *chain_engine_owner_method(uint32_t mutating, size_t index, size_t *length);
/* ABI v1. Status: 0 success, 1 invalid input, 2 internal failure.
 * algorithm: 1 SHA1, 2 SHA256, 3 SHA512. Input is a decoded 10..640-byte key.
 * Caller retains all memory. key must remain readable for key_len bytes;
 * output must be an aligned writable uint32_t, disjoint from key.
 * No concurrent mutation, retained pointers, callbacks or storage access.
 * output is cleared on failure when non-null. */
uint32_t chain_engine_totp(const uint8_t *key, size_t key_len, double seconds,
                           uint32_t period, uint32_t digits, uint32_t algorithm,
                           uint32_t *output);
/* Additive ABI v1 policy operations. Category IDs 1..12 follow the documented
 * mapping in policy.rs; field types: 1 Text, 2 Password, 3 MFA, 4 Number,
 * 5 Attachment. No credential values are passed or retained.
 * Unknown category: denied; unknown field flags: concealed and denied.
 * Field flags bits: 0 concealed, 1 agent readable. */
uint32_t chain_engine_category_readable(uint32_t category);
uint32_t chain_engine_field_flags(uint32_t kind);
/* key/value: readable UTF-8 bytes for length, no concurrent modification.
 * Length is bounded to 1..64 before dereference. Field type returns 0 on
 * invalid input; explicit_type 0 selects the default. Agent returns 0/1. */
uint32_t chain_engine_field_type(uint32_t category, const uint8_t *key,
                                size_t length, uint32_t explicit_type);
uint32_t chain_engine_valid_agent(const uint8_t *value, size_t length);
/* Additive ABI v1 record operations (no storage or clock access).
 * operation: 1 decode item, 2 validate, 3 validate mutation, 4 validate restored,
 * 5 revision token (summary JSON), 6 favorite, 7 folder catalog, 8 trash marker,
 * 9 otpauth URI, 10 website, 11 CSV import ("<format>\n" + raw bytes),
 * 12 interchange record, 13 search query check, 14 search match, 15 wallet phrase assessment, 16 owner record edit
 * 17 generate credential (OS randomness), 18 render OTP profile URI, 19 generate OTP code.
 * 70 owner record lifecycle, 71 Wi-Fi QR payload, 72 local password health.
 * 83 portable suggested attachment filename (UTF-8 stored name in, UTF-8 safe leaf out).
 * 84 password strength, 85 password CSV drafts, 86 login fields, 87 AutoFill identity,
 * 88 AutoFill host, 89 AutoFill selection, 90 passkey attestation, 91 passkey assertion.
 * 92 item grant editor projection, 93 replacement plan, 94 final confirmation, 95 grant targets.
 * 96 recovery manifest validation, 97 owner-only Credential Exchange login comparison key.
 * 98 owner library hint for a secure note (item JSON in, collection or empty UTF-8 out).
 * 100 owner key backup (label, path and attachment strings in, private record JSON out),
 * 101 password CSV review (active drafts, skipped rows and ignored field count).
 * Authorization operations (JSON requests; grants carry wire JSON plus exact
 * issuedAt/expiresAt seconds): 20 grant decode, 21 grant valid, 22 grant
 * create, 23 permitted, 24 visible, 25 read grant, 26 disclosure, 27 preview,
 * 28 revocation plan, 29 approval limiter, 30 authorization time, 31 session
 * expiry, 32 session limits, 33 lock reason (text), 34 audit digest, 35 audit
 * query. Decisions only: no storage, prompts, clocks or audit I/O.
 * input: readable for input_length bytes (at most 20 MiB). output: caller-owned,
 * writable for output_capacity bytes, disjoint from input; *output_length receives
 * the result length (also when status 3 reports a short buffer). On any non-zero
 * status the output buffer is zeroed and never partially filled.
 * Status: 0 ok, 1 invalid request, 2 internal failure, 3 output too small,
 * 16 invalidInput, 17 unsupported, 18 conflict, 19 notFound, 20 expired,
 * 21 denied, 22 rateLimited. */
uint32_t chain_engine_record(uint32_t operation, const uint8_t *input,
                             size_t input_length, uint8_t *output,
                             size_t output_capacity, size_t *output_length);
#endif
