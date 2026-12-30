#ifndef CHAIN_DOCUMENT_H
#define CHAIN_DOCUMENT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct ChainDocument ChainDocument;
typedef struct ChainDocumentUnlock ChainDocumentUnlock;
typedef struct ChainDocumentBinding ChainDocumentBinding;
typedef struct ChainDocumentEdit ChainDocumentEdit;
typedef struct ChainCodes ChainCodes;
typedef void (*ChainReceiveJSON)(void *, const uint8_t *, size_t);
// Synchronous registration metadata only. Returns aliases for supplied IDs.
bool chain_document_vault_aliases(const char *directory, const char *request, void *, ChainReceiveJSON);
#ifdef __APPLE__
// Bitwarden password-protected JSON only. Output must hold 32 bytes.
bool chain_document_import_argon2id(const uint8_t *password, size_t length, const char *encoded_salt,
                           uint32_t iterations, uint32_t memory_mib, uint32_t lanes, uint8_t *output);
// Signed CLI only. Verify the terminal parent before supplying the App Group root.
bool chain_document_serve_history(const char *root);
#endif
// Device-local Rust catalog. The provider path refers to the actual selected vault.
ChainDocumentBinding *chain_document_bind(const ChainDocument *, const char *catalog_directory, const char *provider_path);
ChainDocumentBinding *chain_document_bind_checked(const ChainDocument *, const char *catalog_directory, const char *provider_path, uint8_t failed_history[16]);
// Open a replacement working copy for the same registered provider and root.
// The caller owns both documents and keeps the original binding.
// On failure, retry is true only for a temporary I/O failure.
ChainDocument *chain_document_reopen(const ChainDocumentBinding *, const ChainDocument *, const char *working_path, const char *provider_path, bool *retry);
void chain_document_unbind(ChainDocumentBinding *);
void chain_document_catalog_id(const ChainDocumentBinding *, void *, ChainReceiveJSON);
bool chain_document_backup_id(const ChainDocumentBinding *, void *, ChainReceiveJSON);
bool chain_document_grants(const ChainDocumentBinding *, const ChainDocument *, void *, ChainReceiveJSON);
bool chain_document_activity(const ChainDocumentBinding *, const ChainDocument *, void *, ChainReceiveJSON);
bool chain_document_backup_eligible(const ChainDocument *);
#ifdef __APPLE__
// Opaque UTF-8 polling hint, never authorization to read or change permissions.
bool chain_document_grant_stamp(const ChainDocumentBinding *, void *, ChainReceiveJSON);
bool chain_document_activity_page(const ChainDocumentBinding *, const ChainDocument *, double time, int64_t sequence, const char *portable_id, void *, ChainReceiveJSON);
bool chain_document_history_batch(const ChainDocumentBinding *, const ChainDocument *, int64_t after, int64_t end, void *, ChainReceiveJSON);
#endif
// The synchronous callback may only read the same session. Keep its result private
// until this call confirms completion audit and the unchanged provider ciphertext.
bool chain_document_authorized_read(const ChainDocumentBinding *, const ChainDocument *, const char *optional_id,
                                    void *context, bool (*read)(void *));
// 0: ordinary read, 1: attachment preview, 2: attachment share. Attachments require an item ID.
bool chain_document_authorized_read_for(const ChainDocumentBinding *, const ChainDocument *, const char *optional_id,
                                        uint8_t purpose, void *context, bool (*read)(void *));
// Owner only. A code session outlives its document, but fails on changes to
// the registered provider image. Serialize reads, coordinate and close once.
ChainCodes *chain_document_codes(const ChainDocumentBinding *, const ChainDocument *, void *, ChainReceiveJSON);
bool chain_document_codes_current(const ChainCodes *, const char *id, void *, ChainReceiveJSON);
bool chain_document_native_code(const ChainDocumentBinding *, const ChainDocument *, const char *id,
                                void *, ChainReceiveJSON);
void chain_document_codes_close(ChainCodes *);
bool chain_document_replace_grants(const ChainDocumentBinding *, const ChainDocument *, const char *id, const char *revision,
                                   const uint8_t *review, size_t length);
// Hold this device's permission lock across working-image save and provider installation.
ChainDocumentEdit *chain_document_begin_edit(const ChainDocumentBinding *, const ChainDocument *);
bool chain_document_finish_edit(ChainDocumentEdit *, const ChainDocument *, bool merged);
void chain_document_end_edit(ChainDocumentEdit *);
// All calls are synchronous. The owner serializes access and closes the handle once.
// Paths refer to private encrypted working copies. The host coordinates provider URLs.
// Strings are UTF-8. Password lengths are explicit (no C-string truncation).
ChainDocument *chain_document_open(const char *path, bool create, const uint8_t *password,
                                   size_t length, const char *optional_key_file);
// Slot 0 disables challenge-response. A requested slot (1 or 2) never falls back.
ChainDocument *chain_document_open_named(const char *path, bool create, const uint8_t *password,
                                        size_t length, const char *optional_key_file,
                                        const char *name, uint8_t slot);
#ifdef __APPLE__
// Owner app only. Supply a process-lifetime function (no context). Called
// synchronously during open, save and factor checks until the document closes.
// Solve one or two consecutive 32-byte seeds on the SAME tag, in order.
// Fill 20 bytes per seed. No pointer may escape the callback. False cancels.
typedef bool (*ChainDocumentChallenge)(uint8_t slot, const uint8_t *seeds, size_t count, uint8_t *responses);
ChainDocument *chain_document_open_challenged(const char *path, bool create, const uint8_t *password,
                                             size_t length, const char *optional_key_file,
                                             const char *name, uint8_t slot, ChainDocumentChallenge respond);
#endif
// Owner only. Edits affect the working image until the normal coordinated save.
bool chain_document_properties(const ChainDocument *, void *context, ChainReceiveJSON);
bool chain_document_set_properties(ChainDocument *, const char *name, const char *description);
// Verify the existing password against the authenticated image. Retain every other factor.
bool chain_document_change_password(ChainDocument *, const uint8_t *current, size_t current_length,
                                    const uint8_t *replacement, size_t replacement_length);
// Metadata only. The callback borrows a UTF-8 JSON array until it returns.
// Rows: id, title, revision (password edits only), recordRevision, category, favorite, groupID, linkedLoginID.
// An unsupported row has no recordRevision. Use the reviewed revision for mutations.
bool chain_document_list(const ChainDocument *, void *context,
                         void (*receive)(void *, const uint8_t *, size_t));
// Owner wallet only. Borrow one supported record at the reviewed revision; the callback
// must consume the bytes synchronously. The metadata list above never includes secrets.
bool chain_document_wallet_read(const ChainDocument *, const char *id, const char *revision,
                                void *context, void (*receive)(void *, const uint8_t *, size_t));
// Inside an authorized owner read. Only unbound custom strings from extraNames.
bool chain_document_extra_value(const ChainDocument *, const char *id, const char *revision,
                                const char *name, void *context, ChainReceiveJSON);
bool chain_document_login_attachment(const ChainDocument *, const char *id, const char *revision,
                                     const char *name, void *context, ChainReceiveJSON);
// Borrow one binary separately from its bounded record. Neither call saves to disk.
bool chain_document_write_file(ChainDocument *, const char *id, const char *revision,
                               const uint8_t *record, size_t length, const uint8_t *data, size_t size);
bool chain_document_change_attachment(ChainDocument *, const char *id, const char *revision,
                                      const char *name, const uint8_t *data, size_t size, bool remove);
// Authenticated root UUID used to bind a provider request to a particular document.
bool chain_document_identity(const ChainDocument *, void *context, void (*receive)(void *, const uint8_t *, size_t));
// A nil revision inserts the caller's UUID; a replacement requires its exact revision.
bool chain_document_wallet_write(ChainDocument *, const char *id, const char *revision,
                                 const uint8_t *record, size_t length);
// Native groups excluding the root/recycle bin. A nil destination means the root.
bool chain_document_groups(const ChainDocument *, void *context, void (*receive)(void *, const uint8_t *, size_t));
// Complete ordered list of {id,symbol,color}. Preserved in encrypted database custom data.
bool chain_document_set_group_layout(ChainDocument *, const uint8_t *groups, size_t length);
bool chain_document_group_change(ChainDocument *, const char *action, const char *id, const char *name);
bool chain_document_create_subgroup(ChainDocument *, const char *parent, const char *id, const char *name);
bool chain_document_assign_group(ChainDocument *, const char *id, const char *revision, const char *destination);
bool chain_document_add(ChainDocument *, const char *title, const char *username,
                        const uint8_t *password, size_t length);
bool chain_document_edit(ChainDocument *, const char *id, const char *revision,
                         const uint8_t *password, size_t length);
bool chain_document_rename(ChainDocument *, const char *id, const char *revision, const char *title);
// action is favorite.add, favorite.remove, trash.move or trash.restore. Save after success.
bool chain_document_transition(ChainDocument *, const char *id, const char *revision, const char *action);
// Change the reviewed authenticator's login link. NULL keeps it as a standalone record.
bool chain_document_link_otp(ChainDocument *, const char *otp_id, const char *otp_revision, const char *login_id);
// Public form metadata only: JSON array of {name,required,initial} for the category.
bool chain_document_fields(const char *category, void *context, void (*receive)(void *, const uint8_t *, size_t));
// Write a typed owner's form. id and revision must both be NULL for creation, or both
// supplied for an edit. fields is a UTF-8 JSON object of name/string pairs (max 1 MiB).
// Unsubmitted fields, their types, tags and metadata are retained. Save after success.
bool chain_document_write_fields(ChainDocument *, const char *id, const char *revision, const char *category,
                                 const char *title, const uint8_t *fields, size_t length);
// Stage missing native groups and Chain metadata for an authenticated owner.
// Persist only if changed, with the same source checks as any other edit.
bool chain_document_prepare_library(ChainDocument *, bool *changed);
bool chain_document_save(ChainDocument *);
// Three authenticated images of one database. Never overwrites an input.
ChainDocument *chain_document_merge(const ChainDocument *, const char *base,
                                    const char *other, const char *destination);
void chain_document_close(ChainDocument *);
// Optional, device-backed enrollment for this session. Reopening still needs any key file.
ChainDocumentUnlock *chain_document_enroll(const ChainDocument *, const uint8_t *password, size_t length);
ChainDocument *chain_document_quick_open(const ChainDocumentUnlock *, const char *path, const char *optional_key_file);
void chain_document_forget(ChainDocumentUnlock *);
#ifdef __cplusplus
}
#endif
#endif
