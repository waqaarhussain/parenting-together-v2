# Storage and future iOS integration

## Current data path

The browser keeps the family key wrapped by a non-extractable device-local CryptoKey in IndexedDB. A separate password-wrapped envelope supports replacement devices. The browser encrypts protected fields and receipt bytes, then calls the same-origin API. The Worker authenticates the parent session, derives family membership from the database and restricts every family query to that membership. It cannot decrypt protected content with the stored envelope alone.

The Worker stores relational metadata and ciphertext in D1. Receipt object paths are scoped by family in R2; possession of a filename grants no access. Every receipt download is authorized through the expense row and the signed-in family. The browser decrypts the bytes after download.

Client-side search works over decrypted records. Calendar scheduling fields stay in plaintext for range filtering, recurrence and in-app reminders. Notification bodies can contain encrypted record text; keys and decrypted previews are not included in the sync protocol.

## Sync

`GET /api/sync` returns a revision derived from the authorized family's audit position, read receipts, active typing state and the requesting parent's unread notifications. The client checks it every 2.5 seconds while visible. It fetches the current authorized encrypted records when that revision changes, plus a full refresh at least every 15 seconds for reminders. Requests stop when the page is hidden; foregrounding starts a fresh check. This is not an always-running background connection or APNs push service.

The original PostgreSQL LISTEN/SSE transport is replaced, while the application-facing record routes remain familiar. Audit and message inserts are transactional. Message appends use a compare-and-swap on the family chain head to preserve ordering under concurrent requests. A single-use invitation claim, family switch and new vault envelope are committed as one database batch.

## Future CloudKit adapter

CloudKit should be added behind an explicit storage/sync boundary. Do not assume that a private iCloud database shared by one parent has the same ownership and retention properties as the current family database. Before migration, decide how each parent's evidence remains available after a share is revoked or an owner deletes records.

Use app-layer encryption for shared content rather than treating all iCloud storage as unconditional end-to-end encryption. Keep wrapping/recovery, authorized sharing and record signing as separate responsibilities. Test separate Apple accounts, same-account multiple devices, concurrent changes, offline reconciliation, revoked sharing and recovery before retiring the managed backend.

No Apple developer credentials, CloudKit container, API token, signing certificate or provisioning profile is part of this repository. No original VPS data was migrated.
