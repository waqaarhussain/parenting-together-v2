# Parenting Together v2

A separate rebuild of [Parenting Together](https://github.com/waqaarhussain/parenting-together) for iPhone and iPad testing through an installable PWA. The original app and VPS are unchanged. This repository starts with a new, empty database; it does not import or modify the original accounts or records.

## What works

- Separate parent accounts, persistent login and single-use encrypted family invitations.
- Two parents share messages, read receipts, typing status, child profiles, calendar events, handovers, decisions, expenses, receipts and agreement rules.
- A parent can also sign in on another device and unlock the same family using their vault password.
- Family text and receipts are encrypted by the browser with AES-256-GCM before upload. Search, decryption and message printing/PDF export stay in the browser.
- Server-enforced immutable message/audit rows and an ordered SHA-256 message chain. Concurrent sends use an atomic conditional append.
- Recurring calendar dates, timezones, in-app reminders, themes and installable app shell.
- Foreground sync checks every 2.5 seconds. Reopening or reconnecting refreshes current data. Background lock-screen push notifications are not implemented.

## Hosting

OpenAI Sites hosts the PWA and a Cloudflare Worker backend. Managed D1 stores accounts, sessions, metadata and ciphertext. Managed R2 stores encrypted receipts. There is no user-managed VPS, PostgreSQL service, public database port or Caddy installation.

The test Site is private to its owner. The hosting platform may ask for ChatGPT sign-in before showing the app; inside the app, use the separate parent email/password accounts. For testing two parent profiles yourself, open the Site on both devices using your authorized ChatGPT identity, then use Parent A inside one app and Parent B inside the other. Another real person's ChatGPT identity needs an explicit Site viewer grant before it can open this private test Site. Do not share your ChatGPT credentials.

The existing app's parent-account login is retained so two app profiles can be tested independently behind the private hosting boundary. Sessions are random server-side tokens in Secure, HttpOnly, SameSite cookies. Writes require CSRF tokens and same-origin requests. Login attempts are rate-limited. Authentication passwords use salted PBKDF2-SHA256 with 100,000 iterations, within the Worker WebCrypto limit. Vault passwords use the original browser-side PBKDF2-SHA256 with 600,000 iterations; vault secrets are never submitted to the backend.

## Test on iPhone or iPad

1. Open the published Site in Safari, then use Share > Add to Home Screen.
2. Create Parent A on device one and Parent B on device two. These are new v2 accounts.
3. On Parent A's Home screen choose **Connect co-parent**. Send the complete invite code privately to device two.
4. In Parent B's app enter or scan that code. Both profiles now use the same encrypted family key, wrapped separately by each parent's own vault password.
5. Send messages, add events and respond to requests. Changes refresh while the apps are open. Keep each parent's vault password safe for replacement devices.

Offline, the PWA can open its cached shell but requires a connection to load or save family records. API responses and decrypted family content are not stored in the service-worker cache. Safari and an installed PWA can keep separate cookies and device key stores.

## Development and verification

Requires Node 22.13 or newer. No npm dependencies are required.

```sh
npm test
npm run build
npm run validate
npm run dev
```

`npm run dev` uses a local SQLite database and local encrypted receipt directory under ignored `.local/`. It is a QA server, not the production backend. Production uses managed D1/R2 and the versioned SQL migrations in `drizzle/`.

The integration suite exercises the actual Worker handlers and browser encryption code using independent cookie sessions. It checks two-parent sharing, same-parent multiple-device login, family isolation, CSRF, refusal of plaintext content, encrypted receipt access, concurrent message-chain appends, simultaneous single-use invite claims and month-end recurrence. Browser QA additionally covers registration and an encrypted message round trip.

## Privacy and evidence limits

Account names/emails, calendar scheduling fields, amounts, statuses and operational timestamps remain server-visible. Messages, protected family text and receipt bytes are ciphertext. A browser client served by a hosting operator can be changed by that operator; encryption alone is not proof against a malicious client update. A reviewed signed native client is a later step.

Message chains detect inconsistent changes; they do not independently prove authorship, guarantee legal admissibility or prevent the infrastructure operator from rewriting a complete history. Family keys are shared between the two authorized parents; this version does not provide per-device cryptographic signing or automatic key rotation.

## Later iOS work

An unsigned iPhone/iPad test wrapper is available under [ios/](ios/README.md), with reproducible macOS CI builds. It retains the live hosted v2 frontend, APIs and browser vault encryption. Apple CloudKit integration, signed distribution, TestFlight and App Store distribution remain future work. CloudKit would replace the hosted storage/sync adapter and requires explicit data/key migration plus new sharing and conflict-resolution tests. An IPA wrapper by itself would continue using the current hosted backend. See [docs/architecture.md](docs/architecture.md).
