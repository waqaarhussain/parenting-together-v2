# Parenting Together native local edition (2.1.2)

This version replaces the iOS web wrapper with an actual SwiftUI application for iPhone and iPad. It does not contact the hosted site, ask for ChatGPT or parent credentials, or contain WebKit. The original website and original repository are untouched. The existing v2 PWA is unchanged.

## Native interface

The native interface follows the original PWA: its light and dark palette, purple and teal accents, rounded cards, Home dashboard, seven-item mobile navigation, tablet sidebar, month calendar and compact record panels. It remains SwiftUI with local records only. The native layout uses the PWA as its visual reference: a full-height Messages screen with a local-entry composer, square Home metrics, a tall month calendar with compact two-column quick event fields, an inline rule form, and a full-width Evidence screen with date-range communication-log PDF export. The Messages screen is explicitly a personal communication log, not a co-parent messenger; local entries are editable and are not sent. The account menu gives direct access to expenses, children and settings. Rule values are local reference information, not remotely enforced agreements. Existing encrypted local records remain compatible.

## Included
- Device Face ID / device passcode unlock, mandatory on opening and returning after backgrounding, with private switcher cover.
- AES-256-GCM encrypted device-local vault; its key is stored in Keychain with user-presence access control and WhenPasscodeSetThisDeviceOnly. No cloud backup, account registration, network API, or sync. If the key is unavailable, existing ciphertext is not overwritten.
- Today dashboard, calendar, recurring events, handovers, child profiles, decisions, expense status and totals, communication log, agreements, notes, and private full-text search.
- Local calendar/handover notifications if enabled by the user. Up to 60 forthcoming alerts over the next 60 days are scheduled on unlock and changes. Open the app periodically to renew later reminders. Lock-screen content is intentionally generic.
- Import a receipt from Photos or Files (image/PDF, individual attachments up to 8 MiB); encrypted storage and native preview. Export one record or a date range of local communication entries as a plaintext PDF only after explicit confirmation; the PDF does not include attachment contents. Native iOS share sheet.
- Local append-only change-history records (not independently verified evidence); system/light/dark appearance, iPhone/iPad layouts.

## Limitations
This is a new local-only vault. Existing PWA family records are not copied, deleted, or imported. This build retains the iOS bundle identifier so the signer can install it as an update when compatible, but does not read previous web data. Removing the app or device passcode, changing signing identity, or losing the device may lose the local vault. Keep critical information separately; encrypted backup, transfer and recovery are not implemented in this preview. No co-parent messaging or sync, authentication accounts, remote/APNs pushes, read receipts, or shared invitations; communication is a local record of events only. CloudKit and multi-parent sharing are a future explicit design/migration step after the required developer capabilities are available. A physical device test is necessary for Face ID, key persistence, notification delivery and receipt import after signing.

## Build
The existing macOS GitHub Actions workflow builds the unsigned native app for device arm64 with Xcode. Download the workflow IPA and sign using your own authorised signer/Apple account. No paid capabilities or external dependencies are used. Local test: launch, authenticate, create an event and reminder, attach a receipt, lock/reopen, check saved records, and verify a local reminder when the phone is locked. Verify an update and profile refresh with disposable test records before using important family records.
