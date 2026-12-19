# iPhone and iPad test app

The initial iOS client is an unsigned ARM64 UIKit app with a persistent WKWebView for the existing v2 Site. It uses the same v2 accounts, same-origin APIs and browser vault encryption. It has no VPS dependency and does not modify the existing website or its audience. The hosted Site's private access policy still applies. A ChatGPT sign-in may be required inside the web view. Embedded authentication, QR camera, receipt sharing and printing must be tested on a real device.

## Build

On a Mac with Xcode, run `bash ios/build-ipa.sh` from the repository root. GitHub Actions also builds the unsigned IPA when iOS source changes. Download the artifact and extract the IPA. Use your own trusted sideload signing tool to sign and install it on a registered device. The unsigned file cannot be installed directly or submitted to the App Store. The project targets iOS 16+ for iPhone and iPad.

The app has no bundled credentials, platform bypass token, provisioning profile, Apple signing private key, CloudKit entitlements or notification service. The WKWebView has its own cookie and local vault storage, separate from Safari. Sign in normally and unlock with your vault password if necessary. The test client loads live hosted code, is not a fully native sync or encryption rewrite, and does not yet qualify as an App Store-ready distribution. Background push and iCloud/CloudKit are still future work.
