#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
build_dir="$(mktemp -d)"
trap 'rm -rf "$build_dir"' EXIT
mkdir -p "$build_dir/Payload" ios/dist
xcodebuild -project ios/ParentingTogether.xcodeproj \
  -target ParentingTogether -configuration Release -sdk iphoneos \
  ARCHS=arm64 ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO \
  CONFIGURATION_BUILD_DIR="$build_dir/products" \
  CURRENT_PROJECT_VERSION="${GITHUB_RUN_NUMBER:-1}" build
app="$build_dir/products/ParentingTogether.app"
test -x "$app/ParentingTogether"
plutil -lint "$app/Info.plist"
xcrun lipo -archs "$app/ParentingTogether" | grep -w arm64
/usr/libexec/PlistBuddy -c 'Print :UIDeviceFamily' "$app/Info.plist"
test ! -f "$app/embedded.mobileprovision"
ditto "$app" "$build_dir/Payload/ParentingTogether.app"
rm -f ios/dist/Parenting-Together-v2.ipa
(cd "$build_dir" && zip -qry "$OLDPWD/ios/dist/Parenting-Together-v2.ipa" Payload)
unzip -t ios/dist/Parenting-Together-v2.ipa
shasum -a 256 ios/dist/Parenting-Together-v2.ipa
