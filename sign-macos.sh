#!/bin/bash
set -e -o pipefail
export LC_ALL=C

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

is_macho_runtime() {
  local f="${1-}" magic
  local LC_ALL=C; export LC_ALL
  [ -n "$f" ] && [ -f "$f" ] && [ ! -L "$f" ] || return 1
  magic=$(/usr/bin/od -An -tx1 -N4 -v "$f" 2>/dev/null | /usr/bin/tr -d '[:space:]')
  case "$magic" in
    feedface|cefaedfe|feedfacf|cffaedfe|cafebabe|bebafeca|cafebabf|bfbafeca) ;;
    *) return 1 ;;
  esac
  /usr/bin/otool -hv "$f" 2>/dev/null | /usr/bin/awk '$5 ~ /^(EXECUTE|DYLIB|BUNDLE)$/ { f=1 } END { exit f ? 0 : 1 }'
}

: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
: "${VERSION:?VERSION is required}"
: "${APP_BUNDLE:?APP_BUNDLE is required}"
: "${ENTITLEMENTS:?ENTITLEMENTS is required}"
: "${MACOS_CERT_APP_P12_BASE64:?MACOS_CERT_APP_P12_BASE64 is required}"
: "${MACOS_CERT_INSTALLER_P12_BASE64:?MACOS_CERT_INSTALLER_P12_BASE64 is required}"
: "${MACOS_CERT_P12_PASSWORD:?MACOS_CERT_P12_PASSWORD is required}"
: "${APPLE_TEAM_ID:?APPLE_TEAM_ID is required}"
: "${APPLE_API_KEY_P8_BASE64:?APPLE_API_KEY_P8_BASE64 is required}"
: "${APPLE_API_KEY_ID:?APPLE_API_KEY_ID is required}"
: "${APPLE_API_ISSUER_ID:?APPLE_API_ISSUER_ID is required}"

SIGNED_DIR="${SIGNED_DIR:-$RUNNER_TEMP/signed}"
PKG_BASENAME="Rigwell-${VERSION}-arm64.pkg"
SIGNED_PKG="$SIGNED_DIR/$PKG_BASENAME"

APP_IDENTITY="Developer ID Application: SCOTT GREGORY CONVERSE (${APPLE_TEAM_ID})"
INSTALLER_IDENTITY="Developer ID Installer: SCOTT GREGORY CONVERSE (${APPLE_TEAM_ID})"

[ -d "$APP_BUNDLE" ] || fail "Rigwell.app not found: $APP_BUNDLE"
[ -f "$ENTITLEMENTS" ] || fail "entitlements.mac.plist not found: $ENTITLEMENTS"

umask 077
WORK_DIR="$(mktemp -d "$RUNNER_TEMP/rigwell-sign.XXXXXX")"
ORIGINAL_SEARCH_LIST=()
SEARCH_LIST_CHANGED=0
KEYCHAIN=""

cleanup() {
  set +e
  if [ "$SEARCH_LIST_CHANGED" -eq 1 ]; then
    if [ "${#ORIGINAL_SEARCH_LIST[@]}" -gt 0 ]; then
      security list-keychains -d user -s "${ORIGINAL_SEARCH_LIST[@]}" >/dev/null 2>&1
    fi
  fi
  if [ -n "$KEYCHAIN" ] && [ -e "$KEYCHAIN" ]; then
    security delete-keychain "$KEYCHAIN" >/dev/null 2>&1
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

save_user_search_list() {
  local line
  while IFS= read -r line; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in
      '"'*'"')
        line="${line#'"'}"
        line="${line%'"'}"
        ;;
    esac
    if [ -n "$line" ]; then
      ORIGINAL_SEARCH_LIST+=("$line")
    fi
  done < <(security list-keychains -d user)
}

# A. Keychain setup
APP_P12="$WORK_DIR/app.p12"
INSTALLER_P12="$WORK_DIR/installer.p12"
API_KEY_P8="$WORK_DIR/AuthKey.p8"

printf '%s' "$MACOS_CERT_APP_P12_BASE64" | base64 -D > "$APP_P12"
printf '%s' "$MACOS_CERT_INSTALLER_P12_BASE64" | base64 -D > "$INSTALLER_P12"
printf '%s' "$APPLE_API_KEY_P8_BASE64" | base64 -D > "$API_KEY_P8"
chmod 600 "$APP_P12" "$INSTALLER_P12" "$API_KEY_P8"

KEYCHAIN_PASSWORD="$(openssl rand -hex 32)"
KEYCHAIN="$WORK_DIR/rigwell-signing-$(openssl rand -hex 8).keychain-db"
security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security set-keychain-settings -lut 21600 "$KEYCHAIN"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"

security import "$APP_P12" -k "$KEYCHAIN" -P "$MACOS_CERT_P12_PASSWORD" -T /usr/bin/codesign -T /usr/bin/productsign -T /usr/bin/productbuild
security import "$INSTALLER_P12" -k "$KEYCHAIN" -P "$MACOS_CERT_P12_PASSWORD" -T /usr/bin/codesign -T /usr/bin/productsign -T /usr/bin/productbuild
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN" >/dev/null

save_user_search_list
security list-keychains -d user -s "$KEYCHAIN" "${ORIGINAL_SEARCH_LIST[@]}" >/dev/null
SEARCH_LIST_CHANGED=1

security find-identity -v -p codesigning "$KEYCHAIN" | grep -F -- "$APP_IDENTITY" >/dev/null || fail "missing Developer ID Application identity"
security find-identity -v "$KEYCHAIN" | grep -F -- "$INSTALLER_IDENTITY" >/dev/null || fail "missing Developer ID Installer identity"

umask 022

# Copy app bundle into work dir so we sign cleanly
SIGN_APP="$WORK_DIR/Rigwell.app"
ditto "$APP_BUNDLE" "$SIGN_APP"

# Remove any stale extended attributes / quarantine flags
xattr -cr "$SIGN_APP" || true

is_macho_execute() {
  local f="${1-}"
  /usr/bin/otool -hv "$f" 2>/dev/null | /usr/bin/awk '$5 == "EXECUTE" { f=1 } END { exit f ? 0 : 1 }'
}

sign_target() {
  local target="$1"
  local use_entitlements="${2:-0}"
  if [ "$use_entitlements" -eq 1 ]; then
    codesign --force --options runtime --timestamp \
      --entitlements "$ENTITLEMENTS" \
      --sign "$APP_IDENTITY" \
      --keychain "$KEYCHAIN" \
      "$target"
  else
    codesign --force --options runtime --timestamp \
      --sign "$APP_IDENTITY" \
      --keychain "$KEYCHAIN" \
      "$target"
  fi
}

verify_macho_signature() {
  local path="$1"
  local info
  if ! codesign --verify --strict --verbose=2 "$path" >/dev/null 2>&1; then
    echo "FAIL verify: $path" >&2
    return 1
  fi
  info="$(codesign -dv --verbose=4 "$path" 2>&1)"
  if ! printf '%s' "$info" | grep -F -- "Authority=$APP_IDENTITY" >/dev/null; then
    echo "FAIL authority: $path" >&2
    return 1
  fi
  if ! printf '%s' "$info" | grep -F -- "TeamIdentifier=$APPLE_TEAM_ID" >/dev/null; then
    echo "FAIL team: $path" >&2
    return 1
  fi
  if ! printf '%s' "$info" | grep -F -- "Timestamp=" >/dev/null; then
    echo "FAIL timestamp: $path" >&2
    return 1
  fi
  return 0
}

# D1. Sign inside-out: every Mach-O file first
while IFS= read -r -d '' file_path; do
  if is_macho_runtime "$file_path"; then
    if is_macho_execute "$file_path"; then
      sign_target "$file_path" 1
    else
      sign_target "$file_path" 0
    fi
  fi
done < <(find "$SIGN_APP" -type f -print0)

# D1. Sign nested bundles (.framework, .bundle, .xpc, .app) deepest-first, excluding top-level SIGN_APP
while IFS= read -r -d '' bundle_path; do
  if [ "$bundle_path" = "$SIGN_APP" ]; then
    continue
  fi
  case "$bundle_path" in
    *.app) sign_target "$bundle_path" 1 ;;
    *)     sign_target "$bundle_path" 0 ;;
  esac
done < <(find "$SIGN_APP" -depth -type d \( -name '*.framework' -o -name '*.bundle' -o -name '*.xpc' -o -name '*.app' \) -print0)

# D1. Sign top-level Rigwell.app last
sign_target "$SIGN_APP" 1

# E. Pre-notarization gate: re-scan every Mach-O in SIGN_APP
MACHO_COUNT=0
FAILED_COUNT=0
while IFS= read -r -d '' file_path; do
  if is_macho_runtime "$file_path"; then
    MACHO_COUNT=$((MACHO_COUNT + 1))
    if ! verify_macho_signature "$file_path"; then
      FAILED_COUNT=$((FAILED_COUNT + 1))
    fi
  fi
done < <(find "$SIGN_APP" -type f -print0)

echo "Pre-notarization gate Mach-O count: $MACHO_COUNT"
[ "$MACHO_COUNT" -gt 0 ] || fail "no Mach-O files found in Rigwell.app"
[ "$FAILED_COUNT" -eq 0 ] || fail "$FAILED_COUNT Mach-O file(s) failed pre-notarization verification"

codesign --verify --deep --strict --verbose=2 "$SIGN_APP" || fail "Rigwell.app deep verification failed"

# F. Package and sign installer .pkg
rm -rf "$SIGNED_DIR"
mkdir -p "$SIGNED_DIR"
productbuild \
  --component "$SIGN_APP" /Applications \
  --sign "$INSTALLER_IDENTITY" \
  --keychain "$KEYCHAIN" \
  --timestamp \
  "$SIGNED_PKG"
[ -f "$SIGNED_PKG" ] || fail "signed .pkg was not created"

# G. Notarize
creds=(--key "$API_KEY_P8" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID")
submit_json=$(xcrun notarytool submit "$SIGNED_PKG" "${creds[@]}" --output-format json) || fail "notarytool submit failed"
submission_id=$(printf '%s' "$submit_json" | jq -er '.id | select(test("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"))') || fail "invalid submission id"
printf 'Submission ID: %s\n' "$submission_id"

wait_rc=0
wait_json=$(xcrun notarytool wait "$submission_id" "${creds[@]}" --timeout 120m --output-format json) || wait_rc=$?
status=$(printf '%s' "${wait_json:-}" | jq -r '.status // empty' 2>/dev/null || true)
if [ "$wait_rc" -ne 0 ] || [ -z "$status" ]; then
  info_json=$(xcrun notarytool info "$submission_id" "${creds[@]}" --output-format json) || fail "notarytool info failed for submission $submission_id"
  status=$(printf '%s' "$info_json" | jq -er '.status') || fail "missing status for submission $submission_id"
fi

if [ "$status" = "Accepted" ]; then
  printf 'Notarization status: "Accepted"\n'
elif [ "$status" = "Invalid" ] || [ "$status" = "Rejected" ]; then
  xcrun notarytool log "$submission_id" "${creds[@]}" || true
  fail "Notarization $status for submission $submission_id"
else
  fail "Notarization status $status for submission $submission_id"
fi

# H. Staple
xcrun stapler staple "$SIGNED_PKG"
xcrun stapler validate "$SIGNED_PKG"

# I. Verify
PKG_SIG_OUTPUT="$(pkgutil --check-signature "$SIGNED_PKG" 2>&1)"
printf '%s\n' "$PKG_SIG_OUTPUT"
printf '%s' "$PKG_SIG_OUTPUT" | grep -F -- "$INSTALLER_IDENTITY" >/dev/null || fail "pkgutil missing expected Installer identity"

SPCTL_OUTPUT="$(spctl -a -vvv -t install "$SIGNED_PKG" 2>&1)"
printf '%s\n' "$SPCTL_OUTPUT"
printf '%s' "$SPCTL_OUTPUT" | grep -F -- "source=Notarized Developer ID" >/dev/null || fail "spctl source is not Notarized Developer ID"

# J. Checksums
( cd "$SIGNED_DIR" && shasum -a 256 "$PKG_BASENAME" ) | tee "$SIGNED_DIR/SHA256SUMS.txt"
