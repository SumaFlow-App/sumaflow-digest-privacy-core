# Changelog

## 0.3.0

Moves the core to the December 2026 toolchain (Flutter 3.50.4, Dart 3.14,
Riverpod 3.5, flutter_secure_storage 10.3.4) and closes two ways the master key
could be lost.

### Changed

- **Secure storage moves from flutter_secure_storage 9.x to 10.3.4.** 10.x drops
  the deprecated Jetpack Security backend. On the first access after the
  upgrade it re-encrypts the values 9.x stored into its own cipher storage
  (RSA/ECB/OAEP key wrapping, AES-256-GCM values); if that fails it keeps
  reading the old store, so nothing is lost. 10.x is the last line that can
  read what 9.x wrote: 11.x removed those readers, so consuming apps must ship
  a 10.x build before they move to 11.x.
- **`resetOnError` is now explicitly `false`.** 10.x made wipe-on-error the
  default, which would delete the master key, and with it the whole encrypted
  library, after a single transient Keystore failure. A failure now surfaces
  as an error the app can retry.
- `flutter_riverpod` ^3.5.0, `cryptography` ^2.9.0, `cryptography_flutter`
  ^2.3.4, `crypto` ^3.0.8; SDK ^3.14.0. CI runs Flutter 3.50.4.

### Added

- **`MasterKeyManager(storage, hasEncryptedData: …)` fails closed.** When no
  key is stored but the probe reports encrypted data (for example, the
  database file exists), `getOrCreate()` throws
  `MasterKeyUnavailableException` instead of generating a replacement key that
  would leave that data permanently unreadable. Without a probe the old
  behaviour is unchanged.
- **Concurrent first-run callers share one key.** `getOrCreate()` memoizes the
  load, so two callers on a first launch can no longer each generate and write
  a different key. A failed load is not cached, so the next call retries.
- `privacyDataExtractionViolations` and a `requireDataExtractionRules` manifest
  rule (default on): Android 12+ ignores `allowBackup` for device-to-device
  transfer, so the manifest must name data-extraction rules, and
  `privacyManifestTests(dataExtractionRulesPath: …)` checks that the rules
  exclude every storage domain from both cloud backup and device transfer.
- A `requireDatatransportUploadRemoved` manifest rule (default on). ML Kit and
  Play Billing log usage and diagnostics through Google's datatransport
  runtime, which uploads them to firebaselogging.googleapis.com from the app's
  own process. The manifest must remove the runtime's upload backend
  (`kDatatransportUploadBackend`, with `tools:node="remove"`) so the batches
  are dropped on the device instead.
- A `requireEmojiFontDownloadRemoved` manifest rule (default on). AppCompat
  pulls in AndroidX emoji2, whose startup initializer asks Google Play services
  for the downloadable emoji font; Play services then downloads about 2.9 MB
  over the network for the app at first launch, before the user has done
  anything. A Flutter app draws text with its own fonts and never uses that
  font. The manifest must remove `kEmojiCompatInitializer` from
  `androidx.startup.InitializationProvider` (with `tools:node="remove"`).
  Removals written only inside comments no longer count for either meta-data
  rule.

### Fixed

- **A forbidden permission is judged by its `<uses-permission>` element, not by
  any mention of its name.** An element carrying `tools:node="remove"` (either
  attribute order) is the way an app strips a permission a plugin adds to the
  merged manifest, and now passes; before, it failed the check, so apps had no
  passing way to remove one. Comments no longer count, and
  `<uses-permission-sdk-23>` declarations now do. (Digest needs this to strip
  the camera plugin's RECORD_AUDIO, which only video recording uses.)

## 0.2.0

Catches the audit artifact up with what the Digest app actually enforces. The
app had grown a hand-rolled privacy gate that was *stricter* than the published
core — which is the wrong way round for a repo whose purpose is letting outsiders
verify the contract. Everything the app checks now lives here.

### Added

- `privacySourceScanTests` / `privacySourceScanViolations`
  (`testing.dart`) — scans the app's own Dart source for networking APIs
  (`package:http/`, `HttpClient(`, sockets, …) and for any `http(s)://` literal
  whose host is not explicitly allowlisted. This is the check that keeps the
  no-cloud claim falsifiable now that INTERNET is legitimately declared for the
  model download: a permission-only audit can no longer tell you whether a new
  endpoint slipped in. A missing source root is reported as a violation rather
  than passing silently.
- `requireBackupDisabled` (default `true`) in `privacyManifestTests` — asserts
  `android:allowBackup="false"`, so the encrypted store and its Keystore-wrapped
  keys cannot be pulled off the device over adb. Android defaults this to `true`,
  so an *omitted* attribute is a violation, not just an enabled one.
- Pure violation functions — `privacyManifestViolations`,
  `privacyTelemetryViolations`, `privacySourceScanViolations` — returning a list
  of human-readable violations. The `test()` wrappers are now thin shells over
  them, which is what makes the rules unit-testable.
- Tests for the assertions themselves: every rule is exercised in both
  directions (compliant fixture passes; fixture breaking that one rule fails).
  25 tests, up from 2.
- CI (`.github/workflows/ci.yml`) — format, analyze, test, on the same pinned
  Flutter version as the consuming app. The repo previously had none, so its own
  test suite never ran automatically.

### Changed

- Network-posture documentation now states the contract precisely instead of
  "one exception": zero outbound calls carry user *content*; the model download
  is the one app-initiated flow; Play Billing carries purchase tokens through
  the platform billing client. The README maps each claim to the check that
  enforces it.
- `PrivacyAssertingHttpOverrides` documents what it structurally cannot see —
  native-layer traffic and platform billing — so a green run is not read as
  covering more than it does.
- The two Android-manifest test cases were merged into one that reports every
  violation at once, rather than failing on whichever rule tripped first.

### Upgrading from 0.1.0

`requireBackupDisabled` defaults to `true`, so a consumer without
`android:allowBackup="false"` will newly fail. That is the intended behaviour;
pass `requireBackupDisabled: false` only with a documented reason.

## 0.1.0

Initial extraction: master key + HKDF subkeys, AES-256-GCM file encryption,
content hashing, the shared Keystore secure-storage config, and the first
manifest/pubspec regression tests.
