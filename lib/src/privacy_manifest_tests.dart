// lib/src/privacy_manifest_tests.dart
//
// PRIVACY MANIFEST REGRESSION TEST — TECHSPEC §10.
//
// App-agnostic: every list is a parameter with a sensible default, so any
// SumaFlow app can register the same assertions against its own manifest +
// pubspec. (This is the deliberate generalization of the Minutes core's
// audio-specific version — Digest is a document app and must NOT, for example,
// require RECORD_AUDIO.)
//
// NETWORK POSTURE — the honest contract, stated precisely:
//   * ZERO outbound calls ever carry user content. No document, page image,
//     OCR text, summary, extraction or redaction leaves the device, ever.
//   * The one outbound flow the app itself initiates is the opt-in, Wi-Fi-only,
//     SHA256-verified model download from huggingface.co. It is a download —
//     bytes come in, nothing goes out but the request.
//   * Billing, if the app ships a paid tier, talks to Google Play through the
//     platform's own billing client. It carries purchase tokens, never content,
//     and it is not the app opening a socket.
// These assertions therefore do NOT forbid INTERNET outright; they enforce that,
// if declared, it carries a documented rationale, and that nothing else
// network/sensor-adjacent ever appears. What INTERNET is actually *used* for is
// pinned separately by the source scan — see privacy_source_scan_tests.dart.
//
// The assertion logic lives in pure `*Violations` functions so it is directly
// unit-testable (this package tests each in both directions); the `test()`
// registrations are thin wrappers.

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// Substrings that prove the INTERNET permission's rationale is documented in
/// the manifest (the model-download split). Override per app.
const List<String> kDefaultInternetRationaleMarkers = <String>[
  'huggingface.co',
  'model download',
];

/// Permissions a privacy-first SumaFlow app should never declare. Apps add to
/// this (e.g. a document app forbids RECORD_AUDIO; an audio app would not).
const List<String> kDefaultForbiddenPermissions = <String>[
  'READ_CONTACTS',
  'WRITE_CONTACTS',
  'READ_CALENDAR',
  'WRITE_CALENDAR',
  'ACCESS_FINE_LOCATION',
  'ACCESS_COARSE_LOCATION',
  'ACCESS_BACKGROUND_LOCATION',
  'READ_PHONE_STATE',
  'READ_SMS',
  'ACCESS_WIFI_STATE',
  'CHANGE_WIFI_STATE',
  'CHANGE_NETWORK_STATE',
];

const List<String> kDefaultTelemetryPackages = <String>[
  'firebase_analytics',
  'firebase_crashlytics',
  'mixpanel_flutter',
  'amplitude_flutter',
  'sentry_flutter',
  'segment_analytics_flutter',
  'posthog_flutter',
  'google_analytics',
  'facebook_app_events',
];

/// The meta-data that registers the upload backend (CCT) of Google's
/// datatransport runtime. Libraries such as ML Kit and Play Billing log usage
/// and diagnostics through that runtime, which uploads the batches to
/// firebaselogging.googleapis.com from the app's own process. An app manifest
/// that removes this entry (`tools:node="remove"`) leaves the runtime with no
/// backend, so it drops every batch instead of uploading it; the libraries
/// themselves keep working.
const String kDatatransportUploadBackend =
    'backend:com.google.android.datatransport.cct.CctBackendFactory';

/// androidx.emoji2's startup initializer (arrives with androidx.appcompat).
/// At every app start it asks Google Play services for the downloadable emoji
/// font, which Play services fetches over the network and charges to the app,
/// about 2.9 MB on first launch, before the user does anything. A Flutter app
/// draws text with its own fonts and never uses it. Removing this meta-data
/// from `androidx.startup.InitializationProvider` stops the request; the
/// other startup initializers keep running.
const String kEmojiCompatInitializer =
    'androidx.emoji2.text.EmojiCompatInitializer';

/// The storage domains an Android data-extraction rules file can name. Every
/// one must be excluded, from both cloud backup and device-to-device transfer,
/// for nothing in app storage to leave the phone through Android's own backup.
const List<String> kDataExtractionDomains = <String>[
  'root',
  'file',
  'database',
  'sharedpref',
  'external',
  'device_root',
  'device_file',
  'device_database',
  'device_sharedpref',
];

/// Returns a violation string for every manifest rule [manifest] breaks.
/// Empty means clean. Pure over the manifest's text so it can be unit-tested
/// against both a compliant and a violating fixture.
List<String> privacyManifestViolations(
  String manifest, {
  List<String> forbiddenPermissions = kDefaultForbiddenPermissions,
  List<String> requiredPermissions = const <String>[],
  List<String> internetRationaleMarkers = kDefaultInternetRationaleMarkers,
  bool requireCleartextDisabled = true,
  bool requireBackupDisabled = true,
  bool requireDataExtractionRules = true,
  bool requireDatatransportUploadRemoved = true,
  bool requireEmojiFontDownloadRemoved = true,
}) {
  final violations = <String>[];

  for (final permission in requiredPermissions) {
    if (!manifest.contains(permission)) {
      violations.add('$permission is required for the core flow but absent.');
    }
  }

  for (final permission in forbiddenPermissions) {
    if (_declaresPermission(manifest, 'android.permission.$permission')) {
      violations.add(
        'PRIVACY VIOLATION: $permission is declared. This app does not require '
        'it. If you are adding it, update the privacy policy and architecture '
        'page FIRST. If a plugin brings it in, remove it from the merged '
        'manifest with tools:node="remove".',
      );
    }
  }

  if (manifest.contains('android.permission.INTERNET') &&
      !internetRationaleMarkers.any(manifest.contains)) {
    violations.add(
      'INTERNET is declared but its rationale is not documented. Add a comment '
      'explaining the on-device-inference / opt-in-download split (and disclose '
      'it in the privacy whitepaper).',
    );
  }

  if (requireCleartextDisabled &&
      !manifest.contains('android:usesCleartextTraffic="false"')) {
    violations.add(
      'Cleartext traffic must be disabled — android:usesCleartextTraffic='
      '"false" (TECHSPEC §10).',
    );
  }

  // adb backup would hand an attacker with USB access the encrypted store and
  // every Keystore-wrapped artifact sitting next to it. Off is the only setting
  // consistent with "even we cannot recover it".
  if (requireBackupDisabled &&
      !manifest.contains('android:allowBackup="false"')) {
    violations.add(
      'adb backup must be off — android:allowBackup="false" — so the encrypted '
      'store cannot be pulled off the device (TECHSPEC §10).',
    );
  }

  // Android 12+ ignores allowBackup for device-to-device transfer: without
  // data-extraction rules, setting up a new phone copies app storage across.
  if (requireDataExtractionRules &&
      !manifest.contains('android:dataExtractionRules="@xml/')) {
    violations.add(
      'Android 12+ needs android:dataExtractionRules on <application>: '
      'allowBackup="false" does not stop device-to-device transfer there.',
    );
  }

  // Third-party SDKs (ML Kit, Play Billing) carry their own telemetry
  // uploader; the manifest has to switch it off, or usage data leaves the
  // phone however private the app's own code is.
  if (requireDatatransportUploadRemoved &&
      !_removesMetaData(manifest, kDatatransportUploadBackend)) {
    violations.add(
      "Google's datatransport upload backend must be removed: add "
      '<meta-data android:name="$kDatatransportUploadBackend" '
      'tools:node="remove" /> inside a TransportBackendDiscovery <service> '
      'with tools:node="merge", or ML Kit / Play Billing usage logs are '
      'uploaded from this app.',
    );
  }

  // Same shape, for a download rather than an upload: emoji2's initializer
  // makes Play services fetch a font on the app's behalf at every start.
  if (requireEmojiFontDownloadRemoved &&
      !_removesMetaData(manifest, kEmojiCompatInitializer)) {
    violations.add(
      'The emoji font download must be switched off: add '
      '<meta-data android:name="$kEmojiCompatInitializer" '
      'tools:node="remove" /> inside an androidx.startup.InitializationProvider '
      '<provider> with tools:node="merge", or Google Play services downloads '
      'the emoji-compat font for this app at launch.',
    );
  }

  return violations;
}

/// Whether [manifest] declares the permission [name]: a `<uses-permission>`
/// (or `<uses-permission-sdk-23>`) element for it that is not a
/// `tools:node="remove"` instruction. Comments are ignored. A removal element
/// is how an app strips a permission a plugin adds to the merged manifest
/// (e.g. the camera plugin's RECORD_AUDIO, which only video recording uses).
bool _declaresPermission(String manifest, String name) {
  final code = manifest.replaceAll(RegExp(r'<!--.*?-->', dotAll: true), '');
  final elements = RegExp(
    r'<uses-permission(?:-sdk-23)?\b[^>]*>',
    dotAll: true,
  );
  return elements
      .allMatches(code)
      .map((m) => m.group(0)!)
      .any(
        (e) =>
            e.contains('android:name="$name"') &&
            !e.contains('tools:node="remove"'),
      );
}

/// Whether [manifest] has a `<meta-data>` element named [name] that carries
/// `tools:node="remove"`, in either attribute order.
bool _removesMetaData(String manifest, String name) {
  // Comments first: a removal that is only written down does nothing.
  final code = manifest.replaceAll(RegExp(r'<!--.*?-->', dotAll: true), '');
  final elements = RegExp(r'<meta-data\b[^>]*>', dotAll: true);
  return elements
      .allMatches(code)
      .map((m) => m.group(0)!)
      .any(
        (e) =>
            e.contains('android:name="$name"') &&
            e.contains('tools:node="remove"'),
      );
}

/// Returns a violation string for every storage domain the data-extraction
/// [rules] file fails to exclude from cloud backup or device transfer. Empty
/// means nothing in app storage leaves through Android's own backup.
List<String> privacyDataExtractionViolations(String rules) {
  final violations = <String>[];
  for (final section in const ['cloud-backup', 'device-transfer']) {
    final match = RegExp(
      '<$section(?:\\s[^>]*)?>(.*?)</$section>',
      dotAll: true,
    ).firstMatch(rules);
    if (match == null) {
      violations.add('<$section> is missing from the data-extraction rules.');
      continue;
    }
    final body = match.group(1)!;
    if (RegExp(r'<include\b').hasMatch(body)) {
      violations.add('<$section> includes data; it must only exclude.');
    }
    for (final domain in kDataExtractionDomains) {
      final excluded = RegExp(
        '<exclude\\s+domain="$domain"\\s+path="\\."\\s*/>',
      ).hasMatch(body);
      if (!excluded) {
        violations.add('<$section> does not exclude domain "$domain".');
      }
    }
  }
  return violations;
}

/// Returns a violation string for every known-telemetry package named in
/// [pubspec]. Empty means clean.
List<String> privacyTelemetryViolations(
  String pubspec, {
  List<String> telemetryPackages = kDefaultTelemetryPackages,
}) {
  final violations = <String>[];
  for (final package in telemetryPackages) {
    if (pubspec.contains(package)) {
      violations.add(
        'PRIVACY VIOLATION: $package is a known-telemetry package. No '
        'third-party SDK that phones home.',
      );
    }
  }
  return violations;
}

/// Registers the SumaFlow privacy-manifest regression tests against a specific
/// consumer's Android manifest and pubspec. Call from a `test/` file:
///
/// ```dart
/// import 'package:sumaflow_digest_privacy_core/testing.dart';
///
/// void main() => privacyManifestTests(
///       manifestPath: 'android/app/src/main/AndroidManifest.xml',
///       pubspecPath: 'pubspec.yaml',
///       forbiddenPermissions: ['RECORD_AUDIO', ...kDefaultForbiddenPermissions],
///     );
/// ```
void privacyManifestTests({
  required String manifestPath,
  required String pubspecPath,
  String? dataExtractionRulesPath,
  List<String> forbiddenPermissions = kDefaultForbiddenPermissions,
  List<String> requiredPermissions = const <String>[],
  List<String> internetRationaleMarkers = kDefaultInternetRationaleMarkers,
  List<String> telemetryPackages = kDefaultTelemetryPackages,
  bool requireCleartextDisabled = true,
  bool requireBackupDisabled = true,
  bool requireDataExtractionRules = true,
  bool requireDatatransportUploadRemoved = true,
  bool requireEmojiFontDownloadRemoved = true,
}) {
  group('PRIVACY: Android manifest', () {
    test('Manifest honours the permission + transport contract', () {
      final violations = privacyManifestViolations(
        File(manifestPath).readAsStringSync(),
        forbiddenPermissions: forbiddenPermissions,
        requiredPermissions: requiredPermissions,
        internetRationaleMarkers: internetRationaleMarkers,
        requireCleartextDisabled: requireCleartextDisabled,
        requireBackupDisabled: requireBackupDisabled,
        requireDataExtractionRules: requireDataExtractionRules,
        requireDatatransportUploadRemoved: requireDatatransportUploadRemoved,
        requireEmojiFontDownloadRemoved: requireEmojiFontDownloadRemoved,
      );
      expect(
        violations,
        isEmpty,
        reason: 'In $manifestPath:\n${violations.join('\n')}',
      );
    });

    if (dataExtractionRulesPath != null) {
      test('Android backup and device transfer exclude all app storage', () {
        final violations = privacyDataExtractionViolations(
          File(dataExtractionRulesPath).readAsStringSync(),
        );
        expect(
          violations,
          isEmpty,
          reason: 'In $dataExtractionRulesPath:\n${violations.join('\n')}',
        );
      });
    }
  });

  group('PRIVACY: pubspec dependencies', () {
    test('No known-telemetry packages in dependencies', () {
      final violations = privacyTelemetryViolations(
        File(pubspecPath).readAsStringSync(),
        telemetryPackages: telemetryPackages,
      );
      expect(
        violations,
        isEmpty,
        reason: 'In $pubspecPath:\n${violations.join('\n')}',
      );
    });
  });
}
