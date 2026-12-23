// test/privacy_manifest_tests_test.dart
//
// Tests the privacy assertions themselves. An audit artifact whose checks are
// unverified is decoration: each rule is exercised in BOTH directions — a
// compliant manifest produces no violation, and a manifest that breaks the rule
// produces exactly that violation. Pure string input, so it runs headless.

import 'package:flutter_test/flutter_test.dart';
import 'package:sumaflow_digest_privacy_core/testing.dart';

/// A manifest matching the shipped Digest posture: on-device permissions only
/// (the camera plugin's RECORD_AUDIO stripped from the merged manifest),
/// INTERNET declared *with* its model-download rationale, cleartext and adb
/// backup both off, Google's datatransport upload backend removed, and the
/// AndroidX emoji initializer (which has Play services download a font for the
/// app at launch) switched off.
const _compliantManifest = '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools">
    <uses-permission android:name="android.permission.USE_BIOMETRIC"/>
    <uses-permission android:name="android.permission.CAMERA"/>
    <uses-permission android:name="android.permission.RECORD_AUDIO"
        tools:node="remove"/>
    <!-- The single allowed outbound path: the optional, Wi-Fi gated AI model
         download from huggingface.co (model download only). -->
    <uses-permission android:name="android.permission.INTERNET"/>
    <application
        android:label="SumaFlow Digest"
        android:allowBackup="false"
        android:dataExtractionRules="@xml/data_extraction_rules"
        android:usesCleartextTraffic="false">
        <service
            android:name="com.google.android.datatransport.runtime.backends.TransportBackendDiscovery"
            tools:node="merge">
            <meta-data
                android:name="backend:com.google.android.datatransport.cct.CctBackendFactory"
                tools:node="remove" />
        </service>
        <provider
            android:name="androidx.startup.InitializationProvider"
            android:authorities="app.example.androidx-startup"
            tools:node="merge">
            <meta-data
                android:name="androidx.emoji2.text.EmojiCompatInitializer"
                tools:node="remove" />
        </provider>
    </application>
</manifest>
''';

/// The compliant manifest's datatransport removal, as one string to swap out.
const _uploadRemoval = '''
            <meta-data
                android:name="backend:com.google.android.datatransport.cct.CctBackendFactory"
                tools:node="remove" />
''';

/// The compliant manifest's emoji-initializer removal, as one string to swap.
const _emojiRemoval = '''
            <meta-data
                android:name="androidx.emoji2.text.EmojiCompatInitializer"
                tools:node="remove" />
''';

/// Every domain excluded from both cloud backup and device transfer.
String _rules({
  String cloudExtra = '',
  String transferExtra = '',
  String omitFromTransfer = '',
}) {
  String excludes(String omit) => kDataExtractionDomains
      .where((d) => d != omit)
      .map((d) => '        <exclude domain="$d" path="." />\n')
      .join();
  return '<?xml version="1.0" encoding="utf-8"?>\n'
      '<data-extraction-rules>\n'
      '    <cloud-backup>\n${excludes('')}$cloudExtra    </cloud-backup>\n'
      '    <device-transfer>\n'
      '${excludes(omitFromTransfer)}$transferExtra    </device-transfer>\n'
      '</data-extraction-rules>\n';
}

void main() {
  group('privacyManifestViolations', () {
    test('the shipped Digest posture is clean', () {
      expect(
        privacyManifestViolations(
          _compliantManifest,
          forbiddenPermissions: [
            'RECORD_AUDIO',
            ...kDefaultForbiddenPermissions,
          ],
          requiredPermissions: ['android.permission.CAMERA'],
        ),
        isEmpty,
      );
    });

    test('flags a forbidden permission', () {
      final manifest = _compliantManifest.replaceFirst(
        '</application>',
        '</application>\n'
            '<uses-permission android:name="android.permission.RECORD_AUDIO"/>',
      );
      expect(
        privacyManifestViolations(
          manifest,
          forbiddenPermissions: [
            'RECORD_AUDIO',
            ...kDefaultForbiddenPermissions,
          ],
        ),
        contains(contains('RECORD_AUDIO')),
      );
    });

    test('a forbidden permission stripped with tools:node="remove" passes', () {
      // Either attribute order is the same instruction.
      final reordered = _compliantManifest.replaceFirst(
        '<uses-permission android:name="android.permission.RECORD_AUDIO"\n'
            '        tools:node="remove"/>',
        '<uses-permission tools:node="remove" '
            'android:name="android.permission.RECORD_AUDIO"/>',
      );
      expect(reordered, isNot(_compliantManifest));
      expect(
        privacyManifestViolations(
          reordered,
          forbiddenPermissions: ['RECORD_AUDIO'],
        ),
        isEmpty,
      );
    });

    test('a forbidden permission named only in a comment passes', () {
      final manifest = _compliantManifest.replaceFirst(
        '</application>',
        '</application>\n'
            '<!-- <uses-permission '
            'android:name="android.permission.READ_CONTACTS"/> -->',
      );
      expect(
        privacyManifestViolations(
          manifest,
          forbiddenPermissions: ['READ_CONTACTS'],
        ),
        isEmpty,
      );
    });

    test('flags a forbidden permission declared as uses-permission-sdk-23', () {
      final manifest = _compliantManifest.replaceFirst(
        '</application>',
        '</application>\n'
            '<uses-permission-sdk-23 '
            'android:name="android.permission.READ_CONTACTS"/>',
      );
      expect(
        privacyManifestViolations(
          manifest,
          forbiddenPermissions: ['READ_CONTACTS'],
        ),
        contains(contains('READ_CONTACTS')),
      );
    });

    test('flags a required permission that went missing', () {
      expect(
        privacyManifestViolations(
          _compliantManifest,
          requiredPermissions: ['android.permission.NEVER_DECLARED'],
        ),
        contains(contains('NEVER_DECLARED')),
      );
    });

    test('flags INTERNET declared without a documented rationale', () {
      // Strip the rationale comment, keep the permission.
      final manifest = _compliantManifest.replaceFirst(
        RegExp(r'<!--.*?-->', dotAll: true),
        '',
      );
      expect(
        privacyManifestViolations(manifest),
        contains(contains('rationale is not documented')),
      );
    });

    test('accepts INTERNET when the rationale is documented', () {
      expect(
        privacyManifestViolations(_compliantManifest),
        isNot(contains(contains('rationale'))),
      );
    });

    test('says nothing about INTERNET when it is not declared at all', () {
      final manifest = _compliantManifest
          .replaceFirst(
            '<uses-permission android:name="android.permission.INTERNET"/>',
            '',
          )
          .replaceFirst(RegExp(r'<!--.*?-->', dotAll: true), '');
      expect(privacyManifestViolations(manifest), isEmpty);
    });

    test('flags cleartext traffic left enabled', () {
      final manifest = _compliantManifest.replaceFirst(
        'android:usesCleartextTraffic="false"',
        'android:usesCleartextTraffic="true"',
      );
      expect(
        privacyManifestViolations(manifest),
        contains(contains('Cleartext traffic must be disabled')),
      );
    });

    test('flags adb backup left enabled', () {
      final manifest = _compliantManifest.replaceFirst(
        'android:allowBackup="false"',
        'android:allowBackup="true"',
      );
      expect(
        privacyManifestViolations(manifest),
        contains(contains('adb backup must be off')),
      );
    });

    test('flags an omitted allowBackup attribute, not just an enabled one', () {
      // Android defaults allowBackup to true, so silence is a violation.
      final manifest = _compliantManifest.replaceFirst(
        '        android:allowBackup="false"\n',
        '',
      );
      expect(
        privacyManifestViolations(manifest),
        contains(contains('adb backup must be off')),
      );
    });

    test('flags missing data-extraction rules (Android 12+ transfer)', () {
      final manifest = _compliantManifest.replaceFirst(
        '        android:dataExtractionRules="@xml/data_extraction_rules"\n',
        '',
      );
      expect(
        privacyManifestViolations(manifest),
        contains(contains('dataExtractionRules')),
      );
    });

    test('flags the datatransport upload backend left registered', () {
      final manifest = _compliantManifest.replaceFirst(_uploadRemoval, '');
      expect(
        privacyManifestViolations(manifest),
        contains(contains('datatransport upload backend')),
      );
    });

    test('flags the upload backend merely named, not removed', () {
      final manifest = _compliantManifest.replaceFirst(
        _uploadRemoval,
        '            <meta-data\n'
        '                android:name="$kDatatransportUploadBackend"\n'
        '                android:value="cct" />\n',
      );
      expect(
        privacyManifestViolations(manifest),
        contains(contains('datatransport upload backend')),
      );
    });

    test('accepts the removal with its attributes in either order', () {
      final manifest = _compliantManifest.replaceFirst(
        _uploadRemoval,
        '            <meta-data tools:node="remove"\n'
        '                android:name="$kDatatransportUploadBackend" />\n',
      );
      expect(privacyManifestViolations(manifest), isEmpty);
    });

    test('flags the emoji initializer left switched on', () {
      final manifest = _compliantManifest.replaceFirst(_emojiRemoval, '');
      expect(
        privacyManifestViolations(manifest),
        contains(contains('emoji font download')),
      );
    });

    test('accepts the emoji removal with its attributes in either order', () {
      final manifest = _compliantManifest.replaceFirst(
        _emojiRemoval,
        '            <meta-data tools:node="remove"\n'
        '                android:name="$kEmojiCompatInitializer" />\n',
      );
      expect(privacyManifestViolations(manifest), isEmpty);
    });

    test('a removal written only inside a comment does not count', () {
      final manifest = _compliantManifest.replaceFirst(
        _emojiRemoval,
        '            <!-- <meta-data\n'
        '                android:name="$kEmojiCompatInitializer"\n'
        '                tools:node="remove" /> -->\n',
      );
      expect(
        privacyManifestViolations(manifest),
        contains(contains('emoji font download')),
      );
    });

    test('the transport rules can be waived explicitly', () {
      final manifest = _compliantManifest
          .replaceFirst('android:allowBackup="false"', '')
          .replaceFirst('android:usesCleartextTraffic="false"', '')
          .replaceFirst(
            'android:dataExtractionRules="@xml/data_extraction_rules"',
            '',
          )
          .replaceFirst(_uploadRemoval, '')
          .replaceFirst(_emojiRemoval, '');
      expect(
        privacyManifestViolations(
          manifest,
          requireBackupDisabled: false,
          requireCleartextDisabled: false,
          requireDataExtractionRules: false,
          requireDatatransportUploadRemoved: false,
          requireEmojiFontDownloadRemoved: false,
        ),
        isEmpty,
      );
    });
  });

  group('privacyDataExtractionViolations', () {
    test('rules that exclude every domain from both paths are clean', () {
      expect(privacyDataExtractionViolations(_rules()), isEmpty);
    });

    test('flags a domain left out of device transfer', () {
      expect(
        privacyDataExtractionViolations(_rules(omitFromTransfer: 'database')),
        [contains('<device-transfer> does not exclude domain "database"')],
      );
    });

    test('flags an include, even next to complete excludes', () {
      expect(
        privacyDataExtractionViolations(
          _rules(cloudExtra: '        <include domain="file" path="." />\n'),
        ),
        [contains('<cloud-backup> includes data')],
      );
    });

    test('flags a missing section', () {
      final rules = _rules().replaceFirst(
        RegExp(r'<cloud-backup>.*?</cloud-backup>', dotAll: true),
        '',
      );
      expect(privacyDataExtractionViolations(rules), [
        contains('<cloud-backup> is missing'),
      ]);
    });

    test('an exclude that only narrows a path does not count', () {
      final rules = _rules().replaceFirst(
        '<exclude domain="sharedpref" path="." />',
        '<exclude domain="sharedpref" path="prefs.xml" />',
      );
      expect(privacyDataExtractionViolations(rules), [
        contains('<cloud-backup> does not exclude domain "sharedpref"'),
      ]);
    });
  });

  group('privacyTelemetryViolations', () {
    test('a clean pubspec produces no violations', () {
      expect(
        privacyTelemetryViolations('dependencies:\n  crypto: ^3.0.6\n'),
        isEmpty,
      );
    });

    test('flags a known-telemetry package', () {
      expect(
        privacyTelemetryViolations(
          'dependencies:\n  firebase_analytics: ^11.0.0\n',
        ),
        contains(contains('firebase_analytics')),
      );
    });

    test('flags every offender, not just the first', () {
      expect(
        privacyTelemetryViolations(
          'dependencies:\n'
          '  sentry_flutter: ^8.0.0\n'
          '  posthog_flutter: ^4.0.0\n',
        ),
        hasLength(2),
      );
    });
  });
}
