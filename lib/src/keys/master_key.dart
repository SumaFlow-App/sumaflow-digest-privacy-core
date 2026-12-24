// lib/src/keys/master_key.dart
//
// TECHSPEC §10 — single master key per install, generated on first launch,
// stored in Android Keystore via flutter_secure_storage. All other keys (the
// SQLCipher DB key, at-rest file encryption) are derived from this master via
// HKDF to keep concerns separated.

import 'dart:convert';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../storage/secure_storage.dart';

/// The app-wide master-key manager. Consuming apps should override it with a
/// [MasterKeyManager] that has a `hasEncryptedData` probe, so a lost key fails
/// closed instead of silently replacing the user's data key (see
/// [MasterKeyUnavailableException]).
final masterKeyManagerProvider = Provider<MasterKeyManager>(
  (ref) => MasterKeyManager(appSecureStorage),
);

/// The master key could not be found, but data encrypted under it already
/// exists.
///
/// On a true first run there is no key and nothing encrypted yet, so the
/// manager generates a key. A missing key *next to* encrypted data means the
/// key was lost or is temporarily unreadable. Generating a new one there would
/// make every encrypted byte permanently unreadable, and would hide that it had
/// happened. The manager refuses instead and throws this, so the app can say
/// what happened and let the user try again.
class MasterKeyUnavailableException implements Exception {
  const MasterKeyUnavailableException();

  @override
  String toString() =>
      'MasterKeyUnavailableException: the master key is missing but encrypted '
      'data already exists; refusing to generate a replacement key.';
}

class MasterKeyManager {
  /// [hasEncryptedData] answers "does anything encrypted under the master key
  /// already exist?" (for example: is the SQLCipher database file on disk?).
  /// It is consulted only when no key is stored. Without it the manager can't
  /// tell a first run from a lost key and always generates.
  MasterKeyManager(this._storage, {this._hasEncryptedData});

  final FlutterSecureStorage _storage;
  final Future<bool> Function()? _hasEncryptedData;

  /// The key, once loaded or created. Shared by concurrent callers, so a first
  /// launch that opens the database and an encrypted file at the same moment
  /// creates ONE key, not two racing writes where the loser's data becomes
  /// unreadable. Cleared on failure so the next call can retry.
  Future<SecretKey>? _key;

  /// Secure-storage key under which the persisted master key lives. Namespaced
  /// to Digest so it never collides with a sibling app's key (separation of
  /// duties). Exposed for tests that pre-seed a deterministic key.
  @visibleForTesting
  static const masterKeyStorageKey = 'sumaflow_digest_master_key_v1';

  /// Returns the 32-byte master key, generating it on first call.
  /// The key never leaves the device's Keystore-backed storage.
  ///
  /// Throws [MasterKeyUnavailableException] when no key is stored but
  /// encrypted data exists, and rethrows storage errors as they are: a
  /// failure is never answered by creating a new key.
  Future<SecretKey> getOrCreate() async {
    final pending = _key ??= _loadOrCreate();
    try {
      return await pending;
    } catch (_) {
      if (identical(_key, pending)) _key = null;
      rethrow;
    }
  }

  Future<SecretKey> _loadOrCreate() async {
    final existing = await _storage.read(key: masterKeyStorageKey);
    if (existing != null) {
      return SecretKey(base64Decode(existing));
    }
    final probe = _hasEncryptedData;
    if (probe != null && await probe()) {
      throw const MasterKeyUnavailableException();
    }
    // `AesGcm.with256bits().newSecretKey()` draws 256 bits from the platform
    // CSPRNG — never `dart:math` Random, which is not secure.
    final key = await AesGcm.with256bits().newSecretKey();
    final keyBytes = await key.extractBytes();
    await _storage.write(
      key: masterKeyStorageKey,
      value: base64Encode(keyBytes),
    );
    return key;
  }

  /// Overwrites the persisted master key with [keyBytes] (32 bytes). Used by a
  /// backup/restore apply-step that must run before the DB is opened or any
  /// subkey is derived, so the restored data decrypts under the backup's key.
  /// Idempotent: re-running with the same bytes is a no-op write.
  Future<void> restoreMasterKey(List<int> keyBytes) async {
    await _storage.write(
      key: masterKeyStorageKey,
      value: base64Encode(keyBytes),
    );
    _key = null; // the next read loads the restored key
  }

  /// Derives a purpose-specific subkey via HKDF-SHA256.
  /// Use 'sqlcipher-v1' for the DB key, 'file-aead-v1' for file encryption.
  Future<SecretKey> deriveSubkey({required String purpose}) async {
    final master = await getOrCreate();
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    return hkdf.deriveKey(
      secretKey: master,
      info: utf8.encode(purpose),
      // RFC 5869 §2.2 — when no salt is provided, HKDF uses "a string of
      // HashLen zeros". Encoding that fallback explicitly keeps the derivation
      // identical whether HMAC runs in pure Dart (host tests) or on the
      // platform delegate (cryptography_flutter on Android, which rejects a
      // zero-length salt array via SecretKeySpec).
      nonce: List<int>.filled(32, 0),
    );
  }
}
