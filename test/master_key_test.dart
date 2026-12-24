// test/master_key_test.dart
//
// The master key is the one secret everything else is derived from: lose it
// and the SQLCipher database and every encrypted file become unreadable. These
// tests pin the two rules that keep that from happening silently:
//   * a missing key next to existing encrypted data is an error, never a
//     prompt to generate a replacement;
//   * concurrent first-run callers share one key instead of racing two writes.

import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sumaflow_digest_privacy_core/sumaflow_digest_privacy_core.dart';

const _storageKey = MasterKeyManager.masterKeyStorageKey;

void main() {
  late Map<String, String> store;

  setUp(() {
    store = <String, String>{};
    FlutterSecureStorage.setMockInitialValues(store);
  });

  test('a first run generates a 32-byte key and persists it', () async {
    final manager = MasterKeyManager(
      appSecureStorage,
      hasEncryptedData: () async => false,
    );

    final key = await manager.getOrCreate();

    final bytes = await key.extractBytes();
    expect(bytes, hasLength(32));
    expect(base64Decode(store[_storageKey]!), bytes);
  });

  test(
    'a stored key is returned as-is, without consulting the probe',
    () async {
      final seeded = List<int>.generate(32, (i) => i);
      store[_storageKey] = base64Encode(seeded);
      var probed = false;
      final manager = MasterKeyManager(
        appSecureStorage,
        hasEncryptedData: () async => probed = true,
      );

      final key = await manager.getOrCreate();

      expect(await key.extractBytes(), seeded);
      expect(probed, isFalse);
    },
  );

  test('a missing key next to encrypted data fails closed', () async {
    final manager = MasterKeyManager(
      appSecureStorage,
      hasEncryptedData: () async => true,
    );

    await expectLater(
      manager.getOrCreate(),
      throwsA(isA<MasterKeyUnavailableException>()),
    );
    // Nothing was written: the old data is still waiting for its real key.
    expect(store.containsKey(_storageKey), isFalse);
  });

  test('the failure is not cached, so a later call can succeed', () async {
    var hasData = true;
    final manager = MasterKeyManager(
      appSecureStorage,
      hasEncryptedData: () async => hasData,
    );
    await expectLater(
      manager.getOrCreate(),
      throwsA(isA<MasterKeyUnavailableException>()),
    );

    // e.g. the user chose to start over and the old data was removed.
    hasData = false;

    expect(await (await manager.getOrCreate()).extractBytes(), hasLength(32));
  });

  test('without a probe the manager keeps generating on a first run', () async {
    final manager = MasterKeyManager(appSecureStorage);

    expect(await (await manager.getOrCreate()).extractBytes(), hasLength(32));
  });

  test('concurrent first-run callers share one key', () async {
    final manager = MasterKeyManager(
      appSecureStorage,
      hasEncryptedData: () async => false,
    );

    final keys = await Future.wait([
      manager.getOrCreate(),
      manager.getOrCreate(),
      manager.deriveSubkey(purpose: 'sqlcipher-v1'),
    ]);

    final first = await keys[0].extractBytes();
    expect(await keys[1].extractBytes(), first);
    expect(base64Decode(store[_storageKey]!), first);
  });

  test('restoreMasterKey replaces the key the manager hands out', () async {
    final manager = MasterKeyManager(
      appSecureStorage,
      hasEncryptedData: () async => false,
    );
    await manager.getOrCreate();
    final restored = List<int>.filled(32, 7);

    await manager.restoreMasterKey(restored);

    expect(await (await manager.getOrCreate()).extractBytes(), restored);
  });

  test(
    'subkeys are deterministic per purpose and differ across purposes',
    () async {
      store[_storageKey] = base64Encode(List<int>.generate(32, (i) => 255 - i));
      final manager = MasterKeyManager(appSecureStorage);

      final db1 = await manager.deriveSubkey(purpose: 'sqlcipher-v1');
      final db2 = await manager.deriveSubkey(purpose: 'sqlcipher-v1');
      final file = await manager.deriveSubkey(purpose: 'file-aead-v1');

      expect(await db1.extractBytes(), await db2.extractBytes());
      expect(await db1.extractBytes(), isNot(await file.extractBytes()));
    },
  );

  test('the shared storage options never wipe on error', () {
    // A read failure must surface as an error, not delete the master key.
    final params = kAppAndroidSecureStorageOptions.toMap();
    expect(params['resetOnError'], 'false');
    expect(params['migrateOnAlgorithmChange'], 'true');
    expect(
      params['keyCipherAlgorithm'],
      'RSA_ECB_OAEPwithSHA_256andMGF1Padding',
    );
    expect(params['storageCipherAlgorithm'], 'AES_GCM_NoPadding');
  });
}
