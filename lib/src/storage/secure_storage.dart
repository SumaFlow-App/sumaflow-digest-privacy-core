// lib/src/storage/secure_storage.dart
//
// Single source of truth for the flutter_secure_storage Android backend.
// EVERY FlutterSecureStorage instance in the consuming app MUST use these
// options so that all keys live in one Keystore-backed store and behave
// identically across OEM quirks (TECHSPEC §10).
//
// Why centralised: two instances with different options read and write
// different stores, and a mismatch silently reverts reads to null. One shared
// const config removes that divergence.
//
// ## The 9.x → 10.x storage migration (privacy core 0.3.0)
//
// Up to 0.2.0 this config used `encryptedSharedPreferences: true` with
// RSA/ECB/PKCS1 key wrapping, on flutter_secure_storage 9.x. Google deprecated
// the Jetpack Security library behind EncryptedSharedPreferences, and
// flutter_secure_storage 10.x replaced it with its own cipher storage:
//
//   * On the first secure-storage access after the upgrade, 10.x finds the
//     values 9.x left in EncryptedSharedPreferences and re-encrypts each one
//     into the new store (`migrateOnAlgorithmChange`, below). It does this
//     whatever `encryptedSharedPreferences` says, so the deprecated flag is no
//     longer passed. If the migration fails, 10.x keeps reading the old store,
//     so nothing is lost; it retries on the next launch.
//   * The new store wraps its key with RSA/ECB/OAEP (SHA-256, MGF1) and
//     encrypts values with AES-256-GCM. Those are 10.x's defaults and the only
//     ciphers 11.x still supports, so an install that has run this version is
//     ready for 11.x.
//
// 11.x removed the EncryptedSharedPreferences and PKCS1 readers outright, so
// the consuming app must ship a 10.x build before it moves to 11.x.
//
// ## Never wipe on error
//
// 10.x turned `resetOnError` ON by default: any read or decrypt failure deletes
// every stored value and the Keystore key. Here that store holds the master
// key behind the SQLCipher database and every encrypted page image, so a
// single transient Keystore failure (a known OEM quirk, and common right after
// boot) would destroy the user's whole library. It is OFF: a failure surfaces
// as an error the app can show and retry, never as silent data loss.

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// AndroidOptions shared by every secure-storage instance in the app.
/// `const` so it slots straight into `const FlutterSecureStorage(...)`.
const AndroidOptions kAppAndroidSecureStorageOptions = AndroidOptions(
  // A failed read must never delete the master key (see above).
  resetOnError: false,
  // One-time, in-place migration of what 9.x stored (see above).
  migrateOnAlgorithmChange: true,
  keyCipherAlgorithm: KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding,
  storageCipherAlgorithm: StorageCipherAlgorithm.AES_GCM_NoPadding,
);

/// The app-wide secure storage instance. Const-constructible so headless
/// isolates (which have no Riverpod scope) can build the identical store.
const FlutterSecureStorage appSecureStorage = FlutterSecureStorage(
  aOptions: kAppAndroidSecureStorageOptions,
);
