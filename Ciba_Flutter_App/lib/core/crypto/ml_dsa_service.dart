// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0
//
// ML-DSA-65 (FIPS 204) Post-Quantum Digital Signature Service.
//
// Flutter platform channel bridge to native ML-DSA-65 and ML-KEM-768
// implementations via liboqs.
//
// Android: JNI bridge to liboqs_jni.so (NDK-compiled)
// iOS:     C bridge to liboqs.a (OqsBridge.c)
//
// When the native library is not available, signing fails closed by throwing
// [MlDsaUnavailableException] (a [StateError] subclass) rather than emitting
// stub signatures.
//
// Security invariants:
//   1. Private keys NEVER leave flutter_secure_storage after generation.
//   2. Private keys are NEVER logged, printed, or transmitted.
//   3. Key generation happens BEFORE any network call (called during pairing).
//   4. The Gateway verifies ML-DSA-65 signatures via CIRCL (pkg/pqc/mldsa.go).
//   5. Never emit stub signatures in production/release builds (fail closed).

import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import '../storage/secure_storage.dart';

/// Thrown when ML-DSA-65 native cryptographic operations cannot be completed.
///
/// Extends [StateError] so callers catching either [MlDsaUnavailableException]
/// or [StateError] handle PQC unavailability fail-closed.
class MlDsaUnavailableException extends StateError {
  MlDsaUnavailableException(super.message);
}

class MlDsaService {
  static const _defaultChannel = MethodChannel('com.cicada.aegis/post_quantum');

  final MethodChannel _channel;

  /// Explicit test-only opt-in to allow empty-string fallback when native
  /// liboqs is unavailable. Ignored in release builds ([kReleaseMode]).
  final bool _allowTestFallback;

  /// Whether liboqs is available on this device.
  /// Defaults to false (fail-closed) until [init] confirms native support.
  bool _nativeAvailable = false;

  /// In-memory copies of the key pair (loaded from secure storage).
  Uint8List? _secretKey;
  Uint8List? _publicKey;

  MlDsaService({
    MethodChannel? channel,
    @visibleForTesting bool allowTestFallback = false,
  })  : _channel = channel ?? _defaultChannel,
        _allowTestFallback = allowTestFallback;

  bool get _canUseTestFallback => !kReleaseMode && _allowTestFallback;

  // ─────────────────────────────────────────────────────────────────────────
  // Initialisation
  // ─────────────────────────────────────────────────────────────────────────

  /// Probe whether the native liboqs bridge is available.
  ///
  /// Called once during app startup (app.dart _initializeFromStorage).
  /// Defaults to false on any missing plugin or platform error.
  Future<void> init() async {
    try {
      debugPrint('[PQ] init() — probing isAvailable...');
      final result = await _channel.invokeMethod<bool>('isAvailable');
      _nativeAvailable = result == true;
      debugPrint('[PQ] init() — isAvailable returned: $result → _nativeAvailable=$_nativeAvailable');
    } on MissingPluginException {
      _nativeAvailable = false;
      debugPrint('[PQ] init() — MissingPluginException → _nativeAvailable=false');
    } on PlatformException catch (e) {
      _nativeAvailable = false;
      debugPrint('[PQ] init() — PlatformException: ${e.code} ${e.message}');
    } catch (e) {
      debugPrint('[PQ] init() — unexpected error: $e');
      _nativeAvailable = false;
    }
  }

  // ─────────────────────────────────────────────────────────────────────────
  // ML-DSA-65 Key Generation
  // ─────────────────────────────────────────────────────────────────────────

  /// Generate an ML-DSA-65 key pair via the native bridge and persist
  /// both keys to hardware-backed secure storage.
  ///
  /// Throws [MlDsaUnavailableException] if native liboqs is unavailable
  /// (unless explicit non-release test fallback is injected).
  Future<void> generateAndStore(SecureStorage storage) async {
    debugPrint('[PQ] generateAndStore() — _nativeAvailable=$_nativeAvailable');
    if (!_nativeAvailable) {
      if (_canUseTestFallback) {
        debugPrint('[PQ] generateAndStore() — SKIPPED (test fallback enabled)');
        return;
      }
      throw MlDsaUnavailableException(
        'ML-DSA-65 key generation failed: native liboqs bridge is unavailable.',
      );
    }
    try {
      debugPrint('[PQ] generateAndStore() — calling generateMlDsa65KeyPair...');
      final result = await _channel.invokeMethod<Map>('generateMlDsa65KeyPair');
      debugPrint('[PQ] generateAndStore() — result: ${result != null ? "got keys" : "NULL"}');
      if (result == null ||
          result['public_key'] is! Uint8List ||
          result['secret_key'] is! Uint8List) {
        throw MlDsaUnavailableException(
          'ML-DSA-65 key generation returned invalid or null key material.',
        );
      }

      _publicKey = result['public_key'] as Uint8List;
      _secretKey = result['secret_key'] as Uint8List;
      debugPrint('[PQ] generateAndStore() — pubKey=${_publicKey!.length} bytes, secKey=${_secretKey!.length} bytes');

      // Persist to hardware-backed secure storage (hex-encoded).
      await storage.write(
        'aegis_ml_dsa65_secret',
        _bytesToHex(_secretKey!.toList()),
      );
      await storage.write(
        'aegis_ml_dsa65_public',
        _bytesToHex(_publicKey!.toList()),
      );
      debugPrint('[PQ] generateAndStore() — ✅ ML-DSA-65 keys generated and stored');
    } on MlDsaUnavailableException {
      rethrow;
    } on PlatformException catch (e) {
      debugPrint('[PQ] generateAndStore() — PlatformException: ${e.code} ${e.message}');
      if (e.code == 'PQ_NOT_AVAILABLE') {
        _nativeAvailable = false;
      }
      if (_canUseTestFallback) return;
      throw MlDsaUnavailableException(
        'ML-DSA-65 key generation failed (${e.code}): ${e.message}',
      );
    } on MissingPluginException {
      debugPrint('[PQ] generateAndStore() — MissingPluginException');
      _nativeAvailable = false;
      if (_canUseTestFallback) return;
      throw MlDsaUnavailableException(
        'ML-DSA-65 key generation failed: native platform channel missing.',
      );
    }
  }

  /// Load an existing ML-DSA-65 key pair from secure storage.
  ///
  /// Returns true if keys were found and loaded, false otherwise.
  Future<bool> loadFromStorage(SecureStorage storage) async {
    final secHex = await storage.read('aegis_ml_dsa65_secret');
    final pubHex = await storage.read('aegis_ml_dsa65_public');
    if (secHex != null && pubHex != null && secHex.isNotEmpty && pubHex.isNotEmpty) {
      _secretKey = Uint8List.fromList(_hexToBytes(secHex));
      _publicKey = Uint8List.fromList(_hexToBytes(pubHex));
      return true;
    }
    return false;
  }

  // ─────────────────────────────────────────────────────────────────────────
  // Public Key Export
  // ─────────────────────────────────────────────────────────────────────────

  /// Returns the ML-DSA-65 public key as a standard base64 string.
  ///
  /// The Gateway expects base64-encoded public keys for ML-DSA-65
  /// (1952 bytes decoded = FIPS 204 spec). This is sent during the
  /// pairing handshake and stored in mobile_devices.ml_dsa65_pub.
  String getPublicKeyBase64() {
    if (_publicKey == null) return '';
    return base64Encode(_publicKey!);
  }

  // ─────────────────────────────────────────────────────────────────────────
  // ML-DSA-65 Signing
  // ─────────────────────────────────────────────────────────────────────────

  /// Signs a payload with ML-DSA-65 for the post-quantum audit trail.
  ///
  /// Uses the native platform channel (liboqs JNI on Android, liboqs C bridge
  /// on iOS) to produce a real FIPS 204 ML-DSA-65 signature.
  ///
  /// Fails closed by throwing [MlDsaUnavailableException] if native liboqs is
  /// unavailable, no secret key is loaded, or signing fails. Never emits stub
  /// signatures.
  Future<String> sign(String payload) async {
    if (!_nativeAvailable) {
      if (_canUseTestFallback) return '';
      throw MlDsaUnavailableException(
        'ML-DSA-65 signing failed: native liboqs bridge is unavailable.',
      );
    }
    if (_secretKey == null) {
      if (_canUseTestFallback) return '';
      throw MlDsaUnavailableException(
        'ML-DSA-65 signing failed: no ML-DSA-65 secret key loaded.',
      );
    }

    try {
      final messageBytes = Uint8List.fromList(utf8.encode(payload));
      final result = await _channel.invokeMethod<Uint8List>('signMlDsa65', {
        'message': messageBytes,
        'secret_key': _secretKey!,
      });
      if (result == null || result.isEmpty) {
        throw MlDsaUnavailableException(
          'ML-DSA-65 native signing returned an empty signature.',
        );
      }
      return base64Encode(result);
    } on MlDsaUnavailableException {
      rethrow;
    } on PlatformException catch (e) {
      if (e.code == 'PQ_NOT_AVAILABLE') {
        _nativeAvailable = false;
      }
      throw MlDsaUnavailableException(
        'ML-DSA-65 native signing error (${e.code}): ${e.message}',
      );
    } on MissingPluginException {
      _nativeAvailable = false;
      throw MlDsaUnavailableException(
        'ML-DSA-65 signing failed: native platform channel missing.',
      );
    }
  }

  // ─────────────────────────────────────────────────────────────────────────
  // ML-KEM-768 Key Encapsulation (Future Use)
  // ─────────────────────────────────────────────────────────────────────────

  /// Generates an ML-KEM-768 key pair via the native bridge.
  ///
  /// Returns a map with 'public_key' and 'secret_key' as Uint8List,
  /// or null if the native library is unavailable.
  ///
  /// ML-KEM-768 (FIPS 203) is used for post-quantum key encapsulation
  /// in the hold payload encryption path (Phase PQ).
  Future<Map<String, Uint8List>?> generateMlKem768KeyPair() async {
    if (!_nativeAvailable) return null;

    try {
      final result = await _channel.invokeMethod<Map>('generateMlKem768KeyPair');
      if (result != null) {
        return {
          'public_key': result['public_key'] as Uint8List,
          'secret_key': result['secret_key'] as Uint8List,
        };
      }
      return null;
    } on PlatformException {
      return null;
    } on MissingPluginException {
      _nativeAvailable = false;
      return null;
    }
  }

  /// Encapsulates a shared secret using the recipient's ML-KEM-768 public key.
  ///
  /// Returns a map with 'ciphertext' and 'shared_secret' as Uint8List,
  /// or null if the native library is unavailable.
  Future<Map<String, Uint8List>?> encapsulateMlKem768(List<int> publicKey) async {
    if (!_nativeAvailable) return null;

    try {
      final result = await _channel.invokeMethod<Map>('encapsulateMlKem768', {
        'public_key': Uint8List.fromList(publicKey),
      });
      if (result != null) {
        return {
          'ciphertext': result['ciphertext'] as Uint8List,
          'shared_secret': result['shared_secret'] as Uint8List,
        };
      }
      return null;
    } on PlatformException {
      return null;
    } on MissingPluginException {
      _nativeAvailable = false;
      return null;
    }
  }

  // ─────────────────────────────────────────────────────────────────────────
  // Status
  // ─────────────────────────────────────────────────────────────────────────

  /// Whether ML-DSA-65 signing is available AND keys are loaded.
  bool get isAvailable => _nativeAvailable && _secretKey != null;

  /// Whether the native liboqs bridge is compiled into this build.
  bool get isNativeAvailable => _nativeAvailable;

  void dispose() {
    // Zero-fill sensitive key material before releasing.
    // See PRE_PRODUCTION_REQUIREMENTS.md — explicit memory zeroing deferred
    // until Dart FFI supports secure memory wipe. Key material is nulled here
    // and will be garbage collected.
    _secretKey = null;
    _publicKey = null;
  }

  // ─────────────────────────────────────────────────────────────────────────
  // Utility — hex encoding/decoding
  // ─────────────────────────────────────────────────────────────────────────

  String _bytesToHex(List<int> bytes) {
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  List<int> _hexToBytes(String hex) {
    final result = <int>[];
    for (var i = 0; i < hex.length; i += 2) {
      result.add(int.parse(hex.substring(i, i + 2), radix: 16));
    }
    return result;
  }
}