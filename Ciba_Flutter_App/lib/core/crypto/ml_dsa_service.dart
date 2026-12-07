// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0
//
// Crypto-Agile Post-Quantum Cryptography Service:
//   - ML-DSA-87 (FIPS 204 Category 5 — default routine signature)
//   - ML-DSA-65 (FIPS 204 Category 3 — backward-compatible legacy signature)
//   - SLH-DSA-SHA2-128f (FIPS 205 — stateless hash-based cross-family step-up)
//   - ML-KEM-1024 (FIPS 203 Category 5 — default KEM)
//   - ML-KEM-768 (FIPS 203 Category 3 — backward-compatible legacy KEM)
//
// Flutter platform channel bridge to native liboqs implementations:
//   Android: JNI bridge to liboqs_jni.so (NDK-compiled)
//   iOS:     C bridge to liboqs.a (OqsBridge.c)
//
// Fail-closed invariant:
//   When native liboqs is unavailable, signing and keygen fail closed by
//   throwing [MlDsaUnavailableException] (a [StateError] subclass) rather
//   than emitting stub signatures.
//
// Security invariants:
//   1. Private keys NEVER leave flutter_secure_storage after generation.
//   2. Private keys are NEVER logged, printed, or transmitted.
//   3. Key generation happens BEFORE any network call (called during pairing).
//   4. Gateway verifies signatures via CIRCL (pkg/pqc) with empty FIPS 204/205 context.
//   5. Never emit stub signatures in production/release builds (fail closed).

import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import '../storage/secure_storage.dart';

/// Thrown when PQC native cryptographic operations cannot be completed.
///
/// Extends [StateError] so callers catching either [MlDsaUnavailableException]
/// or [StateError] handle PQC unavailability fail-closed.
class MlDsaUnavailableException extends StateError {
  MlDsaUnavailableException(super.message);
}

class MlDsaService {
  static const _defaultChannel = MethodChannel('com.cicada.aegis/post_quantum');

  // ── Exact wire-format algorithm IDs (1:1 with Sentry_Gateway pkg/pqc) ────
  static const String algMlDsa87 = 'ML-DSA-87';
  static const String algMlDsa65 = 'ML-DSA-65';
  static const String algSlhDsaSha2128f = 'SLH-DSA-SHA2-128f';
  static const String algMlKem1024 = 'ML-KEM-1024';
  static const String algMlKem768 = 'ML-KEM-768';

  // ── Secure storage keys ──────────────────────────────────────────────────
  static const String keyMlDsa87Secret = 'aegis_ml_dsa87_secret';
  static const String keyMlDsa87Public = 'aegis_ml_dsa87_public';
  static const String keyMlDsa65Secret = 'aegis_ml_dsa65_secret';
  static const String keyMlDsa65Public = 'aegis_ml_dsa65_public';
  static const String keySlhDsaSecret = 'aegis_slh_dsa_sha2_128f_secret';
  static const String keySlhDsaPublic = 'aegis_slh_dsa_sha2_128f_public';
  static const String keyMlKem1024Secret = 'aegis_ml_kem1024_secret';
  static const String keyMlKem1024Public = 'aegis_ml_kem1024_public';
  static const String keyMlKem768Secret = 'aegis_ml_kem768_secret';
  static const String keyMlKem768Public = 'aegis_ml_kem768_public';

  final MethodChannel _channel;

  /// Explicit test-only opt-in to allow empty-string fallback when native
  /// liboqs is unavailable. Ignored in release builds ([kReleaseMode]).
  final bool _allowTestFallback;

  /// Whether liboqs is available on this device.
  /// Defaults to false (fail-closed) until [init] confirms native support.
  bool _nativeAvailable = false;

  /// In-memory copies of key pairs (loaded from secure storage).
  Uint8List? _mlDsa87SecretKey;
  Uint8List? _mlDsa87PublicKey;

  Uint8List? _mlDsa65SecretKey;
  Uint8List? _mlDsa65PublicKey;

  Uint8List? _slhDsaSecretKey;
  Uint8List? _slhDsaPublicKey;

  Uint8List? _mlKem1024SecretKey;
  Uint8List? _mlKem1024PublicKey;

  Uint8List? _mlKem768SecretKey;
  Uint8List? _mlKem768PublicKey;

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
  /// Defaults to false on any missing plugin or platform error.
  Future<void> init() async {
    try {
      debugPrint('[PQ] init() — probing isAvailable...');
      final result = await _channel.invokeMethod<bool>('isAvailable');
      _nativeAvailable = result == true;
      debugPrint('[PQ] init() — isAvailable returned: $result -> _nativeAvailable=$_nativeAvailable');
    } on MissingPluginException {
      _nativeAvailable = false;
      debugPrint('[PQ] init() — MissingPluginException -> _nativeAvailable=false');
    } on PlatformException catch (e) {
      _nativeAvailable = false;
      debugPrint('[PQ] init() — PlatformException: ${e.code} ${e.message}');
    } catch (e) {
      debugPrint('[PQ] init() — unexpected error: $e');
      _nativeAvailable = false;
    }
  }

  // ─────────────────────────────────────────────────────────────────────────
  // Key Generation & Storage
  // ─────────────────────────────────────────────────────────────────────────

  /// Generates and persists the device's crypto-agile PQC key set:
  ///   1. ML-DSA-87 (default routine signature; falls back to legacy ML-DSA-65
  ///      only if an older native bridge does not implement ML-DSA-87).
  ///   2. SLH-DSA-SHA2-128f (cross-family FIPS 205 step-up signature).
  ///   3. ML-KEM-1024 (default FIPS 203 KEM).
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
        'PQC key generation failed: native liboqs bridge is unavailable.',
      );
    }

    // 1. Routine signature keypair: ML-DSA-87 preferred, legacy ML-DSA-65 fallback
    //    only if native bridge reports MissingPluginException for ML-DSA-87.
    bool generatedMlDsa87 = false;
    try {
      final result = await _channel.invokeMethod<Map>('generateMlDsa87KeyPair');
      if (result == null ||
          result['public_key'] is! Uint8List ||
          result['secret_key'] is! Uint8List) {
        throw MlDsaUnavailableException(
          'ML-DSA-87 key generation returned invalid or null key material.',
        );
      }
      _mlDsa87PublicKey = result['public_key'] as Uint8List;
      _mlDsa87SecretKey = result['secret_key'] as Uint8List;
      await storage.write(keyMlDsa87Secret, _bytesToHex(_mlDsa87SecretKey!.toList()));
      await storage.write(keyMlDsa87Public, _bytesToHex(_mlDsa87PublicKey!.toList()));
      generatedMlDsa87 = true;
      debugPrint('[PQ] ML-DSA-87 keys generated (${_mlDsa87PublicKey!.length}B pk)');
    } on MissingPluginException {
      // Legacy fallback for older native bridges implementing only ML-DSA-65.
      await _generateAndStoreMlDsa65(storage);
    } on MlDsaUnavailableException {
      rethrow;
    } on PlatformException catch (e) {
      if (e.code == 'PQ_NOT_AVAILABLE') {
        _nativeAvailable = false;
      }
      if (_canUseTestFallback) return;
      throw MlDsaUnavailableException(
        'ML-DSA-87 key generation failed (${e.code}): ${e.message}',
      );
    }

    if (!generatedMlDsa87) {
      return;
    }

    // 2. Cross-family step-up keypair: SLH-DSA-SHA2-128f (FIPS 205)
    try {
      final slh = await _channel.invokeMethod<Map>('generateSlhDsaSha2128fKeyPair');
      if (slh != null &&
          slh['public_key'] is Uint8List &&
          slh['secret_key'] is Uint8List) {
        _slhDsaPublicKey = slh['public_key'] as Uint8List;
        _slhDsaSecretKey = slh['secret_key'] as Uint8List;
        await storage.write(keySlhDsaSecret, _bytesToHex(_slhDsaSecretKey!.toList()));
        await storage.write(keySlhDsaPublic, _bytesToHex(_slhDsaPublicKey!.toList()));
        debugPrint('[PQ] SLH-DSA-SHA2-128f keys generated (${_slhDsaPublicKey!.length}B pk)');
      }
    } on MissingPluginException {
      debugPrint('[PQ] SLH-DSA-SHA2-128f not implemented by native bridge');
    } on PlatformException catch (e) {
      if (e.code == 'PQ_NOT_AVAILABLE') {
        _nativeAvailable = false;
      }
      if (!_canUseTestFallback) {
        throw MlDsaUnavailableException(
          'SLH-DSA-SHA2-128f key generation failed (${e.code}): ${e.message}',
        );
      }
    }

    // 3. Default KEM keypair: ML-KEM-1024 (FIPS 203 Category 5)
    try {
      final kem = await _channel.invokeMethod<Map>('generateMlKem1024KeyPair');
      if (kem != null &&
          kem['public_key'] is Uint8List &&
          kem['secret_key'] is Uint8List) {
        _mlKem1024PublicKey = kem['public_key'] as Uint8List;
        _mlKem1024SecretKey = kem['secret_key'] as Uint8List;
        await storage.write(keyMlKem1024Secret, _bytesToHex(_mlKem1024SecretKey!.toList()));
        await storage.write(keyMlKem1024Public, _bytesToHex(_mlKem1024PublicKey!.toList()));
        debugPrint('[PQ] ML-KEM-1024 keys generated (${_mlKem1024PublicKey!.length}B pk)');
      }
    } on MissingPluginException {
      debugPrint('[PQ] ML-KEM-1024 not implemented by native bridge');
    } on PlatformException catch (e) {
      if (e.code == 'PQ_NOT_AVAILABLE') {
        _nativeAvailable = false;
      }
      if (!_canUseTestFallback) {
        throw MlDsaUnavailableException(
          'ML-KEM-1024 key generation failed (${e.code}): ${e.message}',
        );
      }
    }
  }

  Future<void> _generateAndStoreMlDsa65(SecureStorage storage) async {
    try {
      final result = await _channel.invokeMethod<Map>('generateMlDsa65KeyPair');
      if (result == null ||
          result['public_key'] is! Uint8List ||
          result['secret_key'] is! Uint8List) {
        throw MlDsaUnavailableException(
          'ML-DSA-65 key generation returned invalid or null key material.',
        );
      }
      _mlDsa65PublicKey = result['public_key'] as Uint8List;
      _mlDsa65SecretKey = result['secret_key'] as Uint8List;
      await storage.write(keyMlDsa65Secret, _bytesToHex(_mlDsa65SecretKey!.toList()));
      await storage.write(keyMlDsa65Public, _bytesToHex(_mlDsa65PublicKey!.toList()));
      debugPrint('[PQ] Legacy ML-DSA-65 keys generated (${_mlDsa65PublicKey!.length}B pk)');
    } on MlDsaUnavailableException {
      rethrow;
    } on PlatformException catch (e) {
      if (e.code == 'PQ_NOT_AVAILABLE') {
        _nativeAvailable = false;
      }
      if (_canUseTestFallback) return;
      throw MlDsaUnavailableException(
        'ML-DSA-65 key generation failed (${e.code}): ${e.message}',
      );
    } on MissingPluginException {
      _nativeAvailable = false;
      if (_canUseTestFallback) return;
      throw MlDsaUnavailableException(
        'PQC key generation failed: native platform channel missing.',
      );
    }
  }

  /// Load persisted PQC key pairs from secure storage.
  ///
  /// Supports both newly paired devices (ML-DSA-87 + SLH-DSA-SHA2-128f +
  /// ML-KEM-1024) and legacy paired devices (ML-DSA-65 + ML-KEM-768).
  /// Returns true if a routine signing keypair (ML-DSA-87 or ML-DSA-65) loaded.
  Future<bool> loadFromStorage(SecureStorage storage) async {
    bool loadedSig = false;

    final sec87 = await storage.read(keyMlDsa87Secret);
    final pub87 = await storage.read(keyMlDsa87Public);
    if (sec87 != null && pub87 != null && sec87.isNotEmpty && pub87.isNotEmpty) {
      _mlDsa87SecretKey = Uint8List.fromList(_hexToBytes(sec87));
      _mlDsa87PublicKey = Uint8List.fromList(_hexToBytes(pub87));
      loadedSig = true;
    }

    final sec65 = await storage.read(keyMlDsa65Secret);
    final pub65 = await storage.read(keyMlDsa65Public);
    if (sec65 != null && pub65 != null && sec65.isNotEmpty && pub65.isNotEmpty) {
      _mlDsa65SecretKey = Uint8List.fromList(_hexToBytes(sec65));
      _mlDsa65PublicKey = Uint8List.fromList(_hexToBytes(pub65));
      loadedSig = true;
    }

    final secSlh = await storage.read(keySlhDsaSecret);
    final pubSlh = await storage.read(keySlhDsaPublic);
    if (secSlh != null && pubSlh != null && secSlh.isNotEmpty && pubSlh.isNotEmpty) {
      _slhDsaSecretKey = Uint8List.fromList(_hexToBytes(secSlh));
      _slhDsaPublicKey = Uint8List.fromList(_hexToBytes(pubSlh));
    }

    final secKem1024 = await storage.read(keyMlKem1024Secret);
    final pubKem1024 = await storage.read(keyMlKem1024Public);
    if (secKem1024 != null && pubKem1024 != null && secKem1024.isNotEmpty && pubKem1024.isNotEmpty) {
      _mlKem1024SecretKey = Uint8List.fromList(_hexToBytes(secKem1024));
      _mlKem1024PublicKey = Uint8List.fromList(_hexToBytes(pubKem1024));
    }

    final secKem768 = await storage.read(keyMlKem768Secret);
    final pubKem768 = await storage.read(keyMlKem768Public);
    if (secKem768 != null && pubKem768 != null && secKem768.isNotEmpty && pubKem768.isNotEmpty) {
      _mlKem768SecretKey = Uint8List.fromList(_hexToBytes(secKem768));
      _mlKem768PublicKey = Uint8List.fromList(_hexToBytes(pubKem768));
    }

    return loadedSig;
  }

  // ─────────────────────────────────────────────────────────────────────────
  // Public Key Export (Standard Base64 — matches Go base64.StdEncoding)
  // ─────────────────────────────────────────────────────────────────────────

  /// Returns the active routine signing public key (ML-DSA-87 preferred,
  /// falling back to legacy ML-DSA-65) as standard base64, or empty string.
  String getPublicKeyBase64() {
    if (_mlDsa87PublicKey != null) return base64Encode(_mlDsa87PublicKey!);
    if (_mlDsa65PublicKey != null) return base64Encode(_mlDsa65PublicKey!);
    return '';
  }

  /// ML-DSA-87 public key (2592 bytes decoded), or empty string.
  String getMlDsa87PublicKeyBase64() {
    if (_mlDsa87PublicKey == null) return '';
    return base64Encode(_mlDsa87PublicKey!);
  }

  /// Legacy ML-DSA-65 public key (1952 bytes decoded), or empty string.
  String getMlDsa65PublicKeyBase64() {
    if (_mlDsa65PublicKey == null) return '';
    return base64Encode(_mlDsa65PublicKey!);
  }

  /// SLH-DSA-SHA2-128f public key (32 bytes decoded), or empty string.
  String getSlhDsaPublicKeyBase64() {
    if (_slhDsaPublicKey == null) return '';
    return base64Encode(_slhDsaPublicKey!);
  }

  /// ML-KEM-1024 public key (1568 bytes decoded), or empty string.
  String getMlKem1024PublicKeyBase64() {
    if (_mlKem1024PublicKey == null) return '';
    return base64Encode(_mlKem1024PublicKey!);
  }

  /// Legacy ML-KEM-768 public key (1184 bytes decoded), or empty string.
  String getMlKem768PublicKeyBase64() {
    if (_mlKem768PublicKey == null) return '';
    return base64Encode(_mlKem768PublicKey!);
  }

  // ─────────────────────────────────────────────────────────────────────────
  // Crypto-Agile Signing (ML-DSA-87 / ML-DSA-65 / SLH-DSA-SHA2-128f)
  // ─────────────────────────────────────────────────────────────────────────

  /// Signs [payload] using the active routine signature algorithm
  /// (`ML-DSA-87` preferred; legacy `ML-DSA-65` if only legacy key is loaded).
  ///
  /// Fails closed by throwing [MlDsaUnavailableException] if native liboqs is
  /// unavailable, no secret key is loaded, or signing fails.
  Future<String> sign(String payload) async {
    if (!_nativeAvailable) {
      if (_canUseTestFallback) return '';
      throw MlDsaUnavailableException(
        '$activeSigAlg signing failed: native liboqs bridge is unavailable.',
      );
    }
    if (_mlDsa87SecretKey != null) {
      return _signWithChannel('signMlDsa87', algMlDsa87, payload, _mlDsa87SecretKey!);
    }
    if (_mlDsa65SecretKey != null) {
      return _signWithChannel('signMlDsa65', algMlDsa65, payload, _mlDsa65SecretKey!);
    }
    if (_canUseTestFallback) return '';
    throw MlDsaUnavailableException(
      '$activeSigAlg signing failed: no ML-DSA secret key loaded.',
    );
  }

  /// Explicitly signs [payload] with ML-DSA-87 (FIPS 204 Category 5).
  Future<String> signMlDsa87(String payload) async {
    if (!_nativeAvailable) {
      if (_canUseTestFallback) return '';
      throw MlDsaUnavailableException(
        'ML-DSA-87 signing failed: native liboqs bridge is unavailable.',
      );
    }
    if (_mlDsa87SecretKey == null) {
      if (_canUseTestFallback) return '';
      throw MlDsaUnavailableException(
        'ML-DSA-87 signing failed: no ML-DSA-87 secret key loaded.',
      );
    }
    return _signWithChannel('signMlDsa87', algMlDsa87, payload, _mlDsa87SecretKey!);
  }

  /// Explicitly signs [payload] with legacy ML-DSA-65 (FIPS 204 Category 3).
  Future<String> signMlDsa65(String payload) async {
    if (!_nativeAvailable) {
      if (_canUseTestFallback) return '';
      throw MlDsaUnavailableException(
        'ML-DSA-65 signing failed: native liboqs bridge is unavailable.',
      );
    }
    if (_mlDsa65SecretKey == null) {
      if (_canUseTestFallback) return '';
      throw MlDsaUnavailableException(
        'ML-DSA-65 signing failed: no ML-DSA-65 secret key loaded.',
      );
    }
    return _signWithChannel('signMlDsa65', algMlDsa65, payload, _mlDsa65SecretKey!);
  }

  /// Signs [payload] with SLH-DSA-SHA2-128f (FIPS 205 stateless hash-based
  /// signature) for cross-family step-up verification on critical/tainted holds.
  Future<String> signSlhDsa(String payload) async {
    if (!_nativeAvailable) {
      if (_canUseTestFallback) return '';
      throw MlDsaUnavailableException(
        'SLH-DSA-SHA2-128f signing failed: native liboqs bridge is unavailable.',
      );
    }
    if (_slhDsaSecretKey == null) {
      if (_canUseTestFallback) return '';
      throw MlDsaUnavailableException(
        'SLH-DSA-SHA2-128f signing failed: no SLH-DSA secret key loaded.',
      );
    }
    return _signWithChannel('signSlhDsaSha2128f', algSlhDsaSha2128f, payload, _slhDsaSecretKey!);
  }

  Future<String> _signWithChannel(
    String method,
    String algName,
    String payload,
    Uint8List secretKey,
  ) async {
    try {
      final messageBytes = Uint8List.fromList(utf8.encode(payload));
      final result = await _channel.invokeMethod<Uint8List>(method, {
        'message': messageBytes,
        'secret_key': secretKey,
      });
      if (result == null || result.isEmpty) {
        throw MlDsaUnavailableException(
          '$algName native signing returned an empty signature.',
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
        '$algName native signing error (${e.code}): ${e.message}',
      );
    } on MissingPluginException {
      _nativeAvailable = false;
      throw MlDsaUnavailableException(
        '$algName signing failed: native platform channel missing.',
      );
    }
  }

  // ─────────────────────────────────────────────────────────────────────────
  // ML-KEM-1024 (Default) & ML-KEM-768 (Legacy Compat)
  // ─────────────────────────────────────────────────────────────────────────

  /// Generates an ML-KEM-1024 key pair via the native bridge.
  Future<Map<String, Uint8List>?> generateMlKem1024KeyPair() async {
    return _invokeKeygen('generateMlKem1024KeyPair');
  }

  /// Encapsulates a shared secret using the recipient's ML-KEM-1024 public key.
  Future<Map<String, Uint8List>?> encapsulateMlKem1024(List<int> publicKey) async {
    return _invokeEncaps('encapsulateMlKem1024', publicKey);
  }

  /// Decapsulates an ML-KEM-1024 ciphertext using [secretKey] (or the stored key).
  Future<Uint8List?> decapsulateMlKem1024(
    List<int> ciphertext, {
    List<int>? secretKey,
  }) async {
    final sk = secretKey != null ? Uint8List.fromList(secretKey) : _mlKem1024SecretKey;
    if (sk == null) return null;
    return _invokeDecaps('decapsulateMlKem1024', ciphertext, sk);
  }

  /// Generates a legacy ML-KEM-768 key pair via the native bridge.
  Future<Map<String, Uint8List>?> generateMlKem768KeyPair() async {
    return _invokeKeygen('generateMlKem768KeyPair');
  }

  /// Encapsulates a shared secret using the recipient's legacy ML-KEM-768 public key.
  Future<Map<String, Uint8List>?> encapsulateMlKem768(List<int> publicKey) async {
    return _invokeEncaps('encapsulateMlKem768', publicKey);
  }

  /// Decapsulates a legacy ML-KEM-768 ciphertext using [secretKey] (or stored key).
  Future<Uint8List?> decapsulateMlKem768(
    List<int> ciphertext, {
    List<int>? secretKey,
  }) async {
    final sk = secretKey != null ? Uint8List.fromList(secretKey) : _mlKem768SecretKey;
    if (sk == null) return null;
    return _invokeDecaps('decapsulateMlKem768', ciphertext, sk);
  }

  /// Crypto-agile KEM decapsulation dispatching on `payload.ml_kem_alg`
  /// (`"ML-KEM-1024"` or legacy `"ML-KEM-768"`).
  Future<Uint8List?> decapsulate(
    String mlKemAlg,
    List<int> ciphertext, {
    List<int>? secretKey,
  }) async {
    switch (mlKemAlg) {
      case algMlKem1024:
        return decapsulateMlKem1024(ciphertext, secretKey: secretKey);
      case algMlKem768:
        return decapsulateMlKem768(ciphertext, secretKey: secretKey);
      default:
        return null;
    }
  }

  Future<Map<String, Uint8List>?> _invokeKeygen(String method) async {
    if (!_nativeAvailable) return null;
    try {
      final result = await _channel.invokeMethod<Map>(method);
      if (result != null &&
          result['public_key'] is Uint8List &&
          result['secret_key'] is Uint8List) {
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

  Future<Map<String, Uint8List>?> _invokeEncaps(String method, List<int> publicKey) async {
    if (!_nativeAvailable) return null;
    try {
      final result = await _channel.invokeMethod<Map>(method, {
        'public_key': Uint8List.fromList(publicKey),
      });
      if (result != null &&
          result['ciphertext'] is Uint8List &&
          result['shared_secret'] is Uint8List) {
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

  Future<Uint8List?> _invokeDecaps(
    String method,
    List<int> ciphertext,
    Uint8List secretKey,
  ) async {
    if (!_nativeAvailable) return null;
    try {
      return await _channel.invokeMethod<Uint8List>(method, {
        'ciphertext': Uint8List.fromList(ciphertext),
        'secret_key': secretKey,
      });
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

  /// Active routine signature algorithm ID (`ML-DSA-87` default, or `ML-DSA-65`
  /// when operating on a legacy paired key).
  String get activeSigAlg {
    if (_mlDsa87SecretKey != null) return algMlDsa87;
    if (_mlDsa65SecretKey != null) return algMlDsa65;
    return algMlDsa87;
  }

  /// Whether routine PQC signing (ML-DSA-87 or legacy ML-DSA-65) is ready.
  bool get isAvailable =>
      _nativeAvailable && (_mlDsa87SecretKey != null || _mlDsa65SecretKey != null);

  /// Whether cross-family SLH-DSA-SHA2-128f step-up signing is ready.
  bool get hasSlhDsaKey => _nativeAvailable && _slhDsaSecretKey != null;

  /// Whether ML-KEM-1024 decapsulation key material is loaded.
  bool get hasMlKem1024Key => _nativeAvailable && _mlKem1024SecretKey != null;

  /// Whether the native liboqs bridge is compiled into this build.
  bool get isNativeAvailable => _nativeAvailable;

  void dispose() {
    _zeroAndClear(_mlDsa87SecretKey);
    _zeroAndClear(_mlDsa65SecretKey);
    _zeroAndClear(_slhDsaSecretKey);
    _zeroAndClear(_mlKem1024SecretKey);
    _zeroAndClear(_mlKem768SecretKey);
    _mlDsa87SecretKey = null;
    _mlDsa87PublicKey = null;
    _mlDsa65SecretKey = null;
    _mlDsa65PublicKey = null;
    _slhDsaSecretKey = null;
    _slhDsaPublicKey = null;
    _mlKem1024SecretKey = null;
    _mlKem1024PublicKey = null;
    _mlKem768SecretKey = null;
    _mlKem768PublicKey = null;
  }

  void _zeroAndClear(Uint8List? buf) {
    if (buf != null) {
      buf.fillRange(0, buf.length, 0);
    }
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
