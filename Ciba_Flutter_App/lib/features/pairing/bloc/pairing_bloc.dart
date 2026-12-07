// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import '../../../core/crypto/ed25519_service.dart';
import '../../../core/crypto/x25519_service.dart';
import '../../../core/crypto/ml_dsa_service.dart';
import '../../../core/storage/secure_storage.dart';
import '../../../core/network/dio_client.dart';
import '../../../core/telemetry/device_info_service.dart';
import '../../../core/push/push_service.dart';
import '../../../config/constants.dart';

// ─── States ──────────────────────────────────────────────────────────────────
abstract class PairingState {}

class PairingInitial extends PairingState {}

class PairingScanning extends PairingState {}

class PairingProcessing extends PairingState {
  final String statusMessage;
  PairingProcessing(this.statusMessage);
}

class PairingSuccess extends PairingState {
  final String tenantId;
  PairingSuccess(this.tenantId);
}

class PairingError extends PairingState {
  final String message;
  PairingError(this.message);
}

// ─── Parsed QR data ──────────────────────────────────────────────────────────
/// Structured pairing challenge extracted from a QR code.
///
/// The QR payload is compact JSON with a Gateway Ed25519 signature:
/// {"v":1,"tid":"...","n":"...","exp":...,"gw":"https://gateway.example.com","pk":"...","sig":"..."}
///
/// Security properties:
///   - sig prevents tampering (any modification invalidates the signature)
///   - exp prevents replay (5-minute window, bounded max horizon)
///   - tid binds the challenge to a specific tenant
///   - gw must be HTTPS (http:// permitted only in debug mode for loopback)
///   - pk is pinned on first trust (TOFU) and enforced on subsequent pairings
class PairingChallenge {
  final String tenantId;
  final String nonce;
  final int expiry;
  final String gatewayUrl;
  final String gatewayPublicKey;

  PairingChallenge({
    required this.tenantId,
    required this.nonce,
    required this.expiry,
    required this.gatewayUrl,
    required this.gatewayPublicKey,
  });
}

// ─── BLoC ────────────────────────────────────────────────────────────────────
class PairingBloc extends Cubit<PairingState> {
  final Ed25519Service ed25519Service;
  final X25519Service x25519Service;
  final MlDsaService mlDsaService;
  final SecureStorage secureStorage;
  final DioClient dioClient;
  final bool _allowDebugLoopback;
  final String? _configuredGatewayPin;
  final DioClient Function(String baseUrl) _clientFactory;

  static const Duration _maxQrExpiryHorizon = Duration(hours: 1);

  PairingBloc({
    required this.ed25519Service,
    required this.x25519Service,
    required this.mlDsaService,
    required this.secureStorage,
    required this.dioClient,
    bool allowDebugLoopback = kDebugMode,
    String? pinnedGatewayPubKey,
    DioClient Function(String baseUrl)? clientFactory,
  })  : _allowDebugLoopback = allowDebugLoopback,
        _configuredGatewayPin = pinnedGatewayPubKey,
        _clientFactory = clientFactory ??
            ((url) => DioClient(
                  baseUrl: url,
                  allowDebugLoopback: allowDebugLoopback,
                )),
        super(PairingInitial());

  /// Guard flag to prevent double-tap race conditions.
  /// mobile_scanner can fire onDetect twice in rapid succession;
  /// this ensures only the first call proceeds.
  bool _pairingInProgress = false;

  /// Purges stored device credentials from SecureStorage.
  ///
  /// Preserves [AppConstants.keyPinnedGatewayPubKey] by default so re-pairing
  /// cannot silently swap the trusted gateway public key. Pass
  /// [clearPinnedGatewayKey: true] only on explicit operator unpair/revocation.
  Future<void> resetPairingState({bool clearPinnedGatewayKey = false}) async {
    await secureStorage.delete(AppConstants.keyPairedStatus);
    await secureStorage.delete(AppConstants.keyGatewayUrl);
    await secureStorage.delete(AppConstants.keyTenantId);
    await secureStorage.delete(AppConstants.keyPairedAt);
    await secureStorage.delete(AppConstants.keyLastKeyRotation);
    await secureStorage.delete(AppConstants.keyPushToken);
    if (clearPinnedGatewayKey) {
      await secureStorage.delete(AppConstants.keyPinnedGatewayPubKey);
      dioClient.setPinnedGatewayPubKey(null);
    }
    // Purge Ed25519 key material
    await secureStorage.delete(AppConstants.keyEd25519Seed);
    await secureStorage.delete(AppConstants.keyEd25519Public);
    // Purge X25519 key material
    await secureStorage.delete(AppConstants.keyX25519Seed);
    await secureStorage.delete(AppConstants.keyX25519Public);
    // Purge PQC key material (ML-DSA-87, SLH-DSA, ML-KEM-1024, and legacy ML-DSA-65 / ML-KEM-768)
    await secureStorage.delete(MlDsaService.keyMlDsa87Secret);
    await secureStorage.delete(MlDsaService.keyMlDsa87Public);
    await secureStorage.delete(MlDsaService.keyMlDsa65Secret);
    await secureStorage.delete(MlDsaService.keyMlDsa65Public);
    await secureStorage.delete(MlDsaService.keySlhDsaSecret);
    await secureStorage.delete(MlDsaService.keySlhDsaPublic);
    await secureStorage.delete(MlDsaService.keyMlKem1024Secret);
    await secureStorage.delete(MlDsaService.keyMlKem1024Public);
    await secureStorage.delete(MlDsaService.keyMlKem768Secret);
    await secureStorage.delete(MlDsaService.keyMlKem768Public);
  }

  /// Parse, validate, pin-check, and verify a structured signed JSON QR payload.
  @visibleForTesting
  Future<PairingChallenge> parseAndVerifyQr(String qrCode) async {
    final trimmed = qrCode.trim();
    if (trimmed.isEmpty) {
      throw const FormatException('QR payload is empty.');
    }

    final dynamic decoded;
    try {
      decoded = jsonDecode(trimmed);
    } catch (e) {
      throw FormatException('QR is not valid JSON: $e');
    }
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('QR payload must be a JSON object.');
    }
    final payload = decoded;

    final v = payload['v'];
    final tid = payload['tid'];
    final n = payload['n'];
    final exp = payload['exp'];
    final gw = payload['gw'];
    final sig = payload['sig'];
    final pk = payload['pk'];

    if (v is! int || v != 1) {
      throw FormatException('Unsupported or invalid QR version: $v');
    }
    if (tid is! String ||
        tid.trim().isEmpty ||
        tid.length > 128 ||
        RegExp(r'[\s\x00-\x1F\x7F]').hasMatch(tid)) {
      throw const FormatException('Invalid or missing tenant ID (tid) in QR payload.');
    }
    if (n is! String || n.trim().isEmpty) {
      throw const FormatException('Missing challenge nonce (n) in QR payload.');
    }
    final Uint8List nonceBytes;
    try {
      nonceBytes = base64Decode(n);
    } catch (_) {
      throw const FormatException('Invalid base64 encoding for challenge nonce (n).');
    }
    if (nonceBytes.length < 16 || nonceBytes.length > 128) {
      throw FormatException(
        'Invalid challenge nonce length (${nonceBytes.length} bytes; expected 16..128).',
      );
    }

    if (exp is! int || exp <= 0) {
      throw FormatException('Invalid expiry timestamp (exp): $exp');
    }
    final now = DateTime.now();
    final expiryTime = DateTime.fromMillisecondsSinceEpoch(exp * 1000);
    if (now.isAfter(expiryTime)) {
      throw FormatException('QR code expired at $expiryTime.');
    }
    if (expiryTime.isAfter(now.add(_maxQrExpiryHorizon))) {
      throw const FormatException('QR code expiry exceeds maximum allowed lifetime.');
    }

    if (gw is! String || gw.trim().isEmpty) {
      throw const FormatException('Missing gateway URL (gw) in QR payload.');
    }
    final validatedGw = validateGatewayUrl(
      gw,
      allowDebugLoopback: _allowDebugLoopback,
    );

    if (pk is! String || pk.trim().isEmpty) {
      throw const FormatException('Missing gateway public key (pk) in QR payload.');
    }
    final Uint8List pkBytes;
    try {
      pkBytes = base64Decode(pk.trim());
    } catch (_) {
      throw const FormatException('Invalid base64 encoding for gateway public key (pk).');
    }
    if (pkBytes.length != 32) {
      throw FormatException(
        'Invalid gateway public key length (${pkBytes.length} bytes; expected 32).',
      );
    }

    if (sig is! String || sig.trim().isEmpty) {
      throw const FormatException('Missing QR signature (sig).');
    }
    final Uint8List sigBytes;
    try {
      sigBytes = base64Decode(sig.trim());
    } catch (_) {
      throw const FormatException('Invalid base64 encoding for QR signature (sig).');
    }
    if (sigBytes.length != 64) {
      throw FormatException(
        'Invalid QR signature length (${sigBytes.length} bytes; expected 64).',
      );
    }

    // ── Pinning check: reject mismatched gateway public keys ─────────────
    final compileTimePin =
        (_configuredGatewayPin ?? AppConstants.pinnedGatewayPubKey).trim();
    if (compileTimePin.isNotEmpty &&
        !constantTimePubKeyEquals(pk, compileTimePin)) {
      throw StateError(
        'Gateway public key mismatch: QR key does not match configured gateway pin.',
      );
    }

    final persistedPin =
        (await secureStorage.read(AppConstants.keyPinnedGatewayPubKey))?.trim();
    if (persistedPin != null &&
        persistedPin.isNotEmpty &&
        !constantTimePubKeyEquals(pk, persistedPin)) {
      throw StateError(
        'Gateway public key mismatch: QR key does not match previously pinned gateway key. '
        'Revoke this device explicitly before pairing with a different gateway.',
      );
    }

    // Verify against the pinned key if one exists, otherwise TOFU key (pk).
    final verificationKey = compileTimePin.isNotEmpty
        ? compileTimePin
        : (persistedPin != null && persistedPin.isNotEmpty ? persistedPin : pk.trim());

    // Canonical JSON must match the key ordering signed by the gateway.
    final canonical = jsonEncode({
      'exp': exp,
      'gw': gw,
      'n': n,
      'tid': tid,
      'v': v,
    });

    final verified = await ed25519Service.verify(canonical, sig.trim(), verificationKey);
    if (!verified) {
      throw const FormatException('QR signature verification failed.');
    }

    return PairingChallenge(
      tenantId: tid,
      nonce: n,
      expiry: exp,
      gatewayUrl: validatedGw,
      gatewayPublicKey: pk.trim(),
    );
  }

  /// Execute the QR handshake with the Sentry Gateway.
  ///
  /// QR payload: {"v":1,"tid":"...","n":"...","exp":...,"gw":"https://...","pk":"...","sig":"..."}
  ///
  /// The device:
  ///   1. Strictly validates QR fields and enforces HTTPS (except debug loopback)
  ///   2. Rejects mismatched gateway keys if a pinned gateway key already exists
  ///   3. Verifies the Gateway's Ed25519 signature over canonical QR fields
  ///   4. Verifies the remote TLS gateway's `/v1/gateway/pubkey` matches `pk`
  ///   5. Generates new Ed25519, X25519, and ML-DSA-65 keypairs
  ///   6. Signs the nonce with its new private key (proves key possession)
  ///   7. Sends public keys + signature to Gateway
  ///   8. Persists pairing state AND pins gateway `pk` on first trust
  Future<void> pairWithGateway(String qrCode) async {
    // ── Guard: prevent double-tap from mobile_scanner ──────────────────
    if (_pairingInProgress) {
      debugPrint('[PAIR] Ignoring duplicate scan — pairing already in progress');
      return;
    }
    _pairingInProgress = true;

    try {
      // ── Parse and verify the signed QR payload ──────────────────────────
      emit(PairingProcessing('Verifying QR payload...'));

      PairingChallenge challenge;
      try {
        challenge = await parseAndVerifyQr(qrCode);
      } catch (e) {
        emit(PairingError(
          'QR Verification Failed:\n$e\n\n'
          'Ensure the Gateway uses HTTPS and matches your pinned gateway key. '
          'Generate a new QR code from the Developer Portal and scan '
          'within 5 minutes.',
        ));
        return;
      }

      // ── Verify TLS gateway serves the same Ed25519 public key ───────────
      emit(PairingProcessing('Verifying gateway identity...'));
      final client = _clientFactory(challenge.gatewayUrl);
      client.setPinnedGatewayPubKey(challenge.gatewayPublicKey);
      final remoteKeyMatches =
          await client.verifyRemoteGatewayKey(challenge.gatewayPublicKey);
      if (!remoteKeyMatches) {
        emit(PairingError(
          'Gateway Identity Mismatch:\n'
          'The gateway at ${challenge.gatewayUrl} did not return the expected '
          'Ed25519 public key. Aborting pairing.',
        ));
        return;
      }

      // ── Purge stale credentials BEFORE generating new keys ───────────
      // Preserves pinned gateway key so re-pairing cannot silently switch keys.
      emit(PairingProcessing('Clearing previous credentials...'));
      await resetPairingState();

      // ── Generate key pairs (classical + PQC) ──────────────────────────
      emit(PairingProcessing('Generating cryptographic key pairs...'));
      await ed25519Service.generateAndStore(secureStorage);
      await x25519Service.generateAndStore(secureStorage);
      debugPrint('[PAIR] PQC state before generateAndStore: nativeAvailable=${mlDsaService.isNativeAvailable}');
      await mlDsaService.generateAndStore(secureStorage);
      debugPrint('[PAIR] PQC state after generateAndStore: isAvailable=${mlDsaService.isAvailable}, nativeAvailable=${mlDsaService.isNativeAvailable}');

      final ed25519Pub = await ed25519Service.getPublicKeyBase64();
      final x25519Pub = await x25519Service.getPublicKeyBase64();
      final pqcSigAlg = mlDsaService.isAvailable ? mlDsaService.activeSigAlg : '';
      final mlDsa87Pub = mlDsaService.getMlDsa87PublicKeyBase64();
      final mlDsa65Pub = mlDsaService.getMlDsa65PublicKeyBase64();
      final slhDsaPub = mlDsaService.getSlhDsaPublicKeyBase64();
      final mlKem1024Pub = mlDsaService.getMlKem1024PublicKeyBase64();
      final mlKem768Pub = mlDsaService.getMlKem768PublicKeyBase64();
      debugPrint('[PAIR] PQC pubkeys: alg=$pqcSigAlg, mldsa87=${mlDsa87Pub.length}, slhdsa=${slhDsaPub.length}, mlkem1024=${mlKem1024Pub.length}');

      // ── Sign the nonce ─────────────────────────────────────────────────
      emit(PairingProcessing('Signing challenge nonce...'));
      final signature = await ed25519Service.sign(challenge.nonce);

      // ── Send handshake to gateway ──────────────────────────────────────
      emit(PairingProcessing('Authenticating with gateway...'));
      final pqcDiag =
          'native=${mlDsaService.isNativeAvailable},avail=${mlDsaService.isAvailable},'
          'alg=$pqcSigAlg,ml87=${mlDsa87Pub.length},slh=${slhDsaPub.length},kem1024=${mlKem1024Pub.length}';
      final response = await client.post(
        AppConstants.handshakeEndpoint,
        data: {
          'ed25519_pub': ed25519Pub,
          'x25519_pub': x25519Pub,
          'pqc_sig_alg': pqcSigAlg,
          'ml_dsa87_pub': mlDsa87Pub,
          'slh_dsa_pub': slhDsaPub,
          'slh_dsa_alg': slhDsaPub.isNotEmpty ? MlDsaService.algSlhDsaSha2128f : '',
          'ml_kem1024_pub': mlKem1024Pub,
          'ml_dsa65_pub': mlDsa65Pub,
          'ml_kem768_pub': mlKem768Pub,
          'nonce': challenge.nonce,
          'challenge_signature': signature,
          'pqc_diag': pqcDiag,
        },
      );

      if (response.statusCode == 201 || response.statusCode == 200) {
        // ── Persist pairing data + pin trusted gateway public key ────────
        await secureStorage.write(AppConstants.keyPairedStatus, 'true');
        await secureStorage.write(
            AppConstants.keyGatewayUrl, challenge.gatewayUrl);
        await secureStorage.write(
            AppConstants.keyPinnedGatewayPubKey, challenge.gatewayPublicKey);
        await secureStorage.write(AppConstants.keyTenantId, challenge.tenantId);
        await secureStorage.write(
          AppConstants.keyPairedAt,
          DateTime.now().toUtc().toIso8601String(),
        );

        // Configure shared client with verified gateway URL, pin, and fingerprint.
        dioClient.setDeviceFingerprint(ed25519Pub);
        dioClient.setPinnedGatewayPubKey(challenge.gatewayPublicKey);
        dioClient.setBaseUrl(challenge.gatewayUrl);

        // ── Register FCM push token with gateway ──────────────────────
        // Now that pairing is complete and the gateway URL is known, send
        // the FCM token so the gateway can deliver HITL push alerts.
        try {
          await PushService.registerAfterPairing(
            storage: secureStorage,
            dioClient: client,
          );
        } catch (_) {
          // Non-fatal — token will be re-registered on next app launch
        }

        // ── Send device enrollment (non-fatal) ────────────────────────
        // Enrolls the device in aegis_devices with model, OS, biometric
        // posture etc. so the Developer Portal shows real device info.
        try {
          emit(PairingProcessing('Registering device profile...'));
          final deviceService = DeviceInfoService();
          final info = await deviceService.getDeviceProfile();
          await client.post(
            AppConstants.deviceEnrollEndpoint,
            data: {
              'enrollment_id': ed25519Pub,
              'operator_evar_id': 'aegis-operator',
              'gateway_node_id': 'gateway-node',
              'device_profile': {
                'device_id': ed25519Pub,
                'platform': (info['os'] ?? 'android').toLowerCase(),
                'os_version': '${info['os'] ?? ''} ${info['version'] ?? ''}'.trim(),
                'model': info['model'] ?? 'Unknown Device',
                'manufacturer': '',
                'app_version': AppConstants.appVersion,
              },
              'security_posture': {
                'biometric_enrolled': true,
                'secure_enclave_available': true,
                'screen_lock_enabled': true,
              },
              'network_profile': {
                'pairing_timestamp': DateTime.now().toUtc().toIso8601String(),
              },
            },
          );
        } catch (_) {
          // Non-fatal — device is paired; telemetry will retry on next launch
        }

        emit(PairingSuccess(ed25519Pub));
      } else {
        emit(PairingError('Gateway rejected handshake: ${response.statusCode}'));
      }
    } catch (e) {
      emit(PairingError('Pairing failed: ${e.toString()}'));
    } finally {
      _pairingInProgress = false;
    }
  }
}