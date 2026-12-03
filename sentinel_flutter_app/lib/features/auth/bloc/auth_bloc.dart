// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'auth_event.dart';
import 'auth_state.dart';
import '../../../core/storage/secure_storage.dart';
import '../../../core/crypto/ed25519_service.dart';
import '../../../core/crypto/ml_dsa_service.dart';
import '../../../core/auth/biometric_service.dart';
import '../../../core/network/auth_client.dart';
import '../../../config/constants.dart';

final RegExp _validSessionIdPattern = RegExp(r'^[A-Za-z0-9_-]{16,128}$');
final RegExp _validChallengeIdPattern = RegExp(r'^[A-Za-z0-9_-]{16,256}$');

/// Constant-time comparison of two base64-encoded 32-byte Ed25519 public keys.
bool _constantTimePubKeyEquals(String aBase64, String bBase64) {
  try {
    final a = base64Decode(aBase64.trim());
    final b = base64Decode(bBase64.trim());
    if (a.length != 32 || b.length != 32) return false;
    var diff = 0;
    for (var i = 0; i < 32; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  } catch (_) {
    return false;
  }
}

class AuthBloc extends Bloc<AuthEvent, AuthState> {
  final SecureStorage storage;
  final Ed25519Service ed25519Service;
  final MlDsaService mldsaService;
  final BiometricService biometricService;
  final AuthClient authClient;
  final bool _allowDebugLoopback;
  final String? _configuredAdminPin;

  AuthBloc({
    required this.storage,
    required this.ed25519Service,
    required this.mldsaService,
    required this.biometricService,
    required this.authClient,
    bool allowDebugLoopback = kDebugMode,
    String? pinnedAdminPubKey,
  })  : _allowDebugLoopback = allowDebugLoopback,
        _configuredAdminPin = pinnedAdminPubKey,
        super(AuthInitial()) {
    on<AuthInitializeRequested>(_onInitializeRequested);
    on<AuthKeysRevealed>(_onKeysRevealed);
    on<AuthScanRequested>(_onScanRequested);
  }

  /// Builds the structured, domain-separated signing payload for Sentinel auth.
  ///
  /// Prefixing with `"cicada-sentinel-auth-v1:"` and UTF-8 byte-length-framing
  /// the validated origin host, session ID, and challenge nonce prevents
  /// raw-challenge signing oracle abuse and cross-protocol signature replay.
  static String buildSigningPayload({
    required String host,
    required String sessionId,
    required String challengeId,
  }) {
    final hostLen = utf8.encode(host).length;
    final sessionLen = utf8.encode(sessionId).length;
    final challengeLen = utf8.encode(challengeId).length;
    return '${SentinelConstants.signingDomainPrefix}'
        '$hostLen:$host|$sessionLen:$sessionId|$challengeLen:$challengeId';
  }

  /// Builds the canonical QR payload signed by the Master Admin Panel to bind
  /// the QR host, session, challenge, and optional expiry.
  static String buildQrCanonicalPayload({
    required String host,
    required String sessionId,
    required String challengeId,
    int? exp,
  }) {
    final hostLen = utf8.encode(host).length;
    final sessionLen = utf8.encode(sessionId).length;
    final challengeLen = utf8.encode(challengeId).length;
    final base = '${SentinelConstants.qrSigningDomainPrefix}'
        '$hostLen:$host|$sessionLen:$sessionId|$challengeLen:$challengeId';
    return exp != null ? '$base|$exp' : base;
  }

  Future<void> _onInitializeRequested(
    AuthInitializeRequested event,
    Emitter<AuthState> emit,
  ) async {
    emit(AuthLoading('Initializing Crypto Environment...'));
    try {
      await mldsaService.init();

      bool hasEd25519 = await ed25519Service.loadFromStorage(storage);
      if (!hasEd25519) {
        await ed25519Service.generateAndStore(storage);
      }
      final ed25519Pub = await ed25519Service.getPublicKeyBase64();

      String mldsaPub = 'Unavailable on this architecture';
      if (mldsaService.isAvailable || (await mldsaService.loadFromStorage(storage))) {
        if (!mldsaService.isAvailable) {
          await mldsaService.generateAndStore(storage);
        }
        if (mldsaService.isAvailable) {
          mldsaPub = mldsaService.getPublicKeyBase64();
        }
      } else {
        await mldsaService.generateAndStore(storage);
        if (mldsaService.isAvailable) {
          mldsaPub = mldsaService.getPublicKeyBase64();
        }
      }

      emit(AuthReady(ed25519PubKey: ed25519Pub, mldsaPubKey: mldsaPub));
    } catch (e) {
      emit(AuthFailure('Failed to initialize: $e'));
    }
  }

  void _onKeysRevealed(AuthKeysRevealed event, Emitter<AuthState> emit) {
    if (state is AuthReady) {
      final current = state as AuthReady;
      emit(current.copyWith(keysVisible: !current.keysVisible));
    }
  }

  Future<void> _onScanRequested(
    AuthScanRequested event,
    Emitter<AuthState> emit,
  ) async {
    // Preserve current ready state
    AuthReady? previousReadyState;
    if (state is AuthReady) {
      previousReadyState = state as AuthReady;
    }

    emit(AuthLoading('Authenticating...'));

    void fail(String message) {
      emit(AuthFailure(message));
      if (previousReadyState != null) emit(previousReadyState);
    }

    try {
      final uri = Uri.tryParse(event.sessionUrl.trim());
      if (uri == null ||
          uri.scheme != SentinelConstants.qrScheme ||
          uri.host != SentinelConstants.qrHost) {
        fail('Invalid QR format');
        return;
      }

      final sessionId = uri.queryParameters['session']?.trim();
      final challengeId = uri.queryParameters['challenge']?.trim();
      final rawHost = uri.queryParameters['host']?.trim();
      final qrSig = uri.queryParameters['sig']?.trim();
      final qrPk = uri.queryParameters['pk']?.trim();
      final expParam = uri.queryParameters['exp']?.trim();

      if (sessionId == null ||
          challengeId == null ||
          !_validSessionIdPattern.hasMatch(sessionId) ||
          !_validChallengeIdPattern.hasMatch(challengeId)) {
        fail('Invalid or missing session or challenge ID');
        return;
      }

      // Reject missing or invalid/cleartext QR hosts (no hardcoded LAN fallback).
      if (rawHost == null || rawHost.isEmpty) {
        fail('Missing required QR host');
        return;
      }

      final Uri validatedOrigin;
      try {
        validatedOrigin = validateAndNormalizeSentinelOrigin(
          rawHost,
          allowDebugLoopback: _allowDebugLoopback,
        );
      } on FormatException catch (e) {
        fail('Invalid or insecure QR host: ${e.message}');
        return;
      }
      final normalizedOrigin =
          '${validatedOrigin.scheme}://${validatedOrigin.host}${validatedOrigin.hasPort ? ':${validatedOrigin.port}' : ''}';

      // Validate optional QR expiry timestamp.
      int? expInt;
      if (expParam != null && expParam.isNotEmpty) {
        expInt = int.tryParse(expParam);
        if (expInt == null || expInt <= 0) {
          fail('Invalid QR expiry timestamp');
          return;
        }
        final expiryTime = DateTime.fromMillisecondsSinceEpoch(expInt * 1000);
        if (DateTime.now().isAfter(expiryTime)) {
          fail('QR code expired');
          return;
        }
      }

      // Reject unsigned QR codes: require valid 64-byte Ed25519 signature.
      if (qrSig == null || qrSig.isEmpty) {
        fail('Unsigned QR code rejected: missing signature');
        return;
      }
      try {
        final sigBytes = base64Decode(qrSig);
        if (sigBytes.length != 64) {
          fail('Invalid QR signature length');
          return;
        }
      } catch (_) {
        fail('Malformed QR signature encoding');
        return;
      }

      // Enforce pinned admin public key & host (TOFU on first verified login).
      final compileTimePin =
          (_configuredAdminPin ?? SentinelConstants.pinnedAdminPubKey).trim();
      final persistedPin =
          (await storage.read(SentinelConstants.keyPinnedAdminPubKey))?.trim();
      final persistedHost =
          (await storage.read(SentinelConstants.keyPinnedAdminHost))?.trim();

      if (persistedHost != null &&
          persistedHost.isNotEmpty &&
          persistedHost != normalizedOrigin) {
        fail('QR host mismatch: does not match pinned admin host');
        return;
      }

      String verificationKey;
      if (compileTimePin.isNotEmpty) {
        if (qrPk != null &&
            qrPk.isNotEmpty &&
            !_constantTimePubKeyEquals(qrPk, compileTimePin)) {
          fail('QR public key does not match configured admin pin');
          return;
        }
        verificationKey = compileTimePin;
      } else if (persistedPin != null && persistedPin.isNotEmpty) {
        if (qrPk != null &&
            qrPk.isNotEmpty &&
            !_constantTimePubKeyEquals(qrPk, persistedPin)) {
          fail('QR public key does not match pinned admin key');
          return;
        }
        verificationKey = persistedPin;
      } else {
        if (qrPk == null || qrPk.isEmpty) {
          fail('Unsigned QR code rejected: missing admin public key');
          return;
        }
        try {
          if (base64Decode(qrPk).length != 32) {
            fail('Invalid admin public key length in QR');
            return;
          }
        } catch (_) {
          fail('Malformed admin public key in QR');
          return;
        }
        verificationKey = qrPk;
      }

      final canonicalQr = buildQrCanonicalPayload(
        host: normalizedOrigin,
        sessionId: sessionId,
        challengeId: challengeId,
        exp: expInt,
      );
      final qrVerified =
          await ed25519Service.verify(canonicalQr, qrSig, verificationKey);
      if (!qrVerified) {
        fail('QR signature verification failed');
        return;
      }

      final authenticated = await biometricService.authenticate('Authorize Vendor Login');
      if (!authenticated) {
        fail('Biometric auth failed or canceled');
        return;
      }

      if (!ed25519Service.hasKeyPair) {
        fail('Ed25519 keys missing. Restart app.');
        return;
      }

      // Sign structured domain-separated payload (never raw challengeId) to
      // prevent signing-oracle abuse.
      final signingPayload = buildSigningPayload(
        host: normalizedOrigin,
        sessionId: sessionId,
        challengeId: challengeId,
      );

      final ed25519Sig = await ed25519Service.sign(signingPayload);
      final mldsaSig = await mldsaService.sign(signingPayload);

      final ed25519Pub = await ed25519Service.getPublicKeyBase64();
      final mldsaPub = mldsaService.isAvailable ? mldsaService.getPublicKeyBase64() : '';

      final response = await authClient.verifyChallenge(
        host: normalizedOrigin,
        sessionId: sessionId,
        challengeId: challengeId,
        ed25519Signature: ed25519Sig,
        mldsaSignature: mldsaSig,
        ed25519PubKey: ed25519Pub,
        mldsaPubKey: mldsaPub,
        osName: Platform.operatingSystem,
      );

      if (response.statusCode == 200) {
        // Persist pinned admin key + host on first successful authentication.
        if (persistedPin == null || persistedPin.isEmpty) {
          await storage.write(
            SentinelConstants.keyPinnedAdminPubKey,
            verificationKey,
          );
        }
        if (persistedHost == null || persistedHost.isEmpty) {
          await storage.write(
            SentinelConstants.keyPinnedAdminHost,
            normalizedOrigin,
          );
        }
        emit(AuthScanSuccess());
        if (previousReadyState != null) emit(previousReadyState);
      } else {
        fail('Auth Failed: ${response.body}');
      }
    } catch (e) {
      fail('Network Error: Unreachable Gateway');
    }
  }
}
