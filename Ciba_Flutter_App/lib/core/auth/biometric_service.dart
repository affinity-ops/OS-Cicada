// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import 'package:flutter/services.dart';
import 'package:local_auth/local_auth.dart';

/// Strict biometric authentication service.
///
/// Security invariants:
///   1. Enforces `biometricOnly: true`, `stickyAuth: true`, and
///      `sensitiveTransaction: true` — no device PIN/pattern/passcode fallback.
///   2. Pre-verifies hardware biometric support and enrolled biometrics;
///      fails closed (`false`) if biometrics are unavailable or unenrolled.
///   3. Exposes hardware-bound CryptoObject / Secure Enclave signing via the
///      native `com.cicada.aegis/biometric_crypto` channel when needed.
class BiometricService {
  static const _defaultCryptoChannel =
      MethodChannel('com.cicada.aegis/biometric_crypto');

  final LocalAuthentication auth;
  final MethodChannel _cryptoChannel;

  BiometricService({
    LocalAuthentication? localAuth,
    MethodChannel? cryptoChannel,
  })  : auth = localAuth ?? LocalAuthentication(),
        _cryptoChannel = cryptoChannel ?? _defaultCryptoChannel;

  /// Enforces strict biometric-only authentication. Fails closed on any error,
  /// missing hardware support, or absence of enrolled biometrics.
  Future<bool> authenticate({
    String reason = 'Please authenticate with biometrics to approve this action',
  }) async {
    try {
      final canCheck = await auth.canCheckBiometrics;
      final deviceSupported = await auth.isDeviceSupported();
      if (!canCheck || !deviceSupported) {
        return false;
      }

      final enrolled = await auth.getAvailableBiometrics();
      if (enrolled.isEmpty) {
        return false;
      }

      return await auth.authenticate(
        localizedReason: reason,
        options: const AuthenticationOptions(
          biometricOnly: true,
          stickyAuth: true,
          useErrorDialogs: true,
          sensitiveTransaction: true,
        ),
      );
    } catch (_) {
      return false;
    }
  }

  /// Hardware-bound biometric authentication + signing via Android Keystore
  /// BiometricPrompt CryptoObject or iOS Secure Enclave `.biometryCurrentSet`.
  ///
  /// Returns the signature map (`signature`, `auth_method`, ...) on success,
  /// or `null` if biometric verification fails or is cancelled.
  Future<Map<String, dynamic>?> authenticateAndSign(
    String payload, {
    String reason = 'Authenticate with biometrics to sign decision',
  }) async {
    if (payload.isEmpty) return null;
    try {
      final result = await _cryptoChannel.invokeMapMethod<String, dynamic>(
        'authenticateAndSign',
        {
          'payload': payload,
          'reason': reason,
        },
      );
      if (result == null ||
          result['signature'] is! String ||
          (result['signature'] as String).isEmpty) {
        return null;
      }
      return result;
    } on PlatformException {
      return null;
    } on MissingPluginException {
      return null;
    } catch (_) {
      return null;
    }
  }
}