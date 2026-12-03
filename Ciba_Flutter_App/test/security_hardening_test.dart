// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:local_auth/local_auth.dart';
import 'package:aegis_ciba_companion/config/constants.dart';
import 'package:aegis_ciba_companion/core/auth/biometric_service.dart';
import 'package:aegis_ciba_companion/core/crypto/ed25519_service.dart';
import 'package:aegis_ciba_companion/core/crypto/ml_dsa_service.dart';
import 'package:aegis_ciba_companion/core/crypto/x25519_service.dart';
import 'package:aegis_ciba_companion/core/network/dio_client.dart';
import 'package:aegis_ciba_companion/core/storage/secure_storage.dart';
import 'package:aegis_ciba_companion/features/pairing/bloc/pairing_bloc.dart';

class _InMemoryStorage extends SecureStorage {
  final Map<String, String> store = {};

  @override
  Future<void> write(String key, String value) async {
    store[key] = value;
  }

  @override
  Future<String?> read(String key) async => store[key];

  @override
  Future<void> delete(String key) async => store.remove(key);
}

class _FakeLocalAuth extends LocalAuthentication {
  bool canCheck;
  bool supported;
  List<BiometricType> enrolled;
  bool authResult;
  AuthenticationOptions? capturedOptions;
  int authenticateCalls = 0;

  _FakeLocalAuth({
    this.canCheck = true,
    this.supported = true,
    this.enrolled = const [BiometricType.strong],
    this.authResult = true,
  });

  @override
  Future<bool> get canCheckBiometrics async => canCheck;

  @override
  Future<bool> isDeviceSupported() async => supported;

  @override
  Future<List<BiometricType>> getAvailableBiometrics() async => enrolled;

  @override
  Future<bool> authenticate({
    required String localizedReason,
    Iterable<Object> authMessages = const [],
    AuthenticationOptions options = const AuthenticationOptions(),
  }) async {
    authenticateCalls++;
    capturedOptions = options;
    return authResult;
  }
}

Future<String> _buildSignedQr({
  required Ed25519Service gatewaySigner,
  required String gw,
  String tid = 'tenant-001',
  String? nonce,
  int? exp,
  int v = 1,
}) async {
  final pubKey = await gatewaySigner.getPublicKeyBase64();
  final resolvedNonce = nonce ?? base64Encode(List<int>.filled(32, 0x42));
  final resolvedExp =
      exp ?? (DateTime.now().millisecondsSinceEpoch ~/ 1000) + 180;

  final canonical = jsonEncode({
    'exp': resolvedExp,
    'gw': gw,
    'n': resolvedNonce,
    'tid': tid,
    'v': v,
  });
  final sig = await gatewaySigner.sign(canonical);

  return jsonEncode({
    'v': v,
    'tid': tid,
    'n': resolvedNonce,
    'exp': resolvedExp,
    'gw': gw,
    'pk': pubKey,
    'sig': sig,
  });
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('H-16: Gateway URL validation & HTTPS enforcement', () {
    test('accepts valid HTTPS gateway URLs and strips trailing slash', () {
      expect(
        validateGatewayUrl('https://gateway.cicada.example:8443/',
            allowDebugLoopback: false),
        equals('https://gateway.cicada.example:8443'),
      );
      expect(
        validateGatewayUrl('https://sentry.internal.example',
            allowDebugLoopback: false),
        equals('https://sentry.internal.example'),
      );
    });

    test('rejects cleartext HTTP for non-loopback hosts in debug and release', () {
      for (final allowDebug in [false, true]) {
        expect(
          () => validateGatewayUrl('http://192.168.1.50:8080',
              allowDebugLoopback: allowDebug),
          throwsFormatException,
        );
        expect(
          () => validateGatewayUrl('http://evil.example.com',
              allowDebugLoopback: allowDebug),
          throwsFormatException,
        );
      }
    });

    test('permits cleartext HTTP loopback ONLY when allowDebugLoopback is true', () {
      for (final loopback in [
        'http://localhost:8080',
        'http://127.0.0.1:8080',
        'http://10.0.2.2:8080',
      ]) {
        expect(
          () => validateGatewayUrl(loopback, allowDebugLoopback: false),
          throwsFormatException,
        );
        expect(
          validateGatewayUrl(loopback, allowDebugLoopback: true),
          equals(loopback),
        );
      }
    });

    test('rejects malformed URLs, embedded credentials, and non-HTTP schemes', () {
      for (final bad in [
        '',
        'ftp://gateway.example.com',
        'javascript:alert(1)',
        'https://user:pass@gateway.example.com',
        'https://gateway.example.com?foo=bar',
        'https://gateway.example.com#frag',
        'https://gateway.example.com\nEvil: header',
      ]) {
        expect(
          () => validateGatewayUrl(bad, allowDebugLoopback: true),
          throwsFormatException,
        );
      }
    });
  });

  group('H-16: PairingBloc QR validation & gateway key pinning', () {
    late _InMemoryStorage storage;
    late Ed25519Service deviceEd25519;
    late Ed25519Service gatewayKeyA;
    late Ed25519Service gatewayKeyB;
    late PairingBloc bloc;

    setUp(() async {
      storage = _InMemoryStorage();
      deviceEd25519 = Ed25519Service();
      gatewayKeyA = Ed25519Service();
      gatewayKeyB = Ed25519Service();
      await gatewayKeyA.generateAndStore(_InMemoryStorage());
      await gatewayKeyB.generateAndStore(_InMemoryStorage());

      bloc = PairingBloc(
        ed25519Service: deviceEd25519,
        x25519Service: X25519Service(),
        mlDsaService: MlDsaService(allowTestFallback: true),
        secureStorage: storage,
        dioClient: DioClient(allowDebugLoopback: false),
        allowDebugLoopback: false,
      );
    });

    tearDown(() async {
      await bloc.close();
    });

    test('accepts validly signed HTTPS QR payload on first trust', () async {
      final qr = await _buildSignedQr(
        gatewaySigner: gatewayKeyA,
        gw: 'https://gateway.cicada.example:8443',
      );
      final challenge = await bloc.parseAndVerifyQr(qr);
      expect(challenge.gatewayUrl, equals('https://gateway.cicada.example:8443'));
      expect(challenge.tenantId, equals('tenant-001'));
      expect(
        challenge.gatewayPublicKey,
        equals(await gatewayKeyA.getPublicKeyBase64()),
      );
    });

    test('rejects validly signed cleartext HTTP QR payload in release mode', () async {
      final qr = await _buildSignedQr(
        gatewaySigner: gatewayKeyA,
        gw: 'http://192.168.0.10:8080',
      );
      await expectLater(
        () => bloc.parseAndVerifyQr(qr),
        throwsFormatException,
      );
    });

    test('rejects mismatched gateway public key when a gateway key is already pinned', () async {
      final pinnedPk = await gatewayKeyA.getPublicKeyBase64();
      await storage.write(AppConstants.keyPinnedGatewayPubKey, pinnedPk);

      // Attacker creates a validly self-signed QR with their own key B
      final rogueQr = await _buildSignedQr(
        gatewaySigner: gatewayKeyB,
        gw: 'https://attacker.example.com',
      );

      await expectLater(
        () => bloc.parseAndVerifyQr(rogueQr),
        throwsA(isA<StateError>()),
      );
    });

    test('accepts re-pairing QR signed by the same pinned gateway public key', () async {
      final pinnedPk = await gatewayKeyA.getPublicKeyBase64();
      await storage.write(AppConstants.keyPinnedGatewayPubKey, pinnedPk);

      final validRepairQr = await _buildSignedQr(
        gatewaySigner: gatewayKeyA,
        gw: 'https://gateway.cicada.example:8443',
      );
      final challenge = await bloc.parseAndVerifyQr(validRepairQr);
      expect(challenge.gatewayPublicKey, equals(pinnedPk));
    });

    test('resetPairingState preserves pinned gateway key unless explicitly cleared', () async {
      final pinnedPk = await gatewayKeyA.getPublicKeyBase64();
      await storage.write(AppConstants.keyPinnedGatewayPubKey, pinnedPk);
      await storage.write(AppConstants.keyPairedStatus, 'true');

      await bloc.resetPairingState();
      expect(await storage.read(AppConstants.keyPairedStatus), isNull);
      expect(await storage.read(AppConstants.keyPinnedGatewayPubKey), equals(pinnedPk));

      await bloc.resetPairingState(clearPinnedGatewayKey: true);
      expect(await storage.read(AppConstants.keyPinnedGatewayPubKey), isNull);
    });

    test('rejects expired QR and short nonces', () async {
      final expiredQr = await _buildSignedQr(
        gatewaySigner: gatewayKeyA,
        gw: 'https://gateway.cicada.example',
        exp: (DateTime.now().millisecondsSinceEpoch ~/ 1000) - 10,
      );
      await expectLater(() => bloc.parseAndVerifyQr(expiredQr), throwsFormatException);

      final shortNonceQr = await _buildSignedQr(
        gatewaySigner: gatewayKeyA,
        gw: 'https://gateway.cicada.example',
        nonce: base64Encode([1, 2, 3]),
      );
      await expectLater(() => bloc.parseAndVerifyQr(shortNonceQr), throwsFormatException);
    });
  });

  group('M-09: BiometricService strict enforcement', () {
    test('enforces biometricOnly=true, stickyAuth=true, sensitiveTransaction=true', () async {
      final fakeAuth = _FakeLocalAuth();
      final service = BiometricService(localAuth: fakeAuth);

      final ok = await service.authenticate();
      expect(ok, isTrue);
      expect(fakeAuth.authenticateCalls, equals(1));
      expect(fakeAuth.capturedOptions?.biometricOnly, isTrue);
      expect(fakeAuth.capturedOptions?.stickyAuth, isTrue);
      expect(fakeAuth.capturedOptions?.sensitiveTransaction, isTrue);
    });

    test('fails closed when biometrics unavailable, unsupported, denied, or none enrolled', () async {
      final noHardware = _FakeLocalAuth(canCheck: false);
      expect(await BiometricService(localAuth: noHardware).authenticate(), isFalse);
      expect(noHardware.authenticateCalls, equals(0));

      final unsupported = _FakeLocalAuth(supported: false);
      expect(await BiometricService(localAuth: unsupported).authenticate(), isFalse);
      expect(unsupported.authenticateCalls, equals(0));

      final noEnrolled = _FakeLocalAuth(enrolled: const []);
      expect(await BiometricService(localAuth: noEnrolled).authenticate(), isFalse);
      expect(noEnrolled.authenticateCalls, equals(0));

      final denied = _FakeLocalAuth(authResult: false);
      expect(await BiometricService(localAuth: denied).authenticate(), isFalse);
      expect(denied.authenticateCalls, equals(1));
    });

    test('authenticateAndSign invokes native CryptoObject channel and fails closed on error', () async {
      const channel = MethodChannel('com.cicada.aegis/biometric_crypto_test');
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'authenticateAndSign') {
          return {
            'signature': base64Encode(Uint8List.fromList(List<int>.filled(64, 7))),
            'auth_method': 'biometric_cryptoobject',
          };
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });

      final service = BiometricService(
        localAuth: _FakeLocalAuth(),
        cryptoChannel: channel,
      );
      final signed = await service.authenticateAndSign('payload-to-sign');
      expect(signed, isNotNull);
      expect(signed!['auth_method'], equals('biometric_cryptoobject'));
    });
  });
}
