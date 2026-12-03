// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:local_auth/local_auth.dart';
import 'package:sentinel_flutter_app/config/constants.dart';
import 'package:sentinel_flutter_app/core/auth/biometric_service.dart';
import 'package:sentinel_flutter_app/core/crypto/ed25519_service.dart';
import 'package:sentinel_flutter_app/core/crypto/ml_dsa_service.dart';
import 'package:sentinel_flutter_app/core/network/auth_client.dart';
import 'package:sentinel_flutter_app/core/storage/secure_storage.dart';
import 'package:sentinel_flutter_app/features/auth/bloc/auth_bloc.dart';
import 'package:sentinel_flutter_app/features/auth/bloc/auth_event.dart';
import 'package:sentinel_flutter_app/features/auth/bloc/auth_state.dart';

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
    capturedOptions = options;
    return authResult;
  }
}

Future<String> _buildSignedSentinelQr({
  required Ed25519Service adminSigner,
  required String host,
  required String sessionId,
  required String challengeId,
  int? exp,
  bool includeSig = true,
  bool includePk = true,
}) async {
  final normalizedOrigin = validateAndNormalizeSentinelOrigin(
    host,
    allowDebugLoopback: true,
  );
  final originStr =
      '${normalizedOrigin.scheme}://${normalizedOrigin.host}${normalizedOrigin.hasPort ? ':${normalizedOrigin.port}' : ''}';
  final canonical = AuthBloc.buildQrCanonicalPayload(
    host: originStr,
    sessionId: sessionId,
    challengeId: challengeId,
    exp: exp,
  );
  final sig = await adminSigner.sign(canonical);
  final pk = await adminSigner.getPublicKeyBase64();

  final params = <String, String>{
    'session': sessionId,
    'challenge': challengeId,
    'host': host,
    if (exp != null) 'exp': exp.toString(),
    if (includeSig) 'sig': sig,
    if (includePk) 'pk': pk,
  };
  return Uri(
    scheme: SentinelConstants.qrScheme,
    host: SentinelConstants.qrHost,
    queryParameters: params,
  ).toString();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('H-16: Sentinel AuthClient HTTPS & host validation', () {
    test('builds HTTPS verify URI for bare host and https:// origin', () {
      final client = AuthClient(allowDebugLoopback: false);
      expect(
        client.buildVerifyUri('admin.cicada.example:8443').toString(),
        equals('https://admin.cicada.example:8443/api/auth/verify'),
      );
      expect(
        client.buildVerifyUri('https://admin.cicada.example').toString(),
        equals('https://admin.cicada.example/api/auth/verify'),
      );
    });

    test('rejects cleartext HTTP for non-loopback hosts in debug and release', () {
      for (final allowDebug in [false, true]) {
        final client = AuthClient(allowDebugLoopback: allowDebug);
        expect(
          () => client.buildVerifyUri('http://192.168.0.35:3005'),
          throwsFormatException,
        );
        expect(
          () => client.buildVerifyUri('http://attacker.example.com'),
          throwsFormatException,
        );
      }
    });

    test('permits http:// loopback ONLY when allowDebugLoopback is true', () {
      for (final loopback in [
        'http://localhost:3005',
        'http://127.0.0.1:3005',
        'http://10.0.2.2:3005',
      ]) {
        expect(
          () => AuthClient(allowDebugLoopback: false).buildVerifyUri(loopback),
          throwsFormatException,
        );
        expect(
          AuthClient(allowDebugLoopback: true).buildVerifyUri(loopback).toString(),
          equals('$loopback/api/auth/verify'),
        );
      }
    });

    test('rejects host path/query/userinfo injection', () {
      final client = AuthClient(allowDebugLoopback: true);
      for (final bad in [
        '',
        'admin.cicada.example/evil',
        'user:pass@admin.cicada.example',
        'admin.cicada.example?x=1',
        'admin.cicada.example#frag',
        'ftp://admin.cicada.example',
      ]) {
        expect(() => client.buildVerifyUri(bad), throwsFormatException);
      }
    });
  });

  group('H-16: Sentinel AuthBloc QR signature, pinning, & domain-separated signing', () {
    late _InMemoryStorage storage;
    late Ed25519Service deviceEd25519;
    late Ed25519Service adminSigner;
    late Ed25519Service rogueSigner;

    const validSession = '0123456789abcdef0123456789abcdef';
    const validChallenge = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abcdef';

    setUp(() async {
      storage = _InMemoryStorage();
      deviceEd25519 = Ed25519Service();
      await deviceEd25519.generateAndStore(storage);

      adminSigner = Ed25519Service();
      await adminSigner.generateAndStore(_InMemoryStorage());

      rogueSigner = Ed25519Service();
      await rogueSigner.generateAndStore(_InMemoryStorage());
    });

    test('rejects unsigned QR codes (missing sig)', () async {
      var httpCalled = false;
      final mockHttp = MockClient((_) async {
        httpCalled = true;
        return http.Response('{}', 200);
      });

      final bloc = AuthBloc(
        storage: storage,
        ed25519Service: deviceEd25519,
        mldsaService: MlDsaService(),
        biometricService: BiometricService(localAuth: _FakeLocalAuth()),
        authClient: AuthClient(client: mockHttp, allowDebugLoopback: false),
        allowDebugLoopback: false,
      );

      final unsignedQr = Uri(
        scheme: SentinelConstants.qrScheme,
        host: SentinelConstants.qrHost,
        queryParameters: {
          'session': validSession,
          'challenge': validChallenge,
          'host': 'https://admin.cicada.example',
        },
      ).toString();

      final states = <AuthState>[];
      final sub = bloc.stream.listen(states.add);
      bloc.add(AuthScanRequested(unsignedQr));
      await Future<void>.delayed(const Duration(milliseconds: 50));

      expect(httpCalled, isFalse);
      expect(states.whereType<AuthFailure>(), isNotEmpty);
      expect(
        states.whereType<AuthFailure>().first.error,
        contains('Unsigned QR'),
      );
      await sub.cancel();
      await bloc.close();
    });

    test('signs domain-separated payload (prevents raw-challenge signing oracle) and pins admin key/host', () async {
      Uri? capturedUri;
      Map<String, dynamic>? capturedBody;

      final mockHttp = MockClient((request) async {
        capturedUri = request.url;
        capturedBody = jsonDecode(request.body) as Map<String, dynamic>;
        return http.Response('{"success":true}', 200);
      });

      final bloc = AuthBloc(
        storage: storage,
        ed25519Service: deviceEd25519,
        mldsaService: MlDsaService(),
        biometricService: BiometricService(localAuth: _FakeLocalAuth()),
        authClient: AuthClient(client: mockHttp, allowDebugLoopback: false),
        allowDebugLoopback: false,
      );

      final qr = await _buildSignedSentinelQr(
        adminSigner: adminSigner,
        host: 'https://admin.cicada.example:8443',
        sessionId: validSession,
        challengeId: validChallenge,
      );

      final states = <AuthState>[];
      final sub = bloc.stream.listen(states.add);
      bloc.add(AuthScanRequested(qr));
      await Future<void>.delayed(const Duration(milliseconds: 100));

      expect(states.whereType<AuthScanSuccess>(), isNotEmpty);
      expect(
        capturedUri.toString(),
        equals('https://admin.cicada.example:8443/api/auth/verify'),
      );
      expect(capturedBody, isNotNull);

      final sigB64 = capturedBody!['ed25519_signature'] as String;
      final devicePubB64 = await deviceEd25519.getPublicKeyBase64();

      // Must verify against structured domain-separated payload
      final expectedDomainPayload = AuthBloc.buildSigningPayload(
        host: 'https://admin.cicada.example:8443',
        sessionId: validSession,
        challengeId: validChallenge,
      );
      expect(
        expectedDomainPayload.startsWith('cicada-sentinel-auth-v1:'),
        isTrue,
      );
      expect(
        await deviceEd25519.verify(expectedDomainPayload, sigB64, devicePubB64),
        isTrue,
      );

      // Must NOT verify against raw challengeId (oracle prevented!)
      expect(
        await deviceEd25519.verify(validChallenge, sigB64, devicePubB64),
        isFalse,
      );

      // Admin public key & host are pinned after first successful auth
      expect(
        await storage.read(SentinelConstants.keyPinnedAdminPubKey),
        equals(await adminSigner.getPublicKeyBase64()),
      );
      expect(
        await storage.read(SentinelConstants.keyPinnedAdminHost),
        equals('https://admin.cicada.example:8443'),
      );

      // Subsequent QR with a rogue host or rogue key MUST be rejected
      final rogueQr = await _buildSignedSentinelQr(
        adminSigner: rogueSigner,
        host: 'https://admin.cicada.example:8443',
        sessionId: validSession,
        challengeId: validChallenge,
      );
      states.clear();
      bloc.add(AuthScanRequested(rogueQr));
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(states.whereType<AuthFailure>(), isNotEmpty);

      await sub.cancel();
      await bloc.close();
    });
  });

  group('M-09: Sentinel BiometricService strict enforcement', () {
    test('enforces biometricOnly=true and fails closed when unavailable, unsupported, denied, or unenrolled', () async {
      final fakeAuth = _FakeLocalAuth();
      expect(
        await BiometricService(localAuth: fakeAuth).authenticate('Test'),
        isTrue,
      );
      expect(fakeAuth.capturedOptions?.biometricOnly, isTrue);
      expect(fakeAuth.capturedOptions?.sensitiveTransaction, isTrue);

      expect(
        await BiometricService(localAuth: _FakeLocalAuth(canCheck: false)).authenticate('Test'),
        isFalse,
      );
      expect(
        await BiometricService(localAuth: _FakeLocalAuth(supported: false)).authenticate('Test'),
        isFalse,
      );
      expect(
        await BiometricService(localAuth: _FakeLocalAuth(enrolled: const [])).authenticate('Test'),
        isFalse,
      );
      expect(
        await BiometricService(localAuth: _FakeLocalAuth(authResult: false)).authenticate('Test'),
        isFalse,
      );
    });
  });
}
