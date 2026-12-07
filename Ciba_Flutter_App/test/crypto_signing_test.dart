// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:aegis_ciba_companion/core/crypto/ed25519_service.dart';
import 'package:aegis_ciba_companion/core/crypto/ml_dsa_service.dart';
import 'package:aegis_ciba_companion/core/storage/secure_storage.dart';
import 'package:aegis_ciba_companion/config/constants.dart';
import 'package:aegis_ciba_companion/features/alerts/models/alert_model.dart';
import 'package:aegis_ciba_companion/features/decision/bloc/decision_bloc.dart';

/// In-memory implementation of SecureStorage for testing.
/// Replaces FlutterSecureStorage so tests don't need a real device.
class InMemoryStorage extends SecureStorage {
  final _store = <String, String>{};

  @override
  Future<void> write(String key, String value) async {
    _store[key] = value;
  }

  @override
  Future<String?> read(String key) async => _store[key];

  @override
  Future<void> delete(String key) async => _store.remove(key);
}

void main() {
  late Ed25519Service ed25519;
  late MlDsaService mlDsa;
  late InMemoryStorage storage;

  setUp(() {
    ed25519 = Ed25519Service();
    mlDsa = MlDsaService();
    storage = InMemoryStorage();
  });

  // ─────────────────────────────────────────────────────────────────────────────
  // Ed25519Service — crypto round-trip
  // ─────────────────────────────────────────────────────────────────────────────
  group('Ed25519Service — full round-trip', () {
    test('generates a key pair and persists to storage', () async {
      await ed25519.generateAndStore(storage);

      // Keys should be written to storage
      final seedB64 = await storage.read(AppConstants.keyEd25519Seed);
      final pubB64 = await storage.read(AppConstants.keyEd25519Public);
      expect(seedB64, isNotNull);
      expect(pubB64, isNotNull);

      // Public key should be valid base64 of reasonable length
      final pubBytes = base64Decode(pubB64!);
      expect(pubBytes.length, equals(32)); // Ed25519 public key is 32 bytes
    });

    test('loads a previously generated key pair from storage', () async {
      await ed25519.generateAndStore(storage);
      final pubKey1 = await ed25519.getPublicKeyBase64();

      // Create a new service instance and load from the same storage
      final ed25519Loaded = Ed25519Service();
      final loaded = await ed25519Loaded.loadFromStorage(storage);
      expect(loaded, isTrue);

      final pubKey2 = await ed25519Loaded.getPublicKeyBase64();
      expect(pubKey2, equals(pubKey1)); // Same key pair recovered
    });

    test('signs a payload and produces a 64-byte signature (Go compat)', () async {
      await ed25519.generateAndStore(storage);

      final payload = 'hold_ref|APPROVE|abc123|2026-01-01T00:00:00Z|hash';
      final signatureB64 = await ed25519.sign(payload);

      // Verify the raw signature is exactly 64 bytes
      final signatureBytes = base64Decode(signatureB64);
      expect(
        signatureBytes.length,
        equals(64),
        reason: 'Ed25519 signatures MUST be exactly 64 bytes for Go-side '
            'compatibility. The cryptography package may append the 32-byte '
            'public key (96 bytes total) — the service must trim to 64.',
      );
    });

    test('signature round-trip: sign → verify succeeds', () async {
      await ed25519.generateAndStore(storage);

      final payload = 'hold_ref|REJECT|nonce456|2026-01-01T00:00:00Z|hash';
      final signatureB64 = await ed25519.sign(payload);
      final pubKeyB64 = await ed25519.getPublicKeyBase64();

      final isValid = await ed25519.verify(payload, signatureB64, pubKeyB64);
      expect(isValid, isTrue,
          reason: 'Ed25519 signature verification must succeed for a '
              'correctly signed payload.');
    });

    test('rejects a tampered payload', () async {
      await ed25519.generateAndStore(storage);

      final originalPayload = 'hold_ref|APPROVE|nonce789|2026-01-01T00:00:00Z|hash';
      final tamperedPayload = 'hold_ref|REJECT|nonce789|2026-01-01T00:00:00Z|hash';
      final signatureB64 = await ed25519.sign(originalPayload);
      final pubKeyB64 = await ed25519.getPublicKeyBase64();

      final isValid = await ed25519.verify(tamperedPayload, signatureB64, pubKeyB64);
      expect(isValid, isFalse,
          reason: 'A modified payload must fail verification — this is the '
              'non-repudiation guarantee.');
    });

    test('loadFromStorage returns false when no keys exist', () async {
      final freshService = Ed25519Service();
      final loaded = await freshService.loadFromStorage(storage);
      expect(loaded, isFalse);
    });

    test('throws StateError when signing without a key pair', () {
      expect(
        () => ed25519.sign('payload'),
        throwsA(isA<StateError>()),
      );
    });

    test('throws StateError when getting public key without a key pair', () {
      expect(
        () => ed25519.getPublicKeyBase64(),
        throwsA(isA<StateError>()),
      );
    });

    test('hasKeyPair returns false before key generation', () {
      expect(ed25519.hasKeyPair, isFalse);
    });

    test('hasKeyPair returns true after key generation', () async {
      await ed25519.generateAndStore(storage);
      expect(ed25519.hasKeyPair, isTrue);
    });
  });

  // ─────────────────────────────────────────────────────────────────────────────
  // Ed25519Service — 64-byte signature extraction edge cases
  // ─────────────────────────────────────────────────────────────────────────────
  group('Ed25519Service — 64-byte extraction', () {
    test('signature is never longer than 64 bytes', () async {
      // Run multiple sign operations to catch non-determinism
      await ed25519.generateAndStore(storage);

      for (int i = 0; i < 10; i++) {
        final payload = 'test-payload-$i-${DateTime.now().microsecondsSinceEpoch}';
        final sigB64 = await ed25519.sign(payload);
        final sigBytes = base64Decode(sigB64);
        expect(sigBytes.length, 64,
            reason: 'Iteration $i: signature must be exactly 64 bytes.');
      }
    });

    test('same payload produces a valid 64-byte signature each time', () async {
      await ed25519.generateAndStore(storage);
      final payload = 'hold_ref|APPROVE|fixed-nonce|fixed-timestamp|fixed-hash';

      final sig1 = await ed25519.sign(payload);
      final sig2 = await ed25519.sign(payload);

      // Ed25519 is deterministic — same payload + same key = same signature
      expect(sig1, equals(sig2));

      // Both are 64 bytes
      expect(base64Decode(sig1).length, 64);
      expect(base64Decode(sig2).length, 64);
    });
  });

  // ─────────────────────────────────────────────────────────────────────────────
  // Ed25519Service — cross-payload signing (different decisions)
  // ─────────────────────────────────────────────────────────────────────────────
  group('Ed25519Service — different decision payloads', () {
    test('APPROVE and REJECT produce different signatures', () async {
      await ed25519.generateAndStore(storage);

      final approvePayload = 'hold_ref|APPROVE|nonce|ts|hash';
      final rejectPayload = 'hold_ref|REJECT|nonce|ts|hash';

      final approveSig = await ed25519.sign(approvePayload);
      final rejectSig = await ed25519.sign(rejectPayload);

      expect(approveSig, isNot(equals(rejectSig)),
          reason: 'APPROVE and REJECT of the same hold must produce different '
              'signatures to prevent decision forgery.');
    });
  });

  // ─────────────────────────────────────────────────────────────────────────────
  // MlDsaService — fail-closed PQC enforcement (H-04)
  // ─────────────────────────────────────────────────────────────────────────────
  group('MlDsaService — fail-closed when native liboqs unavailable', () {
    setUp(() {
      TestWidgetsFlutterBinding.ensureInitialized();
    });

    test('isAvailable returns false before init and without keys', () {
      expect(mlDsa.isAvailable, isFalse);
      expect(mlDsa.isNativeAvailable, isFalse);
    });

    test('sign fails closed with MlDsaUnavailableException (never emits stub)', () async {
      await expectLater(
        () => mlDsa.sign('any payload'),
        throwsA(isA<MlDsaUnavailableException>().having(
          (e) => e,
          'extends StateError',
          isA<StateError>(),
        )),
      );
    });

    test('sign after failed init fails closed (never emits STUB_ML_DSA65_SIGNATURE)', () async {
      await mlDsa.init();
      expect(mlDsa.isAvailable, isFalse);
      await expectLater(
        () => mlDsa.sign('any payload'),
        throwsA(isA<MlDsaUnavailableException>()),
      );
    });

    test('getPublicKeyBase64 returns empty string when no key loaded', () {
      expect(mlDsa.getPublicKeyBase64(), isEmpty);
    });

    test('loadFromStorage returns false when no keys persisted', () async {
      final loaded = await mlDsa.loadFromStorage(storage);
      expect(loaded, isFalse);
    });

    test('generateAndStore fails closed when native liboqs unavailable', () async {
      await expectLater(
        () => mlDsa.generateAndStore(storage),
        throwsA(isA<MlDsaUnavailableException>()),
      );

      final secret = await storage.read('aegis_ml_dsa65_secret');
      final pub = await storage.read('aegis_ml_dsa65_public');
      expect(secret, isNull);
      expect(pub, isNull);
    });

    test('explicit test fallback returns empty string and never stub string', () async {
      final testFallbackService = MlDsaService(allowTestFallback: true);
      await testFallbackService.init();
      await testFallbackService.generateAndStore(storage);
      final sig = await testFallbackService.sign('any payload');
      expect(sig, isEmpty);
      expect(sig, isNot(contains('STUB')));
    });

    test('multiple calls to init are safe (idempotent)', () async {
      await mlDsa.init();
      await mlDsa.init();
      expect(mlDsa.isAvailable, isFalse);
    });

    test('dispose is safe to call', () {
      mlDsa.dispose();
      mlDsa.dispose();
    });

    test('succeeds end-to-end when native channel reports isAvailable=true', () async {
      const mockChannel = MethodChannel('com.cicada.aegis/post_quantum_test');
      final fakePub = Uint8List.fromList(List<int>.filled(1952, 0xAB));
      final fakeSec = Uint8List.fromList(List<int>.filled(4032, 0xCD));
      final fakeSig = Uint8List.fromList(List<int>.filled(3309, 0xEF));

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(mockChannel, (call) async {
        switch (call.method) {
          case 'isAvailable':
            return true;
          case 'generateMlDsa65KeyPair':
            return {'public_key': fakePub, 'secret_key': fakeSec};
          case 'signMlDsa65':
            return fakeSig;
          default:
            throw MissingPluginException();
        }
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(mockChannel, null);
      });

      final nativeService = MlDsaService(channel: mockChannel);
      await nativeService.init();
      expect(nativeService.isNativeAvailable, isTrue);

      await nativeService.generateAndStore(storage);
      expect(nativeService.isAvailable, isTrue);
      expect(base64Decode(nativeService.getPublicKeyBase64()).length, equals(1952));

      final sigB64 = await nativeService.sign('hold-payload');
      expect(base64Decode(sigB64).length, equals(3309));
      expect(sigB64, isNot(equals('STUB_ML_DSA65_SIGNATURE')));
    });

    test('crypto-agile ML-DSA-87 + SLH-DSA-SHA2-128f + ML-KEM-1024 end-to-end', () async {
      const mockChannel = MethodChannel('com.cicada.aegis/post_quantum_agile_test');
      final fakeDsa87Pub = Uint8List.fromList(List<int>.filled(2592, 0x87));
      final fakeDsa87Sec = Uint8List.fromList(List<int>.filled(4896, 0x78));
      final fakeDsa87Sig = Uint8List.fromList(List<int>.filled(4627, 0x5A));
      final fakeSlhPub = Uint8List.fromList(List<int>.filled(32, 0x12));
      final fakeSlhSec = Uint8List.fromList(List<int>.filled(64, 0x34));
      final fakeSlhSig = Uint8List.fromList(List<int>.filled(17088, 0x9C));
      final fakeKem1024Pub = Uint8List.fromList(List<int>.filled(1568, 0x10));
      final fakeKem1024Sec = Uint8List.fromList(List<int>.filled(3168, 0x24));
      final fakeSharedSecret = Uint8List.fromList(List<int>.filled(32, 0x77));

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(mockChannel, (call) async {
        switch (call.method) {
          case 'isAvailable':
            return true;
          case 'generateMlDsa87KeyPair':
            return {'public_key': fakeDsa87Pub, 'secret_key': fakeDsa87Sec};
          case 'signMlDsa87':
            return fakeDsa87Sig;
          case 'generateSlhDsaSha2128fKeyPair':
            return {'public_key': fakeSlhPub, 'secret_key': fakeSlhSec};
          case 'signSlhDsaSha2128f':
            return fakeSlhSig;
          case 'generateMlKem1024KeyPair':
            return {'public_key': fakeKem1024Pub, 'secret_key': fakeKem1024Sec};
          case 'decapsulateMlKem1024':
            return fakeSharedSecret;
          default:
            throw MissingPluginException();
        }
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(mockChannel, null);
      });

      final service = MlDsaService(channel: mockChannel);
      await service.init();
      await service.generateAndStore(storage);

      expect(service.isAvailable, isTrue);
      expect(service.activeSigAlg, equals('ML-DSA-87'));
      expect(service.hasSlhDsaKey, isTrue);
      expect(service.hasMlKem1024Key, isTrue);
      expect(base64Decode(service.getMlDsa87PublicKeyBase64()).length, equals(2592));
      expect(base64Decode(service.getSlhDsaPublicKeyBase64()).length, equals(32));
      expect(base64Decode(service.getMlKem1024PublicKeyBase64()).length, equals(1568));

      final sig87 = await service.sign('hold-payload');
      final sigSlh = await service.signSlhDsa('hold-payload');
      expect(base64Decode(sig87).length, equals(4627));
      expect(base64Decode(sigSlh).length, equals(17088));

      final reloaded = MlDsaService(channel: mockChannel);
      await reloaded.init();
      expect(await reloaded.loadFromStorage(storage), isTrue);
      expect(reloaded.activeSigAlg, equals('ML-DSA-87'));
      expect(reloaded.hasSlhDsaKey, isTrue);
      expect(reloaded.hasMlKem1024Key, isTrue);

      final ss = await reloaded.decapsulate(
        MlDsaService.algMlKem1024,
        Uint8List.fromList(List<int>.filled(1568, 0xAA)),
      );
      expect(ss, isNotNull);
      expect(ss!.length, equals(32));
    });

    test('legacy ML-DSA-65 + ML-KEM-768 backward compatibility from storage', () async {
      const mockChannel = MethodChannel('com.cicada.aegis/post_quantum_legacy_test');
      final fakeDsa65Pub = Uint8List.fromList(List<int>.filled(1952, 0x65));
      final fakeDsa65Sec = Uint8List.fromList(List<int>.filled(4032, 0x56));
      final fakeDsa65Sig = Uint8List.fromList(List<int>.filled(3309, 0xEE));
      final fakeKem768Sec = Uint8List.fromList(List<int>.filled(2400, 0x76));
      final fakeKem768Pub = Uint8List.fromList(List<int>.filled(1184, 0x67));
      final fakeSs = Uint8List.fromList(List<int>.filled(32, 0x33));

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(mockChannel, (call) async {
        switch (call.method) {
          case 'isAvailable':
            return true;
          case 'signMlDsa65':
            return fakeDsa65Sig;
          case 'decapsulateMlKem768':
            return fakeSs;
          default:
            throw MissingPluginException();
        }
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(mockChannel, null);
      });

      String hexOf(List<int> b) =>
          b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

      await storage.write(MlDsaService.keyMlDsa65Public, hexOf(fakeDsa65Pub));
      await storage.write(MlDsaService.keyMlDsa65Secret, hexOf(fakeDsa65Sec));
      await storage.write(MlDsaService.keyMlKem768Public, hexOf(fakeKem768Pub));
      await storage.write(MlDsaService.keyMlKem768Secret, hexOf(fakeKem768Sec));

      final legacy = MlDsaService(channel: mockChannel);
      await legacy.init();
      expect(await legacy.loadFromStorage(storage), isTrue);
      expect(legacy.activeSigAlg, equals('ML-DSA-65'));
      expect(base64Decode(legacy.getPublicKeyBase64()).length, equals(1952));

      final sig65 = await legacy.sign('legacy-hold-payload');
      expect(base64Decode(sig65).length, equals(3309));

      final ss = await legacy.decapsulate(
        MlDsaService.algMlKem768,
        Uint8List.fromList(List<int>.filled(1088, 0xBB)),
      );
      expect(ss, isNotNull);
      expect(ss!.length, equals(32));
    });

    test('HitlAlert triggers SLH-DSA step-up on critical, tainted, high risk, or explicit flag', () {
      final base = {
        'hold_ref': 'h-1',
        'agent_name': 'agent',
        'tenant_name': 'tenant',
        'action_type': 'db/write',
        'action_detail': 'UPDATE',
        'semantic_mismatch': 0.1,
        'velocity': 'NORMAL',
        'trust_score': 0.9,
        'severity': 'standard',
      };

      expect(HitlAlert.fromJson(base).requiresStepUpPqc, isFalse);
      expect(HitlAlert.fromJson({...base, 'require_step_up_pqc': true}).requiresStepUpPqc, isTrue);
      expect(HitlAlert.fromJson({...base, 'tainted': true}).requiresStepUpPqc, isTrue);
      expect(HitlAlert.fromJson({...base, 'severity': 'critical'}).requiresStepUpPqc, isTrue);
      expect(HitlAlert.fromJson({...base, 'risk_score': 0.85}).requiresStepUpPqc, isTrue);

      final withKem = HitlAlert.fromJson({
        ...base,
        'ml_kem_alg': 'ML-KEM-1024',
        'ml_kem_ciphertext': 'AAAA',
      });
      expect(withKem.mlKemAlg, equals('ML-KEM-1024'));
      expect(withKem.mlKemCiphertext, equals('AAAA'));
    });
  });

  // ─────────────────────────────────────────────────────────────────────────────
  // MlDsaService — integration with Ed25519 (dual signing pattern)
  // ─────────────────────────────────────────────────────────────────────────────
  group('MlDsaService + Ed25519 — dual signing pattern', () {
    test('decision payload produces valid Ed25519 sig and fails closed when PQC unavailable', () async {
      await ed25519.generateAndStore(storage);

      final holdRef = 'hold-test-001';
      final decision = 'APPROVE';
      final nonce = 'abc123';
      final timestamp = '2026-01-01T00:00:00Z';
      final payloadHash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
      final signingPayload = DecisionBloc.formatLengthPrefixedPayload([
        holdRef,
        decision,
        nonce,
        timestamp,
        payloadHash,
      ]);

      final ed25519Sig = await ed25519.sign(signingPayload);
      final pubKey = await ed25519.getPublicKeyBase64();

      // Ed25519 signature is valid
      expect(base64Decode(ed25519Sig).length, equals(64));
      final isValid = await ed25519.verify(signingPayload, ed25519Sig, pubKey);
      expect(isValid, isTrue);

      // ML-DSA-65 fails closed when native liboqs is unavailable
      await expectLater(
        () => mlDsa.sign(signingPayload),
        throwsA(isA<MlDsaUnavailableException>()),
      );
    });

    test('dual signing payload format matches Gateway expectations', () async {
      // Verify the exact length-prefixed format the Gateway's HandleBatchDecisions expects
      await ed25519.generateAndStore(storage);

      final payload = DecisionBloc.formatLengthPrefixedPayload([
        'hold-ref-42',
        'REJECT',
        'nonce-val',
        '2026-05-26T12:00:00Z',
        'sha256-payload-hash',
      ]);
      final sig = await ed25519.sign(payload);

      // The payload format must be length-prefixed and newline-separated:
      // <byte_len>:<field>\n... (no trailing separator)
      expect(payload, equals('11:hold-ref-42\n6:REJECT\n9:nonce-val\n20:2026-05-26T12:00:00Z\n19:sha256-payload-hash'));

      // Signature must be base64-encoded 64 bytes
      final rawSig = base64Decode(sig);
      expect(rawSig.length, 64,
          reason: 'Gateway Go code expects ed25519.SignatureSize (64) bytes. '
              'If a 96-byte signature (64 + 32-byte pub key suffix) is sent, '
              'the Gateway will reject it.');
    });
  });
}
