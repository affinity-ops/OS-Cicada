// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';
import '../../config/constants.dart';

/// Allowed loopback hosts for cleartext HTTP in debug mode ONLY.
const Set<String> _debugLoopbackHosts = {
  'localhost',
  '127.0.0.1',
  '10.0.2.2',
};

/// Validates a gateway base URL and enforces HTTPS-only transport.
///
/// Cleartext `http://` is permitted ONLY when [allowDebugLoopback] is true
/// (defaults to [kDebugMode]) AND the target host is a local loopback address
/// (`localhost`, `127.0.0.1`, or Android emulator `10.0.2.2`).
///
/// Throws [FormatException] on any invalid, non-HTTPS, or malformed URL.
String validateGatewayUrl(
  String rawUrl, {
  bool allowDebugLoopback = kDebugMode,
}) {
  final trimmed = rawUrl.trim();
  if (trimmed.isEmpty) {
    throw const FormatException('Gateway URL must not be empty.');
  }
  if (RegExp(r'[\s\x00-\x1F\x7F]').hasMatch(trimmed)) {
    throw const FormatException('Gateway URL contains invalid whitespace or control characters.');
  }

  final uri = Uri.tryParse(trimmed);
  if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
    throw const FormatException('Gateway URL is malformed or missing scheme/host.');
  }
  if (uri.userInfo.isNotEmpty) {
    throw const FormatException('Gateway URL must not contain embedded credentials.');
  }
  if (uri.hasQuery || uri.hasFragment) {
    throw const FormatException('Gateway URL must not contain query parameters or fragments.');
  }
  if (uri.hasPort && (uri.port < 1 || uri.port > 65535)) {
    throw const FormatException('Gateway URL has an invalid port.');
  }

  final scheme = uri.scheme.toLowerCase();
  final host = uri.host.toLowerCase();

  if (scheme == 'https') {
    return trimmed.endsWith('/') ? trimmed.substring(0, trimmed.length - 1) : trimmed;
  }

  if (scheme == 'http' && allowDebugLoopback && _debugLoopbackHosts.contains(host)) {
    return trimmed.endsWith('/') ? trimmed.substring(0, trimmed.length - 1) : trimmed;
  }

  if (scheme == 'http') {
    throw FormatException(
      'Insecure cleartext HTTP gateway URL rejected ($host). '
      'HTTPS is required outside debug loopback.',
    );
  }

  throw FormatException('Unsupported gateway URL scheme: $scheme (HTTPS required).');
}

/// Constant-time comparison of two base64-encoded 32-byte Ed25519 public keys.
bool constantTimePubKeyEquals(String aBase64, String bBase64) {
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

/// Dio HTTP client configured for the Sentry Gateway mobile API.
///
/// All requests carry the device's Ed25519 public key fingerprint
/// in the X-Device-Fingerprint header for device identification, enforce
/// HTTPS-only transport (except debug loopback), and optionally validate
/// responses against the pinned gateway public key.
class DioClient {
  late final Dio dio;
  final bool _allowDebugLoopback;
  String? _deviceFingerprint;
  String? _pinnedGatewayPubKey;

  DioClient({
    String? baseUrl,
    bool allowDebugLoopback = kDebugMode,
  }) : _allowDebugLoopback = allowDebugLoopback {
    final resolvedBaseUrl = baseUrl != null
        ? validateGatewayUrl(baseUrl, allowDebugLoopback: allowDebugLoopback)
        : AppConstants.gatewayBaseUrl;

    dio = Dio(BaseOptions(
      baseUrl: resolvedBaseUrl,
      connectTimeout: AppConstants.connectTimeout,
      receiveTimeout: AppConstants.receiveTimeout,
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      },
    ));

    // ── Request/response interceptor: enforce HTTPS + inject fingerprint ──
    dio.interceptors.add(InterceptorsWrapper(
      onRequest: (options, handler) {
        try {
          final target = options.uri;
          final origin = '${target.scheme}://${target.host}${target.hasPort ? ':${target.port}' : ''}';
          validateGatewayUrl(origin, allowDebugLoopback: _allowDebugLoopback);
        } on FormatException catch (e) {
          handler.reject(DioException(
            requestOptions: options,
            type: DioExceptionType.badCertificate,
            error: e,
            message: e.message,
          ));
          return;
        }
        if (_deviceFingerprint != null) {
          options.headers['X-Device-Fingerprint'] = _deviceFingerprint;
        }
        handler.next(options);
      },
      onResponse: (response, handler) {
        final headerPk = response.headers.value('x-gateway-pubkey');
        if (_pinnedGatewayPubKey != null &&
            _pinnedGatewayPubKey!.isNotEmpty &&
            headerPk != null &&
            headerPk.isNotEmpty &&
            !constantTimePubKeyEquals(headerPk, _pinnedGatewayPubKey!)) {
          handler.reject(DioException(
            requestOptions: response.requestOptions,
            response: response,
            type: DioExceptionType.badCertificate,
            message: 'Gateway public key header does not match pinned gateway key.',
          ));
          return;
        }
        handler.next(response);
      },
      onError: (error, handler) {
        handler.next(error);
      },
    ));
  }

  /// Set the device fingerprint (Ed25519 public key) for all requests.
  void setDeviceFingerprint(String fingerprint) {
    _deviceFingerprint = fingerprint;
  }

  /// Pin the trusted Gateway Ed25519 public key (base64) for subsequent calls.
  void setPinnedGatewayPubKey(String? pubKeyBase64) {
    _pinnedGatewayPubKey = pubKeyBase64?.trim();
  }

  /// Currently pinned gateway public key, if any.
  String? get pinnedGatewayPubKey => _pinnedGatewayPubKey;

  /// Reconfigure the base URL after validating HTTPS (or debug loopback).
  void setBaseUrl(String url) {
    dio.options.baseUrl = validateGatewayUrl(
      url,
      allowDebugLoopback: _allowDebugLoopback,
    );
  }

  /// Verifies that the remote gateway at the configured base URL serves
  /// the expected pinned Ed25519 public key at `/v1/gateway/pubkey`.
  Future<bool> verifyRemoteGatewayKey(String expectedPubKeyBase64) async {
    final response = await get(AppConstants.pubkeyEndpoint);
    if (response.statusCode != 200 || response.data is! Map<String, dynamic>) {
      return false;
    }
    final remotePk = (response.data as Map<String, dynamic>)['public_key'] as String?;
    if (remotePk == null || remotePk.isEmpty) {
      return false;
    }
    return constantTimePubKeyEquals(remotePk, expectedPubKeyBase64);
  }

  /// POST request with JSON body.
  Future<Response> post(String path, {Map<String, dynamic>? data}) =>
      dio.post(path, data: data);

  /// GET request.
  Future<Response> get(String path, {Map<String, dynamic>? queryParams}) =>
      dio.get(path, queryParameters: queryParams);
}