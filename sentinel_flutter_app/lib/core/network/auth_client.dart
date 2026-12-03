// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;
import '../../config/constants.dart';

/// Allowed loopback hosts for cleartext HTTP in debug mode ONLY.
const Set<String> _sentinelDebugLoopbackHosts = {
  'localhost',
  '127.0.0.1',
  '10.0.2.2',
};

final RegExp _validHostnamePattern = RegExp(
  r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)$',
);

/// Validates and normalizes a Sentinel auth host or origin URL.
///
/// Enforces `https://` for all hosts. Cleartext `http://` is allowed ONLY
/// when [allowDebugLoopback] is true (defaults to [kDebugMode]) AND the host
/// is a local loopback address (`localhost`, `127.0.0.1`, `10.0.2.2`).
///
/// Rejects path injection, embedded credentials, query/fragment components,
/// control characters, and invalid hostnames/ports.
Uri validateAndNormalizeSentinelOrigin(
  String rawHost, {
  bool allowDebugLoopback = kDebugMode,
}) {
  final trimmed = rawHost.trim();
  if (trimmed.isEmpty) {
    throw const FormatException('Host must not be empty.');
  }
  if (RegExp(r'[\s\x00-\x1F\x7F\\]').hasMatch(trimmed)) {
    throw const FormatException('Host contains invalid characters.');
  }

  final bool hasScheme = trimmed.contains('://');
  final Uri? parsed;
  if (hasScheme) {
    parsed = Uri.tryParse(trimmed);
  } else {
    // Reject any path, query, fragment, or userinfo injection in bare host[:port].
    if (trimmed.contains('/') ||
        trimmed.contains('?') ||
        trimmed.contains('#') ||
        trimmed.contains('@')) {
      throw const FormatException('Invalid host format: unexpected URI delimiters.');
    }
    parsed = Uri.tryParse('https://$trimmed');
  }

  if (parsed == null || !parsed.hasScheme || parsed.host.isEmpty) {
    throw const FormatException('Malformed host or origin URL.');
  }
  if (parsed.userInfo.isNotEmpty) {
    throw const FormatException('Host must not contain embedded credentials.');
  }
  if ((parsed.path.isNotEmpty && parsed.path != '/') ||
      parsed.hasQuery ||
      parsed.hasFragment) {
    throw const FormatException('Host must not contain a path, query, or fragment.');
  }
  if (parsed.hasPort && (parsed.port < 1 || parsed.port > 65535)) {
    throw const FormatException('Host port is out of range (1..65535).');
  }

  final host = parsed.host.toLowerCase();
  if (!_validHostnamePattern.hasMatch(host)) {
    throw FormatException('Invalid hostname: $host');
  }

  final scheme = parsed.scheme.toLowerCase();
  if (scheme == 'https') {
    return Uri(
      scheme: 'https',
      host: host,
      port: parsed.hasPort ? parsed.port : null,
    );
  }

  if (scheme == 'http' &&
      allowDebugLoopback &&
      _sentinelDebugLoopbackHosts.contains(host)) {
    return Uri(
      scheme: 'http',
      host: host,
      port: parsed.hasPort ? parsed.port : null,
    );
  }

  if (scheme == 'http') {
    throw FormatException(
      'Cleartext HTTP rejected for host $host. HTTPS is required outside debug loopback.',
    );
  }

  throw FormatException('Unsupported URL scheme: $scheme (HTTPS required).');
}

class AuthClient {
  final http.Client _client;
  final bool _allowDebugLoopback;

  AuthClient({
    http.Client? client,
    bool allowDebugLoopback = kDebugMode,
  })  : _client = client ?? http.Client(),
        _allowDebugLoopback = allowDebugLoopback;

  /// Builds the validated verification endpoint URI for [host].
  Uri buildVerifyUri(String host) {
    final origin = validateAndNormalizeSentinelOrigin(
      host,
      allowDebugLoopback: _allowDebugLoopback,
    );
    return origin.replace(path: SentinelConstants.verifyEndpoint);
  }

  Future<http.Response> verifyChallenge({
    required String host,
    required String sessionId,
    required String challengeId,
    required String ed25519Signature,
    required String mldsaSignature,
    required String ed25519PubKey,
    required String mldsaPubKey,
    required String osName,
  }) async {
    final verifyUri = buildVerifyUri(host);
    final normalizedOrigin =
        '${verifyUri.scheme}://${verifyUri.host}${verifyUri.hasPort ? ':${verifyUri.port}' : ''}';

    return await _client.post(
      verifyUri,
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'session_id': sessionId,
        'challenge_id': challengeId,
        'host': normalizedOrigin,
        'signing_domain': SentinelConstants.signingDomainPrefix,
        'ed25519_signature': ed25519Signature,
        'mldsa_signature': mldsaSignature,
        'public_keys': {
          'ed25519': ed25519PubKey,
          'mldsa': mldsaPubKey,
        },
        'device_metadata': {
          'name': 'Sentinel Hardware Auth',
          'os': osName,
        }
      }),
    ).timeout(SentinelConstants.verifyTimeout);
  }
}
