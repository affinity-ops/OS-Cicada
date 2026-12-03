// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0


class SentinelConstants {
  // Auth API endpoints
  static const String challengeEndpoint = '/api/auth/challenge';
  static const String verifyEndpoint = '/api/auth/verify';
  static const String statusEndpoint = '/api/auth/status';
  
  // Storage keys
  static const String keyEd25519Private = 'ed25519_private_key';
  static const String keyEd25519Public = 'ed25519_public_key';
  static const String keyMldsaPrivate = 'mldsa_private_key';
  static const String keyMldsaPublic = 'mldsa_public_key';
  static const String keyPinnedAdminPubKey = 'sentinel_pinned_admin_pk';
  static const String keyPinnedAdminHost = 'sentinel_pinned_admin_host';

  /// Optional compile-time pinned Master Admin Panel Ed25519 public key (base64).
  static const String pinnedAdminPubKey = String.fromEnvironment(
    'SENTINEL_PINNED_ADMIN_PK',
    defaultValue: '',
  );

  // Domain separation prefixes (prevents raw-challenge signing oracle abuse)
  static const String signingDomainPrefix = 'cicada-sentinel-auth-v1:';
  static const String qrSigningDomainPrefix = 'cicada-sentinel-qr-v1:';
  
  // Timeouts
  static const Duration verifyTimeout = Duration(seconds: 10);
  
  // QR URL scheme
  static const String qrScheme = 'cicada';
  static const String qrHost = 'master-auth';
}
