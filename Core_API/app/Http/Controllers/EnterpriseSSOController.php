<?php
/**
 * © 2026 ASAI — affinitysmartai.co.uk. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * EnterpriseSSOController
 *
 * Handles SAML 2.0 Assertion Consumer Service (ACS) and Continuous Access
 * Evaluation Profile (CAEP) session-revoked webhooks for enterprise tenants.
 *
 * Security notes:
 *   - SAML XML parsing uses PHP's DOMDocument with external entity loading
 *     disabled to prevent XXE attacks.
 *   - X.509 certificate-based signature verification is mandatory; unsigned
 *     assertions are rejected.
 *   - CAEP webhook payloads are validated against the tenant's stored IdP
 *     certificate before any session revocation occurs.
 *   - All endpoints are rate-limited via the 'throttle:api' middleware group.
 */
namespace App\Http\Controllers;

use Carbon\Carbon;
use DOMDocument;
use DOMElement;
use DOMXPath;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

class EnterpriseSSOController extends BaseController
{
    private const MAX_SAML_XML_BYTES = 524288; // 512 KB
    private const CLOCK_SKEW_SECONDS = 120;
    private const MIN_REPLAY_TTL_SECONDS = 600;
    private const MAX_REPLAY_TTL_SECONDS = 86400;

    private const SAML_NS = 'urn:oasis:names:tc:SAML:2.0:assertion';
    private const SAMLP_NS = 'urn:oasis:names:tc:SAML:2.0:protocol';
    private const DS_NS = 'http://www.w3.org/2000/09/xmldsig#';
    private const EXC_C14N_NS = 'http://www.w3.org/2001/10/xml-exc-c14n#';

    /**
     * SAML 2.0 Assertion Consumer Service (ACS).
     *
     * Receives the base64-encoded SAMLResponse from the enterprise IdP,
     * parses XML safely (blocking DTD/ENTITY/XXE), verifies XML Digital
     * Signature + Reference DigestValue against the exact element consumed
     * (preventing XML Signature Wrapping), validates Conditions/Audience/ID
     * replay protection, and issues a local session token.
     */
    public function consumeSamlAssertion(Request $request): JsonResponse
    {
        // ── Step 1: Extract and decode the SAML Response ────────────────
        $samlResponseB64 = $request->input('SAMLResponse');
        if (!is_string($samlResponseB64) || empty($samlResponseB64)) {
            Log::warning('[SSO] SAML assertion received with empty SAMLResponse.');
            return response()->json(['error' => 'Missing SAMLResponse parameter.'], 400);
        }

        $xml = base64_decode($samlResponseB64, true);
        if ($xml === false || $xml === '') {
            Log::warning('[SSO] SAML assertion base64 decode failed.');
            return response()->json(['error' => 'Invalid base64 encoding.'], 400);
        }

        if (strlen($xml) > self::MAX_SAML_XML_BYTES) {
            Log::warning('[SSO] SAML XML payload exceeds size limit.');
            return response()->json(['error' => 'SAML XML payload too large.'], 400);
        }

        // ── Step 2: Parse XML securely (strict XXE prevention) ──────────
        if (self::containsForbiddenXmlConstructs($xml)) {
            Log::warning('[SSO] Rejected SAML XML containing forbidden DTD/ENTITY declaration.');
            return response()->json(['error' => 'XML DTD and entity declarations are not permitted.'], 400);
        }

        $dom = self::parseSafeSamlXml($xml);
        if (!$dom) {
            Log::warning('[SSO] SAML response XML parsing failed.');
            return response()->json(['error' => 'Malformed SAML XML.'], 400);
        }

        // ── Step 3: Extract the Issuer to identify the tenant ───────────
        $xpath = $this->createSamlXPath($dom);
        $root = $dom->documentElement;
        if (!$root instanceof DOMElement) {
            return response()->json(['error' => 'Malformed SAML XML.'], 400);
        }

        $issuerNodes = $xpath->query('./saml:Issuer', $root);
        if (!$issuerNodes || $issuerNodes->length === 0) {
            $issuerNodes = $xpath->query('./saml:Assertion/saml:Issuer', $root);
        }
        if (!$issuerNodes || $issuerNodes->length === 0) {
            Log::warning('[SSO] SAML assertion missing Issuer element.');
            return response()->json(['error' => 'Missing SAML Issuer.'], 400);
        }
        $issuer = trim($issuerNodes->item(0)->textContent);

        // ── Step 4: Lookup the tenant by IdP Entity ID ──────────────────
        $tenant = DB::table('tenants')
            ->where('idp_entity_id', $issuer)
            ->where('status', 'active')
            ->first();

        if (!$tenant) {
            Log::warning('[SSO] No active tenant found for IdP entity: ' . Str::limit($issuer, 128));
            return response()->json(['error' => 'Unknown identity provider.'], 403);
        }

        if (empty($tenant->idp_x509_cert)) {
            Log::error('[SSO] Tenant ' . $tenant->id . ' has no IdP X.509 certificate configured.');
            return response()->json(['error' => 'IdP certificate not configured for this tenant.'], 500);
        }

        // ── Step 5: Verify XML Signature + Reference DigestValue (Anti-XSW)
        $verifiedAssertion = $this->verifySamlSignatureAndExtractAssertion($dom, $tenant->idp_x509_cert);
        if (!$verifiedAssertion) {
            Log::warning('[SSO] SAML signature or digest verification failed for tenant: ' . $tenant->id);
            return response()->json(['error' => 'SAML signature verification failed.'], 403);
        }

        // Confirm the verified Assertion's own Issuer matches the tenant's IdP Entity ID
        $assertionIssuerNodes = $xpath->query('./saml:Issuer', $verifiedAssertion);
        if (!$assertionIssuerNodes || $assertionIssuerNodes->length !== 1) {
            Log::warning('[SSO] Verified SAML assertion missing Issuer.');
            return response()->json(['error' => 'Missing SAML assertion Issuer.'], 403);
        }
        $verifiedIssuer = trim($assertionIssuerNodes->item(0)->textContent);
        if (!hash_equals((string) $tenant->idp_entity_id, $verifiedIssuer)) {
            Log::warning('[SSO] Verified SAML assertion Issuer mismatch for tenant: ' . $tenant->id);
            return response()->json(['error' => 'SAML Issuer mismatch.'], 403);
        }

        // ── Step 6: Validate Assertion ID, Time Conditions & Audience ───
        $assertionId = trim($verifiedAssertion->getAttribute('ID'));
        if ($assertionId === '') {
            Log::warning('[SSO] Verified SAML assertion missing ID attribute.');
            return response()->json(['error' => 'Missing Assertion ID.'], 403);
        }

        $conditionsNodes = $xpath->query('./saml:Conditions', $verifiedAssertion);
        if (!$conditionsNodes || $conditionsNodes->length !== 1) {
            Log::warning('[SSO] Verified SAML assertion missing Conditions element.');
            return response()->json(['error' => 'Missing SAML Conditions.'], 403);
        }

        /** @var DOMElement $conditionsNode */
        $conditionsNode = $conditionsNodes->item(0);
        $notBeforeAttr = trim($conditionsNode->getAttribute('NotBefore'));
        $notOnOrAfterAttr = trim($conditionsNode->getAttribute('NotOnOrAfter'));

        if ($notBeforeAttr === '' || $notOnOrAfterAttr === '') {
            Log::warning('[SSO] SAML Conditions missing NotBefore or NotOnOrAfter.');
            return response()->json(['error' => 'Missing SAML validity timestamps.'], 403);
        }

        try {
            $notBefore = Carbon::parse($notBeforeAttr);
            $notOnOrAfter = Carbon::parse($notOnOrAfterAttr);
        } catch (\Throwable $e) {
            Log::warning('[SSO] Invalid SAML validity timestamps.');
            return response()->json(['error' => 'Invalid SAML validity timestamps.'], 403);
        }

        $now = Carbon::now();
        if ($now->lt($notBefore->copy()->subSeconds(self::CLOCK_SKEW_SECONDS))) {
            Log::warning('[SSO] SAML assertion not yet valid (NotBefore).');
            return response()->json(['error' => 'SAML assertion is not yet valid.'], 403);
        }
        if ($now->gte($notOnOrAfter->copy()->addSeconds(self::CLOCK_SKEW_SECONDS))) {
            Log::warning('[SSO] SAML assertion expired (NotOnOrAfter).');
            return response()->json(['error' => 'SAML assertion has expired.'], 403);
        }

        // Also enforce SubjectConfirmationData/@NotOnOrAfter if present
        $subjConfDataNodes = $xpath->query('./saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData', $verifiedAssertion);
        if ($subjConfDataNodes) {
            for ($i = 0; $i < $subjConfDataNodes->length; $i++) {
                $scd = $subjConfDataNodes->item($i);
                if ($scd instanceof DOMElement && $scd->hasAttribute('NotOnOrAfter')) {
                    try {
                        $scdExpiry = Carbon::parse(trim($scd->getAttribute('NotOnOrAfter')));
                    } catch (\Throwable $e) {
                        return response()->json(['error' => 'Invalid SubjectConfirmationData timestamp.'], 403);
                    }
                    if ($now->gte($scdExpiry->copy()->addSeconds(self::CLOCK_SKEW_SECONDS))) {
                        Log::warning('[SSO] SAML SubjectConfirmationData expired.');
                        return response()->json(['error' => 'SAML assertion has expired.'], 403);
                    }
                }
            }
        }

        // Validate AudienceRestriction
        $expectedAudience = $this->resolveExpectedAudience();
        $audienceNodes = $xpath->query('./saml:Conditions/saml:AudienceRestriction/saml:Audience', $verifiedAssertion);
        $audienceMatched = false;
        if ($audienceNodes && $audienceNodes->length > 0) {
            for ($i = 0; $i < $audienceNodes->length; $i++) {
                $aud = rtrim(trim($audienceNodes->item($i)->textContent), '/');
                if ($aud !== '' && hash_equals($expectedAudience, $aud)) {
                    $audienceMatched = true;
                    break;
                }
            }
        }
        if (!$audienceMatched) {
            Log::warning('[SSO] SAML audience restriction mismatch for tenant: ' . $tenant->id);
            return response()->json(['error' => 'SAML assertion audience mismatch.'], 403);
        }

        // ── Step 7: Extract NameID strictly from the verified Assertion ─
        $nameIdNodes = $xpath->query('./saml:Subject/saml:NameID', $verifiedAssertion);
        if (!$nameIdNodes || $nameIdNodes->length !== 1) {
            Log::warning('[SSO] SAML assertion missing NameID element.');
            return response()->json(['error' => 'Missing NameID in SAML assertion.'], 400);
        }
        $userEmail = trim($nameIdNodes->item(0)->textContent);

        if (!filter_var($userEmail, FILTER_VALIDATE_EMAIL)) {
            Log::warning('[SSO] Invalid email in NameID: ' . Str::limit($userEmail, 64));
            return response()->json(['error' => 'Invalid NameID format.'], 400);
        }

        // ── Step 8: Assertion ID replay protection (atomic Cache::add) ──
        $replayKey = 'saml_assertion_replay:' . hash('sha256', $tenant->id . '|' . $assertionId);
        $ttlSeconds = max(
            self::MIN_REPLAY_TTL_SECONDS,
            min(self::MAX_REPLAY_TTL_SECONDS, ($notOnOrAfter->timestamp - $now->timestamp) + self::CLOCK_SKEW_SECONDS)
        );
        if (!Cache::add($replayKey, 1, $ttlSeconds)) {
            Log::warning('[SSO] SAML assertion replay detected for tenant: ' . $tenant->id);
            return response()->json(['error' => 'SAML assertion replay detected.'], 403);
        }

        // ── Step 9: Resolve or create the local user ────────────────────
        $contactId = DB::table('contacts')
            ->where('email', $userEmail)
            ->where('tenant_id', $tenant->id)
            ->value('id');

        if (!$contactId) {
            $contactId = (string) Str::uuid();
            DB::table('contacts')->insert([
                'id'        => $contactId,
                'tenant_id' => $tenant->id,
                'email'     => $userEmail,
                'name'      => $userEmail,
                'role'      => 'operator',
                'created_at' => now(),
            ]);
        }

        // ── Step 10: Issue a Sanctum-compatible token ───────────────────
        $rawToken = Str::random(64);
        DB::table('personal_access_tokens')->insert([
            'id'             => (int) now()->timestamp . random_int(100, 999),
            'tokenable_type' => 'App\\Models\\User',
            'tokenable_id'   => $contactId,
            'name'           => "{$contactId}|{$tenant->id}|sso",
            'token'          => hash('sha256', $rawToken),
            'abilities'      => '["*"]',
            'expires_at'     => now()->addHours(8),
            'created_at'     => now(),
            'updated_at'     => now(),
        ]);

        Log::info('[SSO] SAML login successful for ' . $userEmail . ' (tenant: ' . $tenant->id . ')');

        return response()->json([
            'message'    => 'SAML authentication successful.',
            'token'      => $rawToken,
            'tenant_id'  => $tenant->id,
            'user_email' => $userEmail,
            'expires_in' => 28800, // 8 hours in seconds
        ], 200);
    }

    /**
     * CAEP Session-Revoked Webhook.
     *
     * Receives a Security Event Token (SET) from the enterprise IdP
     * indicating that a user's session has been revoked (e.g., the user
     * was deactivated in Okta, or their device was marked as compromised).
     *
     * This handler:
     *   1. Validates the JWT signature against the tenant's IdP certificate.
     *   2. Extracts the subject identifier from the SET events payload.
     *   3. Revokes ALL active personal_access_tokens for that user.
     *   4. Logs the revocation event to the operator audit log.
     */
    public function handleCaepRevocation(Request $request): JsonResponse
    {
        // ── Step 1: Extract the SET JWT ─────────────────────────────────
        $setJwt = $request->input('token') ?? $request->getContent();
        if (empty($setJwt)) {
            Log::warning('[CAEP] Empty SET token received.');
            return response()->json(['error' => 'Missing SET token.'], 400);
        }

        // ── Step 2: Decode JWT parts (header.payload.signature) ─────────
        $parts = explode('.', $setJwt);
        if (count($parts) !== 3) {
            Log::warning('[CAEP] Malformed SET JWT: expected 3 parts, got ' . count($parts));
            return response()->json(['error' => 'Malformed SET JWT.'], 400);
        }

        $headerJson  = base64_decode(strtr($parts[0], '-_', '+/'), true);
        $payloadJson = base64_decode(strtr($parts[1], '-_', '+/'), true);

        if ($headerJson === false || $payloadJson === false) {
            return response()->json(['error' => 'Invalid JWT base64 encoding.'], 400);
        }

        $header  = json_decode($headerJson, true);
        $payload = json_decode($payloadJson, true);

        if (!$header || !$payload) {
            return response()->json(['error' => 'Invalid JWT JSON.'], 400);
        }

        // ── Step 3: Reject the 'none' algorithm ─────────────────────────
        $alg = $header['alg'] ?? 'none';
        if (strtolower($alg) === 'none') {
            Log::warning('[CAEP] SET JWT uses "none" algorithm — rejected.');
            return response()->json(['error' => 'Unsigned JWTs are not accepted.'], 403);
        }

        // ── Step 4: Identify the tenant from the issuer ─────────────────
        $issuer = $payload['iss'] ?? null;
        if (empty($issuer)) {
            return response()->json(['error' => 'Missing issuer in SET.'], 400);
        }

        $tenant = DB::table('tenants')
            ->where('idp_entity_id', $issuer)
            ->where('status', 'active')
            ->first();

        if (!$tenant || empty($tenant->idp_x509_cert)) {
            Log::warning('[CAEP] Unknown or unconfigured issuer: ' . Str::limit($issuer, 128));
            return response()->json(['error' => 'Unknown issuer.'], 403);
        }

        // ── Step 5: Verify JWT signature ────────────────────────────────
        $signatureValid = $this->verifyJwtSignature($parts, $tenant->idp_x509_cert, $alg);
        if (!$signatureValid) {
            Log::warning('[CAEP] SET JWT signature verification failed for tenant: ' . $tenant->id);
            return response()->json(['error' => 'SET signature verification failed.'], 403);
        }

        // ── Step 6: Validate the event type ─────────────────────────────
        $events = $payload['events'] ?? [];
        $hasSessionRevoked = isset($events['https://schemas.openid.net/secevent/caep/event-type/session-revoked']);

        if (!$hasSessionRevoked) {
            Log::info('[CAEP] SET received but does not contain session-revoked event. Ignoring.');
            return response()->json(['message' => 'Event type not actionable.'], 200);
        }

        // ── Step 7: Extract the subject and revoke tokens ───────────────
        $subjectPayload = $events['https://schemas.openid.net/secevent/caep/event-type/session-revoked'];
        $subjectEmail   = $subjectPayload['subject']['email']
            ?? $subjectPayload['subject']['sub']
            ?? $payload['sub']
            ?? null;

        if (empty($subjectEmail)) {
            Log::warning('[CAEP] Cannot determine subject from SET payload.');
            return response()->json(['error' => 'Cannot identify subject.'], 400);
        }

        // Find the contact in this tenant
        $contactId = DB::table('contacts')
            ->where('email', $subjectEmail)
            ->where('tenant_id', $tenant->id)
            ->value('id');

        if (!$contactId) {
            Log::info('[CAEP] No matching contact for ' . Str::limit($subjectEmail, 64) . ' in tenant ' . $tenant->id);
            return response()->json(['message' => 'Subject not found in this tenant.'], 200);
        }

        // Purge ALL active tokens for this user
        $revokedCount = DB::table('personal_access_tokens')
            ->where('tokenable_id', $contactId)
            ->delete();

        // ── Step 8: Audit log the revocation ────────────────────────────
        DB::table('operator_audit_log')->insert([
            'operator_id'    => null,
            'operator_label' => 'CAEP/' . Str::limit($issuer, 128),
            'action'         => 'session_revoked',
            'entity_type'    => 'contact',
            'entity_id'      => $contactId,
            'notes'          => json_encode([
                'tenant_id'      => $tenant->id,
                'subject_email'  => $subjectEmail,
                'tokens_revoked' => $revokedCount,
                'set_jti'        => $payload['jti'] ?? 'unknown',
            ]),
            'created_at'     => now(),
        ]);

        Log::info("[CAEP] Revoked {$revokedCount} token(s) for {$subjectEmail} in tenant {$tenant->id}");

        return response()->json([
            'message'        => 'Session revoked successfully.',
            'tokens_revoked' => $revokedCount,
        ], 200);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // XML parsing & signature verification helpers (public static for testing)
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Reject any XML containing DTD or ENTITY declarations before parsing (H-13).
     */
    public static function containsForbiddenXmlConstructs(string $xml): bool
    {
        return preg_match('/<!\s*(?:DOCTYPE|ENTITY)\b/i', $xml) === 1;
    }

    /**
     * Parse SAML XML safely without network access or entity expansion (H-13).
     * Never uses LIBXML_DTDLOAD or LIBXML_NOENT.
     */
    public static function parseSafeSamlXml(string $xml): ?DOMDocument
    {
        if (self::containsForbiddenXmlConstructs($xml)) {
            return null;
        }

        $dom = new DOMDocument();
        $dom->formatOutput = false;
        $dom->preserveWhiteSpace = true;

        $prevErrors = libxml_use_internal_errors(true);
        libxml_clear_errors();
        try {
            $loaded = $dom->loadXML($xml, LIBXML_NONET | LIBXML_NOCDATA);
            if (!$loaded || $dom->doctype !== null || !$dom->documentElement instanceof DOMElement) {
                return null;
            }
            return $dom;
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($prevErrors);
        }
    }

    /**
     * Verify the XML digital signature AND `<ds:Reference>` `<ds:DigestValue>`
     * against the exact SAML Response or Assertion being consumed (C-10).
     *
     * Returns the exact cryptographically verified `<saml:Assertion>` DOMElement
     * so all downstream extraction (Issuer, Conditions, Audience, NameID, ID)
     * operates ONLY on signed XML — defeating XML Signature Wrapping (XSW).
     */
    public function verifySamlSignatureAndExtractAssertion(DOMDocument $dom, string $x509Pem): ?DOMElement
    {
        $root = $dom->documentElement;
        if (!$root instanceof DOMElement) {
            return null;
        }

        $xpath = $this->createSamlXPath($dom);

        // Enforce that the root element is either <samlp:Response> or <saml:Assertion>
        $isResponseRoot = ($root->namespaceURI === self::SAMLP_NS && $root->localName === 'Response');
        $isAssertionRoot = ($root->namespaceURI === self::SAML_NS && $root->localName === 'Assertion');
        if (!$isResponseRoot && !$isAssertionRoot) {
            return null;
        }

        // If Response root, enforce Success status if <samlp:Status> is present
        if ($isResponseRoot) {
            $statusCodeNodes = $xpath->query('./samlp:Status/samlp:StatusCode/@Value', $root);
            if ($statusCodeNodes && $statusCodeNodes->length > 0) {
                if ($statusCodeNodes->item(0)->nodeValue !== 'urn:oasis:names:tc:SAML:2.0:status:Success') {
                    return null;
                }
            }
        }

        // Only inspect signatures in canonical SAML direct-child positions
        $rootSigs = $xpath->query('./ds:Signature', $root);
        $directAssertions = $isResponseRoot ? $xpath->query('./saml:Assertion', $root) : null;

        // Case 1: Signature is a direct child of the root element (Response or Assertion)
        if ($rootSigs && $rootSigs->length === 1) {
            /** @var DOMElement $sigNode */
            $sigNode = $rootSigs->item(0);
            if (!$this->verifySignatureNode($dom, $xpath, $sigNode, $root, $x509Pem)) {
                return null;
            }

            if ($isAssertionRoot) {
                return $root;
            }

            // Response is signed: require exactly ONE direct-child <saml:Assertion>
            if (!$directAssertions || $directAssertions->length !== 1) {
                return null;
            }
            $assertion = $directAssertions->item(0);
            return $assertion instanceof DOMElement ? $assertion : null;
        }

        // Case 2: Response is unsigned, single direct-child <saml:Assertion> is signed
        if ($isResponseRoot && (!$rootSigs || $rootSigs->length === 0)) {
            if (!$directAssertions || $directAssertions->length !== 1) {
                return null;
            }
            /** @var DOMElement $assertion */
            $assertion = $directAssertions->item(0);
            $assertionSigs = $xpath->query('./ds:Signature', $assertion);
            if (!$assertionSigs || $assertionSigs->length !== 1) {
                return null;
            }
            /** @var DOMElement $sigNode */
            $sigNode = $assertionSigs->item(0);
            if (!$this->verifySignatureNode($dom, $xpath, $sigNode, $assertion, $x509Pem)) {
                return null;
            }
            return $assertion;
        }

        return null;
    }

    // ═══════════════════════════════════════════════════════════════════════
    // Private helpers
    // ═══════════════════════════════════════════════════════════════════════

    private function createSamlXPath(DOMDocument $dom): DOMXPath
    {
        $xpath = new DOMXPath($dom);
        $xpath->registerNamespace('saml', self::SAML_NS);
        $xpath->registerNamespace('samlp', self::SAMLP_NS);
        $xpath->registerNamespace('ds', self::DS_NS);
        $xpath->registerNamespace('ec', self::EXC_C14N_NS);
        return $xpath;
    }

    private function resolveExpectedAudience(): string
    {
        $configured = config('services.saml.sp_entity_id');
        if (!is_string($configured) || trim($configured) === '') {
            $configured = env('SAML_SP_ENTITY_ID');
        }
        if (!is_string($configured) || trim($configured) === '') {
            $configured = config('app.url', 'http://localhost');
        }
        return rtrim(trim((string) $configured), '/');
    }

    /**
     * Verify a single `<ds:Signature>` element:
     *   1. Signature over canonicalized `<ds:SignedInfo>` (strict RSA-SHA256/384/512)
     *   2. Exactly one `<ds:Reference>` whose `URI` resolves uniquely to `$expectedTarget`
     *   3. Strict transform allowlist (enveloped-signature + C14N only)
     *   4. Constant-time `<ds:DigestValue>` match over canonicalized `$expectedTarget`
     */
    private function verifySignatureNode(
        DOMDocument $dom,
        DOMXPath $xpath,
        DOMElement $signatureNode,
        DOMElement $expectedTarget,
        string $x509Pem
    ): bool {
        if (!$signatureNode->parentNode || !$signatureNode->parentNode->isSameNode($expectedTarget)) {
            return false;
        }

        $signedInfoNodes = $xpath->query('./ds:SignedInfo', $signatureNode);
        $sigValueNodes = $xpath->query('./ds:SignatureValue', $signatureNode);
        if (!$signedInfoNodes || $signedInfoNodes->length !== 1 || !$sigValueNodes || $sigValueNodes->length !== 1) {
            return false;
        }

        /** @var DOMElement $signedInfoNode */
        $signedInfoNode = $signedInfoNodes->item(0);

        $signatureValue = base64_decode(
            preg_replace('/\s+/', '', $sigValueNodes->item(0)->textContent),
            true
        );
        if ($signatureValue === false || $signatureValue === '') {
            return false;
        }

        // CanonicalizationMethod (strict allowlist)
        $c14nMethodNodes = $xpath->query('./ds:CanonicalizationMethod', $signedInfoNode);
        if (!$c14nMethodNodes || $c14nMethodNodes->length !== 1) {
            return false;
        }
        /** @var DOMElement $c14nMethodEl */
        $c14nMethodEl = $c14nMethodNodes->item(0);
        $c14nConfig = $this->resolveC14nAlgorithm($xpath, $c14nMethodEl);
        if ($c14nConfig === null) {
            return false;
        }

        // SignatureMethod (strict allowlist — reject SHA-1 and unknown algorithms)
        $sigMethodNodes = $xpath->query('./ds:SignatureMethod/@Algorithm', $signedInfoNode);
        if (!$sigMethodNodes || $sigMethodNodes->length !== 1) {
            return false;
        }
        $opensslAlg = match ($sigMethodNodes->item(0)->nodeValue) {
            'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' => OPENSSL_ALGO_SHA256,
            'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384' => OPENSSL_ALGO_SHA384,
            'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512' => OPENSSL_ALGO_SHA512,
            default => null,
        };
        if ($opensslAlg === null) {
            return false;
        }

        $publicKey = $this->parseX509PublicKey($x509Pem);
        if (!$publicKey) {
            Log::error('[SSO] Failed to parse IdP X.509 certificate.');
            return false;
        }

        // Verify cryptographic signature over canonicalized <ds:SignedInfo>
        $signedInfoCanonical = $signedInfoNode->C14N(
            $c14nConfig['exclusive'],
            $c14nConfig['comments'],
            null,
            $c14nConfig['prefixes']
        );
        if ($signedInfoCanonical === false || $signedInfoCanonical === '') {
            return false;
        }

        if (openssl_verify($signedInfoCanonical, $signatureValue, $publicKey, $opensslAlg) !== 1) {
            return false;
        }

        // Verify <ds:Reference> — require exactly ONE reference covering $expectedTarget
        $referenceNodes = $xpath->query('./ds:Reference', $signedInfoNode);
        if (!$referenceNodes || $referenceNodes->length !== 1) {
            return false;
        }
        /** @var DOMElement $refNode */
        $refNode = $referenceNodes->item(0);
        if (!$refNode->hasAttribute('URI')) {
            return false;
        }

        $uri = $refNode->getAttribute('URI');
        if ($uri === '') {
            // Empty URI refers to the entire document root only
            if (!$expectedTarget->isSameNode($dom->documentElement)) {
                return false;
            }
            $referencedElement = $dom->documentElement;
        } elseif (str_starts_with($uri, '#')) {
            $refId = substr($uri, 1);
            if ($refId === '' || preg_match('/^[A-Za-z_][A-Za-z0-9._-]*$/', $refId) !== 1) {
                return false;
            }
            // Enforce global ID uniqueness across the entire XML document (defeats duplicate-ID XSW)
            $idMatches = $xpath->query("//*[@ID='{$refId}' or @Id='{$refId}' or @id='{$refId}']");
            if (!$idMatches || $idMatches->length !== 1) {
                return false;
            }
            $referencedElement = $idMatches->item(0);
            if (
                !$referencedElement instanceof DOMElement ||
                !$referencedElement->isSameNode($expectedTarget) ||
                $expectedTarget->getAttribute('ID') !== $refId
            ) {
                return false;
            }
        } else {
            return false;
        }

        // Validate Transforms (require enveloped-signature; allow only standard C14N transforms)
        $transformNodes = $xpath->query('./ds:Transforms/ds:Transform', $refNode);
        if (!$transformNodes || $transformNodes->length === 0) {
            return false;
        }

        $hasEnvelopedTransform = false;
        $refC14n = ['exclusive' => true, 'comments' => false, 'prefixes' => null];
        for ($i = 0; $i < $transformNodes->length; $i++) {
            /** @var DOMElement $tNode */
            $tNode = $transformNodes->item($i);
            $tAlg = $tNode->getAttribute('Algorithm');
            if ($tAlg === 'http://www.w3.org/2000/09/xmldsig#enveloped-signature') {
                $hasEnvelopedTransform = true;
                continue;
            }
            $parsedC14n = $this->resolveC14nAlgorithm($xpath, $tNode);
            if ($parsedC14n === null) {
                // Reject unknown or dangerous transforms (XSLT, XPath filter, etc.)
                return false;
            }
            $refC14n = $parsedC14n;
        }
        if (!$hasEnvelopedTransform) {
            return false;
        }

        // Validate DigestMethod (strict allowlist — reject SHA-1 and unknown)
        $digestMethodNodes = $xpath->query('./ds:DigestMethod/@Algorithm', $refNode);
        if (!$digestMethodNodes || $digestMethodNodes->length !== 1) {
            return false;
        }
        $digestAlgo = match ($digestMethodNodes->item(0)->nodeValue) {
            'http://www.w3.org/2001/04/xmlenc#sha256'       => 'sha256',
            'http://www.w3.org/2001/04/xmldsig-more#sha384' => 'sha384',
            'http://www.w3.org/2001/04/xmlenc#sha512'       => 'sha512',
            default => null,
        };
        if ($digestAlgo === null) {
            return false;
        }

        $digestValueNodes = $xpath->query('./ds:DigestValue', $refNode);
        if (!$digestValueNodes || $digestValueNodes->length !== 1) {
            return false;
        }
        $expectedDigest = base64_decode(
            preg_replace('/\s+/', '', $digestValueNodes->item(0)->textContent),
            true
        );
        if ($expectedDigest === false || $expectedDigest === '') {
            return false;
        }

        // Apply enveloped-signature transform: temporarily detach <ds:Signature>,
        // canonicalize the exact referenced element, compute digest, then restore.
        $parent = $signatureNode->parentNode;
        $nextSibling = $signatureNode->nextSibling;
        $parent->removeChild($signatureNode);
        try {
            $canonicalReferenced = $referencedElement->C14N(
                $refC14n['exclusive'],
                $refC14n['comments'],
                null,
                $refC14n['prefixes']
            );
        } finally {
            $parent->insertBefore($signatureNode, $nextSibling);
        }

        if ($canonicalReferenced === false) {
            return false;
        }

        $computedDigest = hash($digestAlgo, $canonicalReferenced, true);
        return hash_equals($expectedDigest, $computedDigest);
    }

    /**
     * Parse a C14N algorithm element and optional ec:InclusiveNamespaces prefix list.
     *
     * @return array{exclusive: bool, comments: bool, prefixes: ?array<int, string>}|null
     */
    private function resolveC14nAlgorithm(DOMXPath $xpath, DOMElement $algElement): ?array
    {
        $alg = $algElement->getAttribute('Algorithm');
        $base = match ($alg) {
            'http://www.w3.org/2001/10/xml-exc-c14n#' => ['exclusive' => true, 'comments' => false],
            'http://www.w3.org/2001/10/xml-exc-c14n#WithComments' => ['exclusive' => true, 'comments' => true],
            'http://www.w3.org/TR/2001/REC-xml-c14n-20010315' => ['exclusive' => false, 'comments' => false],
            'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments' => ['exclusive' => false, 'comments' => true],
            default => null,
        };
        if ($base === null) {
            return null;
        }

        $prefixes = null;
        $incNodes = $xpath->query('./ec:InclusiveNamespaces/@PrefixList', $algElement);
        if ($incNodes && $incNodes->length > 0) {
            $rawList = trim($incNodes->item(0)->nodeValue);
            if ($rawList !== '') {
                $prefixes = preg_split('/\s+/', $rawList) ?: null;
            }
        }

        return [
            'exclusive' => $base['exclusive'],
            'comments'  => $base['comments'],
            'prefixes'  => $prefixes,
        ];
    }

    private function parseX509PublicKey(string $x509Pem): \OpenSSLAsymmetricKey|false
    {
        $stripped = str_replace(
            ['-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----'],
            '',
            $x509Pem
        );
        $certPem = "-----BEGIN CERTIFICATE-----\n"
            . chunk_split(preg_replace('/\s+/', '', $stripped), 64, "\n")
            . "-----END CERTIFICATE-----";

        return openssl_pkey_get_public($certPem);
    }

    /**
     * Verify a JWT signature using the tenant's IdP X.509 certificate.
     *
     * Supports RS256, RS384, RS512.
     */
    private function verifyJwtSignature(array $parts, string $x509Pem, string $alg): bool
    {
        $dataToVerify = $parts[0] . '.' . $parts[1];
        $signature    = base64_decode(strtr($parts[2], '-_', '+/'), true);

        if ($signature === false) {
            return false;
        }

        $certPem = "-----BEGIN CERTIFICATE-----\n"
            . chunk_split(preg_replace('/\s+/', '', $x509Pem), 64, "\n")
            . "-----END CERTIFICATE-----";

        $publicKey = openssl_pkey_get_public($certPem);
        if (!$publicKey) {
            Log::error('[CAEP] Failed to parse IdP X.509 certificate for JWT verification.');
            return false;
        }

        $opensslAlg = match (strtoupper($alg)) {
            'RS256' => OPENSSL_ALGO_SHA256,
            'RS384' => OPENSSL_ALGO_SHA384,
            'RS512' => OPENSSL_ALGO_SHA512,
            default => null,
        };

        if ($opensslAlg === null) {
            Log::warning('[CAEP] Unsupported JWT algorithm: ' . $alg);
            return false;
        }

        $result = openssl_verify($dataToVerify, $signature, $publicKey, $opensslAlg);

        return $result === 1;
    }
}
