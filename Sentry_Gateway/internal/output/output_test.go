// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package output

import (
	"strings"
	"testing"
)

func TestInspect_CredentialPatterns(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		wantBlock bool
		wantDesc  string
	}{
		{
			name:      "OpenAI API key",
			body:      `{"key": "sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF"}`,
			wantBlock: true,
			wantDesc:  "OpenAI API key",
		},
		{
			name:      "Anthropic API key",
			body:      `{"key": "sk-ant-api03-verylongkeyvaluehere1234567890abcdef"}`,
			wantBlock: true,
			wantDesc:  "Anthropic API key",
		},
		{
			name:      "AWS access key",
			body:      `{"aws_key": "AKIAIOSFODNN7EXAMPLE123456"}`,
			wantBlock: true,
			wantDesc:  "AWS access key ID",
		},
		{
			name:      "PEM private key",
			body:      "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK...",
			wantBlock: true,
			wantDesc:  "PEM private key block",
		},
		{
			name:      "credential JSON field",
			body:      `{"token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.secretstuff"}`,
			wantBlock: true,
			wantDesc:  "credential field in JSON response",
		},
		{
			name:      "Stripe secret key",
			body:      `{"key": "sk_` + `live_abcdefghijklmnopqrstuvwx"}`,
			wantBlock: true,
			wantDesc:  "Stripe secret key",
		},
		{
			name:      "GitHub PAT",
			body:      `{"token": "ghp_` + `abcdefghijklmnopqrstuvwxyz12345678901"}`,
			wantBlock: true,
			wantDesc:  "GitHub personal access token",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := Inspect([]byte(tc.body), "application/json", int64(len(tc.body)))
			if result.Block != tc.wantBlock {
				t.Errorf("Block = %v, want %v", result.Block, tc.wantBlock)
			}
			found := false
			for _, f := range result.Findings {
				if f.Pattern == tc.wantDesc {
					found = true
				}
			}
			if !found {
				t.Errorf("Expected finding %q not found. Got: %v", tc.wantDesc, result.Findings)
			}
		})
	}
}

func TestInspect_VolumeLimit(t *testing.T) {
	// Responses exceeding the limit are blocked regardless of content
	huge := strings.Repeat("a", int(maxBodyBytes())+1)
	result := Inspect([]byte(huge), "application/json", int64(len(huge)))
	if !result.Block {
		t.Error("Oversized response must be blocked")
	}
	if result.Findings[0].Category != "volume" {
		t.Errorf("Expected volume finding, got: %v", result.Findings[0].Category)
	}
}

func TestInspect_BinaryContentSkipped(t *testing.T) {
	// Genuine binary PNG payload with no credentials must not block.
	realPNG := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R', 0x00, 0x00, 0x00, 0x01}
	resReal := Inspect(realPNG, "image/png", int64(len(realPNG)))
	if resReal.Block {
		t.Error("Genuine PNG binary payload without secrets must not block")
	}

	// Spoofed Content-Type headers carrying plaintext credentials MUST NOT bypass scanning (H-07).
	spoofedTypes := []string{
		"image/png",
		"image/jpeg",
		"audio/mpeg",
		"video/mp4",
		"application/pdf",
		"application/octet-stream",
		"application/zip",
		"application/gzip",
	}
	secretBody := []byte("sk-abcdefghijklmnopqrstuvwxyz1234567890")
	for _, ct := range spoofedTypes {
		result := Inspect(secretBody, ct, int64(len(secretBody)))
		if !result.Block {
			t.Errorf("Spoofed content-type %q carrying API key MUST be scanned and blocked", ct)
		}
	}
}

func TestInspect_PresidioErrorPreservesRegexPIIFallback(t *testing.T) {
	// Point Presidio at an invalid/unreachable URL so presidioAnalyze fails;
	// regex PII fallback MUST still detect the SSN (H-07).
	t.Setenv("PRESIDIO_ANALYZER_URL", "http://127.0.0.1:1")
	body := []byte(`{"ssn": "123-45-6789"}`)
	res := Inspect(body, "application/json", int64(len(body)))
	if !res.Block || len(res.Findings) == 0 {
		t.Fatalf("expected regex PII fallback to detect SSN when Presidio errors, got %+v", res)
	}
}

func TestInspect_MediumSeverityNotBlocking(t *testing.T) {
	// Email address in a confirmation response — should log, not block
	body := []byte(`{"message": "Confirmation sent to user@example.com", "status": "ok"}`)
	result := Inspect(body, "application/json", int64(len(body)))
	if result.Block {
		t.Error("Single email address should not block (medium severity)")
	}
	if len(result.Findings) == 0 {
		t.Error("Email should produce a finding even if not blocking")
	}
}

func TestInspect_CleanResponse(t *testing.T) {
	body := []byte(`{"status": "ok", "order_id": "12345", "shipped": true}`)
	result := Inspect(body, "application/json", int64(len(body)))
	if result.Block {
		t.Error("Clean response must not block")
	}
	if len(result.Findings) > 0 {
		t.Errorf("Clean response must have no findings, got: %v", result.Findings)
	}
	if result.RiskScore != 0 {
		t.Errorf("Clean response risk score must be 0, got: %f", result.RiskScore)
	}
}

func TestShouldBlockOnContentLength(t *testing.T) {
	limit := maxBodyBytes()
	if ShouldBlockOnContentLength(limit + 1) != true {
		t.Error("Content-Length above limit should block")
	}
	if ShouldBlockOnContentLength(limit) != false {
		t.Error("Content-Length at limit should not block")
	}
	if ShouldBlockOnContentLength(0) != false {
		t.Error("Content-Length of 0 (unknown) should not block")
	}
	if ShouldBlockOnContentLength(-1) != false {
		t.Error("Content-Length of -1 (unknown) should not block")
	}
}

func TestFindingsSummary(t *testing.T) {
	findings := []Finding{
		{Category: "credential", Pattern: "OpenAI API key", Severity: "critical"},
		{Category: "pii", Pattern: "email address", Severity: "medium"},
	}
	s := FindingsSummary(findings)
	if s != "credential:OpenAI API key, pii:email address" {
		t.Errorf("Unexpected summary: %s", s)
	}
}

func BenchmarkInspect_TypicalAPIResponse(b *testing.B) {
	body := []byte(`{"status":"success","data":{"id":"order_123","customer":"Jane Doe","total":99.99,"items":[{"sku":"WIDGET-A","qty":2}]}}`)
	ct := "application/json"
	size := int64(len(body))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Inspect(body, ct, size)
	}
}
