// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package agentcache

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/asai/cicada/sentry/internal/queue"
	"github.com/redis/go-redis/v9"
)

func TestCacheCounters(t *testing.T) {
	// Connect to local Redis
	redisAddr := os.Getenv("REDIS_URL")
	if redisAddr == "" {
		redisAddr = "localhost:6379"
	}
	queue.Client = redis.NewClient(&redis.Options{Addr: redisAddr})
	ctx := context.Background()

	// Verify Redis is up
	if err := queue.Client.Ping(ctx).Err(); err != nil {
		t.Skipf("Redis unavailable: %v", err)
	}

	// Pre-seed a test agent in Redis
	testAgentID := "test-metrics-agent-001"
	key := cacheKeyAgent(testAgentID)
	queue.Client.HSet(ctx, key, map[string]interface{}{
		"approval_status":        "approved",
		"hitl_enabled":           "false",
		"hitl_webhook_url":       "",
		"observe_only_mode":      "false",
		"swarm_confidence_score": "0.950000",
		"description":            "Test agent for metrics validation",
		"name":                   "metrics_test_agent",
		"destructive_capability": "false",
		"ghost_mode_allowed":     "false",
	})
	queue.Client.Expire(ctx, key, 60*time.Second)

	// Pre-seed FGA policies
	fgaKey := cacheKeyFGA(testAgentID)
	queue.Client.Set(ctx, fgaKey, `[{"resource_pattern":"https://api.example.com/*","allowed_methods":["GET","POST"],"active":true}]`, 60*time.Second)

	// Read initial stats
	before := Stats()
	t.Logf("BEFORE: Agent hits=%d misses=%d | FGA hits=%d misses=%d | Requests=%d",
		before.AgentHits, before.AgentMisses, before.FGAHits, before.FGAMisses, before.TotalRequests)

	// Hit the cache 10 times (should all be hits since we seeded Redis)
	for i := 0; i < 10; i++ {
		info, err := GetAgent(ctx, testAgentID)
		if err != nil {
			t.Fatalf("GetAgent failed: %v", err)
		}
		if info.ApprovalStatus != "approved" {
			t.Errorf("Expected approved, got %s", info.ApprovalStatus)
		}
	}

	// Hit FGA cache 5 times
	for i := 0; i < 5; i++ {
		policies, err := GetFGAPolicies(ctx, testAgentID)
		if err != nil {
			t.Fatalf("GetFGAPolicies failed: %v", err)
		}
		if len(policies) != 1 {
			t.Errorf("Expected 1 policy, got %d", len(policies))
		}
	}

	// Force a cache miss by querying a non-existent agent (will fail at DB level)
	GetAgent(ctx, "non-existent-agent-will-miss")

	// Read stats after
	after := Stats()
	t.Logf("AFTER:  Agent hits=%d misses=%d | FGA hits=%d misses=%d | Requests=%d",
		after.AgentHits, after.AgentMisses, after.FGAHits, after.FGAMisses, after.TotalRequests)
	t.Logf("LATENCY: avg=%.4fms max=%.4fms", after.AvgLatencyMs, after.MaxLatencyMs)
	t.Logf("HIT RATES: agent=%.1f%% fga=%.1f%%", after.AgentHitRate, after.FGAHitRate)

	// Assertions
	agentHitDelta := after.AgentHits - before.AgentHits
	agentMissDelta := after.AgentMisses - before.AgentMisses
	fgaHitDelta := after.FGAHits - before.FGAHits

	if agentHitDelta != 10 {
		t.Errorf("Expected 10 agent cache hits, got %d", agentHitDelta)
	}
	if agentMissDelta < 1 {
		t.Errorf("Expected at least 1 agent cache miss, got %d", agentMissDelta)
	}
	if fgaHitDelta != 5 {
		t.Errorf("Expected 5 FGA cache hits, got %d", fgaHitDelta)
	}
	if after.TotalRequests < 11 {
		t.Errorf("Expected at least 11 total requests, got %d", after.TotalRequests)
	}
	if after.AvgLatencyMs <= 0 {
		t.Errorf("Expected positive avg latency, got %.4fms", after.AvgLatencyMs)
	}

	// Cleanup
	queue.Client.Del(ctx, key, fgaKey)
	t.Log("✅ All cache counter assertions passed.")
}

func TestResolveToolForRequest_Hardened(t *testing.T) {
	ctx := context.Background()
	agentID := "test-manifest-agent"
	SetTools(agentID, []ToolManifestEntry{
		{
			ToolID:               "storage:read_volume",
			ToolName:             "Read Storage Volume Metadata",
			ToolScope:            "read",
			RequiresPreviousTool: "",
		},
		{
			ToolID:               "storage:verify_backup",
			ToolName:             "Verify Volume Backup Snapshot",
			ToolScope:            "read",
			RequiresPreviousTool: "",
		},
		{
			ToolID:               "storage:delete_volume",
			ToolName:             "Delete Storage Volume",
			ToolScope:            "delete",
			RequiresPreviousTool: "storage:verify_backup",
		},
	})
	defer ClearTools(agentID)

	tools, err := GetTools(ctx, agentID)
	if err != nil {
		t.Fatalf("GetTools failed: %v", err)
	}

	// 1. Query-string keyword stuffing: attacker puts ?read_volume=1 on a DELETE /v1/volumes/vol-99 call.
	// Must resolve to storage:delete_volume (NOT storage:read_volume), because query strings are stripped
	// and read tools cannot match DELETE.
	toolID, prereqs, scopes := ResolveToolForRequest(tools, "", "https://storage.internal/v1/volumes/vol-99?read_volume=1&verify_backup=true", "DELETE")
	if toolID != "storage:delete_volume" {
		t.Fatalf("expected storage:delete_volume on DELETE with query-string decoys, got %q", toolID)
	}
	if prereqs["storage:delete_volume"] != "storage:verify_backup" {
		t.Fatalf("expected prerequisite storage:verify_backup, got %+v", prereqs)
	}
	if len(scopes) != 3 {
		t.Fatalf("expected 3 tools in scope map, got %d", len(scopes))
	}

	// 2. Client header spoofing a harmless tool on a prerequisite-gated DELETE URL:
	// server-side URL+method inference overrides the spoofed header.
	spoofedID, _, _ := ResolveToolForRequest(tools, "storage:read_volume", "https://storage.internal/v1/volumes/vol-99", "DELETE")
	if spoofedID != "storage:delete_volume" {
		t.Fatalf("expected spoofed read_volume header on DELETE to resolve to storage:delete_volume, got %q", spoofedID)
	}

	// 3. Unknown URL that matches no tool in the manifest must return toolID == "" while preserving non-empty manifest maps
	// so the pipeline fails closed.
	unknownID, _, unknownScopes := ResolveToolForRequest(tools, "", "https://api.stripe.com/v1/charges", "POST")
	if unknownID != "" {
		t.Fatalf("expected empty toolID for unmapped URL when manifest exists, got %q", unknownID)
	}
	if len(unknownScopes) == 0 {
		t.Fatal("expected non-empty scope map so pipeline knows agent has a manifest and fails closed")
	}

	// 4. Unknown client X-Cicada-Tool-ID not in manifest must return ""
	bogusID, _, _ := ResolveToolForRequest(tools, "nonexistent:tool", "https://api.stripe.com/v1/charges", "GET")
	if bogusID != "" {
		t.Fatalf("expected empty toolID for unknown client header, got %q", bogusID)
	}
}

func TestResolveToolForRequest_ExplicitURLPatternBinding(t *testing.T) {
	tools := []ToolManifestEntry{
		{
			ToolID:     "billing:read_invoice",
			ToolScope:  "read",
			URLPattern: "https://api.stripe.com/v1/invoices/*",
		},
		{
			ToolID:               "billing:void_invoice",
			ToolScope:            "write",
			RequiresPreviousTool: "billing:read_invoice",
			URLPattern:           "https://api.stripe.com/v1/invoices/*/void",
		},
	}

	// 1. Exact URL pattern match resolves the more specific void endpoint
	id, _, _ := ResolveToolForRequest(tools, "", "https://api.stripe.com/v1/invoices/in_123/void?reason=dup", "POST")
	if id != "billing:void_invoice" {
		t.Fatalf("expected URL pattern match to resolve billing:void_invoice, got %q", id)
	}

	// 2. Different host with "/v1/invoices/in_123" must NOT match when full URLPattern specifies api.stripe.com
	unmatchedID, _, _ := ResolveToolForRequest(tools, "", "https://evil.example.com/v1/invoices/in_123", "GET")
	if unmatchedID != "" {
		t.Fatalf("expected empty toolID when host does not match explicit URLPattern, got %q", unmatchedID)
	}

	// 3. Client claiming billing:read_invoice against an unmatched host is rejected because URLPattern is enforced
	spoofedHostID, _, _ := ResolveToolForRequest(tools, "billing:read_invoice", "https://evil.example.com/v1/invoices/in_123", "GET")
	if spoofedHostID != "" {
		t.Fatalf("expected empty toolID when client claims tool against non-matching URLPattern host, got %q", spoofedHostID)
	}

	// 4. Path traversal and encoded dotdot must be canonicalized before pattern matching (H-06)
	travID, _, _ := ResolveToolForRequest(tools, "", "https://api.stripe.com/v1/invoices/%2e%2e/admin/secrets", "GET")
	if travID != "" {
		t.Fatalf("expected traversal URL to fail URLPattern matching, got %q", travID)
	}
	doubleEncID, _, _ := ResolveToolForRequest(tools, "", "https://api.stripe.com/v1/invoices/%252e%252e/admin", "GET")
	if doubleEncID != "" {
		t.Fatalf("expected double-encoded traversal URL to fail URLPattern matching, got %q", doubleEncID)
	}

	// 5. Non-default port must not match default-port URLPattern, while default :443 matches
	portMismatchID, _, _ := ResolveToolForRequest(tools, "", "https://api.stripe.com:8443/v1/invoices/in_123", "GET")
	if portMismatchID != "" {
		t.Fatalf("expected non-default port to fail URLPattern matching, got %q", portMismatchID)
	}
	defaultPortID, _, _ := ResolveToolForRequest(tools, "", "https://api.stripe.com:443/v1/invoices/in_123", "GET")
	if defaultPortID != "billing:read_invoice" {
		t.Fatalf("expected default port 443 to match billing:read_invoice, got %q", defaultPortID)
	}
}


