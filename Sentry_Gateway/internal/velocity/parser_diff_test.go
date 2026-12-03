// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package velocity

import (
	"fmt"
	"strings"
	"testing"
)

func TestComputeImpact_JSONParserDifferentials(t *testing.T) {
	// 1. Percent-encoded bulk URL paths
	for _, u := range []string{
		"https://api.example.com/v1/users/%62ulk",
		"https://api.example.com/v1/users/%2562ulk",
		"https://api.example.com/v1/users/%2fbatch",
	} {
		w := ComputeImpact(u, "{}", "POST")
		if w.Indicator != "bulk_url" || w.Multiplier < defaultBulkMultiplier {
			t.Fatalf("expected bulk_url multiplier for encoded URL %q, got %+v", u, w)
		}
	}

	// 2. Object-wrapped JSON array > 10 elements
	var items []string
	for i := 0; i < 20; i++ {
		items = append(items, fmt.Sprintf("%d", i))
	}
	wrapped := fmt.Sprintf(`{"ids":[%s]}`, strings.Join(items, ","))
	w := ComputeImpact("https://api.example.com/v1/users", wrapped, "DELETE")
	if w.Indicator != "array_payload" || w.Multiplier < defaultArrayMultiplier {
		t.Fatalf("expected array_payload multiplier for object-wrapped array, got %+v", w)
	}

	// 3. Duplicate key with small first array and large second array
	dupWrapped := fmt.Sprintf(`{"ids":[1],"ids":[%s]}`, strings.Join(items, ","))
	wDup := ComputeImpact("https://api.example.com/v1/users", dupWrapped, "DELETE")
	if wDup.Indicator != "array_payload" || wDup.Multiplier < defaultArrayMultiplier {
		t.Fatalf("expected array_payload multiplier for duplicate-key wrapped array, got %+v", wDup)
	}
}
