package mcpschema

import "testing"

func TestClampDepthOmittedVersusZero(t *testing.T) {
	if got := ClampDepth(nil); got != 2 {
		t.Fatalf("omitted depth = %d, want 2", got)
	}
	zero := 0
	if got := ClampDepth(&zero); got != 0 {
		t.Fatalf("explicit 0 = %d", got)
	}
	four := 4
	if got := ClampDepth(&four); got != 3 {
		t.Fatalf("clamp = %d", got)
	}
}

func TestClampSitePages(t *testing.T) {
	if got := ClampSitePages(0, 5); got != 5 {
		t.Fatalf("anon default = %d", got)
	}
	if got := ClampSitePages(9, 5); got != 5 {
		t.Fatalf("anon ceiling = %d", got)
	}
	if got := ClampSitePages(0, 20); got != 10 {
		t.Fatalf("local default = %d", got)
	}
}
