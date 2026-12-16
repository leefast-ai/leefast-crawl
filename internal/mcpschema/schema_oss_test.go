package mcpschema

import "testing"

func TestOSSDefinitionsAreLocalTools(t *testing.T) {
	got := Definitions()
	want := []string{"crawl_scrape", "crawl_map", "crawl_site", "crawl_extract"}
	if len(got) != len(want) {
		t.Fatalf("len = %d", len(got))
	}
	for i, name := range want {
		if got[i]["name"] != name {
			t.Fatalf("tool %d = %v", i, got[i]["name"])
		}
	}
}
