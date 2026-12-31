package web

import (
	"strings"
	"testing"
)

// Anybody can publish to the public catalog. The page may show its texts, but
// must not build HTML or handlers from them.
func TestCatalogPageBuildsNoHTMLFromResults(t *testing.T) {
	w := newWebRelay(t)
	page := w.get("/servers/new").Body.String()
	if !strings.Contains(page, "function catalogSearch()") {
		t.Fatal("catalog script not found")
	}
	for _, bad := range []string{"innerHTML = html", "html +=", "JSON.stringify(r)", "JSON.stringify(s)", "escapeHtml("} {
		if strings.Contains(page, bad) {
			t.Errorf("page has %q", bad)
		}
	}
}
