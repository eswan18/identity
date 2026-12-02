package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestSwaggerUI_OnlyOutsideProduction: the Swagger UI bundle (with its own,
// old DOMPurify) must not be served from the identity origin when deployed;
// local http development keeps it.
func TestSwaggerUI_OnlyOutsideProduction(t *testing.T) {
	get := func(s *Server) int {
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/openapi/index.html", nil))
		return rec.Code
	}
	if code := get(newHermeticTestServer(t)); code != http.StatusOK {
		t.Fatalf("local http dev: /openapi/index.html = %d, want 200", code)
	}
	if code := get(newSecureHermeticTestServer(t)); code != http.StatusNotFound {
		t.Fatalf("deployed (https): /openapi/index.html = %d, want 404", code)
	}
}
