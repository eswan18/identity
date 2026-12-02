package httpserver

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// bodyLimitProbe reads the form the way csrfMiddleware and the token endpoint
// do, and reports what it saw.
func bodyLimitProbe(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.FormValue("csrf_token")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "reached")
	})
}

func TestLimitRequestBody_RefusesDeclaredOversizeBody(t *testing.T) {
	h := limitRequestBody(bodyLimitProbe(t))
	body := strings.NewReader(strings.Repeat("a", maxRequestBodyBytes+1))
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d, want 413", rec.Code)
	}
}

// A multipart body sent without Content-Length (chunked) is not refused up
// front, but the parse cannot read past the cap, so it cannot buffer the tens
// of megabytes ParseMultipartForm would otherwise accept.
func TestLimitRequestBody_CapsUndeclaredMultipartBody(t *testing.T) {
	var parsed int
	h := limitRequestBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := r.ParseMultipartForm(32 << 20)
		if err == nil {
			for _, v := range r.MultipartForm.Value {
				for _, s := range v {
					parsed += len(s)
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	}))

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("filler", strings.Repeat("x", 4<<20))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/login", io.NopCloser(&buf))
	req.ContentLength = -1
	req.Header.Set("Content-Type", mw.FormDataContentType())
	h.ServeHTTP(httptest.NewRecorder(), req)

	if parsed > maxRequestBodyBytes {
		t.Fatalf("parsed %d bytes of form values through a %d-byte cap", parsed, maxRequestBodyBytes)
	}
}

func TestLimitRequestBody_SmallFormPasses(t *testing.T) {
	h := limitRequestBody(bodyLimitProbe(t))
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=a&password=b&csrf_token=c"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rec.Code)
	}
}

// The avatar upload has its own, larger cap (maxAvatarUploadBytes); the
// global one must not apply to it, or no avatar over 64KiB could be uploaded.
func TestLimitRequestBody_AvatarUploadExempt(t *testing.T) {
	h := limitRequestBody(bodyLimitProbe(t))
	req := newAvatarMultipartRequest(t, 1<<20)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("1MiB avatar upload: got %d, want 200", rec.Code)
	}
}
