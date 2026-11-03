package auth

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Ohgwen/on-netreg/internal/apikeys"
	"github.com/Ohgwen/on-netreg/internal/config"
	"github.com/Ohgwen/on-netreg/internal/db"
)

func testLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestAPIKeyMiddleware(t *testing.T) {
	gdb, err := db.Open(config.DatabaseConfig{Driver: "sqlite", DSN: fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())})
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := apikeys.Generate(gdb, "ci", "admin", db.ScopeDeviceWrite)
	if err != nil {
		t.Fatal(err)
	}

	var gotName string
	var gotScope db.APIKeyScope
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotName = APIKeyName(r)
		gotScope = APIKeyScope(r)
		w.WriteHeader(http.StatusOK)
	})
	mw := APIKeyMiddleware(gdb, testLogger())(next)

	r := httptest.NewRequest("GET", "/api/v1/devices", nil)
	r.Header.Set("Authorization", "Bearer "+raw)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK || gotName != "ci" || gotScope != db.ScopeDeviceWrite {
		t.Fatalf("valid key: code=%d name=%q scope=%q", rec.Code, gotName, gotScope)
	}

	// Unauthenticated requests never carry a scope that Permits() anything.
	plain := httptest.NewRequest("GET", "/", nil)
	if s := APIKeyScope(plain); s.Permits(db.ScopeRead) {
		t.Errorf("unauthenticated request's scope %q permits ScopeRead, want false", s)
	}

	for _, auth := range []string{"", "Bearer wrong", "nonsense"} {
		r := httptest.NewRequest("GET", "/api/v1/devices", nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization=%q: code=%d, want 401", auth, rec.Code)
		}
	}
}
