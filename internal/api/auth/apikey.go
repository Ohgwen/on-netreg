package auth

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"gorm.io/gorm"

	"github.com/Ohgwen/on-netreg/internal/apikeys"
	"github.com/Ohgwen/on-netreg/internal/db"
)

type apiKeyContextKey struct{}

// APIKeyMiddleware authenticates /api/v1/... requests by a bearer API key
// (see internal/apikeys), instead of the OIDC session Middleware uses. A
// valid key is stashed in the request context for handlers to use as the
// audit actor (APIKeyName) and to enforce its scope (APIKeyScope).
func APIKeyMiddleware(gdb *gorm.DB, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			const prefix = "Bearer "
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, prefix) {
				writeUnauthorized(w, "missing bearer token")
				return
			}
			raw := strings.TrimPrefix(auth, prefix)
			key, ok, err := apikeys.Verify(gdb, raw)
			if err != nil {
				logger.Error("api key verification failed", "error", err)
				writeUnauthorized(w, "could not verify API key")
				return
			}
			if !ok {
				writeUnauthorized(w, "invalid API key")
				return
			}
			ctx := context.WithValue(r.Context(), apiKeyContextKey{}, key)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func writeUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"` + msg + `"}`))
}

// APIKeyName returns the Name of the API key that authenticated r, or ""
// if r wasn't authenticated by one (e.g. an OIDC-session request).
func APIKeyName(r *http.Request) string {
	key, ok := r.Context().Value(apiKeyContextKey{}).(db.APIKey)
	if !ok {
		return ""
	}
	return key.Name
}

// APIKeyScope returns the Scope of the API key that authenticated r, or ""
// if r wasn't authenticated by one -- which Permits() never satisfies, so
// a non-API-key request (this should never reach a scope check at all)
// fails closed rather than open.
func APIKeyScope(r *http.Request) db.APIKeyScope {
	key, ok := r.Context().Value(apiKeyContextKey{}).(db.APIKey)
	if !ok {
		return ""
	}
	return key.Scope
}
