package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Ohgwen/on-netreg/internal/api/auth"
	"github.com/Ohgwen/on-netreg/internal/db"
)

// maxAPIBodyBytes caps a JSON request body, generously -- nothing this API
// accepts is anywhere near this large.
const maxAPIBodyBytes = 1 << 20

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeAPIErr maps an error from a core handler function to a JSON
// response: an inputError (the admin/caller's fault) becomes 400, anything
// else is a 500.
func writeAPIErr(w http.ResponseWriter, err error) {
	var ie inputError
	if errors.As(err, &ie) {
		writeAPIError(w, http.StatusBadRequest, ie.Error())
		return
	}
	writeAPIError(w, http.StatusInternalServerError, err.Error())
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAPIBodyBytes))
	if err := dec.Decode(v); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// requireScope wraps next so it only runs for a request whose API key's
// scope permits at least min; otherwise it responds 403 JSON. Every route
// registered in RegisterAPIRoutes is wrapped with this.
func requireScope(min db.APIKeyScope, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.APIKeyScope(r).Permits(min) {
			writeAPIError(w, http.StatusForbidden, "this API key's scope does not permit this operation")
			return
		}
		next(w, r)
	}
}

// NotFoundJSON is the /api/v1/... mux's catch-all handler, so an unknown
// path 404s as JSON like every other response from this API, rather than
// Go's default plain-text 404.
func NotFoundJSON(w http.ResponseWriter, r *http.Request) {
	writeAPIError(w, http.StatusNotFound, "no such endpoint: "+r.Method+" "+r.URL.Path)
}
