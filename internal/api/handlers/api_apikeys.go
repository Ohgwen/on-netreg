package handlers

import (
	"net/http"
	"strconv"

	"github.com/Ohgwen/on-netreg/internal/apikeys"
	"github.com/Ohgwen/on-netreg/internal/db"
)

// apiKeysRoutesJSON adds the JSON endpoints for managing API keys
// themselves, so a key can provision further keys without the dashboard.
func (h *SettingsHandlers) apiKeysRoutesJSON(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/api-keys", requireScope(db.ScopeAdmin, h.apiListAPIKeys))
	mux.HandleFunc("POST /api/v1/api-keys", requireScope(db.ScopeAdmin, h.apiCreateAPIKey))
	mux.HandleFunc("POST /api/v1/api-keys/{id}/delete", requireScope(db.ScopeAdmin, h.apiDeleteAPIKey))
}

func (h *SettingsHandlers) apiListAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := apikeys.List(h.DB)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

func (h *SettingsHandlers) apiCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name  string
		Scope db.APIKeyScope
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.Name == "" {
		writeAPIError(w, http.StatusBadRequest, "name is required")
		return
	}
	if !in.Scope.Valid() {
		writeAPIError(w, http.StatusBadRequest, "scope must be one of read, device_write, admin")
		return
	}
	raw, rec, err := h.createAPIKey(r, in.Name, in.Scope)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	// The raw key is only ever returned here, once.
	writeJSON(w, http.StatusCreated, map[string]any{"key": rec, "raw_key": raw})
}

func (h *SettingsHandlers) apiDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid key id")
		return
	}
	if err := h.removeAPIKey(r, uint(id)); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
