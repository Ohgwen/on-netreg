package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/Ohgwen/on-netreg/internal/apikeys"
	"github.com/Ohgwen/on-netreg/internal/db"
)

func (h *SettingsHandlers) apiKeysRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /settings/api-keys", h.apiKeysPage)
	mux.HandleFunc("POST /settings/api-keys", h.addAPIKey)
	mux.HandleFunc("POST /settings/api-keys/{id}/delete", h.deleteAPIKey)
}

func (h *SettingsHandlers) apiKeysPage(w http.ResponseWriter, r *http.Request) {
	keys, err := apikeys.List(h.DB)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h.render(w, r, "settings_api_keys", pageData{
		Title:   "Settings · API Keys",
		APIKeys: keys,
		Flash:   r.URL.Query().Get("flash"),
	})
}

func (h *SettingsHandlers) addAPIKey(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	name := r.FormValue("name")
	if name == "" {
		http.Redirect(w, r, "/settings/api-keys?flash="+url.QueryEscape("Enter a name for the key."), http.StatusSeeOther)
		return
	}
	scope := db.APIKeyScope(r.FormValue("scope"))
	if !scope.Valid() {
		http.Redirect(w, r, "/settings/api-keys?flash="+url.QueryEscape("Choose a valid scope."), http.StatusSeeOther)
		return
	}
	raw, _, err := h.createAPIKey(r, name, scope)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The raw key is only ever shown here, once.
	flash := "Created key: " + raw + " -- copy it now, it won't be shown again."
	http.Redirect(w, r, "/settings/api-keys?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}

// createAPIKey generates a new API key and records the audit event.
func (h *SettingsHandlers) createAPIKey(r *http.Request, name string, scope db.APIKeyScope) (string, db.APIKey, error) {
	raw, rec, err := apikeys.Generate(h.DB, name, h.CurrentUser(r), scope)
	if err != nil {
		return "", rec, err
	}
	h.logAudit(r, db.SyncEventSettingsChange, fmt.Sprintf("created API key %q (scope %s)", name, scope))
	return raw, rec, nil
}

func (h *SettingsHandlers) deleteAPIKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid key id", http.StatusBadRequest)
		return
	}
	if err := h.removeAPIKey(r, uint(id)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings/api-keys?flash="+url.QueryEscape("Key revoked."), http.StatusSeeOther)
}

// removeAPIKey revokes an API key and records the audit event.
func (h *SettingsHandlers) removeAPIKey(r *http.Request, id uint) error {
	if err := apikeys.Revoke(h.DB, id); err != nil {
		return err
	}
	h.logAudit(r, db.SyncEventSettingsChange, "revoked API key")
	return nil
}
