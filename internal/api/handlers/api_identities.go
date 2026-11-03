package handlers

import (
	"net/http"
	"strconv"

	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/macaddr"
)

func (h *SettingsHandlers) apiIdentityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/identities", requireScope(db.ScopeRead, h.apiListIdentities))
	mux.HandleFunc("POST /api/v1/identities", requireScope(db.ScopeAdmin, h.apiAddIdentity))
	mux.HandleFunc("POST /api/v1/identities/{id}", requireScope(db.ScopeAdmin, h.apiEditIdentity))
	mux.HandleFunc("POST /api/v1/identities/{id}/delete", requireScope(db.ScopeAdmin, h.apiDeleteIdentity))
	mux.HandleFunc("POST /api/v1/identities/{id}/members", requireScope(db.ScopeAdmin, h.apiAddIdentityMember))
	mux.HandleFunc("POST /api/v1/identities/{id}/members/{memberID}", requireScope(db.ScopeAdmin, h.apiEditIdentityMember))
	mux.HandleFunc("POST /api/v1/identities/{id}/members/{memberID}/delete", requireScope(db.ScopeAdmin, h.apiDeleteIdentityMember))
}

func (h *SettingsHandlers) apiIdentityByID(w http.ResponseWriter, r *http.Request) (db.Identity, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid identity id")
		return db.Identity{}, false
	}
	var ident db.Identity
	if err := h.DB.First(&ident, uint(id)).Error; err != nil {
		writeAPIError(w, http.StatusNotFound, "identity not found")
		return db.Identity{}, false
	}
	return ident, true
}

func (h *SettingsHandlers) apiMemberByID(w http.ResponseWriter, r *http.Request) (db.IdentityMember, bool) {
	id, err := strconv.ParseUint(r.PathValue("memberID"), 10, 64)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid member id")
		return db.IdentityMember{}, false
	}
	var member db.IdentityMember
	if err := h.DB.First(&member, uint(id)).Error; err != nil {
		writeAPIError(w, http.StatusNotFound, "member not found")
		return db.IdentityMember{}, false
	}
	return member, true
}

func (h *SettingsHandlers) apiListIdentities(w http.ResponseWriter, r *http.Request) {
	var identities []db.Identity
	if err := h.DB.Order("name").Find(&identities).Error; err != nil {
		writeAPIErr(w, err)
		return
	}
	var members []db.IdentityMember
	if err := h.DB.Order("priority asc").Find(&members).Error; err != nil {
		writeAPIErr(w, err)
		return
	}
	byIdentity := make(map[uint][]db.IdentityMember, len(identities))
	for _, m := range members {
		byIdentity[m.IdentityID] = append(byIdentity[m.IdentityID], m)
	}
	views := make([]identityView, 0, len(identities))
	for _, i := range identities {
		views = append(views, identityView{Identity: i, Members: byIdentity[i.ID]})
	}
	writeJSON(w, http.StatusOK, views)
}

func (h *SettingsHandlers) apiAddIdentity(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name, Zone string
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ident, err := h.createIdentity(r, in.Name, in.Zone)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, ident)
}

func (h *SettingsHandlers) apiEditIdentity(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.apiIdentityByID(w, r)
	if !ok {
		return
	}
	var in struct {
		Name, Zone, OverrideHostname string
		Excluded                     bool
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	var override *string
	if in.OverrideHostname != "" {
		override = &in.OverrideHostname
	}
	ident, err := h.saveIdentity(r, ident, in.Name, in.Zone, override, in.Excluded)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ident)
}

func (h *SettingsHandlers) apiDeleteIdentity(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.apiIdentityByID(w, r)
	if !ok {
		return
	}
	if err := h.removeIdentity(r, ident); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *SettingsHandlers) apiAddIdentityMember(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.apiIdentityByID(w, r)
	if !ok {
		return
	}
	var in struct {
		MAC      string
		Priority int
		Label    string
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	mac := macaddr.Normalize(in.MAC)
	if mac == "" {
		writeAPIError(w, http.StatusBadRequest, "a MAC address is required")
		return
	}
	member, err := h.addMember(r, ident, mac, in.Priority, in.Label)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, member)
}

func (h *SettingsHandlers) apiEditIdentityMember(w http.ResponseWriter, r *http.Request) {
	member, ok := h.apiMemberByID(w, r)
	if !ok {
		return
	}
	var in struct {
		Priority int
		Label    string
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	member, err := h.saveMember(r, member, in.Priority, in.Label)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, member)
}

func (h *SettingsHandlers) apiDeleteIdentityMember(w http.ResponseWriter, r *http.Request) {
	member, ok := h.apiMemberByID(w, r)
	if !ok {
		return
	}
	if err := h.removeMember(r, member); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
