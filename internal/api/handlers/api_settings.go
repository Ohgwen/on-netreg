package handlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/Ohgwen/on-netreg/internal/config"
	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/settings"
	"github.com/Ohgwen/on-netreg/internal/technitium"
)

// RegisterAPIRoutes adds the JSON API's settings routes (general, UniFi
// controllers, Technitium, zones, networks, identities, API keys) to mux.
func (h *SettingsHandlers) RegisterAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/settings", requireScope(db.ScopeRead, h.apiGeneral))
	mux.HandleFunc("POST /api/v1/settings", requireScope(db.ScopeAdmin, h.apiSaveGeneral))

	mux.HandleFunc("GET /api/v1/controllers", requireScope(db.ScopeRead, h.apiListControllers))
	mux.HandleFunc("POST /api/v1/controllers", requireScope(db.ScopeAdmin, h.apiAddController))
	mux.HandleFunc("POST /api/v1/controllers/{id}", requireScope(db.ScopeAdmin, h.apiEditController))
	mux.HandleFunc("POST /api/v1/controllers/{id}/delete", requireScope(db.ScopeAdmin, h.apiDeleteController))
	mux.HandleFunc("POST /api/v1/controllers/{id}/test", requireScope(db.ScopeAdmin, h.apiTestController))
	mux.HandleFunc("POST /api/v1/controllers/{id}/refresh-networks", requireScope(db.ScopeAdmin, h.apiRefreshNetworks))

	mux.HandleFunc("GET /api/v1/technitium", requireScope(db.ScopeRead, h.apiTechnitium))
	mux.HandleFunc("POST /api/v1/technitium", requireScope(db.ScopeAdmin, h.apiSaveTechnitium))
	mux.HandleFunc("POST /api/v1/technitium/test", requireScope(db.ScopeAdmin, h.apiTestTechnitium))

	mux.HandleFunc("GET /api/v1/zones", requireScope(db.ScopeRead, h.apiListZones))
	mux.HandleFunc("POST /api/v1/zones", requireScope(db.ScopeAdmin, h.apiCreateZone))

	h.apiNetworkRoutes(mux)
	h.apiIdentityRoutes(mux)
	h.apiKeysRoutesJSON(mux)
}

func (h *SettingsHandlers) controllerByIDJSON(w http.ResponseWriter, r *http.Request) (db.UnifiController, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid controller id")
		return db.UnifiController{}, false
	}
	var ctrl db.UnifiController
	if err := h.DB.First(&ctrl, uint(id)).Error; err != nil {
		writeAPIError(w, http.StatusNotFound, "controller not found")
		return db.UnifiController{}, false
	}
	return ctrl, true
}

// ---- General ----

func (h *SettingsHandlers) apiGeneral(w http.ResponseWriter, r *http.Request) {
	appSettings, err := settings.LoadApp(h.DB)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, appSettings)
}

func (h *SettingsHandlers) apiSaveGeneral(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DefaultZone            string
		FallbackPattern        string
		RemoveAfterAbsenceDays int
		PollInterval           string
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	pollInterval, err := time.ParseDuration(in.PollInterval)
	if err != nil || pollInterval <= 0 {
		pollInterval = config.Defaults().Unifi.PollInterval
	}
	row, err := h.saveGeneralSettings(r, in.DefaultZone, in.FallbackPattern, in.RemoveAfterAbsenceDays, pollInterval)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, row)
}

// ---- UniFi controllers ----

func (h *SettingsHandlers) apiListControllers(w http.ResponseWriter, r *http.Request) {
	var rows []db.UnifiController
	if err := h.DB.Order("name").Find(&rows).Error; err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (h *SettingsHandlers) apiAddController(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name, BaseURL, Username, Password, Site, DefaultZone string
		InsecureSkipVerify                                   bool
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctrl := db.UnifiController{
		Name:               in.Name,
		BaseURL:            in.BaseURL,
		Username:           in.Username,
		Site:               in.Site,
		InsecureSkipVerify: in.InsecureSkipVerify,
		DefaultZone:        in.DefaultZone,
		Enabled:            true,
	}
	if ctrl.Site == "" {
		ctrl.Site = "default"
	}
	if err := h.saveController(r, &ctrl, in.Password, "added"); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, ctrl)
}

func (h *SettingsHandlers) apiEditController(w http.ResponseWriter, r *http.Request) {
	ctrl, ok := h.controllerByIDJSON(w, r)
	if !ok {
		return
	}
	var in struct {
		Name, BaseURL, Username, Password, Site, DefaultZone string
		InsecureSkipVerify, Enabled                          bool
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctrl.Name, ctrl.BaseURL, ctrl.Username, ctrl.Site, ctrl.DefaultZone = in.Name, in.BaseURL, in.Username, in.Site, in.DefaultZone
	ctrl.InsecureSkipVerify, ctrl.Enabled = in.InsecureSkipVerify, in.Enabled
	if err := h.saveController(r, &ctrl, in.Password, "updated"); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ctrl)
}

func (h *SettingsHandlers) apiDeleteController(w http.ResponseWriter, r *http.Request) {
	ctrl, ok := h.controllerByIDJSON(w, r)
	if !ok {
		return
	}
	if err := h.removeController(r, ctrl); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *SettingsHandlers) apiTestController(w http.ResponseWriter, r *http.Request) {
	ctrl, ok := h.controllerByIDJSON(w, r)
	if !ok {
		return
	}
	client, err := h.controllerClient(ctrl)
	if err == nil {
		_, err = client.FetchClients(r.Context())
	}
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "connection failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *SettingsHandlers) apiRefreshNetworks(w http.ResponseWriter, r *http.Request) {
	ctrl, ok := h.controllerByIDJSON(w, r)
	if !ok {
		return
	}
	networks, err := h.doRefreshNetworks(r, ctrl)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, networks)
}

// ---- Technitium connection ----

func (h *SettingsHandlers) apiTechnitium(w http.ResponseWriter, r *http.Request) {
	var row db.TechnitiumSettings
	h.DB.First(&row, 1)
	writeJSON(w, http.StatusOK, row)
}

func (h *SettingsHandlers) apiSaveTechnitium(w http.ResponseWriter, r *http.Request) {
	var in struct {
		BaseURL, Username, Password, VerifyDNSServer string
		TTL                                          int
		CreatePTR                                    bool
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	row := db.TechnitiumSettings{
		BaseURL:         in.BaseURL,
		Username:        in.Username,
		TTL:             in.TTL,
		CreatePTR:       in.CreatePTR,
		VerifyDNSServer: in.VerifyDNSServer,
	}
	if err := h.saveTechnitiumSettings(r, &row, in.Password); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, row)
}

func (h *SettingsHandlers) apiTestTechnitium(w http.ResponseWriter, r *http.Request) {
	client, err := h.technitiumClient()
	if err == nil {
		_, err = client.ListZones(r.Context())
	}
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "connection failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ---- Zones ----

func (h *SettingsHandlers) apiListZones(w http.ResponseWriter, r *http.Request) {
	client, err := h.technitiumClient()
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "Technitium is not configured: "+err.Error())
		return
	}
	zones, err := client.ListZones(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "failed to list zones: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, zones)
}

func (h *SettingsHandlers) apiCreateZone(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Zone, Type string
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if err := h.doCreateZone(r, in.Zone, in.Type); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, technitium.ZoneInfo{Name: in.Zone, Type: in.Type})
}
