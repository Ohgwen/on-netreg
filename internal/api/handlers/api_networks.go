package handlers

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Ohgwen/on-netreg/internal/db"
)

func (h *SettingsHandlers) apiNetworkRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/networks", requireScope(db.ScopeRead, h.apiListNetworks))
	mux.HandleFunc("POST /api/v1/networks", requireScope(db.ScopeAdmin, h.apiAddNetwork))
	mux.HandleFunc("GET /api/v1/networks/{id}", requireScope(db.ScopeRead, h.apiNetworkDetail))
	mux.HandleFunc("POST /api/v1/networks/{id}", requireScope(db.ScopeAdmin, h.apiEditNetwork))
	mux.HandleFunc("POST /api/v1/networks/{id}/delete", requireScope(db.ScopeAdmin, h.apiDeleteNetwork))
	mux.HandleFunc("POST /api/v1/networks/{id}/zone", requireScope(db.ScopeAdmin, h.apiSetNetworkZone))
	mux.HandleFunc("POST /api/v1/networks/{id}/records", requireScope(db.ScopeAdmin, h.apiAddNetworkRecord))
	mux.HandleFunc("POST /api/v1/networks/{id}/records/delete", requireScope(db.ScopeAdmin, h.apiDeleteNetworkRecord))
}

func (h *SettingsHandlers) apiNetworkByID(w http.ResponseWriter, r *http.Request) (db.UnifiNetwork, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid network id")
		return db.UnifiNetwork{}, false
	}
	var n db.UnifiNetwork
	if err := h.DB.First(&n, uint(id)).Error; err != nil {
		writeAPIError(w, http.StatusNotFound, "network not found")
		return db.UnifiNetwork{}, false
	}
	return n, true
}

// jsonValues turns a flat map[string]string JSON body into url.Values, so
// the existing form-parsing helpers (parseNetworkForm, buildRecordRequest)
// can be reused unchanged.
func jsonValues(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	var in map[string]string
	if !decodeJSON(w, r, &in) {
		return nil, false
	}
	values := url.Values{}
	for k, v := range in {
		values.Set(k, v)
	}
	return values, true
}

func (h *SettingsHandlers) apiListNetworks(w http.ResponseWriter, r *http.Request) {
	var networks []db.UnifiNetwork
	if err := h.DB.Order("manual desc, controller_id, name").Find(&networks).Error; err != nil {
		writeAPIErr(w, err)
		return
	}
	views, err := h.networkViews(networks)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, views)
}

func (h *SettingsHandlers) apiAddNetwork(w http.ResponseWriter, r *http.Request) {
	form, ok := jsonValues(w, r)
	if !ok {
		return
	}
	f, err := h.parseNetworkForm(form, 0)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	n, err := h.createNetwork(r, f)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, n)
}

func (h *SettingsHandlers) apiNetworkDetail(w http.ResponseWriter, r *http.Request) {
	n, ok := h.apiNetworkByID(w, r)
	if !ok {
		return
	}
	views, err := h.networkViews([]db.UnifiNetwork{n})
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	var devices []db.Device
	if err := h.DB.Where("network_id = ?", n.ID).Order("hostname").Find(&devices).Error; err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"network": views[0], "devices": devices})
}

func (h *SettingsHandlers) apiEditNetwork(w http.ResponseWriter, r *http.Request) {
	n, ok := h.apiNetworkByID(w, r)
	if !ok {
		return
	}
	form, ok := jsonValues(w, r)
	if !ok {
		return
	}
	if !n.Manual {
		zone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(form.Get("zone"))), ".")
		if zone != "" && !zoneNameRe.MatchString(zone) {
			writeAPIError(w, http.StatusBadRequest, "not a valid zone name")
			return
		}
		n.Zone = zone
	} else {
		f, err := h.parseNetworkForm(form, n.ID)
		if err != nil {
			writeAPIErr(w, err)
			return
		}
		n.Name, n.IPSubnet, n.VLAN, n.DHCPLeaseTimeSeconds, n.Zone = f.Name, f.Subnet, f.VLAN, f.LeaseSeconds, f.Zone
	}
	n, err := h.saveNetwork(r, n)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, n)
}

func (h *SettingsHandlers) apiDeleteNetwork(w http.ResponseWriter, r *http.Request) {
	n, ok := h.apiNetworkByID(w, r)
	if !ok {
		return
	}
	if !n.Manual {
		writeAPIError(w, http.StatusBadRequest, "networks imported from UniFi can't be deleted here; remove them on the controller")
		return
	}
	if err := h.removeNetwork(r, n); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *SettingsHandlers) apiSetNetworkZone(w http.ResponseWriter, r *http.Request) {
	n, ok := h.apiNetworkByID(w, r)
	if !ok {
		return
	}
	var in struct {
		Zone    string `json:"zone"`
		NewZone string `json:"new_zone"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	n, err := h.applyNetworkZone(r, n, in.Zone, in.NewZone)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, n)
}

func (h *SettingsHandlers) apiAddNetworkRecord(w http.ResponseWriter, r *http.Request) {
	n, ok := h.apiNetworkByID(w, r)
	if !ok {
		return
	}
	form, ok := jsonValues(w, r)
	if !ok {
		return
	}
	views, err := h.networkViews([]db.UnifiNetwork{n})
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	req, err := buildRecordRequest(n, views[0].EffectiveZone, form)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	if err := h.publishNetworkRecord(r, req); err != nil {
		writeAPIError(w, http.StatusBadGateway, "DNS server refused the record: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (h *SettingsHandlers) apiDeleteNetworkRecord(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.apiNetworkByID(w, r); !ok {
		return
	}
	var in struct {
		Type, Name, Value, Zone string
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if err := h.removeNetworkRecord(r, strings.ToUpper(in.Type), in.Name, in.Value, in.Zone); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
