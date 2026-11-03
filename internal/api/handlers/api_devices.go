package handlers

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Ohgwen/on-netreg/internal/db"
	netsync "github.com/Ohgwen/on-netreg/internal/sync"
)

// RegisterAPIRoutes adds the JSON API's device/sync/register routes to mux,
// which the caller mounts at /api/v1/... behind API-key auth. It follows
// the same "take a mux, register onto it" shape as registerRoutes/
// aliasRoutes.
func (h *Handlers) RegisterAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/devices", h.apiListDevices)
	mux.HandleFunc("GET /api/v1/devices/{id}", h.apiDeviceDetail)
	mux.HandleFunc("POST /api/v1/devices/{id}/override", h.apiSetOverride)
	mux.HandleFunc("POST /api/v1/devices/{id}/addressing", h.apiSetAddressing)
	mux.HandleFunc("POST /api/v1/devices/{id}/push-name", h.apiPushName)
	mux.HandleFunc("POST /api/v1/devices/{id}/exclude", h.apiToggleExclude)
	mux.HandleFunc("POST /api/v1/devices/{id}/forget", h.apiForgetDevice)
	mux.HandleFunc("POST /api/v1/devices/{id}/repair", h.apiRepairDeviceRecord)
	mux.HandleFunc("POST /api/v1/devices/{id}/owner", h.apiSetOwner)
	mux.HandleFunc("POST /api/v1/devices/bulk", h.apiBulkAction)
	mux.HandleFunc("POST /api/v1/devices/{id}/aliases", h.apiAddAlias)
	mux.HandleFunc("POST /api/v1/devices/{id}/aliases/{aliasID}/delete", h.apiDeleteAlias)

	mux.HandleFunc("POST /api/v1/register", h.apiRegister)
	mux.HandleFunc("GET /api/v1/users/search", h.apiUserSearch)

	mux.HandleFunc("POST /api/v1/sync", h.apiTriggerSync)
	mux.HandleFunc("POST /api/v1/sync/ptr", h.apiRepairPTRs)
	mux.HandleFunc("POST /api/v1/sync/records", h.apiRepairRecords)
	mux.HandleFunc("GET /api/v1/events", h.apiEvents)
}

// apiDeviceByID is deviceByID's JSON-error equivalent.
func (h *Handlers) apiDeviceByID(w http.ResponseWriter, r *http.Request) (db.Device, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid device id")
		return db.Device{}, false
	}
	var dev db.Device
	if err := h.DB.First(&dev, uint(id)).Error; err != nil {
		writeAPIError(w, http.StatusNotFound, "device not found")
		return db.Device{}, false
	}
	return dev, true
}

func (h *Handlers) apiListDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := h.filteredDevices(deviceFiltersFromQuery(r.URL.Query()))
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, devices)
}

// apiDeviceDetail is the detail returned by GET /api/v1/devices/{id}: the
// device, its aliases, and its live DNS record status -- the same data the
// device page shows.
type apiDeviceDetail struct {
	db.Device
	Aliases    []aliasView    `json:"aliases"`
	DNSRecords []deviceRecord `json:"dns_records,omitempty"`
	DNSError   string         `json:"dns_error,omitempty"`
}

func (h *Handlers) apiDeviceDetail(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	aliases, err := h.aliasViews(dev)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	detail := apiDeviceDetail{Device: dev, Aliases: aliases}
	if records, recErr := h.deviceRecords(r.Context(), dev, aliases); recErr != nil {
		detail.DNSError = recErr.Error()
	} else {
		detail.DNSRecords = records
	}
	writeJSON(w, http.StatusOK, detail)
}

func (h *Handlers) apiSetOverride(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	var in struct {
		Hostname string `json:"hostname"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	detail := "cleared hostname override"
	if in.Hostname == "" {
		dev.OverrideHostname = nil
	} else {
		dev.OverrideHostname = &in.Hostname
		detail = "set hostname override to " + in.Hostname
	}
	dev.DNSRecordSynced = false
	if err := h.DB.Save(&dev).Error; err != nil {
		writeAPIErr(w, err)
		return
	}
	h.logAudit(r, dev.MAC, db.SyncEventOverride, detail, true)
	h.Engine.Kick()
	writeJSON(w, http.StatusOK, dev)
}

func (h *Handlers) apiSetAddressing(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	var in struct {
		Mode string `json:"mode"`
		IP   string `json:"ip"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	dev, msg, err := h.changeAddressing(r.Context(), r, dev, db.AddressMode(in.Mode), in.IP)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": dev, "message": msg})
}

func (h *Handlers) apiPushName(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	name := dev.EffectiveHostname()
	client, err := h.unifiWriter(r.Context(), dev)
	if err == nil {
		err = client.SetName(r.Context(), dev.MAC, name)
	}
	if err != nil {
		h.logAudit(r, dev.MAC, db.SyncEventPushName, "push name to UniFi: "+err.Error(), false)
		writeAPIError(w, http.StatusBadGateway, "UniFi update failed: "+err.Error())
		return
	}
	dev.UniFiName = name
	if err := h.DB.Save(&dev).Error; err != nil {
		writeAPIErr(w, err)
		return
	}
	h.logAudit(r, dev.MAC, db.SyncEventPushName, "set UniFi name to "+name, true)
	writeJSON(w, http.StatusOK, dev)
}

func (h *Handlers) apiToggleExclude(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	var in struct {
		Excluded *bool `json:"excluded"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	excluded := !dev.Excluded
	if in.Excluded != nil {
		excluded = *in.Excluded
	}
	if err := h.setExcluded(r, dev, excluded); err != nil {
		writeAPIErr(w, err)
		return
	}
	dev.Excluded = excluded
	writeJSON(w, http.StatusOK, dev)
}

func (h *Handlers) apiForgetDevice(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	if err := h.forgetOne(r, dev); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handlers) apiRepairDeviceRecord(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	err := h.Engine.RepairDeviceRecord(r.Context(), dev.MAC)
	if err != nil && !errors.Is(err, netsync.ErrNothingToRepair) {
		h.logAudit(r, dev.MAC, db.SyncEventRepair, "DNS record repair failed: "+err.Error(), false)
		writeAPIErr(w, err)
		return
	}
	msg := "DNS record repaired."
	if err != nil {
		msg = "DNS record already matched; nothing to repair."
	}
	h.logAudit(r, dev.MAC, db.SyncEventRepair, msg, true)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": msg})
}

func (h *Handlers) apiSetOwner(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	var in struct {
		Owner string `json:"owner"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	msg, err := h.assignOwner(r, dev, in.Owner)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": msg})
}

func (h *Handlers) apiBulkAction(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Action string `json:"action"`
		IDs    []uint `json:"ids"`
		Owner  string `json:"owner"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if len(in.IDs) == 0 {
		writeAPIError(w, http.StatusBadRequest, "no device ids given")
		return
	}
	bulkOwner := in.Owner
	if in.Action == "assign" {
		if bulkOwner == "" {
			writeAPIError(w, http.StatusBadRequest, "owner is required for action=assign")
			return
		}
		if _, err := h.lookupOwner(r.Context(), bulkOwner); err != nil {
			writeAPIErr(w, err)
			return
		}
	}

	count := 0
	for _, id := range in.IDs {
		var dev db.Device
		if err := h.DB.First(&dev, id).Error; err != nil {
			continue
		}
		var err error
		switch in.Action {
		case "include":
			err = h.setExcluded(r, dev, false)
		case "exclude":
			err = h.setExcluded(r, dev, true)
		case "forget":
			err = h.forgetOne(r, dev)
		case "assign":
			_, err = h.assignOwner(r, dev, bulkOwner)
		case "unassign":
			_, err = h.assignOwner(r, dev, "")
		default:
			writeAPIError(w, http.StatusBadRequest, "unknown action "+in.Action)
			return
		}
		if err == nil {
			count++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": in.Action, "applied": count})
}

func (h *Handlers) apiAddAlias(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	var in struct {
		Label string `json:"label"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	msg, err := h.createAlias(r, dev, in.Label)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	if dev.DNSRecordSynced {
		h.Engine.Kick()
	}
	writeJSON(w, http.StatusCreated, map[string]string{"message": msg})
}

func (h *Handlers) apiDeleteAlias(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.apiDeviceByID(w, r)
	if !ok {
		return
	}
	aliasID, err := strconv.ParseUint(r.PathValue("aliasID"), 10, 64)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid alias id")
		return
	}
	var alias db.DeviceAlias
	if err := h.DB.Where("id = ? AND device_id = ?", uint(aliasID), dev.ID).First(&alias).Error; err != nil {
		writeAPIError(w, http.StatusNotFound, "alias not found")
		return
	}
	if err := h.removeAlias(r, dev, alias); err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
