package handlers

import (
	"net/http"
	"strings"

	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/directory"
)

func (h *Handlers) apiRegister(w http.ResponseWriter, r *http.Request) {
	var in registerInput
	if !decodeJSON(w, r, &in) {
		return
	}
	dev, existed, err := h.registerDevice(r.Context(), h.CurrentUser(r), in)
	if err != nil {
		writeAPIErr(w, err)
		return
	}
	if mode := db.AddressMode(in.Mode); addressingChanged(dev, mode, in.IP) {
		if dev, _, err = h.changeAddressing(r.Context(), r, dev, mode, in.IP); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"device": dev, "existed": existed, "addressing_error": err.Error()})
			return
		}
	}
	if existed && dev.ControllerID != 0 {
		h.Engine.Kick()
	}
	status := http.StatusCreated
	if existed {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"device": dev, "existed": existed})
}

func (h *Handlers) apiUserSearch(w http.ResponseWriter, r *http.Request) {
	if h.Directory == nil {
		writeAPIError(w, http.StatusNotFound, "LDAP is not configured")
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	users := []directory.User{}
	if len(q) >= 2 {
		found, err := h.Directory.Search(r.Context(), q)
		if err != nil {
			writeAPIError(w, http.StatusBadGateway, "directory search failed: "+err.Error())
			return
		}
		if found != nil {
			users = found
		}
	}
	writeJSON(w, http.StatusOK, users)
}
