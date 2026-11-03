package handlers

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/Ohgwen/on-netreg/internal/db"
)

func (h *Handlers) apiTriggerSync(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	msg := "Sync completed."
	success := true
	if err := h.Engine.RunOnce(ctx); err != nil {
		msg = "Sync failed: " + err.Error()
		success = false
	}
	h.logAudit(r, "", db.SyncEventManualSync, msg, success)
	status := http.StatusOK
	if !success {
		status = http.StatusInternalServerError
	}
	writeJSON(w, status, map[string]any{"success": success, "message": msg})
}

func (h *Handlers) apiRepairPTRs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	report, err := h.Engine.RepairPTRs(ctx)
	if err != nil {
		h.logAudit(r, "", db.SyncEventPTR, "Reverse DNS repair failed: "+err.Error(), false)
		writeAPIErr(w, err)
		return
	}
	msg := fmt.Sprintf("Reverse DNS: checked %d, fixed %d.", report.Checked, len(report.Fixed))
	h.logAudit(r, "", db.SyncEventPTR, msg, len(report.Errors) == 0)
	writeJSON(w, http.StatusOK, report)
}

func (h *Handlers) apiRepairRecords(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	report, err := h.Engine.RepairRecords(ctx)
	if err != nil {
		h.logAudit(r, "", db.SyncEventRepair, "DNS record repair failed: "+err.Error(), false)
		writeAPIErr(w, err)
		return
	}
	msg := fmt.Sprintf("DNS records: checked %d, fixed %d.", report.Checked, len(report.Fixed))
	h.logAudit(r, "", db.SyncEventRepair, msg, len(report.Errors) == 0)
	writeJSON(w, http.StatusOK, report)
}

func (h *Handlers) apiEvents(w http.ResponseWriter, r *http.Request) {
	q := h.DB.Order("created_at desc").Limit(200)
	if mac := r.URL.Query().Get("mac"); mac != "" {
		q = q.Where("mac = ?", mac)
	}
	if actor := r.URL.Query().Get("actor"); actor != "" {
		q = q.Where("actor = ?", actor)
	}
	var events []db.SyncEvent
	if err := q.Find(&events).Error; err != nil {
		writeAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, events)
}
