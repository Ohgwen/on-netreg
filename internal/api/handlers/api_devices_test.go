package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ohgwen/on-netreg/internal/db"
)

func apiMux(h *Handlers) http.Handler {
	mux := http.NewServeMux()
	h.RegisterAPIRoutes(mux)
	return mux
}

func TestAPIListAndGetDevice(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "ci-key" }
	dev := db.Device{MAC: "aa:bb:cc:dd:ee:01", Hostname: "printer", Registered: true}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/devices", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list: code=%d body=%s", rec.Code, rec.Body)
	}
	var devices []db.Device
	if err := json.Unmarshal(rec.Body.Bytes(), &devices); err != nil || len(devices) != 1 {
		t.Fatalf("list: %v, body=%s", err, rec.Body)
	}

	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/devices/1", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "printer") {
		t.Fatalf("detail: code=%d body=%s", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/devices/999", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing device: code=%d", rec.Code)
	}
}

func TestAPIRegisterDevice(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "ci-key" }

	body := strings.NewReader(`{"mac":"aa:bb:cc:dd:ee:02","hostname":"new-device"}`)
	req := httptest.NewRequest("POST", "/api/v1/register", body)
	rec := httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register: code=%d body=%s", rec.Code, rec.Body)
	}

	var dev db.Device
	if err := gdb.Where("mac = ?", "aa:bb:cc:dd:ee:02").First(&dev).Error; err != nil {
		t.Fatal(err)
	}
	if dev.EffectiveHostname() != "new-device" || dev.RegisteredBy != "ci-key" {
		t.Errorf("unexpected device: %+v", dev)
	}

	var events []db.SyncEvent
	gdb.Where("mac = ?", dev.MAC).Find(&events)
	if len(events) != 1 || events[0].Actor != "ci-key" {
		t.Errorf("unexpected audit events: %+v", events)
	}
}

func TestAPIToggleExcludeAndForget(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "ci-key" }
	dev := db.Device{MAC: "aa:bb:cc:dd:ee:03", Hostname: "tv"}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/devices/1/exclude", strings.NewReader(`{"excluded":true}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("exclude: code=%d body=%s", rec.Code, rec.Body)
	}
	gdb.First(&dev, dev.ID)
	if !dev.Excluded {
		t.Fatal("device not excluded")
	}

	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/devices/1/forget", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("forget: code=%d body=%s", rec.Code, rec.Body)
	}
	if err := gdb.First(&db.Device{}, dev.ID).Error; err == nil {
		t.Fatal("device should have been deleted")
	}
}

func TestAPIUnauthorizedPathIs404JSON(t *testing.T) {
	h, _ := testHandlers(t)
	mux := http.NewServeMux()
	h.RegisterAPIRoutes(mux)
	mux.HandleFunc("/", NotFoundJSON)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/nope", nil))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
}
