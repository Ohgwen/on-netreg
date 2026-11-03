package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ohgwen/on-netreg/internal/api/auth"
	"github.com/Ohgwen/on-netreg/internal/apikeys"
	"github.com/Ohgwen/on-netreg/internal/db"
)

func apiMux(h *Handlers) http.Handler {
	mux := http.NewServeMux()
	h.RegisterAPIRoutes(mux)
	mux.HandleFunc("/", NotFoundJSON)
	return auth.APIKeyMiddleware(h.DB, h.Logger)(mux)
}

// apiKey creates a key with the given scope and returns its raw bearer
// value.
func apiKey(t *testing.T, h *Handlers, scope db.APIKeyScope) string {
	t.Helper()
	raw, _, err := apikeys.Generate(h.DB, "test", "ci", scope)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func authed(req *http.Request, raw string) *http.Request {
	req.Header.Set("Authorization", "Bearer "+raw)
	return req
}

func TestAPIListAndGetDevice(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "ci-key" }
	key := apiKey(t, h, db.ScopeAdmin)
	dev := db.Device{MAC: "aa:bb:cc:dd:ee:01", Hostname: "printer", Registered: true}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("GET", "/api/v1/devices", nil), key))
	if rec.Code != http.StatusOK {
		t.Fatalf("list: code=%d body=%s", rec.Code, rec.Body)
	}
	var devices []db.Device
	if err := json.Unmarshal(rec.Body.Bytes(), &devices); err != nil || len(devices) != 1 {
		t.Fatalf("list: %v, body=%s", err, rec.Body)
	}

	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("GET", "/api/v1/devices/1", nil), key))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "printer") {
		t.Fatalf("detail: code=%d body=%s", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("GET", "/api/v1/devices/999", nil), key))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing device: code=%d", rec.Code)
	}
}

func TestAPIRegisterDevice(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "ci-key" }
	key := apiKey(t, h, db.ScopeDeviceWrite)

	body := strings.NewReader(`{"mac":"aa:bb:cc:dd:ee:02","hostname":"new-device"}`)
	req := authed(httptest.NewRequest("POST", "/api/v1/register", body), key)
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
	key := apiKey(t, h, db.ScopeDeviceWrite)
	dev := db.Device{MAC: "aa:bb:cc:dd:ee:03", Hostname: "tv"}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("POST", "/api/v1/devices/1/exclude", strings.NewReader(`{"excluded":true}`)), key))
	if rec.Code != http.StatusOK {
		t.Fatalf("exclude: code=%d body=%s", rec.Code, rec.Body)
	}
	gdb.First(&dev, dev.ID)
	if !dev.Excluded {
		t.Fatal("device not excluded")
	}

	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("POST", "/api/v1/devices/1/forget", nil), key))
	if rec.Code != http.StatusOK {
		t.Fatalf("forget: code=%d body=%s", rec.Code, rec.Body)
	}
	if err := gdb.First(&db.Device{}, dev.ID).Error; err == nil {
		t.Fatal("device should have been deleted")
	}
}

func TestAPIToggleManagedRequiresStatic(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "ci-key" }
	key := apiKey(t, h, db.ScopeDeviceWrite)
	dev := db.Device{MAC: "aa:bb:cc:dd:ee:05", Hostname: "vpn-host", AddressMode: db.AddressDHCP}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("POST", "/api/v1/devices/1/managed", strings.NewReader(`{"managed":true}`)), key))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("managed on DHCP device: code=%d body=%s", rec.Code, rec.Body)
	}

	dev.AddressMode = db.AddressStatic
	dev.AssignedIP = "10.0.0.5"
	gdb.Save(&dev)

	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("POST", "/api/v1/devices/1/managed", strings.NewReader(`{"managed":true}`)), key))
	if rec.Code != http.StatusOK {
		t.Fatalf("managed on static device: code=%d body=%s", rec.Code, rec.Body)
	}
	gdb.First(&dev, dev.ID)
	if !dev.Managed {
		t.Fatal("device not marked managed")
	}
}

func TestAPIScopeEnforcement(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "ci-key" }
	dev := db.Device{MAC: "aa:bb:cc:dd:ee:06", Hostname: "printer"}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}

	readKey := apiKey(t, h, db.ScopeRead)
	rec := httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("POST", "/api/v1/devices/1/exclude", strings.NewReader(`{}`)), readKey))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read key on device-write endpoint: code=%d body=%s", rec.Code, rec.Body)
	}
	// Read access itself still works.
	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("GET", "/api/v1/devices", nil), readKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("read key on read endpoint: code=%d body=%s", rec.Code, rec.Body)
	}

	deviceWriteKey := apiKey(t, h, db.ScopeDeviceWrite)
	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("POST", "/api/v1/devices/1/exclude", strings.NewReader(`{}`)), deviceWriteKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("device_write key on device-write endpoint: code=%d body=%s", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/devices", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no key: code=%d body=%s", rec.Code, rec.Body)
	}
}

func TestAPIUnauthorizedPathIs404JSON(t *testing.T) {
	h, _ := testHandlers(t)
	key := apiKey(t, h, db.ScopeAdmin)

	rec := httptest.NewRecorder()
	apiMux(h).ServeHTTP(rec, authed(httptest.NewRequest("GET", "/api/v1/nope", nil), key))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
}
