package apikeys

import (
	"fmt"
	"testing"

	"gorm.io/gorm"

	"github.com/Ohgwen/on-netreg/internal/config"
	"github.com/Ohgwen/on-netreg/internal/db"
)

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	gdb, err := db.Open(config.DatabaseConfig{Driver: "sqlite", DSN: fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())})
	if err != nil {
		t.Fatal(err)
	}
	return gdb
}

func TestGenerateAndVerify(t *testing.T) {
	gdb := testDB(t)
	raw, rec, err := Generate(gdb, "ci", "admin", db.ScopeAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID == 0 || rec.KeyPrefix != raw[:keyPrefixLen] || rec.KeyHash == "" {
		t.Fatalf("unexpected record: %+v", rec)
	}

	got, ok, err := Verify(gdb, raw)
	if err != nil || !ok || got.ID != rec.ID {
		t.Fatalf("Verify(raw) = %+v, %v, %v", got, ok, err)
	}

	if _, ok, err := Verify(gdb, raw+"x"); err != nil || ok {
		t.Fatalf("Verify(wrong key) = ok=%v, err=%v, want ok=false", ok, err)
	}
	if _, ok, err := Verify(gdb, ""); err != nil || ok {
		t.Fatalf("Verify(\"\") = ok=%v, err=%v, want ok=false", ok, err)
	}
}

func TestVerifyUpdatesLastUsed(t *testing.T) {
	gdb := testDB(t)
	raw, rec, err := Generate(gdb, "ci", "admin", db.ScopeAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if rec.LastUsedAt != nil {
		t.Fatalf("LastUsedAt should start nil, got %v", rec.LastUsedAt)
	}
	got, ok, err := Verify(gdb, raw)
	if err != nil || !ok || got.LastUsedAt == nil {
		t.Fatalf("Verify = %+v, %v, %v; want LastUsedAt set", got, ok, err)
	}
}

func TestRevoke(t *testing.T) {
	gdb := testDB(t)
	raw, rec, err := Generate(gdb, "ci", "admin", db.ScopeAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if err := Revoke(gdb, rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := Verify(gdb, raw); err != nil || ok {
		t.Fatalf("Verify(revoked key) = ok=%v, err=%v, want ok=false", ok, err)
	}
}

func TestGenerateStoresScope(t *testing.T) {
	gdb := testDB(t)
	raw, rec, err := Generate(gdb, "ci", "admin", db.ScopeDeviceWrite)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Scope != db.ScopeDeviceWrite {
		t.Fatalf("Scope = %q, want device_write", rec.Scope)
	}
	got, ok, err := Verify(gdb, raw)
	if err != nil || !ok || got.Scope != db.ScopeDeviceWrite {
		t.Fatalf("Verify scope = %q, ok=%v, err=%v", got.Scope, ok, err)
	}
}

func TestGenerateRejectsInvalidScope(t *testing.T) {
	gdb := testDB(t)
	if _, _, err := Generate(gdb, "ci", "admin", db.APIKeyScope("bogus")); err == nil {
		t.Fatal("expected an error for an invalid scope")
	}
}

func TestList(t *testing.T) {
	gdb := testDB(t)
	if _, _, err := Generate(gdb, "one", "admin", db.ScopeRead); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Generate(gdb, "two", "admin", db.ScopeAdmin); err != nil {
		t.Fatal(err)
	}
	keys, err := List(gdb)
	if err != nil || len(keys) != 2 {
		t.Fatalf("List() = %v, %v, want 2 keys", keys, err)
	}
}
