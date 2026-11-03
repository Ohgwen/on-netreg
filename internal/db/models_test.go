package db

import "testing"

func TestAPIKeyScopeValid(t *testing.T) {
	for scope, want := range map[APIKeyScope]bool{
		ScopeRead:            true,
		ScopeDeviceWrite:     true,
		ScopeAdmin:           true,
		APIKeyScope("bogus"): false,
		APIKeyScope(""):      false,
	} {
		if got := scope.Valid(); got != want {
			t.Errorf("APIKeyScope(%q).Valid() = %v, want %v", scope, got, want)
		}
	}
}

func TestAPIKeyScopePermits(t *testing.T) {
	cases := []struct {
		have, need APIKeyScope
		want       bool
	}{
		{ScopeRead, ScopeRead, true},
		{ScopeRead, ScopeDeviceWrite, false},
		{ScopeRead, ScopeAdmin, false},
		{ScopeDeviceWrite, ScopeRead, true},
		{ScopeDeviceWrite, ScopeDeviceWrite, true},
		{ScopeDeviceWrite, ScopeAdmin, false},
		{ScopeAdmin, ScopeRead, true},
		{ScopeAdmin, ScopeDeviceWrite, true},
		{ScopeAdmin, ScopeAdmin, true},
		{APIKeyScope("bogus"), ScopeRead, false},
		{ScopeRead, APIKeyScope("bogus"), false},
	}
	for _, c := range cases {
		if got := c.have.Permits(c.need); got != c.want {
			t.Errorf("%q.Permits(%q) = %v, want %v", c.have, c.need, got, c.want)
		}
	}
}
