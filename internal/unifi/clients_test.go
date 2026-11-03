package unifi

import "testing"

func TestToNetworkClientIP(t *testing.T) {
	cases := []struct {
		name   string
		c      apiClient
		online bool
		want   string
	}{
		{"reported ip wins", apiClient{IP: "10.0.0.5", LastIP: "10.0.0.9"}, true, "10.0.0.5"},
		{"fixed ip wins", apiClient{IP: "10.0.0.5", UseFixedIP: true, FixedIP: "10.0.0.7"}, true, "10.0.0.7"},
		{"online without ip falls back to last_ip", apiClient{LastIP: "10.203.70.20"}, true, "10.203.70.20"},
		{"offline never uses last_ip", apiClient{LastIP: "10.203.70.20"}, false, ""},
		{"unused fixed_ip is ignored", apiClient{FixedIP: "10.50.139.33"}, true, ""},
	}
	for _, c := range cases {
		if got := toNetworkClient(c.c, c.online).IP; got != c.want {
			t.Errorf("%s: IP = %q, want %q", c.name, got, c.want)
		}
	}
}
