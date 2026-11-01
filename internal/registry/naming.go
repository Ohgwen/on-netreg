// Package registry contains the pure hostname-derivation and
// reconciliation logic that decides what DNS state should exist for a
// given set of UniFi clients. It has no network or database dependencies
// so it can be exercised directly in unit tests.
package registry

import (
	"regexp"
	"strings"

	"github.com/Ohgwen/on-netreg/internal/macaddr"
	"github.com/Ohgwen/on-netreg/internal/unifi"
)

var labelInvalidChars = regexp.MustCompile(`[^a-z0-9-]+`)

// SanitizeLabel converts s into a valid DNS label: lowercase, alphanumeric
// and hyphen only, no leading/trailing/duplicate hyphens, max 63 chars.
func SanitizeLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = labelInvalidChars.ReplaceAllString(s, "-")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	s = strings.Trim(s, "-")
	if len(s) > 63 {
		s = strings.Trim(s[:63], "-")
	}
	return s
}

// genericNames are client-reported names that carry no useful identity
// and should be treated the same as a blank name.
var genericNames = map[string]bool{
	"unknown":        true,
	"android":        true,
	"android-device": true,
	"iphone":         true,
	"ipad":           true,
	"device":         true,
	"esp32":          true,
	"esp8266":        true,
	"espressif":      true,
	"localhost":      true,
}

func isGenericName(name string) bool {
	return genericNames[strings.ToLower(strings.TrimSpace(name))]
}

// Resolve derives the DNS hostname for a client: an explicit override wins;
// otherwise, if the client's already-published hostname (current) is still
// one of the names UniFi currently reports for it, that name is kept rather
// than switching to a higher-priority candidate -- UniFi's "name" and
// "hostname" fields are sometimes reported inconsistently between polls
// for the same client (one blank, the other not, swapping which), and
// without this check that would flip the DNS record between the two names
// every sync cycle forever. Failing both of those, the sanitized
// UniFi-reported name/hostname (if present and not generic) is used, then a
// generated vendor+MAC-suffix fallback.
func Resolve(client unifi.NetworkClient, override *string, current, fallbackPattern string) string {
	if override != nil {
		if s := SanitizeLabel(*override); s != "" {
			return s
		}
	}
	var candidates []string
	for _, raw := range []string{client.Name, client.Hostname} {
		if raw == "" || isGenericName(raw) {
			continue
		}
		if s := SanitizeLabel(raw); s != "" {
			candidates = append(candidates, s)
		}
	}
	if current != "" {
		for _, c := range candidates {
			if c == current {
				return current
			}
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return fallbackName(client.MAC, fallbackPattern)
}

func fallbackName(mac, pattern string) string {
	if pattern == "" {
		pattern = "{vendor}-{macsuffix}"
	}
	vendor := VendorFor(mac)
	suffix := macaddr.Suffix(mac, 4)
	name := strings.NewReplacer("{vendor}", vendor, "{macsuffix}", suffix).Replace(pattern)
	if s := SanitizeLabel(name); s != "" {
		return s
	}
	return "device-" + suffix
}

// TakenKey builds the key used in a Disambiguate "taken" map: hostnames
// only need to be unique within the same DNS zone, so the same label can
// legitimately be reused across zones.
func TakenKey(zone, hostname string) string {
	return zone + "\x00" + hostname
}

// Disambiguate returns name unchanged if it's unclaimed within zone or
// already owned by mac in taken; otherwise it appends a MAC-derived suffix
// to make it unique. taken is keyed by TakenKey(zone, hostname).
func Disambiguate(name, mac, zone string, taken map[string]string) string {
	if owner, ok := taken[TakenKey(zone, name)]; !ok || owner == mac {
		return name
	}
	suffixed := name + "-" + macaddr.Suffix(mac, 4)
	if owner, ok := taken[TakenKey(zone, suffixed)]; !ok || owner == mac {
		return suffixed
	}
	return name + "-" + macaddr.Suffix(mac, 12)
}
