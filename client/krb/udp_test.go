package krb

import "testing"

// udp_preference_limit <= 1 means "always TCP" in MIT krb5; the client must
// honour it, or a KDC reachable over TCP only (a published container port, a
// firewall) is never answered.
func TestConfUDPPreferenceLimit(t *testing.T) {
	for _, c := range []struct {
		conf string
		tcp  bool
	}{
		{"[libdefaults]\n udp_preference_limit = 1\n", true},
		{"[libdefaults]\n udp_preference_limit = 0\n", true},
		{"[libdefaults]\n udp_preference_limit = 1465\n", false},
		{"[libdefaults]\n udp_preference_limit = x\n", false},
		{"[realms]\n udp_preference_limit = 1\n", false},
		{"", false},
	} {
		if got := parseConfig([]byte(c.conf)).tcpOnly; got != c.tcp {
			t.Errorf("%q: tcpOnly = %v, want %v", c.conf, got, c.tcp)
		}
	}
}
