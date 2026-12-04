package krb

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// maxConf bounds a krb5.conf: a configuration file is a few kilobytes.
const maxConf = 1 << 20

// config is the part of krb5.conf this package reads: default_realm from
// [libdefaults] and the kdc lines of [realms]. Includes, DNS lookups and the
// other settings are not followed.
type krbConf struct {
	defaultRealm string
	kdcs         map[string][]string
	tcpOnly      bool // udp_preference_limit <= 1
}

// loadConfig reads the krb5.conf at path (empty: KRB5_CONFIG, then
// /etc/krb5.conf).
func loadConfig(path string) (*krbConf, error) {
	if path == "" {
		path = os.Getenv("KRB5_CONFIG")
	}
	if path == "" {
		path = "/etc/krb5.conf"
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("krb: krb5.conf: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConf+1))
	if err != nil {
		return nil, fmt.Errorf("krb: krb5.conf %s: %w", path, err)
	}
	if len(b) > maxConf {
		return nil, fmt.Errorf("krb: krb5.conf %s is larger than %d bytes", path, maxConf)
	}
	return parseConfig(b), nil
}

// parseConfig reads the MIT krb5.conf syntax: [sections], "name = value" and
// "name = {" ... "}" sub-sections, with # and ; comments. Unknown content is
// skipped; it never fails.
func parseConfig(b []byte) *krbConf {
	cfg := &krbConf{kdcs: map[string][]string{}}
	var section string
	var stack []string // names of the open { } groups inside the section
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxConf)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			if end := strings.IndexByte(line, ']'); end > 0 {
				section = strings.TrimSpace(line[1:end])
				stack = stack[:0]
			}
			continue
		}
		if strings.HasPrefix(line, "}") {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		name, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name, val = strings.TrimSpace(name), strings.TrimSpace(val)
		if strings.HasPrefix(val, "{") {
			stack = append(stack, name)
			continue
		}
		val = strings.Trim(val, `"`)
		switch {
		case section == "libdefaults" && len(stack) == 0 && name == "default_realm":
			cfg.defaultRealm = val
		case section == "libdefaults" && len(stack) == 0 && name == "udp_preference_limit":
			// MIT: a request longer than the limit goes over TCP, so 1 is
			// "always TCP", and so is 0.
			if n, err := strconv.Atoi(val); err == nil && n <= 1 {
				cfg.tcpOnly = true
			}
		case section == "realms" && len(stack) == 1 && name == "kdc" && val != "":
			cfg.kdcs[stack[0]] = append(cfg.kdcs[stack[0]], val)
		}
	}
	return cfg
}
