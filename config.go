// Package line is the Go implementation of Line, a composable edge: a proxy
// with one setting, reverse or forward, and nothing else until a module is
// declared. See https://github.com/api-commons/line-spec.
package line

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// SpecVersion is the version of the Line specification this implementation speaks.
const SpecVersion = "0.1"

// Config is a line's configuration (line.schema.json).
type Config struct {
	Line     string               `yaml:"line"`
	Name     string               `yaml:"name"`
	Mode     string               `yaml:"mode"`
	Listen   string               `yaml:"listen"`
	Upstream string               `yaml:"upstream"`
	Health   string               `yaml:"health"`
	// TrustedProxies is how many proxies stand in front of the line (a CDN and a load
	// balancer: 2). Each appends the address it was called from to X-Forwarded-For, so the
	// client is the entry that many from the right; anything further left was sent by the
	// client and is not believed. 0 (the default): the connection's own address.
	TrustedProxies int `yaml:"trustedProxies"`
	Boundary *BoundaryRef         `yaml:"boundary"`
	Hub      *HubRef              `yaml:"hub"`
	Modules  map[string]yaml.Node `yaml:"modules"`
}

var unknownField = regexp.MustCompile(`field (\S+) not found in type line\.Config`)

var listenPattern = regexp.MustCompile(`^([^:]*):([0-9]{1,5})$`)

// Load reads a YAML (or JSON) configuration and refuses anything it cannot
// honor exactly: unknown keys, invalid values, and modules this build does not
// provide. A line never ignores a setting.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		if m := unknownField.FindStringSubmatch(err.Error()); m != nil {
			return nil, Issues{{Path: m[1], Message: m[1] + " is not a Line setting"}}
		}
		return nil, Issues{{Path: "", Message: err.Error()}}
	}
	if c.Hub != nil {
		var errs Issues
		c.Hub.validate(func(p, m string) { errs = append(errs, Issue{Path: p, Message: m}) })
		if len(errs) > 0 {
			return &c, errs
		}
		if err := c.expandHub(); err != nil {
			return &c, Issues{{Path: "hub", Message: err.Error()}}
		}
	}
	if err := c.Validate(); err != nil {
		return &c, err
	}
	return &c, nil
}

// Validate applies the rules of line.schema.json that the decoder cannot.
func (c *Config) Validate() error {
	var errs Issues
	add := func(path, msg string) { errs = append(errs, Issue{Path: path, Message: msg}) }
	if c.Line != SpecVersion {
		add("line", fmt.Sprintf("%q is not a supported version (this build speaks %s)", c.Line, SpecVersion))
	}
	switch c.Mode {
	case "reverse":
		if c.Upstream == "" {
			add("upstream", "required in reverse mode")
		} else if u, err := url.Parse(c.Upstream); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("upstream", fmt.Sprintf("%q is not an http(s) URL", c.Upstream))
		}
	case "forward":
		if c.Upstream != "" {
			add("upstream", "not allowed in forward mode")
		}
	default:
		add("mode", fmt.Sprintf("%q must be reverse or forward", c.Mode))
	}
	if !listenPattern.MatchString(c.Listen) {
		add("listen", fmt.Sprintf("%q must be host:port", c.Listen))
	}
	if c.Mode == "forward" {
		if _, ok := c.Modules["routes"]; ok {
			add("modules.routes", "reverse mode only")
		}
	}
	if c.Health != "" && !strings.HasPrefix(c.Health, "/") {
		add("health", "a path starting with /")
	}
	if c.TrustedProxies < 0 || c.TrustedProxies > 10 {
		add("trustedProxies", "0 to 10")
	}
	if c.Boundary != nil && c.Boundary.URL == "" {
		add("boundary.url", "required")
	}
	var missing []string
	for name := range c.Modules {
		if _, ok := modules[name]; !ok {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		add("modules", "not provided by this build: "+strings.Join(missing, ", "))
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}
