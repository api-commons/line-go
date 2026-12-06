// Package line is the Go implementation of Line, a composable edge: a proxy
// with one setting, reverse or forward, and nothing else until a module is
// declared. See https://github.com/api-commons/line-spec.
package line

import (
	"bytes"
	"errors"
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
	Boundary string               `yaml:"boundary"`
	Modules  map[string]yaml.Node `yaml:"modules"`
}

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
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, c.Validate()
}

// Validate applies the rules of line.schema.json that the decoder cannot.
func (c *Config) Validate() error {
	var errs []string
	if c.Line != SpecVersion {
		errs = append(errs, fmt.Sprintf("line: %q is not a supported version (this build speaks %s)", c.Line, SpecVersion))
	}
	switch c.Mode {
	case "reverse":
		if c.Upstream == "" {
			errs = append(errs, "upstream: required in reverse mode")
		} else if u, err := url.Parse(c.Upstream); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Sprintf("upstream: %q is not an http(s) URL", c.Upstream))
		}
	case "forward":
		if c.Upstream != "" {
			errs = append(errs, "upstream: not allowed in forward mode")
		}
	default:
		errs = append(errs, fmt.Sprintf("mode: %q must be reverse or forward", c.Mode))
	}
	if !listenPattern.MatchString(c.Listen) {
		errs = append(errs, fmt.Sprintf("listen: %q must be host:port", c.Listen))
	}
	if c.Mode == "forward" {
		if _, ok := c.Modules["routes"]; ok {
			errs = append(errs, "modules.routes: reverse mode only")
		}
	}
	if c.Boundary != "" {
		errs = append(errs, "boundary: boundaries are not implemented in this build")
	}
	var missing []string
	for name := range c.Modules {
		if _, ok := modules[name]; !ok {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		errs = append(errs, "modules: not provided by this build: "+strings.Join(missing, ", "))
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
