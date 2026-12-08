package line

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// HubRef is the top-level hub declaration (HUB.md): where the hub is, the
// line's token for it, and optionally a pinned signing key.
type HubRef struct {
	URL   string `yaml:"url"`
	Token string `yaml:"token"`
	Key   string `yaml:"key"`
}

func (h *HubRef) base() string { return strings.TrimSuffix(h.URL, "/") }

func (h *HubRef) validate(add func(path, msg string)) {
	if u, err := url.Parse(h.URL); h.URL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		add("hub.url", fmt.Sprintf("%q is not an http(s) URL", h.URL))
	}
	if !strings.HasPrefix(h.Token, "env:") && !strings.HasPrefix(h.Token, "file:") || len(h.Token) <= 5 {
		add("hub.token", "env:NAME or file:PATH; a hub token is never written into a configuration")
	}
	if h.Key != "" && !strings.HasPrefix(h.Key, "file:") {
		add("hub.key", "a file: URL")
	}
}

// expandHub fills in what the hub turns on, only where the configuration left
// it absent: telemetry and meter reporting to the hub, and the hub's consumer
// list for an apiKey declared without keys. It never declares auth.
func (c *Config) expandHub() error {
	h := c.Hub
	if h == nil {
		return nil
	}
	if c.Modules == nil {
		c.Modules = map[string]yaml.Node{}
	}
	tel := map[string]any{}
	if n, ok := c.Modules["telemetry"]; ok {
		if err := n.Decode(&tel); err != nil {
			return err
		}
	}
	if _, has := tel["otlp"]; !has {
		tel["otlp"] = h.base()
		if err := setModule(c.Modules, "telemetry", tel); err != nil {
			return err
		}
	}
	if _, ok := c.Modules["meter"]; !ok {
		if err := setModule(c.Modules, "meter", map[string]any{}); err != nil {
			return err
		}
	}
	if n, ok := c.Modules["auth"]; ok {
		var auth map[string]any
		if err := n.Decode(&auth); err != nil {
			return err
		}
		if ak, ok := auth["apiKey"].(map[string]any); ok {
			if _, has := ak["keys"]; !has {
				ak["keys"] = h.base() + "/line/v1/consumers"
				if _, has := ak["key"]; !has {
					if h.Key != "" {
						ak["key"] = h.Key
					} else {
						ak["key"] = h.base() + "/line/v1/key.jwk"
					}
				}
				if err := setModule(c.Modules, "auth", auth); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func setModule(mods map[string]yaml.Node, name string, v any) error {
	var n yaml.Node
	if err := n.Encode(v); err != nil {
		return err
	}
	mods[name] = n
	return nil
}

// The hub this process reports to, and its token: every request the line makes
// under the hub's URL carries it, and no other request does.
var hubAuth struct {
	sync.RWMutex
	base, token string
}

// startHub reads the token. An empty or unreadable token is a refusal to start.
func (h *HubRef) start() error {
	var tok string
	switch {
	case strings.HasPrefix(h.Token, "env:"):
		tok = os.Getenv(strings.TrimPrefix(h.Token, "env:"))
	case strings.HasPrefix(h.Token, "file:"):
		p := strings.TrimPrefix(h.Token, "file:")
		if u, err := url.Parse(h.Token); err == nil && u.Path != "" {
			p = u.Path
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return Issues{{Path: "hub.token", Message: err.Error()}}
		}
		tok = string(raw)
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return Issues{{Path: "hub.token", Message: h.Token + " is empty"}}
	}
	hubAuth.Lock()
	hubAuth.base, hubAuth.token = h.base(), tok
	hubAuth.Unlock()
	return nil
}

// AuthorizeHub adds the hub token to a request bound for the hub, and to
// nothing else: the token never leaves for another host or path.
func AuthorizeHub(req *http.Request) {
	hubAuth.RLock()
	base, tok := hubAuth.base, hubAuth.token
	hubAuth.RUnlock()
	if tok == "" {
		return
	}
	u := req.URL.String()
	if u == base || strings.HasPrefix(u, base+"/") {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
}
