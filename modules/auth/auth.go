// Package auth decides who may cross the line: API keys and JWTs. Importing it
// registers the module.
package auth

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"

	line "github.com/api-commons/line-go"
	"gopkg.in/yaml.v3"
)

type apiKeyConfig struct {
	In   string `yaml:"in"`
	Name string `yaml:"name"`
	Keys string `yaml:"keys"`
}

type jwtConfig struct {
	Issuer   string   `yaml:"issuer"`
	Audience string   `yaml:"audience"`
	Scopes   []string `yaml:"scopes"`
}

type config struct {
	APIKey *apiKeyConfig `yaml:"apiKey"`
	JWT    *jwtConfig    `yaml:"jwt"`
}

type keyEntry struct {
	Consumer string `yaml:"consumer"`
	Key      string `yaml:"key"`
	SHA256   string `yaml:"sha256"`
}

// verdict is one method's answer: the consumer it accepts, or why not.
type verdict struct {
	consumer          string
	insufficientScope bool
}

func init() {
	line.Register("auth", func(s *line.Setup, node yaml.Node) (line.Middleware, error) {
		var c config
		if err := line.DecodeStrict(node, &c); err != nil {
			return nil, err
		}
		if c.APIKey == nil && c.JWT == nil {
			return nil, fmt.Errorf("at least one of apiKey or jwt is required")
		}
		var methods []func(*http.Request) verdict
		challenge := ""
		if c.APIKey != nil {
			m, err := apiKeyMethod(c.APIKey)
			if err != nil {
				return nil, fmt.Errorf("apiKey: %w", err)
			}
			methods = append(methods, m)
			challenge = fmt.Sprintf(`ApiKey in="%s", name="%s"`, c.APIKey.In, c.APIKey.Name)
		}
		if c.JWT != nil {
			if c.JWT.Issuer == "" {
				return nil, fmt.Errorf("jwt.issuer: required")
			}
			methods = append(methods, jwtMethod(c.JWT))
			challenge = `Bearer realm="line"`
		}
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				scopeShort := false
				for _, m := range methods {
					v := m(r)
					if v.consumer != "" {
						next.ServeHTTP(w, line.WithConsumer(r, v.consumer))
						return
					}
					scopeShort = scopeShort || v.insufficientScope
				}
				if scopeShort {
					w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+strings.Join(c.JWT.Scopes, " ")+`"`)
					line.Problem(w, http.StatusForbidden, "Forbidden", "the token lacks a required scope")
					return
				}
				w.Header().Set("WWW-Authenticate", challenge)
				line.Problem(w, http.StatusUnauthorized, "Unauthorized", "a valid credential is required")
			})
		}, nil
	})
}

func apiKeyMethod(c *apiKeyConfig) (func(*http.Request) verdict, error) {
	if (c.In != "header" && c.In != "query") || c.Name == "" || c.Keys == "" {
		return nil, fmt.Errorf("needs in (header or query), name and keys")
	}
	raw, err := line.ReadSource(c.Keys)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	var doc struct {
		Keys []keyEntry `yaml:"keys"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	for i, k := range doc.Keys {
		if k.Consumer == "" || (k.Key == "") == (k.SHA256 == "") {
			return nil, fmt.Errorf("keys[%d]: needs a consumer and exactly one of key or sha256", i)
		}
	}
	return func(r *http.Request) verdict {
		presented := r.Header.Get(c.Name)
		if c.In == "query" {
			presented = r.URL.Query().Get(c.Name)
		}
		if presented == "" {
			return verdict{}
		}
		digest := line.SHA256Hex(presented)
		for _, k := range doc.Keys {
			if (k.Key != "" && subtle.ConstantTimeCompare([]byte(k.Key), []byte(presented)) == 1) ||
				(k.SHA256 != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(k.SHA256)), []byte(digest)) == 1) {
				return verdict{consumer: k.Consumer}
			}
		}
		return verdict{}
	}, nil
}
