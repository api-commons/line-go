package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	line "github.com/api-commons/line-go"
)

const leeway = 60 * time.Second

// keySet fetches the issuer's signing keys on first use, and again when a
// token names an unknown kid, at most once a minute.
type keySet struct {
	issuer  string
	mu      sync.Mutex
	keys    map[string]crypto.PublicKey
	fetched time.Time
}

func (ks *keySet) get(kid string) crypto.PublicKey {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if k, ok := ks.keys[kid]; ok {
		return k
	}
	if time.Since(ks.fetched) < time.Minute {
		return nil
	}
	ks.fetched = time.Now()
	if keys, err := fetchKeys(ks.issuer); err == nil {
		ks.keys = keys
	}
	return ks.keys[kid]
}

func fetchKeys(issuer string) (map[string]crypto.PublicKey, error) {
	base := strings.TrimSuffix(issuer, "/")
	var meta struct {
		JWKSURI string `json:"jwks_uri"`
	}
	var err error
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		var raw []byte
		if raw, err = line.ReadSource(base + path); err == nil {
			if err = json.Unmarshal(raw, &meta); err == nil && meta.JWKSURI != "" {
				break
			}
		}
	}
	if meta.JWKSURI == "" {
		return nil, fmt.Errorf("no jwks_uri in the issuer's metadata: %v", err)
	}
	raw, err := line.ReadSource(meta.JWKSURI)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct {
			Kid, Kty, Crv, X, Y, N, E string
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		switch {
		case k.Kty == "EC" && k.Crv == "P-256":
			x, y := b64int(k.X), b64int(k.Y)
			if x != nil && y != nil {
				keys[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
			}
		case k.Kty == "RSA":
			n, e := b64int(k.N), b64int(k.E)
			if n != nil && e != nil {
				keys[k.Kid] = &rsa.PublicKey{N: n, E: int(e.Int64())}
			}
		}
	}
	return keys, nil
}

func b64int(s string) *big.Int {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return new(big.Int).SetBytes(b)
}

type claims struct {
	Iss   string          `json:"iss"`
	Sub   string          `json:"sub"`
	Aud   json.RawMessage `json:"aud"`
	Exp   *float64        `json:"exp"`
	Nbf   *float64        `json:"nbf"`
	Scope string          `json:"scope"`
	Scp   []string        `json:"scp"`
	all   map[string]any
}

func jwtMethod(c *jwtConfig, plans func(string) *line.PlanLimits) func(*http.Request) verdict {
	ks := &keySet{issuer: c.Issuer}
	return func(r *http.Request) verdict {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			return verdict{}
		}
		cl, ok := verify(strings.TrimSpace(token), ks)
		if !ok || cl.Iss != c.Issuer || cl.Exp == nil {
			return verdict{}
		}
		now := time.Now()
		if now.After(time.Unix(int64(*cl.Exp), 0).Add(leeway)) {
			return verdict{}
		}
		if cl.Nbf != nil && now.Add(leeway).Before(time.Unix(int64(*cl.Nbf), 0)) {
			return verdict{}
		}
		if want, checked := c.audiencesFor(r.URL.Path); checked && !audience(cl.Aud, want) {
			return verdict{}
		}
		granted := cl.Scp
		if cl.Scope != "" {
			granted = append(granted, strings.Fields(cl.Scope)...)
		}
		for _, want := range c.Scopes {
			if !slices.Contains(granted, want) {
				return verdict{insufficientScope: true}
			}
		}
		consumer := cl.Sub
		if consumer == "" {
			consumer = "jwt"
		}
		plan := c.planOf(cl, granted)
		return verdict{consumer: consumer, plan: plan, limits: plans(plan)}
	}
}

// audiencesFor is the audiences a token must carry one of on this path: the
// longest matching audiences prefix's, else the line-wide ones. checked is
// false only when none are configured; a prefix whose audiences all drop out
// (no {segment}) lets no token through.
func (c *jwtConfig) audiencesFor(path string) ([]string, bool) {
	best := -1
	for i, a := range c.Audiences {
		if pathUnder(path, a.Prefix) && (best < 0 || len(a.Prefix) > len(c.Audiences[best].Prefix)) {
			best = i
		}
	}
	if best < 0 {
		return c.audience, len(c.audience) > 0
	}
	a := c.Audiences[best]
	seg, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(path, strings.TrimSuffix(a.Prefix, "/")), "/"), "/")
	var out []string
	for _, x := range a.audience {
		if strings.Contains(x, "{segment}") {
			if seg == "" {
				continue
			}
			x = strings.ReplaceAll(x, "{segment}", seg)
		}
		out = append(out, x)
	}
	return out, true
}

func pathUnder(path, prefix string) bool {
	p := strings.TrimSuffix(prefix, "/")
	return path == p || strings.HasPrefix(path, p+"/") || p == ""
}

func (c *jwtConfig) planOf(cl *claims, granted []string) string {
	p := c.Plan
	if p == nil {
		return ""
	}
	v, _ := cl.all[p.Claim].(string)
	if v != "" && (p.Scope == "" || slices.Contains(granted, p.Scope)) && (len(p.Values) == 0 || slices.Contains(p.Values, v)) {
		return v
	}
	return p.Otherwise
}

func verify(token string, ks *keySet) (*claims, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	var header struct{ Alg, Kid string }
	if !decode(parts[0], &header) {
		return nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	key := ks.get(header.Kid)
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if header.Alg != "ES256" || len(sig) != 64 || !ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, false
		}
	case *rsa.PublicKey:
		if header.Alg != "RS256" || rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) != nil {
			return nil, false
		}
	default:
		return nil, false
	}
	var cl claims
	if !decode(parts[1], &cl) || !decode(parts[1], &cl.all) {
		return nil, false
	}
	return &cl, true
}

func decode(part string, v any) bool {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	return err == nil && json.Unmarshal(raw, v) == nil
}

func audience(raw json.RawMessage, want []string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return slices.Contains(want, one)
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil {
		return false
	}
	for _, a := range many {
		if slices.Contains(want, a) {
			return true
		}
	}
	return false
}

// metadataParam is the `, resource_metadata="..."` challenge parameter for this path
// (RFC 9728 5.1), or "" when none is configured. The longest matching audiences
// prefix's resourceMetadata wins; {segment} is filled as for audiences, and a
// {segment} that would be empty falls back to the line-wide value.
func (c *jwtConfig) metadataParam(path string) string {
	u := c.ResourceMetadata
	best := -1
	for i, a := range c.Audiences {
		if pathUnder(path, a.Prefix) && (best < 0 || len(a.Prefix) > len(c.Audiences[best].Prefix)) {
			best = i
		}
	}
	if best >= 0 && c.Audiences[best].ResourceMetadata != "" {
		a := c.Audiences[best]
		x := a.ResourceMetadata
		if strings.Contains(x, "{segment}") {
			seg, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(path, strings.TrimSuffix(a.Prefix, "/")), "/"), "/")
			if seg != "" {
				u = strings.ReplaceAll(x, "{segment}", seg)
			}
		} else {
			u = x
		}
	}
	if u == "" {
		return ""
	}
	return `, resource_metadata="` + u + `"`
}
