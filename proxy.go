package line

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// Handler returns the core proxy for a validated configuration.
func Handler(c *Config, opts *Options) http.Handler {
	if opts == nil {
		opts = &Options{}
	}
	dialer := &net.Dialer{Timeout: opts.ConnectTimeout, KeepAlive: 30 * time.Second}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = dialer.DialContext
	transport.ResponseHeaderTimeout = opts.ResponseHeaderTimeout
	rp := &httputil.ReverseProxy{
		Transport: transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var ne net.Error
			if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) || strings.Contains(err.Error(), "timeout awaiting response headers") {
				Problem(w, http.StatusGatewayTimeout, "Gateway Timeout", err.Error())
				return
			}
			Problem(w, http.StatusBadGateway, "Bad Gateway", err.Error())
		},
	}
	if c.Mode == "reverse" {
		upstream, _ := url.Parse(c.Upstream)
		rp.Rewrite = func(pr *httputil.ProxyRequest) {
			base, path := upstream, pr.In.URL.EscapedPath()
			if opts.Target != nil {
				base, path = opts.Target(pr.In)
			}
			joined := strings.TrimSuffix(base.EscapedPath(), "/") + path
			if !strings.HasPrefix(joined, "/") {
				joined = "/" + joined
			}
			pr.Out.URL.Scheme, pr.Out.URL.Host = base.Scheme, base.Host
			pr.Out.URL.Path, _ = url.PathUnescape(joined)
			pr.Out.URL.RawPath = joined
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = base.Host
			addForwarded(pr)
		}
		return rp
	}
	rp.Rewrite = func(pr *httputil.ProxyRequest) {
		pr.Out.URL = pr.In.URL
		pr.Out.Host = pr.In.URL.Host
		addForwarded(pr)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect:
			tunnel(w, r, dialer)
		case r.URL.IsAbs():
			rp.ServeHTTP(w, r)
		default:
			Problem(w, http.StatusBadRequest, "Bad Request", "forward mode needs an absolute-form request or CONNECT")
		}
	})
}

// addForwarded appends an RFC 7239 Forwarded element: the only header the baseline adds.
func addForwarded(pr *httputil.ProxyRequest) {
	host := ClientIP(pr.In)
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	proto := "http"
	if pr.In.TLS != nil {
		proto = "https"
	}
	el := `for="` + host + `";proto=` + proto + `;host="` + pr.In.Host + `"`
	if prior := pr.In.Header.Get("Forwarded"); prior != "" {
		el = prior + ", " + el
	}
	pr.Out.Header.Set("Forwarded", el)
}

func tunnel(w http.ResponseWriter, r *http.Request, dialer *net.Dialer) {
	upstream, err := dialer.DialContext(r.Context(), "tcp", r.Host)
	if err != nil {
		Problem(w, http.StatusBadGateway, "Bad Gateway", err.Error())
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		Problem(w, http.StatusInternalServerError, "Internal Server Error", "connection cannot be hijacked")
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if n := buf.Reader.Buffered(); n > 0 {
		pending, _ := buf.Reader.Peek(n)
		upstream.Write(pending)
	}
	go func() { io.Copy(upstream, client); upstream.Close() }()
	io.Copy(client, upstream)
	client.Close()
}

// Problem writes an RFC 9457 Problem Details response.
func Problem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": title, "status": status, "detail": detail}); err != nil {
		log.Printf("line: writing problem: %v", err)
	}
}
