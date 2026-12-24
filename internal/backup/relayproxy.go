package backup

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

const relayHeader = "X-Ownship-Relay"

// restic talks plain http to the control plane through this loopback proxy, which forwards
// over https and adds the relay token; the request restic signed reaches the buddy unchanged.
type relayProxies struct{ mu sync.Mutex }

func (o *Opener) relayTarget(ctx context.Context, s3 *agentv1.S3Target, sub string, r *Repo) error {
	cp, err := url.Parse(o.ControlPlaneURL)
	if err != nil || cp.Host == "" {
		return fmt.Errorf("invalid control plane address")
	}
	addr, stop, err := startRelayProxy(cp, s3.GetRelayToken())
	if err != nil {
		return err
	}
	r.closers = append(r.closers, stop)
	r.URL = fmt.Sprintf("s3:http://%s/%s/%s", cp.Host, s3.GetBucket(), sub)
	r.Options = append(r.Options, "-o", "s3.bucket-lookup=path")
	r.Env = append(r.Env, "HTTP_PROXY=http://"+addr, "http_proxy=http://"+addr, "NO_PROXY=", "no_proxy=")
	return nil
}

func startRelayProxy(cp *url.URL, token string) (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: relayHandler(cp, token, http.DefaultTransport), ReadHeaderTimeout: 30 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() { _ = srv.Close() }, nil
}

func relayHandler(cp *url.URL, token string, base http.RoundTripper) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		host, _, _ := net.SplitHostPort(req.RemoteAddr)
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		// Only the control plane, so the proxy can't be pointed anywhere else.
		if req.URL.Host != cp.Host || req.Method == http.MethodConnect {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		out := req.Clone(req.Context())
		out.RequestURI = ""
		out.URL = &url.URL{Scheme: cp.Scheme, Host: cp.Host, Path: req.URL.Path, RawPath: req.URL.RawPath, RawQuery: req.URL.RawQuery}
		out.Host = cp.Host
		for _, h := range []string{"Proxy-Connection", "Proxy-Authorization"} {
			out.Header.Del(h)
		}
		out.Header.Set(relayHeader, token)
		res, err := base.RoundTrip(out)
		if err != nil {
			http.Error(w, "relay: "+strings.SplitN(err.Error(), "\n", 2)[0], http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		for k, v := range res.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	})
}
