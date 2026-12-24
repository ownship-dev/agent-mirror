package access

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

var now = time.Unix(1_800_000_000, 0)

type fixture struct {
	priv ed25519.PrivateKey
	spec *agentv1.AccessPolicy
	seen *http.Request
	g    *Guard
	log  []Decision
}

func newFixture(t *testing.T, rules ...*agentv1.AccessRule) *fixture {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	f := &fixture{priv: priv}
	f.spec = &agentv1.AccessPolicy{Protected: true, OrgId: "org1", LoginUrl: "https://access.example/auth",
		Keys: []*agentv1.AccessKey{{Kid: "k1", PublicKey: pub}}, Rules: rules}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.seen = r; w.WriteHeader(204) })
	f.g = New(f.spec, "ep1", next, Options{Now: func() time.Time { return now }, Report: func(d Decision) { f.log = append(f.log, d) }})
	return f
}

func (f *fixture) token(c Claims) string {
	if c.Aud == "" {
		c.Aud = "endpoint:ep1"
	}
	if c.Org == "" {
		c.Org = "org1"
	}
	if c.Iat == 0 {
		c.Iat = now.Unix() - 10
	}
	if c.Exp == 0 {
		c.Exp = now.Unix() + 3600
	}
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(c)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.priv, []byte(in)))
}

func (f *fixture) do(method, target, cookie string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://app.example"+target, nil)
	r.RemoteAddr = "203.0.113.9:5000"
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	f.seen = nil
	w := httptest.NewRecorder()
	f.g.ServeHTTP(w, r)
	return w
}

func org(prefix string) *agentv1.AccessRule {
	return &agentv1.AccessRule{PathPrefix: prefix, Org: true}
}

var member = Claims{Sub: "user:u1", Roles: []string{"member"}}

func TestTokenRefusedOnOtherEndpoint(t *testing.T) {
	f := newFixture(t, org("/"))
	c := member
	c.Aud = "endpoint:ep2"
	if w := f.do("GET", "/", f.token(c), nil); w.Code != 401 || f.seen != nil {
		t.Fatalf("a token for another endpoint got %d", w.Code)
	}
	c.Aud, c.Org = "", "org2"
	if w := f.do("GET", "/", f.token(c), nil); w.Code != 401 {
		t.Fatalf("a token for another org got %d", w.Code)
	}
}

func TestExpiredToken(t *testing.T) {
	f := newFixture(t, org("/"))
	c := member
	c.Exp = now.Unix() - 1
	if w := f.do("GET", "/", f.token(c), nil); w.Code != 401 {
		t.Fatalf("expired token got %d", w.Code)
	}
}

func TestNotBeforeRevokes(t *testing.T) {
	f := newFixture(t, org("/"))
	tok := f.token(member)
	if w := f.do("GET", "/", tok, nil); w.Code != 204 {
		t.Fatalf("valid token got %d", w.Code)
	}
	f.spec.NotBefore = map[string]int64{"user:u1": now.Unix()}
	f.g.Update(f.spec)
	if w := f.do("GET", "/", tok, nil); w.Code != 401 {
		t.Fatalf("revoked token got %d", w.Code)
	}
	c := member
	c.Sid, c.Sub = "s9", "user:u2"
	f.spec.NotBefore = map[string]int64{"sid:s9": now.Unix()}
	if w := f.do("GET", "/", f.token(c), nil); w.Code != 401 {
		t.Fatalf("revoked session got %d", w.Code)
	}
}

func TestLongestPrefixWins(t *testing.T) {
	f := newFixture(t, org("/"), &agentv1.AccessRule{PathPrefix: "/admin", Roles: []string{"admin"}})
	tok := f.token(member)
	if w := f.do("GET", "/docs", tok, nil); w.Code != 204 {
		t.Fatalf("member on / got %d", w.Code)
	}
	if w := f.do("GET", "/admin/x", tok, nil); w.Code != 403 {
		t.Fatalf("member on /admin/x got %d", w.Code)
	}
	admin := Claims{Sub: "user:u2", Roles: []string{"admin"}}
	if w := f.do("GET", "/admin/x", f.token(admin), nil); w.Code != 204 {
		t.Fatalf("admin on /admin/x got %d", w.Code)
	}
}

func TestPrefixSegmentBoundary(t *testing.T) {
	f := newFixture(t, org("/"), &agentv1.AccessRule{PathPrefix: "/admin", Roles: []string{"admin"}})
	if w := f.do("GET", "/administrator", f.token(member), nil); w.Code != 204 {
		t.Fatalf("/admin must not cover /administrator, got %d", w.Code)
	}
	if w := f.do("GET", "/public/../admin", f.token(member), nil); w.Code != 400 {
		t.Fatalf("dot segments got %d", w.Code)
	}
}

func TestAmbiguousPathsRefused(t *testing.T) {
	f := newFixture(t, org("/"), &agentv1.AccessRule{PathPrefix: "/admin", Roles: []string{"admin"}})
	for _, p := range []string{"//admin/users", "/%2Fadmin/users", "/x/%2e%2e/admin", "/admin%5Cusers", "/a//b"} {
		if w := f.do("GET", p, f.token(member), nil); w.Code != 400 {
			t.Fatalf("%s got %d, want 400", p, w.Code)
		}
	}
	if w := f.do("GET", "/admin/x", f.token(member), nil); w.Code != 403 {
		t.Fatalf("member on /admin/x got %d", w.Code)
	}
}

func TestNoCoveringRuleDenies(t *testing.T) {
	f := newFixture(t, org("/app"))
	if w := f.do("GET", "/other", f.token(member), nil); w.Code != 403 {
		t.Fatalf("uncovered path got %d", w.Code)
	}
	g := Claims{Sub: "guest:g1"}
	f2 := newFixture(t, org("/"))
	if w := f2.do("GET", "/", f2.token(g), nil); w.Code != 403 {
		t.Fatalf("a guest is not a member, got %d", w.Code)
	}
	f3 := newFixture(t, &agentv1.AccessRule{PathPrefix: "/", Guests: []string{"g1"}})
	if w := f3.do("GET", "/", f3.token(g), nil); w.Code != 204 {
		t.Fatalf("granted guest got %d", w.Code)
	}
}

func TestMfaStepUp(t *testing.T) {
	f := newFixture(t, &agentv1.AccessRule{PathPrefix: "/", Org: true, RequireMfa: true})
	w := f.do("GET", "/", f.token(member), map[string]string{"Accept": "text/html"})
	if w.Code != 302 || !strings.Contains(w.Header().Get("Location"), "mfa=1") {
		t.Fatalf("step-up got %d %q", w.Code, w.Header().Get("Location"))
	}
	c := member
	c.MFA = true
	if w := f.do("GET", "/", f.token(c), nil); w.Code != 204 {
		t.Fatalf("with mfa got %d", w.Code)
	}
}

func TestIpCidr(t *testing.T) {
	f := newFixture(t, &agentv1.AccessRule{PathPrefix: "/", Org: true, IpCidrs: []string{"198.51.100.0/24"}})
	if w := f.do("GET", "/", f.token(member), nil); w.Code != 403 {
		t.Fatalf("outside the range got %d", w.Code)
	}
	f.spec.Rules[0].IpCidrs = []string{"203.0.113.0/24"}
	if w := f.do("GET", "/", f.token(member), nil); w.Code != 204 {
		t.Fatalf("inside the range got %d", w.Code)
	}
}

func TestForwardedForOnlyFromTrusted(t *testing.T) {
	f := newFixture(t, org("/"))
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.9:1"
	r.Header.Set("X-Forwarded-For", "10.0.0.1")
	if got := f.g.clientIP(r); got != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("an outside peer set the address: %v", got)
	}
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 198.51.100.7")
	if got := f.g.clientIP(r); got != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("our proxy's entry is the rightmost: %v", got)
	}
}

func TestServiceToken(t *testing.T) {
	f := newFixture(t)
	sum := sha256.Sum256([]byte("tok1.secret"))
	f.spec.TokenHashes = []string{hex.EncodeToString(sum[:])}
	if w := f.do("GET", "/api", "", map[string]string{TokenHeader: "tok1.secret"}); w.Code != 204 || f.seen.Header.Get("Ownship-User-Id") != "token:tok1" {
		t.Fatalf("service token got %d", w.Code)
	}
	if f.seen.Header.Get(TokenHeader) != "" {
		t.Fatal("the token reached the app")
	}
	if w := f.do("GET", "/api", "", map[string]string{TokenHeader: "tok1.wrong"}); w.Code != 401 {
		t.Fatalf("wrong token got %d", w.Code)
	}
}

func callback(f *fixture, tok, state, rd string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://app.example/.ownship/callback?t="+url.QueryEscape(tok)+"&rd="+url.QueryEscape(rd), nil)
	if state != "" {
		r.AddCookie(&http.Cookie{Name: stateCookieName(sha256Hex(state)), Value: state})
	}
	w := httptest.NewRecorder()
	f.g.ServeHTTP(w, r)
	return w
}

func TestCallbackRequiresState(t *testing.T) {
	f := newFixture(t, org("/"))
	c := member
	c.St = sha256Hex("state1")
	if w := callback(f, f.token(c), "", "/x"); w.Code != 400 {
		t.Fatalf("no state cookie got %d", w.Code)
	}
	if w := callback(f, f.token(c), "other", "/x"); w.Code != 400 {
		t.Fatalf("wrong state got %d", w.Code)
	}
	w := callback(f, f.token(c), "state1", "/x?y=1")
	if w.Code != 302 || w.Header().Get("Location") != "/x?y=1" {
		t.Fatalf("good callback got %d %q", w.Code, w.Header().Get("Location"))
	}
	if ck := w.Result().Cookies(); len(ck) != 2 || ck[1].Name != SessionCookie || !ck[1].Secure || !ck[1].HttpOnly {
		t.Fatalf("session cookie not set as expected: %+v", ck)
	}
}

func TestCallbackRejectsForeignRedirect(t *testing.T) {
	f := newFixture(t, org("/"))
	c := member
	c.St = sha256Hex("s")
	for _, rd := range []string{"https://evil.example/", "//evil.example/", "javascript:alert(1)", "/.ownship/logout"} {
		if w := callback(f, f.token(c), "s", rd); w.Header().Get("Location") != "/" {
			t.Fatalf("%q redirected to %q", rd, w.Header().Get("Location"))
		}
	}
	if w := callback(f, f.token(c), "s", "https://app.example/ok"); w.Header().Get("Location") != "/ok" {
		t.Fatalf("same host got %q", w.Header().Get("Location"))
	}
}

func TestBrowserIsSentToLogin(t *testing.T) {
	f := newFixture(t, org("/"))
	w := f.do("GET", "/page?a=1", "", map[string]string{"Sec-Fetch-Mode": "navigate"})
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != 302 || loc.Host != "access.example" || loc.Query().Get("e") != "ep1" || loc.Query().Get("rd") != "https://app.example/page?a=1" {
		t.Fatalf("login redirect got %d %q", w.Code, loc)
	}
	var state string
	for _, ck := range w.Result().Cookies() {
		if strings.HasPrefix(ck.Name, StateCookie) {
			state = ck.Value
		}
	}
	if state == "" || loc.Query().Get("s") != sha256Hex(state) {
		t.Fatal("the state is not bound to the redirect")
	}
}

func TestParallelLoginsKeepTheirOwnState(t *testing.T) {
	f := newFixture(t, org("/"))
	var jar []*http.Cookie
	var hashes []string
	for i := 0; i < 2; i++ {
		w := f.do("GET", "/tab", "", map[string]string{"Sec-Fetch-Mode": "navigate"})
		loc, _ := url.Parse(w.Header().Get("Location"))
		hashes = append(hashes, loc.Query().Get("s"))
		jar = append(jar, w.Result().Cookies()...)
	}
	if len(jar) != 2 || jar[0].Name == jar[1].Name {
		t.Fatalf("the second login overwrote the first: %+v", jar)
	}
	// The first tab finishes after the second started.
	c := member
	c.St = hashes[0]
	r := httptest.NewRequest("GET", "https://app.example/.ownship/callback?t="+url.QueryEscape(f.token(c))+"&rd=%2Ftab", nil)
	for _, ck := range jar {
		r.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
	}
	w := httptest.NewRecorder()
	f.g.ServeHTTP(w, r)
	if w.Code != 302 || w.Header().Get("Location") != "/tab" {
		t.Fatalf("first tab's callback got %d", w.Code)
	}
}

func TestWebSocketWithoutCookieGets401(t *testing.T) {
	f := newFixture(t, org("/"))
	w := f.do("GET", "/ws", "", map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Accept": "text/html"})
	if w.Code != 401 {
		t.Fatalf("websocket without a session got %d", w.Code)
	}
}

func TestWebSocketWithCookiePasses(t *testing.T) {
	f := newFixture(t, org("/"))
	w := f.do("GET", "/ws", f.token(member), map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"})
	if w.Code != 204 || f.seen.Header.Get("Upgrade") != "websocket" {
		t.Fatalf("websocket with a session got %d", w.Code)
	}
}

func TestStripsOwnshipHeaders(t *testing.T) {
	f := newFixture(t, org("/"))
	r := httptest.NewRequest("GET", "https://app.example/", nil)
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: f.token(Claims{Sub: "user:u1", Email: "a@example.com"})})
	r.AddCookie(&http.Cookie{Name: "app", Value: "keep"})
	r.Header.Set("Ownship-User", "forged")
	r.Header.Set("ownship-anything", "x")
	f.g.ServeHTTP(httptest.NewRecorder(), r)
	h := f.seen.Header
	if h.Get("Ownship-User") != "a@example.com" || h.Get("Ownship-User-Id") != "user:u1" || h.Get("Ownship-Anything") != "" || h.Get("Ownship-Access-Jwt") == "" {
		t.Fatalf("identity headers wrong: %v", h)
	}
	if c := h.Get("Cookie"); strings.Contains(c, SessionCookie) || !strings.Contains(c, "app=keep") {
		t.Fatalf("cookies forwarded: %q", c)
	}
}

func TestOwnshipPathsNeverForwarded(t *testing.T) {
	f := newFixture(t, org("/"))
	f.spec.Protected = false
	for _, p := range []string{"/.ownship/anything", "/.ownship/callback"} {
		if f.do("GET", p, f.token(member), nil); f.seen != nil {
			t.Fatalf("%s reached the app", p)
		}
	}
}

func TestUnprotectedPassesThrough(t *testing.T) {
	f := newFixture(t)
	f.spec.Protected = false
	if w := f.do("GET", "/", "", nil); w.Code != 204 || len(f.log) != 0 {
		t.Fatalf("unprotected got %d", w.Code)
	}
}

func TestDecisionsAreReported(t *testing.T) {
	f := newFixture(t, org("/"))
	f.do("GET", "/a", "", nil)
	f.do("GET", "/b", f.token(member), nil)
	if len(f.log) != 2 || f.log[0].Allowed || !f.log[1].Allowed || f.log[1].Subject != "user:u1" || f.log[0].EndpointID != "ep1" || f.log[0].IP != "203.0.113.9" {
		t.Fatalf("reported %+v", f.log)
	}
}
