package inference

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

const (
	keyA = "osk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	keyB = "osk_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
)

func hashHex(k string) string {
	s := sha256.Sum256([]byte(k))
	return hex.EncodeToString(s[:])
}

var day = time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)

func testKeys(t *testing.T, dir string, c *Counter) *KeySet {
	ks := OpenKeySet(filepath.Join(dir, "inference-keys.pb"), c)
	ks.Apply(&agentv1.InferenceKeys{Version: 2, Keys: []*agentv1.InferenceKey{
		{Id: "ka", HashHex: hashHex(keyA), DailyTokens: 100},
		{Id: "kb", HashHex: hashHex(keyB), Models: []string{"other"}},
	}})
	return ks
}

type fakeEngine struct {
	mu   sync.Mutex
	last map[string]any
}

func (f *fakeEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	f.last = body
	f.mu.Unlock()
	if body["stream"] == true {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			_, _ = io.WriteString(w, `data: {"choices":[{"delta":{"content":"hi"}}]}`+"\n\n")
			fl.Flush()
			if body["slow"] == true {
				time.Sleep(50 * time.Millisecond)
			}
		}
		_, _ = io.WriteString(w, `data: {"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"secret answer"}}],"usage":{"prompt_tokens":11,"completion_tokens":5}}`)
}

func newTestRouter(t *testing.T) (*httptest.Server, *KeySet, *Counter, *fakeEngine) {
	dir := t.TempDir()
	c := OpenCounter(filepath.Join(dir, "inference-usage.json"))
	c.now = func() time.Time { return day }
	ks := testKeys(t, dir, c)
	ks.now = func() time.Time { return day }
	eng := &fakeEngine{}
	up := httptest.NewServer(eng)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	h := NewRouter(ks, c, "w1", func() (Model, bool) {
		return Model{URL: u, Engine: "vllm", Served: "qwen", Adapters: []string{"legal"}}, true
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, ks, c, eng
}

func post(t *testing.T, srv *httptest.Server, path, key, body string) *http.Response {
	req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func errCode(t *testing.T, res *http.Response) string {
	defer res.Body.Close()
	var e struct {
		Error struct{ Code, Message, Type string } `json:"error"`
	}
	if err := json.NewDecoder(res.Body).Decode(&e); err != nil {
		t.Fatal(err)
	}
	return e.Error.Code
}

func TestRouterRefusals(t *testing.T) {
	srv, ks, c, _ := newTestRouter(t)
	chat := `{"model":"qwen","messages":[{"role":"user","content":"x"}]}`
	if res := post(t, srv, "/v1/chat/completions", "", chat); res.StatusCode != 401 || errCode(t, res) != "invalid_api_key" {
		t.Fatal("no bearer must be 401")
	}
	if res := post(t, srv, "/v1/chat/completions", "osk_"+strings.Repeat("C", 40), chat); res.StatusCode != 401 {
		t.Fatal("an unknown key must be 401")
	}
	if res := post(t, srv, "/v1/chat/completions", keyB, chat); res.StatusCode != 403 || errCode(t, res) != "model_not_allowed" {
		t.Fatal("a key without the model must be 403")
	}
	if res := post(t, srv, "/v1/chat/completions", keyA, `{"model":"nope"}`); res.StatusCode != 404 || errCode(t, res) != "model_not_found" {
		t.Fatal("an unknown model must be 404")
	}
	c.Add("ka", "w1", "qwen", 90, 20, 0, time.Millisecond, false)
	if res := post(t, srv, "/v1/chat/completions", keyA, chat); res.StatusCode != 429 || errCode(t, res) != "key_daily_limit" {
		t.Fatal("a key over its daily limit must be 429")
	}
	ks.Apply(&agentv1.InferenceKeys{Version: 3, OrgBlocked: true, DayEndUnix: day.Add(time.Hour).Unix(), Keys: []*agentv1.InferenceKey{{Id: "kb", HashHex: hashHex(keyB)}}})
	if res := post(t, srv, "/v1/chat/completions", keyB, chat); res.StatusCode != 429 || errCode(t, res) != "team_daily_cap" {
		t.Fatal("org_blocked must be 429")
	}
	ks.now = func() time.Time { return day.Add(2 * time.Hour) }
	if res := post(t, srv, "/v1/chat/completions", keyB, chat); res.StatusCode != 200 {
		t.Fatalf("after day_end the block lifts, got %d", res.StatusCode)
	}
}

func TestApplyKeepsTheNewerSetAndRevokes(t *testing.T) {
	srv, ks, _, _ := newTestRouter(t)
	if ks.Apply(&agentv1.InferenceKeys{Version: 1}) {
		t.Fatal("an older set was applied")
	}
	chat := `{"model":"qwen"}`
	if res := post(t, srv, "/v1/chat/completions", keyA, chat); res.StatusCode != 200 {
		t.Fatal("key A should work")
	}
	ks.Apply(&agentv1.InferenceKeys{Version: 5, Keys: []*agentv1.InferenceKey{{Id: "kb", HashHex: hashHex(keyB)}}})
	if res := post(t, srv, "/v1/chat/completions", keyA, chat); res.StatusCode != 401 {
		t.Fatal("a revoked key must fail on the next request")
	}
}

func TestCountsNonStreamedAndStreamed(t *testing.T) {
	srv, _, c, eng := newTestRouter(t)
	res := post(t, srv, "/v1/chat/completions", keyA, `{"model":"qwen"}`)
	_, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if got := c.UsedToday("ka", day); got != 16 {
		t.Fatalf("non-streamed used = %d, want 16", got)
	}
	res = post(t, srv, "/v1/chat/completions", keyA, `{"model":"qwen","stream":true}`)
	_, _ = io.ReadAll(res.Body)
	res.Body.Close()
	eng.mu.Lock()
	opts, _ := eng.last["stream_options"].(map[string]any)
	eng.mu.Unlock()
	if opts["include_usage"] != true {
		t.Fatal("include_usage not injected")
	}
	if got := c.UsedToday("ka", day); got != 26 {
		t.Fatalf("streamed used = %d, want 26", got)
	}
	flushed := c.Flush(day)
	if len(flushed) != 1 || flushed[0].GetRequests() != 2 || flushed[0].GetTokensIn() != 18 || flushed[0].GetTokensOut() != 8 {
		t.Fatalf("flush = %v", flushed)
	}
	if len(c.Flush(day)) != 0 {
		t.Fatal("a flush must empty the minute")
	}
}

func TestAdapterIsForwardedAsVllmLoraName(t *testing.T) {
	srv, _, _, eng := newTestRouter(t)
	res := post(t, srv, "/v1/chat/completions", keyA, `{"model":"qwen:legal"}`)
	res.Body.Close()
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if eng.last["model"] != "legal" {
		t.Fatalf("model forwarded as %v", eng.last["model"])
	}
}

func TestDisconnectMidStreamStillCounts(t *testing.T) {
	srv, _, c, _ := newTestRouter(t)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"qwen","stream":true,"slow":true}`))
	req.Header.Set("Authorization", "Bearer "+keyA)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(res.Body)
	_, _ = br.ReadString('\n')
	cancel()
	res.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for c.UsedToday("ka", day) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if c.UsedToday("ka", day) == 0 {
		t.Fatal("the chunks already sent were not counted")
	}
}

func TestModelsListsWhatTheKeyMayUse(t *testing.T) {
	srv, _, _, _ := newTestRouter(t)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+keyA)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(b), `"qwen"`) || !strings.Contains(string(b), `"qwen:legal"`) {
		t.Fatalf("models = %s", b)
	}
	req.Header.Set("Authorization", "Bearer "+keyB)
	res, _ = http.DefaultClient.Do(req)
	b, _ = io.ReadAll(res.Body)
	if strings.Contains(string(b), "qwen") {
		t.Fatalf("key B sees %s", b)
	}
}

func TestNoBodyReachesTheLogs(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)
	srv, _, _, _ := newTestRouter(t)
	res := post(t, srv, "/v1/chat/completions", keyA, `{"model":"qwen","messages":[{"role":"user","content":"my private question"}]}`)
	_, _ = io.ReadAll(res.Body)
	res.Body.Close()
	post(t, srv, "/v1/chat/completions", keyA, `{"model":"qwen","messages":"broken`).Body.Close()
	if strings.Contains(buf.String(), "private question") || strings.Contains(buf.String(), "secret answer") || strings.Contains(buf.String(), "broken") {
		t.Fatalf("a body reached the log: %s", buf.String())
	}
}

func TestCountersSurviveARestartAndResetAtMidnight(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "inference-usage.json")
	c := OpenCounter(p)
	c.now = func() time.Time { return day }
	c.Add("ka", "w1", "qwen", 40, 2, 1, time.Millisecond, false)
	c.Flush(day)
	again := OpenCounter(p)
	if got := again.UsedToday("ka", day); got != 1042 {
		t.Fatalf("after restart used = %d, want 1042", got)
	}
	if got := again.UsedToday("ka", day.Add(10*time.Hour)); got != 0 {
		t.Fatalf("after UTC midnight used = %d, want 0", got)
	}
}

func TestKeySetSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	c := OpenCounter(filepath.Join(dir, "u.json"))
	testKeys(t, dir, c)
	again := OpenKeySet(filepath.Join(dir, "inference-keys.pb"), c)
	again.now = func() time.Time { return day }
	if _, err := again.Check("Bearer "+keyA, "qwen", day); err != nil {
		t.Fatalf("the persisted set lost key A: %v", err)
	}
}
