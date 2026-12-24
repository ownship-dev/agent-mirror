package inference

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxRequestBytes  = 32 << 20
	maxResponseBytes = 256 << 20
)

var forwarded = map[string]bool{
	"/v1/chat/completions": true, "/v1/completions": true, "/v1/embeddings": true, "/v1/images/generations": true,
}

type router struct {
	keys     *KeySet
	count    *Counter
	workload string
	model    func() (Model, bool)
	client   *http.Client
}

// NewRouter serves one model's OpenAI-compatible API: it checks the key, forwards to the engine and
// counts tokens. It never logs or stores a request or response body.
func NewRouter(keys *KeySet, count *Counter, workloadID string, model func() (Model, bool)) http.Handler {
	return &router{keys: keys, count: count, workload: workloadID, model: model, client: &http.Client{}}
}

func writeErr(w http.ResponseWriter, status int, code, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": msg, "type": typ, "code": code}})
}

func writeKeyErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrModel):
		writeErr(w, http.StatusForbidden, "model_not_allowed", "permission_error", err.Error())
	case errors.Is(err, ErrLimit):
		writeErr(w, http.StatusTooManyRequests, "key_daily_limit", "insufficient_quota", err.Error())
	case errors.Is(err, ErrTeamCap):
		writeErr(w, http.StatusTooManyRequests, "team_daily_cap", "insufficient_quota", err.Error())
	default:
		writeErr(w, http.StatusUnauthorized, "invalid_api_key", "authentication_error", ErrNoKey.Error())
	}
}

func (h *router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/health":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
		return
	case r.URL.Path == "/v1/models" && r.Method == http.MethodGet:
		h.models(w, r)
		return
	case forwarded[r.URL.Path] && r.Method == http.MethodPost:
	default:
		writeErr(w, http.StatusNotFound, "not_found", "invalid_request_error", "no such route")
		return
	}
	now := h.keys.now()
	if _, err := h.keys.Check(r.Header.Get("Authorization"), "", now); err != nil && errors.Is(err, ErrNoKey) {
		writeKeyErr(w, err)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "request_too_large", "invalid_request_error", "the request body is too large")
		return
	}
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", "invalid_request_error", "the request body is not a JSON object")
		return
	}
	m, ok := h.model()
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "model_unavailable", "server_error", "the model is not running on this machine")
		return
	}
	requested, _ := body["model"].(string)
	base, adapter, _ := strings.Cut(requested, ":")
	if base != m.Served || (adapter != "" && !slices.Contains(m.Adapters, adapter)) {
		writeErr(w, http.StatusNotFound, "model_not_found", "invalid_request_error", "no such model on this endpoint")
		return
	}
	key, err := h.keys.Check(r.Header.Get("Authorization"), requested, now)
	if err != nil {
		writeKeyErr(w, err)
		return
	}
	start := time.Now()
	if r.URL.Path == "/v1/images/generations" {
		h.image(w, r.Context(), m, key.GetId(), requested, adapter, body, start)
		return
	}
	if m.Engine == "comfyui" {
		writeErr(w, http.StatusBadRequest, "unsupported", "invalid_request_error", "this model only makes images")
		return
	}
	rewrite(m, body, adapter)
	stream, _ := body["stream"].(bool)
	if stream && r.URL.Path != "/v1/embeddings" {
		so, _ := body["stream_options"].(map[string]any)
		if so == nil {
			so = map[string]any{}
		}
		so["include_usage"] = true
		body["stream_options"] = so
	}
	out, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, m.URL.JoinPath(r.URL.Path).String(), bytes.NewReader(out))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "upstream_error", "server_error", "the model server cannot be reached")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := h.client.Do(req)
	if err != nil {
		h.count.Add(key.GetId(), h.workload, requested, 0, 0, 0, time.Since(start), true)
		writeErr(w, http.StatusBadGateway, "upstream_error", "server_error", "the model server did not answer")
		return
	}
	defer res.Body.Close()
	failed := res.StatusCode >= 500
	if stream && strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		in, outTok := h.relayStream(w, res, int64(len(raw)))
		h.count.Add(key.GetId(), h.workload, requested, in, outTok, 0, time.Since(start), failed)
		return
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		failed = true
	}
	var usage struct {
		Usage struct {
			Prompt     uint64 `json:"prompt_tokens"`
			Completion uint64 `json:"completion_tokens"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(data, &usage)
	h.count.Add(key.GetId(), h.workload, requested, usage.Usage.Prompt, usage.Usage.Completion, 0, time.Since(start), failed)
	if ct := res.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(data)
}

// rewrite names the model the way the engine knows it and picks the adapter.
func rewrite(m Model, body map[string]any, adapter string) {
	switch m.Engine {
	case "vllm":
		body["model"] = m.Served
		if adapter != "" {
			body["model"] = adapter
		}
	case "llamacpp":
		body["model"] = m.Served
		if len(m.Adapters) > 0 {
			loras := make([]map[string]any, 0, len(m.Adapters))
			for i, a := range m.Adapters {
				scale := 0.0
				if a == adapter {
					scale = 1
				}
				loras = append(loras, map[string]any{"id": i, "scale": scale})
			}
			body["lora"] = loras
		}
	case "ollama":
		body["model"] = m.EngineModel
	}
}

// relayStream copies the event stream as it comes and reads usage from the final chunk; a stream
// cut short counts the chunks already sent and estimates the prompt from its size.
func (h *router) relayStream(w http.ResponseWriter, res *http.Response, reqBytes int64) (in, out uint64) {
	w.Header().Set("Content-Type", res.Header.Get("Content-Type"))
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(res.StatusCode)
	fl, _ := w.(http.Flusher)
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	var chunks uint64
	got := false
	for sc.Scan() {
		line := sc.Bytes()
		if payload, ok := bytes.CutPrefix(line, []byte("data: ")); ok && !bytes.Equal(payload, []byte("[DONE]")) {
			var c struct {
				Choices []json.RawMessage `json:"choices"`
				Usage   *struct {
					Prompt     uint64 `json:"prompt_tokens"`
					Completion uint64 `json:"completion_tokens"`
				} `json:"usage"`
			}
			if json.Unmarshal(payload, &c) == nil {
				if c.Usage != nil {
					in, out, got = c.Usage.Prompt, c.Usage.Completion, true
				} else if len(c.Choices) > 0 {
					chunks++
				}
			}
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			break
		}
		if fl != nil && len(line) == 0 {
			fl.Flush()
		}
	}
	if fl != nil {
		fl.Flush()
	}
	if !got {
		return uint64(reqBytes / 4), chunks
	}
	return in, out
}

func (h *router) models(w http.ResponseWriter, r *http.Request) {
	key, err := h.keys.Check(r.Header.Get("Authorization"), "", h.keys.now())
	if err != nil && errors.Is(err, ErrNoKey) {
		writeKeyErr(w, err)
		return
	}
	data := []map[string]any{}
	if m, ok := h.model(); ok && key != nil {
		names := []string{m.Served}
		for _, a := range m.Adapters {
			names = append(names, m.Served+":"+a)
		}
		for _, n := range names {
			if allows(key, n) {
				data = append(data, map[string]any{"id": n, "object": "model", "created": 0, "owned_by": "ownship"})
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
}

// image runs the fixed ComfyUI workflow and answers as /v1/images/generations does.
func (h *router) image(w http.ResponseWriter, ctx context.Context, m Model, keyID, requested, adapter string, body map[string]any, start time.Time) {
	if m.Engine != "comfyui" {
		writeErr(w, http.StatusBadRequest, "unsupported", "invalid_request_error", "this model does not make images")
		return
	}
	prompt, _ := body["prompt"].(string)
	if strings.TrimSpace(prompt) == "" {
		writeErr(w, http.StatusBadRequest, "invalid_prompt", "invalid_request_error", "prompt is required")
		return
	}
	n := 1
	if f, ok := body["n"].(float64); ok {
		n = int(f)
	}
	if n < 1 || n > 4 {
		writeErr(w, http.StatusBadRequest, "invalid_n", "invalid_request_error", "n must be between 1 and 4")
		return
	}
	width, height, ok := parseSize(body["size"])
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_size", "invalid_request_error", "size must be WIDTHxHEIGHT, multiples of 8 up to 2048")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	imgs, err := h.comfy(ctx, m, comfyWorkflow(m.Checkpoint, adapter, prompt, width, height, n))
	if err != nil {
		h.count.Add(keyID, h.workload, requested, 0, 0, 0, time.Since(start), true)
		writeErr(w, http.StatusBadGateway, "upstream_error", "server_error", "the image could not be made")
		return
	}
	data := make([]map[string]any, 0, len(imgs))
	for _, b := range imgs {
		data = append(data, map[string]any{"b64_json": base64.StdEncoding.EncodeToString(b)})
	}
	h.count.Add(keyID, h.workload, requested, 0, 0, uint64(len(imgs)), time.Since(start), false)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"created": time.Now().Unix(), "data": data})
}

func parseSize(v any) (int, int, bool) {
	s, _ := v.(string)
	if s == "" {
		return 1024, 1024, true
	}
	ws, hs, ok := strings.Cut(s, "x")
	if !ok {
		return 0, 0, false
	}
	wd, e1 := strconv.Atoi(ws)
	ht, e2 := strconv.Atoi(hs)
	if e1 != nil || e2 != nil || wd < 64 || ht < 64 || wd > 2048 || ht > 2048 || wd%8 != 0 || ht%8 != 0 {
		return 0, 0, false
	}
	return wd, ht, true
}

func comfyWorkflow(checkpoint, adapter, prompt string, width, height, n int) map[string]any {
	steps, cfg, sampler, scheduler := 25, 7.0, "dpmpp_2m", "karras"
	if strings.Contains(strings.ToLower(checkpoint), "flux") {
		steps, cfg, sampler, scheduler = 4, 1.0, "euler", "simple"
	}
	model, clip := []any{"4", 0}, []any{"4", 1}
	wf := map[string]any{
		"4": map[string]any{"class_type": "CheckpointLoaderSimple", "inputs": map[string]any{"ckpt_name": checkpoint}},
		"5": map[string]any{"class_type": "EmptyLatentImage", "inputs": map[string]any{"width": width, "height": height, "batch_size": n}},
		"8": map[string]any{"class_type": "VAEDecode", "inputs": map[string]any{"samples": []any{"3", 0}, "vae": []any{"4", 2}}},
		"9": map[string]any{"class_type": "SaveImage", "inputs": map[string]any{"filename_prefix": "ownship", "images": []any{"8", 0}}},
	}
	if adapter != "" {
		wf["10"] = map[string]any{"class_type": "LoraLoader", "inputs": map[string]any{
			"model": model, "clip": clip, "lora_name": adapter + ".safetensors", "strength_model": 1.0, "strength_clip": 1.0,
		}}
		model, clip = []any{"10", 0}, []any{"10", 1}
	}
	wf["6"] = map[string]any{"class_type": "CLIPTextEncode", "inputs": map[string]any{"text": prompt, "clip": clip}}
	wf["7"] = map[string]any{"class_type": "CLIPTextEncode", "inputs": map[string]any{"text": "", "clip": clip}}
	wf["3"] = map[string]any{"class_type": "KSampler", "inputs": map[string]any{
		"seed": rand.Int64N(1 << 50), "steps": steps, "cfg": cfg, "sampler_name": sampler, "scheduler": scheduler, "denoise": 1.0,
		"model": model, "positive": []any{"6", 0}, "negative": []any{"7", 0}, "latent_image": []any{"5", 0},
	}}
	return wf
}

func (h *router) comfy(ctx context.Context, m Model, wf map[string]any) ([][]byte, error) {
	b, _ := json.Marshal(map[string]any{"prompt": wf, "client_id": "ownship"})
	var queued struct {
		ID string `json:"prompt_id"`
	}
	if err := h.call(ctx, http.MethodPost, m.URL.JoinPath("/prompt").String(), b, &queued); err != nil || queued.ID == "" {
		return nil, errors.New("queue refused")
	}
	type image struct{ Filename, Subfolder, Type string }
	for {
		var hist map[string]struct {
			Outputs map[string]struct {
				Images []image `json:"images"`
			} `json:"outputs"`
			Status struct {
				StatusStr string `json:"status_str"`
			} `json:"status"`
		}
		if err := h.call(ctx, http.MethodGet, m.URL.JoinPath("/history", queued.ID).String(), nil, &hist); err != nil {
			return nil, err
		}
		if e, ok := hist[queued.ID]; ok {
			if e.Status.StatusStr == "error" {
				return nil, errors.New("the workflow failed")
			}
			if imgs := e.Outputs["9"].Images; len(imgs) > 0 {
				var out [][]byte
				for _, im := range imgs {
					q := url.Values{"filename": {im.Filename}, "subfolder": {im.Subfolder}, "type": {im.Type}}
					v := m.URL.JoinPath("/view")
					v.RawQuery = q.Encode()
					data, err := h.get(ctx, v.String())
					if err != nil {
						return nil, err
					}
					out = append(out, data)
				}
				return out, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (h *router) call(ctx context.Context, method, u string, body []byte, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxResponseBytes)).Decode(out)
}

func (h *router) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	res, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
}
