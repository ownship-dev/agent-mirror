package endpoint

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func TestTheStoreSurvivesARestartAndStaysPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoints.json")
	s := OpenStore(path)
	spec := &agentv1.EndpointSpec{Id: "e1", Cloudflare: &agentv1.CloudflareTarget{Hostname: "a.example.com", ApiToken: "secret"}}
	if err := s.Put("wl1", spec, &agentv1.HealthcheckConfig{Path: "/up"}); err != nil {
		t.Fatal(err)
	}
	got, health, ok := OpenStore(path).Get("wl1")
	if !ok || got.GetCloudflare().GetHostname() != "a.example.com" || health.GetPath() != "/up" {
		t.Fatalf("got %v %v %v", got, health, ok)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
	if err := s.Delete("wl1"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := OpenStore(path).Get("wl1"); ok {
		t.Fatal("deleted spec came back")
	}
}

func TestAHostTargetMustBeThisMachine(t *testing.T) {
	own := func() []net.IP { return []net.IP{net.ParseIP("192.168.1.10")} }
	for target, want := range map[string]string{
		"127.0.0.1:8006":    "http://127.0.0.1:8006",
		"localhost:8006":    "http://127.0.0.1:8006",
		"192.168.1.10:8006": "http://192.168.1.10:8006",
		"[::1]:80":          "http://[::1]:80",
	} {
		if got, err := HostURL(target, own); err != nil || got != want {
			t.Errorf("%s: %s %v", target, got, err)
		}
	}
	for _, bad := range []string{"192.168.1.11:8006", "example.com:80", "127.0.0.1:0", "127.0.0.1", "169.254.169.254:80"} {
		if _, err := HostURL(bad, own); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}
