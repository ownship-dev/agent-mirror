package inference

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestFrontServesAndDrops(t *testing.T) {
	dir := t.TempDir()
	r, _, s := newTestRunner(t, 20000)
	if err := r.Run(context.Background(), vllmRun()); err != nil {
		t.Fatal(err)
	}
	u, _ := s.Service(vllmRun().WorkloadId)
	c := OpenCounter(filepath.Join(dir, "u.json"))
	f := OpenFronts(filepath.Join(dir, "fronts.json"), "", r, OpenKeySet(filepath.Join(dir, "k.pb"), c), c)
	front, err := f.Ensure(vllmRun().WorkloadId, "ep1", u)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Get(front + "/health")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("health = %v %v", res, err)
	}
	res.Body.Close()
	again := OpenFronts(filepath.Join(dir, "fronts.json"), "", r, f.Keys, c)
	f.Drop(vllmRun().WorkloadId)
	if again2, _ := again.Ensure(vllmRun().WorkloadId, "ep1", u); again2 == "" {
		t.Fatal("restored front lost")
	}
	if rep := f.Report(time.Now()); rep == nil || len(rep.GetModels()) != 1 {
		t.Fatalf("report = %v", rep)
	}
}
