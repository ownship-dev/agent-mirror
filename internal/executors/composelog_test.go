package executors

import (
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func TestComposeLogDropsLayerProgress(t *testing.T) {
	var got []string
	log := composeLog(func(_ agentv1.LogStream, line string) { got = append(got, line) })
	for _, l := range []string{
		"Image redis:7-alpine Pulling",
		"5c8e656b2871 Pulling fs layer 0B",
		"546a08b4f415 Downloading 2.097MB",
		"881fc932939e Download complete 0B",
		"881fc932939e Extracting 1B",
		"710f3da1112f Pull complete 0B",
		"3f4ca61aafcd Waiting",
		"3f4ca61aafcd Verifying Checksum",
		"3f4ca61aafcd Already exists",
		"Image redis:7-alpine Pulled",
		"Image osc-1-web Building",
		"#5 [web 2/6] RUN npm ci",
		"Error response from daemon: pull access denied",
	} {
		log(agentv1.LogStream_LOG_STREAM_STDOUT, l)
	}
	want := []string{
		"Image redis:7-alpine Pulling",
		"Image redis:7-alpine Pulled",
		"Image osc-1-web Building",
		"#5 [web 2/6] RUN npm ci",
		"Error response from daemon: pull access denied",
	}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("line %d: got %q, want %q", i, got[i], want[i])
		}
	}
}
