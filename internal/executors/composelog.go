package executors

import (
	"regexp"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// One line per layer per progress tick buries the deploy log; the image lines say the same.
var layerProgress = regexp.MustCompile(`^[0-9a-f]{12} (Pulling fs layer|Waiting|Downloading|Download complete|Verifying Checksum|Extracting|Pull complete|Already exists)\b`)

func composeLog(log func(agentv1.LogStream, string)) func(agentv1.LogStream, string) {
	return func(stream agentv1.LogStream, line string) {
		if layerProgress.MatchString(line) {
			return
		}
		log(stream, line)
	}
}
