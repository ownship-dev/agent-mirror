package inference

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Downloads run inside the workload, so LocalDocker and ProxmoxLXC fetch the same way.
var fetchHosts = map[string]bool{
	"huggingface.co": true, "hf.co": true, "civitai.com": true,
	"github.com": true, "objects.githubusercontent.com": true,
}

// The token goes only to Hugging Face; curl drops it on a redirect to another host.
var tokenHosts = map[string]bool{"huggingface.co": true, "hf.co": true}

var (
	urlChars  = regexp.MustCompile(`^[A-Za-z0-9._~:/?=&%+-]+$`)
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	fileRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)
	nameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ollamaTag = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?$`)
)

func safeURL(raw string) (*url.URL, error) {
	if !urlChars.MatchString(raw) {
		return nil, errors.New("the file URL has characters it may not")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return nil, errors.New("files are fetched over https only")
	}
	if !fetchHosts[strings.ToLower(u.Hostname())] {
		return nil, fmt.Errorf("files are not fetched from %s", u.Hostname())
	}
	return u, nil
}

func validRepo(repo string) bool { return repoRe.MatchString(repo) && !strings.Contains(repo, "..") }

func validFile(file string) bool { return fileRe.MatchString(file) && !strings.Contains(file, "..") }

func validName(name string) bool { return nameRe.MatchString(name) && !strings.Contains(name, "..") }

// sourceURL is where a file comes from: an https URL or a file in a Hugging Face repo.
func sourceURL(src *agentv1.ModelSource) (*url.URL, error) {
	switch src.GetKind() {
	case "url":
		return safeURL(src.GetUrl())
	case "hf":
		if !validRepo(src.GetRepo()) || !validFile(src.GetFile()) {
			return nil, errors.New("not a Hugging Face repo and file")
		}
		return safeURL("https://huggingface.co/" + src.GetRepo() + "/resolve/main/" + src.GetFile())
	}
	return nil, fmt.Errorf("a %q source cannot be fetched as a file", src.GetKind())
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// fetchScript downloads src to dest inside the workload, checks its sha256 when given and
// leaves nothing behind on a mismatch; a file already there with that hash is kept.
func fetchScript(src *agentv1.ModelSource, dest string) (string, error) {
	u, err := sourceURL(src)
	if err != nil {
		return "", err
	}
	sum := src.GetSha256()
	if sum != "" && !sha256Re.MatchString(sum) {
		return "", errors.New("the sha256 is not 64 hex characters")
	}
	if !strings.HasPrefix(dest, "/") || strings.Contains(dest, "..") || strings.ContainsAny(dest, "'\"$`\\ ") {
		return "", errors.New("bad destination")
	}
	d, part, link := shq(dest), shq(dest+".part"), shq(u.String())
	token := tokenHosts[strings.ToLower(u.Hostname())]
	var b strings.Builder
	fmt.Fprintf(&b, "set -e\nmkdir -p %s\n", shq(path.Dir(dest)))
	if sum != "" {
		fmt.Fprintf(&b, "if [ -f %s ] && [ \"$(sha256sum %s | cut -d' ' -f1)\" = %s ]; then exit 0; fi\n", d, d, shq(sum))
	} else {
		fmt.Fprintf(&b, "if [ -f %s ]; then exit 0; fi\n", d)
	}
	fmt.Fprintf(&b, "rm -f %s\nset --\n", part)
	if token {
		b.WriteString("if command -v curl >/dev/null 2>&1; then [ -z \"${HF_TOKEN:-}\" ] || set -- -H \"Authorization: Bearer $HF_TOKEN\"\n")
		b.WriteString("else [ -z \"${HF_TOKEN:-}\" ] || set -- --header=\"Authorization: Bearer $HF_TOKEN\"; fi\n")
	}
	fmt.Fprintf(&b, "if command -v curl >/dev/null 2>&1; then curl -fsSL --proto =https --proto-redir =https --retry 3 \"$@\" -o %s %s\n", part, link)
	fmt.Fprintf(&b, "else wget -q --https-only \"$@\" -O %s %s; fi\n", part, link)
	if sum != "" {
		fmt.Fprintf(&b, "if [ \"$(sha256sum %s | cut -d' ' -f1)\" != %s ]; then rm -f %s; echo 'the file does not match its sha256' >&2; exit 1; fi\n", part, shq(sum), part)
	}
	fmt.Fprintf(&b, "mv %s %s\n", part, d)
	return b.String(), nil
}
