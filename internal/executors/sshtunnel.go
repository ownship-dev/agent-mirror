package executors

import (
	"errors"
	"os"
	"regexp"
	"strings"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// sshdScript runs one SSH connection over stdin/stdout, trusting only the org's CA for this session.
// It installs openssh-server on first use and disables its service, so nothing ever listens.
const sshdScript = `umask 077
f="/run/ownship-ssh-$2.pub"
if ! command -v sshd >/dev/null 2>&1 && [ ! -x /usr/sbin/sshd ]; then
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y -q openssh-server >/dev/null 2>&1 || { apt-get update -q >/dev/null 2>&1 && apt-get install -y -q openssh-server >/dev/null 2>&1; }
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q openssh-server >/dev/null 2>&1
  elif command -v apk >/dev/null 2>&1; then apk add -q openssh-server >/dev/null 2>&1
  fi
  systemctl disable --now ssh.socket ssh.service sshd.service >/dev/null 2>&1 || true
fi
[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null 2>&1
mkdir -p /run/sshd
printf '%s\n' "$1" > "$f"
s="$(command -v sshd || echo /usr/sbin/sshd)"
if [ -n "$3" ]; then
  "$s" -i -o TrustedUserCAKeys="$f" -o AuthorizedKeysFile=none -o AuthorizedPrincipalsFile=none \
    -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
    -o AllowTcpForwarding=no -o AllowStreamLocalForwarding=no -o PermitTunnel=no -o AllowAgentForwarding=no -o X11Forwarding=no \
    -o "ForceCommand=if [ -n \"\$SSH_ORIGINAL_COMMAND\" ]; then exec su -l $3 -c \"\$SSH_ORIGINAL_COMMAND\"; fi; exec su -l $3" 2>/dev/null
else
  "$s" -i -o TrustedUserCAKeys="$f" -o AuthorizedKeysFile=none -o AuthorizedPrincipalsFile=none \
    -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no 2>/dev/null
fi
rc=$?
rm -f "$f"
exit $rc`

var (
	sessionIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	shellUserRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	caKeyRE     = regexp.MustCompile(`^ssh-ed25519 [A-Za-z0-9+/=]{20,200}( [A-Za-z0-9@._-]{0,64})?$`)
)

// sshdArgv is the command a tunnel session runs in its target; the key and id are checked, not trusted.
// A non-empty forceUser makes every session drop to that user, with forwarding off so nothing stays root.
func sshdArgv(sessionID string, t *agentv1.TerminalTunnel, forceUser string) ([]string, error) {
	if !sessionIDRE.MatchString(sessionID) {
		return nil, errors.New("bad session id")
	}
	key := strings.TrimSpace(t.GetCaPublicKey())
	if !caKeyRE.MatchString(key) {
		return nil, errors.New("the SSH certificate authority key is not an ed25519 public key")
	}
	if forceUser != "" && !shellUserRE.MatchString(forceUser) {
		return nil, errors.New("bad shell user")
	}
	return []string{"sh", "-c", sshdScript, "ownship-ssh", key, sessionID, forceUser}, nil
}

// hostShellUser is OWNSHIP_HOST_SHELL_USER, or "" for root.
func hostShellUser() (string, error) {
	if os.Getenv("OWNSHIP_DISABLE_HOST_TERMINAL") == "1" {
		return "", errors.New("the owner turned off shells on this machine (OWNSHIP_DISABLE_HOST_TERMINAL)")
	}
	u := strings.TrimSpace(os.Getenv("OWNSHIP_HOST_SHELL_USER"))
	if u == "" || u == "root" {
		return "", nil
	}
	if !shellUserRE.MatchString(u) {
		return "", errors.New("OWNSHIP_HOST_SHELL_USER is not a valid user name")
	}
	return u, nil
}

// hostShellArgv is the machine's own shell: root, or OWNSHIP_HOST_SHELL_USER's login shell.
func hostShellArgv() ([]string, error) {
	u, err := hostShellUser()
	if err != nil {
		return nil, err
	}
	if u != "" {
		return []string{"su", "-l", u}, nil
	}
	return interactiveShell, nil
}
