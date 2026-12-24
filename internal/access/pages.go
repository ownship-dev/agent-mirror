package access

import (
	"html"
	"net/http"
)

func deniedPage(w http.ResponseWriter, reason string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
		`<title>No access</title><body style="font:16px system-ui;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222">` +
		`<h1 style="font-size:1.4rem">You don't have access to this page</h1><p>` + html.EscapeString(reason) + `.</p>` +
		`<p style="color:#666">Ask the owner of this service to add you in Ownship Access, or <a href="/.ownship/logout">sign in as someone else</a>.</p>`))
}
