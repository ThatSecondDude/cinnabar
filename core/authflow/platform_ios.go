//go:build ios

package authflow

import (
	"io"
	"net/http"
	"strings"

	"github.com/sandertv/gophertunnel/minecraft/auth"
)

var platformAuth = auth.Win32Config

func init() {
	base := http.DefaultTransport
	if base == nil {
		base = &http.Transport{}
	}
	http.DefaultTransport = rpsTicketTransport{base: base}
}

type rpsTicketTransport struct {
	base http.RoundTripper
}

func (t rpsTicketTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL != nil && strings.HasSuffix(req.URL.Host, ".xboxlive.com") && req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err == nil {
			fixed := strings.ReplaceAll(string(raw), `"RpsTicket":"t=`, `"RpsTicket":"`)
			if !strings.Contains(fixed, `"RpsTicket":"d=`) {
				fixed = strings.ReplaceAll(fixed, `"RpsTicket":"`, `"RpsTicket":"d=`)
			}
			clone := req.Clone(req.Context())
			clone.Body = io.NopCloser(strings.NewReader(fixed))
			clone.ContentLength = int64(len(fixed))
			return t.base.RoundTrip(clone)
		}
	}
	return t.base.RoundTrip(req)
}
