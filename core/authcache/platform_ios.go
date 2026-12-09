//go:build ios

package authcache

import (
	"crypto/tls"
	"net/http"

	"github.com/sandertv/gophertunnel/minecraft/auth"
)

var platformAuth = auth.AndroidConfig

func init() {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	http.DefaultTransport = tr
	http.DefaultClient = &http.Client{Transport: tr}
	if authHTTPClient != nil {
		authHTTPClient.Transport = tr
	}
}
