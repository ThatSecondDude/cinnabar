//go:build ios

package authcache

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/sandertv/gophertunnel/minecraft/auth"
)

var platformAuth = auth.AndroidConfig

func resolveDoH(ctx context.Context, host string) (string, error) {
	if net.ParseIP(host) != nil {
		return host, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://1.1.1"+host+"&type=A", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/dns-json")
	dohClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := dohClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var parsed struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", err
	}
	for _, ans := range parsed.Answer {
		if ans.Type == 1 && net.ParseIP(ans.Data) != nil {
			return ans.Data, nil
		}
	}
	return "", fmt.Errorf("doh: no A record for %s", host)
}

func init() {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return dialer.DialContext(ctx, network, addr)
			}
			if ip, err := resolveDoH(ctx, host); err == nil && ip != "" {
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	http.DefaultTransport = tr
	http.DefaultClient = &http.Client{Transport: tr}
	if authHTTPClient != nil {
		authHTTPClient.Transport = tr
	}
}
