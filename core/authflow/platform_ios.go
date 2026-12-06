//go:build ios

package authflow

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/sandertv/gophertunnel/minecraft/auth"
	"golang.org/x/oauth2"
)

const iosModernClientID = "00000000441cc96b"

var iosModernOAuthConfig = oauth2.Config{
	ClientID: iosModernClientID,
	Scopes:   []string{"XboxLive.signin", "offline_access"},
	Endpoint: oauth2.Endpoint{
		AuthURL:       "https://microsoftonline.com",
		TokenURL:      "https://microsoftonline.com",
		DeviceAuthURL: "https://microsoftonline.com",
		AuthStyle:     oauth2.AuthStyleInParams,
	},
}

var platformAuth = authProvider{
	DeviceAuth: func(ctx context.Context) (*oauth2.DeviceAuthResponse, error) {
		return iosModernOAuthConfig.DeviceAuth(ctx)
	},
	DeviceAccessToken: func(ctx context.Context, response *oauth2.DeviceAuthResponse) (*oauth2.Token, error) {
		return iosModernOAuthConfig.DeviceAccessToken(ctx, response)
	},
	RefreshToken: func(ctx context.Context, token *oauth2.Token) (*oauth2.Token, error) {
		return iosModernOAuthConfig.TokenSource(ctx, token).Token()
	},
	XBLToken: func(ctx context.Context, liveToken *oauth2.Token, device *auth.Device) (*auth.XBLToken, error) {
		return fetchModernXBLToken(ctx, liveToken)
	},
	XSTSToken: func(ctx context.Context, xbl *auth.XBLToken, device *auth.Device) (*auth.XBLToken, error) {
		return auth.IOSConfig.XSTSToken(ctx, xbl, device)
	},
	MinecraftToken: func(ctx context.Context, xsts *auth.XBLToken) (*auth.MinecraftToken, error) {
		return auth.IOSConfig.MinecraftToken(ctx, xsts)
	},
}

func fetchModernXBLToken(ctx context.Context, liveToken *oauth2.Token) (*auth.XBLToken, error) {
	payload, err := json.Marshal(map[string]any{
		"Properties": map[string]any{
			"AuthMethod": "RPS",
			"SiteName":   "https://xboxlive.com",
			"RpsTicket":  "d=" + liveToken.AccessToken,
		},
		"RelyingParty": "http://xboxlive.com",
		"TokenType":    "JWT",
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://xboxlive.com", strings.NewReader(string(payload)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("x-xbl-contract-version", "1")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("xbox live user authenticate returned %d", resp.StatusCode)
	}
	var xbl auth.XBLToken
	if err := json.NewDecoder(resp.Body).Decode(&xbl); err != nil {
		return nil, err
	}
	return &xbl, nil
}
