//go:build ios

package authflow

import (
	"context"

	"github.com/sandertv/gophertunnel/minecraft/auth"
	"golang.org/x/oauth2"
)

var iosModernOAuthConfig = oauth2.Config{
	ClientID: "00000000441cc96b",
	Scopes:   []string{"XboxLive.signin", "offline_access"},
	Endpoint: oauth2.Endpoint{
		AuthURL:       "https://microsoftonline.com",
		TokenURL:      "https://microsoftonline.com",
		DeviceAuthURL: "https://microsoftonline.com",
		AuthStyle:     oauth2.AuthStyleInParams,
	},
}

var platformAuth = auth.Config{
	ClientID: "00000000441cc96b",
	DeviceAuth: func(ctx context.Context) (*oauth2.DeviceAuthResponse, error) {
		return iosModernOAuthConfig.DeviceAuth(ctx)
	},
	DeviceAccessToken: func(ctx context.Context, response *oauth2.DeviceAuthResponse) (*oauth2.Token, error) {
		return iosModernOAuthConfig.DeviceAccessToken(ctx, response)
	},
	RefreshToken: func(ctx context.Context, token *oauth2.Token) (*oauth2.Token, error) {
		return iosModernOAuthConfig.TokenSource(ctx, token).Token()
	},
}
