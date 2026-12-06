//go:build ios

package authflow

import (
	"github.com/sandertv/gophertunnel/minecraft/auth"
	"golang.org/x/oauth2"
)

var platformAuth = auth.Config{
	Config: oauth2.Config{
		ClientID: "00000000441cc96b",
		Scopes:   []string{"XboxLive.signin", "offline_access"},
		Endpoint: oauth2.Endpoint{
			AuthURL:       "https://microsoftonline.com",
			TokenURL:      "https://microsoftonline.com",
			DeviceAuthURL: "https://microsoftonline.com",
			AuthStyle:     oauth2.AuthStyleInParams,
		},
	},
}
