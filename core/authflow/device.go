package authflow

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/microsoft"
)

const v2ClientID = "c36a9fb6-4f2a-41ff-90bd-ae7cc92031eb"

func v2OAuthConfig() *oauth2.Config {
	return &oauth2.Config{
		ClientID: v2ClientID,
		Scopes:   []string{"XboxLive.signin", "offline_access"},
		Endpoint: microsoft.AzureADEndpoint("consumers"),
	}
}

type deviceFailure struct {
	reason string
	err    error
}

func (f *deviceFailure) Error() string {
	if f.err != nil {
		return f.err.Error()
	}
	return f.reason
}

func (f *deviceFailure) Unwrap() error { return f.err }

type DeviceFlow struct {
	Authorize func(context.Context) (*oauth2.DeviceAuthResponse, error)
	Token     func(context.Context, *oauth2.DeviceAuthResponse) (*oauth2.Token, error)
	Pending   string
	Logger    *slog.Logger
}

func (f DeviceFlow) Request(ctx context.Context, prompt func(*oauth2.DeviceAuthResponse) error) (*oauth2.Token, error) {
	cfg := v2OAuthConfig()
	authFn := f.Authorize
	if authFn == nil {
		authFn = func(c context.Context) (*oauth2.DeviceAuthResponse, error) {
			return cfg.DeviceAuth(c)
		}
	}
	resp, err := authFn(ctx)
	if err != nil {
		return nil, &deviceFailure{reason: "device_authorize", err: fmt.Errorf("%w: %v", errDeviceAuthorization, err)}
	}
	if resp != nil && resp.UserCode != "" && resp.VerificationURI != "" && !strings.Contains(resp.VerificationURI, "otc=") {
		sep := "?"
		if strings.Contains(resp.VerificationURI, "?") {
			sep = "&"
		}
		resp.VerificationURI += sep + "otc=" + resp.UserCode
	}
	if err := validatePrompt(resp); err != nil {
		return nil, &deviceFailure{reason: "device_validate", err: fmt.Errorf("%w: %v", errDeviceAuthorization, err)}
	}
	if prompt != nil {
		if err := prompt(resp); err != nil {
			return nil, err
		}
	}
	tokenFn := f.Token
	if tokenFn == nil {
		tokenFn = func(c context.Context, r *oauth2.DeviceAuthResponse) (*oauth2.Token, error) {
			return cfg.DeviceAccessToken(c, r)
		}
	}
	tok, err := tokenFn(ctx, resp)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		return nil, &deviceFailure{reason: "device_token", err: fmt.Errorf("%w: %v", errDeviceAuthorization, err)}
	}
	return tok, nil
}

func failureReason(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
