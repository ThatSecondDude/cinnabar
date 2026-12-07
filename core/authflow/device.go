package authflow

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/hashimthearab/rust-mcbe/core/authcache"
	"golang.org/x/oauth2"
)

var modernDeviceOAuth = oauth2.Config{
    ClientID: "c36a9fb6-4f2a-41ff-90bd-ae7cc92031eb",
	Scopes:   []string{"XboxLive.signin", "offline_access"},
	Endpoint: oauth2.Endpoint{
		AuthURL:       "https://" + "login." + "microsoftonline" + ".com/consumers/oauth2/v2.0/authorize",
		TokenURL:      "https://" + "login." + "microsoftonline" + ".com/consumers/oauth2/v2.0/token",
		DeviceAuthURL: "https://" + "login." + "microsoftonline" + ".com/consumers/oauth2/v2.0/devicecode",
		AuthStyle:     oauth2.AuthStyleInParams,
	},
}

type DeviceFlow struct {
	Authorize func(context.Context) (*oauth2.DeviceAuthResponse, error)
	Token     func(context.Context, *oauth2.DeviceAuthResponse) (*oauth2.Token, error)
	Pending   string
	Logger    *slog.Logger
}

func (f DeviceFlow) Request(ctx context.Context, publish func(*oauth2.DeviceAuthResponse) error) (*oauth2.Token, error) {
	if f.Authorize == nil {
		f.Authorize = func(ctx context.Context) (*oauth2.DeviceAuthResponse, error) {
			return modernDeviceOAuth.DeviceAuth(ctx)
		}
	}
	if f.Token == nil {
		f.Token = func(ctx context.Context, response *oauth2.DeviceAuthResponse) (*oauth2.Token, error) {
			return modernDeviceOAuth.DeviceAccessToken(ctx, response)
		}
	}
	response, resumed := f.resume()
	if !resumed {
		var err error
		response, err = f.Authorize(ctx)
		if err != nil {
			return nil, &deviceFailure{reason: "device_start:" + failureReason(err)}
		}
		if err := validatePrompt(response); err != nil {
			return nil, &deviceFailure{reason: "device_prompt"}
		}
		f.save(response)
	}
	if err := publish(response); err != nil {
		return nil, &deviceFailure{reason: "device_publish"}
	}
	token, err := f.Token(ctx, response)
	if err == nil || ctx.Err() == nil {
		f.forget()
	}
	if err != nil {
		if deviceCodeExpired(ctx, response, err) {
			return nil, fmt.Errorf("%w: %w", &deviceFailure{reason: "device_expired"}, errDeviceCodeExpired)
		}
		if f.Logger != nil {
			var provider *oauth2.RetrieveError
			if errors.As(err, &provider) {
				f.Logger.Warn("oauth token endpoint rejected grant", "code", provider.ErrorCode, "description", provider.ErrorDescription)
			}
		}
		return nil, &deviceFailure{reason: "device_complete:" + failureReason(err)}
	}
	return token, nil
}

func (f DeviceFlow) resume() (*oauth2.DeviceAuthResponse, bool) {
	if f.Pending == "" {
		return nil, false
	}
	response := authcache.LoadPendingPrompt(f.Pending, time.Now())
	if response == nil {
		return nil, false
	}
	if validatePrompt(response) != nil {
		f.forget()
		return nil, false
	}
	return response, true
}

func (f DeviceFlow) save(response *oauth2.DeviceAuthResponse) {
	if f.Pending == "" {
		return
	}
	if err := authcache.SavePendingPrompt(f.Pending, response); err != nil && f.Logger != nil {
		f.Logger.Warn("sign-in prompt not saved for resuming", "diagnostic", authcache.FailureDiagnostic(err))
	}
}

func (f DeviceFlow) forget() {
	if f.Pending == "" {
		return
	}
	if err := authcache.ForgetPendingPrompt(f.Pending); err != nil && f.Logger != nil {
		f.Logger.Warn("settled sign-in prompt not removed", "diagnostic", authcache.FailureDiagnostic(err))
	}
}

type deviceFailure struct {
	reason string
}

func (e *deviceFailure) Error() string { return errDeviceAuthorization.Error() + ": " + e.reason }

func (e *deviceFailure) Is(target error) bool { return target == errDeviceAuthorization }

var standardErrorCodes = map[string]struct{}{
	"access_denied": {}, "account_selection_required": {}, "authorization_declined": {},
	"authorization_pending": {}, "bad_verification_code": {},
	"consent_required": {}, "expired_token": {}, "interaction_required": {}, "invalid_client": {},
	"invalid_grant": {}, "invalid_request": {}, "invalid_scope": {}, "login_required": {},
	"server_error": {}, "slow_down": {}, "temporarily_unavailable": {}, "unauthorized_client": {},
	"unsupported_grant_type": {},
}

func failureReason(err error) string {
	var provider *oauth2.RetrieveError
	var certificate *tls.CertificateVerificationError
	var timeout interface{ Timeout() bool }
	var request *url.Error
	switch {
	case errors.As(err, &provider):
		return providerReason(provider)
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.As(err, &certificate):
		return "tls"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &request):
		return "transport"
	default:
		return "invalid_response"
	}
}

func providerReason(provider *oauth2.RetrieveError) string {
	reason := "http_unknown"
	if provider.Response != nil {
		reason = fmt.Sprintf("http_%d", provider.Response.StatusCode)
	}
	if provider.ErrorCode == "" {
		return reason
	}
	if _, standard := standardErrorCodes[provider.ErrorCode]; standard {
		return reason + ":" + provider.ErrorCode
	}
	return reason + ":unrecognized_code"
}

func deviceCodeExpired(ctx context.Context, response *oauth2.DeviceAuthResponse, err error) bool {
	var providerError *oauth2.RetrieveError
	if errors.As(err, &providerError) && providerError.ErrorCode == "expired_token" {
		return true
	}
	if !errors.Is(err, context.DeadlineExceeded) || response.Expiry.IsZero() || time.Now().Before(response.Expiry) {
		return false
	}
	deadline, hasDeadline := ctx.Deadline()
	return !hasDeadline || !deadline.Before(response.Expiry)
}
