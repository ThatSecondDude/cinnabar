package authflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const (
	androidClientID    = "0000000048183522"
	liveAuthorizeURL   = "https://live.com"
	liveRedirectURI    = "https://live.com"
	liveTokenURL       = "https://live.com"
	liveScope          = "service::https://xboxlive.com::MBI_SSL"
	clipboardPollDelay = 500 * time.Millisecond
)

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

// DeviceFlow acquires a Microsoft Live OAuth2 token for AndroidConfig (0000000048183522).
type DeviceFlow struct {
	Authorize func(context.Context) (*oauth2.DeviceAuthResponse, error)
	Token     func(context.Context, *oauth2.DeviceAuthResponse) (*oauth2.Token, error)
	Pending   string
	Logger    *slog.Logger
}

// Request opens Microsoft's official Live OAuth2 page and exchanges the copied redirect code.
func (f DeviceFlow) Request(ctx context.Context, prompt func(*oauth2.DeviceAuthResponse) error) (*oauth2.Token, error) {
	authFn := f.Authorize
	if authFn == nil {
		authFn = buildLiveAuthorizePrompt
	}
	response, err := authFn(ctx)
	if err != nil {
		return nil, &deviceFailure{reason: "device_authorize", err: fmt.Errorf("%w: %v", errDeviceAuthorization, err)}
	}
	if err := validatePrompt(response); err != nil {
		return nil, &deviceFailure{reason: "device_validate", err: fmt.Errorf("%w: %v", errDeviceAuthorization, err)}
	}
	if prompt != nil {
		if err := prompt(response); err != nil {
			return nil, err
		}
	}
	tokenFn := f.Token
	if tokenFn == nil {
		tokenFn = pollClipboardAndExchange
	}
	token, err := tokenFn(ctx, response)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		if errors.Is(err, errDeviceCodeExpired) {
			return nil, &deviceFailure{reason: "device_expired", err: err}
		}
		return nil, &deviceFailure{reason: "device_token", err: fmt.Errorf("%w: %v", errDeviceAuthorization, err)}
	}
	return token, nil
}

func buildLiveAuthorizePrompt(_ context.Context) (*oauth2.DeviceAuthResponse, error) {
	params := url.Values{}
	params.Set("client_id", androidClientID)
	params.Set("response_type", "code")
	params.Set("redirect_uri", liveRedirectURI)
	params.Set("scope", liveScope)
	authURL := liveAuthorizeURL + "?" + params.Encode()
	return &oauth2.DeviceAuthResponse{
		DeviceCode:              "clipboard",
		UserCode:                "COPY-URL",
		VerificationURI:         authURL,
		VerificationURIComplete: authURL,
		Expiry:                  time.Now().Add(10 * time.Minute),
		Interval:                1,
	}, nil
}

func pollClipboardAndExchange(ctx context.Context, response *oauth2.DeviceAuthResponse) (*oauth2.Token, error) {
	initial := strings.TrimSpace(readClipboard())
	ticker := time.NewTicker(clipboardPollDelay)
	defer ticker.Stop()

	for {
		if !response.Expiry.IsZero() && time.Now().After(response.Expiry) {
			return nil, errDeviceCodeExpired
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			clip := strings.TrimSpace(readClipboard())
			if clip == "" || clip == initial {
				continue
			}
			code := extractOAuthCode(clip)
			if code == "" {
				continue
			}
			return exchangeLiveCode(ctx, code)
		}
	}
}

func extractOAuthCode(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		parsed, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(parsed.Query().Get("code"))
	}
	if strings.HasPrefix(raw, "M.") {
		return raw
	}
	return ""
}

func exchangeLiveCode(ctx context.Context, code string) (*oauth2.Token, error) {
	form := url.Values{}
	form.Set("client_id", androidClientID)
	form.Set("code", code)
	form.Set("grant_type", "authorization_code")
	form.Set("redirect_uri", liveRedirectURI)
	form.Set("scope", liveScope)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, liveTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oauth20_token.srf returned %d: %s", resp.StatusCode, string(body))
	}

	var parsed struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	if parsed.AccessToken == "" || parsed.RefreshToken == "" {
		return nil, errors.New("oauth20_token.srf returned empty tokens")
	}
	tokenType := parsed.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}
	return &oauth2.Token{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		TokenType:    tokenType,
		Expiry:       time.Now().Add(time.Duration(parsed.ExpiresIn) * time.Second),
	}, nil
}
func failureReason(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
