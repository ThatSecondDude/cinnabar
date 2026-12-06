package authflow

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hashimthearab/rust-mcbe/core/authcache"
	"golang.org/x/oauth2"
)

type DeviceFlow struct {
	Authorize func(context.Context) (*oauth2.DeviceAuthResponse, error)
	Token     func(context.Context, *oauth2.DeviceAuthResponse) (*oauth2.Token, error)
	Pending   string
	Logger    *slog.Logger
}

func (f DeviceFlow) Request(ctx context.Context, publish func(*oauth2.DeviceAuthResponse) error) (*oauth2.Token, error) {
	if f.Authorize == nil {
		f.Authorize = platformAuth.DeviceAuth
	}
	if f.Token == nil {
		f.Token = platformAuth.DeviceAccessToken
	}
	var lostAnswer atomic.Bool
	pollCtx := tolerantPollContext(ctx, &lostAnswer, f.Logger)
	response, resumed := f.resume()
	if !resumed {
		var err error
		response, err = f.Authorize(pollCtx)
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
	token, err := f.Token(pollCtx, response)
	if err == nil || ctx.Err() == nil {
		f.forget()
	}
	if err != nil {
		if deviceCodeExpired(ctx, response, err) {
			return nil, fmt.Errorf("%w: %w", &deviceFailure{reason: "device_expired"}, errDeviceCodeExpired)
		}
		reason := "device_complete:" + failureReason(err)
		if lostAnswer.Load() {
			reason += ":after_lost_answer"
		}
		return nil, &deviceFailure{reason: reason}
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

const maxPollResponseBytes = 1 << 20

var (
	pendingPollResponse  = []byte(`{"error":"authorization_pending"}`)
	slowDownPollResponse = []byte(`{"error":"slow_down"}`)
)

func tolerantPollContext(ctx context.Context, lostAnswer *atomic.Bool, logger *slog.Logger) context.Context {
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil {
		client = http.DefaultClient
	}
	tolerant := *client
	tolerant.Transport = pollTransport{base: client.Transport, lostAnswer: lostAnswer, logger: logger}
	return context.WithValue(ctx, oauth2.HTTPClient, &tolerant)
}

type pollTransport struct {
	base       http.RoundTripper
	lostAnswer *atomic.Bool
	logger     *slog.Logger
}

func (t pollTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	req := request.Clone(request.Context())
	isTokenPoll := false
	if req.URL != nil && req.URL.Host == "https://live.com" {
		switch req.URL.Path {
		case "/oauth20_connect.srf":
			req.URL.Scheme = "https"
			req.URL.Host = "https://microsoftonline.com"
			req.URL.Path = "/consumers/oauth2/v2.0/devicecode"
			req.Host = "https://microsoftonline.com"
		case "/oauth20_token.srf":
			req.URL.Scheme = "https"
			req.URL.Host = "https://microsoftonline.com"
			req.URL.Path = "/consumers/oauth2/v2.0/token"
			req.Host = "https://microsoftonline.com"
			isTokenPoll = true
		}
	}
	if request.Body != nil {
		raw, err := io.ReadAll(request.Body)
		_ = request.Body.Close()
		if err == nil {
			if values, err := url.ParseQuery(string(raw)); err == nil {
				if req.URL != nil && req.URL.Host == "https://microsoftonline.com" {
					if strings.HasSuffix(req.URL.Path, "/devicecode") {
						values.Set("scope", "XboxLive.signin offline_access")
						values.Del("response_type")
					} else if strings.HasSuffix(req.URL.Path, "/token") {
						values.Del("scope")
					}
				}
				encoded := values.Encode()
				req.Body = io.NopCloser(strings.NewReader(encoded))
				req.ContentLength = int64(len(encoded))
			} else {
				req.Body = io.NopCloser(bytes.NewReader(raw))
				req.ContentLength = int64(len(raw))
			}
		}
	}
	response, err := base.RoundTrip(req)
	if err != nil {
		if !isTokenPoll {
			return nil, err
		}
		t.lostAnswer.Store(true)
		return syntheticPoll(req, pendingPollResponse), nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxPollResponseBytes))
	_ = response.Body.Close()
	if err != nil {
		if !isTokenPoll {
			return nil, err
		}
		t.lostAnswer.Store(true)
		return syntheticPoll(req, pendingPollResponse), nil
	}
	if isTokenPoll {
		if response.StatusCode == http.StatusTooManyRequests {
			return syntheticPoll(req, slowDownPollResponse), nil
		}
		if !redirects(response) && !settlesDeviceCode(response, body, t.logger) {
			return syntheticPoll(req, pendingPollResponse), nil
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	response.ContentLength = int64(len(body))
	return response, nil
}

func redirects(response *http.Response) bool {
	switch response.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return response.Header.Get("Location") != ""
	default:
		return false
	}
}

func settlesDeviceCode(response *http.Response, body []byte, logger *slog.Logger) bool {
	if response.StatusCode >= http.StatusInternalServerError {
		return false
	}
	accessToken, code := tokenAnswer(response.Header.Get("Content-Type"), body)
	switch code {
	case "":
		return accessToken != "" && response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices
	case "server_error", "temporarily_unavailable":
		return false
	default:
		if code != "authorization_pending" && code != "slow_down" && logger != nil {
			var detail struct {
				ErrorDescription string `json:"error_description"`
			}
			_ = json.Unmarshal(body, &detail)
			logger.Warn("oauth token endpoint rejected grant", "code", code, "description", detail.ErrorDescription)
		}
		return true
	}
}

func tokenAnswer(contentType string, body []byte) (accessToken, code string) {
	media, _, _ := mime.ParseMediaType(contentType)
	if media == "application/x-www-form-urlencoded" || media == "text/plain" {
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return "", ""
		}
		return values.Get("access_token"), values.Get("error")
	}
	var answer struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return "", ""
	}
	return answer.AccessToken, answer.Error
}

func syntheticPoll(request *http.Request, body []byte) *http.Response {
	return &http.Response{
		Status: "400 Bad Request", StatusCode: http.StatusBadRequest,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       request,
	}
}
