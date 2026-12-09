package authcache

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/df-mc/go-xsapi/v2/xal/sisu"
	"github.com/df-mc/go-xsapi/v2/xal/xsts"
	"golang.org/x/oauth2"
)

type accountSession struct {
	account *Account
}

func newAccountSession(account *Account, _ *sisu.SessionConfig) *accountSession {
	return &accountSession{account: account}
}

func (s *accountSession) Token() (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(s.account.ctx, derivationTimeout)
	defer cancel()
	return s.account.currentOAuth(ctx, true)
}

func (s *accountSession) ProofKey() *ecdsa.PrivateKey {
	if s.account.device != nil {
		return s.account.device.ProofKey()
	}
	return nil
}

func (s *accountSession) Snapshot() *sisu.Snapshot { return &sisu.Snapshot{} }

func (s *accountSession) InvalidateXSTSToken(string, *xsts.Token) {}

func (s *accountSession) XSTSToken(ctx context.Context, relyingParty string) (*xsts.Token, error) {
	oauthTok, err := s.Token()
	if err != nil {
		return nil, err
	}
	uBody, _ := json.Marshal(map[string]any{
		"RelyingParty": "http://xboxlive.com",
		"TokenType":    "JWT",
		"Properties": map[string]any{
			"AuthMethod": "RPS",
			"SiteName":   "https://xboxlive.com",
			"RpsTicket":  "d=" + oauthTok.AccessToken,
		},
	})
	uReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://xboxlive.com", bytes.NewReader(uBody))
	if err != nil {
		return nil, err
	}
	uReq.Header.Set("Content-Type", "application/json")
	uReq.Header.Set("x-xbl-contract-version", "1")
	uResp, err := http.DefaultClient.Do(uReq)
	if err != nil {
		return nil, err
	}
	defer uResp.Body.Close()
	if uResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("xbox user authenticate: %d", uResp.StatusCode)
	}
	var uRes struct {
		Token string `json:"Token"`
	}
	if err := json.NewDecoder(uResp.Body).Decode(&uRes); err != nil {
		return nil, err
	}
	xBody, _ := json.Marshal(map[string]any{
		"RelyingParty": relyingParty,
		"TokenType":    "JWT",
		"Properties": map[string]any{
			"SandboxId":  "RETAIL",
			"UserTokens": []string{uRes.Token},
		},
	})
	xReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://xboxlive.com", bytes.NewReader(xBody))
	if err != nil {
		return nil, err
	}
	xReq.Header.Set("Content-Type", "application/json")
	xReq.Header.Set("x-xbl-contract-version", "1")
	xResp, err := http.DefaultClient.Do(xReq)
	if err != nil {
		return nil, err
	}
	defer xResp.Body.Close()
	if xResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("xbox xsts authorize: %d", xResp.StatusCode)
	}
	var tok xsts.Token
	if err := json.NewDecoder(xResp.Body).Decode(&tok); err != nil {
		return nil, err
	}
	if tok.NotAfter.IsZero() {
		tok.NotAfter = time.Now().Add(4 * time.Hour)
	}
	return &tok, nil
}
