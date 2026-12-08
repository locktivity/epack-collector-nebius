package nebius

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk"
)

// AuthHost receives the signed JWT the collector exchanges for an access
// token.
const AuthHost = "auth.eu.nebius.com"

const tokenExchangeURL = "https://" + AuthHost + "/oauth2/token/exchange"

// jwtLifetime is how long the JWT the collector signs is valid. The token
// exchange needs it only once.
const jwtLifetime = 5 * time.Minute

// maxTokenBytes caps the token exchange's answer, success or failure.
const maxTokenBytes = 64 << 10

// ServiceAccountKey is a service account's authorized key: the account, the
// ID Nebius gave the uploaded public key, and the private key in PEM.
type ServiceAccountKey struct {
	ServiceAccountID string
	PublicKeyID      string
	PrivateKeyPEM    string
}

// signer parses the private key. A key that doesn't parse is the
// credential's fault, so it is an authentication error, not a config error.
func (k ServiceAccountKey) signer() (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(k.PrivateKeyPEM))
	if block == nil {
		return nil, componentsdk.NewAuthError("the private key is not PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rsaKey, ok := key.(*rsa.PrivateKey); ok {
			return rsaKey, nil
		}
		return nil, componentsdk.NewAuthError("the private key is not an RSA key")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, componentsdk.NewAuthError("the private key does not parse: %v", err)
	}
	return key, nil
}

// jwt signs the short-lived JWT the token exchange takes: RS256, kid the
// public key's ID, and the service account as issuer and subject.
func (k ServiceAccountKey) jwt(now time.Time) (string, error) {
	key, err := k.signer()
	if err != nil {
		return "", err
	}
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": k.PublicKeyID})
	claims, _ := json.Marshal(map[string]any{
		"iss": k.ServiceAccountID,
		"sub": k.ServiceAccountID,
		"iat": now.Unix(),
		"exp": now.Add(jwtLifetime).Unix(),
	})
	unsigned := b64(header) + "." + b64(claims)
	digest := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", componentsdk.NewAuthError("signing the JWT: %v", err)
	}
	return unsigned + "." + b64(sig), nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// exchange trades a JWT signed with the key for an access token. Nebius
// answers a key it doesn't accept with a 400, 401, or 403, which is the
// credential's fault (exit 3).
func exchange(ctx context.Context, httpClient *http.Client, key ServiceAccountKey, now time.Time) (string, error) {
	assertion, err := key.jwt(now)
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:jwt"},
		"subject_token":        {assertion},
	}
	ctx = componentsdk.WithOperation(ctx, componentsdk.Operation{Name: OpExchangeToken, Safe: true})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenExchangeURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenBytes))
	if err != nil {
		return "", err
	}
	switch {
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", componentsdk.NewAuthError("Nebius refused the service account key: status %d", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return "", componentsdk.ResponseError(resp, &APIError{StatusCode: resp.StatusCode, Body: string(body), Header: resp.Header})
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &token); err != nil || token.AccessToken == "" {
		return "", componentsdk.ResponseError(resp, invalidResponse(OpExchangeToken, "has no access_token"))
	}
	return token.AccessToken, nil
}

// SignIn exchanges the key for an access token, which every later call
// sends. The token lasts longer than a run's deadline, so the collector
// signs in once.
func (c *Client) SignIn(ctx context.Context, now time.Time) error {
	token, err := exchange(ctx, c.http, c.key, now)
	if err != nil {
		return fmt.Errorf("exchanging the service account key: %w", err)
	}
	c.token = token
	return nil
}
