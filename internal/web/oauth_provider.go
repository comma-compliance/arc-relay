package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/comma-compliance/arc-relay/internal/oauth"
	"github.com/comma-compliance/arc-relay/internal/safego"
	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/google/uuid"
)

// --- OAuth 2.1 Authorization Server (Provider) ---
//
// Enables Claude Desktop and other MCP clients to authenticate via standard
// OAuth 2.1 Authorization Code + PKCE flow. Auth codes are in-memory (ephemeral,
// 5-min TTL). Clients and refresh tokens are persisted to SQLite.

// oauthProvider bundles state for the OAuth authorization server.
type oauthProvider struct {
	codes        *oauthAuthCodeStore
	clientStore  *store.OAuthClientStore
	refreshStore *store.OAuthRefreshTokenStore
	tokenStore   *store.OAuthTokenStore
}

func newOAuthProvider(tokenStore *store.OAuthTokenStore, clientStore *store.OAuthClientStore, refreshStore *store.OAuthRefreshTokenStore) *oauthProvider {
	return &oauthProvider{
		codes:        newOAuthAuthCodeStore(),
		clientStore:  clientStore,
		refreshStore: refreshStore,
		tokenStore:   tokenStore,
	}
}

// --- Auth Code Store (in-memory, ephemeral) ---

type oauthAuthCode struct {
	Code          string
	ClientID      string
	UserID        string
	RedirectURI   string
	CodeChallenge string
	Scope         string
	Resource      string
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

type oauthAuthCodeStore struct {
	mu    sync.Mutex
	codes map[string]*oauthAuthCode
}

func newOAuthAuthCodeStore() *oauthAuthCodeStore {
	s := &oauthAuthCodeStore{codes: make(map[string]*oauthAuthCode)}
	go s.cleanup()
	return s
}

func (s *oauthAuthCodeStore) create(clientID, userID, redirectURI, codeChallenge, scope, resource string) (string, error) {
	code, err := generateOAuthCode()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes[code] = &oauthAuthCode{
		Code:          code,
		ClientID:      clientID,
		UserID:        userID,
		RedirectURI:   redirectURI,
		CodeChallenge: codeChallenge,
		Scope:         scope,
		Resource:      resource,
		CreatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(5 * time.Minute),
	}
	return code, nil
}

func (s *oauthAuthCodeStore) consume(code string) *oauthAuthCode {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, ok := s.codes[code]
	if !ok || time.Now().After(ac.ExpiresAt) {
		delete(s.codes, code)
		return nil
	}
	delete(s.codes, code)
	return ac
}

func (s *oauthAuthCodeStore) cleanup() {
	defer safego.Recover("oauth code cleanup")
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		s.mu.Lock()
		now := time.Now()
		for code, ac := range s.codes {
			if now.After(ac.ExpiresAt) {
				delete(s.codes, code)
			}
		}
		s.mu.Unlock()
	}
}

// --- Helpers ---

// oauthScope is the only scope there is. What a token may do follows from the
// user and the profile, not from the scope a client asks for.
const oauthScope = "mcp"

const (
	maxRedirectURIs   = 10
	maxRedirectURILen = 2000
	maxClientName     = 200
)

// browserSchemes are schemes a browser handles itself, so no app can receive a
// sign-in through them. Some of them run script.
var browserSchemes = map[string]bool{
	"about": true, "blob": true, "chrome": true, "data": true, "feed": true, "file": true, "filesystem": true,
	"ftp": true, "intent": true, "jar": true, "javascript": true, "mailto": true, "ms-appx": true, "resource": true,
	"sms": true, "tel": true, "vbscript": true, "view-source": true, "ws": true, "wss": true,
}

// parseRedirectURI checks an address that receives authorization codes: https
// with a host, http on this computer only, or the scheme of an app. The error
// does not quote the address.
func parseRedirectURI(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > maxRedirectURILen {
		return nil, errors.New("redirect_uri is empty or too long")
	}
	if hasASCIIControl(raw) || strings.ContainsAny(raw, " \\\"'<>`") {
		return nil, errors.New("redirect_uri has characters that are not allowed")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return nil, errors.New("redirect_uri must be a complete address with a scheme")
	}
	if u.User != nil || strings.Contains(raw, "#") {
		return nil, errors.New("redirect_uri must not have user information or a fragment")
	}
	switch u.Scheme {
	case "https", "http":
		if u.Hostname() == "" {
			return nil, errors.New("redirect_uri must have a host")
		}
		if h := u.Hostname(); u.Scheme == "http" && h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return nil, errors.New("http redirect_uri only allowed for localhost")
		}
	default:
		if browserSchemes[u.Scheme] {
			return nil, errors.New("redirect_uri scheme is not allowed")
		}
	}
	return u, nil
}

// isS256Challenge reports whether s has the form of a SHA-256 PKCE challenge.
func isS256Challenge(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

func generateOAuthCode() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func oauthError(w http.ResponseWriter, status int, errCode, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}

// mintAccessToken creates a new OAuth access token stored in the DB, returns raw token.
func (h *Handlers) mintAccessToken(userID, clientID, scope, resource string) (string, error) {
	rawToken := uuid.New().String()
	tokenH := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(tokenH[:])
	expiresAt := time.Now().Add(1 * time.Hour)

	if err := h.oauthProv.tokenStore.Create(tokenHash, userID, clientID, scope, resource, expiresAt); err != nil {
		return "", err
	}
	return rawToken, nil
}

// mintRefreshToken creates a new refresh token stored in the DB, returns raw token.
func (h *Handlers) mintRefreshToken(userID, clientID, scope, resource string) (string, error) {
	rawToken := uuid.New().String()
	tokenH := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(tokenH[:])
	expiresAt := time.Now().Add(30 * 24 * time.Hour) // 30 days

	if err := h.oauthProv.refreshStore.Create(tokenHash, userID, clientID, scope, resource, expiresAt); err != nil {
		return "", err
	}
	return rawToken, nil
}

// --- HTTP Handlers ---

// handleProtectedResourceMetadata serves GET /.well-known/oauth-protected-resource[/path] (RFC 9728).
func (h *Handlers) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	baseURL := h.cfg.PublicBaseURL()

	subPath := strings.TrimPrefix(r.URL.Path, "/.well-known/oauth-protected-resource")
	resource := baseURL
	if subPath != "" && subPath != "/" {
		resource = baseURL + subPath
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":                 resource,
		"authorization_servers":    []string{baseURL},
		"bearer_methods_supported": []string{"header"},
	})
}

// handleAuthorizationServerMetadata serves GET /.well-known/oauth-authorization-server (RFC 8414).
func (h *Handlers) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	baseURL := h.cfg.PublicBaseURL()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                baseURL,
		"authorization_endpoint":                baseURL + "/authorize",
		"token_endpoint":                        baseURL + "/token",
		"registration_endpoint":                 baseURL + "/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"},
	})
}

// handleOAuthRegister handles POST /register (RFC 7591 Dynamic Client Registration).
func (h *Handlers) handleOAuthRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !h.allowOpen(h.registerLimiter, r) {
		oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many registrations, try again later")
		return
	}

	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON body")
		return
	}

	if len(req.RedirectURIs) == 0 {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "redirect_uris required")
		return
	}

	if len(req.RedirectURIs) > maxRedirectURIs {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "too many redirect_uris")
		return
	}
	for _, uri := range req.RedirectURIs {
		if _, err := parseRedirectURI(uri); err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}

	if req.ClientName == "" {
		req.ClientName = "MCP Client"
	}
	if len(req.ClientName) > maxClientName || strings.ContainsFunc(req.ClientName, func(c rune) bool { return !unicode.IsPrint(c) }) {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "client_name is too long or has unprintable characters")
		return
	}

	authMethod := req.TokenEndpointAuthMethod
	if authMethod == "" {
		authMethod = "none"
	}

	clientID := uuid.New().String()
	var clientSecret string
	var secretHash string
	if authMethod == "client_secret_post" {
		clientSecret = uuid.New().String()
		h := sha256.Sum256([]byte(clientSecret))
		secretHash = hex.EncodeToString(h[:])
	}

	if err := h.oauthProv.clientStore.Create(clientID, secretHash, req.ClientName, authMethod, req.RedirectURIs); err != nil {
		slog.Error("oauth DCR: failed to register client", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "failed to register client")
		return
	}

	slog.Debug("oauth DCR: registered client", "client_name", req.ClientName, "client_id", clientID)

	resp := map[string]any{
		"client_id":                  clientID,
		"client_name":                req.ClientName,
		"redirect_uris":              req.RedirectURIs,
		"grant_types":                req.GrantTypes,
		"response_types":             req.ResponseTypes,
		"token_endpoint_auth_method": authMethod,
	}
	if clientSecret != "" {
		resp["client_secret"] = clientSecret
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// handleOAuthAuthorize handles GET/POST /authorize.
func (h *Handlers) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	r, ok := h.pageSession(w, r)
	if !ok {
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.handleOAuthAuthorizeGet(w, r)
	case http.MethodPost:
		if !h.validateCSRF(r, getSessionID(r.Context())) {
			http.Error(w, "Invalid or missing CSRF token", http.StatusForbidden)
			return
		}
		h.handleOAuthAuthorizePost(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// oauthAuthorizeRequest is an authorization request that passed
// checkAuthorizeRequest.
type oauthAuthorizeRequest struct {
	client        *store.OAuthClient
	redirect      *url.URL
	redirectURI   string
	state         string
	codeChallenge string
	resource      string
	server        string // the tool server resource names, "" for all of them
}

// checkAuthorizeRequest validates the parameters of an authorization request.
// The consent page and the approval both use it: the approval form comes from
// the browser and is not trusted. The second result is the text for the user
// when the request is refused.
func (h *Handlers) checkAuthorizeRequest(v url.Values) (*oauthAuthorizeRequest, string) {
	if v.Get("response_type") != "code" {
		return nil, "Unsupported response_type. Only 'code' is supported."
	}
	if v.Get("client_id") == "" {
		return nil, "Missing client_id parameter."
	}
	client := h.oauthProv.clientStore.Get(v.Get("client_id"))
	if client == nil {
		return nil, "Unknown application. It may need to re-register."
	}
	// Clients registered with an older version may hold any address, so being
	// registered is not enough.
	redirectURI := v.Get("redirect_uri")
	redirect, err := parseRedirectURI(redirectURI)
	if err != nil || !client.HasRedirectURI(redirectURI) {
		return nil, "Invalid redirect_uri."
	}
	if v.Get("code_challenge_method") != "S256" || !isS256Challenge(v.Get("code_challenge")) {
		return nil, "PKCE with S256 code_challenge is required."
	}
	server, err := oauth.ResourceServer(h.cfg.PublicBaseURL(), v.Get("resource"))
	if err != nil {
		return nil, "This sign-in is for another address than this Arc Relay, so it was refused. If you opened this Arc Relay under another address, connect the application to " + h.cfg.PublicBaseURL() + " instead."
	}
	return &oauthAuthorizeRequest{
		client:        client,
		redirect:      redirect,
		redirectURI:   redirectURI,
		state:         v.Get("state"),
		codeChallenge: v.Get("code_challenge"),
		resource:      v.Get("resource"),
		server:        server,
	}, ""
}

func (h *Handlers) handleOAuthAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	req, refused := h.checkAuthorizeRequest(r.URL.Query())
	if refused != "" {
		h.render(w, r, "oauth_authorize.html", map[string]any{"Nav": "", "User": getUser(r), "Error": refused})
		return
	}

	data := map[string]any{
		"Nav":           "",
		"User":          getUser(r),
		"ClientName":    req.client.ClientName,
		"ClientID":      req.client.ClientID,
		"RedirectURI":   req.redirectURI,
		"State":         req.state,
		"CodeChallenge": req.codeChallenge,
		"Resource":      req.resource,
		"ServerName":    req.server,
		"ShowConsent":   true,
	}
	switch req.redirect.Scheme {
	case "https":
		data["ReturnHost"] = req.redirect.Host
	case "http":
		data["ReturnLocal"] = req.redirect.Host
	default:
		data["ReturnScheme"] = req.redirect.Scheme
	}
	h.render(w, r, "oauth_authorize.html", data)
}

func (h *Handlers) handleOAuthAuthorizePost(w http.ResponseWriter, r *http.Request) {
	user := getUser(r)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	req, refused := h.checkAuthorizeRequest(r.PostForm)
	if refused != "" {
		h.render(w, r, "oauth_authorize.html", map[string]any{"Nav": "", "User": user, "Error": refused})
		return
	}

	params := req.redirect.Query()
	if req.state != "" {
		params.Set("state", req.state)
	}

	if r.PostForm.Get("action") != "approve" {
		params.Set("error", "access_denied")
		req.redirect.RawQuery = params.Encode()
		http.Redirect(w, r, req.redirect.String(), http.StatusSeeOther) // #nosec G710 - registered address that parseRedirectURI accepted
		return
	}

	code, err := h.oauthProv.codes.create(req.client.ClientID, user.ID, req.redirectURI, req.codeChallenge, oauthScope, req.resource)
	if err != nil {
		slog.Error("oauth authorize: failed to create auth code", "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	h.oauthProv.clientStore.MarkApproved(req.client.ClientID)

	slog.Debug("oauth authorize: approved", "username", user.Username, "client_id", req.client.ClientID)

	params.Set("code", code)
	req.redirect.RawQuery = params.Encode()
	redirectURL := req.redirect.String()

	// Show a success page and let the browser move on after a second, so the
	// user sees the confirmation: the address usually belongs to a client on
	// this computer that answers with an empty page. A Refresh header never
	// runs script, whatever the address is.
	w.Header().Set("Refresh", "1;url="+redirectURL)
	h.render(w, r, "oauth_authorize.html", map[string]any{
		"Nav":         "",
		"User":        user,
		"ShowSuccess": true,
		"ServerName":  req.server,
		"RedirectURL": template.URL(redirectURL), // #nosec G203 - parseRedirectURI refuses schemes that run in the browser
		"ClientName":  req.client.ClientName,
	})
}

// handleOAuthToken handles POST /token.
func (h *Handlers) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "failed to parse form body")
		return
	}

	grantType := r.FormValue("grant_type")
	switch grantType {
	case "authorization_code":
		h.handleTokenAuthorizationCode(w, r)
	case "refresh_token":
		h.handleTokenRefresh(w, r)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type",
			fmt.Sprintf("grant_type %q is not supported", grantType))
	}
}

// checkTokenClient checks the client of a token request and, for a client that
// has one, its secret. When it returns false it has written the answer.
func (h *Handlers) checkTokenClient(w http.ResponseWriter, r *http.Request, clientID string) bool {
	client := h.oauthProv.clientStore.Get(clientID)
	if client == nil {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id")
		return false
	}
	if client.TokenEndpointAuthMethod == "client_secret_post" &&
		!h.oauthProv.clientStore.ValidateSecret(clientID, r.FormValue("client_secret")) {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")
		return false
	}
	return true
}

func (h *Handlers) handleTokenAuthorizationCode(w http.ResponseWriter, r *http.Request) {
	code := r.FormValue("code")
	redirectURI := r.FormValue("redirect_uri")
	clientID := r.FormValue("client_id")
	codeVerifier := r.FormValue("code_verifier")

	if code == "" || clientID == "" || codeVerifier == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "code, client_id, and code_verifier are required")
		return
	}

	if !h.checkTokenClient(w, r, clientID) {
		return
	}

	ac := h.oauthProv.codes.consume(code)
	if ac == nil {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired, or already-used authorization code")
		return
	}

	if ac.ClientID != clientID {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}

	if ac.RedirectURI != redirectURI {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}

	challenge := oauth.ComputeCodeChallenge(codeVerifier)
	if subtle.ConstantTimeCompare([]byte(challenge), []byte(ac.CodeChallenge)) != 1 {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier does not match code_challenge")
		return
	}

	accessToken, err := h.mintAccessToken(ac.UserID, clientID, ac.Scope, ac.Resource)
	if err != nil {
		slog.Error("oauth token: failed to mint access token", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "failed to create access token")
		return
	}

	refreshToken, err := h.mintRefreshToken(ac.UserID, clientID, ac.Scope, ac.Resource)
	if err != nil {
		slog.Error("oauth token: failed to mint refresh token", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "failed to create refresh token")
		return
	}

	slog.Debug("oauth token: issued access+refresh tokens", "user_id", ac.UserID, "client_id", clientID)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": refreshToken,
		"scope":         ac.Scope,
	})
}

// refreshCovers reports whether a sign-in approved for one resource may be
// refreshed for the requested one. Clients that reuse a sign-in on another
// server come here after the 401. A new token for the old server would leave
// them stuck; invalid_grant makes them ask for a new sign-in.
func (h *Handlers) refreshCovers(approved, requested string) bool {
	server, err := oauth.ResourceServer(h.cfg.PublicBaseURL(), approved)
	if err != nil {
		return false
	}
	if requested == "" {
		return true
	}
	want, err := oauth.ResourceServer(h.cfg.PublicBaseURL(), requested)
	return err == nil && (server == "" || server == want)
}

func (h *Handlers) handleTokenRefresh(w http.ResponseWriter, r *http.Request) {
	refreshTokenRaw := r.FormValue("refresh_token")
	clientID := r.FormValue("client_id")

	if refreshTokenRaw == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	// Look first and consume after the client is checked, so a request that is
	// refused does not use up the token.
	rt := h.oauthProv.refreshStore.Get(refreshTokenRaw)
	if clientID == "" && rt != nil {
		clientID = rt.ClientID
	}
	if clientID != "" && !h.checkTokenClient(w, r, clientID) {
		return
	}
	if rt == nil {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired refresh token")
		return
	}
	if rt.ClientID != clientID {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}
	if !h.refreshCovers(rt.Resource, r.FormValue("resource")) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "this sign-in is for another server, sign in again")
		return
	}
	if !h.oauthProv.refreshStore.Consume(refreshTokenRaw) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired refresh token")
		return
	}

	accessToken, err := h.mintAccessToken(rt.UserID, rt.ClientID, oauthScope, rt.Resource)
	if err != nil {
		slog.Error("oauth refresh: failed to mint access token", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "failed to create access token")
		return
	}

	newRefreshToken, err := h.mintRefreshToken(rt.UserID, rt.ClientID, oauthScope, rt.Resource)
	if err != nil {
		slog.Error("oauth refresh: failed to mint refresh token", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "failed to create refresh token")
		return
	}

	slog.Debug("oauth refresh: rotated tokens", "user_id", rt.UserID, "client_id", rt.ClientID)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": newRefreshToken,
		"scope":         oauthScope,
	})
}
