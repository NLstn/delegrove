package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
	"golang.org/x/oauth2"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

const (
	attemptCookie = "__Host-delegrove-login"
	sessionCookie = "__Host-delegrove-session"
	attemptTTL    = 10 * time.Minute
	sessionTTL    = 8 * time.Hour
)

var errAccessDenied = errors.New("account access denied")

type Service struct {
	db       *gorm.DB
	client   *http.Client
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	issuer   string
	origin   string
	allowed  map[string]bool
	access   *access.Store
}

func New(ctx context.Context, db *gorm.DB, config Config) (*Service, error) {
	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return newService(ctx, db, config, client)
}

func newService(ctx context.Context, db *gorm.DB, config Config, client *http.Client) (*Service, error) {
	allowed, err := config.validate()
	if err != nil {
		return nil, err
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	endpoint := provider.Endpoint()
	var metadata struct {
		JWKSURL string `json:"jwks_uri"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("invalid OIDC discovery metadata: %w", err)
	}
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.JWKSURL} {
		if _, err := httpsURL(raw); err != nil {
			return nil, fmt.Errorf("OIDC discovery must provide HTTPS authorization, token and JWKS URLs")
		}
	}
	authDB := db.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	accessStore := access.New(db)
	if err := accessStore.ConfigureGroups(ctx, config.GroupMappings); err != nil {
		return nil, fmt.Errorf("configure OIDC team groups: %w", err)
	}
	return &Service{
		db:     authDB,
		client: client,
		oauth: oauth2.Config{
			ClientID:     config.ClientID,
			ClientSecret: config.ClientSecret,
			RedirectURL:  config.Origin + "/auth/callback",
			Endpoint:     endpoint,
			Scopes:       []string{oidc.ScopeOpenID, "email"},
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: config.ClientID}),
		issuer:   config.Issuer,
		origin:   config.Origin,
		allowed:  allowed,
		access:   accessStore,
	}, nil
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/session", s.status)
	mux.HandleFunc("POST /auth/login", s.sameOrigin(s.login))
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /auth/logout", s.sameOrigin(s.logout))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func (s *Service) sameOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != s.origin {
			http.Error(w, "This action must come from the Delegrove page.", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	db := s.db.WithContext(r.Context())
	now := time.Now()
	if err := db.Where("expires_at <= ?", now).Delete(&model.LoginAttempt{}).Error; err != nil {
		fail(w, r, "prune login attempts")
		return
	}
	token := rand.Text()
	attempt := model.LoginAttempt{
		TokenDigest: digest(token),
		State:       rand.Text(),
		Nonce:       rand.Text(),
		Verifier:    oauth2.GenerateVerifier(),
		ExpiresAt:   now.Add(attemptTTL),
	}
	if err := db.Create(&attempt).Error; err != nil {
		fail(w, r, "store login attempt")
		return
	}
	setCookie(w, attemptCookie, token, attemptTTL)
	destination := s.oauth.AuthCodeURL(attempt.State, oidc.Nonce(attempt.Nonce),
		oauth2.S256ChallengeOption(attempt.Verifier))
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

type identityClaims struct {
	Nonce           string   `json:"nonce"`
	AuthorizedParty string   `json:"azp"`
	Email           string   `json:"email"`
	EmailVerified   bool     `json:"email_verified"`
	Groups          []string `json:"groups"`
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	cookie, cookieErr := r.Cookie(attemptCookie)
	query := r.URL.Query()
	if cookieErr != nil || len(query["state"]) != 1 || query.Get("state") == "" {
		redirectError(w, r, "expired")
		return
	}
	db := s.db.WithContext(r.Context())
	var attempt model.LoginAttempt
	err := db.Where("token_digest = ? AND expires_at > ?", digest(cookie.Value), time.Now()).Take(&attempt).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		redirectError(w, r, "expired")
		return
	case err != nil:
		fail(w, r, "read login attempt")
		return
	case subtle.ConstantTimeCompare([]byte(attempt.State), []byte(query.Get("state"))) != 1:
		redirectError(w, r, "expired")
		return
	}
	deleted := db.Delete(&attempt)
	if deleted.Error != nil {
		fail(w, r, "consume login attempt")
		return
	}
	if deleted.RowsAffected != 1 {
		redirectError(w, r, "expired")
		return
	}
	setCookie(w, attemptCookie, "", 0)
	if query.Has("error") || len(query["code"]) != 1 || query.Get("code") == "" {
		redirectError(w, r, "provider")
		return
	}

	ctx := oidc.ClientContext(r.Context(), s.client)
	oauthToken, err := s.oauth.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(attempt.Verifier))
	if err != nil {
		redirectError(w, r, "provider")
		return
	}
	raw, _ := oauthToken.Extra("id_token").(string)
	token, err := s.verifier.Verify(ctx, raw)
	if err != nil || token.Issuer != s.issuer || token.Subject == "" || len(token.Subject) > 255 {
		redirectError(w, r, "provider")
		return
	}
	var claims identityClaims
	if err := token.Claims(&claims); err != nil ||
		subtle.ConstantTimeCompare([]byte(attempt.Nonce), []byte(claims.Nonce)) != 1 ||
		((len(token.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != s.oauth.ClientID) {
		redirectError(w, r, "provider")
		return
	}

	user, err := s.account(db, token.Subject, claims)
	switch {
	case errors.Is(err, errAccessDenied):
		redirectError(w, r, "denied")
		return
	case err != nil:
		fail(w, r, "resolve account")
		return
	}
	if user.AccessResetAt != nil && !attempt.CreatedAt.After(*user.AccessResetAt) {
		redirectError(w, r, "expired")
		return
	}
	if err := s.access.ReconcileGroups(r.Context(), user, claims.Groups, attempt.CreatedAt, token.Expiry); err != nil {
		if errors.Is(err, access.ErrDenied) || errors.Is(err, access.ErrNotFound) {
			redirectError(w, r, "denied")
		} else {
			fail(w, r, "reconcile access")
		}
		return
	}
	sessionToken := rand.Text()
	managementID, err := uuid.NewRandom()
	if err != nil {
		fail(w, r, "create browser login identity")
		return
	}
	session := model.BrowserSession{
		TokenDigest:    digest(sessionToken),
		ManagementID:   &managementID,
		UserID:         user.ID,
		SessionVersion: user.SessionVersion,
		ExpiresAt:      time.Now().Add(sessionTTL),
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		// Serialize login replacement with private management admission and
		// account suspension. No provider or network operation under the lock.
		if err := model.LockAccessPolicy(tx); err != nil {
			return err
		}
		var current model.User
		if err := tx.Select("id", "session_version", "access_reset_at").Take(&current, "id = ? AND issuer = ? AND session_version = ? AND suspended = ?", user.ID, s.issuer, user.SessionVersion, false).Error; err != nil {
			return err
		}
		if current.AccessResetAt != nil && !attempt.CreatedAt.After(*current.AccessResetAt) {
			return errAccessDenied
		}
		prune := tx.Where("expires_at <= ?", time.Now())
		if tx.Dialector.Name() == "postgres" {
			prune = tx.Where("expires_at <= clock_timestamp()")
		}
		if err := prune.Delete(&model.BrowserSession{}).Error; err != nil {
			return err
		}
		if err := deleteSession(tx, r); err != nil {
			return err
		}
		return tx.Create(&session).Error
	}); err != nil {
		fail(w, r, "create browser session")
		return
	}
	setCookie(w, sessionCookie, sessionToken, sessionTTL)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Service) account(db *gorm.DB, subject string, claims identityClaims) (model.User, error) {
	var user model.User
	identity := db.Where("issuer = ? AND subject = ?", s.issuer, subject).Session(&gorm.Session{})
	err := identity.Take(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if !claims.EmailVerified || !s.allowed[strings.ToLower(claims.Email)] {
			return model.User{}, errAccessDenied
		}
		initial := model.User{ID: model.ID(), Issuer: s.issuer, Subject: subject, Email: claims.Email}
		if err := db.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "issuer"}, {Name: "subject"}},
			DoNothing: true,
		}).Create(&initial).Error; err != nil {
			return model.User{}, err
		}
		err = identity.Take(&user).Error
	}
	if err != nil {
		return model.User{}, err
	}
	if user.Suspended {
		return model.User{}, errAccessDenied
	}
	if claims.EmailVerified && claims.Email != "" && claims.Email != user.Email {
		if err := db.Model(&user).Update("email", claims.Email).Error; err != nil {
			return model.User{}, err
		}
	}
	return user, nil
}

func (s *Service) currentUser(r *http.Request) (model.User, error) {
	user, _, err := s.currentLogin(r)
	return user, err
}

func (s *Service) currentLogin(r *http.Request) (model.User, model.BrowserSession, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return model.User{}, model.BrowserSession{}, gorm.ErrRecordNotFound
	}
	db := s.db.WithContext(r.Context())
	var session model.BrowserSession
	if err := db.Where("token_digest = ? AND expires_at > ?", digest(cookie.Value), time.Now()).Take(&session).Error; err != nil {
		return model.User{}, model.BrowserSession{}, err
	}
	var user model.User
	err = db.Where("id = ? AND issuer = ? AND session_version = ? AND suspended = ?",
		session.UserID, s.issuer, session.SessionVersion, false).Take(&user).Error
	return user, session, err
}

func (s *Service) status(w http.ResponseWriter, r *http.Request) {
	status := sessionStatus{Mode: "oidc"}
	user, err := s.currentUser(r)
	switch {
	case err == nil:
		grants, err := s.access.ForUser(r.Context(), user.ID)
		if errors.Is(err, access.ErrNotFound) {
			break
		}
		if err != nil {
			http.Error(w, "Unable to check team access.", http.StatusServiceUnavailable)
			return
		}
		status.User = &sessionUser{ID: user.ID.String(), Email: user.Email, Access: grants}
	case !errors.Is(err, gorm.ErrRecordNotFound):
		http.Error(w, "Unable to check sign-in status.", http.StatusServiceUnavailable)
		return
	}
	writeStatus(w, status)
}

func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	db := s.db.WithContext(r.Context())
	if err := db.Transaction(func(tx *gorm.DB) error {
		// A logout that commits before the private journal admission must
		// invalidate the attested login inside that admission transaction.
		if err := model.LockAccessPolicy(tx); err != nil {
			return err
		}
		if err := deleteSession(tx, r); err != nil {
			return err
		}
		if cookie, err := r.Cookie(attemptCookie); err == nil {
			return tx.Delete(&model.LoginAttempt{TokenDigest: digest(cookie.Value)}).Error
		}
		return nil
	}); err != nil {
		fail(w, r, "sign out")
		return
	}
	setCookie(w, sessionCookie, "", 0)
	setCookie(w, attemptCookie, "", 0)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func deleteSession(db *gorm.DB, r *http.Request) error {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	return db.Delete(&model.BrowserSession{TokenDigest: digest(cookie.Value)}).Error
}

func DevelopmentStatus(w http.ResponseWriter, _ *http.Request) {
	writeStatus(w, sessionStatus{Mode: "development"})
}

type sessionStatus struct {
	Mode string       `json:"mode"`
	User *sessionUser `json:"user"`
}

type sessionUser struct {
	ID     string               `json:"id"`
	Email  string               `json:"email"`
	Access access.AccountAccess `json:"access"`
}

func writeStatus(w http.ResponseWriter, status sessionStatus) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

func setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	cookie := &http.Cookie{
		Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(ttl.Seconds()),
	}
	if ttl == 0 {
		cookie.MaxAge = -1
	}
	http.SetCookie(w, cookie)
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func redirectError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/?auth="+code, http.StatusSeeOther)
}

func fail(w http.ResponseWriter, r *http.Request, operation string) {
	log.Printf("OIDC: could not %s", operation)
	redirectError(w, r, "unavailable")
}
