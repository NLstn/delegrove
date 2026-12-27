package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/google/uuid"
)

// Store is intentionally private to the trusted broker boundary. A secret is
// written once to a random generation path; reads check that exact version.
type Store interface {
	Binding() string
	Put(context.Context, uuid.UUID, string) error
	Read(context.Context, uuid.UUID) (string, error)
	Delete(context.Context, uuid.UUID) error
}

type KV2 struct {
	base, mount string
	token       func() (string, error)
	http        *http.Client
}

func NewKV2(base, mount, tokenFile string) (*KV2, error) {
	return NewKV2WithRoots(base, mount, tokenFile, nil)
}

// NewKV2WithRoots validates TLS using the operator-provisioned CA pool.
func NewKV2WithRoots(base, mount, tokenFile string, roots *x509.CertPool) (*KV2, error) {
	if tokenFile == "" {
		return nil, ErrInvalid
	}
	return newKV2(base, mount, func() (string, error) {
		f, e := os.Open(tokenFile)
		if e != nil {
			return "", ErrUnavailable
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return "", ErrUnavailable
		}
		b, e := io.ReadAll(io.LimitReader(f, 4097))
		if e != nil || len(b) > 4096 {
			return "", ErrUnavailable
		}
		t := strings.TrimSpace(string(b))
		if !validSecret(t) {
			return "", ErrUnavailable
		}
		return t, nil
	}, trustedTransport(roots))
}
func newKV2(base, mount string, token func() (string, error), transport http.RoundTripper) (*KV2, error) {
	if !origin(base) || !namePattern.MatchString(mount) || token == nil {
		return nil, ErrInvalid
	}
	return &KV2{base: base, mount: mount, token: token, http: client(transport)}, nil
}
func (v *KV2) call(ctx context.Context, method, kind string, id uuid.UUID, data []byte) (*http.Response, error) {
	if id == uuid.Nil {
		return nil, ErrInvalid
	}
	token, e := v.token()
	if e != nil || !validSecret(token) {
		return nil, ErrUnavailable
	}
	endpoint := v.base + "/v1/" + v.mount + "/" + kind + "/delegrove/connections/" + id.String()
	if method == http.MethodGet {
		endpoint += "?version=1"
	}
	req, e := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(data))
	if e != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, e := v.http.Do(req)
	if e != nil {
		return nil, ErrUnavailable
	}
	return res, nil
}
func (v *KV2) Put(ctx context.Context, id uuid.UUID, secret string) error {
	if !validSecret(secret) {
		return ErrInvalid
	}
	payload, e := json.Marshal(map[string]any{"options": map[string]int{"cas": 0}, "data": map[string]string{"credential": secret}})
	if e != nil {
		return ErrUnavailable
	}
	res, e := v.call(ctx, http.MethodPost, "data", id, payload)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		return ErrUnavailable
	}
	// The fresh random key with CAS=0 must be version 1. Verify the exact
	// version and value via read before a generation can become active.
	stored, e := v.Read(ctx, id)
	if e != nil || stored != secret {
		return ErrUnavailable
	}
	return nil
}
func (v *KV2) Read(ctx context.Context, id uuid.UUID) (string, error) {
	res, e := v.call(ctx, http.MethodGet, "data", id, nil)
	if e != nil {
		return "", e
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", ErrUnavailable
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil || len(b) > 65536 {
		return "", ErrUnavailable
	}
	var out struct {
		Data struct {
			Data     map[string]string `json:"data"`
			Metadata struct {
				Version      int64  `json:"version"`
				Destroyed    bool   `json:"destroyed"`
				DeletionTime string `json:"deletion_time"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if e = json.Unmarshal(b, &out); e != nil || out.Data.Metadata.Version != 1 || out.Data.Metadata.Destroyed || out.Data.Metadata.DeletionTime != "" || len(out.Data.Data) != 1 || !validSecret(out.Data.Data["credential"]) {
		return "", ErrUnavailable
	}
	return out.Data.Data["credential"], nil
}
func (v *KV2) Delete(ctx context.Context, id uuid.UUID) error {
	res, e := v.call(ctx, http.MethodDelete, "metadata", id, nil)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent && res.StatusCode != http.StatusNotFound {
		return ErrUnavailable
	}
	return nil
}

func (v *KV2) Binding() string {
	sum := sha256.Sum256([]byte("kv2|" + v.base + "|" + v.mount + "|delegrove/connections"))
	return hex.EncodeToString(sum[:])
}
