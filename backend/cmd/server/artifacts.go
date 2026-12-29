package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	environment "github.com/nlstn/delegrove/backend/internal/environment"
	"gorm.io/gorm"
)

const resultKeyringEnv = "ARTIFACT_RESULT_KEYRING_FILE"

// An explicit trusted operator mount enables only authenticated artifact
// reads. The browser never supplies key material, upstream credentials or
// provider URLs. The resolver is the existing broker's current, scoped
// GitHub authority, so revocation and expiry must be checked on each read.
func configuredArtifactReader(db *gorm.DB, credentials artifact.RepositoryCredentials, get func(string) string) (*artifact.ResultStore, func(), error) {
	path := get(resultKeyringEnv)
	noop := func() {}
	if path == "" {
		return nil, noop, nil
	}
	invalid := errors.New("retained artifact access requires an explicit protected result keyring and configured credential broker")
	if credentials == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, noop, invalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, noop, invalid
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() < 1 || st.Size() > 16<<10 {
		return nil, noop, invalid
	}
	raw, e := io.ReadAll(io.LimitReader(f, (16<<10)+1))
	if e != nil || len(raw) > 16<<10 {
		return nil, noop, invalid
	}
	defer clear(raw)
	keys, e := environment.DecodeStrict[artifact.ResultKeyring](bytes.NewReader(raw))
	if e != nil {
		return nil, noop, invalid
	}
	defer func() {
		for _, key := range keys.Keys {
			clear(key)
		}
	}()
	github := artifact.NewGitHubMaterializer()
	result, e := artifact.NewResultStore(db, keys, github, credentials, artifact.DefaultResultConfig())
	if e != nil {
		github.Close()
		return nil, noop, invalid
	}
	return result, github.Close, nil
}
