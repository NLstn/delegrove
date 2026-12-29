package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type artifactDeniedResolver struct{}

func (artifactDeniedResolver) Current(context.Context, *gorm.DB, model.Scope, artifact.GitHubBinding) (artifact.RepositoryCredentialRef, error) {
	return artifact.RepositoryCredentialRef{}, artifact.ErrArtifactDenied
}
func (artifactDeniedResolver) Read(context.Context, model.Scope, artifact.RepositoryCredentialRef) (string, error) {
	return "", artifact.ErrArtifactDenied
}

func TestConfiguredArtifactReaderOptInAndProtectedKeyring(t *testing.T) {
	db, e := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal(e)
	}
	pool, e := db.DB()
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	path := ""
	t.Setenv(resultKeyringEnv, "/synthetic/keyring.json")
	if validateMode(true, "127.0.0.1:8080") == nil {
		t.Fatal("local mode accepted protected artifact configuration")
	}
	t.Setenv(resultKeyringEnv, "")
	get := func(name string) string {
		if name == resultKeyringEnv {
			return path
		}
		return ""
	}
	if store, close, e := configuredArtifactReader(db, nil, get); store != nil || e != nil {
		t.Fatal("disabled reader should not need credentials")
	} else {
		close()
	}
	path = filepath.Join(t.TempDir(), "keys.json")
	key := make([]byte, 32)
	_, e = rand.Read(key)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	data, e := json.Marshal(artifact.ResultKeyring{Active: "fixture", Keys: map[string][]byte{"fixture": key}})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(data)
	if e = os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	if s, close, e := configuredArtifactReader(db, nil, get); e == nil || s != nil {
		close()
		t.Fatal("reader without live credential authority accepted")
	}
	store, close, e := configuredArtifactReader(db, artifactDeniedResolver{}, get)
	if e != nil || store == nil {
		t.Fatal("explicit valid protected reader refused", e)
	}
	close()
	for _, mode := range []os.FileMode{0644, 0640} {
		if e = os.Chmod(path, mode); e != nil {
			t.Fatal(e)
		}
		if s, close, e := configuredArtifactReader(db, artifactDeniedResolver{}, get); e == nil || s != nil {
			close()
			t.Fatal("readable secret accepted")
		}
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, append(append([]byte{}, data...), []byte("{}")...), 0600); e != nil {
		t.Fatal(e)
	}
	if s, close, e := configuredArtifactReader(db, artifactDeniedResolver{}, get); e == nil || s != nil {
		close()
		t.Fatal("trailing data accepted")
	}
}
