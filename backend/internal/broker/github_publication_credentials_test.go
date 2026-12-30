package broker

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestGitHubPublicationPolicyAndSeparateCredentialResolver(t *testing.T) {
	f := makeGitHubBrokerFixture(t)
	ctx := t.Context()
	source := f.a.binding
	write := source
	write.AppID, write.InstallationID = 19, 303
	scope := f.f.alice
	pub := Binding{Provider: "github-publication-app", Name: "github-publisher", Label: "GitHub draft publication", Audience: "https://api.github.com", Mappings: []Mapping{{OwnerID: scope.Owner, TeamID: scope.Team, Subject: "1", GitHubRepositories: []artifact.GitHubBinding{write}}}}
	policy := f.policy
	policy.Bindings = append(append([]Binding(nil), policy.Bindings...), pub)
	if e := policy.validate(); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*Binding){
		func(b *Binding) { b.Mappings[0].GitHubRepositories[0].AppID = source.AppID },
		func(b *Binding) { b.Mappings[0].GitHubRepositories[0].InstallationID = source.InstallationID },
		func(b *Binding) { b.Mappings[0].GitHubRepositories[0].RepositoryID++ },
		func(b *Binding) { b.Mappings[0].GitHubRepositories[0].Branch = "other" },
		func(b *Binding) { b.Mappings[0].TeamID = f.f.bob.Team },
		func(b *Binding) { b.MCPBinding = "generic-proxy" },
		func(b *Binding) { b.Operations = map[string]string{"write": "/issue"} },
		func(b *Binding) { b.Audience = "https://foreign.example.test" },
	} {
		c := pub
		c.Mappings = append([]Mapping(nil), pub.Mappings...)
		c.Mappings[0].GitHubRepositories = append([]artifact.GitHubBinding(nil), write)
		mutate(&c)
		p := f.policy
		p.Bindings = append(append([]Binding(nil), p.Bindings...), c)
		if e := p.validate(); !errors.Is(e, ErrInvalid) {
			t.Fatal("unpaired publication policy accepted", e)
		}
	}
	if e := (Policy{Bindings: []Binding{pub}}).validate(); !errors.Is(e, ErrInvalid) {
		t.Fatal("publication without source mapping accepted", e)
	}
	duplicate := pub
	duplicate.Name = "other-publisher"
	if e := (Policy{Bindings: append(append([]Binding(nil), policy.Bindings...), duplicate)}).validate(); !errors.Is(e, ErrInvalid) {
		t.Fatal("duplicate publication mapping accepted", e)
	}

	b, e := newBroker(f.f.db, f.f.secretStore(), policy, f.f.b.http.Transport)
	if e != nil {
		t.Fatal(e)
	}
	b.github = f.f.b.github
	f.f.b = b
	if _, e = b.Put(ctx, scope, pub.Name, 0, githubAliceToken); !errors.Is(e, ErrIdentity) {
		t.Fatal("source token accepted as publisher", e)
	}
	if _, e = b.Put(ctx, scope, "github-personal", 0, githubPublicationToken); !errors.Is(e, ErrIdentity) {
		t.Fatal("write token accepted as source", e)
	}
	f.mode.Store("read-only-user")
	if _, e = b.Put(ctx, scope, pub.Name, 0, githubPublicationToken); !errors.Is(e, ErrIdentity) {
		t.Fatal("read-only user accepted as publisher", e)
	}
	f.mode.Store("write-permission")
	if _, e = b.Put(ctx, scope, pub.Name, 0, githubPublicationToken); !errors.Is(e, ErrIdentity) {
		t.Fatal("broadened write App accepted", e)
	}
	f.mode.Store("")
	f.put(t, scope, 0, githubAliceToken)
	view, e := b.Put(ctx, scope, pub.Name, 0, githubPublicationToken)
	if e != nil || view.State != "connected" {
		t.Fatal("independent publication enrollment failed", e)
	}
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), githubPublicationToken) || strings.Contains(string(raw), "installationId") {
		t.Fatal("credential reference exposed")
	}
	if _, e = b.Test(ctx, scope, pub.Name, 1); e != nil {
		t.Fatal(e)
	}
	resolver := b.GitHubPublicationCredentials()
	var writeRef, readRef artifact.RepositoryCredentialRef
	e = b.tx(ctx, scope, func(tx *gorm.DB) error {
		var got artifact.GitHubBinding
		got, writeRef, e = resolver.Current(ctx, tx, scope, source)
		if e != nil || got != write {
			t.Fatal("wrong write selection", got, e)
		}
		readRef, e = b.GitHubCredentials().Current(ctx, tx, scope, source)
		if e != nil || writeRef == readRef {
			t.Fatal("source and write refs not separated", e)
		}
		if _, e = b.GitHubCredentials().Current(ctx, tx, scope, write); !errors.Is(e, ErrDenied) {
			t.Fatal("source resolver selected write mapping", e)
		}
		if _, a, e := resolver.Current(ctx, tx, scope, write); !errors.Is(e, ErrDenied) || a.ConnectionID != (artifact.RepositoryCredentialRef{}).ConnectionID {
			t.Fatal("provider binding accepted as source", e)
		}
		a, e := b.policy.approval(scope, pub.Name)
		if e != nil || grantOperationApproved(a, "write", "") || grantOperationApproved(a, jiraIssueOperation, "TEST-1") {
			t.Fatal("publication became generic grant", e)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	before := f.f.v.readCount()
	for _, denied := range []struct {
		scope   model.Scope
		binding artifact.GitHubBinding
		ref     artifact.RepositoryCredentialRef
	}{
		{scope, write, readRef}, {scope, source, writeRef}, {f.f.bob, write, writeRef},
	} {
		if token, e := resolver.Read(ctx, denied.scope, denied.binding, denied.ref); !errors.Is(e, ErrDenied) || token != "" {
			t.Fatal("wrong write scope or ref resolved", e)
		}
	}
	if token, e := b.GitHubCredentials().Read(ctx, scope, writeRef); !errors.Is(e, ErrDenied) || token != "" {
		t.Fatal("write token accessible through source resolver", e)
	}
	if f.f.v.readCount() != before {
		t.Fatal("denied reads touched vault")
	}
	if token, e := resolver.Read(ctx, scope, write, writeRef); e != nil || token != githubPublicationToken {
		t.Fatal("correct write reference failed", e)
	}
	// Rotation invalidates the old write reference even if the same token
	// was supplied again. Disconnection during the vault read must fail after
	// retrieval, before the value can be used by the caller.
	if _, e = b.Put(ctx, scope, pub.Name, 1, githubPublicationToken); e != nil {
		t.Fatal(e)
	}
	before = f.f.v.readCount()
	if token, e := resolver.Read(ctx, scope, write, writeRef); !errors.Is(e, ErrDenied) || token != "" || f.f.v.readCount() != before {
		t.Fatal("old publication generation remained readable", e)
	}
	e = b.tx(ctx, scope, func(tx *gorm.DB) error {
		_, writeRef, e = resolver.Current(ctx, tx, scope, source)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	f.f.v.onRead(func() {
		if _, e := b.Disconnect(ctx, scope, "github-personal", 1); e != nil {
			t.Error(e)
		}
	})
	if token, e := resolver.Read(ctx, scope, write, writeRef); !errors.Is(e, ErrDenied) || token != "" {
		t.Fatal("source disconnection during vault read leaked token", e)
	}
	before = f.f.v.readCount()
	if token, e := resolver.Read(ctx, scope, write, writeRef); !errors.Is(e, ErrDenied) || token != "" || f.f.v.readCount() != before {
		t.Fatal("disconnected source still allowed publication", e)
	}
	if f.unexpected.Load() != 0 {
		t.Fatal("unexpected provider call")
	}
}
