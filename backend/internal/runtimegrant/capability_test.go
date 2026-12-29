package runtimegrant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/environment"
)

func TestPrivateRuntimeCapabilityDomains(t *testing.T) {
	scope := Scope{uuid.New(), uuid.New(), uuid.New(), uuid.New(), 1}
	now := time.Now().UTC()
	root := bytes.Repeat([]byte{27}, 32)
	keys, err := NewRuntimeCapabilityKeyring("current", map[string][]byte{"current": root})
	if err != nil {
		t.Fatal(err)
	}
	if keys.CheckDistinctRoots(map[string][]byte{"result": bytes.Repeat([]byte{27}, 32)}) == nil {
		t.Fatal("shared artifact root accepted")
	}
	if keys.CheckDistinctRoots(map[string][]byte{"result": bytes.Repeat([]byte{82}, 32)}) != nil {
		t.Fatal("distinct control root rejected")
	}
	if _, e := NewRuntimeCapabilityKeyring("current", map[string][]byte{"current": make([]byte, 32)}); e == nil {
		t.Fatal("zero root accepted")
	}
	if _, e := NewRuntimeCapabilityKeyring("current", map[string][]byte{"current": root, "other": root}); e == nil {
		t.Fatal("duplicate root accepted")
	}
	b := RuntimeBinding{Scope: scope, HolderID: uuid.New(), PodID: uuid.New(), Installation: "sha256:" + strings.Repeat("a", 64), InputDigest: strings.Repeat("b", 64), PhasePlanDigest: strings.Repeat("c", 64), CertificateDigest: strings.Repeat("d", 64), AccessEpoch: 1, Mode: environment.WorkspaceInteractiveV1}
	pin, err := keys.NewPin(b, now, now.Add(MaxLife))
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.SecretsForPin(pin, b, now)
	if err != nil || len(s.LocalCapability) != 43 || len(s.ServerPassword) != 43 || len(s.InteractiveBearer) != 43 {
		t.Fatal("capability derivation", err)
	}
	if err = keys.CheckInteractiveBearer(pin, b, now, s.InteractiveBearer); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{s.LocalCapability, s.ServerPassword, "", strings.Repeat("a", 43), s.InteractiveBearer + "="} {
		if keys.CheckInteractiveBearer(pin, b, now, bad) == nil {
			t.Fatal("wrong purpose accepted")
		}
	}
	repeated, err := keys.SecretsForPin(pin, b, now.Add(time.Second))
	if err != nil || repeated != s {
		t.Fatal("same persisted pin changed", err)
	}
	// Caller root mutation cannot change the copied keyring.
	root[0] ^= 1
	repeated, err = keys.SecretsForPin(pin, b, now)
	if err != nil || repeated != s {
		t.Fatal("root aliased caller slice", err)
	}
	p2, err := keys.NewPin(b, now, now.Add(MaxLife))
	if err != nil || p2.Generation == pin.Generation {
		t.Fatal("generation reused", err)
	}
	s2, err := keys.SecretsForPin(p2, b, now)
	if err != nil || s2 == s || keys.CheckInteractiveBearer(p2, b, now, s.InteractiveBearer) == nil {
		t.Fatal("old generation reused", err)
	}
	for name, mutate := range map[string]func(*RuntimeBinding){
		"owner":       func(x *RuntimeBinding) { x.Scope.OwnerID = uuid.New() },
		"team":        func(x *RuntimeBinding) { x.Scope.TeamID = uuid.New() },
		"session":     func(x *RuntimeBinding) { x.Scope.SessionID = uuid.New() },
		"execution":   func(x *RuntimeBinding) { x.Scope.ExecutionID = uuid.New() },
		"fence":       func(x *RuntimeBinding) { x.Scope.Fence++ },
		"holder":      func(x *RuntimeBinding) { x.HolderID = uuid.New() },
		"pod":         func(x *RuntimeBinding) { x.PodID = uuid.New() },
		"binding":     func(x *RuntimeBinding) { x.Installation = "sha256:" + strings.Repeat("e", 64) },
		"input":       func(x *RuntimeBinding) { x.InputDigest = strings.Repeat("e", 64) },
		"plan":        func(x *RuntimeBinding) { x.PhasePlanDigest = strings.Repeat("e", 64) },
		"certificate": func(x *RuntimeBinding) { x.CertificateDigest = strings.Repeat("e", 64) },
		"epoch":       func(x *RuntimeBinding) { x.AccessEpoch++ },
		"mode":        func(x *RuntimeBinding) { x.Mode = "" },
	} {
		t.Run(name, func(t *testing.T) {
			other := b
			mutate(&other)
			if keys.CheckInteractiveBearer(pin, other, now, s.InteractiveBearer) == nil {
				t.Fatal("foreign live binding")
			}
			changed := pin
			changed.Binding = other
			if keys.CheckInteractiveBearer(changed, other, now, s.InteractiveBearer) == nil {
				t.Fatal("tampered immutable pin accepted")
			}
		})
	}
	for _, mutate := range []func(*RuntimeGrantPin){func(p *RuntimeGrantPin) { p.ExpiresMillis-- }, func(p *RuntimeGrantPin) { p.IssuedMillis-- }, func(p *RuntimeGrantPin) { p.Generation = uuid.New() }, func(p *RuntimeGrantPin) { p.KeyID = "bad" }} {
		p := pin
		mutate(&p)
		if keys.CheckInteractiveBearer(p, b, now, s.InteractiveBearer) == nil {
			t.Fatal("tampered pin accepted")
		}
	}
	if keys.CheckInteractiveBearer(pin, b, now.Add(MaxLife), s.InteractiveBearer) == nil {
		t.Fatal("expired bearer")
	}
	// The same historical canaries remain available exclusively for
	// stopped artifact redaction, even though the bearer is expired.
	if _, e := keys.SecretsForPin(pin, b, now.Add(MaxLife)); e == nil {
		t.Fatal("expired runtime material served")
	}
	retained, e := keys.StoppedArtifactCanaries(pin)
	if e != nil || len(retained) != 4 {
		t.Fatal("historical canaries unavailable", e)
	}
	for i, c := range s.Canaries() {
		if !bytes.Equal(c, retained[i]) {
			t.Fatal("historical canary changed")
		}
	}
	historicalRetired, e := NewRuntimeCapabilityKeyring("other", map[string][]byte{"other": bytes.Repeat([]byte{92}, 32)})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = historicalRetired.StoppedArtifactCanaries(pin); e == nil {
		t.Fatal("retired historical key accepted")
	}
	if keys.CheckInteractiveBearer(pin, b, now.Add(-time.Millisecond), s.InteractiveBearer) == nil {
		t.Fatal("premature bearer")
	}
	if _, e := keys.NewPin(b, now, now.Add(MaxLife+time.Millisecond)); e == nil {
		t.Fatal("unbounded grant")
	}
	if _, e := keys.NewPin(b, now, now); e == nil {
		t.Fatal("zero lifetime")
	}
	legacy := b
	legacy.Mode = ""
	if _, e := keys.NewPin(legacy, now, now.Add(time.Minute)); e == nil {
		t.Fatal("one-shot grant minted")
	}
	rotated, e := NewRuntimeCapabilityKeyring("next", map[string][]byte{"current": bytes.Repeat([]byte{27}, 32), "next": bytes.Repeat([]byte{28}, 32)})
	if e != nil || rotated.CheckInteractiveBearer(pin, b, now, s.InteractiveBearer) != nil {
		t.Fatal("retained key failed", e)
	}
	retired, e := NewRuntimeCapabilityKeyring("next", map[string][]byte{"next": bytes.Repeat([]byte{28}, 32)})
	if e != nil || retired.CheckInteractiveBearer(pin, b, now, s.InteractiveBearer) == nil {
		t.Fatal("retired key accepted", e)
	}
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range s.Canaries() {
		if bytes.Contains(raw, secret) || strings.Contains(fmt.Sprintf("%+v %#v", s, s), string(secret)) {
			t.Fatal("generic formatting leaked private capabilities")
		}
	}
	if len(s.Canaries()) != 4 || string(s.Canaries()[2]) != "opencode:"+s.ServerPassword {
		t.Fatal("missing Basic preimage")
	}
}
