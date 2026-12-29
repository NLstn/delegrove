package runner

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestPrivateOpenCodeReadPermissionProjection(t *testing.T) {
	canary := "synthetic-local-capability-1234567"
	canaries := [][]byte{[]byte(canary)}
	p := openCodePending{id: "per_fixture", action: "read", resources: []string{"marker.txt", "src/nested/hello world.go", "docs/Übersicht.md"}}
	got, e := projectOpenCodeReadPermission(p, canaries)
	if e != nil || got.runtimeID != p.id || !reflect.DeepEqual(got.resources, p.resources) {
		t.Fatal("qualified relative resource lost", e)
	}
	got.resources[0] = "changed"
	if p.resources[0] != "marker.txt" {
		t.Fatal("projection aliased raw source slice")
	}
	for _, bad := range []struct {
		name, action, id string
		resources        []string
	}{
		{"wildcard", "read", p.id, []string{"*"}},
		{"glob", "read", p.id, []string{"src/*.go"}},
		{"absolute", "read", p.id, []string{"/workspace/source/marker.txt"}},
		{"parent", "read", p.id, []string{"../secret"}},
		{"dot", "read", p.id, []string{"src/./file"}},
		{"root", "read", p.id, []string{"."}},
		{"empty", "read", p.id, nil},
		{"dup", "read", p.id, []string{"marker.txt", "marker.txt"}},
		{"backslash", "read", p.id, []string{"dir\\file"}},
		{"uri", "read", p.id, []string{"https://example.test/x"}},
		{"shell", "bash", p.id, []string{"go test ./..."}},
		{"unknown-action", "edit", p.id, []string{"marker.txt"}},
		{"invalid-id", "read", "per_../foo", []string{"marker.txt"}},
		{"control", "read", p.id, []string{"bad\nname"}},
		{"bidi", "read", p.id, []string{"bad\u202ename"}},
		{"edge-space", "read", p.id, []string{"foo/ bar"}},
		{"raw-canary", "read", p.id, []string{"file-" + canary}},
		{"encoded-canary", "read", p.id, []string{"file-" + base64.RawURLEncoding.EncodeToString([]byte(canary))}},
		{"large", "read", p.id, []string{strings.Repeat("x", 513)}},
		{"deep", "read", p.id, []string{strings.Repeat("a/", 33) + "b"}},
		{"many", "read", p.id, make([]string, 17)},
	} {
		t.Run(bad.name, func(t *testing.T) {
			got, e := projectOpenCodeReadPermission(openCodePending{id: bad.id, action: bad.action, resources: bad.resources}, canaries)
			if !errors.Is(e, errOpenCodePermissionUnprojectable) || got.runtimeID != "" || len(got.resources) != 0 {
				t.Fatal("unsafe request was partially projected")
			}
		})
	}
	if _, e := projectOpenCodeReadPermission(p, nil); e == nil {
		t.Fatal("missing trusted canaries accepted")
	}
}
