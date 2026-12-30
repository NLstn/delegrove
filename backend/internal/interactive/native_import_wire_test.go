package interactive

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestNativeImportBodyExactCanonicalProjection(t *testing.T) {
	x, v, c := checkpointFixture()
	canonical, e := QualifyNativeCheckpoint(cpJSON(t, v), x, c)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(canonical)
	body, e := PrepareNativeImportBody(canonical, x.RuntimeID, x.Anchor, x.ModelAlias, x.WorkspaceDirectory)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(body)
	var before, after map[string]any
	if json.Unmarshal(canonical, &before) != nil || json.Unmarshal(body, &after) != nil {
		t.Fatal("invalid import projection")
	}
	if !reflect.DeepEqual(after["location"], map[string]any{"directory": x.WorkspaceDirectory}) {
		t.Fatal("wrong fixed import location")
	}
	delete(after, "location")
	if !reflect.DeepEqual(before, after) {
		t.Fatal("import projection changed qualified history")
	}
	for name, args := range map[string][4]string{
		"foreign native":  {"ses_other", x.Anchor, x.ModelAlias, x.WorkspaceDirectory},
		"foreign anchor":  {x.RuntimeID, "msg_other", x.ModelAlias, x.WorkspaceDirectory},
		"different model": {x.RuntimeID, x.Anchor, "other", x.WorkspaceDirectory},
		"moved workspace": {x.RuntimeID, x.Anchor, x.ModelAlias, "/other/source"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := PrepareNativeImportBody(canonical, args[0], args[1], args[2], args[3]); e == nil {
				t.Fatal("changed projection accepted")
			}
		})
	}
	for name, raw := range map[string][]byte{
		"duplicate envelope": append(bytes.Clone(canonical[:len(canonical)-1]), []byte(`,"info":{}}`)...),
		"unknown location":   append(bytes.Clone(canonical[:len(canonical)-1]), []byte(`,"location":{"directory":"/evil"}}`)...),
		"noncanonical":       append([]byte(" "), canonical...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := PrepareNativeImportBody(raw, x.RuntimeID, x.Anchor, x.ModelAlias, x.WorkspaceDirectory); e == nil {
				t.Fatal("noncanonical checkpoint accepted")
			}
		})
	}
}
