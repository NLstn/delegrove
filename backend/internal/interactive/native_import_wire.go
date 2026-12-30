package interactive

import (
	"bytes"
	"encoding/json"
	"strings"
)

// PrepareNativeImportBody converts a previously control-qualified exact
// native checkpoint to the pinned 2.2.0 import request. The only addition
// is the top-level location with the same fixed directory. It does not
// qualify history, grant authority or allow a caller-selected mount.
func PrepareNativeImportBody(canonical []byte, runtimeID, anchor, modelAlias, directory string) ([]byte, error) {
	if !nativeSessionID.MatchString(runtimeID) || !nativeMessageID.MatchString(anchor) || strings.HasPrefix(anchor, "msg_dg_") || !checkpointModelAlias.MatchString(modelAlias) || !checkpointDirectory(directory) {
		return nil, ErrCheckpointUnsupported
	}
	v, e := checkpointJSON(canonical)
	if e != nil {
		return nil, e
	}
	m, ok := checkpointObject(v, "info", "messages")
	if !ok {
		return nil, ErrCheckpointUnsupported
	}
	info, ok := checkpointObject(m["info"], "id", "projectID", "model", "cost", "tokens", "outcome", "time", "title", "location")
	if !ok || !checkpointEqual(info["id"], runtimeID) || !checkpointModel(info["model"], modelAlias) || !checkpointEqual(info["outcome"], "succeeded") {
		return nil, ErrCheckpointUnsupported
	}
	location, ok := checkpointObject(info["location"], "directory")
	if !ok || !checkpointEqual(location["directory"], directory) {
		return nil, ErrCheckpointUnsupported
	}
	messages, ok := checkpointArray(m["messages"], 3, maxCheckpointMessages)
	if !ok {
		return nil, ErrCheckpointUnsupported
	}
	last, ok := checkpointObject(messages[len(messages)-1], "id", "type", "time", "outcome")
	if !ok || !checkpointEqual(last["id"], anchor) || !checkpointEqual(last["type"], "idle") || !checkpointEqual(last["outcome"], "succeeded") {
		return nil, ErrCheckpointUnsupported
	}
	// The supplied bytes must be the exact canonical output from the
	// prior trusted qualification, not another equivalent JSON spelling.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if e = enc.Encode(m); e != nil || !bytes.Equal(bytes.TrimSuffix(buf.Bytes(), []byte("\n")), canonical) {
		clear(buf.Bytes())
		return nil, ErrCheckpointUnsupported
	}
	clear(buf.Bytes())
	buf.Reset()
	m["location"] = map[string]any{"directory": directory}
	if e = enc.Encode(m); e != nil || buf.Len() > NativeCheckpointLimit+8192 {
		clear(buf.Bytes())
		return nil, ErrCheckpointUnsupported
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
