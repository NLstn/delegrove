package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
)

// exportCheckpoint is the observed pinned 2.2.0 experimental export
// endpoint (the CLI's session export invokes the same fixed GET). No shell,
// extra CLI process, file, URL supplied by the workload, or model request.
// Its untrusted bytes are bounded and later independently qualified by
// control; HTTP success alone does not establish a safe checkpoint.
func (s *openCodeServerSession) exportCheckpoint(ctx context.Context) ([]byte, error) {
	if s == nil || s.client == nil || !validOpenCodeID(s.id, "ses_") {
		return nil, errOpenCodeProtocol
	}
	ctx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	res, e := s.client.request(ctx, http.MethodGet, "/api/experimental/session/"+s.id+"/export", nil)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !openCodeContentType(res, "application/json") || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > int64(interactive.NativeCheckpointLimit+128) {
		return nil, errOpenCodeProtocol
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, interactive.NativeCheckpointLimit+129))
	if e != nil || len(raw) == 0 || len(raw) > interactive.NativeCheckpointLimit+128 {
		clear(raw)
		return nil, errOpenCodeProtocol
	}
	defer clear(raw)
	return unwrapNativeCheckpoint(raw)
}

// Pinned server returns exactly {"data": <export>}; CLI unwraps it.
// Reject duplicate/unknown wrapper fields, trailing values and oversized
// data without normalizing or altering the untrusted inner JSON.
func unwrapNativeCheckpoint(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > interactive.NativeCheckpointLimit+128 {
		return nil, errOpenCodeProtocol
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return nil, errOpenCodeProtocol
	}
	field, e := d.Token()
	if e != nil || field != "data" {
		return nil, errOpenCodeProtocol
	}
	var data json.RawMessage
	if e = d.Decode(&data); e != nil || len(data) == 0 || len(data) > interactive.NativeCheckpointLimit || data[0] != '{' {
		clear(data)
		return nil, errOpenCodeProtocol
	}
	tok, e = d.Token()
	if e != nil || tok != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		clear(data)
		return nil, errOpenCodeProtocol
	}
	return data, nil
}
