package interactivewire

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

func TestPrivateSuspendCaptureCanonicalBound(t *testing.T) {
	request := SuspendCapture{RequestID: uuid.New(), CheckpointID: uuid.New(), Export: bytes.Repeat([]byte("x"), interactive.NativeCheckpointLimit)}
	raw, e := json.Marshal(Bound{SessionID: "ses_fixture", Request: request})
	if e != nil || len(raw) <= MaxBody || len(raw) > MaxCaptureBody {
		t.Fatal("capture route limit wrong", e)
	}
	payload := &SuspendCapture{}
	bound := Bound{Request: payload}
	if DecodeCanonical(bytes.NewReader(raw), &bound) == nil {
		t.Fatal("ordinary cap broadened")
	}
	if e = DecodeCaptureCanonical(bytes.NewReader(raw), &bound); e != nil || !bound.Valid() || !payload.Valid() || !bytes.Equal(payload.Export, request.Export) {
		t.Fatal("max bounded request refused", e)
	}
	if DecodeCaptureCanonical(bytes.NewReader(raw), &Bound{Request: &Empty{}}) == nil {
		t.Fatal("capture decoder accepted noncapture type")
	}
	for _, bad := range [][]byte{
		append(bytes.Clone(raw), byte(' ')),
		bytes.Replace(raw, []byte(`"requestId":`), []byte(`"RequestId":`), 1),
		bytes.Replace(raw, []byte(`"export":`), []byte(`"export":"eA==","export":`), 1),
		bytes.Repeat([]byte("x"), MaxCaptureBody+1),
	} {
		dst := Bound{Request: &SuspendCapture{}}
		if DecodeCaptureCanonical(bytes.NewReader(bad), &dst) == nil {
			t.Fatal("noncanonical or oversized capture passed")
		}
	}
	request.Export = append(request.Export, 'x')
	if request.Valid() {
		t.Fatal("oversized raw export accepted")
	}
}
