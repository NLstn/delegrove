package interactivewire

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

const NativeResumeAckPath = "/internal/interactive/v1/native-resume-ack"
const MaxNativeResumeAckBody = ((interactive.NativeCheckpointLimit+2)/3)*4 + 8192

// NativeResumeAck carries the exact received header and footer plus the
// independently observed native re-export. It is not a request to
// create a native binding, replay a prompt or admit inference.
type NativeResumeAck struct {
	Header   NativeResumeHeader `json:"header"`
	Footer   NativeResumeFooter `json:"footer"`
	ReExport []byte             `json:"reExport"`
}

func (NativeResumeAck) String() string   { return "[private native import acknowledgement]" }
func (NativeResumeAck) GoString() string { return "[private native import acknowledgement]" }
func (a NativeResumeAck) Valid() bool {
	return a.Header.Valid() && a.Footer.ValidFor(a.Header) && len(a.ReExport) > 0 && len(a.ReExport) <= interactive.NativeCheckpointLimit
}
func DecodeNativeResumeAckCanonical(r io.Reader, dst *NativeResumeAck) error {
	if dst == nil {
		return ErrInvalid
	}
	if e := decodeCanonical(r, dst, MaxNativeResumeAckBody); e != nil || !dst.Valid() {
		clear(dst.ReExport)
		*dst = NativeResumeAck{}
		return ErrInvalid
	}
	return nil
}

type NativeResumeAckReceipt struct {
	DeliveryID     uuid.UUID `json:"deliveryId"`
	ImportTag      string    `json:"importTag"`
	ImportedMillis int64     `json:"importedMillis"`
}

func (r NativeResumeAckReceipt) Valid() bool {
	return r.DeliveryID != uuid.Nil && resumeDigest(r.ImportTag) && r.ImportedMillis > 0
}
func (r NativeResumeAckReceipt) ValidFor(a NativeResumeAck) bool {
	return r.Valid() && r.DeliveryID == a.Header.DeliveryID && r.ImportedMillis < a.Footer.ConfirmByMillis
}

// AcknowledgeNativeResume is a distinct one-attempt private bridge call,
// only after successful full frame decoding on this client and actual
// native import/re-export by the caller. A lost ACK is not retried.
func (c *Client) AcknowledgeNativeResume(ctx context.Context, a NativeResumeAck) (NativeResumeAckReceipt, error) {
	var zero NativeResumeAckReceipt
	if c == nil || c.http == nil || c.resumeAttempt == nil || c.sessionID != "" || !a.Valid() || time.Now().UnixMilli() >= a.Footer.ConfirmByMillis {
		return zero, ErrInvalid
	}
	attempt := c.resumeAttempt
	attempt.mu.Lock()
	exact := attempt.received && attempt.header == a.Header && attempt.footer == a.Footer
	attempt.mu.Unlock()
	if !exact || !attempt.ackUsed.CompareAndSwap(false, true) {
		return zero, ErrInvalid
	}
	raw, e := json.Marshal(a)
	defer clear(raw)
	if e != nil || len(raw) > MaxNativeResumeAckBody {
		return zero, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+NativeResumeAckPath, bytes.NewReader(raw))
	if e != nil {
		return zero, ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+c.bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return zero, interactive.ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return zero, interactive.ErrDenied
	}
	if res.StatusCode != 200 || len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return zero, interactive.ErrUnavailable
	}
	var receipt NativeResumeAckReceipt
	if DecodeCanonical(res.Body, &receipt) != nil || !receipt.ValidFor(a) {
		return zero, interactive.ErrUnavailable
	}
	attempt.mu.Lock()
	attempt.acknowledged = true
	attempt.ackReceipt = receipt
	attempt.mu.Unlock()
	return receipt, nil
}
