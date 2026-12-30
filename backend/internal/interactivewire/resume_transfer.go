package interactivewire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

const NativeResumeTransferPath = "/internal/interactive/v1/native-resume-transfer"
const NativeResumeMediaType = "application/vnd.delegrove.native-resume.v1"
const resumeFrameMagic = "DG-NATIVE-RESUME-1\n"
const resumeFooterMagic = "DG-NATIVE-RESUME-SENT-1\n"
const maxResumeHeader = 4096
const resumeFooterBytes = len(resumeFooterMagic) + 8 + 64
const MaxNativeResumeFrame = len(resumeFrameMagic) + 4 + maxResumeHeader + interactive.NativeCheckpointLimit + resumeFooterBytes

// NativeResumeHeader is private authenticated transport metadata. Native
// identifiers and receipt tags are never meant for a browser or log.
type NativeResumeHeader struct {
	Binding       environment.WorkspaceResumeBinding `json:"binding"`
	InputDigest   string                             `json:"inputDigest"`
	DeliveryID    uuid.UUID                          `json:"deliveryId"`
	DeliveryTag   string                             `json:"deliveryTag"`
	RuntimeID     string                             `json:"runtimeId"`
	Anchor        string                             `json:"anchor"`
	ExportSHA256  string                             `json:"exportSha256"`
	ExportBytes   int64                              `json:"exportBytes"`
	ExpiresMillis int64                              `json:"expiresMillis"`
}

func (NativeResumeHeader) String() string   { return "[private native resume header]" }
func (NativeResumeHeader) GoString() string { return "[private native resume header]" }
func resumeDigest(v string) bool {
	raw, e := hex.DecodeString(v)
	return e == nil && len(raw) == 32 && hex.EncodeToString(raw) == v
}
func (h NativeResumeHeader) Valid() bool {
	return h.Binding.Valid() && resumeDigest(h.InputDigest) && h.DeliveryID != uuid.Nil && resumeDigest(h.DeliveryTag) && nativeSession.MatchString(h.RuntimeID) && nativeMessage.MatchString(h.Anchor) && !strings.HasPrefix(h.Anchor, "msg_dg_") && resumeDigest(h.ExportSHA256) && h.ExportBytes > 0 && h.ExportBytes <= interactive.NativeCheckpointLimit && h.ExpiresMillis > 0
}

type NativeResumeFooter struct {
	ConfirmByMillis int64  `json:"confirmByMillis"`
	SentTag         string `json:"sentTag"`
}

func (NativeResumeFooter) String() string   { return "[private native resume footer]" }
func (NativeResumeFooter) GoString() string { return "[private native resume footer]" }
func (f NativeResumeFooter) ValidFor(h NativeResumeHeader) bool {
	return h.Valid() && f.ConfirmByMillis >= h.ExpiresMillis && f.ConfirmByMillis-h.ExpiresMillis <= 60000 && resumeDigest(f.SentTag)
}

// NativeResumeTransfer holds bounded private native bytes only in the
// trusted bridge. A nonempty footer is not itself entitlement to import
// or model access; control owns the receipt and later ACK.
type NativeResumeTransfer struct {
	Header NativeResumeHeader `json:"-"`
	Export []byte             `json:"-"`
	Footer NativeResumeFooter `json:"-"`
}

func (NativeResumeTransfer) String() string   { return "[private native resume transfer]" }
func (NativeResumeTransfer) GoString() string { return "[private native resume transfer]" }
func (t *NativeResumeTransfer) Clear() {
	if t != nil {
		clear(t.Export)
		*t = NativeResumeTransfer{}
	}
}

// EncodeNativeResumePrefix returns the exact bounded canonical header
// framing, its header-only digest for the durable positive sender proof,
// and the entire response length including the fixed final footer.
func EncodeNativeResumePrefix(h NativeResumeHeader) ([]byte, string, int64, error) {
	if !h.Valid() {
		return nil, "", 0, ErrInvalid
	}
	header, e := json.Marshal(h)
	if e != nil || len(header) == 0 || len(header) > maxResumeHeader {
		return nil, "", 0, ErrInvalid
	}
	sum := sha256.Sum256(header)
	prefix := make([]byte, len(resumeFrameMagic)+4+len(header))
	copy(prefix, resumeFrameMagic)
	binary.BigEndian.PutUint32(prefix[len(resumeFrameMagic):], uint32(len(header)))
	copy(prefix[len(resumeFrameMagic)+4:], header)
	clear(header)
	return prefix, hex.EncodeToString(sum[:]), int64(len(prefix)+resumeFooterBytes) + h.ExportBytes, nil
}

func EncodeNativeResumeFooter(h NativeResumeHeader, f NativeResumeFooter) ([]byte, error) {
	if !f.ValidFor(h) {
		return nil, ErrInvalid
	}
	result := make([]byte, resumeFooterBytes)
	copy(result, resumeFooterMagic)
	binary.BigEndian.PutUint64(result[len(resumeFooterMagic):], uint64(f.ConfirmByMillis))
	copy(result[len(resumeFooterMagic)+8:], f.SentTag)
	return result, nil
}

// DecodeNativeResumeTransfer rejects truncated or oversized payloads,
// noncanonical headers, wrong immutable input, altered bytes, missing
// positive final footer and trailing data. The response is never
// delivered to the native importer until the complete frame is verified.
func DecodeNativeResumeTransfer(r io.Reader, length int64, binding environment.WorkspaceResumeBinding, inputDigest string) (NativeResumeTransfer, error) {
	var zero NativeResumeTransfer
	if r == nil || length <= 0 || length > int64(MaxNativeResumeFrame) || !binding.Valid() || !resumeDigest(inputDigest) {
		return zero, ErrInvalid
	}
	limited := io.LimitReader(r, length+1)
	var framing [len(resumeFrameMagic) + 4]byte
	if _, e := io.ReadFull(limited, framing[:]); e != nil || string(framing[:len(resumeFrameMagic)]) != resumeFrameMagic {
		return zero, ErrInvalid
	}
	headerSize := binary.BigEndian.Uint32(framing[len(resumeFrameMagic):])
	if headerSize == 0 || headerSize > maxResumeHeader {
		return zero, ErrInvalid
	}
	headerBytes := make([]byte, int(headerSize))
	defer clear(headerBytes)
	if _, e := io.ReadFull(limited, headerBytes); e != nil {
		return zero, ErrInvalid
	}
	var h NativeResumeHeader
	if decodeCanonical(bytes.NewReader(headerBytes), &h, maxResumeHeader) != nil || !h.Valid() || h.Binding != binding || h.InputDigest != inputDigest || length != int64(len(framing)+len(headerBytes)+resumeFooterBytes)+h.ExportBytes {
		return zero, ErrInvalid
	}
	raw := make([]byte, int(h.ExportBytes))
	keep := false
	defer func() {
		if !keep {
			clear(raw)
		}
	}()
	if _, e := io.ReadFull(limited, raw); e != nil {
		return zero, ErrInvalid
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != h.ExportSHA256 {
		return zero, ErrInvalid
	}
	var footerBytes [resumeFooterBytes]byte
	if _, e := io.ReadFull(limited, footerBytes[:]); e != nil || string(footerBytes[:len(resumeFooterMagic)]) != resumeFooterMagic {
		return zero, ErrInvalid
	}
	f := NativeResumeFooter{ConfirmByMillis: int64(binary.BigEndian.Uint64(footerBytes[len(resumeFooterMagic):])), SentTag: string(footerBytes[len(resumeFooterMagic)+8:])}
	if !f.ValidFor(h) {
		return zero, ErrInvalid
	}
	var extra [1]byte
	if n, e := io.ReadFull(limited, extra[:]); n != 0 || e != io.EOF {
		return zero, ErrInvalid
	}
	keep = true
	return NativeResumeTransfer{Header: h, Export: raw, Footer: f}, nil
}

// resumeTransferAttempt is shared between copies of an authenticated
// Client, including ForNativeSession. A failed transfer is never retried
// by this process; control also durably spends the reservation.
type resumeTransferAttempt struct {
	used, ackUsed, activationUsed atomic.Bool
	mu                            sync.Mutex
	received                      bool
	acknowledged                  bool
	ackReceipt                    NativeResumeAckReceipt
	header                        NativeResumeHeader
	footer                        NativeResumeFooter
}

func (c *Client) DownloadNativeResume(ctx context.Context, binding environment.WorkspaceResumeBinding, inputDigest string) (NativeResumeTransfer, error) {
	var zero NativeResumeTransfer
	if c == nil || c.http == nil || c.resumeAttempt == nil || c.sessionID != "" || !binding.Valid() || !resumeDigest(inputDigest) || !c.resumeAttempt.used.CompareAndSwap(false, true) {
		return zero, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+NativeResumeTransferPath, strings.NewReader("{}"))
	if e != nil {
		return zero, ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+c.bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", NativeResumeMediaType)
	res, e := c.http.Do(req)
	if e != nil {
		return zero, interactive.ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return zero, interactive.ErrDenied
	}
	if res.StatusCode != 200 || len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != NativeResumeMediaType || len(res.Header.Values("Content-Encoding")) != 0 || len(res.TransferEncoding) != 0 {
		return zero, interactive.ErrUnavailable
	}
	transfer, e := DecodeNativeResumeTransfer(res.Body, res.ContentLength, binding, inputDigest)
	if e != nil {
		return zero, e
	}
	if time.Now().UnixMilli() >= transfer.Footer.ConfirmByMillis {
		transfer.Clear()
		return zero, interactive.ErrDenied
	}
	c.resumeAttempt.mu.Lock()
	c.resumeAttempt.received = true
	c.resumeAttempt.header = transfer.Header
	c.resumeAttempt.footer = transfer.Footer
	c.resumeAttempt.mu.Unlock()
	return transfer, nil
}
