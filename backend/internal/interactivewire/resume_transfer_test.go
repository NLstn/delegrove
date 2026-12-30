package interactivewire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/environment"
)

func resumeFrameFixture(t *testing.T) (NativeResumeHeader, NativeResumeFooter, []byte, []byte) {
	t.Helper()
	raw := []byte(`{"info":{"title":"Synthetic native checkpoint"},"messages":[]}`)
	sum := sha256.Sum256(raw)
	binding := environment.WorkspaceResumeBinding{SessionID: uuid.New(), ExecutionID: uuid.New(), Fence: 1, PredecessorExecutionID: uuid.New(), PredecessorFence: 2, CheckpointID: uuid.New(), IntentTag: strings.Repeat("a", 64), StageID: uuid.New(), StageDigest: strings.Repeat("b", 64), BaseCommit: strings.Repeat("c", 40), BaseTree: strings.Repeat("d", 40), RestoredTree: strings.Repeat("e", 40), RestoredWireSHA256: strings.Repeat("f", 64)}
	h := NativeResumeHeader{Binding: binding, InputDigest: strings.Repeat("1", 64), DeliveryID: uuid.New(), DeliveryTag: strings.Repeat("2", 64), RuntimeID: "ses_fixture", Anchor: "msg_idle1", ExportSHA256: hex.EncodeToString(sum[:]), ExportBytes: int64(len(raw)), ExpiresMillis: time.Now().Add(20 * time.Second).UnixMilli()}
	f := NativeResumeFooter{ConfirmByMillis: h.ExpiresMillis + 10000, SentTag: strings.Repeat("3", 64)}
	prefix, digest, size, e := EncodeNativeResumePrefix(h)
	if e != nil {
		t.Fatal(e)
	}
	expected := sha256.Sum256(prefix[len(resumeFrameMagic)+4:])
	if digest != hex.EncodeToString(expected[:]) {
		t.Fatal("header digest differs")
	}
	footer, e := EncodeNativeResumeFooter(h, f)
	if e != nil {
		t.Fatal(e)
	}
	frame := append(append(bytes.Clone(prefix), raw...), footer...)
	if int64(len(frame)) != size {
		t.Fatal("frame size differs")
	}
	return h, f, raw, frame
}
func TestNativeResumeFrameExactAndBounded(t *testing.T) {
	h, f, raw, frame := resumeFrameFixture(t)
	transfer, e := DecodeNativeResumeTransfer(bytes.NewReader(frame), int64(len(frame)), h.Binding, h.InputDigest)
	if e != nil || transfer.Header != h || transfer.Footer != f || !bytes.Equal(transfer.Export, raw) {
		t.Fatal("frame round trip", e)
	}
	alias := transfer.Export
	transfer.Clear()
	if transfer.Export != nil || bytes.Count(alias, []byte{0}) != len(alias) {
		t.Fatal("not cleared")
	}
	offset := len(resumeFrameMagic) + 4 + int(binary.BigEndian.Uint32(frame[len(resumeFrameMagic):]))
	badBody := bytes.Clone(frame)
	badBody[offset] ^= 1
	badMagic := bytes.Clone(frame)
	badMagic[0] ^= 1
	badSize := bytes.Clone(frame)
	binary.BigEndian.PutUint32(badSize[len(resumeFrameMagic):], maxResumeHeader+1)
	badFooter := bytes.Clone(frame)
	badFooter[len(frame)-1] = 'Z'
	badFooterTime := bytes.Clone(frame)
	binary.BigEndian.PutUint64(badFooterTime[len(frame)-resumeFooterBytes+len(resumeFooterMagic):], uint64(h.ExpiresMillis-1))
	for name, bad := range map[string][]byte{"body": badBody, "magic": badMagic, "oversized header": badSize, "footer": badFooter, "footer time": badFooterTime, "truncated": frame[:len(frame)-1], "missing footer": frame[:len(frame)-resumeFooterBytes], "extra": append(bytes.Clone(frame), 0)} {
		t.Run(name, func(t *testing.T) {
			res, e := DecodeNativeResumeTransfer(bytes.NewReader(bad), int64(len(frame)), h.Binding, h.InputDigest)
			if e == nil || len(res.Export) != 0 {
				t.Fatal("invalid transfer accepted")
			}
		})
	}
	foreign := h.Binding
	foreign.ExecutionID = uuid.New()
	if res, e := DecodeNativeResumeTransfer(bytes.NewReader(frame), int64(len(frame)), foreign, h.InputDigest); e == nil || len(res.Export) != 0 {
		t.Fatal("foreign binding accepted")
	}
	if res, e := DecodeNativeResumeTransfer(bytes.NewReader(frame), int64(len(frame)), h.Binding, strings.Repeat("0", 64)); e == nil || len(res.Export) != 0 {
		t.Fatal("foreign input accepted")
	}
	// The declared frame length must exactly match canonical framing.
	if _, e := DecodeNativeResumeTransfer(bytes.NewReader(frame), int64(len(frame)+1), h.Binding, h.InputDigest); e == nil {
		t.Fatal("wrong content length accepted")
	}
	// Reconstruct an otherwise matching frame with an unknown or duplicate
	// header field. Strict typed canonical decoding must reject either.
	header := frame[len(resumeFrameMagic)+4 : offset]
	for _, suffix := range []string{`,"extra":0}`, `,"inputDigest":"` + h.InputDigest + `"}`} {
		badHeader := append(bytes.Clone(header[:len(header)-1]), []byte(suffix)...)
		badPrefix := make([]byte, len(resumeFrameMagic)+4+len(badHeader))
		copy(badPrefix, resumeFrameMagic)
		binary.BigEndian.PutUint32(badPrefix[len(resumeFrameMagic):], uint32(len(badHeader)))
		copy(badPrefix[len(resumeFrameMagic)+4:], badHeader)
		badFrame := append(badPrefix, frame[offset:]...)
		if res, e := DecodeNativeResumeTransfer(bytes.NewReader(badFrame), int64(len(badFrame)), h.Binding, h.InputDigest); e == nil || len(res.Export) != 0 {
			t.Fatal("noncanonical header accepted")
		}
	}
}
