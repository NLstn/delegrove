package interactivewire

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestNativeResumeAckCanonicalAndBounded(t *testing.T) {
	header, footer, raw, _ := resumeFrameFixture(t)
	ack := NativeResumeAck{Header: header, Footer: footer, ReExport: bytes.Clone(raw)}
	defer clear(ack.ReExport)
	encoded, e := json.Marshal(ack)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(encoded)
	var decoded NativeResumeAck
	if e = DecodeNativeResumeAckCanonical(bytes.NewReader(encoded), &decoded); e != nil || decoded.Header != header || decoded.Footer != footer || !bytes.Equal(decoded.ReExport, raw) {
		t.Fatal("canonical ACK failed", e)
	}
	clear(decoded.ReExport)
	for name, bad := range map[string][]byte{
		"unknown field":      append(bytes.Clone(encoded[:len(encoded)-1]), []byte(`,"unexpected":true}`)...),
		"duplicate export":   append(bytes.Clone(encoded[:len(encoded)-1]), []byte(`,"reExport":"YQ=="}`)...),
		"noncanonical space": append([]byte(" "), encoded...),
		"invalid digest":     bytes.Replace(encoded, []byte(footer.SentTag), []byte(strings.Repeat("Z", 64)), 1),
		"empty export":       bytes.Replace(encoded, []byte(`"reExport":"`), []byte(`"reExport":"","unexpected":"`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			var out NativeResumeAck
			if e := DecodeNativeResumeAckCanonical(bytes.NewReader(bad), &out); e == nil || len(out.ReExport) != 0 {
				t.Fatal("invalid ACK not denied/cleared")
			}
		})
	}
	receipt := NativeResumeAckReceipt{DeliveryID: header.DeliveryID, ImportTag: strings.Repeat("e", 64), ImportedMillis: footer.ConfirmByMillis - 1}
	if !receipt.ValidFor(ack) {
		t.Fatal("valid receipt rejected")
	}
	receipt.ImportedMillis = footer.ConfirmByMillis
	if receipt.ValidFor(ack) {
		t.Fatal("expired receipt accepted")
	}
}
