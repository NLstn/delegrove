//go:build !linux

package artifact

import (
	"context"
	"io"
	"os"
)

func ReceiveWorkspace(context.Context, *os.Root, io.Reader, TransferProof, Limits, [][]byte) error {
	return ErrUnsafe
}
