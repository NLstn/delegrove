package runner

import (
	"io"
	"os"

	"github.com/nlstn/delegrove/backend/internal/environment"
)

// ReadPrivateRestoredInputProjection reads only the bounded canonical
// restored input from a trusted read-only Secret projection. Both the
// agent and bridge independently verify the same input digest. Ordinary
// agent input and malformed or noncanonical JSON are not accepted.
func ReadPrivateRestoredInputProjection(path, digest string) ([]byte, error) {
	file, e := os.Open(path)
	if e != nil {
		return nil, errWorkspaceInteractive
	}
	defer file.Close()
	st, e := file.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > environment.WorkspaceResumeInputLimit {
		return nil, errWorkspaceInteractive
	}
	raw, e := io.ReadAll(io.LimitReader(file, environment.WorkspaceResumeInputLimit+1))
	if e != nil || len(raw) != int(st.Size()) {
		clear(raw)
		return nil, errWorkspaceInteractive
	}
	if _, e = environment.DecodeWorkspaceResumeInput(raw, digest); e != nil {
		clear(raw)
		return nil, errWorkspaceInteractive
	}
	return raw, nil
}
