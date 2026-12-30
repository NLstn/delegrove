package broker

import (
	"time"
)

// activatedResumeCanaries takes only the token from the freshly checked
// upstream request and exact previously authenticated current/historical
// pins. The slices remain private to control and are cleared after the
// operation. A source-selected or browser-supplied canary is never used.
func activatedResumeCanaries(keys *resumeStageKeys, q resumeRuntimeQualification, token string) ([][]byte, error) {
	if keys == nil || keys.runtime == nil || token == "" {
		return nil, ErrDenied
	}
	current, e := keys.runtime.SecretsForPin(q.pin, q.pin.Binding, time.Now())
	if e != nil {
		return nil, ErrDenied
	}
	canaries := current.Canaries()
	old, e := keys.runtime.StoppedArtifactCanaries(q.predecessor.source.pin)
	if e != nil {
		clearResumeCanaries(canaries)
		return nil, ErrDenied
	}
	canaries = append(canaries, old...)
	canaries = append(canaries, []byte(token))
	return canaries, nil
}

func clearResumeCanaries(canaries [][]byte) {
	for _, c := range canaries {
		clear(c)
	}
}
