package managementwire

import "github.com/nlstn/delegrove/backend/internal/interactive"

// ResumeBlock is a bounded, deliberately nonsecret policy explanation. It
// is emitted only after the control has qualified the actual retained owner,
// source, model and checkpoints, and a current quota check rejects admission.
// Foreign/expired/revoked source requests keep the ordinary generic denial.
// Never forward arbitrary capacity/provider messages or a caller-selected code.
type ResumeBlock struct {
	code   string
	status int
}

const (
	ResumeQueueFull      = "resume-queue-full"
	ResumeRateLimit      = "resume-rate-limit"
	ResumePolicyDisabled = "resume-policy-disabled"
	ResumeSizeChanged    = "resume-size-changed"
)

func NewResumeBlock(status int, code string) *ResumeBlock {
	switch {
	case status == 429 && (code == ResumeQueueFull || code == ResumeRateLimit):
	case status == 403 && code == ResumePolicyDisabled:
	case status == 409 && code == ResumeSizeChanged:
	default:
		return nil
	}
	return &ResumeBlock{code: code, status: status}
}
func (b *ResumeBlock) Error() string { return "resume blocked by current policy" }
func (b *ResumeBlock) Code() string {
	if b == nil {
		return ""
	}
	return b.code
}
func (b *ResumeBlock) Status() int {
	if b == nil {
		return 0
	}
	return b.status
}
func (b *ResumeBlock) Unwrap() error {
	switch b.Status() {
	case 403:
		return interactive.ErrDenied
	case 409:
		return interactive.ErrConflict
	case 429:
		return interactive.ErrCapacity
	default:
		return interactive.ErrUnavailable
	}
}
