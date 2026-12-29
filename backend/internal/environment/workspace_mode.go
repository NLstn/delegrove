package environment

// Empty is the original canonical one-shot mode: its encoded input and
// Pod plan must remain unchanged across upgrades. The versioned interactive
// mode is reserved for a separately authorized private runtime. A prompt
// or unknown mode can never choose that runtime implicitly.
const WorkspaceInteractiveV1 = "interactive-v1"

func ValidWorkspaceRunMode(mode string) bool {
	return mode == "" || mode == WorkspaceInteractiveV1
}
