//go:build unix

package environment

import (
	"os"

	"golang.org/x/sys/unix"
)

// On supported Unix hosts never follow a replaced final symlink or block on
// a replaced FIFO while opening an operator-provisioned text file. The
// caller additionally pins the directory and verifies regular-file identity.
func openWorkspaceTextFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}
