//go:build !unix

package environment

import "os"

// The production private runner/control installation is Unix. This portable
// local path still checks the root-bound regular-file identity before and
// after reading; the owner-only trusted catalog must not have other writers.
func openWorkspaceTextFile(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
