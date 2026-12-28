//go:build !linux

package artifact

import "os"

// The initial trusted artifact collector targets Linux runner storage only.
func singleLink(os.FileInfo) bool { return false }
