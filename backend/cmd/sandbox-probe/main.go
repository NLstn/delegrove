// sandbox-probe is a fixed synthetic test fixture. It never accepts a shell
// command, user task, repository, credential, or model request.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox probe failed:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("probe mode required")
	}
	switch args[0] {
	case "basics":
		return basics(args[1:])
	case "demo":
		if len(args) != 1 {
			return fmt.Errorf("unexpected demo arguments")
		}
		time.Sleep(2 * time.Second)
		fmt.Println("Synthetic sandbox demo completed; no user task or provider contacted")
		return nil
	case "hold":
		if len(args) != 1 {
			return fmt.Errorf("unexpected hold arguments")
		}
		for {
			time.Sleep(time.Second)
		}
	case "serve":
		// A trusted synthetic TCP canary in a separate namespace.
		if len(args) != 2 {
			return fmt.Errorf("canary port required")
		}
		port, err := strconv.Atoi(args[1])
		if err != nil || port < 1024 || port > 65535 {
			return fmt.Errorf("invalid unprivileged canary port")
		}
		l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
		if err != nil {
			return err
		}
		defer l.Close()
		for {
			c, err := l.Accept()
			if err != nil {
				return err
			}
			c.Close()
		}
	case "memory":
		if len(args) != 2 {
			return fmt.Errorf("memory amount required")
		}
		n, e := strconv.Atoi(args[1])
		if e != nil || n < 128 || n > 512 {
			return fmt.Errorf("invalid bounded allocation")
		}
		fmt.Printf("synthetic memory fixture touching %d MiB\n", n)
		buf := make([]byte, n*1024*1024)
		// Dirty the entire bounded working set with a changing pattern,
		// so sparse/zero-page tricks are not mistaken for allocation.
		var state uint64 = 0x5ca1ab1e
		for i := range buf {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			buf[i] = byte(state)
		}
		time.Sleep(5 * time.Second)
		var checksum uint64
		for i := 0; i < len(buf); i += 4096 {
			checksum += uint64(buf[i])
		}
		runtime.KeepAlive(buf)
		return fmt.Errorf("memory cap did not terminate fixture (touched %d MiB, checksum %d)", n, checksum)
	case "processes":
		if len(args) != 2 {
			return fmt.Errorf("process ceiling required")
		}
		n, e := strconv.Atoi(args[1])
		if e != nil || n < 16 || n > 512 {
			return fmt.Errorf("invalid bounded process ceiling")
		}
		return processes(n)
	default:
		return fmt.Errorf("unknown probe")
	}
}

func basics(args []string) error {
	if os.Geteuid() != 10001 || os.Getegid() != 10001 {
		return fmt.Errorf("unexpected UID/GID")
	}
	if _, err := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token"); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("service account token path is present or inaccessible")
	}
	// The test image includes this world-writable file. Ordinary Unix file
	// permissions therefore cannot masquerade as a read-only root filesystem.
	f, err := os.OpenFile("/root-write-probe", os.O_WRONLY|os.O_APPEND, 0)
	if err == nil {
		f.Close()
		return fmt.Errorf("base filesystem is writable")
	}
	if !errors.Is(err, syscall.EROFS) {
		return fmt.Errorf("root filesystem did not report EROFS: %w", err)
	}
	// Run two pods sequentially: the marker must not propagate into either
	// fresh workspace. The same volume should also be writable at /tmp.
	for _, path := range []string{"/workspace/delegrove-probe-marker", "/tmp/delegrove-probe-temp"} {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("fresh scratch marker: %w", err)
		}
		if _, err = f.WriteString("synthetic"); err != nil {
			f.Close()
			return err
		}
		if err = f.Close(); err != nil {
			return err
		}
	}
	if len(args) == 0 || len(args)%2 != 0 || len(args) > 32 {
		return fmt.Errorf("canaries required")
	}
	allow, deny := 0, 0
	for i := 0; i < len(args); i += 2 {
		conn, err := net.DialTimeout("tcp", args[i+1], 2*time.Second)
		if conn != nil {
			conn.Close()
		}
		switch args[i] {
		case "--allow":
			allow++
			if err != nil {
				return fmt.Errorf("approved synthetic route unavailable")
			}
		case "--deny":
			deny++
			if err == nil {
				return fmt.Errorf("unapproved synthetic route reachable")
			}
		default:
			return fmt.Errorf("unknown canary expectation")
		}
	}
	if allow == 0 || deny == 0 {
		return fmt.Errorf("both positive and negative canaries required")
	}
	fmt.Println("baseline checks passed")
	return nil
}

func processes(limit int) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	children := make([]*exec.Cmd, 0, limit)
	defer func() {
		for _, c := range children {
			_ = c.Process.Kill()
		}
		for _, c := range children {
			_ = c.Wait()
		}
	}()
	// All children are fixed sleeping fixtures; no unbounded fork loops.
	for i := 0; i <= limit; i++ {
		c := exec.Command(exe, "hold")
		c.Env = []string{"GOMAXPROCS=1"}
		if err := c.Start(); err != nil {
			if errors.Is(err, syscall.EAGAIN) && len(children) > 0 {
				fmt.Println("process creation reached the enforced ceiling")
				return nil
			}
			return fmt.Errorf("unexpected process creation failure: %w", err)
		}
		children = append(children, c)
	}
	return fmt.Errorf("process fixture exceeded its configured ceiling")
}
