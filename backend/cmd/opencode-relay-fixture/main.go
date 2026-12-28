// opencode-relay-fixture is a disposable CI TCP relay. TLS stays end to end
// between the workload sidecar and the trusted fixture broker. No credentials
// or dynamic routing parameters are accepted from the connection.
package main

import (
	"flag"
	"io"
	"log"
	"net"
	"strconv"
	"time"
)

func main() {
	target := flag.String("target", "", "fixed private fixture endpoint")
	flag.Parse()
	host, port, e := net.SplitHostPort(*target)
	n, err := strconv.Atoi(port)
	if flag.NArg() != 0 || e != nil || err != nil || n < 1 || n > 65535 || net.ParseIP(host) == nil || !net.ParseIP(host).IsPrivate() {
		log.Fatal("invalid fixture relay destination")
	}
	listener, e := net.Listen("tcp", ":8443")
	if e != nil {
		log.Fatal("fixture relay could not bind")
	}
	defer listener.Close()
	slots := make(chan struct{}, 16)
	for {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); relay(conn, *target) }()
		default:
			conn.Close()
		}
	}
}
func relay(conn net.Conn, target string) {
	defer conn.Close()
	dst, e := net.DialTimeout("tcp", target, 3*time.Second)
	if e != nil {
		return
	}
	defer dst.Close()
	deadline := time.Now().Add(140 * time.Second)
	conn.SetDeadline(deadline)
	dst.SetDeadline(deadline)
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(dst, conn)
		if s, ok := dst.(*net.TCPConn); ok {
			s.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(conn, dst)
	if s, ok := conn.(*net.TCPConn); ok {
		s.CloseWrite()
	}
	<-done
}
