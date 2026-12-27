package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/nlstn/delegrove/backend/internal/broker"
)

func inferenceConfigured(get func(string) string) bool {
	for _, name := range []string{"INFERENCE_LISTEN_ADDR", "INFERENCE_SERVER_CERT_FILE", "INFERENCE_SERVER_KEY_FILE", "INFERENCE_WORKLOAD_CA_FILE"} {
		if get(name) != "" {
			return true
		}
	}
	return false
}
func inferenceServer(b *broker.Broker, get func(string) string) (*http.Server, error) {
	if !inferenceConfigured(get) {
		return nil, nil
	}
	invalid := errors.New("inference listener requires broker, bind address, server TLS certificate and dedicated workload CA")
	if b == nil || get("INFERENCE_LISTEN_ADDR") == "" {
		return nil, invalid
	}
	if _, _, e := net.SplitHostPort(get("INFERENCE_LISTEN_ADDR")); e != nil {
		return nil, invalid
	}
	cert, e := tls.LoadX509KeyPair(get("INFERENCE_SERVER_CERT_FILE"), get("INFERENCE_SERVER_KEY_FILE"))
	if e != nil {
		return nil, invalid
	}
	file, e := os.Open(get("INFERENCE_WORKLOAD_CA_FILE"))
	if e != nil {
		return nil, invalid
	}
	defer file.Close()
	pem, e := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if e != nil || len(pem) > 1<<20 {
		return nil, invalid
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, invalid
	}
	return &http.Server{Addr: get("INFERENCE_LISTEN_ADDR"), Handler: b.InferenceHandler(), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 130 * time.Second, MaxHeaderBytes: 16 * 1024}, nil
}

// Separate mTLS listener, never part of the browser/OData mux. No issue-ticket
// route exists; a trusted controller issues capabilities in-process only.
func startInference(ctx context.Context, b *broker.Broker, get func(string) string) error {
	srv, e := inferenceServer(b, get)
	if e != nil || srv == nil {
		return e
	}
	listener, e := net.Listen("tcp", srv.Addr)
	if e != nil {
		return errors.New("inference listener could not bind")
	}
	go func() {
		if e := srv.ServeTLS(listener, "", ""); e != nil && !errors.Is(e, http.ErrServerClosed) {
			log.Print("Inference listener stopped unexpectedly.")
		}
	}()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	return nil
}
