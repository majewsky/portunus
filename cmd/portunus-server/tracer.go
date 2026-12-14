// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/majewsky/portunus/internal/ber"
	"github.com/majewsky/portunus/internal/core"
	"github.com/majewsky/portunus/internal/ldapproto"
	"github.com/majewsky/portunus/internal/nativeldap"
	"github.com/sapcc/go-bits/logg"
	"github.com/sapcc/go-bits/must"
)

func readLDAPTracerTLSConfig() *tls.Config {
	if os.Getenv("PORTUNUS_SLAPD_TLS_DOMAIN_NAME") == "" {
		return nil
	}
	var (
		certPath = os.Getenv("PORTUNUS_SLAPD_TLS_CERTIFICATE")
		keyPath  = os.Getenv("PORTUNUS_SLAPD_TLS_PRIVATE_KEY")
	)
	return &tls.Config{
		Certificates: []tls.Certificate{
			must.Return(tls.LoadX509KeyPair(certPath, keyPath)),
		},
	}
}

// Does not return until `ctx` expires. Call with `go`.
func runLDAPTracer(ctx context.Context, nexus core.Nexus, tlsConfig *tls.Config) {
	listenAddr := os.Getenv("PORTUNUS_SERVER_TRACER_LISTEN")

	// listen on TCP socket
	listener := must.Return((&net.ListenConfig{
		KeepAlive: 60 * time.Second,
	}).Listen(ctx, "tcp", listenAddr))
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	defer func() {
		err := listener.Close()
		if err != nil {
			logg.Error("LDAP tracer: while shutting down listener: " + err.Error())
		}
	}()

	logg.Info("LDAP tracer listening on %s...", listenAddr)

	// accept connections
	var connCounter atomic.Int64
	for {
		conn, err := listener.Accept()
		if err != nil {
			logg.Error("LDAP tracer: while accepting connection: " + err.Error())
		}
		connIdx := connCounter.Add(1)
		go handleLDAPTracerConnection(ctx, nexus, connIdx, conn)
	}
}

func handleLDAPTracerConnection(ctx context.Context, nexus core.Nexus, connIdx int64, clientConn net.Conn) {
	logg.Info("LDAP tracer: connection %d: accepted from %s", connIdx, clientConn.RemoteAddr())
	defer func() {
		err := clientConn.Close()
		if err != nil {
			logg.Error("LDAP tracer: while shutting down connection %d: %s", connIdx, err.Error())
		}
	}()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// connect to server
	var (
		serverConn net.Conn
		err        error
	)
	if tlsDomainName := os.Getenv("PORTUNUS_SLAPD_TLS_DOMAIN_NAME"); tlsDomainName != "" {
		serverConn, err = ((&tls.Dialer{}).DialContext(ctx, "tcp", tlsDomainName+":636"))
	} else {
		serverConn, err = ((&net.Dialer{}).DialContext(ctx, "tcp", "localhost:389"))
	}
	if err != nil {
		logg.Error("LDAP tracer: connection %d: could not connect to server: %s", connIdx, err.Error())
		return
	}

	// hold state for the connection
	var (
		state struct {
			ConnectionState   nativeldap.ConnectionState
			ExpectedResponses []ldapproto.Message
		}
		stateMutex sync.Mutex
	)
	state.ConnectionState.Nexus = nexus
	onClientMessage := func(m ldapproto.Message) {
		stateMutex.Lock()
		defer stateMutex.Unlock()
		state.ExpectedResponses = append(state.ExpectedResponses, nativeldap.HandleRequest(m, &state.ConnectionState)...)
	}
	onServerMessage := func(m ldapproto.Message) {
		stateMutex.Lock()
		defer stateMutex.Unlock()
		if len(state.ExpectedResponses) == 0 {
			logg.Info("LDAP tracer: connection %d: \x1B[31mdivergence:\x1B[0m nativeldap expected no further server messages at this point, but OpenLDAP sent: %s", connIdx, formatMessageForDisplay(m))
			return
		}
		expected := state.ExpectedResponses[0]
		state.ExpectedResponses = state.ExpectedResponses[1:]
		if !reflect.DeepEqual(m, expected) {
			logg.Info("LDAP tracer: connection %d: \x1B[31mdivergence:\x1B[0m nativeldap expected OpenLDAP to send: %s", connIdx, formatMessageForDisplay(expected))
			logg.Info("LDAP tracer: connection %d: \x1B[31mdivergence:\x1B[0m but OpenLDAP actually sent: %s", connIdx, formatMessageForDisplay(m))
		}
	}

	// proxy between client and server
	var wg sync.WaitGroup
	wg.Go(func() {
		handleLDAPTracerProxying(ctx, cancel, connIdx, "client", clientConn, "server", serverConn, onClientMessage)
	})
	wg.Go(func() {
		handleLDAPTracerProxying(ctx, cancel, connIdx, "server", serverConn, "client", clientConn, onServerMessage)
	})

	wg.Wait()

	// TODO: note to self, when converting this from a tracer into the one and only LDAP handler, honor ConnectionState.Close after each HandleRequest()
}

func handleLDAPTracerProxying(ctx context.Context, cancel func(), connIdx int64, readerName string, reader net.Conn, writerName string, writer net.Conn, onMessage func(ldapproto.Message)) {
	var reqBuf [32768]byte // completely excessive buffer size to make sure that we always catch full requests (to simplify the parser implementation)
	for ctx.Err() == nil {
		msgLen, err := reader.Read(reqBuf[:])
		if err != nil {
			if err != io.EOF {
				logg.Error("LDAP tracer: connection %d: read from %s failed: %s", connIdx, readerName, err.Error())
			}
			cancel()
		}
		if msgLen == 0 {
			continue
		}
		logg.Info("LDAP tracer: connection %d: forwarding %d bytes from %s to %s: %s", connIdx, msgLen, readerName, writerName, formatMessageBytesForDisplay(reqBuf[:msgLen]))
		logg.Info("LDAP tracer: connection %d: raw bytes from %s to %s: %q", connIdx, readerName, writerName, string(reqBuf[:msgLen]))
		messages, err := ber.UnmarshalMany[ldapproto.Message](reqBuf[:msgLen])
		if err == nil {
			for _, message := range messages {
				logg.Info("LDAP tracer: connection %d: decoded message from %s to %s: %s", connIdx, readerName, writerName, formatMessageForDisplay(message))
				onMessage(message)
			}
		} else {
			logg.Info("LDAP tracer: connection %d: could not decode messages from %s to %s: %s", connIdx, readerName, writerName, err.Error())
		}
		_, err = writer.Write(reqBuf[:msgLen])
		if err != nil {
			logg.Error("LDAP tracer: connection %d: write to %s failed: %s", connIdx, writerName, err.Error())
			cancel()
		}
	}
}

// Formats arbitrary bytes from an LDAP message into a printable form, representing printable ASCII characters as themselves and all other bytes by their hexcode.
func formatMessageBytesForDisplay(buf []byte) string {
	var (
		out       strings.Builder
		isColored bool
	)
	for _, b := range buf {
		if b > 0x20 && b < 0x7F { // printable characters (not including space = 0x20)
			if isColored {
				_, _ = out.WriteString("\x1B[0m")
				isColored = false
			}
			_ = out.WriteByte(b)
		} else {
			if !isColored {
				_, _ = out.WriteString("\x1B[0;36m")
				isColored = true
			}
			fmt.Fprintf(&out, "{%02x}", b)
		}
	}

	if isColored {
		_, _ = out.WriteString("\x1B[0m")
	}
	return out.String()
}

// Formats a Message similar to %#v, but with more brevity.
func formatMessageForDisplay(m ldapproto.Message) string {
	var buf bytes.Buffer
	formatStructuredValueForDisplay(&buf, reflect.ValueOf(m))
	str := buf.String()
	str = strings.ReplaceAll(str, "github.com/majewsky/portunus/internal/ldapproto.", "")
	str = strings.ReplaceAll(str, "ldapproto.", "")
	return str
}

// Mostly identical to fmt.Fprintf(w, "%#v", v.Interface()), but skips fields with zero values for brevity.
func formatStructuredValueForDisplay(w *bytes.Buffer, v reflect.Value) {
	switch v.Kind() {
	case reflect.Struct:
		fmt.Fprintf(w, "%T{", v.Interface())
		hasFields := false
		for f, fv := range v.Fields() {
			if !f.IsExported() || !fv.IsValid() || fv.IsZero() {
				continue
			}
			if hasFields {
				_, _ = w.WriteString(", ")
			} else {
				hasFields = true
			}
			fmt.Fprintf(w, "%s:", f.Name)
			formatStructuredValueForDisplay(w, fv)
		}
		_ = w.WriteByte('}')

	case reflect.Interface:
		fmt.Fprintf(w, "%T(", v.Interface())
		formatStructuredValueForDisplay(w, v.Elem())
		_ = w.WriteByte(')')

	case reflect.Slice:
		if v.Type().Elem() == reflect.TypeFor[byte]() {
			fmt.Fprintf(w, "%q", v.Interface())
		} else {
			fmt.Fprintf(w, "%T{", v.Interface())
			first := true
			for _, elem := range v.Seq2() {
				if first {
					first = false
				} else {
					_, _ = w.WriteString(", ")
				}
				formatStructuredValueForDisplay(w, elem)
			}
		}

	default:
		fmt.Fprintf(w, "%#v", v)
	}
}
