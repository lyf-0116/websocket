package websocket

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func zzOfferDialer(subprotos ...string) *Dialer {
	return &Dialer{
		Subprotocols:     subprotos,
		HandshakeTimeout: 5 * time.Second,
		ReadBufferSize:   1024,
		WriteBufferSize:  1024,
	}
}

func zzOfferEchoServer(t *testing.T, u Upgrader, responseHeader http.Header) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := u.Upgrade(w, r, responseHeader)
		if err != nil {
			t.Logf("Upgrade: %v", err)
			return
		}
		defer c.Close()
		for {
			mt, rd, err := c.NextReader()
			if err != nil {
				return
			}
			wr, err := c.NextWriter(mt)
			if err != nil {
				return
			}
			if _, err := io.Copy(wr, rd); err != nil {
				return
			}
			if err := wr.Close(); err != nil {
				return
			}
		}
	}))
}

// A raw TCP server that answers the handshake with a caller-supplied
// Sec-WebSocket-Protocol value and optional extension header.
func zzOfferRawServer(t *testing.T, protocol string, extension string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		var resp strings.Builder
		resp.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
		resp.WriteString("Upgrade: websocket\r\n")
		resp.WriteString("Connection: Upgrade\r\n")
		resp.WriteString("Sec-WebSocket-Accept: " + computeAcceptKey(req.Header.Get("Sec-Websocket-Key")) + "\r\n")
		if protocol != "" {
			resp.WriteString("Sec-WebSocket-Protocol: " + protocol + "\r\n")
		}
		if extension != "" {
			resp.WriteString("Sec-WebSocket-Extensions: " + extension + "\r\n")
		}
		resp.WriteString("\r\n")
		if _, err := conn.Write([]byte(resp.String())); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, conn)
	}()
	return "ws://" + ln.Addr().String() + "/"
}

// Server side: an application-selected protocol that is not in the client
// offer must fail the handshake before the 101 is written.
func TestZZOfferServerRejectsProtocolOutsideOffer(t *testing.T) {
	for _, key := range []string{"Sec-Websocket-Protocol", "Sec-WebSocket-Protocol"} {
		key := key
		t.Run(key, func(t *testing.T) {
			errCh := make(chan error, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				u := Upgrader{}
				_, err := u.Upgrade(w, r, http.Header{key: {"v2"}})
				errCh <- err
			}))
			defer srv.Close()

			d := zzOfferDialer("legacy")
			ws, resp, err := d.Dial(makeWsProto(srv.URL), nil)
			if err == nil {
				ws.Close()
				t.Fatal("Dial: expected error for server protocol outside offer, got nil")
			}
			if !errors.Is(err, ErrBadHandshake) {
				t.Fatalf("Dial error = %v, want ErrBadHandshake", err)
			}
			if resp == nil || resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("resp = %v, want status %d", resp, http.StatusBadRequest)
			}
			select {
			case upgradeErr := <-errCh:
				var handshakeErr HandshakeError
				if !errors.As(upgradeErr, &handshakeErr) {
					t.Fatalf("Upgrade error = %T %v, want HandshakeError", upgradeErr, upgradeErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("handler did not report Upgrade error")
			}
		})
	}
}

// Server side: the manual responseHeader path still works when the
// application picks a protocol that the client actually offered.
func TestZZOfferServerAcceptsProtocolInsideOffer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		c, err := u.Upgrade(w, r, http.Header{"Sec-WebSocket-Protocol": {"v2"}})
		if err != nil {
			t.Logf("Upgrade: %v", err)
			return
		}
		defer c.Close()
		for {
			mt, rd, err := c.NextReader()
			if err != nil {
				return
			}
			wr, err := c.NextWriter(mt)
			if err != nil {
				return
			}
			if _, err := io.Copy(wr, rd); err != nil {
				return
			}
			if err := wr.Close(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	d := zzOfferDialer("legacy", "v2")
	ws, _, err := d.Dial(makeWsProto(srv.URL), nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer ws.Close()
	if got := ws.Subprotocol(); got != "v2" {
		t.Fatalf("Subprotocol() = %q, want %q", got, "v2")
	}
	sendRecv(t, ws)
}

// Client side: a server-returned protocol absent from the client's own offer
// must be rejected.
func TestZZOfferClientRejectsProtocolNotOffered(t *testing.T) {
	url := zzOfferRawServer(t, "v2", "")
	d := zzOfferDialer("legacy")
	ws, resp, err := d.Dial(url, nil)
	if err == nil {
		ws.Close()
		t.Fatal("Dial: expected mismatch error, got nil")
	}
	if !errors.Is(err, ErrBadHandshake) {
		t.Fatalf("Dial error = %v, want ErrBadHandshake", err)
	}
	if resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("resp = %v, want 101 response", resp)
	}
}

// Client side: a returned protocol that was offered is accepted and recorded.
func TestZZOfferClientAcceptsOfferedProtocol(t *testing.T) {
	url := zzOfferRawServer(t, "legacy", "")
	d := zzOfferDialer("legacy", "v2")
	ws, _, err := d.Dial(url, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer ws.Close()
	if got := ws.Subprotocol(); got != "legacy" {
		t.Fatalf("Subprotocol() = %q, want %q", got, "legacy")
	}
}

// Client side: compression is installed only when the client offered it.
func TestZZOfferClientCompressionGatedByOffer(t *testing.T) {
	ext := "permessage-deflate; server_no_context_takeover; client_no_context_takeover"

	// Server returns the extension although the client did not offer it.
	url := zzOfferRawServer(t, "", ext)
	d := zzOfferDialer()
	ws, _, err := d.Dial(url, nil)
	if err != nil {
		t.Fatalf("Dial without compression offer: %v", err)
	}
	defer ws.Close()
	if ws.newCompressionWriter != nil || ws.newDecompressionReader != nil {
		t.Fatal("compression configured without a client offer")
	}

	// When the client does offer permessage-deflate, the matching response
	// installs the compression hooks.
	url2 := zzOfferRawServer(t, "", ext)
	d2 := zzOfferDialer()
	d2.EnableCompression = true
	ws2, _, err := d2.Dial(url2, nil)
	if err != nil {
		t.Fatalf("Dial with compression offer: %v", err)
	}
	defer ws2.Close()
	if ws2.newCompressionWriter == nil || ws2.newDecompressionReader == nil {
		t.Fatal("compression not configured after a matching offer/response")
	}
}

// End-to-end ordering: with the client listing legacy first and the server
// listing v2 first, the pinned client-order selection picks legacy, and the
// client accepts it because legacy is in its offer.
func TestZZOfferClientOrderPreservedEndToEnd(t *testing.T) {
	u := Upgrader{
		Subprotocols: []string{"v2", "legacy"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}
	srv := zzOfferEchoServer(t, u, nil)
	defer srv.Close()

	d := zzOfferDialer("legacy", "v2")
	ws, _, err := d.Dial(makeWsProto(srv.URL), nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer ws.Close()
	if got := ws.Subprotocol(); got != "legacy" {
		t.Fatalf("Subprotocol() = %q, want %q (client order must win)", got, "legacy")
	}
	sendRecv(t, ws)
}
