package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const testTimeout = 3 * time.Second

func await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testTimeout):
		t.Fatal("operation did not finish")
		var zero T
		return zero
	}
}

func testPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	if err := server.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	return client, server
}

func testSession(t *testing.T, user, pass string) (*session, net.Conn) {
	t.Helper()
	client, server := testPipe(t)
	s := newSession(context.Background(), client, "", user, pass)
	t.Cleanup(s.close)
	return s, server
}

func testFrame(t *testing.T, typ uint16, id [12]byte, attrs ...[]byte) []byte {
	t.Helper()
	p, err := msgBytes(typ, id, attrs)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testRead(t *testing.T, conn net.Conn) *stunMsg {
	t.Helper()
	m, err := readMsg(conn)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func testWrite(t *testing.T, conn net.Conn, packet []byte) {
	t.Helper()
	if err := writeFrame(conn, packet); err != nil {
		t.Fatal(err)
	}
}

func TestReadMsgFrameBoundary(t *testing.T) {
	id := [12]byte{1, 2, 3}
	msg := testFrame(t, mRefresh|0x0100, id, attr(aNonce, []byte("nonce")))
	payload := []byte("following data")
	reader := bytes.NewReader(append(bytes.Clone(msg), payload...))
	parsed, err := readMsg(reader)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.id != id || parsed.typ != mRefresh|0x0100 || string(findAttr(parsed, aNonce)) != "nonce" {
		t.Fatal("STUN frame decoded incorrectly")
	}
	rest, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(rest, payload) {
		t.Fatalf("following bytes changed: %q, %v", rest, err)
	}

	t.Run("incomplete frame", func(t *testing.T) {
		if _, err := readMsg(bytes.NewReader(msg[:len(msg)-1])); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("incomplete frame: %v", err)
		}
	})
	t.Run("incomplete attribute", func(t *testing.T) {
		frame := bytes.Clone(msg[:hdrSize+8])
		binary.BigEndian.PutUint16(frame[2:], 8)
		if _, err := readMsg(bytes.NewReader(frame)); err == nil {
			t.Fatal("accepted incomplete attribute")
		}
	})
	t.Run("unaligned length", func(t *testing.T) {
		frame := bytes.Clone(msg)
		binary.BigEndian.PutUint16(frame[2:], 7)
		if _, err := readMsg(bytes.NewReader(frame)); err == nil {
			t.Fatal("accepted unaligned STUN message")
		}
	})
}

type observedWriter struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *observedWriter) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Write(p)
}

func TestRequestDeadlineIncludesBlockedWrite(t *testing.T) {
	client, _ := testPipe(t)
	observed := &observedWriter{Conn: client, started: make(chan struct{})}
	s := newSession(context.Background(), observed, "", "", "")
	t.Cleanup(s.close)
	result := make(chan error, 1)
	go func() {
		_, err := s.request(context.Background(), mAllocate, noAttrs, 150*time.Millisecond)
		result <- err
	}()
	await(t, observed.started)
	if err := await(t, result); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked write: %v", err)
	}
	if !s.isClosed() {
		t.Fatal("stream reused after failed write")
	}
	checkPendingEmpty(t, s)
}

func TestRequestCancelInterruptsBlockedWrite(t *testing.T) {
	client, _ := testPipe(t)
	observed := &observedWriter{Conn: client, started: make(chan struct{})}
	s := newSession(context.Background(), observed, "", "", "")
	t.Cleanup(s.close)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := s.request(ctx, mAllocate, noAttrs, 10*time.Second)
		result <- err
	}()
	await(t, observed.started)
	cancel()
	if err := await(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("blocked write: %v", err)
	}
	checkPendingEmpty(t, s)
}

func TestQueueDeadlineAndSessionClose(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, server := testPipe(t)
	observed := &observedWriter{Conn: client, started: make(chan struct{})}
	s := newSession(parent, observed, "", "", "")
	t.Cleanup(s.close)
	writer := make(chan error, 1)
	go func() {
		_, err := s.request(context.Background(), mAllocate, noAttrs, 10*time.Second)
		writer <- err
	}()
	await(t, observed.started)

	queued := make(chan error, 1)
	go func() {
		_, err := s.request(context.Background(), mRefresh, noAttrs, 100*time.Millisecond)
		queued <- err
	}()
	if err := await(t, queued); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued writer: %v", err)
	}
	if s.isClosed() {
		t.Fatal("a request that never wrote closed the stream")
	}
	select {
	case err := <-writer:
		t.Fatalf("first writer ended before cancellation: %v", err)
	default:
	}
	cancel()
	if err := await(t, writer); err == nil {
		t.Fatal("blocked writer remained active during shutdown")
	}
	if _, err := server.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("control connection not closed: %v", err)
	}
	checkPendingEmpty(t, s)
}

func noAttrs([12]byte) [][]byte { return nil }

func checkPendingEmpty(t *testing.T, s *session) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) != 0 {
		t.Fatalf("leaked %d pending transactions", len(s.pending))
	}
}

type requestResult struct {
	msg *stunMsg
	err error
}

func runRequest(s *session, method uint16) <-chan requestResult {
	ch := make(chan requestResult, 1)
	go func() {
		m, err := s.request(context.Background(), method, noAttrs, testTimeout)
		ch <- requestResult{m, err}
	}()
	return ch
}

func TestControlResponsesMatchTransactions(t *testing.T) {
	s, peer := testSession(t, "", "")
	allocateResult := runRequest(s, mAllocate)
	refreshResult := runRequest(s, mRefresh)
	first, second := testRead(t, peer), testRead(t, peer)
	if first.id == second.id {
		t.Fatal("request IDs were reused")
	}
	unknown := first.id
	unknown[0] ^= 1
	if unknown == second.id {
		unknown[1] ^= 1
	}
	testWrite(t, peer, testFrame(t, first.typ|0x0100, unknown))
	for _, m := range []*stunMsg{second, first} {
		testWrite(t, peer, testFrame(t, m.typ|0x0100, m.id))
	}
	for i, ch := range []<-chan requestResult{allocateResult, refreshResult} {
		method := []uint16{mAllocate, mRefresh}[i]
		want := first
		if want.typ != method {
			want = second
		}
		ret := await(t, ch)
		if ret.err != nil || ret.msg.id != want.id || ret.msg.typ != method|0x0100 {
			t.Fatalf("request %#x received %+v", method, ret)
		}
	}
	checkPendingEmpty(t, s)
}

func TestResponseWaitReleasedOnClose(t *testing.T) {
	s, peer := testSession(t, "", "")
	res := runRequest(s, mAllocate)
	_ = testRead(t, peer)
	s.close()
	if ret := await(t, res); !errors.Is(ret.err, context.Canceled) {
		t.Fatalf("request waiting on response: %v", ret.err)
	}
	checkPendingEmpty(t, s)
}

func TestConnectionBindResponse(t *testing.T) {
	for _, tc := range []struct {
		name        string
		typ         uint16
		changeID    bool
		expectedErr string
	}{
		{"matching response", mConnBind | 0x0100, false, ""},
		{"wrong transaction ID", mConnBind | 0x0100, true, "transaction ID mismatch"},
		{"wrong response type", mConnect | 0x0100, false, "unexpected STUN response type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := testSession(t, "", "")
			client, peer := testPipe(t)
			ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- s.bindPeer(ctx, client, []byte{1, 2, 3, 4}) }()
			req := testRead(t, peer)
			if req.typ != mConnBind || !bytes.Equal(findAttr(req, aConnID), []byte{1, 2, 3, 4}) {
				t.Fatal("unexpected ConnectionBind request")
			}
			id := req.id
			if tc.changeID {
				id[0] ^= 1
			}
			testWrite(t, peer, testFrame(t, tc.typ, id))
			err := await(t, result)
			if tc.expectedErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.expectedErr) {
				t.Fatalf("ConnectionBind returned %v", err)
			}
		})
	}
}

func TestAllocate401ChallengeWithAndWithoutCredentials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		user   string
		accept bool
	}{
		{"no credential", "", false},
		{"accepted credential", "fixture-user", true},
		{"rejected credential", "fixture-user", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, peer := testSession(t, tc.user, "fixture-password")
			res := runRequest(s, mAllocate)
			initial := testRead(t, peer)
			if findAttr(initial, aIntegrity) != nil {
				t.Fatal("initial request unexpectedly used long-term authentication")
			}
			unauthorized := attr(aErrCode, []byte{0, 0, 4, 1})
			testWrite(t, peer, testFrame(t, mAllocate|0x0110, initial.id, unauthorized,
				attr(aRealm, []byte("fixture")), attr(aNonce, []byte("nonce"))))
			if tc.user != "" {
				retry := testRead(t, peer)
				if retry.id == initial.id || string(findAttr(retry, aUsername)) != tc.user || len(findAttr(retry, aIntegrity)) != 20 {
					t.Fatal("challenge retry did not use the supplied credentials and a new ID")
				}
				if tc.accept {
					testWrite(t, peer, testFrame(t, mAllocate|0x0100, retry.id))
				} else {
					testWrite(t, peer, testFrame(t, mAllocate|0x0110, retry.id, unauthorized))
				}
			}
			ret := await(t, res)
			if ret.err != nil {
				t.Fatal(ret.err)
			}
			err := expectOK(ret.msg, mAllocate)
			if tc.accept && err != nil || !tc.accept && !errors.Is(err, relayError(401)) {
				t.Fatalf("unexpected Allocate result: %v", err)
			}
		})
	}
}

func TestRefreshUsesNewLifetimeAndStopsOnClose(t *testing.T) {
	s, peer := testSession(t, "", "")
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.refreshLoop(30*time.Second, time.Now().Add(-20*time.Second))
	}()
	first := testRead(t, peer)
	assertLifetime := func(req *stunMsg, want uint32) {
		t.Helper()
		v := findAttr(req, aLifetime)
		if req.typ != mRefresh || len(v) != 4 || binary.BigEndian.Uint32(v) != want {
			t.Fatalf("expected Refresh with lifetime %ds, got %#x lifetime %x", want, req.typ, v)
		}
	}
	assertLifetime(first, 30)
	testWrite(t, peer, testFrame(t, mRefresh|0x0100, first.id, attr(aLifetime, []byte{0, 0, 0, 1})))
	second := testRead(t, peer)
	assertLifetime(second, 1)
	s.close()
	await(t, done)
}

func TestPoolAllowsHealthySlotDuringAnotherAllocationAndCancelsOnClose(t *testing.T) {
	b := newBridge(context.Background(), "", "", "", 2)
	t.Cleanup(b.close)
	started := make(chan struct{})
	finished := make(chan struct{})
	b.allocate = func(ctx context.Context) (*session, error) {
		close(started)
		defer close(finished)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	s, peer := testSession(t, "", "")
	b.slots[1].session = s
	pending := make(chan error, 1)
	go func() {
		_, err := b.ensureSlot(context.Background(), 0)
		pending <- err
	}()
	await(t, started)

	available := make(chan *session, 1)
	go func() {
		existing, _ := b.ensureSlot(context.Background(), 1)
		available <- existing
	}()
	if existing := await(t, available); existing != s {
		t.Fatal("healthy slot unavailable during a blocked allocation")
	}
	b.close()
	await(t, finished)
	if err := await(t, pending); !errors.Is(err, context.Canceled) {
		t.Fatalf("allocation waiter: %v", err)
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("healthy slot not closed: %v", err)
	}
}

func TestSocksShutdownClosesConnectionAtLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	b := newBridge(ctx, "", "", "", 1)
	t.Cleanup(b.close)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	served := make(chan error, 1)
	go func() { served <- socksServe(ln, b, 1) }()
	c, err := net.DialTimeout("tcp4", ln.Addr().String(), testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	testWrite(t, c, []byte{5, 1, 0})
	var choice [2]byte
	if _, err := io.ReadFull(c, choice[:]); err != nil || choice != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting: %v, %v", choice, err)
	}
	cancel()
	if err := await(t, served); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("accepted SOCKS connection was not closed: %v", err)
	}
}

func TestSocksTurnForwardsReplyAfterClientHalfClose(t *testing.T) {
	relay, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	if err := relay.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	acceptRelay := func() *net.TCPConn {
		t.Helper()
		conn, err := relay.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(testTimeout)); err != nil {
			t.Fatal(err)
		}
		return conn
	}

	socks, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socks.Close() })
	b := newBridge(context.Background(), relay.Addr().String(), "", "", 1)
	t.Cleanup(b.close)
	served := make(chan error, 1)
	go func() { served <- socksServe(socks, b, 1) }()

	clientConn, err := net.DialTimeout("tcp4", socks.Addr().String(), testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	client := clientConn.(*net.TCPConn)
	t.Cleanup(func() { _ = client.Close() })
	if err := client.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	testWrite(t, client, []byte{5, 1, 0})
	var method [2]byte
	if _, err := io.ReadFull(client, method[:]); err != nil || method != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting: %v, %v", method, err)
	}
	testWrite(t, client, []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})

	control := acceptRelay()
	connectionID := []byte{1, 2, 3, 4}
	for _, wantMethod := range []uint16{mAllocate, mPerms, mConnect} {
		request := testRead(t, control)
		if request.typ != wantMethod {
			t.Fatalf("control request type %#x, want %#x", request.typ, wantMethod)
		}
		var attrs [][]byte
		if wantMethod == mConnect {
			attrs = append(attrs, attr(aConnID, connectionID))
		}
		testWrite(t, control, testFrame(t, wantMethod|0x0100, request.id, attrs...))
	}
	data := acceptRelay()
	bind := testRead(t, data)
	if bind.typ != mConnBind || !bytes.Equal(findAttr(bind, aConnID), connectionID) {
		t.Fatal("ConnectionBind did not use the allocated connection ID")
	}
	testWrite(t, data, testFrame(t, mConnBind|0x0100, bind.id))
	var reply [10]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("SOCKS CONNECT reply: %v, %v", reply, err)
	}

	testWrite(t, client, []byte("request"))
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if received, err := io.ReadAll(data); err != nil || string(received) != "request" {
		t.Fatalf("relay data before EOF: %q, %v", received, err)
	}
	testWrite(t, data, []byte("response"))
	if err := data.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if received, err := io.ReadAll(client); err != nil || string(received) != "response" {
		t.Fatalf("SOCKS data after half-close: %q, %v", received, err)
	}
	b.cancel()
	if err := await(t, served); err != nil {
		t.Fatal(err)
	}
}
