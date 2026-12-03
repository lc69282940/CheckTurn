// turnbridge: TURN (RFC 6062 TCP allocations) to SOCKS5 bridge.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

const (
	magic       = 0x2112A442
	hdrSize     = 20
	maxSTUNBody = 0xfffc // greatest uint16 length aligned to four bytes
)

// STUN methods (request class)
const (
	mAllocate = 0x0003
	mRefresh  = 0x0004
	mPerms    = 0x0008
	mConnect  = 0x000A
	mConnBind = 0x000B
)

// attributes
const (
	aUsername  = 0x0006
	aIntegrity = 0x0008
	aErrCode   = 0x0009
	aRealm     = 0x0014
	aNonce     = 0x0015
	aXorPeer   = 0x0012
	aLifetime  = 0x000D
	aReqTrans  = 0x0019
	aConnID    = 0x002A
)

// ---------- low-level STUN framing ----------

type stunMsg struct {
	typ   uint16
	id    [12]byte
	attrs []rawAttr
}

type rawAttr struct {
	typ uint16
	val []byte
}

func newTxid() [12]byte {
	var b [12]byte
	rand.Read(b[:])
	return b
}

func attr(t uint16, v []byte) []byte {
	pad := (4 - len(v)%4) % 4
	out := make([]byte, 4, 4+len(v)+pad)
	binary.BigEndian.PutUint16(out[0:], t)
	binary.BigEndian.PutUint16(out[2:], uint16(len(v)))
	out = append(out, v...)
	return append(out, make([]byte, pad)...)
}

func msgBytes(method uint16, id [12]byte, attrs [][]byte) ([]byte, error) {
	bodyLen := 0
	for _, a := range attrs {
		bodyLen += len(a)
	}
	if bodyLen > maxSTUNBody {
		return nil, errors.New("STUN message body too large")
	}
	full := make([]byte, hdrSize, hdrSize+bodyLen)
	binary.BigEndian.PutUint16(full[0:], method)
	binary.BigEndian.PutUint16(full[2:], uint16(bodyLen))
	binary.BigEndian.PutUint32(full[4:], magic)
	copy(full[8:], id[:])
	for _, a := range attrs {
		full = append(full, a...)
	}
	return full, nil
}

func readMsg(r io.Reader) (*stunMsg, error) {
	hdr := make([]byte, hdrSize)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	typ := binary.BigEndian.Uint16(hdr[0:])
	ln := int(binary.BigEndian.Uint16(hdr[2:]))
	if typ&0xc000 != 0 || ln%4 != 0 {
		return nil, errors.New("invalid STUN header")
	}
	if binary.BigEndian.Uint32(hdr[4:]) != magic {
		return nil, errors.New("bad magic cookie")
	}
	var id [12]byte
	copy(id[:], hdr[8:])
	body := make([]byte, ln)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	m := &stunMsg{typ: typ, id: id}
	for i := 0; i < len(body); {
		if len(body)-i < 4 {
			return nil, errors.New("truncated STUN attribute header")
		}
		at := binary.BigEndian.Uint16(body[i:])
		al := int(binary.BigEndian.Uint16(body[i+2:]))
		start := i + 4
		paddedLen := (al + 3) &^ 3
		if paddedLen > len(body)-start {
			return nil, errors.New("truncated STUN attribute")
		}
		m.attrs = append(m.attrs, rawAttr{at, body[start : start+al]})
		i = start + paddedLen
	}
	return m, nil
}

func xorAddrValue(ip net.IP, port uint16, id [12]byte) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		v := make([]byte, 8)
		v[0], v[1] = 0x00, 0x01
		binary.BigEndian.PutUint16(v[2:], port^uint16(magic>>16))
		binary.BigEndian.PutUint32(v[4:], binary.BigEndian.Uint32(ip4)^magic)
		return v
	}
	ip6 := ip.To16()
	v := make([]byte, 20)
	v[0], v[1] = 0x00, 0x02
	binary.BigEndian.PutUint16(v[2:], port^uint16(magic>>16))
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:], magic)
	copy(mask[4:], id[:])
	for i := 0; i < 16; i++ {
		v[4+i] = ip6[i] ^ mask[i]
	}
	return v
}

func findAttr(m *stunMsg, t uint16) []byte {
	for _, a := range m.attrs {
		if a.typ == t {
			return a.val
		}
	}
	return nil
}

func parseErr(m *stunMsg) (int, string, string) {
	v := findAttr(m, aErrCode)
	code := 0
	if len(v) >= 4 && v[3] <= 99 {
		class := v[2] & 0x07
		if class >= 3 && class <= 6 {
			code = int(class)*100 + int(v[3])
		}
	}
	return code, string(findAttr(m, aRealm)), string(findAttr(m, aNonce))
}

// ---------- TURN session (single allocation over one TCP control conn) ----------

type turnChallenge struct {
	realm string
	nonce string
}

type session struct {
	srv  string
	conn net.Conn
	user string
	pass string

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	writeGate chan struct{}

	mu      sync.Mutex
	pending map[[12]byte]chan *stunMsg
	auth    turnChallenge

	// Immutable after the session is published in the allocation pool.
	lifetime time.Duration
}

func newSession(parent context.Context, conn net.Conn, srv, user, pass string) *session {
	ctx, cancel := context.WithCancel(parent)
	s := &session{
		srv: srv, conn: conn, user: user, pass: pass,
		ctx: ctx, cancel: cancel, writeGate: make(chan struct{}, 1),
		pending: make(map[[12]byte]chan *stunMsg),
	}
	context.AfterFunc(ctx, s.close)
	go s.reader()
	return s
}

func (s *session) isClosed() bool { return s.ctx.Err() != nil }

func (s *session) close() {
	s.closeOnce.Do(func() {
		s.cancel()
		// Close interrupts any reader or writer without waiting for the state lock.
		_ = s.conn.Close()
		s.mu.Lock()
		clear(s.pending)
		s.mu.Unlock()
	})
}

func (s *session) reader() {
	for {
		m, err := readMsg(s.conn)
		if err != nil {
			unexpected := !s.isClosed()
			s.close()
			if unexpected {
				logf("[turn] control connection closed: %v", err)
			}
			return
		}
		if m.typ&0x0100 == 0 { // Only the two response classes can fulfill a request.
			continue
		}
		s.mu.Lock()
		ch := s.pending[m.id]
		s.mu.Unlock()
		if ch != nil {
			select {
			case ch <- m:
			default:
			}
		}
	}
}

func (s *session) transact(ctx context.Context, full []byte, id [12]byte) (*stunMsg, error) {
	select {
	case s.writeGate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
	ch := make(chan *stunMsg, 1)
	s.mu.Lock()
	if err := s.ctx.Err(); err != nil {
		s.mu.Unlock()
		<-s.writeGate
		return nil, err
	}
	if _, exists := s.pending[id]; exists {
		s.mu.Unlock()
		<-s.writeGate
		return nil, errors.New("duplicate STUN transaction ID")
	}
	s.pending[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
	}()

	err := s.writeRequest(ctx, full)
	<-s.writeGate
	if err != nil {
		return nil, err
	}

	select {
	case resp := <-ch:
		return resp, ctx.Err()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		// A peer may close immediately after sending a complete response.
		select {
		case resp := <-ch:
			return resp, ctx.Err()
		default:
			return nil, s.ctx.Err()
		}
	}
}

// interruptIO interrupts a blocked socket call on cancellation. Its returned
// function waits out an in-flight deadline change before the socket is reused.
func interruptIO(ctx context.Context, setDeadline func(time.Time) error) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = setDeadline(time.Now())
		close(done)
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func writeFrame(conn net.Conn, frame []byte) error {
	n, err := conn.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func (s *session) writeRequest(ctx context.Context, frame []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		s.close()
		return err
	}
	stop := interruptIO(ctx, s.conn.SetWriteDeadline)
	err := writeFrame(s.conn, frame)
	stop()
	if err == nil {
		return nil
	}
	// A failed write may have emitted a partial STUN frame. Do not reuse the stream.
	s.close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return fmt.Errorf("write STUN request: %w", err)
}

func (s *session) challenge() turnChallenge {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auth
}

func (s *session) updateChallenge(old, next turnChallenge) turnChallenge {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auth == old {
		s.auth = next
	}
	return s.auth
}

// requestBytes includes MESSAGE-INTEGRITY when a long-term challenge is available.
func (s *session) requestBytes(method uint16, id [12]byte, attrs [][]byte, challenge turnChallenge) ([]byte, error) {
	if challenge.realm != "" {
		attrs = append(attrs, attr(aUsername, []byte(s.user)), attr(aRealm, []byte(challenge.realm)), attr(aNonce, []byte(challenge.nonce)))
	}
	full, err := msgBytes(method, id, attrs)
	if err != nil || challenge.realm == "" {
		return full, err
	}
	const integritySize = 4 + sha1.Size
	bodyLen := len(full) - hdrSize + integritySize
	if bodyLen > maxSTUNBody {
		return nil, errors.New("authenticated STUN message body too large")
	}
	binary.BigEndian.PutUint16(full[2:], uint16(bodyLen))
	key := md5.Sum([]byte(s.user + ":" + challenge.realm + ":" + s.pass))
	mac := hmac.New(sha1.New, key[:])
	mac.Write(full)
	return append(full, attr(aIntegrity, mac.Sum(nil))...), nil
}

func validateResponse(resp *stunMsg, id [12]byte, method uint16) error {
	if resp.id != id {
		return errors.New("STUN response transaction ID mismatch")
	}
	if resp.typ != method|0x0100 && resp.typ != method|0x0110 {
		return fmt.Errorf("unexpected STUN response type %#x", resp.typ)
	}
	return nil
}

// An initial 401 challenges requests with configured credentials. A 401 after
// sending credentials is final. A stale nonce can be retried within the same deadline.
func (s *session) request(parent context.Context, method uint16, mkAttrs func(id [12]byte) [][]byte, timeout time.Duration) (*stunMsg, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	send := func(challenge turnChallenge) (*stunMsg, error) {
		id := newTxid()
		full, err := s.requestBytes(method, id, mkAttrs(id), challenge)
		if err != nil {
			return nil, err
		}
		resp, err := s.transact(ctx, full, id)
		if err != nil {
			return nil, err
		}
		if err := validateResponse(resp, id, method); err != nil {
			return nil, err
		}
		return resp, nil
	}

	challenge := s.challenge()
	resp, err := send(challenge)
	if err != nil || resp.typ != method|0x0110 || s.user == "" {
		return resp, err
	}
	code, realm, nonce := parseErr(resp)
	initial := code == 401 && challenge.realm == ""
	stale := code == 438 && challenge.realm != ""
	if !initial && !stale {
		return resp, nil
	}
	if stale && realm == "" {
		realm = challenge.realm
	}
	if realm == "" || nonce == "" {
		return nil, fmt.Errorf("invalid TURN authentication challenge (%d)", code)
	}
	return send(s.updateChallenge(challenge, turnChallenge{realm: realm, nonce: nonce}))
}

type relayError int

func (e relayError) Error() string { return fmt.Sprintf("relay returned %d", e) }

func expectOK(resp *stunMsg, method uint16) error {
	if resp.typ == method|0x0100 {
		return nil
	}
	if resp.typ == method|0x0110 {
		code, _, _ := parseErr(resp)
		if code < 300 || code > 699 {
			return errors.New("invalid STUN error code")
		}
		return relayError(code)
	}
	return fmt.Errorf("unexpected STUN response type %#x", resp.typ)
}

func allocate(ctx context.Context, srv, user, pass string) (*session, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", srv)
	if err != nil {
		return nil, fmt.Errorf("dial relay: %w", err)
	}
	s := newSession(ctx, conn, srv, user, pass)
	resp, err := s.request(ctx, mAllocate, func(id [12]byte) [][]byte {
		return [][]byte{attr(aReqTrans, []byte{6, 0, 0, 0})} // TURN TCP allocation
	}, 10*time.Second)
	if err == nil {
		err = expectOK(resp, mAllocate)
	}
	if err == nil {
		s.lifetime, err = grantedLifetime(resp, 600*time.Second)
	}
	if err != nil {
		s.close()
		return nil, fmt.Errorf("allocate: %w", err)
	}
	go s.refreshLoop(s.lifetime, time.Now())
	return s, nil
}

func grantedLifetime(resp *stunMsg, fallback time.Duration) (time.Duration, error) {
	v := findAttr(resp, aLifetime)
	if v == nil {
		return fallback, nil
	}
	if len(v) != 4 {
		return 0, errors.New("invalid TURN allocation lifetime")
	}
	lifetime := time.Duration(binary.BigEndian.Uint32(v)) * time.Second
	if lifetime == 0 {
		return 0, errors.New("TURN allocation expired")
	}
	return lifetime, nil
}

func (s *session) refreshLoop(lifetime time.Duration, grantedAt time.Time) {
	for {
		timer := time.NewTimer(time.Until(grantedAt.Add(lifetime * 2 / 3)))
		select {
		case <-timer.C:
		case <-s.ctx.Done():
			timer.Stop()
			return
		}
		expires, cancel := context.WithDeadline(s.ctx, grantedAt.Add(lifetime))
		resp, err := s.request(expires, mRefresh, func(id [12]byte) [][]byte {
			v := make([]byte, 4)
			binary.BigEndian.PutUint32(v, uint32(lifetime/time.Second))
			return [][]byte{attr(aLifetime, v)}
		}, 10*time.Second)
		cancel()
		if err == nil {
			err = expectOK(resp, mRefresh)
		}
		if err == nil {
			lifetime, err = grantedLifetime(resp, lifetime)
		}
		if err != nil {
			unexpected := !s.isClosed()
			s.close()
			if unexpected {
				logf("[turn] refresh failed: %v; closing session", err)
			}
			return
		}
		grantedAt = time.Now()
	}
}

// dialPeer: CreatePermission + Connect on control conn, then ConnectionBind on
// a fresh TCP conn which becomes the raw pipe to the peer.
func (s *session) dialPeer(parent context.Context, peer net.IP, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()

	peerAttrs := func(id [12]byte) [][]byte {
		return [][]byte{attr(aXorPeer, xorAddrValue(peer, port, id))}
	}
	resp, err := s.request(ctx, mPerms, peerAttrs, 8*time.Second)
	if err == nil {
		err = expectOK(resp, mPerms)
	}
	if err != nil {
		return nil, fmt.Errorf("permission: %w", err)
	}
	resp, err = s.request(ctx, mConnect, peerAttrs, 15*time.Second)
	if err == nil {
		err = expectOK(resp, mConnect)
	}
	if errors.Is(err, relayError(446)) {
		return nil, fmt.Errorf("connect: %w", errConnExists)
	}
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	cid := findAttr(resp, aConnID)
	if len(cid) != 4 {
		return nil, errors.New("connect success without a valid CONNECTION-ID")
	}
	dialer := net.Dialer{Timeout: 8 * time.Second}
	d, err := dialer.DialContext(ctx, "tcp", s.srv)
	if err != nil {
		return nil, fmt.Errorf("dial connection-bind: %w", err)
	}
	if tc, ok := d.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if err := s.bindPeer(ctx, d, cid); err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("connection-bind: %w", err)
	}
	return d, nil
}

func (s *session) bindPeer(parent context.Context, conn net.Conn, cid []byte) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	id := newTxid()
	full, err := s.requestBytes(mConnBind, id, [][]byte{attr(aConnID, cid)}, s.challenge())
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stop := interruptIO(ctx, conn.SetDeadline)
	err = writeFrame(conn, full)
	if err == nil {
		var resp *stunMsg
		resp, err = readMsg(conn)
		if err == nil {
			err = validateResponse(resp, id, mConnBind)
		}
		if err == nil {
			err = expectOK(resp, mConnBind)
		}
	}
	stop()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	return conn.SetDeadline(time.Time{})
}

// ---------- supervisor ----------

var errConnExists = errors.New("connection already exists on this allocation")

type bridge struct {
	ctx      context.Context
	cancel   context.CancelFunc
	allocate func(context.Context) (*session, error)
	dialGate chan struct{}

	mu      sync.Mutex
	slots   []allocationSlot
	rr      int
	opening sync.WaitGroup
}

type allocationSlot struct {
	session *session
	attempt *allocationAttempt
}

type allocationAttempt struct {
	done    chan struct{}
	session *session
	err     error
}

func newBridge(parent context.Context, srv, user, pass string, allocs int) *bridge {
	ctx, cancel := context.WithCancel(parent)
	return &bridge{
		ctx: ctx, cancel: cancel, slots: make([]allocationSlot, allocs),
		allocate: func(ctx context.Context) (*session, error) { return allocate(ctx, srv, user, pass) },
		dialGate: make(chan struct{}, 1),
	}
}

func (b *bridge) ensureSlot(ctx context.Context, i int) (*session, error) {
	b.mu.Lock()
	if err := b.ctx.Err(); err != nil {
		b.mu.Unlock()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		b.mu.Unlock()
		return nil, err
	}
	slot := &b.slots[i]
	if s := slot.session; s != nil && !s.isClosed() {
		b.mu.Unlock()
		return s, nil
	}
	attempt := slot.attempt
	if attempt == nil {
		attempt = &allocationAttempt{done: make(chan struct{})}
		slot.attempt = attempt
		b.opening.Add(1)
		go b.openSlot(i, attempt)
	}
	b.mu.Unlock()

	select {
	case <-attempt.done:
		return attempt.session, attempt.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-b.ctx.Done():
		return nil, b.ctx.Err()
	}
}

func (b *bridge) dialSlot() (*session, error) {
	// Retain one Allocate attempt at a time without locking established slots.
	select {
	case b.dialGate <- struct{}{}:
		defer func() { <-b.dialGate }()
	case <-b.ctx.Done():
		return nil, b.ctx.Err()
	}
	if err := b.ctx.Err(); err != nil {
		return nil, err
	}
	return b.allocate(b.ctx)
}

func (b *bridge) openSlot(i int, attempt *allocationAttempt) {
	defer b.opening.Done()
	s, err := b.dialSlot()
	if err != nil && b.ctx.Err() == nil {
		if errors.Is(err, relayError(401)) {
			// The probe consumes the final Allocate 401. Do not hide it in rate limiting.
			log.Printf("[turn] alloc slot %d: %v", i, err)
		} else {
			logf("[turn] alloc slot %d: %v", i, err)
		}
	}
	b.mu.Lock()
	if err == nil {
		err = b.ctx.Err()
	}
	if err == nil && s.isClosed() {
		err = errors.New("allocation closed before use")
	}
	if err == nil {
		b.slots[i].session = s
		attempt.session = s
	}
	attempt.err = err
	b.slots[i].attempt = nil
	close(attempt.done)
	b.mu.Unlock()
	if err == nil {
		log.Printf("[turn] allocation #%d live on %s (lifetime %s)", i, s.srv, s.lifetime)
	} else if s != nil {
		s.close()
	}
}

func (b *bridge) next(ctx context.Context) (*session, error) {
	b.mu.Lock()
	i := b.rr
	b.rr = (b.rr + 1) % len(b.slots)
	b.mu.Unlock()
	return b.ensureSlot(ctx, i)
}

func (b *bridge) warmup() {
	for {
		for i := range b.slots {
			if b.ctx.Err() != nil {
				return
			}
			_, _ = b.ensureSlot(b.ctx, i)
		}
		if !waitDelay(b.ctx, 15*time.Second) {
			return
		}
	}
}

func (b *bridge) close() {
	b.cancel()
	b.mu.Lock()
	// ensureSlot checks cancellation before adding to opening under this lock.
	sessions := make([]*session, 0, len(b.slots))
	for _, slot := range b.slots {
		if slot.session != nil {
			sessions = append(sessions, slot.session)
		}
	}
	b.mu.Unlock()
	for _, s := range sessions {
		s.close()
	}
	b.opening.Wait()
}

// ---------- SOCKS5 ----------

var lg struct {
	mu      sync.Mutex
	last    time.Time
	dropped int
}

func logf(f string, v ...interface{}) {
	lg.mu.Lock()
	defer lg.mu.Unlock()
	now := time.Now()
	if now.Sub(lg.last) < time.Second {
		lg.dropped++
		return
	}
	if lg.dropped > 0 {
		log.Printf("[..] (dropped %d log lines)", lg.dropped)
		lg.dropped = 0
	}
	lg.last = now
	log.Printf(f, v...)
}

func resolve(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, i := range ips {
		if i.To4() != nil {
			return i, nil
		}
	}
	if len(ips) > 0 {
		return ips[0], nil
	}
	return nil, errors.New("no address found")
}

func socksFail(c net.Conn) {
	_ = writeFrame(c, []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
}

func waitDelay(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func handleConn(c net.Conn, b *bridge) {
	defer c.Close()
	stopClient := context.AfterFunc(b.ctx, func() { _ = c.Close() })
	defer stopClient()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	ctx, cancel := context.WithTimeout(b.ctx, 20*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return
	}
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil || h[0] != 5 {
		return
	}
	n := int(h[1])
	if n == 0 || n > 32 {
		return
	}
	mt := make([]byte, n)
	if _, err := io.ReadFull(c, mt); err != nil {
		return
	}
	if err := writeFrame(c, []byte{5, 0}); err != nil { // no-auth
		return
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	if hdr[1] != 1 { // CONNECT only
		socksFail(c)
		return
	}
	var host string
	switch hdr[3] {
	case 1:
		b4 := make([]byte, 4)
		if _, err := io.ReadFull(c, b4); err != nil {
			return
		}
		host = net.IP(b4).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		d := make([]byte, l[0])
		if _, err := io.ReadFull(c, d); err != nil {
			return
		}
		host = string(d)
	case 4:
		b16 := make([]byte, 16)
		if _, err := io.ReadFull(c, b16); err != nil {
			return
		}
		host = net.IP(b16).String()
	default:
		socksFail(c)
		return
	}
	pt := make([]byte, 2)
	if _, err := io.ReadFull(c, pt); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pt)

	ip, err := resolve(ctx, host)
	if err != nil {
		logf("resolve %s: %v", host, err)
		socksFail(c)
		return
	}
	var d net.Conn
	var sess *session
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return
		}
		sess, err = b.next(ctx)
		if err != nil {
			if errors.Is(err, relayError(401)) || !waitDelay(ctx, 200*time.Millisecond) {
				break
			}
			continue
		}
		d, err = sess.dialPeer(ctx, ip, port)
		if err == nil {
			break
		}
		if errors.Is(err, errConnExists) {
			logf("446 on %s:%d, rotating allocation (attempt %d)", ip, port, attempt+1)
			if waitDelay(ctx, 150*time.Millisecond) {
				continue
			}
		}
		break
	}
	if d == nil {
		logf("peer %s:%d: %v", ip, port, err)
		socksFail(c)
		return
	}
	defer d.Close()
	stopPeer := context.AfterFunc(sess.ctx, func() {
		_ = d.Close()
		_ = c.Close()
	})
	defer stopPeer()
	if ctx.Err() != nil {
		return
	}
	if err := writeFrame(c, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return
	}
	cancel()
	pipe(c, d)
}

func pipe(client, peer net.Conn) {
	copyHalf := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err == nil {
			if wc, ok := dst.(interface{ CloseWrite() error }); ok && wc.CloseWrite() == nil {
				return
			}
		}
		_ = dst.Close()
		_ = src.Close()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyHalf(peer, client)
	}()
	copyHalf(client, peer)
	<-done
}

func socksServe(ln net.Listener, b *bridge, max int) error {
	sem := make(chan struct{}, max)
	var clients sync.WaitGroup
	stop := context.AfterFunc(b.ctx, func() { _ = ln.Close() })
	defer func() {
		stop()
		b.cancel()
		_ = ln.Close()
		clients.Wait()
	}()
	for {
		select {
		case <-b.ctx.Done():
			return nil
		case sem <- struct{}{}:
		}
		c, err := ln.Accept()
		if err != nil {
			<-sem
			if b.ctx.Err() != nil {
				return nil
			}
			return err
		}
		clients.Add(1)
		go func() {
			defer clients.Done()
			defer func() { <-sem }()
			handleConn(c, b)
		}()
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8002", "socks5 listen address")
	srv := flag.String("server", "", "TURN server host:port")
	user := flag.String("u", "", "username (optional, long-term credentials)")
	pass := flag.String("p", "", "password (optional)")
	max := flag.Int("max", 64, "max concurrent client connections")
	allocs := flag.Int("allocs", 6, "number of pooled TURN allocations")
	flag.Parse()
	if *srv == "" {
		log.Fatal("-server required")
	}
	if *max < 1 || *allocs < 1 {
		log.Fatal("-max and -allocs must be positive")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.SetFlags(log.LstdFlags)
	log.Printf("turnbridge listening on %s -> TURN %s", ln.Addr(), *srv)
	b := newBridge(ctx, *srv, *user, *pass, *allocs)
	go b.warmup()
	err = socksServe(ln, b, *max)
	b.close()
	if err != nil {
		log.Fatal(err)
	}
}
