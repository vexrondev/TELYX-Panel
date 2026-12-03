// Package core runs the TELYX MTProto data plane.
package core

import (
	"context"
	"crypto/cipher"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	handshakeTimeout = 5 * time.Second
	maxHandshakes    = 256
	maxConnections   = 2048
	transferBufSize  = 16 * 1024
)

var errTrafficLimit = errors.New("account traffic limit reached")

// Credential is an immutable snapshot of an account's current proxy secret.
type Credential struct {
	ID     int64
	Secret [16]byte
}

// Accounts supplies current credentials and checks account policy on connection.
// Admit receives the authenticated credential so it can reject stale secrets.
type Accounts interface {
	Credentials() []Credential
	Admit(credential Credential, source netip.Addr) (*Session, error)
}

// Session supplies policy for an admitted connection. Speeds are in bytes per
// second, with zero meaning unlimited. Charge must be safe for concurrent calls.
// Returning false stops transfer before the charged bytes are sent.
type Session struct {
	Context         context.Context
	SpeedUp         int64
	SpeedDown       int64
	Charge          func(up, down int64) bool
	Release         func()
	SponsorTag      *[16]byte
	SponsorPublicIP netip.Addr
	SponsorRoute    func(string)
}

// Relay shares connection limits and replay detection across listeners.
type Relay struct {
	connections chan struct{}
	handshakes  chan struct{}
	recent      *replayCache
	middle      middleConfig
	taggedBytes atomic.Int64
}

func NewRelay() *Relay {
	return &Relay{
		connections: make(chan struct{}, maxConnections),
		handshakes:  make(chan struct{}, maxHandshakes),
		recent:      newReplayCache(),
	}
}

// Serve runs a single-listener relay.
func Serve(ctx context.Context, ln net.Listener, accounts Accounts) error {
	return NewRelay().Serve(ctx, ln, accounts)
}

func serve(ctx context.Context, ln net.Listener, accounts Accounts, dialDC func(context.Context, int16) (net.Conn, error)) error {
	return NewRelay().serve(ctx, ln, accounts, dialDC)
}

// Serve relays authenticated connections to Telegram. It owns the listener and drains its connections before returning.
func (r *Relay) Serve(ctx context.Context, ln net.Listener, accounts Accounts) error {
	return r.serve(ctx, ln, accounts, dialTelegram)
}

func (r *Relay) serve(ctx context.Context, ln net.Listener, accounts Accounts, dialDC func(context.Context, int16) (net.Conn, error)) error {
	ctx, cancel := context.WithCancel(ctx)
	stopListener := context.AfterFunc(ctx, func() { ln.Close() })
	var active sync.WaitGroup
	defer func() {
		cancel()
		ln.Close()
		stopListener()
		active.Wait()
	}()

	for {
		client, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case r.connections <- struct{}{}:
		default:
			client.Close()
			continue
		}
		select {
		case r.handshakes <- struct{}{}:
		default:
			<-r.connections
			client.Close()
			continue
		}

		active.Add(1)
		go func() {
			defer active.Done()
			defer func() { <-r.connections }()
			defer client.Close()
			stopClient := context.AfterFunc(ctx, func() { client.Close() })
			defer stopClient()

			credential, dc, send, receive, ok := authenticate(client, accounts, r.recent)
			<-r.handshakes
			if !ok || ctx.Err() != nil {
				return
			}
			source, err := netip.ParseAddrPort(client.RemoteAddr().String())
			if err != nil {
				return
			}
			session, err := accounts.Admit(credential, source.Addr().Unmap())
			if err != nil || session == nil {
				return
			}
			if session.Release != nil {
				defer session.Release()
			}
			r.relay(ctx, client, session, dc, send, receive, dialDC)
		}()
	}
}

func authenticate(client net.Conn, accounts Accounts, recent *replayCache) (Credential, int16, cipher.Stream, cipher.Stream, bool) {
	var header [handshakeSize]byte
	if err := client.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return Credential{}, 0, nil, nil, false
	}
	if _, err := io.ReadFull(client, header[:]); err != nil || !validHandshakePrefix(&header) {
		return Credential{}, 0, nil, nil, false
	}
	if err := client.SetReadDeadline(time.Time{}); err != nil {
		return Credential{}, 0, nil, nil, false
	}

	for _, credential := range accounts.Credentials() {
		dc, send, receive, ok := readHandshake(&header, &credential.Secret)
		if !ok || len(telegramDCs[dcNumber(dc)]) == 0 {
			continue
		}
		if recent.repeated(&header) {
			return Credential{}, 0, nil, nil, false
		}
		return credential, dc, send, receive, true
	}
	return Credential{}, 0, nil, nil, false
}

func (r *Relay) relay(ctx context.Context, client net.Conn, session *Session, dc int16, clientSend, clientReceive cipher.Stream, dialDC func(context.Context, int16) (net.Conn, error)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if session.Context != nil {
		if session.Context.Err() != nil {
			return
		}
		stopSession := context.AfterFunc(session.Context, cancel)
		defer stopSession()
	}
	if session.SponsorTag != nil {
		if r.relaySponsored(ctx, client, session, dc, clientSend, clientReceive) {
			return
		}
		if ctx.Err() != nil {
			return
		}
	}

	upstream, err := dialDC(ctx, dc)
	if err != nil {
		if session.SponsorTag != nil && ctx.Err() == nil {
			session.reportSponsorRoute("unavailable")
		}
		return
	}
	defer upstream.Close()
	closeBoth := func() {
		client.Close()
		upstream.Close()
	}
	stopRelay := context.AfterFunc(ctx, closeBoth)
	defer stopRelay()

	if err := upstream.SetWriteDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		if session.SponsorTag != nil && ctx.Err() == nil {
			session.reportSponsorRoute("unavailable")
		}
		return
	}
	upstreamSend, upstreamReceive, err := writeHandshake(upstream, dc, nil)
	if err != nil || upstream.SetWriteDeadline(time.Time{}) != nil {
		if session.SponsorTag != nil && ctx.Err() == nil {
			session.reportSponsorRoute("unavailable")
		}
		return
	}
	if session.SponsorTag != nil {
		session.reportSponsorRoute("fallback")
	}

	done := make(chan error, 2)
	go func() {
		done <- forward(ctx, upstream, client, upstreamSend, clientReceive, session, true)
	}()
	go func() {
		done <- forward(ctx, client, upstream, clientSend, upstreamReceive, session, false)
	}()
	if err := <-done; err != nil {
		closeBoth()
	}
	<-done
}

func forward(ctx context.Context, dst, src net.Conn, send, receive cipher.Stream, session *Session, upload bool) error {
	speed := session.SpeedDown
	if upload {
		speed = session.SpeedUp
	}

	var storage [transferBufSize]byte
	buffer := storage[:]
	if speed > 0 {
		// Use smaller chunks at lower rates to keep the stream responsive.
		buffer = buffer[:max(1, min(int64(len(buffer)), speed/10))]
	}
	for {
		n, readErr := src.Read(buffer)
		if n > 0 {
			if err := pace(ctx, n, speed); err != nil {
				return err
			}
			if session.Charge != nil {
				var up, down int64
				if upload {
					up = int64(n)
				} else {
					down = int64(n)
				}
				if !session.Charge(up, down) {
					return errTrafficLimit
				}
			}
			data := buffer[:n]
			receive.XORKeyStream(data, data)
			send.XORKeyStream(data, data)
			if written, err := dst.Write(data); err != nil {
				return err
			} else if written != n {
				return io.ErrShortWrite
			}
		}
		if readErr == nil {
			continue
		}
		if errors.Is(readErr, io.EOF) {
			if writer, ok := dst.(interface{ CloseWrite() error }); ok {
				return writer.CloseWrite()
			}
		}
		return readErr
	}
}

func pace(ctx context.Context, bytes int, speed int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if speed <= 0 {
		return nil
	}
	delay := time.Duration(int64(time.Second) * int64(bytes) / speed)
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
