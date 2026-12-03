package core

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	middleSetupTimeout   = 2200 * time.Millisecond
	middleAttemptTimeout = 1100 * time.Millisecond
	maxTaggedPacket      = (1 << 24) - 128
	taggedBufferLimit    = 128 << 20
	quickAckBit          = uint32(1 << 31)
)

func (s *Session) reportSponsorRoute(state string) {
	if s.SponsorRoute != nil {
		s.SponsorRoute(state)
	}
}

func (r *Relay) relaySponsored(ctx context.Context, client net.Conn, session *Session, dc int16, send, receive cipher.Stream) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	remote, remoteErr := netip.ParseAddrPort(client.RemoteAddr().String())
	local, localErr := netip.ParseAddrPort(client.LocalAddr().String())
	if remoteErr != nil || localErr != nil {
		return false
	}
	if mapped := middleNATAddress(session.SponsorPublicIP, local.Addr()); mapped.IsValid() {
		local = netip.AddrPortFrom(mapped, local.Port())
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return false
	}
	upstream, wire := r.connectMiddle(ctx, dc, session.SponsorPublicIP)
	if upstream == nil {
		return false
	}
	defer upstream.Close()
	closeBoth := func() {
		_ = client.Close()
		_ = upstream.Close()
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	upstreamFailures := make(chan bool, 2)
	var confirmed atomic.Bool
	go func() {
		reader := cipher.StreamReader{S: receive, R: client}
		for {
			packet, quickAck, counted, err := r.readTaggedPacket(reader)
			if err != nil {
				upstreamFailures <- false
				return
			}
			chargeErr := session.chargeTagged(ctx, counted, true)
			if chargeErr == nil {
				err = wire.writeRequest(id, remote, local, *session.SponsorTag, packet, quickAck)
			}
			r.releaseTaggedBytes(counted)
			if chargeErr != nil || err != nil {
				upstreamFailures <- err != nil
				return
			}
		}
	}()
	go func() {
		writer := cipher.StreamWriter{S: send, W: client}
		for {
			packet, ack, err := wire.readResponse(id)
			if err != nil {
				upstreamFailures <- true
				return
			}
			frame := encodeTaggedPacket(packet, ack)
			err = session.chargeTagged(ctx, len(frame), false)
			if err == nil {
				_, err = writer.Write(frame)
			}
			if err != nil {
				upstreamFailures <- false
				return
			}
			if !confirmed.Swap(true) {
				session.reportSponsorRoute("routed")
			}
		}
	}()
	reportUnconfirmedFailure := <-upstreamFailures && ctx.Err() == nil
	cancel()
	closeBoth()
	<-upstreamFailures
	if reportUnconfirmedFailure && !confirmed.Load() {
		session.reportSponsorRoute("unavailable")
	}
	return true
}

func (r *Relay) connectMiddle(ctx context.Context, dc int16, publicIP netip.Addr) (net.Conn, *middleWire) {
	addresses, secret := r.middle.candidates(dc)
	setup, cancelSetup := context.WithTimeout(ctx, middleSetupTimeout)
	defer cancelSetup()
	dialer := net.Dialer{KeepAlive: 30 * time.Second}
	for _, address := range addresses {
		if setup.Err() != nil {
			break
		}
		attempt, cancelAttempt := context.WithTimeout(setup, middleAttemptTimeout)
		upstream, err := dialer.DialContext(attempt, "tcp", address.String())
		if err == nil {
			local, _ := netip.ParseAddrPort(upstream.LocalAddr().String())
			wire, err := tryMiddleHandshake(attempt, upstream, secret, middleNATAddress(publicIP, local.Addr()))
			if err == nil {
				cancelAttempt()
				r.middle.record(address, true)
				return upstream, wire
			}
			_ = upstream.Close()
		}
		if ctx.Err() == nil {
			r.middle.record(address, false)
		}
		cancelAttempt()
	}
	return nil, nil
}

func middleNATAddress(publicIP, localIP netip.Addr) netip.Addr {
	localIP = localIP.Unmap()
	if publicIP.IsValid() && publicIP.Is4() == localIP.Is4() && (localIP.IsPrivate() || localIP.IsLoopback()) {
		return publicIP
	}
	return netip.Addr{}
}

func tryMiddleHandshake(ctx context.Context, conn net.Conn, secret []byte, publicIP netip.Addr) (*middleWire, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	wire, err := newMiddleWire(conn, secret, publicIP)
	if err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return wire, nil
}

func (s *Session) chargeTagged(ctx context.Context, size int, upload bool) error {
	speed := s.SpeedDown
	up, down := int64(0), int64(size)
	if upload {
		speed = s.SpeedUp
		up, down = down, up
	}
	if err := pace(ctx, size, speed); err != nil {
		return err
	}
	if s.Charge != nil && !s.Charge(up, down) {
		return errTrafficLimit
	}
	return nil
}

// The intermediate length includes up to 15 random bytes. The encrypted
// payload is 24 header bytes followed by a multiple of the AES block size.
func (r *Relay) readTaggedPacket(reader io.Reader) ([]byte, bool, int, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, false, 0, err
	}
	word := binary.LittleEndian.Uint32(header[:])
	length := int(word &^ quickAckBit)
	if length < 20 || length > maxTaggedPacket {
		return nil, false, 0, errors.New("invalid padded MTProto packet length")
	}
	size := length + 4
	if !r.reserveTaggedBytes(size) {
		return nil, false, 0, errors.New("tagged MTProto buffer limit reached")
	}
	valid := false
	defer func() {
		if !valid {
			r.releaseTaggedBytes(size)
		}
	}()
	data, err := io.ReadAll(io.LimitReader(reader, int64(length)))
	if err != nil {
		return nil, false, 0, err
	}
	if len(data) != length {
		return nil, false, 0, io.ErrUnexpectedEOF
	}
	var payloadLength int
	if binary.LittleEndian.Uint64(data[:8]) == 0 {
		payloadLength = 20 + int(binary.LittleEndian.Uint32(data[16:20]))
	} else if length >= 40 {
		payloadLength = 24 + ((length - 24) &^ 15)
	}
	if payloadLength < 20 || payloadLength > length || payloadLength%4 != 0 || length-payloadLength > 15 {
		return nil, false, 0, errors.New("invalid padded MTProto payload")
	}
	valid = true
	return data[:payloadLength], word&quickAckBit != 0, size, nil
}

func (r *Relay) reserveTaggedBytes(size int) bool {
	// An outgoing RPC holds both the protocol payload and its encrypted frame.
	needed := int64(size) * 4
	for {
		used := r.taggedBytes.Load()
		if used+needed > taggedBufferLimit {
			return false
		}
		if r.taggedBytes.CompareAndSwap(used, used+needed) {
			return true
		}
	}
}

func (r *Relay) releaseTaggedBytes(size int) {
	r.taggedBytes.Add(-int64(size) * 4)
}

func encodeTaggedPacket(packet []byte, ack bool) []byte {
	if ack {
		frame := make([]byte, 12)
		binary.LittleEndian.PutUint32(frame[:4], 8)
		binary.LittleEndian.PutUint32(frame[4:8], ^uint32(0))
		copy(frame[8:], packet)
		return frame
	}
	var padding [16]byte
	_, _ = rand.Read(padding[:])
	pad := padding[0] & 15
	frame := make([]byte, 4+len(packet)+int(pad))
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(frame)-4))
	copy(frame[4:], packet)
	copy(frame[4+len(packet):], padding[1:])
	return frame
}
