package core

import (
	"context"
	"errors"
	"net"
	"time"
)

// Standard production endpoints from Telegram Desktop and 9seconds/mtg.
// The requested DC selects an entry, and cannot supply an address or port.
var telegramDCs = map[int][]string{
	1:   {"149.154.175.50:443", "[2001:b28:f23d:f001::a]:443"},
	2:   {"149.154.167.51:443", "95.161.76.100:443", "[2001:67c:4e8:f002::a]:443"},
	3:   {"149.154.175.100:443", "[2001:b28:f23d:f003::a]:443"},
	4:   {"149.154.167.91:443", "[2001:67c:4e8:f004::a]:443"},
	5:   {"149.154.171.5:443", "[2001:b28:f23f:f005::a]:443"},
	203: {"91.105.192.100:443", "[2a0a:f280:203:a:5000::100]:443"},
}

func dcNumber(id int16) int {
	if id < 0 {
		return -int(id)
	}
	return int(id)
}

func dialTelegram(ctx context.Context, dc int16) (net.Conn, error) {
	addresses := telegramDCs[dcNumber(dc)]
	if len(addresses) == 0 {
		return nil, errors.New("unsupported Telegram data center")
	}
	dialer := net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, address := range addresses {
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err
	}
	return nil, lastErr
}
