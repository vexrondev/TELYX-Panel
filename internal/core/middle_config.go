package core

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	middleConfigURL       = "https://core.telegram.org/"
	middleKeySize         = 128
	middleConfigSize      = 64 << 10
	middleRefreshInterval = 6 * time.Hour
	middleRefreshRetry    = time.Minute
	middleAddressRetry    = 6 * time.Second
	middlePreferDuration  = 10 * time.Minute
)

type middleDestinations map[int16][]netip.AddrPort

type middleRouting struct {
	v4, v6 middleDestinations
	secret []byte
}

type middleAddressHealth struct {
	succeeded time.Time
	retryAt   time.Time
}

// middleConfig lazily loads the public configuration used between the relay and Telegram.
// Direct sessions do not use it. It keeps existing data if the refresh is unavailable.
type middleConfig struct {
	mu         sync.Mutex
	routing    middleRouting
	health     map[netip.AddrPort]middleAddressHealth
	refreshAt  time.Time
	refreshing bool
}

var middleConfigHTTP = &http.Client{
	Timeout: 4 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

var defaultMiddleRouting = middleRouting{
	v4:     parseMiddleDestinations([]byte(defaultMiddleV4), true),
	v6:     parseMiddleDestinations([]byte(defaultMiddleV6), false),
	secret: decodeDefaultMiddleKey(),
}

func decodeDefaultMiddleKey() []byte {
	data, _ := hex.DecodeString(defaultMiddleKey)
	return data
}

func (c *middleConfig) candidates(dc int16) ([]netip.AddrPort, []byte) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.routing.secret == nil {
		c.routing = defaultMiddleRouting
	}
	if !c.refreshing && !now.Before(c.refreshAt) {
		c.refreshing = true
		go c.refresh()
	}

	available := func(endpoints []netip.AddrPort) []netip.AddrPort {
		result := make([]netip.AddrPort, 0, len(endpoints))
		for _, endpoint := range endpoints {
			if !now.Before(c.health[endpoint].retryAt) {
				result = append(result, endpoint)
			}
		}
		rand.Shuffle(len(result), func(i, j int) { result[i], result[j] = result[j], result[i] })
		return result
	}

	v4, v6 := available(c.routing.v4[dc]), available(c.routing.v6[dc])
	addresses := make([]netip.AddrPort, 0, len(v4)+len(v6))
	for index := 0; index < max(len(v4), len(v6)); index++ {
		if index < len(v4) {
			addresses = append(addresses, v4[index])
		}
		if index < len(v6) {
			addresses = append(addresses, v6[index])
		}
	}
	best := 0
	bestTime := now.Add(-middlePreferDuration)
	for index, address := range addresses {
		if recent := c.health[address].succeeded; recent.After(bestTime) {
			best, bestTime = index, recent
		}
	}
	if best > 0 {
		preferred := addresses[best]
		copy(addresses[1:best+1], addresses[:best])
		addresses[0] = preferred
	}
	return addresses, slices.Clone(c.routing.secret)
}

func (c *middleConfig) record(address netip.AddrPort, success bool) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.health == nil {
		c.health = make(map[netip.AddrPort]middleAddressHealth)
	}
	state := c.health[address]
	if success {
		state = middleAddressHealth{succeeded: now}
	} else {
		state.retryAt = now.Add(middleAddressRetry)
	}
	c.health[address] = state
}

func (c *middleConfig) refresh() {
	var next middleRouting
	var requests sync.WaitGroup
	requests.Add(3)
	go func() {
		defer requests.Done()
		next.v4 = parseMiddleDestinations(fetchMiddleConfig("getProxyConfig", middleConfigSize), true)
	}()
	go func() {
		defer requests.Done()
		next.v6 = parseMiddleDestinations(fetchMiddleConfig("getProxyConfigV6", middleConfigSize), false)
	}()
	go func() {
		defer requests.Done()
		if secret := fetchMiddleConfig("getProxySecret", middleKeySize); len(secret) == middleKeySize {
			next.secret = secret
		}
	}()
	requests.Wait()

	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refreshing = false
	c.refreshAt = now.Add(middleRefreshInterval)
	if next.v4 == nil || next.v6 == nil || next.secret == nil {
		c.refreshAt = now.Add(middleRefreshRetry)
	}
	if next.v4 != nil {
		c.routing.v4 = next.v4
	}
	if next.v6 != nil {
		c.routing.v6 = next.v6
	}
	if next.secret != nil {
		c.routing.secret = next.secret
	}
	for address, state := range c.health {
		if now.After(state.retryAt) && now.Sub(state.succeeded) > middlePreferDuration {
			delete(c.health, address)
		}
	}
}

func fetchMiddleConfig(path string, limit int64) []byte {
	response, err := middleConfigHTTP.Get(middleConfigURL + path)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil
	}
	return body
}

func parseMiddleDestinations(data []byte, ipv4 bool) middleDestinations {
	result := make(middleDestinations)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		statement, terminated := strings.CutSuffix(strings.TrimSpace(line), ";")
		fields := strings.Fields(statement)
		if len(fields) == 0 || fields[0] != "proxy_for" {
			continue
		}
		if !terminated || len(fields) != 3 {
			return nil
		}
		dc, dcErr := strconv.ParseInt(fields[1], 10, 16)
		endpoint, addressErr := netip.ParseAddrPort(fields[2])
		ip := endpoint.Addr()
		if dcErr != nil || dc == 0 || addressErr != nil || endpoint.Port() == 0 ||
			ip.Zone() != "" || ip.Is4() != ipv4 || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return nil
		}
		id := int16(dc)
		if !slices.Contains(result[id], endpoint) {
			result[id] = append(result[id], endpoint)
		}
	}
	if scanner.Err() != nil || len(result) == 0 {
		return nil
	}
	return result
}

// These public defaults are from Telegram's getProxyConfig, getProxyConfigV6, and getProxySecret.
const defaultMiddleV4 = `
# force_probability 10 10
default 2;
proxy_for 1 149.154.175.50:8888;
proxy_for -1 149.154.175.50:8888;
proxy_for 2 149.154.161.144:8888;
proxy_for -2 149.154.161.184:8888;
proxy_for 203 91.105.192.110:443;
proxy_for -203 91.105.192.110:443;
proxy_for 3 149.154.175.100:8888;
proxy_for -3 149.154.175.100:8888;
proxy_for 4 91.108.4.156:8888;
proxy_for 4 91.108.4.217:8888;
proxy_for 4 91.108.4.129:8888;
proxy_for 4 91.108.4.194:8888;
proxy_for 4 91.108.4.161:8888;
proxy_for 4 91.108.4.213:8888;
proxy_for 4 91.108.4.171:8888;
proxy_for 4 91.108.4.208:8888;
proxy_for 4 91.108.4.178:8888;
proxy_for 4 91.108.4.144:8888;
proxy_for -4 149.154.164.250:8888;
proxy_for -4 149.154.165.109:8888;
proxy_for 5 91.108.56.142:8888;
proxy_for 5 91.108.56.114:8888;
proxy_for -5 91.108.56.142:8888;
proxy_for -5 91.108.56.114:8888;
`

const defaultMiddleV6 = `
proxy_for 1 [2001:0b28:f23d:f001:0000:0000:0000:000d]:8888;
proxy_for -1 [2001:0b28:f23d:f001:0000:0000:0000:000d]:8888;
proxy_for 2 [2001:067c:04e8:f002:0000:0000:0000:000d]:80;
proxy_for -2 [2001:067c:04e8:f002:0000:0000:0000:000d]:80;
proxy_for 3 [2001:0b28:f23d:f003:0000:0000:0000:000d]:8888;
proxy_for -3 [2001:0b28:f23d:f003:0000:0000:0000:000d]:8888;
proxy_for 4 [2001:067c:04e8:f004:0000:0000:0000:000d]:8888;
proxy_for -4 [2001:067c:04e8:f004:0000:0000:0000:000d]:8888;
proxy_for 5 [2001:0b28:f23f:f005:0000:0000:0000:000d]:8888;
proxy_for -5 [2001:0b28:f23f:f005:0000:0000:0000:000d]:8888;
`

const defaultMiddleKey = "c4f9faca9678e6bb48ad6c7e2ce5c0d24430645d554addeb55419e034da62721" +
	"d046eaab6e52ab14a95a443ecfb3463e79a05a66612adf9caeda8be9a80da698" +
	"6fb0a6ff387af84d88ef3a6413713e5c3377f6e1a3d47d99f5e0c56eece8f05c" +
	"54c490b079e31bef82ff0ee8f2b0a32756d249c5f21269816cb7061b265db212"
