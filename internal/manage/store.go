// Package manage stores administrator-managed settings and accounts for the live relay.
package manage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"telyx/internal/core"
)

const (
	Version      = "3.3.6"
	maxUsers     = 512
	maxSponsors  = 256
	maxEvents    = 1000
	gigabyte     = 1_000_000_000
	maxStateSize = 12 << 20
	dateFormat   = "2006-01-02"
)

var (
	errAdmission = errors.New("proxy account unavailable")
	namePattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	hostPattern  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

type Account struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Customer  string   `json:"customer"`
	Secret    string   `json:"secret"`
	Note      string   `json:"note"`
	Quota     *float64 `json:"quota"`
	Period    string   `json:"period"`
	ExpiresAt *int64   `json:"expiresAt"`
	MaxIPs    int      `json:"maxIps"`
	MaxTCP    int      `json:"maxTcp"`
	SpeedUp   float64  `json:"speedUp"`
	SpeedDown float64  `json:"speedDown"`
	Enabled   bool     `json:"enabled"`
	Sponsor   string   `json:"sponsor"`
	CreatedAt int64    `json:"createdAt"`
}

type sponsor struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Handle    string `json:"handle"`
	Tag       string `json:"tag"`
	Note      string `json:"note"`
	CreatedAt int64  `json:"createdAt"`
}

type settings struct {
	PanelName      string `json:"panelName"`
	SessionMinutes int    `json:"sessionMinutes"`
	RetentionDays  int    `json:"retentionDays"`
	DefaultSponsor string `json:"defaultSponsor"`
}

type counts struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type accountUsage struct {
	Bytes    int64  `json:"bytes"`
	Window   string `json:"window"`
	LastSeen int64  `json:"lastSeen"`
}

type event struct {
	At     int64  `json:"ts"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target"`
}

type database struct {
	NextID         int64                  `json:"nextId"`
	Users          []Account              `json:"users"`
	Sponsors       []sponsor              `json:"sponsors"`
	Inbounds       []inbound              `json:"inbounds,omitempty"`
	Settings       settings               `json:"settings"`
	Usage          map[int64]accountUsage `json:"usage"`
	Traffic        map[string]counts      `json:"traffic"`
	InboundTraffic map[string]counts      `json:"inboundTraffic,omitempty"`
	Events         []event                `json:"events"`
}

type lease struct {
	ip             netip.Addr
	inboundID      string
	context        context.Context
	cancel         context.CancelFunc
	chargedTraffic bool
}

type Store struct {
	api           http.Handler
	mu            sync.Mutex
	state         database
	directory     string
	lock          *os.File
	publicHost    string
	publicPort    int
	version       string
	started       time.Time
	online        bool
	dirty         bool
	active        map[int64]map[*lease]struct{}
	done          chan struct{}
	stop          chan struct{}
	closeOnce     sync.Once
	closeErr      error
	closed        bool
	lastSave      error
	inbounds      inboundRuntime
	metrics       *hostMonitor
	relay         *core.Relay
	middleIP      netip.Addr
	sponsorRoutes map[string]sponsorObservation
}

func Open(stateDir, publicHost string, publicPort int) (*Store, error) {
	if publicPort < 1 || publicPort > 65535 || !validHost(publicHost) {
		return nil, errors.New("invalid public proxy address")
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(stateDir, ".proxy-state.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("the state directory is already in use")
	}
	s := &Store{
		directory: stateDir, lock: lock, publicHost: publicHost, publicPort: publicPort, version: Version,
		started: time.Now(), active: make(map[int64]map[*lease]struct{}),
		done: make(chan struct{}), stop: make(chan struct{}),
		relay: core.NewRelay(),
		state: database{
			Settings: settings{PanelName: "TELYX Panel", SessionMinutes: 30, RetentionDays: 90},
		},
	}
	if err := s.load(); err != nil {
		lock.Close()
		return nil, err
	}
	s.metrics = newHostMonitor(stateDir)
	s.api = s.routes()
	go s.flushRegularly()
	go s.metrics.run(s.stop)
	return s, nil
}

func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == "" && !addr.IsUnspecified()
	}
	if !hostPattern.MatchString(host) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

func (s *Store) load() error {
	path := filepath.Join(s.directory, "proxy-state.json")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		info, infoErr := f.Stat()
		if infoErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxStateSize {
			return errors.New("proxy state must be a private regular file")
		}
		data, err := io.ReadAll(io.LimitReader(f, maxStateSize+1))
		if err != nil || len(data) > maxStateSize || json.Unmarshal(data, &s.state) != nil {
			return errors.New("cannot read stored proxy state")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.state.Usage == nil {
		s.state.Usage = make(map[int64]accountUsage)
	}
	if s.state.Traffic == nil {
		s.state.Traffic = make(map[string]counts)
	}
	if s.state.InboundTraffic == nil {
		s.state.InboundTraffic = make(map[string]counts)
	}
	return nil
}

func (s *Store) save(state database) error {
	file, err := os.CreateTemp(s.directory, ".proxy-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(state)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(file.Name(), filepath.Join(s.directory, "proxy-state.json")); err != nil {
		return err
	}
	if dir, err := os.Open(s.directory); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func (s *Store) flushRegularly() {
	defer close(s.done)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.mu.Lock()
			_ = s.flush()
			s.mu.Unlock()
		case <-s.stop:
			return
		}
	}
}

func (s *Store) flush() error {
	if s.dirty {
		pruneTraffic(s.state.Traffic, time.Now().UTC().AddDate(0, 0, -s.state.Settings.RetentionDays).Format(dateFormat))
		s.lastSave = s.save(s.state)
		s.dirty = s.lastSave != nil
	}
	return s.lastSave
}

func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		close(s.stop)
		<-s.done
		<-s.metrics.done
		s.mu.Lock()
		s.closed = true
		for id := range s.inbounds.running {
			s.stopInboundLocked(id)
		}
		for id := range s.active {
			s.cancelUser(id)
		}
		s.closeErr = errors.Join(s.flush(), s.lock.Close())
		s.mu.Unlock()
		s.inbounds.workers.Wait()
	})
	return s.closeErr
}

func (s *Store) SetBuildVersion(version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version = version
}

// SetMiddleProxyPublicIP supplies the public egress IP when a NAT separates it from the listener.
func (s *Store) SetMiddleProxyPublicIP(address netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.middleIP = address.Unmap()
}

func (s *Store) SetProxyOnline(online bool) {
	s.mu.Lock()
	s.online = online
	s.mu.Unlock()
}

func (s *Store) SessionTTL() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Duration(s.state.Settings.SessionMinutes) * time.Minute
}

func (s *Store) Credentials() []core.Credential {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	credentials := make([]core.Credential, 0, len(s.state.Users))
	for _, account := range s.state.Users {
		if account.Enabled && !expired(account, now) {
			if secret, ok := decodeSecret(account.Secret); ok {
				credentials = append(credentials, core.Credential{ID: account.ID, Secret: secret})
			}
		}
	}
	return credentials
}

func (s *Store) Admit(credential core.Credential, source netip.Addr) (*core.Session, error) {
	return s.admit(credential, source, primaryInboundID, nil)
}

func (s *Store) admit(credential core.Credential, source netip.Addr, id string, listener *inboundListener) (*core.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || listener != nil && (s.inbounds.running[id] != listener || listener.context.Err() != nil) {
		return nil, errAdmission
	}
	i := findUser(s.state.Users, credential.ID)
	if i < 0 {
		return nil, errAdmission
	}
	account := s.state.Users[i]
	now := time.Now()
	secret, ok := decodeSecret(account.Secret)
	if !ok || subtle.ConstantTimeCompare(secret[:], credential.Secret[:]) != 1 ||
		!account.Enabled || expired(account, now) {
		return nil, errAdmission
	}
	usage := currentUsage(s.state.Usage[account.ID], account.Period, now)
	if account.Quota != nil && usage.Bytes >= quotaBytes(account) {
		return nil, errAdmission
	}
	leases := s.active[account.ID]
	if account.MaxTCP > 0 && len(leases) >= account.MaxTCP {
		return nil, errAdmission
	}
	source = source.Unmap()
	if account.MaxIPs > 0 {
		ips := make(map[netip.Addr]struct{}, len(leases))
		for item := range leases {
			ips[item.ip] = struct{}{}
		}
		if _, seen := ips[source]; !seen && len(ips) >= account.MaxIPs {
			return nil, errAdmission
		}
	}
	var ctx context.Context
	var cancel context.CancelFunc
	parent := context.Background()
	if listener != nil {
		parent = listener.context
	}
	if account.ExpiresAt != nil {
		ctx, cancel = context.WithDeadline(parent, time.UnixMilli(*account.ExpiresAt))
	} else {
		ctx, cancel = context.WithCancel(parent)
	}
	item := &lease{ip: source, inboundID: id, context: ctx, cancel: cancel}
	if leases == nil {
		leases = make(map[*lease]struct{})
		s.active[account.ID] = leases
	}
	leases[item] = struct{}{}
	usage.LastSeen = now.UnixMilli()
	s.state.Usage[account.ID] = usage
	s.dirty = true
	session := &core.Session{
		Context: ctx, SpeedUp: bytesPerSecond(account.SpeedUp), SpeedDown: bytesPerSecond(account.SpeedDown),
		Charge: func(up, down int64) bool {
			return s.charge(account.ID, item, up, down)
		},
		Release: func() {
			cancel()
			s.mu.Lock()
			delete(s.active[account.ID], item)
			if len(s.active[account.ID]) == 0 {
				delete(s.active, account.ID)
			}
			s.mu.Unlock()
		},
	}
	s.setSessionSponsor(session, account, id)
	return session, nil
}

func (s *Store) charge(id int64, item *lease, up, down int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, stillActive := s.active[id][item]
	i := findUser(s.state.Users, id)
	if !stillActive || i < 0 || item.context.Err() != nil || up < 0 || down < 0 || up > math.MaxInt64-down {
		return false
	}
	account := s.state.Users[i]
	now := time.Now()
	usage := currentUsage(s.state.Usage[id], account.Period, now)
	size := up + down
	if account.Quota != nil && size > quotaBytes(account)-usage.Bytes {
		return false
	}
	item.chargedTraffic = item.chargedTraffic || size > 0
	usage.Bytes = saturate(usage.Bytes, size)
	usage.LastSeen = now.UnixMilli()
	s.state.Usage[id] = usage
	day := now.UTC().Format(dateFormat)
	bucket := s.state.Traffic[day]
	bucket.Up, bucket.Down = saturate(bucket.Up, up), saturate(bucket.Down, down)
	s.state.Traffic[day] = bucket
	if size > 0 {
		inbound := s.state.InboundTraffic[item.inboundID]
		inbound.Up, inbound.Down = saturate(inbound.Up, up), saturate(inbound.Down, down)
		s.state.InboundTraffic[item.inboundID] = inbound
	}
	s.dirty = true
	return true
}

func saturate(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func (s *Store) cancelUser(id int64) {
	for item := range s.active[id] {
		item.cancel()
	}
	delete(s.active, id)
}

func expired(account Account, now time.Time) bool {
	return account.ExpiresAt != nil && *account.ExpiresAt <= now.UnixMilli()
}

func currentUsage(usage accountUsage, period string, now time.Time) accountUsage {
	now = now.UTC()
	var window string
	switch period {
	case "daily":
		window = now.Format(dateFormat)
	case "weekly":
		year, week := now.ISOWeek()
		window = fmt.Sprintf("%04d-W%02d", year, week)
	case "monthly":
		window = now.Format("2006-01")
	}
	if usage.Window != window {
		// Changing a user's period is distinct from encountering a new period on the clock.
		if usage.Window != "" {
			usage.Bytes = 0
		}
		usage.Window = window
	}
	return usage
}

func quotaBytes(a Account) int64 {
	return int64(math.Round(*a.Quota * gigabyte))
}

func bytesPerSecond(mbps float64) int64 {
	if mbps == 0 {
		return 0
	}
	return max(1, int64(math.Round(mbps*125_000)))
}

func decodeSecret(value string) ([16]byte, bool) {
	var secret [16]byte
	if len(value) != hex.EncodedLen(len(secret)) {
		return secret, false
	}
	_, err := hex.Decode(secret[:], []byte(value))
	return secret, err == nil
}

func randomHex(count int) (string, error) {
	buffer := make([]byte, count)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return hex.EncodeToString(buffer), nil
}

func findUser(accounts []Account, id int64) int {
	return slices.IndexFunc(accounts, func(a Account) bool { return a.ID == id })
}

func findSponsor(items []sponsor, id string) int {
	return slices.IndexFunc(items, func(s sponsor) bool { return s.ID == id })
}

type accountView struct {
	Account
	Used     float64  `json:"used"`
	LastSeen *int64   `json:"lastSeen"`
	IPs      []string `json:"ips"`
	Link     string   `json:"link"`
}

type trafficView struct {
	Date string  `json:"date"`
	Up   float64 `json:"up"`
	Down float64 `json:"down"`
}

type settingsView struct {
	settings
	PublicHost string `json:"publicHost"`
	PublicPort int    `json:"publicPort"`
}

type engineView struct {
	Status      string `json:"status"`
	Version     string `json:"version"`
	Mode        string `json:"mode"`
	Uptime      int64  `json:"uptimeMs"`
	Connections int    `json:"connections"`
	PublicHost  string `json:"publicHost"`
	PublicPort  int    `json:"publicPort"`
	StorageOK   bool   `json:"storageOK"`
}

type snapshot struct {
	Users    []accountView `json:"users"`
	Sponsors []sponsorView `json:"sponsors"`
	Settings settingsView  `json:"settings"`
	Traffic  []trafficView `json:"traffic"`
	Events   []event       `json:"logs"`
	Engine   engineView    `json:"engine"`
}

func (s *Store) snapshot() snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	r := snapshot{
		Users:    make([]accountView, 0, len(s.state.Users)),
		Sponsors: s.sponsorViewsLocked(),
		Settings: settingsView{settings: s.state.Settings, PublicHost: s.publicHost, PublicPort: s.publicPort},
		Traffic:  make([]trafficView, 0, len(s.state.Traffic)),
		Events:   []event{},
		Engine: engineView{Status: "offline", Version: s.version, Mode: "dd",
			Uptime: now.Sub(s.started).Milliseconds(), PublicHost: s.publicHost,
			PublicPort: s.publicPort, StorageOK: s.lastSave == nil},
	}
	if s.online {
		r.Engine.Status = "online"
	}
	for _, account := range s.state.Users {
		usage := currentUsage(s.state.Usage[account.ID], account.Period, now)
		view := accountView{Account: account, Used: float64(usage.Bytes) / gigabyte, IPs: []string{},
			Link: proxyLink(s.publicHost, s.publicPort, account.Secret)}
		if usage.LastSeen > 0 {
			view.LastSeen = &usage.LastSeen
		}
		seen := map[netip.Addr]bool{}
		for item := range s.active[account.ID] {
			r.Engine.Connections++
			if !seen[item.ip] {
				view.IPs = append(view.IPs, item.ip.String())
				seen[item.ip] = true
			}
		}
		sort.Strings(view.IPs)
		r.Users = append(r.Users, view)
	}
	oldest := now.UTC().AddDate(0, 0, -s.state.Settings.RetentionDays)
	for _, e := range s.state.Events {
		if e.At >= oldest.UnixMilli() {
			r.Events = append(r.Events, e)
		}
	}
	for date, total := range s.state.Traffic {
		if date >= oldest.Format(dateFormat) {
			r.Traffic = append(r.Traffic, trafficView{Date: date, Up: float64(total.Up) / gigabyte, Down: float64(total.Down) / gigabyte})
		}
	}
	sort.Slice(r.Traffic, func(i, j int) bool { return r.Traffic[i].Date < r.Traffic[j].Date })
	return r
}

func proxyLink(host string, port int, secret string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	}
	query := url.Values{"server": {host}, "port": {strconv.Itoa(port)}, "secret": {"dd" + secret}}
	return (&url.URL{Scheme: "tg", Host: "proxy", RawQuery: query.Encode()}).String()
}
