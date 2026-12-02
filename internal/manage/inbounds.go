package manage

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"telyx/internal/core"
	"telyx/internal/panel"
)

const (
	primaryInboundID = "primary"
	maxInbounds      = 16
)

type inbound struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Listen     string `json:"listen"`
	Port       int    `json:"port"`
	PublicHost string `json:"publicHost"`
	Enabled    bool   `json:"enabled"`
}

type inboundPatch struct {
	Name       *string `json:"name"`
	Listen     *string `json:"listen"`
	Port       *int    `json:"port"`
	PublicHost *string `json:"publicHost"`
	Enabled    *bool   `json:"enabled"`
}

type inboundView struct {
	inbound
	Primary     bool   `json:"primary"`
	Online      bool   `json:"online"`
	Mode        string `json:"mode"`
	Connections int    `json:"connections"`
	ActiveUsers int    `json:"activeUsers"`
	UpBytes     int64  `json:"upBytes"`
	DownBytes   int64  `json:"downBytes"`
	Error       string `json:"error,omitempty"`
}

type inboundListener struct {
	context  context.Context
	cancel   context.CancelFunc
	listener net.Listener
}

type inboundRuntime struct {
	context       context.Context
	primaryListen string
	running       map[string]*inboundListener
	failed        map[string]string
	workers       sync.WaitGroup
}

type inboundAccounts struct {
	*Store
	id       string
	listener *inboundListener
}

func (a inboundAccounts) Admit(credential core.Credential, source netip.Addr) (*core.Session, error) {
	return a.admit(credential, source, a.id, a.listener)
}

// StartInbounds restores configured listeners under the process lifetime. A failed
// additional bind remains visible in the panel without interrupting the primary listener.
func (s *Store) StartInbounds(ctx context.Context, primary *net.TCPAddr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.inbounds.context != nil || ctx.Err() != nil {
		return
	}
	s.inbounds.context = ctx
	s.inbounds.primaryListen = primary.IP.String()
	s.inbounds.running = make(map[string]*inboundListener)
	s.inbounds.failed = make(map[string]string)
	for _, record := range s.state.Inbounds {
		if !record.Enabled {
			continue
		}
		listener, err := s.bindInbound(record)
		if err != nil {
			log.Printf("TELYX inbound %s could not bind: %v", record.ID, err)
			s.inbounds.failed[record.ID] = inboundBindError(err).Error()
			continue
		}
		s.startInboundLocked(record.ID, listener)
	}
}

// ServeProxy runs the primary listener using the same account and relay limits as the additional listeners.
func (s *Store) ServeProxy(ctx context.Context, listener net.Listener) error {
	return s.relay.Serve(ctx, listener, s)
}

func (s *Store) bindInbound(record inbound) (net.Listener, error) {
	address, err := netip.ParseAddr(record.Listen)
	if err != nil || address.Zone() != "" || record.Port < 1 || record.Port > 65535 || record.Port == s.publicPort || record.ID == primaryInboundID {
		return nil, errors.New("invalid saved inbound address")
	}
	network := "tcp6"
	if address.Is4() {
		network = "tcp4"
	}
	return net.Listen(network, net.JoinHostPort(address.String(), strconv.Itoa(record.Port)))
}

func inboundBindError(err error) error {
	if errors.Is(err, syscall.EADDRINUSE) {
		return conflict("inbound_port_in_use")
	}
	return conflict("inbound_bind_failed")
}

func (s *Store) startInboundLocked(id string, listener net.Listener) {
	ctx, cancel := context.WithCancel(s.inbounds.context)
	runtime := &inboundListener{context: ctx, cancel: cancel, listener: listener}
	s.inbounds.running[id] = runtime
	delete(s.inbounds.failed, id)
	s.inbounds.workers.Add(1)
	go func() {
		defer s.inbounds.workers.Done()
		err := s.relay.Serve(ctx, listener, inboundAccounts{Store: s, id: id, listener: runtime})
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.inbounds.running[id] == runtime {
			s.stopInboundLocked(id)
			if s.inbounds.context.Err() == nil {
				s.inbounds.failed[id] = "inbound_bind_failed"
				log.Printf("TELYX inbound %s stopped: %v", id, err)
			}
		}
	}()
}

func (s *Store) stopInboundLocked(id string) {
	if runtime := s.inbounds.running[id]; runtime != nil {
		delete(s.inbounds.running, id)
		runtime.cancel()
		_ = runtime.listener.Close()
	}
}

func (s *Store) listInbounds(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	view := s.inboundViewsLocked()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string][]inboundView{"inbounds": view})
}

func (s *Store) inboundViewsLocked() []inboundView {
	primary := inbound{ID: primaryInboundID, Name: "Primary", Listen: s.inbounds.primaryListen, Port: s.publicPort, PublicHost: s.publicHost, Enabled: true}
	views := make([]inboundView, 0, len(s.state.Inbounds)+1)
	views = append(views, s.inboundViewLocked(primary, true))
	indexes := map[string]int{primaryInboundID: 0}
	for _, inbound := range s.state.Inbounds {
		indexes[inbound.ID] = len(views)
		views = append(views, s.inboundViewLocked(inbound, false))
	}
	for _, leases := range s.active {
		seen := make(map[string]bool)
		for lease := range leases {
			index, ok := indexes[lease.inboundID]
			if !ok || !views[index].Online || !lease.chargedTraffic || lease.context.Err() != nil {
				continue
			}
			views[index].Connections++
			if !seen[lease.inboundID] {
				views[index].ActiveUsers++
				seen[lease.inboundID] = true
			}
		}
	}
	return views
}

func (s *Store) inboundViewLocked(record inbound, primary bool) inboundView {
	if record.PublicHost == "" {
		record.PublicHost = s.publicHost
	}
	traffic := s.state.InboundTraffic[record.ID]
	state := inboundView{inbound: record, Primary: primary, Mode: "dd", UpBytes: traffic.Up, DownBytes: traffic.Down}
	if primary {
		state.Online = s.online && !s.closed
	} else {
		runtime := s.inbounds.running[record.ID]
		state.Online = runtime != nil && runtime.context.Err() == nil
		state.Error = s.inbounds.failed[record.ID]
	}
	return state
}

func (s *Store) editInbound(w http.ResponseWriter, r *http.Request) {
	var patch inboundPatch
	remove := r.Method == http.MethodDelete
	if !remove {
		if err := readBody(w, r, &patch); err != nil {
			result(w, err)
			return
		}
	}
	id := r.PathValue("id")
	record, err := s.changeInbound(panel.Actor(r.Context()), id, patch, remove)
	if err != nil || remove {
		result(w, err)
		return
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeJSON(w, status, record)
}

func (s *Store) changeInbound(actor, id string, patch inboundPatch, remove bool) (inboundView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.inbounds.context == nil || s.inbounds.context.Err() != nil {
		return inboundView{}, apiError{http.StatusServiceUnavailable, "state_unavailable"}
	}
	if id == primaryInboundID {
		return inboundView{}, conflict("inbound_primary_readonly")
	}
	index := slices.IndexFunc(s.state.Inbounds, func(record inbound) bool { return record.ID == id })
	if index < 0 && (id != "" || remove) {
		return inboundView{}, missing("inbound_not_found")
	}
	if remove {
		return inboundView{}, s.removeInboundLocked(actor, index)
	}

	record := inbound{Enabled: true, Listen: "0.0.0.0"}
	if index >= 0 {
		record = s.state.Inbounds[index]
	} else {
		if len(s.state.Inbounds) >= maxInbounds {
			return inboundView{}, conflict("inbound_limit")
		}
		key, err := randomHex(8)
		if err != nil {
			return inboundView{}, err
		}
		record.ID = "i" + key
	}
	previous := record
	if err := applyInboundPatch(&record, patch); err != nil {
		return inboundView{}, err
	}
	if record.Port == s.publicPort || slices.ContainsFunc(s.state.Inbounds, func(item inbound) bool {
		return item.ID != record.ID && item.Port == record.Port
	}) {
		return inboundView{}, conflict("inbound_port_in_use")
	}
	running := s.inbounds.running[record.ID]
	keepListener := record.Enabled && running != nil && previous.Port == record.Port && previous.Listen == record.Listen
	var next net.Listener
	if record.Enabled && !keepListener {
		listener, err := s.bindInbound(record)
		if err != nil {
			return inboundView{}, inboundBindError(err)
		}
		next = listener
	}
	err := s.changeLocked(actor, func(db *database) (string, string, []int64, error) {
		if index < 0 {
			db.Inbounds = append(db.Inbounds, record)
			return "ev.inboundCreate", record.Name, nil, nil
		}
		db.Inbounds[index] = record
		return "ev.inboundUpdate", record.Name, nil, nil
	})
	if err != nil {
		if next != nil {
			_ = next.Close()
		}
		return inboundView{}, err
	}
	if !keepListener {
		s.stopInboundLocked(record.ID)
		delete(s.inbounds.failed, record.ID)
		if next != nil {
			s.startInboundLocked(record.ID, next)
		}
	}
	if index < 0 {
		index = len(s.state.Inbounds) - 1
	}
	return s.inboundViewsLocked()[index+1], nil
}

func (s *Store) removeInboundLocked(actor string, index int) error {
	record := s.state.Inbounds[index]
	err := s.changeLocked(actor, func(db *database) (string, string, []int64, error) {
		db.Inbounds = slices.Delete(db.Inbounds, index, index+1)
		delete(db.InboundTraffic, record.ID)
		return "ev.inboundDelete", record.Name, nil, nil
	})
	if err == nil {
		s.stopInboundLocked(record.ID)
		delete(s.inbounds.failed, record.ID)
	}
	return err
}

func applyInboundPatch(record *inbound, patch inboundPatch) error {
	if patch.Name != nil {
		record.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.Listen != nil {
		record.Listen = strings.TrimSpace(*patch.Listen)
		if record.Listen == "" {
			record.Listen = "0.0.0.0"
		}
	}
	if patch.Port != nil {
		record.Port = *patch.Port
	}
	if patch.PublicHost != nil {
		record.PublicHost = strings.TrimSpace(*patch.PublicHost)
	}
	if patch.Enabled != nil {
		record.Enabled = *patch.Enabled
	}
	if record.Name == "" || utf8.RuneCountInString(record.Name) > 60 {
		return invalid("invalid_inbound_name")
	}
	if record.Port < 1 || record.Port > 65535 {
		return invalid("invalid_inbound_port")
	}
	address, err := netip.ParseAddr(record.Listen)
	if err != nil || address.Zone() != "" {
		return invalid("invalid_inbound_listen")
	}
	if record.PublicHost != "" && !validHost(record.PublicHost) {
		return invalid("invalid_inbound_public_host")
	}
	record.Listen = address.Unmap().String()
	return nil
}
