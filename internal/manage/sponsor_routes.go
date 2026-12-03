package manage

import (
	"net/netip"
	"slices"
	"time"

	"telyx/internal/core"
)

type sponsorObservation struct {
	tag   string
	state string
	at    int64
}

type sponsorView struct {
	sponsor
	RouteState string `json:"routeState"`
	RouteAt    int64  `json:"routeAt,omitempty"`
}

func (s *Store) setSessionSponsor(session *core.Session, account Account, inboundID string) {
	id := account.Sponsor
	if id == "" {
		id = s.state.Settings.DefaultSponsor
	}
	if id == "" {
		return
	}
	index := findSponsor(s.state.Sponsors, id)
	if index < 0 {
		return
	}
	selected := s.state.Sponsors[index]
	tag, valid := decodeSecret(selected.Tag)
	if !valid {
		return
	}
	session.SponsorTag = &tag
	session.SponsorPublicIP = s.middleIP
	if !session.SponsorPublicIP.IsValid() {
		host := s.publicHost
		if i := slices.IndexFunc(s.state.Inbounds, func(record inbound) bool { return record.ID == inboundID }); i >= 0 && s.state.Inbounds[i].PublicHost != "" {
			host = s.state.Inbounds[i].PublicHost
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			session.SponsorPublicIP = ip.Unmap()
		}
	}
	session.SponsorRoute = func(state string) {
		s.recordSponsorRoute(selected.ID, selected.Tag, state)
	}
}

func (s *Store) recordSponsorRoute(id, tag, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := findSponsor(s.state.Sponsors, id)
	if s.closed || index < 0 || s.state.Sponsors[index].Tag != tag {
		return
	}
	if s.sponsorRoutes == nil {
		s.sponsorRoutes = make(map[string]sponsorObservation)
	}
	if len(s.sponsorRoutes) >= maxSponsors {
		for oldID := range s.sponsorRoutes {
			if findSponsor(s.state.Sponsors, oldID) < 0 {
				delete(s.sponsorRoutes, oldID)
			}
		}
	}
	s.sponsorRoutes[id] = sponsorObservation{tag: tag, state: status, at: time.Now().UnixMilli()}
}

func (s *Store) sponsorViewsLocked() []sponsorView {
	views := make([]sponsorView, 0, len(s.state.Sponsors))
	for _, record := range s.state.Sponsors {
		view := sponsorView{sponsor: record, RouteState: "pending"}
		if observation, ok := s.sponsorRoutes[record.ID]; ok && observation.tag == record.Tag {
			view.RouteState = observation.state
			view.RouteAt = observation.at
		}
		views = append(views, view)
	}
	return views
}
