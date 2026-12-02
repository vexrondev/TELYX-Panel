package manage

import (
	"net/netip"
	"sort"
)

type accountPresence struct {
	ID          int64    `json:"id"`
	Connections int      `json:"connections"`
	IPs         []string `json:"ips"`
}

type presenceView struct {
	Online bool              `json:"online"`
	Users  []accountPresence `json:"users"`
}

func (s *Store) presence() presenceView {
	s.mu.Lock()
	defer s.mu.Unlock()

	view := presenceView{Online: s.online && !s.closed, Users: []accountPresence{}}
	if !view.Online {
		return view
	}
	for id, leases := range s.active {
		account := accountPresence{ID: id}
		seen := make(map[netip.Addr]bool)
		for item := range leases {
			if !item.chargedTraffic || item.context.Err() != nil {
				continue
			}
			account.Connections++
			if !seen[item.ip] {
				account.IPs = append(account.IPs, item.ip.String())
				seen[item.ip] = true
			}
		}
		if account.Connections > 0 {
			sort.Strings(account.IPs)
			view.Users = append(view.Users, account)
		}
	}
	sort.Slice(view.Users, func(i, j int) bool { return view.Users[i].ID < view.Users[j].ID })
	return view
}
