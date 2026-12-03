package manage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"telyx/internal/panel"
)

var (
	handlePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{4,31}$`)
	botToken      = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{20,128}$`)
	botClient     = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
)

type apiError struct {
	status int
	code   string
}

func (e apiError) Error() string { return e.code }

func invalid(code string) error  { return apiError{http.StatusBadRequest, code} }
func missing(code string) error  { return apiError{http.StatusNotFound, code} }
func conflict(code string) error { return apiError{http.StatusConflict, code} }

type changeFunc func(*database) (operation string, target string, disconnect []int64, err error)

func (s *Store) change(actor string, update changeFunc) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changeLocked(actor, update)
}

func (s *Store) changeLocked(actor string, update changeFunc) error {
	if s.closed {
		return apiError{http.StatusServiceUnavailable, "state_unavailable"}
	}
	next := s.state
	next.Users = slices.Clone(s.state.Users)
	next.Sponsors = slices.Clone(s.state.Sponsors)
	next.Inbounds = slices.Clone(s.state.Inbounds)
	next.InboundTraffic = maps.Clone(s.state.InboundTraffic)
	next.Usage = maps.Clone(s.state.Usage)
	next.Traffic = maps.Clone(s.state.Traffic)
	operation, target, disconnect, err := update(&next)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	cutoff := now.AddDate(0, 0, -next.Settings.RetentionDays)
	events := make([]event, 0, min(len(next.Events)+1, maxEvents))
	events = append(events, event{At: now.UnixMilli(), Actor: actor, Action: operation, Target: target})
	for _, item := range next.Events {
		if len(events) == maxEvents || item.At < cutoff.UnixMilli() {
			break
		}
		events = append(events, item)
	}
	next.Events = events
	pruneTraffic(next.Traffic, cutoff.Format(dateFormat))
	if err := s.save(next); err != nil {
		s.lastSave = err
		return apiError{http.StatusServiceUnavailable, "state_write_failed"}
	}
	s.state = next
	s.dirty = false
	s.lastSave = nil
	for _, id := range disconnect {
		s.cancelUser(id)
	}
	return nil
}

func pruneTraffic(traffic map[string]counts, date string) {
	for key := range traffic {
		if key < date {
			delete(traffic, key)
		}
	}
}

func (s *Store) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.snapshot())
	})
	mux.HandleFunc("GET /api/presence", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.presence())
	})
	mux.HandleFunc("GET /api/server-metrics", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.metrics.snapshot())
	})
	mux.HandleFunc("GET /api/inbounds", s.listInbounds)
	mux.HandleFunc("POST /api/inbounds", s.editInbound)
	mux.HandleFunc("PATCH /api/inbounds/{id}", s.editInbound)
	mux.HandleFunc("DELETE /api/inbounds/{id}", s.editInbound)
	mux.HandleFunc("POST /api/users", s.editUser)
	mux.HandleFunc("PATCH /api/users/{id}", s.editUser)
	mux.HandleFunc("DELETE /api/users/{id}", s.userAction)
	mux.HandleFunc("POST /api/users/{id}/{action}", s.userAction)
	mux.HandleFunc("POST /api/users/bulk", s.bulkUsers)
	mux.HandleFunc("POST /api/sponsors", s.editSponsor)
	mux.HandleFunc("PATCH /api/sponsors/{id}", s.editSponsor)
	mux.HandleFunc("DELETE /api/sponsors/{id}", s.editSponsor)
	mux.HandleFunc("POST /api/sponsors/{id}/default", s.defaultSponsor)
	mux.HandleFunc("PATCH /api/settings", s.updateSettings)
	mux.HandleFunc("POST /api/bot/{action}", s.callBot)
	return mux
}

func (s *Store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if panel.Actor(r.Context()) == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	s.api.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func result(w http.ResponseWriter, err error) {
	if err == nil {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	var api apiError
	if !errors.As(err, &api) {
		api = apiError{http.StatusInternalServerError, "internal_error"}
	}
	writeJSON(w, api.status, map[string]string{"error": api.code})
}

func readBody(w http.ResponseWriter, r *http.Request, dst any) error {
	defer r.Body.Close()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if err := decoder.Decode(dst); err != nil {
		return invalid("invalid_json")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return invalid("invalid_json")
	}
	return nil
}

func (s *Store) editUser(w http.ResponseWriter, r *http.Request) {
	create := r.Method == http.MethodPost
	var input struct {
		Account
		Enabled *bool `json:"enabled"`
	}
	if err := readBody(w, r, &input); err != nil {
		result(w, err)
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	result(w, s.change(panel.Actor(r.Context()), func(db *database) (string, string, []int64, error) {
		return applyUserEdit(db, input.Account, id, create, time.Now(), input.Enabled)
	}))
}

func applyUser(db *database, input Account, id int64, create bool, now time.Time) (string, string, []int64, error) {
	return applyUserEdit(db, input, id, create, now, nil)
}

func applyUserEdit(db *database, input Account, id int64, create bool, now time.Time, enabled *bool) (string, string, []int64, error) {
	var old Account
	var index = -1
	if create {
		if len(db.Users) >= maxUsers {
			return "", "", nil, conflict("user_limit")
		}
		if input.Secret == "" {
			var err error
			input.Secret, err = randomHex(16)
			if err != nil {
				return "", "", nil, err
			}
		}
		input.ID, input.CreatedAt, input.Enabled = db.NextID+1, now.UnixMilli(), true
	} else {
		index = findUser(db.Users, id)
		if index < 0 {
			return "", "", nil, missing("user_not_found")
		}
		old = db.Users[index]
		if input.Secret == "" {
			input.Secret = old.Secret
		}
		input.ID, input.CreatedAt, input.Enabled = old.ID, old.CreatedAt, old.Enabled
	}
	if enabled != nil {
		input.Enabled = *enabled
	}

	input.Name = strings.TrimSpace(input.Name)
	input.Secret = strings.ToLower(input.Secret)
	if !namePattern.MatchString(input.Name) || utf8.RuneCountInString(input.Customer) > 80 ||
		utf8.RuneCountInString(input.Note) > 2000 {
		return "", "", nil, invalid("invalid_user")
	}
	if _, ok := decodeSecret(input.Secret); !ok {
		return "", "", nil, invalid("invalid_secret")
	}
	if !finiteRange(input.SpeedUp, 0, 100000) || !finiteRange(input.SpeedDown, 0, 100000) ||
		input.MaxIPs < 0 || input.MaxIPs > 4096 || input.MaxTCP < 0 || input.MaxTCP > 4096 ||
		input.Quota != nil && !finiteRange(*input.Quota, 0.000000001, 1_000_000) {
		return "", "", nil, invalid("invalid_limits")
	}
	if input.ExpiresAt != nil && (*input.ExpiresAt <= 0 || *input.ExpiresAt > 253402300799999) {
		return "", "", nil, invalid("invalid_expiration")
	}
	if input.Quota == nil || input.Period == "" {
		input.Period = "none"
	}
	switch input.Period {
	case "none", "daily", "weekly", "monthly":
	default:
		return "", "", nil, invalid("invalid_quota_period")
	}
	if input.Sponsor != "" && findSponsor(db.Sponsors, input.Sponsor) < 0 {
		return "", "", nil, missing("sponsor_not_found")
	}
	for _, existing := range db.Users {
		if existing.ID != input.ID && (strings.EqualFold(existing.Name, input.Name) || existing.Secret == input.Secret) {
			return "", "", nil, conflict("duplicate_user_or_secret")
		}
	}
	if create {
		db.NextID++
		db.Users = append(db.Users, input)
		return "ev.create", input.Name, nil, nil
	}
	usage := currentUsage(db.Usage[id], old.Period, now)
	if input.Period != old.Period {
		window := currentUsage(accountUsage{}, input.Period, now).Window
		usage.Window = window
	}
	db.Usage[id] = usage
	db.Users[index] = input
	disconnect := []int64(nil)
	if old.Secret != input.Secret || old.Enabled && !input.Enabled || old.MaxTCP != input.MaxTCP || old.MaxIPs != input.MaxIPs ||
		old.SpeedUp != input.SpeedUp || old.SpeedDown != input.SpeedDown ||
		!equalPtr(old.ExpiresAt, input.ExpiresAt) || !equalPtr(old.Quota, input.Quota) || old.Period != input.Period {
		disconnect = []int64{id}
	}
	return "ev.update", input.Name, disconnect, nil
}

func equalPtr[T comparable](left, right *T) bool {
	return left == right || left != nil && right != nil && *left == *right
}

func finiteRange(n, lower, upper float64) bool {
	return !math.IsNaN(n) && lower <= n && n <= upper
}

func (s *Store) userAction(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	action := r.PathValue("action")
	if r.Method == http.MethodDelete {
		action = "delete"
	}
	result(w, s.change(panel.Actor(r.Context()), func(db *database) (string, string, []int64, error) {
		name, disconnect, err := applyUserAction(db, id, action, "")
		return "ev." + action, name, disconnect, err
	}))
}

func applyUserAction(db *database, id int64, action string, sponsorship string) (string, []int64, error) {
	index := findUser(db.Users, id)
	if index < 0 {
		return "", nil, missing("user_not_found")
	}
	user := db.Users[index]
	disconnect := []int64(nil)
	switch action {
	case "enable":
		user.Enabled = true
	case "disable":
		user.Enabled = false
		disconnect = []int64{id}
	case "rotate":
		var err error
		user.Secret, err = randomHex(16)
		if err != nil {
			return "", nil, err
		}
		disconnect = []int64{id}
	case "reset":
		usage := currentUsage(db.Usage[id], user.Period, time.Now())
		usage.Bytes = 0
		db.Usage[id] = usage
	case "sponsor":
		if sponsorship != "" && findSponsor(db.Sponsors, sponsorship) < 0 {
			return "", nil, missing("sponsor_not_found")
		}
		user.Sponsor = sponsorship
	case "delete":
		db.Users = slices.Delete(db.Users, index, index+1)
		delete(db.Usage, id)
		return user.Name, []int64{id}, nil
	default:
		return "", nil, missing("unknown_action")
	}
	db.Users[index] = user
	return user.Name, disconnect, nil
}

func (s *Store) bulkUsers(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs     []int64 `json:"ids"`
		Action  string  `json:"action"`
		Sponsor string  `json:"sponsor"`
	}
	if err := readBody(w, r, &req); err != nil {
		result(w, err)
		return
	}
	if len(req.IDs) < 1 || len(req.IDs) > maxUsers {
		result(w, invalid("invalid_user_selection"))
		return
	}
	result(w, s.change(panel.Actor(r.Context()), func(db *database) (string, string, []int64, error) {
		seen := map[int64]bool{}
		disconnected := []int64{}
		for _, id := range req.IDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			_, cancel, err := applyUserAction(db, id, req.Action, req.Sponsor)
			if err != nil {
				return "", "", nil, err
			}
			disconnected = append(disconnected, cancel...)
		}
		return "ev.bulk", req.Action + " (" + strconv.Itoa(len(seen)) + ")", disconnected, nil
	}))
}

func (s *Store) editSponsor(w http.ResponseWriter, r *http.Request) {
	var input sponsor
	id := r.PathValue("id")
	if r.Method != http.MethodDelete {
		if err := readBody(w, r, &input); err != nil {
			result(w, err)
			return
		}
	}
	result(w, s.change(panel.Actor(r.Context()), func(db *database) (string, string, []int64, error) {
		i := findSponsor(db.Sponsors, id)
		if r.Method == http.MethodDelete {
			if i < 0 {
				return "", "", nil, missing("sponsor_not_found")
			}
			if id == db.Settings.DefaultSponsor {
				return "", "", nil, conflict("default_sponsor")
			}
			name := db.Sponsors[i].Name
			db.Sponsors = slices.Delete(db.Sponsors, i, i+1)
			for k, user := range db.Users {
				if user.Sponsor == id {
					db.Users[k].Sponsor = ""
				}
			}
			return "ev.sponsor", name, nil, nil
		}
		input.Name = strings.TrimSpace(input.Name)
		input.Tag = strings.ToLower(input.Tag)
		if _, ok := decodeSecret(input.Tag); !ok || input.Name == "" || utf8.RuneCountInString(input.Name) > 80 ||
			!handlePattern.MatchString(input.Handle) || utf8.RuneCountInString(input.Note) > 2000 {
			return "", "", nil, invalid("invalid_sponsor")
		}
		for _, existing := range db.Sponsors {
			if existing.ID != id && existing.Tag == input.Tag {
				return "", "", nil, conflict("duplicate_sponsor_tag")
			}
		}
		if r.Method == http.MethodPost {
			if len(db.Sponsors) >= maxSponsors {
				return "", "", nil, conflict("sponsor_limit")
			}
			key, err := randomHex(8)
			if err != nil {
				return "", "", nil, err
			}
			input.ID, input.CreatedAt = "s"+key, time.Now().UnixMilli()
			db.Sponsors = append(db.Sponsors, input)
		} else {
			if i < 0 {
				return "", "", nil, missing("sponsor_not_found")
			}
			input.ID, input.CreatedAt = id, db.Sponsors[i].CreatedAt
			db.Sponsors[i] = input
		}
		return "ev.sponsor", input.Name, nil, nil
	}))
}

func (s *Store) defaultSponsor(w http.ResponseWriter, r *http.Request) {
	result(w, s.change(panel.Actor(r.Context()), func(db *database) (string, string, []int64, error) {
		id := r.PathValue("id")
		i := findSponsor(db.Sponsors, id)
		if i < 0 {
			return "", "", nil, missing("sponsor_not_found")
		}
		db.Settings.DefaultSponsor = id
		return "ev.sponsorDefault", db.Sponsors[i].Name, nil, nil
	}))
}

func (s *Store) updateSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PanelName      *string `json:"panelName"`
		SessionMinutes *int    `json:"sessionMinutes"`
		RetentionDays  *int    `json:"retentionDays"`
		DefaultSponsor *string `json:"defaultSponsor"`
	}
	if err := readBody(w, r, &req); err != nil {
		result(w, err)
		return
	}
	result(w, s.change(panel.Actor(r.Context()), func(db *database) (string, string, []int64, error) {
		if req.PanelName != nil {
			name := strings.TrimSpace(*req.PanelName)
			if name == "" || utf8.RuneCountInString(name) > 80 {
				return "", "", nil, invalid("invalid_panel_name")
			}
			db.Settings.PanelName = name
		}
		if req.SessionMinutes != nil {
			if *req.SessionMinutes < 5 || *req.SessionMinutes > 1440 {
				return "", "", nil, invalid("invalid_session_interval")
			}
			db.Settings.SessionMinutes = *req.SessionMinutes
		}
		if req.RetentionDays != nil {
			if *req.RetentionDays < 1 || *req.RetentionDays > 365 {
				return "", "", nil, invalid("invalid_retention")
			}
			db.Settings.RetentionDays = *req.RetentionDays
		}
		if req.DefaultSponsor != nil {
			if *req.DefaultSponsor != "" && findSponsor(db.Sponsors, *req.DefaultSponsor) < 0 {
				return "", "", nil, missing("sponsor_not_found")
			}
			db.Settings.DefaultSponsor = *req.DefaultSponsor
		}
		return "ev.settings", "TELYX", nil, nil
	}))
}

func (s *Store) callBot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
		Admin string `json:"admin"`
	}
	if err := readBody(w, r, &req); err != nil {
		result(w, err)
		return
	}
	admin, err := strconv.ParseInt(req.Admin, 10, 64)
	if !botToken.MatchString(req.Token) || err != nil || admin <= 0 {
		result(w, invalid("invalid_bot_parameters"))
		return
	}
	var operation string
	data := []byte("{}")
	switch r.PathValue("action") {
	case "verify":
		operation = "getMe"
	case "test":
		operation = "sendMessage"
		data, _ = json.Marshal(map[string]any{"chat_id": admin, "text": "TELYX — Telegram bot connection test"})
	default:
		result(w, missing("unknown_bot_action"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://api.telegram.org/bot"+req.Token+"/"+operation, bytes.NewReader(data))
	if err != nil {
		result(w, invalid("invalid_bot_parameters"))
		return
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := botClient.Do(request)
	if err != nil {
		result(w, apiError{http.StatusBadGateway, "bot_request_failed"})
		return
	}
	defer response.Body.Close()
	var upstream struct {
		OK     bool `json:"ok"`
		Result struct {
			ID        int64  `json:"id"`
			FirstName string `json:"first_name"`
			Username  string `json:"username"`
		} `json:"result"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&upstream) != nil || !upstream.OK {
		result(w, apiError{http.StatusBadGateway, "bot_request_failed"})
		return
	}
	writeJSON(w, http.StatusOK, upstream)
}
