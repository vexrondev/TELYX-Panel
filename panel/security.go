package main

import (
	"log"
	"sync"
	"time"
)

const (
	globalWindow   = 10 * time.Minute
	globalMaxFails = 60
	globalPause    = 10 * time.Minute
)

// globalGuard limits sign-in attempts across all addresses, so an attack
// spread over many IPs is also slowed down.
type globalGuard struct {
	mu     sync.Mutex
	fails  []time.Time
	paused time.Time
}

// allow reports whether a sign-in attempt may proceed.
func (g *globalGuard) allow() (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if now.Before(g.paused) {
		return false, g.paused.Sub(now)
	}
	return true, 0
}

// clear forgets recorded failures after a successful sign-in, so an attack
// that has ended does not keep the administrator locked out.
func (g *globalGuard) clear() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.fails = nil
	g.paused = time.Time{}
}

// fail records one failed sign-in and pauses sign-in when the limit is reached.
func (g *globalGuard) fail() {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	kept := g.fails[:0]
	for _, t := range g.fails {
		if now.Sub(t) < globalWindow {
			kept = append(kept, t)
		}
	}
	g.fails = append(kept, now)
	if len(g.fails) >= globalMaxFails {
		g.paused = now.Add(globalPause)
		g.fails = nil
		log.Printf("sign-in paused for %v after repeated failed attempts", globalPause)
	}
}
