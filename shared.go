package line

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"sync"
	"time"
)

// InstanceID names this process for as long as it runs (service.instance.id).
var InstanceID = func() string { b := make([]byte, 16); rand.Read(b); return hex.EncodeToString(b) }()

// Shared counts a boundary's limits across every line in it, through the
// boundary's state service (BOUNDARIES.md#shared-state). Lines count locally
// and sync deltas for totals at least once a second; if the service is down,
// they keep enforcing what they know.
type Shared struct {
	URL, Boundary string
	mu            sync.Mutex
	counters      map[string]*sharedCounter
	client        *http.Client
	failing       bool
}

type sharedCounter struct {
	id            string
	window, start int64
	total         float64 // the last total the service reported, this line's included
	pending       float64 // counted here since the last sync
}

func newShared(url, boundary string) *Shared {
	return &Shared{URL: url, Boundary: boundary, counters: map[string]*sharedCounter{}, client: &http.Client{Timeout: 2 * time.Second}}
}

// Window is the clock-aligned window a moment falls in: its start, in unix seconds.
func Window(now time.Time, window time.Duration) int64 {
	w := int64(window / time.Second)
	if w < 1 {
		w = 1
	}
	return now.Unix() / w * w
}

// Add counts amount against a counter and returns what the boundary has
// counted in this window across every line, as far as this line knows.
func (s *Shared) Add(id string, window time.Duration, start int64, amount float64) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.counter(id, window, start)
	c.pending += amount
	return c.total + c.pending
}

// Known is the boundary's count in this window, as far as this line knows.
func (s *Shared) Known(id string, window time.Duration, start int64) float64 {
	return s.Add(id, window, start, 0)
}

func (s *Shared) counter(id string, window time.Duration, start int64) *sharedCounter {
	k := fmt.Sprintf("%s@%d", id, start)
	c := s.counters[k]
	if c == nil {
		c = &sharedCounter{id: id, window: int64(window / time.Second), start: start}
		s.counters[k] = c
	}
	return c
}

type syncCounter struct {
	ID     string  `json:"id"`
	Window int64   `json:"window,omitempty"`
	Start  int64   `json:"start"`
	Delta  float64 `json:"delta"`
	Total  float64 `json:"total"`
}

func (s *Shared) sync() {
	now := time.Now().Unix()
	s.mu.Lock()
	var out []syncCounter
	for k, c := range s.counters {
		if c.start+2*c.window < now && c.pending == 0 {
			delete(s.counters, k) // a window long over
			continue
		}
		if c.pending != 0 {
			out = append(out, syncCounter{ID: c.id, Window: c.window, Start: c.start, Delta: c.pending})
		}
	}
	s.mu.Unlock()
	if len(out) == 0 {
		return
	}
	body, _ := json.Marshal(map[string]any{"boundary": s.Boundary, "instance": InstanceID, "counters": out})
	resp, err := s.client.Post(s.URL+"/sync", "application/json", bytes.NewReader(body))
	var reply struct {
		Counters []syncCounter `json:"counters"`
	}
	if err == nil {
		if resp.StatusCode != 200 {
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		} else {
			err = json.NewDecoder(resp.Body).Decode(&reply)
		}
		resp.Body.Close()
	}
	if err != nil {
		if !s.failing {
			log.Printf("line: shared state %s unreachable, enforcing locally: %v", s.URL, err)
		}
		s.failing = true
		return
	}
	if s.failing {
		log.Printf("line: shared state %s reachable again", s.URL)
	}
	s.failing = false
	s.mu.Lock()
	defer s.mu.Unlock()
	sent := map[string]float64{}
	for _, c := range out {
		sent[fmt.Sprintf("%s@%d", c.ID, c.Start)] = c.Delta
	}
	for _, r := range reply.Counters {
		k := fmt.Sprintf("%s@%d", r.ID, r.Start)
		if c := s.counters[k]; c != nil && !math.IsNaN(r.Total) {
			c.pending -= sent[k] // what arrived since the sync was sent stays pending
			c.total = r.Total
		}
	}
}

func (s *Shared) loop(done <-chan struct{}) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.sync()
		case <-done:
			s.sync()
			return
		}
	}
}
