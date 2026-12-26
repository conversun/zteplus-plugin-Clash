package main

import "slices"

// Retain up to two retired generations for active TCP sessions. Rapid changes
// must not pin unbounded sets of adapters on a memory-constrained router.
const maxDraining = 2

func (a *app) acquire() *live {
	a.life.Lock()
	defer a.life.Unlock()
	s := a.current.Load()
	if s != nil {
		s.users++
	}
	return s
}

func (a *app) release(s *live) {
	a.life.Lock()
	s.users--
	if s.users == 0 {
		for i, old := range a.draining {
			if old == s {
				a.draining = slices.Delete(a.draining, i, i+1)
				a.life.Unlock()
				s.close()
				return
			}
		}
	}
	a.life.Unlock()
}

func (a *app) publish(next *live) {
	a.life.Lock()
	old := a.current.Swap(next)
	if old != nil && old.engine != nil && old.engine.stop != nil {
		old.engine.stop()
	}
	if old != nil && old.users > 0 {
		a.draining = append(a.draining, old)
		old = nil
		if len(a.draining) > maxDraining {
			old = a.draining[0]
			a.draining = slices.Delete(a.draining, 0, 1)
		}
	}
	a.life.Unlock()
	old.close()
}

// Serialize with configuration writers, detach all generations under life,
// then close outside both locks. Later stream releases cannot close them twice.
func (a *app) shutdown() {
	a.mu.Lock()
	a.stopping = true
	a.updateManual(manualConfig{}, nil)
	a.life.Lock()
	current := a.current.Swap(nil)
	old := a.draining
	a.draining = nil
	a.life.Unlock()
	a.mu.Unlock()
	current.close()
	for _, s := range old {
		s.close()
	}
}
