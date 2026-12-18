// Package buildq holds the one instance-wide build slot (Ruling 12): P13 upload builds and git builds run one at a
// time. There are no priorities or limits here: git builds wait as queued rows in the database (builds worker), P13
// upload builds in the P13 queue (limit 20).
package buildq

import (
	"context"
	"sync"
)

// Slot is a semaphore with one place that remembers the label of its holder.
type Slot struct {
	ch chan struct{}

	mu     sync.Mutex
	holder string
}

func New() *Slot { return &Slot{ch: make(chan struct{}, 1)} }

// Acquire blocks until the slot is free or ctx ends; label names the holder ("site shop #12", "app api v7"). release
// frees the slot; further calls do nothing.
func (s *Slot) Acquire(ctx context.Context, label string) (release func(), err error) {
	select {
	case s.ch <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil { // both were ready: select chose at random
		<-s.ch
		return nil, err
	}
	s.mu.Lock()
	s.holder = label
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.holder = ""
			s.mu.Unlock()
			<-s.ch
		})
	}, nil
}

// Running returns the label of the holder, "" when the slot is free.
func (s *Slot) Running() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.holder
}

// Fetch is the semaphore of the git network reads outside builds: polls, test-git-source and detect (each may clone
// up to repo_max_mb). At most FetchLimit run at once.
type Fetch struct{ ch chan struct{} }

// FetchLimit is the number of git network reads outside builds that run at once.
const FetchLimit = 2

func NewFetch() *Fetch { return &Fetch{ch: make(chan struct{}, FetchLimit)} }

// Acquire blocks until a place is free or ctx ends; release frees it (further calls do nothing).
func (f *Fetch) Acquire(ctx context.Context) (release func(), err error) {
	select {
	case f.ch <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-f.ch
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { <-f.ch }) }, nil
}
