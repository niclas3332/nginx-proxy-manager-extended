package gitsrc

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/go-git/go-git/v5/storage/filesystem"
)

// MaxObjectBytes caps the inflated size of one object in a clone (GitHub refuses files above 100 MiB).
// go-git reads every object of a received pack fully into memory once while indexing it, so an object
// above the cap is refused while the pack streams in, before go-git indexes it.
const MaxObjectBytes = 256 << 20

// limitStorage is the clone storage: its pack writer checks the object sizes of the incoming pack.
type limitStorage struct {
	*filesystem.Storage
	max    int64
	tooBig func()
}

func (s *limitStorage) PackfileWriter() (io.WriteCloser, error) {
	w, err := s.Storage.PackfileWriter()
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	lw := &limitWriter{inner: w, pw: pw, done: make(chan struct{})}
	go lw.scan(pr, s.max, s.tooBig)
	return lw, nil
}

var _ storer.PackfileWriter = (*limitStorage)(nil)

// limitWriter passes the pack to go-git's writer and to a scanner that reads only object headers (and the
// target size at the start of a delta); the inflated data is discarded while streaming.
type limitWriter struct {
	inner io.WriteCloser
	pw    *io.PipeWriter
	done  chan struct{}
	once  sync.Once
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if _, err := w.pw.Write(p); err != nil {
		return 0, err // the scanner refused an object (ErrTooLarge)
	}
	return w.inner.Write(p)
}

func (w *limitWriter) Close() error {
	w.once.Do(func() { w.pw.Close() })
	<-w.done
	return w.inner.Close()
}

func (w *limitWriter) scan(pr *io.PipeReader, max int64, tooBig func()) {
	defer close(w.done)
	err := scanPack(pr, max)
	if errors.Is(err, ErrTooLarge) {
		tooBig()
		pr.CloseWithError(err)
		return
	}
	// Malformed packs are go-git's to report: keep draining.
	io.Copy(io.Discard, pr)
}

func scanPack(r io.Reader, max int64) error {
	s := packfile.NewScanner(r)
	_, n, err := s.Header()
	if err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		h, err := s.NextObjectHeader()
		if err != nil {
			return err
		}
		size := h.Length
		if size > max { // for a delta: its inflated instruction stream, which go-git also buffers whole
			return fmt.Errorf("%w: an object of %d bytes (limit %d)", ErrTooLarge, size, max)
		}
		if h.Type.IsDelta() {
			var hw headWriter
			if _, _, err := s.NextObject(&hw); err != nil {
				return err
			}
			size = deltaTargetSize(hw.b)
		} else {
			if _, _, err := s.NextObject(io.Discard); err != nil {
				return err
			}
		}
		if size > max {
			return fmt.Errorf("%w: an object of %d bytes (limit %d)", ErrTooLarge, size, max)
		}
	}
	return nil
}

// headWriter keeps the first 32 bytes written to it.
type headWriter struct{ b []byte }

func (h *headWriter) Write(p []byte) (int, error) {
	if room := 32 - len(h.b); room > 0 {
		h.b = append(h.b, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// deltaTargetSize reads the second LEB128 number of a delta (source size, then target size).
// A truncated or overlong header yields -1 (go-git rejects the delta itself).
func deltaTargetSize(b []byte) int64 {
	var v int64
	for k := 0; k < 2; k++ {
		v = 0
		for shift := 0; ; shift += 7 {
			if len(b) == 0 || shift > 56 {
				return -1
			}
			c := b[0]
			b = b[1:]
			v |= int64(c&0x7f) << shift
			if c&0x80 == 0 {
				break
			}
		}
	}
	return v
}
