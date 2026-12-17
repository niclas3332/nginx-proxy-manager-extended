//go:build !linux

package apps

import (
	"errors"
	"syscall"
)

// Apps run on Linux only; elsewhere the Runner is never used (appstest replaces it in tests).

func waitExited(int) error { return errors.ErrUnsupported }

func killProc(string, int, int, syscall.Signal) (bool, error) { return false, errors.ErrUnsupported }

func listProcs(string) ([]procInfo, error) { return nil, errors.ErrUnsupported }

type pinned struct{}

func pin(string, int, int) (pinned, bool) { return pinned{}, false }

func (pinned) signal(string, syscall.Signal) (bool, error) { return false, errors.ErrUnsupported }

func (pinned) alive(string) bool { return false }

func (pinned) close() {}
