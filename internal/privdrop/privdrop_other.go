//go:build !linux

package privdrop

import "errors"

func toDataOwner(string, []Cap, []int) (Result, error) { return Result{}, errors.ErrUnsupported }

func claimDataDir(string, int, int) (bool, error) { return false, errors.ErrUnsupported }

func effectiveCaps() (uint64, error) { return 0, errors.ErrUnsupported }
