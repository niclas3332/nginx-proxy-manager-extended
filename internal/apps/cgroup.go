package apps

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CgroupSample is the memory of npme's container from cgroup v2 (Ruling 23). V2 is false when memory.current cannot
// be read (cgroup v1, or no cgroup file system): the guard is unavailable. WorkingSet = memory.current −
// inactive_file of memory.stat (page cache the kernel can drop at once). HasLimit is false when memory.max is "max"
// (the container has no memory limit): the guard does nothing.
type CgroupSample struct {
	WorkingSet, Limit int64
	HasLimit, V2      bool
}

// readCgroup reads memory.current, memory.stat and memory.max of the cgroup folder root (/sys/fs/cgroup inside the
// container's cgroup namespace). A missing memory.current gives V2 false and no error.
func readCgroup(root string) (CgroupSample, error) {
	cur, err := os.ReadFile(filepath.Join(root, "memory.current"))
	if errors.Is(err, fs.ErrNotExist) {
		return CgroupSample{}, nil
	}
	if err != nil {
		return CgroupSample{}, err
	}
	current, err := strconv.ParseInt(strings.TrimSpace(string(cur)), 10, 64)
	if err != nil {
		return CgroupSample{}, fmt.Errorf("apps: memory.current: %w", err)
	}
	var inactive int64
	stat, err := os.ReadFile(filepath.Join(root, "memory.stat"))
	if err != nil {
		return CgroupSample{}, err
	}
	for line := range strings.Lines(string(stat)) {
		if v, ok := strings.CutPrefix(line, "inactive_file "); ok {
			if inactive, err = strconv.ParseInt(strings.TrimSpace(v), 10, 64); err != nil {
				return CgroupSample{}, fmt.Errorf("apps: memory.stat inactive_file: %w", err)
			}
			break
		}
	}
	s := CgroupSample{V2: true, WorkingSet: max(current-inactive, 0)}
	limit, err := os.ReadFile(filepath.Join(root, "memory.max"))
	if err != nil {
		return CgroupSample{}, err
	}
	if v := strings.TrimSpace(string(limit)); v != "max" {
		if s.Limit, err = strconv.ParseInt(v, 10, 64); err != nil {
			return CgroupSample{}, fmt.Errorf("apps: memory.max: %w", err)
		}
		s.HasLimit = s.Limit > 0
	}
	return s, nil
}
