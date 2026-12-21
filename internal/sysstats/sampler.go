// Package sysstats samples the resources of the npme instance (CPU, memory, disk, load, nginx, queues) for the
// System page: the current values every 10 s, one averaged sample per minute in the analytics database (Store), the
// folder sizes every 15 minutes, and the system.resource_high event.
package sysstats

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

const (
	// SampleInterval is the time between two samples; MinuteSamples of them are one stored minute.
	SampleInterval = 10 * time.Second
	MinuteSamples  = 6
	sizesInterval  = 15 * time.Minute
	pruneInterval  = time.Hour
	statusTimeout  = 2 * time.Second
	storeTimeout   = 30 * time.Second

	// highPercent held in every sample for highFor opens system.resource_high; below lowPercent it resolves.
	highPercent = 90
	lowPercent  = 85
	highFor     = 5 * time.Minute
)

// QueueFill is the fill of one internal queue.
type QueueFill struct {
	Len int `json:"len" doc:"Entries waiting"`
	Cap int `json:"cap" doc:"Capacity of the queue"`
}

// Sample is the resource use at one moment (or, stored and in history, the average of one minute or more).
// Unknown values are -1 where noted, otherwise 0.
type Sample struct {
	TS               int64                `json:"ts" doc:"Unix time in milliseconds"`
	CPUPercent       float64              `json:"cpu_percent" doc:"CPU use of the npme container across its CPUs (host CPU without a cgroup), 0 to 100"`
	Load1            float64              `json:"load1" doc:"Load average of the host, 1 minute"`
	Load5            float64              `json:"load5" doc:"Load average of the host, 5 minutes"`
	Load15           float64              `json:"load15" doc:"Load average of the host, 15 minutes"`
	MemWorkingSet    int64                `json:"mem_working_set" doc:"Memory in use by the container in bytes (cgroup memory.current minus inactive file cache; host used memory without a cgroup)"`
	MemLimit         int64                `json:"mem_limit" doc:"Memory limit of the container in bytes; 0 = no limit"`
	HostMemTotal     int64                `json:"host_mem_total" doc:"Memory of the host in bytes"`
	HostMemAvailable int64                `json:"host_mem_available" doc:"Memory of the host that is available in bytes"`
	DiskUsed         int64                `json:"disk_used" doc:"Bytes used on the data volume"`
	DiskFree         int64                `json:"disk_free" doc:"Bytes free on the data volume"`
	NginxActive      int64                `json:"nginx_active" doc:"Active nginx connections; -1 = not available"`
	NginxReqPerSec   int64                `json:"nginx_req_per_sec" doc:"Requests per second nginx handled; -1 = not available"`
	NginxWorkers     int64                `json:"nginx_workers" doc:"nginx worker processes; -1 = not available"`
	Goroutines       int                  `json:"goroutines" doc:"Goroutines of npme"`
	OpenFDs          int                  `json:"open_fds" doc:"Open file descriptors of npme; -1 = not available"`
	Queues           map[string]QueueFill `json:"queues" doc:"Fill of the internal queues: analytics, notify, uptime, errors"`
	Dropped          map[string]int64     `json:"dropped" doc:"Entries dropped in the last minute by queue: analytics, errors, events"`
}

// Sizes are the sizes of the data folders in bytes, measured every 15 minutes.
type Sizes struct {
	AnalyticsDB int64 `json:"analytics_db" doc:"Analytics database files (SQLite; 0 with Postgres)"`
	Sites       int64 `json:"sites" doc:"Static site versions"`
	Apps        int64 `json:"apps" doc:"App versions and data; 0 without apps mode"`
	Backups     int64 `json:"backups" doc:"Backup files"`
	Certs       int64 `json:"certs" doc:"Certificates and keys"`
	At          int64 `json:"at" doc:"Unix time in milliseconds of the measurement; 0 = not measured yet"`
}

// Options configure a Sampler.
type Options struct {
	DataDir, BackupDir string
	// ProcRoot and CgroupRoot are /proc and /sys/fs/cgroup; tests point them at fixture folders.
	ProcRoot, CgroupRoot string
	// NginxStatus reads stub_status: active connections, the total request counter and the number of worker
	// processes. nil or an error = the nginx fields are -1.
	NginxStatus func(ctx context.Context) (active, requests, workers int64, err error)
	// Queues returns the fill of the internal queues.
	Queues func() map[string]QueueFill
	// Dropped returns the cumulative number of dropped entries per queue (analytics, errors, events); the sampler
	// reports the change per minute.
	Dropped func() map[string]int64
	// AppsSize measures the apps folder (as the app users); nil = 0.
	AppsSize func(ctx context.Context) int64
	Store    *Store // nil = no history
	Events   events.Publisher
	// Instance returns the name of this instance for the event text; nil or "" = no name.
	Instance func() string
	Now      func() time.Time
	Log      *slog.Logger
}

// Sampler samples the resources. Create it with New and start it with Run.
type Sampler struct {
	o   Options
	log *slog.Logger
	now func() time.Time

	started time.Time
	mu      sync.Mutex
	ring    []Sample // the last samples of the current minute
	last    Sample
	reqs    int64     // nginx request counter of the last reading
	reqsAt  time.Time // zero = no reading
	sizes   Sizes
	prev    rawReadings
	prevAt  time.Time
	// dropped is the cumulative counters of the last sample
	dropped map[string]int64
	state   map[string]*levelState
}

// levelState is the event state of one resource.
type levelState struct {
	highSince time.Time
	open      bool
}

// New creates a Sampler.
func New(o Options) *Sampler {
	if o.ProcRoot == "" {
		o.ProcRoot = "/proc"
	}
	if o.CgroupRoot == "" {
		o.CgroupRoot = "/sys/fs/cgroup"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	return &Sampler{o: o, log: o.Log, now: o.Now, started: o.Now(),
		last:  Sample{NginxActive: -1, NginxReqPerSec: -1, NginxWorkers: -1, OpenFDs: -1},
		state: map[string]*levelState{"memory": {}, "disk": {}}}
}

// StartedAt is the time the sampler was created (the start of this npme process).
func (s *Sampler) StartedAt() time.Time { return s.started }

// NginxStatusAvailable reports whether nginx status values are read at all.
func (s *Sampler) NginxStatusAvailable() bool { return s.o.NginxStatus != nil }

// Current returns the last sample (its Dropped = the drops of the last minute) and the last folder sizes. Before
// the first sample the sample is the zero value with TS 0.
func (s *Sampler) Current() (Sample, Sizes) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.last
	cur.Queues = cloneQueues(cur.Queues)
	cur.Dropped = map[string]int64{"analytics": 0, "errors": 0, "events": 0}
	for _, r := range s.ring {
		for k, v := range r.Dropped {
			cur.Dropped[k] += v
		}
	}
	return cur, s.sizes
}

// Run samples every 10 s, stores one averaged sample per minute, measures the folder sizes every 15 minutes and
// prunes the history every hour, until ctx ends.
func (s *Sampler) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { s.runSizes(ctx) })
	if s.o.Store != nil {
		wg.Go(func() { s.runPrune(ctx) })
	}
	s.Sample(ctx)
	t := time.NewTicker(SampleInterval)
	defer t.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-t.C:
			s.Sample(ctx)
		}
	}
	wg.Wait()
}

func (s *Sampler) runSizes(ctx context.Context) {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		sz := s.measureSizes(ctx)
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		s.sizes = sz
		s.mu.Unlock()
		t.Reset(sizesInterval)
	}
}

func (s *Sampler) runPrune(ctx context.Context) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(ctx, storeTimeout)
		if err := s.o.Store.Prune(pctx, s.now()); err != nil && ctx.Err() == nil {
			s.log.Warn("system samples: prune failed", "error", err)
		}
		cancel()
		t.Reset(pruneInterval)
	}
}

// Sample takes one sample now: it updates the current values and the event state, and stores the averaged minute
// after every MinuteSamples samples.
func (s *Sampler) Sample(ctx context.Context) {
	now := s.now()
	smp := s.read(ctx, now)
	s.mu.Lock()
	s.last = smp
	s.ring = append(s.ring, smp)
	var minute *Sample
	if len(s.ring) >= MinuteSamples {
		m := Aggregate(s.ring)
		m.TS = s.ring[0].TS
		minute = &m
		s.ring = s.ring[:0]
	}
	s.mu.Unlock()
	s.observe(smp, now)
	if minute != nil && s.o.Store != nil {
		wctx, cancel := context.WithTimeout(ctx, storeTimeout)
		defer cancel()
		if err := s.o.Store.Write(wctx, *minute); err != nil && ctx.Err() == nil {
			s.log.Warn("system samples: store failed", "error", err)
		}
	}
}

// read collects one sample.
func (s *Sampler) read(ctx context.Context, now time.Time) Sample {
	smp := Sample{TS: now.UnixMilli(), NginxActive: -1, NginxReqPerSec: -1, NginxWorkers: -1, OpenFDs: -1,
		Goroutines: runtime.NumGoroutine(), Queues: map[string]QueueFill{}, Dropped: map[string]int64{}}
	cur := s.readRaw(now)
	s.mu.Lock()
	prev, prevAt := s.prev, s.prevAt
	s.prev, s.prevAt = cur, now
	s.mu.Unlock()
	if !prevAt.IsZero() {
		smp.CPUPercent = cpuPercent(prev, cur, now.Sub(prevAt), s.cpuCount())
	}
	smp.Load1, smp.Load5, smp.Load15 = s.loadAverage()
	smp.MemWorkingSet, smp.MemLimit, smp.HostMemTotal, smp.HostMemAvailable = s.memory()
	smp.DiskUsed, smp.DiskFree = diskUsage(s.o.DataDir)
	smp.OpenFDs = countFDs(s.o.ProcRoot)
	if s.o.NginxStatus != nil {
		sctx, cancel := context.WithTimeout(ctx, statusTimeout)
		active, reqs, workers, err := s.o.NginxStatus(sctx)
		cancel()
		s.mu.Lock()
		if err == nil {
			smp.NginxActive, smp.NginxWorkers = active, workers
			if !s.reqsAt.IsZero() && reqs >= s.reqs && now.After(s.reqsAt) {
				smp.NginxReqPerSec = int64(math.Round(float64(reqs-s.reqs) / now.Sub(s.reqsAt).Seconds()))
			}
			s.reqs, s.reqsAt = reqs, now
		} else {
			s.reqsAt = time.Time{}
		}
		s.mu.Unlock()
	}
	if s.o.Queues != nil {
		for k, v := range s.o.Queues() {
			smp.Queues[k] = v
		}
	}
	if s.o.Dropped != nil {
		total := s.o.Dropped()
		s.mu.Lock()
		for k, v := range total {
			if old, ok := s.dropped[k]; ok && v >= old {
				smp.Dropped[k] = v - old
			}
		}
		s.dropped = total
		s.mu.Unlock()
	}
	return smp
}

// observe runs the event state machine on one sample.
func (s *Sampler) observe(smp Sample, now time.Time) {
	if pct, ok := memoryPercent(smp); ok {
		s.evaluate("memory", pct, now, smp)
	}
	if pct, ok := diskPercent(smp); ok {
		s.evaluate("disk", pct, now, smp)
	}
}

func memoryPercent(s Sample) (float64, bool) {
	total := s.MemLimit
	if total <= 0 {
		total = s.HostMemTotal
	}
	if total <= 0 || s.MemWorkingSet <= 0 {
		return 0, false
	}
	return float64(s.MemWorkingSet) * 100 / float64(total), true
}

func diskPercent(s Sample) (float64, bool) {
	total := s.DiskUsed + s.DiskFree
	if total <= 0 {
		return 0, false
	}
	return float64(s.DiskUsed) * 100 / float64(total), true
}

// evaluate publishes the event once when the resource stayed at 90 % or more in every sample for 5 minutes and
// resolves it below 85 %.
func (s *Sampler) evaluate(resource string, pct float64, now time.Time, smp Sample) {
	s.mu.Lock()
	st := s.state[resource]
	publish, resolve := false, false
	if pct >= highPercent {
		if st.highSince.IsZero() {
			st.highSince = now
		}
		if !st.open && now.Sub(st.highSince) >= highFor {
			st.open, publish = true, true
		}
	} else {
		st.highSince = time.Time{}
		if st.open && pct < lowPercent {
			st.open, resolve = false, true
		}
	}
	s.mu.Unlock()
	switch {
	case publish:
		s.o.Events.Publish(s.event(resource, pct, smp))
	case resolve:
		s.o.Events.Resolve(events.SystemResourceHigh, resource)
	}
}

func (s *Sampler) event(resource string, pct float64, smp Sample) events.Event {
	p := int(math.Round(pct))
	var title, msg string
	switch resource {
	case "memory":
		of := "of the host memory"
		if smp.MemLimit > 0 {
			of = "of the limit"
		}
		title, msg = "Memory use is high", fmt.Sprintf("Memory use is at %d %% %s", p, of)
	default:
		title, msg = "Disk use is high", fmt.Sprintf("The data disk is %d %% full", p)
	}
	if s.o.Instance != nil {
		if name := s.o.Instance(); name != "" {
			msg += " on " + name
		}
	}
	return events.Event{Type: events.SystemResourceHigh, Key: resource, Title: title, Message: msg + ".", Path: "/system",
		Fields: map[string]string{"resource": resource, "percent": strconv.Itoa(p)}}
}

// Aggregate combines samples into one: CPU, load, memory use and requests per second are averaged (unknown values
// are left out), drops are summed, everything else is the last sample's value. TS is the last sample's.
func Aggregate(in []Sample) Sample {
	if len(in) == 0 {
		return Sample{}
	}
	out := in[len(in)-1]
	out.Queues = cloneQueues(out.Queues)
	out.Dropped = map[string]int64{}
	var cpu, l1, l5, l15, ws, avail float64
	var reqs float64
	var reqN int
	for _, s := range in {
		cpu += s.CPUPercent
		l1 += s.Load1
		l5 += s.Load5
		l15 += s.Load15
		ws += float64(s.MemWorkingSet)
		avail += float64(s.HostMemAvailable)
		if s.NginxReqPerSec >= 0 {
			reqs += float64(s.NginxReqPerSec)
			reqN++
		}
		for k, v := range s.Dropped {
			out.Dropped[k] += v
		}
	}
	n := float64(len(in))
	out.CPUPercent, out.Load1, out.Load5, out.Load15 = cpu/n, l1/n, l5/n, l15/n
	out.MemWorkingSet, out.HostMemAvailable = int64(math.Round(ws/n)), int64(math.Round(avail/n))
	if reqN > 0 {
		out.NginxReqPerSec = int64(math.Round(reqs / float64(reqN)))
	} else {
		out.NginxReqPerSec = -1
	}
	return out
}

func cloneQueues(q map[string]QueueFill) map[string]QueueFill {
	out := make(map[string]QueueFill, len(q))
	for k, v := range q {
		out[k] = v
	}
	return out
}

// --- sizes ---

func (s *Sampler) measureSizes(ctx context.Context) Sizes {
	sz := Sizes{At: s.now().UnixMilli()}
	if s.o.DataDir != "" {
		for _, name := range []string{"analytics.db", "analytics.db-wal", "analytics.db-shm"} {
			if fi, err := os.Stat(filepath.Join(s.o.DataDir, name)); err == nil {
				sz.AnalyticsDB += fi.Size()
			}
		}
		sz.Sites = dirSize(ctx, filepath.Join(s.o.DataDir, "sites"))
		sz.Certs = dirSize(ctx, filepath.Join(s.o.DataDir, "certs"))
	}
	if s.o.BackupDir != "" {
		sz.Backups = dirSize(ctx, s.o.BackupDir)
	}
	if s.o.AppsSize != nil {
		sz.Apps = s.o.AppsSize(ctx)
	}
	return sz
}

// dirSize adds up the size of the regular files below dir; 0 when it does not exist. Errors of single entries are
// skipped.
func dirSize(ctx context.Context, dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// --- readings (portable: the files come from ProcRoot and CgroupRoot) ---

// rawReadings are the counters the CPU percentage is computed from.
type rawReadings struct {
	cgroupUsec int64 // cgroup cpu.stat usage_usec; -1 = no cgroup
	hostBusy   int64 // /proc/stat busy jiffies
	hostTotal  int64
}

func (s *Sampler) readRaw(time.Time) rawReadings {
	r := rawReadings{cgroupUsec: -1}
	if b, err := os.ReadFile(filepath.Join(s.o.CgroupRoot, "cpu.stat")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[0] == "usage_usec" {
				if n, err := strconv.ParseInt(f[1], 10, 64); err == nil {
					r.cgroupUsec = n
				}
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(s.o.ProcRoot, "stat")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 5 || f[0] != "cpu" {
				continue
			}
			var total, idle int64
			for i, v := range f[1:] {
				n, err := strconv.ParseInt(v, 10, 64)
				if err != nil {
					break
				}
				if i >= 8 { // guest times are already part of user and nice
					break
				}
				total += n
				if i == 3 || i == 4 { // idle, iowait
					idle += n
				}
			}
			r.hostTotal, r.hostBusy = total, total-idle
			break
		}
	}
	return r
}

// cpuPercent is the CPU use between two readings: the cgroup's usage over the wall time and the CPUs, else the
// host's busy share of /proc/stat. 0 for the first reading.
func cpuPercent(prev, cur rawReadings, wall time.Duration, cpus int) float64 {
	if wall <= 0 {
		return 0
	}
	var pct float64
	switch {
	case cur.cgroupUsec >= 0 && prev.cgroupUsec >= 0:
		if cur.cgroupUsec < prev.cgroupUsec {
			return 0
		}
		pct = float64(cur.cgroupUsec-prev.cgroupUsec) / (float64(wall.Microseconds()) * float64(max(cpus, 1))) * 100
	case cur.cgroupUsec < 0 && prev.hostTotal > 0 && cur.hostTotal > prev.hostTotal:
		pct = float64(cur.hostBusy-prev.hostBusy) / float64(cur.hostTotal-prev.hostTotal) * 100
	default:
		return 0
	}
	return math.Min(100, math.Max(0, pct))
}

// cpuCount is the number of cpuN lines of /proc/stat, else the CPUs of the process.
func (s *Sampler) cpuCount() int {
	if b, err := os.ReadFile(filepath.Join(s.o.ProcRoot, "stat")); err == nil {
		n := 0
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) > 0 && strings.HasPrefix(f[0], "cpu") && len(f[0]) > 3 {
				n++
			}
		}
		if n > 0 {
			return n
		}
	}
	return runtime.NumCPU()
}

func (s *Sampler) loadAverage() (l1, l5, l15 float64) {
	b, err := os.ReadFile(filepath.Join(s.o.ProcRoot, "loadavg"))
	if err != nil {
		return 0, 0, 0
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return 0, 0, 0
	}
	l1, _ = strconv.ParseFloat(f[0], 64)
	l5, _ = strconv.ParseFloat(f[1], 64)
	l15, _ = strconv.ParseFloat(f[2], 64)
	return l1, l5, l15
}

// memory returns the container's working set and limit (cgroup v2) and the host's memory. Without a cgroup the
// working set is the host's used memory and the limit 0.
func (s *Sampler) memory() (workingSet, limit, hostTotal, hostAvail int64) {
	if b, err := os.ReadFile(filepath.Join(s.o.ProcRoot, "meminfo")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			kb, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				continue
			}
			switch f[0] {
			case "MemTotal:":
				hostTotal = kb * 1024
			case "MemAvailable:":
				hostAvail = kb * 1024
			}
		}
	}
	cur, ok := readInt(filepath.Join(s.o.CgroupRoot, "memory.current"))
	if !ok {
		return max(hostTotal-hostAvail, 0), 0, hostTotal, hostAvail
	}
	inactive := int64(0)
	if b, err := os.ReadFile(filepath.Join(s.o.CgroupRoot, "memory.stat")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[0] == "inactive_file" {
				inactive, _ = strconv.ParseInt(f[1], 10, 64)
			}
		}
	}
	workingSet = max(cur-inactive, 0)
	if b, err := os.ReadFile(filepath.Join(s.o.CgroupRoot, "memory.max")); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && n > 0 {
			limit = n
		}
	}
	return workingSet, limit, hostTotal, hostAvail
}

func readInt(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

// countFDs is the number of open file descriptors of this process; -1 when <proc>/self/fd cannot be read.
func countFDs(procRoot string) int {
	entries, err := os.ReadDir(filepath.Join(procRoot, "self", "fd"))
	if err != nil {
		return -1
	}
	return len(entries)
}
