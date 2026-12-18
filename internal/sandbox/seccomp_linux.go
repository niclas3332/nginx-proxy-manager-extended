package sandbox

import (
	"fmt"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Offsets in struct seccomp_data {int nr; u32 arch; u64 instruction_pointer; u64 args[6]}. Arguments are read as
// their low 32-bit word (amd64 and arm64 are little-endian; the kernel loads seccomp_data words in native order).
const (
	offNr   = 0
	offArch = 4
	offArg0 = 16
	offArg2 = 16 + 2*8
)

// cloneNamespaces are the clone flags that create namespaces.
const cloneNamespaces = unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWUSER |
	unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWCGROUP | unix.CLONE_NEWTIME

// Socket protocols Landlock does not cover.
const (
	ipprotoSCTP  = 132
	ipprotoMPTCP = 262
	netlinkRoute = 0 // NETLINK_ROUTE: interface and address lists (getifaddrs, getaddrinfo with AI_ADDRCONFIG)
)

// allowedPersonas are the personality(2) values Docker's default profile allows: PER_LINUX, PER_LINUX32, UNAME26,
// both together, and the query 0xffffffff. Other values (ADDR_NO_RANDOMIZE turns off ASLR for the next exec) → EPERM.
var allowedPersonas = []uint32{0, 0x0008, 0x20000, 0x20008, 0xffffffff}

// x32Bit marks x32 ABI syscall numbers on amd64.
const x32Bit = 0x40000000

const (
	retAllow = unix.SECCOMP_RET_ALLOW
	retKill  = unix.SECCOMP_RET_KILL_PROCESS
	retEPERM = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	retNoSys = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
)

// step is one instruction; a JumpIf names its true target by label instead of a skip count (false = next).
type step struct {
	label string // set on the first instruction of a block
	ins   bpf.Instruction
	jt    string // JumpIf true target
}

// filterProgram returns the seccomp program for the build architecture: foreign arch (and x32 on amd64) → kill the
// process; clone3 → ENOSYS (glibc falls back to clone); clone with namespace flags → EPERM; socket and socketpair
// only for the families AF_UNIX, AF_INET and AF_INET6 (not with the MPTCP or SCTP protocol) and AF_NETLINK with
// NETLINK_ROUTE, every other family or protocol → EPERM (an allow list like Docker's newer default profile);
// personality other than allowedPersonas → EPERM; the deny table (also link and linkat) → EPERM; everything else is
// allowed. The kernel reads the socket family, the protocol and the persona as 32-bit values, so the low word of the
// argument is the whole value.
func filterProgram() ([]bpf.RawInstruction, error) {
	jeq := func(v uint32, target string) step {
		return step{ins: bpf.JumpIf{Cond: bpf.JumpEqual, Val: v}, jt: target}
	}
	steps := []step{
		{ins: bpf.LoadAbsolute{Off: offArch, Size: 4}},
		{ins: bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: auditArch}, jt: "kill"},
		{ins: bpf.LoadAbsolute{Off: offNr, Size: 4}},
	}
	if checkX32 {
		steps = append(steps, step{ins: bpf.JumpIf{Cond: bpf.JumpGreaterOrEqual, Val: x32Bit}, jt: "kill"})
	}
	steps = append(steps,
		jeq(uint32(sysClone3), "enosys"),
		jeq(uint32(sysClone), "clone"),
		jeq(uint32(sysSocket), "socket"),
		jeq(uint32(sysSocketpair), "socket"),
		jeq(uint32(sysPersonality), "personality"),
	)
	for _, nr := range denyEPERM {
		steps = append(steps, jeq(uint32(nr), "eperm"))
	}
	steps = append(steps,
		step{ins: bpf.RetConstant{Val: retAllow}},
		step{label: "clone", ins: bpf.LoadAbsolute{Off: offArg0, Size: 4}},
		step{ins: bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: cloneNamespaces}, jt: "eperm"},
		step{ins: bpf.RetConstant{Val: retAllow}},
		step{label: "socket", ins: bpf.LoadAbsolute{Off: offArg0, Size: 4}},
		jeq(unix.AF_UNIX, "allow"),
		jeq(unix.AF_INET, "inet"),
		jeq(unix.AF_INET6, "inet"),
		jeq(unix.AF_NETLINK, "netlink"),
		step{ins: bpf.RetConstant{Val: retEPERM}},
		step{label: "inet", ins: bpf.LoadAbsolute{Off: offArg2, Size: 4}},
		jeq(ipprotoMPTCP, "eperm"),
		jeq(ipprotoSCTP, "eperm"),
		step{ins: bpf.RetConstant{Val: retAllow}},
		step{label: "netlink", ins: bpf.LoadAbsolute{Off: offArg2, Size: 4}},
		jeq(netlinkRoute, "allow"),
		step{ins: bpf.RetConstant{Val: retEPERM}},
		step{label: "personality", ins: bpf.LoadAbsolute{Off: offArg0, Size: 4}},
	)
	for _, v := range allowedPersonas {
		steps = append(steps, jeq(v, "allow"))
	}
	steps = append(steps,
		step{ins: bpf.RetConstant{Val: retEPERM}},
		step{label: "allow", ins: bpf.RetConstant{Val: retAllow}},
		step{label: "eperm", ins: bpf.RetConstant{Val: retEPERM}},
		step{label: "enosys", ins: bpf.RetConstant{Val: retNoSys}},
		step{label: "kill", ins: bpf.RetConstant{Val: retKill}},
	)

	labels := map[string]int{}
	for i, s := range steps {
		if s.label != "" {
			labels[s.label] = i
		}
	}
	skip := func(from int, target string) (uint8, error) {
		to, ok := labels[target]
		if !ok || to <= from || to-from-1 > 255 {
			return 0, fmt.Errorf("seccomp: bad jump from %d to %q", from, target)
		}
		return uint8(to - from - 1), nil
	}
	prog := make([]bpf.Instruction, len(steps))
	for i, s := range steps {
		if j, ok := s.ins.(bpf.JumpIf); ok {
			var err error
			if j.SkipTrue, err = skip(i, s.jt); err != nil {
				return nil, err
			}
			s.ins = j
		}
		prog[i] = s.ins
	}
	return bpf.Assemble(prog)
}
