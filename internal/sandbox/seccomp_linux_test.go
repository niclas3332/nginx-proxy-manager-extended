package sandbox

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// TestSeccompProgram runs the filter through the x/net BPF interpreter. It is pure logic (no filter is installed),
// but the syscall tables exist only for Linux, so it is built for Linux only.
func TestSeccompProgram(t *testing.T) {
	raw, err := filterProgram()
	if err != nil {
		t.Fatal(err)
	}
	prog, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("the program contains instructions the interpreter does not know")
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatal(err)
	}

	const (
		allow = unix.SECCOMP_RET_ALLOW
		kill  = unix.SECCOMP_RET_KILL_PROCESS
		eperm = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		nosys = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
	)
	type tc struct {
		name string
		arch uint32
		nr   uint32
		args [6]uint64
		want uint32
	}
	cases := []tc{
		{"ptrace", auditArch, unix.SYS_PTRACE, [6]uint64{}, eperm},
		{"linkat", auditArch, unix.SYS_LINKAT, [6]uint64{}, eperm},
		{"clone3", auditArch, unix.SYS_CLONE3, [6]uint64{}, nosys},
		{"clone new user ns", auditArch, unix.SYS_CLONE, [6]uint64{unix.CLONE_NEWUSER}, eperm},
		{"clone thread", auditArch, unix.SYS_CLONE, [6]uint64{unix.CLONE_VM | unix.CLONE_THREAD}, allow},
		{"socket mptcp", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_INET, unix.SOCK_STREAM, 262}, eperm},
		{"socket tcp", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_INET, unix.SOCK_STREAM, 6}, allow},
		{"socket alg", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_ALG, unix.SOCK_SEQPACKET, 0}, eperm},
		{"socket udp", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_INET6, unix.SOCK_DGRAM, 0}, allow},
		{"socket vsock", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_VSOCK, unix.SOCK_STREAM, 0}, eperm},
		{"socket unix", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_UNIX, unix.SOCK_STREAM | unix.SOCK_CLOEXEC, 0}, allow},
		{"socket packet", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_PACKET, unix.SOCK_RAW, 0}, eperm},
		{"socket bluetooth", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_BLUETOOTH, unix.SOCK_STREAM, 0}, eperm},
		{"socket netlink route", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE}, allow},
		{"socket netlink audit", auditArch, unix.SYS_SOCKET, [6]uint64{unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_AUDIT}, eperm},
		{"socketpair unix", auditArch, unix.SYS_SOCKETPAIR, [6]uint64{unix.AF_UNIX, unix.SOCK_STREAM, 0}, allow},
		{"socketpair tipc", auditArch, unix.SYS_SOCKETPAIR, [6]uint64{unix.AF_TIPC, unix.SOCK_STREAM, 0}, eperm},
		{"pidfd_getfd", auditArch, unix.SYS_PIDFD_GETFD, [6]uint64{}, eperm},
		{"personality query", auditArch, unix.SYS_PERSONALITY, [6]uint64{0xffffffff}, allow},
		{"personality no aslr", auditArch, unix.SYS_PERSONALITY, [6]uint64{0x0040000}, eperm}, // ADDR_NO_RANDOMIZE
		{"getpid", auditArch, unix.SYS_GETPID, [6]uint64{}, allow},
		{"foreign arch", foreignArch, unix.SYS_GETPID, [6]uint64{}, kill},
	}
	if auditArch == unix.AUDIT_ARCH_X86_64 {
		cases = append(cases, tc{"x32 read", auditArch, unix.SYS_READ | 0x40000000, [6]uint64{}, kill})
	}
	for _, c := range cases {
		got, err := vm.Run(seccompData(c.arch, c.nr, c.args))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if uint32(got) != c.want {
			t.Errorf("%s: action %#x, want %#x", c.name, uint32(got), c.want)
		}
	}
}

// foreignArch is an audit arch value that is not the native one.
const foreignArch = unix.AUDIT_ARCH_I386

// seccompData builds struct seccomp_data {int nr; u32 arch; u64 ip; u64 args[6]}. The kernel loads its 32-bit words
// in native (little-endian) order; the x/net interpreter loads big-endian, so every word is written big-endian at
// its native offset (a u64 argument = low word at +0, high word at +4).
func seccompData(arch, nr uint32, args [6]uint64) []byte {
	b := make([]byte, 64)
	binary.BigEndian.PutUint32(b[0:], nr)
	binary.BigEndian.PutUint32(b[4:], arch)
	for i, a := range args {
		off := 16 + 8*i
		binary.BigEndian.PutUint32(b[off:], uint32(a))
		binary.BigEndian.PutUint32(b[off+4:], uint32(a>>32))
	}
	return b
}
