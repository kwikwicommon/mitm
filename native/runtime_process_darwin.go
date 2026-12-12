//go:build darwin && !ios && cgo

package mitm

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdlib.h>

static void tcp_owners(int *ports) {
    int size = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (size <= 0 || size > 4*1024*1024) return;
    size += 4096;
    pid_t *pids = malloc(size);
    if (!pids) return;
    int count = proc_listpids(PROC_ALL_PIDS, 0, pids, size);
    for (int i = 0; i < count / (int)sizeof(pid_t); ++i) {
        pid_t pid = pids[i];
        if (pid <= 0 || pid == getpid()) continue;
        int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (bytes <= 0 || bytes > 4*1024*1024) continue;
        bytes += 1024;
        struct proc_fdinfo *fds = malloc(bytes);
        if (!fds) break;
        int used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, bytes);
        for (int j = 0; j < used / (int)sizeof(*fds); ++j) {
            if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo info;
            if (proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO,
                               &info, sizeof(info)) != sizeof(info)) continue;
            if (info.psi.soi_kind != SOCKINFO_TCP) continue;
            struct in_sockinfo *socket = &info.psi.soi_proto.pri_tcp.tcpsi_ini;
            if (!socket->insi_fport) continue;
            int port = ntohs(socket->insi_lport);
            if (ports[port] == 0) ports[port] = pid;
            else if (ports[port] != pid) ports[port] = -1;
        }
        free(fds);
    }
    free(pids);
}
*/
import "C"

import (
	"fmt"
	"sync"
	"time"
	"unsafe"
)

var owners struct {
	sync.Mutex
	until time.Time
	ports [65536]C.int
}

// ProcessIDForPort coalesces concurrent lookups into a single libproc snapshot.
func ProcessIDForPort(port int) int {
	if port < 1 || port > 65535 { return 0 }
	owners.Lock()
	defer owners.Unlock()
	if time.Now().After(owners.until) {
		clear(owners.ports[:])
		C.tcp_owners(&owners.ports[0])
		owners.until = time.Now().Add(100 * time.Millisecond)
	}
	return max(0, int(owners.ports[port]))
}

func lookupProcessName(port int) (string, error) {
	pid := ProcessIDForPort(port)
	var name [1024]C.char
	if pid <= 0 || C.proc_name(C.int(pid), unsafe.Pointer(&name[0]), C.uint(len(name))) <= 0 {
		return "", fmt.Errorf("no process for TCP port %d", port)
	}
	return C.GoString(&name[0]), nil
}
