package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/privdrop"
)

// Reserved ids that NPME_PUID and NPME_PGID may not name: the nginx user (199000) and the app, build and preview uids
// (200001 and up, below 220000).
const reservedIDFirst, reservedIDLast = nginxuser.UID, 219999

// parseOwnerIDs reads NPME_PUID and NPME_PGID (P18): both or neither; each a number from 1 to 2147483647 outside the
// ids npme reserves. set is false when both are empty.
func parseOwnerIDs(getenv func(string) string) (uid, gid int, set bool, err error) {
	us, gs := strings.TrimSpace(getenv("NPME_PUID")), strings.TrimSpace(getenv("NPME_PGID"))
	if us == "" && gs == "" {
		return 0, 0, false, nil
	}
	if us == "" || gs == "" {
		return 0, 0, false, errors.New("NPME_PUID and NPME_PGID: set both or neither")
	}
	parse := func(name, v string) (int, error) {
		n, err := strconv.Atoi(v)
		switch {
		case err != nil || n < 0 || n > 1<<31-1:
			return 0, fmt.Errorf("%s=%q: must be a number from 1 to 2147483647", name, v)
		case n == 0:
			return 0, fmt.Errorf("%s=0: npme never runs as root", name)
		case n >= reservedIDFirst && n <= reservedIDLast:
			return 0, fmt.Errorf("%s=%d: %d to %d are reserved for nginx and the apps", name, n, reservedIDFirst, reservedIDLast)
		}
		return n, nil
	}
	if uid, err = parse("NPME_PUID", us); err != nil {
		return 0, 0, false, err
	}
	if gid, err = parse("NPME_PGID", gs); err != nil {
		return 0, 0, false, err
	}
	return uid, gid, true, nil
}

// startNote is the log line of the start-up privilege step; Warn marks a line for the warning level.
type startNote struct {
	Text string
	Warn bool
}

// dropPrivileges is the first step of serve, reset-admin, backup and restore. It does something only when npme starts
// as root:
//   - apps mode (NPME_APPS=on): switch to the owner of the data folder and keep keep (Ruling P13-1) and the
//     supplementary groups groups;
//   - NPME_PUID and NPME_PGID set (P18, any mode): first give a root-owned data folder to PUID:PGID
//     (privdrop.ClaimDataDir: Docker creates a missing bind-mount folder as root:root), then switch to the owner of the
//     data folder; outside apps mode with no capability at all;
//   - neither: nothing (outside apps mode npme may run as root, as before).
//
// Every error must end npme: a partly switched process must not go on.
func dropPrivileges(getenv func(string) string, dataDir string, keep []privdrop.Cap, groups []int) (startNote, error) {
	uid, gid, set, err := parseOwnerIDs(getenv)
	if err != nil {
		return startNote{}, err
	}
	apps := getenv("NPME_APPS") == "on"
	if os.Geteuid() != 0 {
		if set {
			return startNote{Text: "NPME_PUID and NPME_PGID are ignored: npme did not start as root (they need --user 0:0)"}, nil
		}
		return startNote{}, nil
	}
	if !apps && !set {
		return startNote{}, nil
	}
	claimed := false
	if set {
		if claimed, err = privdrop.ClaimDataDir(dataDir, uid, gid); err != nil {
			return startNote{}, err
		}
	}
	if !apps {
		keep, groups = nil, nil
	}
	res, err := privdrop.ToDataOwnerGroups(dataDir, keep, groups)
	if err != nil {
		return startNote{}, err
	}
	caps := capNames(res.Caps)
	switch {
	case claimed:
		return startNote{Text: fmt.Sprintf("started as root: gave the root-owned data folder %s to NPME_PUID:NPME_PGID %d:%d "+
			"and switched to that user; capabilities kept: %s", dataDir, uid, gid, caps)}, nil
	case set && (res.UID != uid || res.GID != gid):
		return startNote{Warn: true, Text: fmt.Sprintf("started as root: the data folder %s belongs to %d:%d, not to "+
			"NPME_PUID:NPME_PGID %d:%d; npme switched to the owner of the data folder; capabilities kept: %s",
			dataDir, res.UID, res.GID, uid, gid, caps)}, nil
	}
	return startNote{Text: fmt.Sprintf("started as root: switched to the owner of the data folder %s, %d:%d; capabilities kept: %s",
		dataDir, res.UID, res.GID, caps)}, nil
}

func capNames(cs []privdrop.Cap) string {
	if len(cs) == 0 {
		return "none"
	}
	names := map[privdrop.Cap]string{privdrop.CapChown: "CHOWN", privdrop.CapKill: "KILL", privdrop.CapSetGID: "SETGID", privdrop.CapSetUID: "SETUID"}
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		if n, ok := names[c]; ok {
			out = append(out, n)
		} else {
			out = append(out, strconv.Itoa(int(c)))
		}
	}
	return strings.Join(out, ", ")
}
