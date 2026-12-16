package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	peerIP   = "10.203.0.2"
	lifetime = 300 * time.Second
)

type gateway interface {
	grant(string) error
	revoke() error
	publicKey() string
}

type wireGuard struct{ key string }

func run(cmd string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cmd, args...).Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", cmd, args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

func newWireGuard() (wireGuard, error) {
	key, err := run("wg", "show", "wg-access", "public-key")
	if err != nil {
		return wireGuard{}, err
	}
	if !validPeer(key) {
		return wireGuard{}, fmt.Errorf("no valid WireGuard server public key")
	}
	return wireGuard{key}, nil
}
func (wg wireGuard) publicKey() string { return wg.key }

func (wg wireGuard) revoke() error {
	peers, err := run("wg", "show", "wg-access", "allowed-ips")
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(peers, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == peerIP+"/32" {
			if _, err = run("wg", "set", "wg-access", "peer", fields[0], "remove"); err != nil {
				return err
			}
		}
	}
	_, err = run("nft", "flush", "set", "inet", "fidovpn", "peers")
	return err
}

func (wg wireGuard) grant(peer string) error {
	if err := wg.revoke(); err != nil {
		return err
	}
	if _, err := run("wg", "set", "wg-access", "peer", peer, "allowed-ips", peerIP+"/32"); err != nil {
		return err
	}
	seconds := fmt.Sprintf("%ds", int(lifetime.Seconds()))
	_, err := run("nft", "add", "element", "inet", "fidovpn", "peers", "{", peerIP, "timeout", seconds, "}")
	if err != nil {
		wg.revoke()
	}
	return err
}
