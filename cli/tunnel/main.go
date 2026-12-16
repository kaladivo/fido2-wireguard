//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func deadline(raw string, now time.Time) (time.Time, error) {
	expiry, err := strconv.ParseInt(raw, 10, 64)
	end := time.Unix(expiry, 0)
	if err != nil || !end.After(now) || end.Sub(now) > 5*time.Minute {
		return time.Time{}, errors.New("invalid or expired VPN grant, check your clock and reconnect")
	}
	return end, nil
}

func run(args []string) error {
	if len(args) != 3 || os.Geteuid() != 0 {
		return errors.New("start from ./fidovpn connect")
	}
	os.Clearenv()
	endpoint, err := netip.ParseAddr(args[2])
	if err != nil || !endpoint.Is4() {
		return errors.New("invalid gateway IPv4 address")
	}
	pid, err := strconv.Atoi(args[1])
	if err != nil || pid <= 1 {
		return errors.New("invalid parent process")
	}
	end, err := deadline(args[0], time.Now())
	if err != nil {
		return err
	}
	keys := make([]byte, 64)
	if _, err := io.ReadFull(os.Stdin, keys); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	iface, err := tun.CreateTUN("utun", 1380)
	if err != nil {
		return fmt.Errorf("creating tunnel: %w", err)
	}
	wg := device.NewDevice(iface, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer wg.Close()
	name, err := iface.Name()
	if err != nil {
		return err
	}
	config := fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=%s:51820\nallowed_ip=10.203.0.1/32\n", keys[:32], keys[32:], endpoint)
	if err = wg.IpcSet(config); err != nil {
		return errors.New("WireGuard configuration failed")
	}
	if err := exec.Command("/sbin/ifconfig", name, "inet", "10.203.0.2", "10.203.0.1", "netmask", "255.255.255.255", "up").Run(); err != nil {
		return fmt.Errorf("configuring tunnel: %w", err)
	}
	route, _ := exec.Command("/sbin/route", "-n", "get", "-inet", "10.203.0.1").Output()
	if !strings.Contains(string(route), "interface: "+name+"\n") {
		if err := exec.Command("/sbin/route", "-q", "-n", "add", "-inet", "-host", "10.203.0.1", "-interface", name).Run(); err != nil {
			return fmt.Errorf("adding the private host route: %w", err)
		}
	}
	if err = wg.Up(); err != nil {
		return err
	}

	fmt.Println("Tunnel configured for 10.203.0.1. Press Ctrl-C to disconnect.")
	defer fmt.Println()
	for time.Now().Before(end) && syscall.Kill(pid, 0) == nil {
		seconds := int(time.Until(end).Seconds()) + 1
		fmt.Printf("\rRemaining %d:%02d ", seconds/60, seconds%60)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(min(time.Second, time.Until(end))):
		}
	}
	return nil
}
