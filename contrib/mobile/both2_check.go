package mobile

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// CheckBoth2 verifies the pinned peer without installing a system VPN.
// Only the development harness requests the bounded TCP echo exercise.
// No DNS lookup, public service or kernel TUN is involved.
func CheckBoth2(profile []byte, exercise bool) (string, error) {
	var m Yggdrasil
	if err := m.StartBoth2(profile); err != nil {
		return "", err
	}
	defer m.Stop()
	local, err := netip.ParseAddr(m.GetAddressString())
	if err != nil {
		return "", err
	}
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{local}, nil, m.GetMTU())
	if err != nil {
		return "", err
	}
	var loops sync.WaitGroup
	// Use the very same packet bridge as the Network Extension. Stop the
	// core and wait for its reader before closing the userspace TUN.
	var reader sync.WaitGroup
	reader.Add(1)
	go func() {
		defer reader.Done()
		for {
			pkt, err := m.ReceiveIPv6()
			if err != nil {
				return
			}
			if _, err = dev.Write([][]byte{pkt}, 0); err != nil {
				return
			}
		}
	}()
	loops.Add(1)
	go func() {
		defer loops.Done()
		b := [][]byte{make([]byte, 65535)}
		sizes := make([]int, 1)
		for {
			n, err := dev.Read(b, sizes, 0)
			if err != nil {
				return
			}
			if n > 0 {
				_ = m.SendIPv6(b[0][:sizes[0]])
			}
		}
	}()
	defer func() {
		m.core.Close()
		reader.Wait()
		dev.Close()
		loops.Wait()
	}()
	start := time.Now()
	for !m.status().ok() {
		if time.Since(start) > 35*time.Second {
			return "", errors.New("Could not verify ten TLS lanes. Check the server, key and group password.")
		}
		time.Sleep(200 * time.Millisecond)
	}
	readyMS := time.Since(start).Milliseconds()
	if !exercise {
		return m.Both2StatusJSON(), nil
	}
	dest, err := netip.ParseAddr(m.status().Address)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	results := make(chan error, 9)
	var timings []int64
	begin := time.Now()
	for i := 0; i < 9; i++ {
		wg.Go(func() {
			port := uint16(28443)
			size := 32768
			rounds := 8
			if i == 0 {
				port = 8443
				size = 64
				rounds = 24
			}
			c, err := stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(dest, port))
			if err != nil {
				results <- fmt.Errorf("open flow %d: %w", i, err)
				return
			}
			defer c.Close()
			end, _ := ctx.Deadline()
			c.SetDeadline(end)
			data, back := make([]byte, size), make([]byte, size)
			for k := 0; k < rounds; k++ {
				// A second burst on the same connection must pass the
				// one-second idle threshold on both sides.
				if i != 0 && k == 4 {
					time.Sleep(1500 * time.Millisecond)
				}
				if _, err = rand.Read(data); err != nil {
					results <- err
					return
				}
				t := time.Now()
				if _, err = io.Copy(c, bytes.NewReader(data)); err != nil {
					results <- fmt.Errorf("write flow %d: %w", i, err)
					return
				}
				if _, err = io.ReadFull(c, back); err != nil {
					results <- fmt.Errorf("read flow %d: %w", i, err)
					return
				}
				if !bytes.Equal(data, back) {
					results <- errors.New("echo verification failed")
					return
				}
				if i == 0 {
					timings = append(timings, time.Since(t).Microseconds())
					time.Sleep(50 * time.Millisecond)
				}
			}
			results <- nil
		})
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			return "", err
		}
	}
	elapsed := time.Since(begin).Milliseconds()
	sort.Slice(timings, func(i, j int) bool { return timings[i] < timings[j] })
	s := m.status()
	if !s.ok() || s.AckPackets == 0 || s.InteractivePackets == 0 || s.BulkUsed != 8 || s.Checks < 8 {
		return "", errors.New("incomplete Both2 counters")
	}
	b, _ := json.Marshal(struct {
		both2Status
		SetupMS, ElapsedMS, VerifiedBytesPerDirection, Echoes, MedianUS, MaxUS int64
	}{s, readyMS, elapsed, 8 * 8 * 32768, int64(len(timings)), (timings[11] + timings[12]) / 2, timings[23]})
	// Keep the peer available through a complete independent VPS
	// sampling interval after the last ACKs.
	time.Sleep(700 * time.Millisecond)
	return string(b), nil
}
