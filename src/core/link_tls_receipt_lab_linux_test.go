package core

import (
	"bytes"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"
)

// Exercise the real lane selector and the Linux TCP stack using private,
// non-routed test endpoints. A FIFO models each independent carrier.
// No test code runs unless the caller explicitly requests isolated testing.
func TestTLSReceiptLab(t *testing.T) {
	self, _ := os.Readlink("/proc/self/ns/net")
	initNS, _ := os.Readlink("/proc/1/ns/net")
	if os.Getenv("BOTH2_ISOLATED_LAB") != "1" || self == initNS || self == "" || initNS == "" {
		t.Skip("requires separate network namespace")
	}
	for _, opt := range []struct {
		name     string
		priority bool
		blocked  int
	}{
		{"normal", false, -1}, {"bulk_wait", false, 1}, {"priority_bulk_wait", true, 1}, {"priority_ack_wait", true, 9},
	} {
		t.Run(opt.name, func(t *testing.T) {
			t.Parallel()
			const a, b = "2001:db8:44::1", "2001:db8:44::2"
			endpoint := func(ip, remote string, connect func(*os.File)) {
				done := make(chan struct{})
				go func() {
					runtime.LockOSThread()
					// The goroutine exits while locked, discarding the private thread.
					defer close(done)
					must := func(err error) {
						if err != nil {
							panic(err)
						}
					}
					must(unix.Unshare(unix.CLONE_NEWNET))
					fd, e := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
					must(e)

					ifr, e := unix.NewIfreq("test0")
					must(e)
					ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
					must(unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr))
					f := os.NewFile(uintptr(fd), "test0")
					t.Cleanup(func() { f.Close() })
					cmd := func(args ...string) {
						if x, e := exec.Command("ip", args...).CombinedOutput(); e != nil {
							panic(fmt.Sprint(e, string(x)))
						}
					}
					cmd("link", "set", "lo", "up")
					cmd("link", "set", "test0", "mtu", "1500", "up")
					cmd("-6", "addr", "add", ip+"/128", "dev", "test0", "nodad")
					cmd("-6", "route", "add", remote+"/128", "dev", "test0", "congctl", "reno", "window", "524280", "initrwnd", "32")
					connect(f)
				}()
				<-done
			}
			var sfile, cfile *os.File
			var listener *net.TCPListener
			var client *net.TCPConn
			stop := make(chan struct{})
			var writers sync.WaitGroup
			defer func() {
				close(stop)
				writers.Wait()
			}()
			var once sync.Once
			var stallEnd time.Time
			var route flowTable
			route.count = 9
			route.ack = 9
			route.ports = map[uint16]bool{8443: true}
			route.recovery = &laneRecovery{}
			if opt.priority {
				route.replies = new(receiptLimiter)
			}
			forward := func(src, dst *os.File, server bool) {
				type frame struct {
					p  []byte
					at time.Time
				}
				waits := map[int]chan frame{}
				for _, id := range []int{1, 9} {
					wait := make(chan frame, 4096)
					waits[id] = wait
					writers.Add(1)
					go func() {
						defer writers.Done()
						for {
							select {
							case r := <-wait:
								time.Sleep(time.Until(r.at))
								if _, e := dst.Write(r.p); e != nil {
									select {
									case <-stop:
										return
									default:
										t.Errorf("forwarding error %v", e)
									}
									return
								}
							case <-stop:
								return
							}
						}
					}()
				}
				go func() {
					buf := make([]byte, 2048)
					for {
						n, e := src.Read(buf)
						if e != nil && !os.IsNotExist(e) && !os.IsTimeout(e) {
							select {
							case <-stop:
								return
							default:
								fmt.Println("read err", e)
							}
						}
						if e != nil {
							return
						}
						p := bytes.Clone(buf[:n])
						k, ok := identifyFlow(p)
						if !ok || k[0] != 6 {
							continue
						}
						when := time.Now()
						lane := 1
						if server {
							lane = route.routePacket(k, n, true, when, pureTCPAck(p), tcpPayloadSize(p), p)
							if tcpPayloadSize(p) > 0 {
								once.Do(func() { stallEnd = when.Add(650 * time.Millisecond) })
							}
							if lane == opt.blocked && when.Before(stallEnd) {
								when = stallEnd
							}
						}
						select {
						case waits[lane] <- frame{p, when.Add(25 * time.Millisecond)}:
						case <-stop:
							return
						}
					}
				}()
			}
			endpoint(a, b, func(f *os.File) {
				sfile = f
				var e error
				listener, e = net.ListenTCP("tcp6", &net.TCPAddr{IP: net.ParseIP(a)})
				if e != nil {
					panic(e)
				}
			})
			defer listener.Close()
			endpoint(b, a, func(f *os.File) {
				cfile = f
				forward(cfile, sfile, false)
				forward(sfile, cfile, true)
				ctx := net.Dialer{Timeout: 4 * time.Second, KeepAlive: -1}
				c, e := ctx.Dial("tcp6", listener.Addr().String())
				if e != nil {
					panic(e)
				}
				client = c.(*net.TCPConn)
			})
			defer client.Close()
			server, e := listener.AcceptTCP()
			if e != nil {
				t.Fatal(e)
			}
			defer server.Close()
			server.SetKeepAlive(false)
			client.SetKeepAlive(false)
			server.SetNoDelay(true)
			client.SetNoDelay(true)
			server.SetDeadline(time.Now().Add(110 * time.Second))
			client.SetDeadline(time.Now().Add(110 * time.Second))
			info := func() unix.TCPInfo {
				raw, _ := server.SyscallConn()
				var snap *unix.TCPInfo
				err := raw.Control(func(fd uintptr) { snap, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
				if err != nil || snap == nil {
					t.Fatal("missing TCP_INFO")
				}
				return *snap
			}
			start := info()
			for range 24 {
				if _, e := client.Write(make([]byte, 8192)); e != nil {
					t.Fatal(e)
				}
				if _, e := io.ReadFull(server, make([]byte, 8192)); e != nil {
					t.Fatal(e)
				}
				if _, e := server.Write(make([]byte, 31)); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := io.ReadFull(client, make([]byte, 24*31)); e != nil {
				t.Fatal(e)
			}
			time.Sleep(65 * time.Second)
			before := info()
			data := bytes.Repeat([]byte{0x5a}, 2<<20)
			got := make([]byte, len(data))
			wrote := make(chan error, 1)
			t0 := time.Now()
			go func() { _, e := server.Write(data); wrote <- e }()
			_, e = io.ReadFull(client, got)
			seconds := time.Since(t0).Seconds()
			if e != nil || <-wrote != nil || !bytes.Equal(got, data) {
				t.Fatal("download failed")
			}
			time.Sleep(100 * time.Millisecond)
			end := info()
			route.Lock()
			count := route.recovery.info.Receipts
			route.Unlock()
			t.Logf("priorityPackets=%d replyRetries=%d timeouts=%d threshold=%d startCwnd=%d endCwnd=%d downloadRetries=%d seconds=%.3f Mbps=%.3f", count, before.Total_retrans-start.Total_retrans, before.Total_rto-start.Total_rto, before.Snd_ssthresh, before.Snd_cwnd, end.Snd_cwnd, end.Total_retrans-before.Total_retrans, seconds, 8*float64(len(data))/seconds/1e6)
		})
	}
}
