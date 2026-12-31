//go:build darwin

package core

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestBulkBufferFallback(t *testing.T) {
	for _, ex := range []struct {
		initial, ceiling int
		want             []int
	}{
		{3 << 20, 2 << 20, nil}, {65536, 2 << 20, []int{2 << 20}},
		{65536, 1 << 20, []int{2 << 20, 1 << 20}},
		{65536, 0, []int{2 << 20, 1 << 20, 512 << 10}},
		{768 << 10, 0, []int{2 << 20, 1 << 20}},
	} {
		var tried []int
		raiseBulkBuffer(func() (int, error) { return ex.initial, nil }, func(v int) error {
			tried = append(tried, v)
			if v > ex.ceiling {
				return syscall.ENOBUFS
			}
			return nil
		})
		if !reflect.DeepEqual(tried, ex.want) {
			t.Fatalf("%v: %v", ex, tried)
		}
	}
	raiseBulkBuffer(func() (int, error) { return 0, syscall.EBADF }, func(int) error { t.Fatal("write after read failure"); return nil })
}
func TestBulkBufferRolesAndControl(t *testing.T) {
	for _, cc := range []bool{false, true} {
		called := 0
		sentinel := errors.New("stop")
		d := &net.Dialer{Control: func(string, string, syscall.RawConn) error { called++; return sentinel }}
		if cc {
			d.ControlContext = func(context.Context, string, string, syscall.RawConn) error { called += 10; return sentinel }
		}
		parent := &tls.Dialer{NetDialer: d}
		for i := range 10 {
			if bulkDialer(parent, false, i, 10) != parent {
				t.Fatal("disabled")
			}
			child := bulkDialer(parent, true, i, 10)
			if i == 0 || i == 9 {
				if child != parent {
					t.Fatal("priority socket changed")
				}
				continue
			}
			if child == parent || child.NetDialer == d {
				t.Fatal("shared dialer")
			}
			if child.NetDialer.ControlContext(context.Background(), "tcp", "", nil) != sentinel {
				t.Fatal("lost prior error")
			}
		}
		if (!cc && called != 8) || (cc && called != 80) {
			t.Fatal(called)
		}
	}
}
func TestBulkBufferLoopback(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dialer := bulkDialer(&tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}}, true, 6, 10)
	conn, err := dialer.NetDialer.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	size := bulkReadBuffer(tls.Client(conn, &tls.Config{}))
	if size < 512<<10 {
		t.Fatalf("effective receive buffer %d", size)
	}
	t.Logf("Darwin TCP bulk receive buffer %d", size)
}
