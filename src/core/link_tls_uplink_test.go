package core

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestTLSUplinkPacerBurstAndRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTLSUplinkPacer(nil)
		for i := 0; i < 2; i++ {
			start := time.Now()
			for range 16 {
				p.Pace(1536, nil)
			}
			p.Pace(512, nil)
			if elapsed := time.Since(start); elapsed != 0 {
				t.Fatalf("24 KiB burst waited %s", elapsed)
			}
			p.Pace(4000, nil)
			if elapsed := time.Since(start); elapsed != time.Millisecond {
				t.Fatalf("4000 bytes at 32 Mbit/s took %s", elapsed)
			}
			time.Sleep(time.Minute) // Idle refund cannot exceed 24 KiB.
		}
		want := TLSUplinkInfo{Frames: 34, Bytes: 2 * (24576 + 4000), Waits: 2, WaitUS: 2000, Skipped: 2}
		if got := p.snapshot(); *got != want {
			t.Fatalf("stats %+v, want %+v", got, want)
		}
	})
}

func TestTLSUplinkPacerSharedRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTLSUplinkPacer(nil)
		start := time.Now()
		var writers sync.WaitGroup
		for range 8 {
			writers.Go(func() { p.Pace(8192, nil) })
		}
		writers.Wait()
		// 64 KiB across eight lanes consumes a single 24 KiB burst.
		if elapsed := time.Since(start); elapsed != 10240*time.Microsecond {
			t.Fatalf("aggregate pacing took %s", elapsed)
		}
		if got := p.snapshot(); got.Frames != 8 || got.Bytes != 65536 || got.Waits != 5 {
			t.Fatalf("unexpected group stats %+v", got)
		}
	})
}

func TestTLSUplinkPacerLargeFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTLSUplinkPacer(nil)
		start := time.Now()
		p.Pace(32768, nil)
		p.Pace(513, nil)
		if elapsed := time.Since(start); elapsed != (8192+513)*250*time.Nanosecond {
			t.Fatalf("large frame and next packet took %s", elapsed)
		}
	})
}

func TestTLSUplinkPacerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stop, done := make(chan struct{}), make(chan struct{})
		p := newTLSUplinkPacer(stop)
		p.Pace(24576, nil)
		start := time.Now()
		go p.Pace(65536, done)
		synctest.Wait()
		go p.Pace(4000, nil)
		synctest.Wait()
		// Tiny packets, diagnostics and the queue actor bypass both waiters.
		p.Pace(512, nil)
		if p.QueueLimit(3<<20, start) != 2<<20 || p.snapshot().Skipped != 1 {
			t.Fatal("queue limit or small frame bypass changed")
		}
		close(done)
		synctest.Wait()
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if got := p.snapshot(); got.Bytes != 24576+4000 || got.Canceled != 1 {
			t.Fatalf("canceled writer charged credit: %+v", got)
		}
		go p.Pace(65536, nil)
		go p.Pace(65536, nil)
		synctest.Wait()
		close(stop)
		synctest.Wait()
		p.Pace(1024, nil)
		if elapsed, got := time.Since(start), p.snapshot(); elapsed != time.Millisecond || got.Canceled != 4 || got.Frames != 2 {
			t.Fatalf("stop did not release all writers: elapsed %s, stats %+v", elapsed, got)
		}
	})
}
