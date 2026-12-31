package core

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestTLSDownloadPacerBurstAndRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTLSDownloadPacer(nil)
		for i := 0; i < 2; i++ {
			start := time.Now()
			for range 32 {
				p.Pace(1536, nil)
			}
			p.Pace(512, nil)
			if elapsed := time.Since(start); elapsed != 0 {
				t.Fatalf("48 KiB burst waited %s", elapsed)
			}
			p.Pace(20000, nil)
			if elapsed := time.Since(start); elapsed != time.Millisecond {
				t.Fatalf("20000 bytes at 160 Mbit/s took %s", elapsed)
			}
			time.Sleep(time.Minute) // Idle refund cannot exceed 48 KiB.
		}
		want := TLSDownloadInfo{Frames: 66, Bytes: 2 * (49152 + 20000), Waits: 2, WaitUS: 2000, Skipped: 2}
		if got := p.snapshot(); *got != want {
			t.Fatalf("stats %+v, want %+v", got, want)
		}
	})
}

func TestTLSDownloadPacerSharedRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTLSDownloadPacer(nil)
		start := time.Now()
		var writers sync.WaitGroup
		for range 8 {
			writers.Go(func() { p.Pace(8192, nil) })
		}
		writers.Wait()
		// 64 KiB across eight lanes consumes a single 48 KiB burst.
		if elapsed := time.Since(start); elapsed != 819200*time.Nanosecond {
			t.Fatalf("aggregate pacing took %s", elapsed)
		}
		if got := p.snapshot(); got.Frames != 8 || got.Bytes != 65536 || got.Waits != 2 {
			t.Fatalf("unexpected group stats %+v", got)
		}
	})
}

func TestTLSDownloadPacerLargeFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTLSDownloadPacer(nil)
		start := time.Now()
		p.Pace(57344, nil)
		p.Pace(513, nil)
		if elapsed := time.Since(start); elapsed != (8192+513)*50*time.Nanosecond {
			t.Fatalf("large frame and next packet took %s", elapsed)
		}
	})
}

func TestTLSDownloadPacerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stop, done := make(chan struct{}), make(chan struct{})
		p := newTLSDownloadPacer(stop)
		p.Pace(49152, nil)
		start := time.Now()
		go p.Pace(65536, done)
		synctest.Wait()
		go p.Pace(20000, nil)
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
		if got := p.snapshot(); got.Bytes != 49152+20000 || got.Canceled != 1 {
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
