package core

import (
	"context"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// Count repeated STREAM bytes at packet construction. No payloads, addresses
// or per-packet events are retained. The dialer owns all the bidirectional
// streams in this protocol and sends new bytes in increasing offset order.
type streamSends struct {
	mu      sync.Mutex
	streams [maxQUICStreams]StreamSendInfo
}

type StreamSendInfo struct {
	Unique   uint64 `json:"unique"`
	Repeated uint64 `json:"repeated"`
	Gaps     uint64 `json:"gaps"` // a nonzero value invalidates the offset count
}

func (s *streamSends) trace(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return s }
func (s *streamSends) AddProducer() qlogwriter.Recorder                                { return s }
func (s *streamSends) Close() error                                                    { return nil }

func (s *streamSends) RecordEvent(ev qlogwriter.Event) {
	sent, ok := ev.(qlog.PacketSent)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, frame := range sent.Frames {
		f, ok := frame.Frame.(*qlog.StreamFrame)
		if !ok || f.StreamID%4 != 0 || uint64(f.StreamID)/4 >= maxQUICStreams || f.Length <= 0 {
			continue
		}
		count := &s.streams[f.StreamID/4]
		start, end := uint64(f.Offset), uint64(f.Offset+f.Length)
		if start > count.Unique {
			count.Gaps++
		} else {
			count.Repeated += min(end, count.Unique) - start
		}
		count.Unique = max(end, count.Unique)
	}
}

func (s *streamSends) snapshot(i int) *StreamSendInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	info := s.streams[i]
	return &info
}
