package core

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/Arceliar/phony"
	"github.com/quic-go/quic-go"
)

type linkQUIC struct {
	phony.Inbox
	*links
	tlsconfig  *tls.Config
	quicconfig *quic.Config
}

type linkQUICStream struct {
	*quic.Conn
	*quic.Stream
	sends *streamSends
}

func (s *linkQUICStream) Close() error {
	// CloseWithError is implemented on *quic.Conn and not *quic.Stream
	return s.CloseWithError(0, "link closed")
}

type linkQUICListener struct {
	*quic.Listener
	ctx context.Context
	ch  <-chan *linkQUICStream
}

func (l *linkQUICListener) Accept() (net.Conn, error) {
	select {
	case qs := <-l.ch:
		return qs, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *links) newLinkQUIC() *linkQUIC {
	lt := &linkQUIC{
		links:     l,
		tlsconfig: l.core.config.tls.Clone(),
		quicconfig: &quic.Config{
			RecheckSlowStart:      l.core.config.recheckStartup,
			MaxIdleTimeout:        time.Minute,
			KeepAlivePeriod:       time.Second * 20,
			TokenStore:            quic.NewLRUTokenStore(255, 255),
			MaxIncomingStreams:    1,
			MaxIncomingUniStreams: -1,
		},
	}
	if l.core.config.quicStreams > 1 {
		lt.tlsconfig.NextProtos = []string{streamALPN(l.core.config.quicStreams)}
		lt.quicconfig.MaxIncomingStreams = int64(l.core.config.quicStreams)
	}
	return lt
}

func (l *linkQUIC) dial(ctx context.Context, url *url.URL, info linkInfo, options linkOptions) (net.Conn, error) {
	tlsconfig := l.tlsconfig.Clone()
	return l.findSuitableIP(ctx, url, func(hostname string, ip net.IP, port int) (net.Conn, error) {
		tlsconfig.ServerName = hostname
		tlsconfig.MinVersion = tls.VersionTLS12
		tlsconfig.MaxVersion = tls.VersionTLS13
		if sni := options.tlsSNI; sni != "" {
			tlsconfig.ServerName = sni
		}
		hostport := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
		cfg := l.quicconfig
		var sends *streamSends
		if l.core.config.streamStats {
			cfg = cfg.Clone()
			sends = new(streamSends)
			cfg.Tracer = sends.trace
		}
		qc, err := quic.DialAddr(ctx, hostport, tlsconfig, cfg)
		if err != nil {
			return nil, err
		}
		if l.core.config.quicStreams > 1 && qc.ConnectionState().TLS.NegotiatedProtocol != streamALPN(l.core.config.quicStreams) {
			_ = qc.CloseWithError(1, "matching stream count required")
			return nil, fmt.Errorf("QUIC peer did not negotiate %s", streamALPN(l.core.config.quicStreams))
		}
		qs, err := qc.OpenStreamSync(ctx)
		if err != nil {
			_ = qc.CloseWithError(1, "stream error")
			return nil, err
		}
		return &linkQUICStream{
			Conn:   qc,
			Stream: qs,
			sends:  sends,
		}, nil
	})
}

func (l *linkQUIC) listen(ctx context.Context, url *url.URL, _ string) (net.Listener, error) {
	ql, err := quic.ListenAddr(url.Host, l.tlsconfig, l.quicconfig)
	if err != nil {
		return nil, err
	}
	ch := make(chan *linkQUICStream)
	lql := &linkQUICListener{
		Listener: ql,
		ctx:      ctx,
		ch:       ch,
	}
	go func() {
		for {
			qc, err := ql.Accept(ctx)
			if err != nil {
				return
			}
			go l.waitForStream(ctx, qc, ch)
		}
	}()
	return lql, nil
}

func (l *linkQUIC) waitForStream(ctx context.Context, qc *quic.Conn, ch chan *linkQUICStream) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if l.core.config.quicStreams > 1 && qc.ConnectionState().TLS.NegotiatedProtocol != streamALPN(l.core.config.quicStreams) {
		_ = qc.CloseWithError(1, "matching stream count required")
		return
	}
	qs, err := qc.AcceptStream(ctx)
	if err != nil {
		_ = qc.CloseWithError(1, fmt.Sprintf("stream error: %s", err))
		return
	}
	select {
	case ch <- &linkQUICStream{
		Conn:   qc,
		Stream: qs,
	}:
	case <-ctx.Done():
		_ = qc.CloseWithError(1, "stream not created")
	}
}
