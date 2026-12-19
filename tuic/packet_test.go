package tuic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func TestUDPPacketConnReadPacketEmptyDatagrams(t *testing.T) {
	t.Parallel()

	for _, useStream := range []bool{false, true} {
		name := "datagram"
		if useStream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conn := newUDPPacketConn(t.Context(), nil, useStream, true, func() {})
			defer conn.Close()

			destinations := []M.Socksaddr{
				M.ParseSocksaddr("1.1.1.1:53"),
				M.ParseSocksaddr("2.2.2.2:53"),
				M.ParseSocksaddr("3.3.3.3:53"),
				M.ParseSocksaddr("4.4.4.4:53"),
			}
			payloads := [][]byte{
				nil,
				[]byte("A"),
				nil,
				[]byte("B"),
			}

			for i := range payloads {
				src := allocMessage()
				src.sessionID = 1
				src.packetID = uint16(i + 1)
				src.fragmentTotal = 1
				src.destination = destinations[i]
				src.data = buf.As(payloads[i]).ToOwned()
				wire := src.pack()
				src.releaseMessage()

				decoded := allocMessage()
				var err error
				if useStream {
					err = readUDPMessage(decoded, bytes.NewReader(wire.Bytes()[2:]))
				} else {
					err = decodeUDPMessage(decoded, wire.Bytes()[2:])
				}
				if err != nil {
					wire.Release()
					decoded.releaseMessage()
					t.Fatalf("packet %d: decode failed: %v", i, err)
				}
				if !useStream {
					decoded.data = decoded.data.ToOwned()
				}
				wire.Release()
				conn.inputPacket(decoded)
			}

			for i := range payloads {
				buffer := buf.NewSize(64)
				buffer.Resize(8, 0)
				dest, err := conn.ReadPacket(buffer)
				if err != nil {
					buffer.Release()
					t.Fatalf("packet %d: unexpected ReadPacket error: %v", i, err)
				}
				if dest != destinations[i] {
					buffer.Release()
					t.Fatalf("packet %d: destination = %v, want %v", i, dest, destinations[i])
				}
				if start := buffer.Start(); start != 8 {
					buffer.Release()
					t.Fatalf("packet %d: start = %d, want 8", i, start)
				}
				if got := string(buffer.Bytes()); got != string(payloads[i]) {
					buffer.Release()
					t.Fatalf("packet %d: payload = %q, want %q", i, got, payloads[i])
				}
				buffer.Release()
			}

			fullMsg := allocMessage()
			fullMsg.sessionID = 1
			fullMsg.fragmentTotal = 1
			fullMsg.destination = destinations[0]
			fullMsg.data = buf.As([]byte("C")).ToOwned()
			conn.inputPacket(fullMsg)

			fullBuf := buf.NewSize(4)
			_, _ = fullBuf.Write([]byte("1234"))
			_, err := conn.ReadPacket(fullBuf)
			fullBuf.Release()
			if !errors.Is(err, io.ErrShortBuffer) {
				t.Fatalf("full buffer ReadPacket error = %v, want io.ErrShortBuffer", err)
			}
		})
	}
}

func testLoopbackQUICPair(t *testing.T) (serverConn, clientConn *quic.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	qCfg := &quic.Config{EnableDatagrams: true}
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"test-tuic"},
	}, qCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	accepted := make(chan *quic.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept(ctx)
		if aErr != nil {
			acceptErr <- aErr
			return
		}
		accepted <- c
	}()

	clientConn, err = quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"test-tuic"},
	}, qCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientConn.CloseWithError(0, "") })

	select {
	case err = <-acceptErr:
		t.Fatal(err)
	case serverConn = <-accepted:
	}
	t.Cleanup(func() { _ = serverConn.CloseWithError(0, "") })
	return serverConn, clientConn
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

func TestClientLoopMessagesEmptyDatagramsOrder(t *testing.T) {
	t.Parallel()

	serverConn, clientQUIC := testLoopbackQUICPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	s1Conn := newUDPPacketConn(ctx, nil, false, true, func() {})
	defer s1Conn.Close()
	s2Conn := newUDPPacketConn(ctx, nil, false, true, func() {})
	defer s2Conn.Close()

	qConn := &clientQUICConnection{
		quicConn: clientQUIC,
		rawConn:  nopCloser{},
		connDone: make(chan struct{}),
		udpConnMap: map[uint16]*udpPacketConn{
			1: s1Conn,
			2: s2Conn,
		},
	}
	client := &Client{ctx: ctx}
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		client.loopMessages(qConn)
	}()

	type frame struct {
		session uint16
		dest    M.Socksaddr
		payload []byte
	}
	frames := []frame{
		{1, M.ParseSocksaddr("1.1.1.1:53"), nil},
		{2, M.ParseSocksaddr("8.8.8.8:53"), []byte("S2-1")},
		{1, M.ParseSocksaddr("2.2.2.2:53"), []byte("A")},
		{2, M.ParseSocksaddr("8.8.4.4:53"), nil},
		{1, M.ParseSocksaddr("3.3.3.3:53"), nil},
		{1, M.ParseSocksaddr("4.4.4.4:53"), []byte("B")},
		{2, M.ParseSocksaddr("9.9.9.9:53"), []byte("S2-2")},
	}
	for i, f := range frames {
		src := allocMessage()
		src.sessionID = f.session
		src.packetID = uint16(i + 1)
		src.fragmentTotal = 1
		src.destination = f.dest
		src.data = buf.As(f.payload).ToOwned()
		wire := src.pack()
		src.releaseMessage()
		sendErr := serverConn.SendDatagram(wire.Bytes())
		wire.Release()
		if sendErr != nil {
			t.Fatalf("send frame %d: %v", i, sendErr)
		}
	}

	readAll := func(name string, conn *udpPacketConn, expected []frame) {
		for i, want := range expected {
			buffer := buf.NewSize(64)
			dest, err := conn.ReadPacket(buffer)
			if err != nil {
				buffer.Release()
				t.Fatalf("%s[%d]: ReadPacket error: %v", name, i, err)
			}
			got := string(buffer.Bytes())
			buffer.Release()
			if dest != want.dest || got != string(want.payload) {
				t.Fatalf("%s[%d]: got (%v, %q), want (%v, %q)", name, i, dest, got, want.dest, string(want.payload))
			}
		}
	}
	readAll("s1", s1Conn, []frame{frames[0], frames[2], frames[4], frames[5]})
	readAll("s2", s2Conn, []frame{frames[1], frames[3], frames[6]})

	if err := serverConn.SendDatagram([]byte{Version, 0xff}); err != nil {
		t.Fatalf("send malformed datagram: %v", err)
	}
	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("loopMessages did not exit after malformed datagram")
	}
	select {
	case <-qConn.connDone:
	default:
		t.Fatal("qConn.connDone not closed after malformed datagram")
	}
}
