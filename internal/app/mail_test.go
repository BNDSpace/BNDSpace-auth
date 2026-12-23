package app

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

func TestDeliver(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	received := make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		in, body, data := bufio.NewScanner(conn), "", false
		conn.Write([]byte("220 ready\r\n"))
		for in.Scan() {
			line := in.Text()
			switch {
			case data && line == ".":
				data = false
				received <- body
			case data:
				body += line + "\n"
				continue
			case line == "DATA":
				data = true
				conn.Write([]byte("354 go\r\n"))
				continue
			case line == "QUIT":
				conn.Write([]byte("221 bye\r\n"))
				continue
			}
			conn.Write([]byte("250 ok\r\n"))
		}
	}()
	if err = deliver(l.Addr().String(), "127.0.0.1", nil, "from@example.org", "to@example.org", "Subject: hi\r\n\r\nbody\r\n", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if body := <-received; !strings.Contains(body, "Subject: hi") || !strings.Contains(body, "body") {
		t.Fatalf("unexpected message %q", body)
	}
}

func TestDeliverTimeout(t *testing.T) {
	// The connection opens but the server never speaks.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		done <- deliver(l.Addr().String(), "127.0.0.1", nil, "from@example.org", "to@example.org", "", 100*time.Millisecond)
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("silent server accepted mail")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("delivery has no timeout")
	}
}
