package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strings"
	"time"
)
type DNSHeader struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCOUNT uint16
}

type DNSRecord struct{
	Name string
	Type uint16
	Data string
}

const(
	QTYPE_A uint16=1
	QTYPE_NS uint16=2
	QCLASS_IN=1
)

func buildDNSQuery (domain string,recersionDesired bool) []byte{
	buf:=new(bytes.Buffer)
	flags:=uint16(0x0000)
	if recersionDesired{
		flags=0x0100
	}
	header := DNSHeader{
		ID:      uint16(rand.Intn(65535)),
		Flags:   flags,
		QDCount: 1,
	}
	binary.Write(buf, binary.BigEndian, header)

	for _, part := range strings.Split(domain, ".") {
		buf.WriteByte(byte(len(part)))
		buf.WriteString(part)
	}
	buf.WriteByte(0)

	binary.Write(buf, binary.BigEndian, QTYPE_A)
	binary.Write(buf, binary.BigEndian, QCLASS_IN)

	return buf.Bytes()
}

func sendQuery(serverIP string, query []byte) ([]byte, time.Duration, error) {
	if !strings.Contains(serverIP, ":") {
		serverIP = serverIP + ":53"
	}

	conn, err := net.Dial("udp", serverIP)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(3 * time.Second))

	start := time.Now()
	conn.Write(query)
	
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, 0, err
	}

	return resp[:n], time.Since(start), nil
}

