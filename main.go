package main

import (
	"bufio"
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
	ARCount uint16
}

type DNSRecord struct {
	Name string
	Type uint16
	Data string
	TTL  uint32
}

const (
	QTYPE_A  uint16 = 1
	QTYPE_NS uint16 = 2

	QCLASS_IN uint16 = 1

	rootServer="198.41.0.4"
)

func qtypeFromString(s string) (uint16, bool) {
	switch strings.ToUpper(s) {
	case "A":
		return QTYPE_A, true
	case "NS":
		return QTYPE_NS, true
	default:
		return 0, false
	}
}

func qtypeToString(t uint16) string {
	switch t {
	case QTYPE_A:
		return "A"
	case QTYPE_NS:
		return "NS"
	default:
		return "UNKNOWN"
	}
}

func buildDNSQuery(domain string, qtype uint16, recursionDesired bool) []byte {
	buf := new(bytes.Buffer)

	flags := uint16(0x0000)
	if recursionDesired {
		flags = 0x0100
	}

	header := DNSHeader{
		ID:      uint16(rand.Intn(65535)),
		Flags:   flags,
		QDCount: 1,
	}

	_ = binary.Write(buf, binary.BigEndian, header)

	for _, part := range strings.Split(domain, ".") {
		if part == "" {
			continue
		}
		buf.WriteByte(byte(len(part)))
		buf.WriteString(part)
	}
	buf.WriteByte(0)

	_ = binary.Write(buf, binary.BigEndian, qtype)
	_ = binary.Write(buf, binary.BigEndian, QCLASS_IN)

	return buf.Bytes()
}

func sendQuery(serverIP string, query []byte) ([]byte, time.Duration, error) {
	if !strings.Contains(serverIP, ":") {
		serverIP += ":53"
	}

	conn, err := net.Dial("udp", serverIP)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	err = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err!=nil{
		return nil,0,err
	}

	start := time.Now()

	_, err = conn.Write(query)
	if err != nil {
		return nil, 0, err
	}

	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, 0, err
	}

	return resp[:n], time.Since(start), nil
}

func parseName(msg []byte, offset int) (string, int, error) {
	var parts []string
	originalOffset := offset
	jumped := false

	for {
		if offset >= len(msg) {
			return "", offset, fmt.Errorf("name offset out of range")
		}

		length := int(msg[offset])

		if length == 0 {
			offset++
			if !jumped {
				originalOffset = offset
			}
			break
		}

		if (length & 0xC0) == 0xC0 {
			if offset+1 >= len(msg) {
				return "", offset, fmt.Errorf("bad compression pointer")
			}

			if !jumped {
				originalOffset = offset + 2
			}

			pointer := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			offset = pointer
			jumped = true
			continue
		}

		offset++

		if offset+length > len(msg) {
			return "", offset, fmt.Errorf("label out of range")
		}

		parts = append(parts, string(msg[offset:offset+length]))
		offset += length
	}

	return strings.Join(parts, "."), originalOffset, nil
}

func parseDNSResponse(msg []byte) (answers, auths, adds []DNSRecord, err error) {
	if len(msg) < 12 {
		return nil, nil, nil, fmt.Errorf("response too short")
	}

	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	nscount := int(binary.BigEndian.Uint16(msg[8:10]))
	arcount := int(binary.BigEndian.Uint16(msg[10:12]))

	offset := 12

	for i := 0; i < qdcount; i++ {
		_, newOffset, err := parseName(msg, offset)
		if err != nil {
			return nil, nil, nil, err
		}

		offset = newOffset + 4
		if offset > len(msg) {
			return nil, nil, nil, fmt.Errorf("question section out of range")
		}
	}

	parseSection := func(count int) ([]DNSRecord, error) {
		var records []DNSRecord

		for i := 0; i < count; i++ {
			if offset >= len(msg) {
				break
			}

			name, newOffset, err := parseName(msg, offset)
			if err != nil {
				return records, err
			}
			offset = newOffset

			if offset+10 > len(msg) {
				return records, fmt.Errorf("record header out of range")
			}

			rtype := binary.BigEndian.Uint16(msg[offset : offset+2])
			rclass := binary.BigEndian.Uint16(msg[offset+2 : offset+4])
			ttl := binary.BigEndian.Uint32(msg[offset+4 : offset+8])
			rdlen := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))

			offset += 10

			if offset+rdlen > len(msg) {
				return records, fmt.Errorf("record data out of range")
			}

			if rclass == QCLASS_IN {
				if rtype == QTYPE_A && rdlen == 4 {
					ip := net.IPv4(
						msg[offset],
						msg[offset+1],
						msg[offset+2],
						msg[offset+3],
					).String()

					records = append(records, DNSRecord{
						Name: name,
						Type: rtype,
						Data: ip,
						TTL:  ttl,
					})
				} else if rtype == QTYPE_NS {
					nsName, _, err := parseName(msg, offset)
					if err != nil {
						return records, err
					}

					records = append(records, DNSRecord{
						Name: name,
						Type: rtype,
						Data: nsName,
						TTL:  ttl,
					})
				}
			}

			offset += rdlen
		}

		return records, nil
	}

	answers, err = parseSection(ancount)
	if err != nil {
		return nil, nil, nil, err
	}

	auths, err = parseSection(nscount)
	if err != nil {
		return nil, nil, nil, err
	}

	adds, err = parseSection(arcount)
	if err != nil {
		return nil, nil, nil, err
	}

	return answers, auths, adds, nil
}

func getDefaultDNS() string {
	file, err := os.Open("/etc/resolv.conf")
	if err == nil {
		defer file.Close()

		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())

			if strings.HasPrefix(line, "nameserver") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					systemIP := parts[1]

					if systemIP == "10.255.255.254" || strings.HasPrefix(systemIP, "172.") {
						return "223.5.5.5"
					}

					return systemIP
				}
			}
		}
	}

	return "8.8.8.8"
}

func printSection(title string, records []DNSRecord) {
	if len(records) == 0 {
		return
	}

	fmt.Println(title)
	for _, r := range records {
		fmt.Printf("%-30s\t%d\tIN\t%-4s\t%s\n",
			r.Name,
			r.TTL,
			qtypeToString(r.Type),
			r.Data,
		)
	}
	fmt.Println()
}

func pickNextServer(adds []DNSRecord) string {
	for _, r := range adds {
		if r.Type == QTYPE_A {
			return r.Data
		}
	}
	return ""
}

func pickFirstNS(auths []DNSRecord) string {
	for _, r := range auths {
		if r.Type == QTYPE_NS {
			return r.Data
		}
	}
	return ""
}

func resolveNameServerIP(nsName string) string {
	query := buildDNSQuery(nsName, QTYPE_A, true)
	resp, _, err := sendQuery(getDefaultDNS(), query)
	if err != nil {
		return ""
	}

	answers, _, _, err := parseDNSResponse(resp)
	if err != nil {
		return ""
	}

	for _, r := range answers {
		if r.Type == QTYPE_A {
			return r.Data
		}
	}

	return ""
}

func traceResolve(domain string, qtype uint16) {
	server := rootServer

	for step := 1; step <= 10; step++ {
		fmt.Printf(";; STEP %d: query %s %s @%s\n",
			step,
			domain,
			qtypeToString(qtype),
			server,
		)

		query := buildDNSQuery(domain, qtype, false)

		resp, rtt, err := sendQuery(server, query)
		if err != nil {
			fmt.Printf(";; query failed: %v\n", err)
			return
		}

		flags := binary.BigEndian.Uint16(resp[2:4])
		authoritative := (flags & 0x0400) != 0

		answers, auths, adds, err := parseDNSResponse(resp)
		if err != nil {
			fmt.Printf(";; parse failed: %v\n", err)
			return
		}

		printSection(";; ANSWER SECTION:", answers)
		printSection(";; AUTHORITY SECTION:", auths)
		printSection(";; ADDITIONAL SECTION:", adds)

		fmt.Printf(";; Authoritative: %v\n", authoritative)
		fmt.Printf(";; Query time: %d msec\n\n", rtt.Milliseconds())

		if len(answers) > 0 && authoritative {
			return
		}

		if len(answers) > 0 && !authoritative && len(auths) == 0 && len(adds) == 0 {
			fmt.Println(";; got non-authoritative answer, possible DNS hijack or proxy interception")
			return
		}

		nextServer := pickNextServer(adds)

		if nextServer == "" {
			nsName := pickFirstNS(auths)
			if nsName != "" {
				fmt.Printf(";; resolving NS address: %s\n", nsName)
				nextServer = resolveNameServerIP(nsName)
			}
		}

		if nextServer == "" {
			fmt.Println(";; no next server found")
			return
		}

		server = nextServer
	}

	fmt.Println(";; trace stopped: too many steps")
}

func main() {
	rand.Seed(time.Now().UnixNano())

	server := ""
	domain := ""
	qtypeStr := ""
	recursionDesired := false
	traceMode := false

	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "@") {
			server = arg[1:]
		} else if arg == "+rd" {
			recursionDesired = true
		} else if arg == "+trace" {
			traceMode = true
		} else if strings.EqualFold(arg, "A") || strings.EqualFold(arg, "NS") {
			qtypeStr = arg
		} else {
			domain = arg
		}
	}

	if domain == "" {
		fmt.Println("缺少域名")
		return
	}

	if qtypeStr == "" {
		qtypeStr = "A"
	}

	qtype, ok := qtypeFromString(qtypeStr)
	if !ok {
		fmt.Println("只支持 A / NS 查询")
		return
	}

	if traceMode {
		traceResolve(domain, qtype)
		return
	}

	if server == "" {
		server = getDefaultDNS()
		recursionDesired = true
	}

	query := buildDNSQuery(domain, qtype, recursionDesired)

	resp, rtt, err := sendQuery(server, query)
	if err != nil {
		fmt.Printf(";; 网络请求失败: %v\n", err)
		os.Exit(1)
	}

	answers, auths, adds, err := parseDNSResponse(resp)
	if err != nil {
		fmt.Printf(";; 报文解析失败: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf(";; SERVER: %s\n", server)
	fmt.Printf(";; QUERY: %s %s\n", domain, strings.ToUpper(qtypeStr))
	fmt.Printf(";; RECURSION DESIRED: %v\n\n", recursionDesired)

	printSection(";; ANSWER SECTION:", answers)
	printSection(";; AUTHORITY SECTION:", auths)
	printSection(";; ADDITIONAL SECTION:", adds)

	fmt.Printf(";; Query time: %d msec\n", rtt.Milliseconds())
}