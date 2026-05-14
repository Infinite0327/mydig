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
	"bufio"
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

func parseName(msg []byte, offset int) (string, int) {
	var parts []string
	originalOffset := offset
	jumped := false

	for offset < len(msg) {
		length := int(msg[offset])
		if length == 0 {
			offset++
			if !jumped {
				originalOffset = offset
			}
			break
		}

		if (length & 0xC0) == 0xC0 {
			if !jumped {
				originalOffset = offset + 2
			}
			offset = int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			jumped = true
			continue
		}

		offset++
		parts = append(parts, string(msg[offset:offset+length]))
		offset += length
	}
	return strings.Join(parts, "."), originalOffset
}

func parseDNSResponse(msg []byte) (answers, auths, adds []DNSRecord, err error) {
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	nscount := int(binary.BigEndian.Uint16(msg[8:10]))
	arcount := int(binary.BigEndian.Uint16(msg[10:12]))

	offset := 12

	for i := 0; i < qdcount; i++ {
		_, offset = parseName(msg, offset)
		offset += 4
	}

	parseSection := func(count int) []DNSRecord {
		var records []DNSRecord
		for i := 0; i < count; i++ {
			if offset >= len(msg) { break }
			name, newOffset := parseName(msg, offset)
			offset = newOffset

			rtype := binary.BigEndian.Uint16(msg[offset : offset+2])
			rdlen := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
			offset += 10 

			if rtype == QTYPE_A && rdlen == 4 {
				ip := net.IPv4(msg[offset], msg[offset+1], msg[offset+2], msg[offset+3]).String()
				records = append(records, DNSRecord{Name: name, Type: rtype, Data: ip})
			} else if rtype == QTYPE_NS {
				nsName, _ := parseName(msg, offset)
				records = append(records, DNSRecord{Name: name, Type: rtype, Data: nsName})
			}
			offset += rdlen
		}
		return records
	}

	answers = parseSection(ancount)
	auths = parseSection(nscount)
	adds = parseSection(arcount)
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
						fmt.Println(";; [智能提示] 检测到 WSL 虚拟网关，已自动切换为阿里云公共 DNS (223.5.5.5)")
						return "223.5.5.5" 
					}
					
					return systemIP 
				}
			}
		}
	}
	return "8.8.8.8"
}

func main(){
	if len(os.Args) < 2 {
		fmt.Println("Usage: mydig [@server] <domain>")
		return
	}
	
	var server string
	var domain string

	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "@") {
			server = arg[1:] 
		} else {
			domain = arg     
		}
	}

	if server == "" {
		server = getDefaultDNS()
	}

	query:=buildDNSQuery(domain,true)
	resp,rtt,err:=sendQuery(server,query)
	if err!=nil{
		fmt.Printf(";; 网络请求失败: %v\n", err)
		os.Exit(1)
	}

	answers, auths, adds, err := parseDNSResponse(resp)
	if err != nil {
		fmt.Printf(";; 报文解析失败: %v\n", err)
		os.Exit(1)
	}

	if len(answers) > 0 {
		fmt.Println(";; ANSWER SECTION:")
		for _, record := range answers {
			typeStr := "UNKNOWN"
			if record.Type == QTYPE_A {
				typeStr = "A"
			} else if record.Type == QTYPE_NS {
				typeStr = "NS"
			}
			fmt.Printf("%-20s\tIN\t%s\t%s\n", record.Name, typeStr, record.Data)
		}
		fmt.Println()
	}

	if len(auths) > 0 {
		fmt.Println(";; AUTHORITY SECTION:")
		for _, record := range auths {
			typeStr := "NS" 
			if record.Type == QTYPE_A { typeStr = "A" }
			fmt.Printf("%-20s\tIN\t%s\t%s\n", record.Name, typeStr, record.Data)
		}
		fmt.Println()
	}

	if len(adds) > 0 {
		fmt.Println(";; ADDITIONAL SECTION:")
		for _, record := range adds {
			typeStr := "UNKNOWN"
			if record.Type == QTYPE_A {
				typeStr = "A"
			} else if record.Type == QTYPE_NS {
				typeStr = "NS"
			}
			fmt.Printf("%-20s\tIN\t%s\t%s\n", record.Name, typeStr, record.Data)
		}
		fmt.Println()
	}

	fmt.Printf(";; Query time: %d msec\n", rtt.Milliseconds())
}