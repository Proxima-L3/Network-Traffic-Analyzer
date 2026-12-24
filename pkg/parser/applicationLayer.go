package parser

import (
	"fmt"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)


type HTTPData struct {
	Method string
	Path string
	Host string
	Agent string
	StatusCode string
	ContentType string
}


func ExtractDNSData(packet gopacket.Packet) (string, string) {
	// Extract DNS query & answer domain names & IPs from application data layer

	DNSQNames := "null"
	DNSAnswerData := "null	null	null"

	if application := packet.Layer(layers.LayerTypeDNS); application != nil {
		dns := application.(*layers.DNS)
		qNames := []string{}
		aNames := []string{}
		aTypes := []string{}
		aTypeValues := []string{}
		for _, q := range dns.Questions {
			qNames = append(qNames, fmt.Sprintf("%s", string(q.Name)))
		}
		DNSQNames = strings.Join(qNames, " ")
		if dns.QR {
			for _, a := range dns.Answers {
				aNames = append(aNames, fmt.Sprintf("%s", string(a.Name)))
				switch a.Type {
				case layers.DNSTypeA:
					aTypes = append(aTypes, fmt.Sprintf("%s", a.Type.String()))
					aTypeValues = append(aTypeValues, fmt.Sprintf("%s", a.IP.String()))
				case layers.DNSTypeAAAA:
					aTypes = append(aTypes, fmt.Sprintf("%s", a.Type.String()))
					aTypeValues = append(aTypeValues, fmt.Sprintf("%s", a.IP.String()))
				case layers.DNSTypeCNAME:
					aTypes = append(aTypes, fmt.Sprintf("%s", a.Type.String()))
					aTypeValues = append(aTypeValues, fmt.Sprintf("%s", string(a.CNAME)))
				default:
					aTypes = append(aTypes, fmt.Sprintf("%s", a.Type.String()))
					aTypeValues = append(aTypeValues, fmt.Sprintf("%s", string(a.Data)))
				}
			}
			DNSAnswerData = ""
			for i := 0; i < len(aNames); i++ {
				DNSAnswerData += fmt.Sprintf("%s\n %s\n %s\n, ", aNames[i], aTypes[i], aTypeValues[i])
			}
		}
	}

	return DNSQNames, DNSAnswerData
}


func ExtractHTTPData(packet gopacket.Packet) HTTPData {
	// Extract HTTP method/URL/host/agent/statusCode/contentType from application data layer
	var hD HTTPData

	method := "unknown"
	pathResource := "unknown"
	requestHost := "unknown"
	userAgent := "unknown"
	statusCode := "unknown"
	contentType := "unknown"
	if application := packet.ApplicationLayer(); application != nil {
		payload := string(application.Payload())

		possibleMethods := []string{"GET", "POST", "PUT", "DELETE", "HEAD", "PATCH"}
		for _, prefix := range possibleMethods {
			if strings.HasPrefix(payload, prefix) {
				lines := strings.Split(payload, "\r\n")

				firstLine := strings.Split(lines[0], " ")
				method = firstLine[0]
				pathResource = firstLine[1]

				for _, line := range lines {
					if host, found := strings.CutPrefix(line, "Host: "); found {
						requestHost = host
					} else if agent, found := strings.CutPrefix(line, "User-Agent: "); found {
						userAgent = agent
					}
				}
			}
		}
		
		if strings.HasPrefix(payload, "HTTP/") {
			lines := strings.Split(payload, "\r\n")

			firstLine := strings.Split(lines[0], " ")
			statusCode = firstLine[1]

			for _, line := range lines {
				if content, found := strings.CutPrefix(line, "Content-Type: "); found {
					contentType = content
				}
			}
		}
	}

	hD.Method = method
	hD.Path = pathResource
	hD.Host = requestHost
	hD.Agent = userAgent
	hD.StatusCode = statusCode
	hD.ContentType = contentType

	return hD
}


func ExtractHTTPSData(packet gopacket.Packet) string {
	// Extract TLS/SSL handshake info (SNI) (for now just server name) from application data layer
	tlsServerName := "not found"
	if application := packet.ApplicationLayer(); application != nil {
		payload := application.Payload()

		if len(payload) >= 6 && payload[0] == 0x16 && payload[5] == 0x01 {
			pos := 43
			sessionIDLen := int(payload[pos])
			pos += sessionIDLen + 1
			cipherSuitesListLen := int(payload[pos])<<8 | int(payload[pos+1])
			pos += cipherSuitesListLen + 2
			compMethodsLen := int(payload[pos])
			pos += compMethodsLen + 1
			extensionsLen := int(payload[pos])<<8 | int(payload[pos+1])
			pos += 2
			
			extensionEnd := pos + extensionsLen
			for pos < extensionEnd {
				extensionType := int(payload[pos])<<8 | int(payload[pos+1])
				pos += 2
				extensionLen := int(payload[pos])<<8 | int(payload[pos+1])
				pos += 2
				extensionData := payload[pos:pos+extensionLen]

				// Checks if extension is the SNI
				if extensionType == 0x0000 {
					// Checks if name type is hostname
					if int(extensionData[2]) == 0x00 {
						nameLen := int(extensionData[3])<<8 | int(extensionData[4])
						tlsServerName = string(extensionData[5:5+nameLen])
						break
					}
				} else {
					pos += extensionLen
				}
			}
		}
	}

	return tlsServerName
}