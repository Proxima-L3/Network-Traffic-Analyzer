package netutil

import (
	"fmt"
	"net"
	"slices"

	"github.com/gopacket/gopacket/pcap"
)

type Interface struct {
	FriendlyName string
	DeviceName string
	DeviceIP string
}

func InterfaceMapper() ([]Interface, error) {
	var deviceInterfaces []Interface

	devInterfaces, err := pcap.FindAllDevs()
	if err != nil {
		return deviceInterfaces, err
	}
	
	goInterfaces, err := net.Interfaces()
	if err != nil {
		return deviceInterfaces, err
	}

	// Loops through pcap device interfaces slice, to retrieve name, associated IP, and friendly name and saves it to a struct which is appended to the function's output struct slice
	for _, dev := range devInterfaces {
		var deviceInterface Interface
		
		deviceInterface.DeviceName = dev.Name
		
		// Finds all IPs associated with current iteration's interface and saves to a slice to be used later
		var devIPList []string
		for _, devIP := range dev.Addresses {
			devIPList = append(devIPList, devIP.IP.String())
		}

		
		// Loops through go's net interface devices to check if any of the current iteration's interface's IPs match the pcap interface's IPs and if so saves the matching IP and it's associated friendly name to the outer loop's current custom device interface
		for _, goNetDev := range goInterfaces {
			goNetDevIPList, err := goNetDev.Addrs()
			if err != nil {
				fmt.Printf("Error: %v", err)
			}
			for _, goNetIP := range goNetDevIPList {
				address, _, err := net.ParseCIDR(goNetIP.String())
				if err != nil {
					fmt.Printf("Error: %v", err)
				}
				ip := address.String()
				if slices.Contains(devIPList, ip) {
					deviceInterface.DeviceIP = ip
					deviceInterface.FriendlyName = goNetDev.Name
					break
				}
			}
			if deviceInterface.FriendlyName != "" {
				break
			}
		}

		deviceInterfaces = append(deviceInterfaces, deviceInterface)
	}

	return deviceInterfaces, nil
}

func InterfaceNameFinder(interfaceName string) (string, error) {
	var deviceName string

	interfaces, err := InterfaceMapper()
	if err != nil {
		return deviceName, err
	}

	for _, netInterface := range interfaces {
		if netInterface.FriendlyName == interfaceName {
			deviceName = netInterface.DeviceName
			break
		}
	}

	if deviceName == "" {
		return deviceName, fmt.Errorf("Network interface \"%v\" not found", interfaceName)
	}

	return deviceName, nil
}