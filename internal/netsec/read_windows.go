//go:build windows

package netsec

import (
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The IP Helper API, not ipconfig / arp / route, whose output is translated
// into the system language.

func read() State {
	var st State
	var idx uint32
	sa := &windows.SockaddrInet4{Addr: [4]byte{8, 8, 8, 8}}
	if windows.GetBestInterfaceEx(sa, &idx) != nil {
		return st
	}
	st.Iface = strconv.Itoa(int(idx))
	if a := adapter(idx); a != nil {
		st.Gateway, st.LocalIP, st.Resolvers = a.gateway, a.local, a.dns
	}
	st.Neighbors = neighbors()
	st.Zones = nrptZones()
	return st
}

type adapterInfo struct {
	gateway, local string
	dns            []string
}

func adapter(idx uint32) *adapterInfo {
	size := uint32(16 << 10)
	var buf []byte
	for range 3 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
	}
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.IfIndex != idx {
			continue
		}
		info := &adapterInfo{}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip := g.Address.IP(); ip != nil && ip.To4() != nil && info.gateway == "" {
				info.gateway = ip.String()
			}
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip := u.Address.IP(); ip != nil && ip.To4() != nil && info.local == "" {
				info.local = ip.String()
			}
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip := d.Address.IP(); ip != nil {
				info.dns = append(info.dns, ip.String())
			}
		}
		return info
	}
	return nil
}

var procGetIpNetTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpNetTable")

func neighbors() []Neighbor {
	var size uint32
	r, _, _ := procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size < 4 {
		return nil
	}
	buf := make([]byte, size)
	if r, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0); r != 0 {
		return nil
	}
	return parseIPNetTable(buf)
}

// Name Resolution Policy Table rules: set by Group Policy, or locally.
var nrptKeys = []string{`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`,
	`SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`}

func nrptZones() []Zone {
	var zs []Zone
	for _, base := range nrptKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, base, registry.READ)
		if err != nil {
			continue
		}
		rules, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, r := range rules {
			rk, err := registry.OpenKey(registry.LOCAL_MACHINE, base+`\`+r, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			names, _, _ := rk.GetStringsValue("Name")
			servers, _, _ := rk.GetStringValue("GenericDNSServers")
			rk.Close()
			var ss []string
			for _, s := range strings.FieldsFunc(servers, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
				ss = append(ss, s)
			}
			for _, n := range names {
				zs = append(zs, Zone{Domain: strings.TrimPrefix(n, "."), Servers: ss, Source: `HKLM\` + base + `\` + r})
			}
		}
	}
	return zs
}
