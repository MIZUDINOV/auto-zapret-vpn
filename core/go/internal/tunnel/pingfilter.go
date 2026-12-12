//go:build linux

package tunnel

import (
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/nested"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// pingFilter отбрасывает входящие ICMP echo request (ping).
//
// Стек в promiscuous-режиме отвечал бы на ping к любому адресу сам, мгновенно
// и всегда успешно. Такой «ping» вводит в заблуждение при диагностике, поэтому
// пусть ping через VPN честно не отвечает (настоящая пересылка ICMP — позже).
type pingFilter struct {
	nested.Endpoint
}

func newPingFilter(child stack.LinkEndpoint) *pingFilter {
	f := &pingFilter{}
	f.Endpoint.Init(child, f)
	return f
}

func (f *pingFilter) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if isEchoRequest(proto, pkt) {
		return
	}
	f.Endpoint.DeliverNetworkPacket(proto, pkt)
}

func isEchoRequest(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) bool {
	switch proto {
	case header.IPv4ProtocolNumber:
		b, ok := pkt.Data().PullUp(header.IPv4MinimumSize)
		if !ok || b[9] != uint8(header.ICMPv4ProtocolNumber) {
			return false
		}
		ihl := int(b[0]&0x0f) * 4
		b, ok = pkt.Data().PullUp(ihl + 1)
		return ok && header.ICMPv4Type(b[ihl]) == header.ICMPv4Echo
	case header.IPv6ProtocolNumber:
		b, ok := pkt.Data().PullUp(header.IPv6MinimumSize + 1)
		return ok && b[6] == uint8(header.ICMPv6ProtocolNumber) &&
			header.ICMPv6Type(b[header.IPv6MinimumSize]) == header.ICMPv6EchoRequest
	}
	return false
}
