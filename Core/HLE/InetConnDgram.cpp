// Copyright (c) 2012- PPSSPP Project.

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 2.0 or later versions.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License 2.0 for more details.

// A copy of the GPL 2.0 should have been included with the program.
// If not, see http://www.gnu.org/licenses/

// Official git repository and contact information can be found at
// https://github.com/hrydgard/ppsspp and http://www.ppsspp.org/.

#include <cstring>

#include "Core/HLE/InetConnDgram.h"
#include "Core/Net/InetCrypto.h"

namespace InetConnDgram {

static const u16 SO_REUSEADDR_BIT = 0x0004;
static const u16 SO_REUSEPORT_BIT = 0x0200;
static const u16 SO_ENCRYPT_BIT = 0x1000;
static const u16 SO_MAC_BIT = 0x2000;
static const u8 AF_INET_PSP = 2;
static const int SOCKADDR_IN_SIZE = 0x10;

// First byte of a network-order address in 224.0.0.0/4.
static bool IsMulticast(u32 addr) {
	u8 first;
	memcpy(&first, &addr, 1);
	return (first & 0xF0) == 0xE0;
}

// 3658 as the firmware compares it (0x4a0e read as a little-endian u16).
static u16 SignalingPortNet() {
	const u8 bytes[2] = { 0x0E, 0x4A };
	u16 port;
	memcpy(&port, bytes, 2);
	return port;
}

static u16 HostToNet16(u16 value) {
	const u8 bytes[2] = { (u8)(value >> 8), (u8)value };
	u16 net;
	memcpy(&net, bytes, 2);
	return net;
}

const InetConnDgramEntry *Lookup(const InetConnDgramList &list, u32 addr, u16 port, u16 vport, bool wildOk) {
	const InetConnDgramEntry *match = nullptr;
	int best = 3;
	for (const InetConnDgramEntry &entry : list) {
		const InetConnDgramPcb &pcb = *entry.pcb;
		if (pcb.localPort != port || pcb.ownVport != vport) {
			continue;
		}
		int wild = pcb.peerAddr != 0 ? 1 : 0;
		if (pcb.localAddr == 0) {
			if (addr != 0) {
				wild++;
			}
		} else if (addr == 0) {
			wild++;
		} else if (pcb.localAddr != addr) {
			continue;
		}
		if (wild != 0 && !wildOk) {
			continue;
		}
		if (wild < best) {
			match = &entry;
			best = wild;
			if (wild == 0) {
				break;
			}
		}
	}
	return match;
}

int Bind(const InetConnDgramList &list, InetConnDgramPcb *pcb, u16 soOptions, bool hasName, int nameLen, u8 family,
	u32 addr, u16 port, u16 vport, bool addrIsOwn, u16 *nextVport) {
	// Bound once already: a local port, address or vport.
	if (pcb->localPort != 0 || pcb->localAddr != 0 || pcb->ownVport != 0) {
		return ERR_EINVAL;
	}
	if (!hasName || nameLen != SOCKADDR_IN_SIZE) {
		return ERR_EINVAL;
	}
	if (family != AF_INET_PSP) {
		return ERR_EAFNOSUPPORT;
	}
	// No anonymous UDP port for this type.
	if (port == 0) {
		return ERR_EINVAL;
	}
	if (IsMulticast(addr) || (addr != 0 && !addrIsOwn)) {
		return ERR_EADDRNOTAVAIL;
	}

	if (vport != 0) {
		// With neither SO_REUSEADDR nor SO_REUSEPORT any block on (port, vport) collides.
		// Sharing takes SO_REUSEPORT on both.
		const bool wildOk = (soOptions & (SO_REUSEADDR_BIT | SO_REUSEPORT_BIT)) == 0;
		const InetConnDgramEntry *taken = Lookup(list, addr, port, vport, wildOk);
		if (taken && (soOptions & taken->soOptions & SO_REUSEPORT_BIT) == 0) {
			return ERR_EADDRINUSE;
		}
	} else {
		u32 candidate = *nextVport;
		bool found = false;
		for (int tries = VPORT_PICK_TRIES; tries > 0; tries--) {
			candidate = (candidate - 1) & 0xFFFF;
			if (candidate < VPORT_PICK_MIN || candidate > VPORT_PICK_MAX) {
				candidate = VPORT_PICK_MAX;
			}
			vport = HostToNet16((u16)candidate);
			if (!Lookup(list, addr, port, vport, true)) {
				found = true;
				break;
			}
		}
		if (!found) {
			return ERR_EAGAIN;
		}
		*nextVport = (u16)candidate;
		pcb->vportPicked = true;
	}

	pcb->state = PCB_BOUND;
	pcb->localAddr = addr;
	pcb->localPort = port;
	pcb->ownVport = vport;
	return 0;
}

int Connect(const InetConnDgramList &list, InetConnDgramPcb *pcb, int nameLen, u8 family, u32 addr, u16 port, u16 vport, u32 srcAddr) {
	if (nameLen != SOCKADDR_IN_SIZE) {
		return ERR_EINVAL;
	}
	if (family != AF_INET_PSP) {
		return ERR_EAFNOSUPPORT;
	}
	// No destination address, port or vport, or a socket that was never bound.
	if (addr == 0 || IsMulticast(addr) || port == 0 || vport == 0 || pcb->localPort == 0 || pcb->ownVport == 0) {
		return ERR_EADDRNOTAVAIL;
	}
	u32 localAddr = pcb->localAddr;
	if (localAddr == 0) {
		// in_selectsrc (FUN_00014c60) found no interface to reach it from. The firmware
		// returns the route's own error when it has one.
		if (srcAddr == 0) {
			return ERR_EADDRNOTAVAIL;
		}
		localAddr = srcAddr;
	}
	for (const InetConnDgramEntry &entry : list) {
		const InetConnDgramPcb &other = *entry.pcb;
		if (other.peerAddr == addr && other.peerPort == port && other.localPort == pcb->localPort &&
			other.localAddr == localAddr && other.peerVport == vport && other.ownVport == pcb->ownVport) {
			return ERR_EADDRINUSE;
		}
	}
	pcb->localAddr = localAddr;
	pcb->peerPort = port;
	pcb->peerAddr = addr;
	pcb->peerVport = vport;
	pcb->state = PCB_CONNECTED;
	return 0;
}

void Disconnect(InetConnDgramPcb *pcb) {
	pcb->peerPort = 0;
	pcb->peerVport = 0;
	pcb->peerAddr = 0;
	pcb->localAddr = 0;
	pcb->state = PCB_BOUND;
}

static InetDropRule RuleOf(InetFrame::ParseResult result) {
	switch (result) {
	case InetFrame::ParseResult::BAD_LENGTH: return InetDropRule::LENGTH;
	case InetFrame::ParseResult::BAD_MODE: return InetDropRule::MODE;
	case InetFrame::ParseResult::VPORTS_SHORT: return InetDropRule::VPORTS_SHORT;
	// Under 2 bytes there is no marker to read; 2 or 3 with a length field promised is a
	// length that does not fit.
	case InetFrame::ParseResult::TOO_SHORT: return InetDropRule::LENGTH;
	default: return InetDropRule::NOT_0XFF;
	}
}

DemuxResult Demux(const InetConnDgramList &list, const DemuxInput &in) {
	DemuxResult result;

	// The mapped port is 3658 to the sockets.
	u16 dstPort = in.dstPort;
	if (in.globalMappedPort == dstPort || (in.srcHasEntry && in.srcMappedPort == dstPort)) {
		dstPort = SignalingPortNet();
	}

	bool onPort = false;
	for (const InetConnDgramEntry &entry : list) {
		const InetConnDgramPcb &pcb = *entry.pcb;
		if (pcb.localPort == dstPort && (pcb.localAddr == in.dstAddr || pcb.localAddr == 0)) {
			onPort = true;
			break;
		}
	}
	if (!onPort) {
		result.rule = InetDropRule::NO_TYPE6_SOCKET_ON_PORT;
		return result;
	}

	if (in.size < 2 || in.data[0] != InetFrame::MARKER) {
		result.rule = InetDropRule::NOT_0XFF;
		return result;
	}
	const InetFrame::ParseResult parsed = InetFrame::ParseConnDgram(in.data, in.size, &result.frame);
	// The firmware asks for the registry entry before it reads the vports.
	if (parsed == InetFrame::ParseResult::OK || parsed == InetFrame::ParseResult::VPORTS_SHORT) {
		const u8 kind = in.data[1] & InetFrame::MODE_KIND_MASK;
		if (kind != InetFrame::DGRAM_PLAIN && !in.srcHasEntry) {
			result.rule = InetDropRule::MODE_NEEDS_ENTRY;
			return result;
		}
	}
	if (parsed != InetFrame::ParseResult::OK) {
		result.rule = RuleOf(parsed);
		return result;
	}

	for (const InetConnDgramEntry &entry : list) {
		const InetConnDgramPcb &pcb = *entry.pcb;
		if (pcb.peerAddr == in.srcAddr && pcb.peerPort == in.srcPort && pcb.localPort == dstPort &&
			pcb.localAddr == in.dstAddr && pcb.peerVport == result.frame.srcVport && pcb.ownVport == result.frame.dstVport) {
			result.entry = &entry;
			return result;
		}
	}
	for (const InetConnDgramEntry &entry : list) {
		const InetConnDgramPcb &pcb = *entry.pcb;
		if (pcb.localPort != dstPort || (pcb.localAddr != in.dstAddr && pcb.localAddr != 0)) {
			continue;
		}
		if (pcb.ownVport == result.frame.dstVport || result.frame.dstVport == 0) {
			result.entry = &entry;
			return result;
		}
	}
	result.rule = InetDropRule::NO_VPORT_MATCH;
	return result;
}

bool SocketAcceptsMode(u16 soOptions, u8 mode) {
	const u8 kind = mode & InetFrame::MODE_KIND_MASK;
	if ((soOptions & SO_ENCRYPT_BIT) && kind != InetFrame::DGRAM_ENCRYPT && kind != InetFrame::DGRAM_ENCRYPT_MAC) {
		return false;
	}
	if ((soOptions & SO_MAC_BIT) && kind != InetFrame::DGRAM_MAC && kind != InetFrame::DGRAM_ENCRYPT_MAC) {
		return false;
	}
	return true;
}

static InetDropRule RuleOf(InetCrypto::OpenResult result) {
	switch (result) {
	case InetCrypto::OpenResult::NO_OWN_KEY: return InetDropRule::CRYPTO_NO_OWN_KEY;
	case InetCrypto::OpenResult::BAD_MAC: return InetDropRule::CRYPTO_BAD_MAC;
	case InetCrypto::OpenResult::EMPTY: return InetDropRule::CRYPTO_EMPTY;
	default: return InetDropRule::CRYPTO_SHORT;
	}
}

bool Open(u16 soOptions, const u8 *ownKey, const InetFrame::ConnDgramFrame &frame, std::vector<u8> *payload, InetDropRule *rule) {
	const InetCrypto::OpenResult opened = InetCrypto::Open(ownKey, frame.mode, frame.payload, frame.payloadLen, payload);
	if (opened != InetCrypto::OpenResult::OK) {
		*rule = RuleOf(opened);
		return false;
	}
	if (!SocketAcceptsMode(soOptions, frame.mode)) {
		*rule = InetDropRule::CRYPTO_POLICY;
		return false;
	}
	return true;
}

int BuildPacket(const InetConnDgramPcb &pcb, u16 soOptions, const u8 *peerKey, const u8 *iv, const u8 *payload, size_t len, std::vector<u8> *packet) {
	const bool encrypt = (soOptions & SO_ENCRYPT_BIT) != 0;
	const bool mac = (soOptions & SO_MAC_BIT) != 0;
	const size_t bodyLen = len + InetCrypto::Overhead(encrypt, mac);
	if (bodyLen > MAX_PAYLOAD) {
		return ERR_EMSGSIZE;
	}
	packet->resize(InetFrame::CONN_DGRAM_HEADER_SIZE);
	InetFrame::BuildConnDgramHeader(packet->data(), InetFrame::ConnDgramMode(encrypt, mac), pcb.ownVport, pcb.peerVport, bodyLen);
	InetCrypto::Seal(peerKey, encrypt, mac, iv, payload, len, packet);
	return 0;
}

u16 SourcePort(u16 localPort, bool dstHasEntry, u16 dstMappedPort, u16 globalMappedPort) {
	if (localPort != SignalingPortNet()) {
		return localPort;
	}
	return dstHasEntry && dstMappedPort != 0 ? dstMappedPort : globalMappedPort;
}

}  // namespace InetConnDgram
