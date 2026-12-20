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

#include "Common/Log.h"
#include "Common/Net/SocketCompat.h"
#include "Core/HLE/InetPort.h"
#include "Core/HLE/NpTypes.h"
#include "Core/HLE/proAdhoc.h"
#include "Core/HLE/sceNet.h"

InetPortTable g_inetPorts;

// The largest UDP payload, so no datagram is ever cut short by the read.
static const int MAX_UDP_DATAGRAM = 65536;
// A flood on one port must not keep the emu thread in the pump.
static const int MAX_DATAGRAMS_PER_PORT_PER_PUMP = 256;

void InetSetHostSocketError(int code) {
#if PPSSPP_PLATFORM(WINDOWS)
	WSASetLastError(code);
#else
	errno = code;
#endif
}

int InetPortTable::Find(u16 port) const {
	for (size_t i = 0; i < entries_.size(); i++) {
		if (entries_[i].port == port) {
			return (int)i;
		}
	}
	return -1;
}

// The host address a port is bound to. Never INADDR_ANY: a host with several networks (Android
// moves traffic between Wi-Fi and mobile data without warning) would send and receive on whichever
// it likes. This is where the host socket lives: the address of the chosen network configuration.
// The emulated socket of a game that bound to ANY is on the same address (InetGuestBindAddress).
u32 InetHostBindAddress(u32 guestAddr) {
	if ((ntohl(guestAddr) >> 24) == 127) {
		return htonl(INADDR_LOOPBACK);
	}
	u32 addr = netInfo.localAddr.load();
	if (addr == 0) {
		sockaddr_in local{};
		getLocalIp(&local);
		addr = local.sin_addr.s_addr;
		// getLocalIp answers 127.x when the ad hoc server setting is this machine.
		if ((ntohl(addr) >> 24) == 127) {
			addr = 0;
		}
		if (addr != 0) {
			WARN_LOG(Log::sceNet, "inet port: the network configuration has no address yet, using the host's (%s)", ip2str(addr).c_str());
		}
	}
	return addr;
}

u16 InetPortTable::Open(u16 port, u32 bindAddr, int *hostErrno) {
	std::lock_guard<std::mutex> guard(lock_);
	if (port != 0) {
		const int index = Find(port);
		if (index >= 0) {
			entries_[index].refCount++;
			return port;
		}
	}

	SOCKET sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (sock == INVALID_SOCKET) {
		*hostErrno = socket_errno;
		ERROR_LOG(Log::sceNet, "inet port %d: the host gave no UDP socket", port);
		return 0;
	}

	// No address reuse: every emulated socket on a port shares this one host socket, and a
	// second instance fails to open the port instead of sharing its traffic.

	const u32 hostAddr = InetHostBindAddress(bindAddr);
	if (hostAddr == 0) {
		*hostErrno = INET_HOST_ERR(EADDRNOTAVAIL);
		ERROR_LOG(Log::sceNet, "inet port %d: no local address to bind to, refusing to bind to every interface", port);
		closesocket(sock);
		return 0;
	}
	sockaddr_in local{};
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = hostAddr;
	local.sin_port = htons(port);
	if (::bind(sock, (const sockaddr *)&local, sizeof(local)) < 0) {
		*hostErrno = socket_errno;
		ERROR_LOG(Log::sceNet, "inet port %d: the host refused the bind (in use?)", port);
		closesocket(sock);
		InetSetHostSocketError(*hostErrno);
		return 0;
	}

	changeBlockingMode(sock, 1);
	// Windows turns an ICMP port-unreachable into a failed recvfrom, which would stall the pump.
	setUDPConnReset(sock, false);

	sockaddr_in bound{};
	socklen_t boundLen = sizeof(bound);
	u16 realPort = port;
	if (getsockname(sock, (sockaddr *)&bound, &boundLen) == 0 && bound.sin_port != 0) {
		realPort = ntohs(bound.sin_port);
	}

	InetPortEntry entry;
	entry.port = port != 0 ? port : realPort;
	entry.realPort = realPort;
	// Where the host socket really is, which need not be what the caller asked for.
	entry.bindAddr = hostAddr;
	entry.sock = sock;
	entry.refCount = 1;
	entries_.push_back(entry);
	const u8 *ip = (const u8 *)&hostAddr;
	INFO_LOG(Log::sceNet, "inet port %d opened on %d.%d.%d.%d, real port %d", entry.port, ip[0], ip[1], ip[2], ip[3], realPort);
	return entry.port;
}

void InetPortTable::Close(u16 port) {
	std::lock_guard<std::mutex> guard(lock_);
	const int index = Find(port);
	if (index < 0) {
		return;
	}
	if (--entries_[index].refCount > 0) {
		return;
	}
	INFO_LOG(Log::sceNet, "inet port %d closed (real port %d)", port, entries_[index].realPort);
	closesocket(entries_[index].sock);
	entries_.erase(entries_.begin() + index);
}

void InetPortTable::CloseAll() {
	std::lock_guard<std::mutex> guard(lock_);
	for (const InetPortEntry &entry : entries_) {
		INFO_LOG(Log::sceNet, "inet port %d closed (real port %d)", entry.port, entry.realPort);
		closesocket(entry.sock);
	}
	entries_.clear();
}

bool InetPortTable::IsOpen(u16 port) {
	std::lock_guard<std::mutex> guard(lock_);
	return Find(port) >= 0;
}

u16 InetPortTable::RealPort(u16 port) {
	std::lock_guard<std::mutex> guard(lock_);
	const int index = Find(port);
	return index >= 0 ? entries_[index].realPort : 0;
}

u16 InetPortTable::PortOfReal(u16 realPort) {
	std::lock_guard<std::mutex> guard(lock_);
	for (const InetPortEntry &entry : entries_) {
		if (entry.realPort == realPort) {
			return entry.port;
		}
	}
	return 0;
}

SOCKET InetPortTable::HostSocket(u16 port) {
	std::lock_guard<std::mutex> guard(lock_);
	const int index = Find(port);
	return index >= 0 ? entries_[index].sock : INVALID_SOCKET;
}

int InetPortTable::SendTo(u16 port, const char *data, int len, int hostFlags, const sockaddr_in &to) {
	const SOCKET sock = HostSocket(port);
	if (sock == INVALID_SOCKET) {
		InetSetHostSocketError(INET_HOST_ERR(EINVAL));
		return -1;
	}
	return (int)::sendto(sock, data, len, hostFlags | MSG_NOSIGNAL, (const sockaddr *)&to, sizeof(to));
}

bool InetPortTable::AnyReadable() {
	fd_set readable;
	FD_ZERO(&readable);
	int maxFd = 0;
	{
		std::lock_guard<std::mutex> guard(lock_);
		if (entries_.empty()) {
			return false;
		}
		for (const InetPortEntry &entry : entries_) {
			FD_SET(entry.sock, &readable);
			if ((int)entry.sock > maxFd) {
				maxFd = (int)entry.sock;
			}
		}
	}
	timeval zero{0, 0};
	return select(maxFd + 1, &readable, nullptr, nullptr, &zero) > 0;
}

int InetPortTable::Pump(InetPortInputFn input) {
	// The input stages may open or close ports, so they run on a copy of the list.
	std::vector<InetPortEntry> entries = Snapshot();
	static char buffer[MAX_UDP_DATAGRAM];
	int total = 0;
	for (const InetPortEntry &entry : entries) {
		for (int i = 0; i < MAX_DATAGRAMS_PER_PORT_PER_PUMP; i++) {
			sockaddr_in from{};
			socklen_t fromLen = sizeof(from);
			const int len = (int)::recvfrom(entry.sock, buffer, sizeof(buffer), MSG_NOSIGNAL, (sockaddr *)&from, &fromLen);
			// Nothing waiting, or the port was closed by an earlier datagram's handler. A
			// zero-length datagram is a datagram.
			if (len < 0) {
				break;
			}
			from.sin_family = AF_INET;
			input(entry.port, (const u8 *)buffer, len, from);
			total++;
		}
	}
	return total;
}

std::vector<InetPortEntry> InetPortTable::Snapshot() {
	std::lock_guard<std::mutex> guard(lock_);
	return entries_;
}
