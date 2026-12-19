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

#pragma once

#include <mutex>
#include <vector>

#include "Common/CommonTypes.h"
#include "Common/Net/SocketCompat.h"

// The UDP ports the emulated console has open: one host socket per port, shared by every
// emulated socket bound there. This is udp_input's view of the wire (pspnet_inet FUN_0001c5cc):
// a datagram arrives for a port, and the protocol stages then decide whose it is.
//
// Opening, closing and the pump belong to the emu thread. Lookups and sends take a lock, since
// the signaling agent sends from its own threads.

// A host socket error by its POSIX name, and the setter for what socket_errno reads back.
#if PPSSPP_PLATFORM(WINDOWS)
#define INET_HOST_ERR(name) WSA##name
#else
#define INET_HOST_ERR(name) name
#endif
void InetSetHostSocketError(int code);

// The host address behind a socket the game bound to guestAddr (network order): loopback for
// 127.x, else the chosen network configuration's address. 0 when there is none. Never
// INADDR_ANY, so every host socket of the layer binds to this before it is used.
u32 InetHostBindAddress(u32 guestAddr);

struct InetPortEntry {
	u16 port = 0;      // the port the emulated sockets are bound to, host order
	u16 realPort = 0;  // what the host socket got, host order
	u32 bindAddr = 0;  // network order
	SOCKET sock = INVALID_SOCKET;
	int refCount = 0;
};

// One datagram off a port. from is the sender as the host reports it.
typedef void (*InetPortInputFn)(u16 port, const u8 *data, int len, const sockaddr_in &from);

class InetPortTable {
public:
	// Takes a reference on the entry for port (host order), opening its host socket bound to
	// bindAddr the first time. Port 0 lets the host pick, and the entry is filed under what it
	// picked. Returns the entry's port, or 0 with *hostErrno set.
	u16 Open(u16 port, u32 bindAddr, int *hostErrno);
	// Drops one reference. The host socket closes with the last.
	void Close(u16 port);
	void CloseAll();

	bool IsOpen(u16 port);
	u16 RealPort(u16 port);
	// The entry whose host socket is on realPort (host order), 0 when none is.
	u16 PortOfReal(u16 realPort);
	SOCKET HostSocket(u16 port);
	// A host sendto from the port's socket. -1 with the host's socket error set; EINVAL when
	// the port is not open.
	int SendTo(u16 port, const char *data, int len, int hostFlags, const sockaddr_in &to);

	// True when any port has a datagram waiting. Never blocks.
	bool AnyReadable();
	// Reads every port dry and hands each datagram to input. Returns how many.
	int Pump(InetPortInputFn input);

	// For the debugger.
	std::vector<InetPortEntry> Snapshot();

private:
	int Find(u16 port) const;

	std::mutex lock_;
	std::vector<InetPortEntry> entries_;
};

extern InetPortTable g_inetPorts;
