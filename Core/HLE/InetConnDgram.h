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

#include <cstddef>
#include <vector>

#include "Common/CommonTypes.h"
#include "Core/Net/InetDropLog.h"
#include "Core/Net/InetFrame.h"

// SOCK_CONN_DGRAM (type 6) as OFW 6.60 pspnet_inet.prx has it: the rules conn_dgram_usrreq
// (FUN_0001e294) applies to its control blocks. Nothing here touches a host socket or HLE
// state; ConnDgramSocket (SocketManager) owns the blocks and does the I/O.
//
// Addresses, ports and vports are in network order, as the firmware keeps them. Results are
// PSP errno values, 0 for success.

// The control block (0x78 bytes in the firmware, list head DAT_00035a90).
struct InetConnDgramPcb {
	int state = 0;             // +0x14
	u16 peerPort = 0;          // +0x18
	u16 localPort = 0;         // +0x1a
	u32 localAddr = 0;         // +0x44
	u32 peerAddr = 0;          // +0x48
	u16 peerVport = 0;         // +0x64
	u16 ownVport = 0;          // +0x66
	bool vportPicked = false;  // +0x34 bit 0x40: the kernel chose the vport
};

// One block on the list, with its socket's so_options (so+2). id is the caller's name for the
// socket.
struct InetConnDgramEntry {
	InetConnDgramPcb *pcb = nullptr;
	u16 soOptions = 0;
	int id = -1;
};

// Head first. PRU_ATTACH links a new block at the head, so the newest socket comes first.
typedef std::vector<InetConnDgramEntry> InetConnDgramList;

namespace InetConnDgram {

enum : int {
	PCB_ATTACHED = 0,
	PCB_BOUND = 1,
	PCB_CONNECTED = 2,
};

// PSP errno values these rules return.
enum : int {
	ERR_EAGAIN = 0x0b,
	ERR_EINVAL = 0x16,
	ERR_EAFNOSUPPORT = 0x6a,
	ERR_EADDRINUSE = 0x70,
	ERR_EMSGSIZE = 0x7a,
	ERR_EADDRNOTAVAIL = 0x7d,
};

// A bind with vport 0 takes the next free one counting down inside this range (FUN_0001f768).
const u16 VPORT_PICK_MIN = 0x8000;
const u16 VPORT_PICK_MAX = 39999;
const int VPORT_PICK_TRIES = 0x1c40;

// FUN_0001dadc refuses a datagram whose IP packet would pass 0xFFFF: payload, the 8-byte
// header, UDP and IP headers. The test comes after FUN_0001ed68, so the IV and the MAC count
// as payload.
const size_t MAX_PAYLOAD = 0xFFFF - 0x1c - InetFrame::CONN_DGRAM_HEADER_SIZE;

// What soreserve gives a type-6 socket at attach (pspnet_inet 0x3220c / 0x32210).
const u32 SNDBUF = 9216;
const u32 RCVBUF = 124800;

// FUN_0001fdac: the block bound to (port, vport) that addr collides with. An exact match (same
// address state on both sides, and the block not connected) wins; a wildcard match (one side
// INADDR_ANY, or the block connected) counts only with wildOk.
const InetConnDgramEntry *Lookup(const InetConnDgramList &list, u32 addr, u16 port, u16 vport, bool wildOk);

// PRU_BIND, FUN_0001f768. hasName false is a null sockaddr. addrIsOwn says whether a nonzero
// addr is one of the console's. *nextVport is DAT_000324b4 (host order): where the last picked
// vport was. Fills the block on success.
int Bind(const InetConnDgramList &list, InetConnDgramPcb *pcb, u16 soOptions, bool hasName, int nameLen, u8 family,
	u32 addr, u16 port, u16 vport, bool addrIsOwn, u16 *nextVport);

// PRU_CONNECT, FUN_0001f9f8 (also the temporary connect of a send with an address). srcAddr is
// the local address the route to addr would use, 0 when there is none; it becomes the block's
// local address when that is INADDR_ANY. Fills the block on success.
int Connect(const InetConnDgramList &list, InetConnDgramPcb *pcb, int nameLen, u8 family, u32 addr, u16 port, u16 vport, u32 srcAddr);

// PRU_DISCONNECT: back to bound, with no peer and the local address INADDR_ANY.
void Disconnect(InetConnDgramPcb *pcb);

// One datagram for the type-6 demux, FUN_0001d47c. dstPort is the UDP port it arrived on.
// The three registry values come from the lookup of (srcAddr, srcPort) and DAT_00035a98.
struct DemuxInput {
	u32 srcAddr = 0;
	u16 srcPort = 0;
	u32 dstAddr = 0;
	u16 dstPort = 0;
	const u8 *data = nullptr;
	size_t size = 0;
	bool srcHasEntry = false;
	u16 srcMappedPort = 0;
	u16 globalMappedPort = 0;
};

struct DemuxResult {
	// Null when the datagram is not this stage's; rule then names the check that said so.
	const InetConnDgramEntry *entry = nullptr;
	InetDropRule rule = InetDropRule::NO_TYPE6_SOCKET_ON_PORT;
	InetFrame::ConnDgramFrame frame;
};

// Picks the socket in the firmware's order: a connected block matching all six values, else
// the first bound one on the port and address whose own vport is the packet's destination
// vport, or any such block when that vport is 0.
DemuxResult Demux(const InetConnDgramList &list, const DemuxInput &in);

// The socket's say over a demuxed packet, FUN_0001fc94: with option 0x1000 (encrypt) only
// modes 4 and 6, with 0x2000 (MAC) only 5 and 6, with neither all four.
bool SocketAcceptsMode(u16 soOptions, u8 mode);

// FUN_0001fc94 up to sbappendaddr: FUN_0001f1e4 checks the MAC and decrypts with the console's
// own key (null when it has none), then the socket has its say. False when the packet is
// freed, with *rule naming why.
bool Open(u16 soOptions, const u8 *ownKey, const InetFrame::ConnDgramFrame &frame, std::vector<u8> *payload, InetDropRule *rule);

// conn_dgram_output, FUN_0001dadc, after its registry lookup:
//   [0xFF][mode][length BE][own vport][peer vport][IV 8][MAC 8][payload]
// with the IV for option 0x1000 and the MAC for 0x2000 (InetCrypto::Seal), the length counting
// from the vports on. peerKey is the destination's registry key, unused with neither option.
// Returns 0, or EMSGSIZE.
int BuildPacket(const InetConnDgramPcb &pcb, u16 soOptions, const u8 *peerKey, const u8 *iv, const u8 *payload, size_t len, std::vector<u8> *packet);

// The UDP source port of a datagram or a stream segment (FUN_0001dadc, FUN_0001df34): a local
// port of 3658 leaves as the mapped port of the destination's registry entry (+0x28), or as
// the global one (DAT_00035a98) when there is no entry or its mapped port is 0. Any other
// local port leaves as it is.
u16 SourcePort(u16 localPort, bool dstHasEntry, u16 dstMappedPort, u16 globalMappedPort);

}  // namespace InetConnDgram
