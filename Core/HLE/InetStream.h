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
#include "Core/Net/tcp/TcpEngine.h"

// SOCK_CONN_STREAM (type 10) as OFW 6.60 pspnet_inet.prx has it: the TCP of Core/Net/tcp with
// each segment carried in a UDP datagram. These are the rules on either side of the engine:
// the stream stage of udp_input (FUN_0001d938, FUN_00020450) and the framing of a finished
// segment (FUN_0001df34). Nothing here touches a host socket or HLE state; StreamSocket2 and
// SocketManager do the I/O.
//
// Addresses and ports are in network order, as the firmware keeps them. The engine takes its
// ports in host order; the conversion happens here.
namespace InetStream {

// One datagram for the stream stage. dstPort is the UDP port it arrived on. The three registry
// values come from the lookup of (srcAddr, srcPort) and DAT_00035a98.
struct InputPacket {
	u32 srcAddr = 0;
	u16 srcPort = 0;
	u32 dstAddr = 0;
	u16 dstPort = 0;
	const u8 *data = nullptr;
	size_t size = 0;
	bool srcHasEntry = false;
	u16 srcMappedPort = 0;
	u16 globalMappedPort = 0;
	// The console's own key (DAT_000324b8), null when none is set.
	const u8 *ownKey = nullptr;
};

enum class Verdict {
	TAKEN,    // tcp_input ran on it
	PASS,     // not this stage's: the datagram goes on to plain UDP
};

struct InputResult {
	Verdict verdict = Verdict::PASS;
	// The check that passed on it.
	InetDropRule rule = InetDropRule::NOT_0XFF;
	u8 mode = 0;
	// Host order, for the log. Zero when the segment was too short to hold them, or was not
	// opened.
	u16 tcpSrcPort = 0;
	u16 tcpDstPort = 0;
	size_t segmentLen = 0;
};

// FUN_0001d938 then FUN_00020450, in their order: marker and length, mode 7 to 10, a registry
// entry for any mode but 7, the MAC check and decrypt (FUN_0001f1e4), the mapped port turned
// back into 3658, then the engine's lookup, its say over the mode, and tcp_input.
InputResult Input(InetTcp::Engine &engine, const InputPacket &in);

enum class OutputVerdict {
	SEND,
	// tcp_respond with no control block: TCP over IP on a PSP.
	NOT_FRAMED,
	// A control block with a crypto flag and no registry entry for the destination:
	// FUN_0001df34 frees the segment and reports success.
	CRYPTO_NO_ENTRY,
	// Longer than the header's length field holds.
	TOO_LONG,
};

// FUN_0001df34: [0xFF][mode][length BE][IV 8][MAC 8][segment], the IV when the control block
// encrypts (mode 8 or 10) and the MAC when it signs (9 or 10), the length counting both
// (InetCrypto::Seal). peerKey is the key of the destination's registry entry, null when it has
// none. The source port (3658 swapped for the mapped port) is the caller's, by the host socket
// it sends from.
OutputVerdict BuildPacket(const InetTcp::OutSegment &seg, const u8 *peerKey, const u8 *iv, std::vector<u8> *packet);

}  // namespace InetStream
