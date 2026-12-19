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

#include "Common/CommonTypes.h"

// One place for "this packet went nowhere" in the inet socket layer. Each rule is named after
// the pspnet_inet check that fired, so a line says what a PSP would have done with the packet.
// The first hit for a (rule, peer) logs at once; repeats are counted and reported at most once
// a second.
enum class InetDropRule {
	// Type-6 demux, FUN_0001d47c, in its order.
	NO_TYPE6_SOCKET_ON_PORT,
	NOT_0XFF,
	LENGTH,            // firmware counter DAT_00035ab0
	MODE,
	MODE_NEEDS_ENTRY,
	VPORTS_SHORT,      // DAT_00035aa8
	NO_VPORT_MATCH,
	// Strip and decrypt, FUN_0001f1e4, for both types. A type-6 packet that fails here is
	// freed; a stream segment goes on to plain UDP.
	CRYPTO_SHORT,      // no room for the IV or the MAC
	CRYPTO_NO_OWN_KEY, // DAT_000324b0 clear
	CRYPTO_BAD_MAC,
	CRYPTO_EMPTY,      // encrypted, and nothing after the IV and MAC
	// Type-6 deliver, FUN_0001fc94.
	CRYPTO_POLICY,
	RCVBUF_FULL,       // DAT_00035ab8; also sbappendaddr FUN_00005750 failing on a type-2 socket
	// Stream receive, FUN_00020450.
	STREAM_NO_TCPCB,
	STREAM_UDP_PORT,
	STREAM_CRYPTO_POLICY,
	// Plain UDP, FUN_0001c900.
	UDP_NO_SOCKET,     // DAT_00035a50
	// Sends, FUN_0001dadc, FUN_0001df34 and FUN_0001f9f8.
	SEND_CRYPTO_NO_ENTRY,
	SEND_VPORT_0,
	// A segment tcp_respond (FUN_0002651c) builds with no control block. The firmware sends it
	// as TCP over IP, which a host UDP socket cannot.
	STREAM_RST_UNFRAMED,
	// NP signaling's own packets on vport 0xFFFE (np_matching2 FUN_0002c888, FUN_0002baa0,
	// FUN_0002bcd4), which the kernel delivered and signaling then let go. detail: the
	// connection's state, or the port the packet came to.
	SIG_MALFORMED,
	SIG_NOT_FOR_US,
	SIG_NO_CONNECTION,
	SIG_CONNECTION_IDS,
	SIG_STATE,
	SIG_PONG_OTHER_ADDRESS, // a pong from an address the connection did not settle on
	SIG_SOCKET_GONE,        // came in on a per-connection socket whose connection is over
	SIG_NOT_SERVER_ANSWER,  // plain UDP on a per-connection port that is not the server's answer
	COUNT,
};

enum class InetDropDir {
	RX,
	TX,
};

const char *InetDropRuleName(InetDropRule rule);

// peerAddr and peerPort in network order. detail is the vport, or the TCP ports, in host order.
void InetDropLog(InetDropDir dir, InetDropRule rule, u32 peerAddr, u16 peerPort, u32 detail, int length);

// Hits since the last reset.
u64 InetDropCount(InetDropRule rule);
void InetDropLogReset();
