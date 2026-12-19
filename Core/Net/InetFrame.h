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

#include "Common/CommonTypes.h"

// The two headers OFW 6.60 pspnet_inet.prx puts inside a UDP datagram for its P2P socket types.
// Pure functions over byte buffers. Vports are kept as the firmware keeps them, in network
// order (the u16 read straight from the wire bytes).
//
// Type 6 (FUN_0001dadc builds, FUN_0001d47c parses):
//   [0xFF][mode][length BE = payload + 4][sender vport][destination vport][payload]
// Type 10 (FUN_0001df34 builds, FUN_0001d938 parses):
//   [0xFF][mode][length BE = segment][TCP segment]
//
// With socket option 0x1000 or 0x2000 the payload, or the segment, is what InetCrypto::Seal
// makes of it, and the length counts that.
//
// Both parsers also take two compact forms that the firmware never sends: mode bit 0x80 drops
// the length field (the body is the rest of the datagram), and on type 6 mode bit 0x40 makes
// each vport one byte.
namespace InetFrame {

// What the P2P sockets put on the wire, told to a peer in the signaling offer. It goes up with
// every change two builds cannot talk across. 1: type-6 datagrams and signaling in the
// firmware's framing, type-10 streams still on the 1.x transport. 2: type-10 streams as TCP
// segments behind the 4-byte header. 3: a socket with option 0x1000 or 0x2000 sends modes 4 to
// 6 and 8 to 10 and takes nothing less, where 2 sent and took plain.
const u32 WIRE_REVISION = 3;

const u8 MARKER = 0xFF;
const u8 MODE_NO_LENGTH = 0x80;
const u8 MODE_SHORT_VPORTS = 0x40;
const u8 MODE_KIND_MASK = 0x0F;

// Low nibble of the mode byte. Encrypt is socket option 0x1000, MAC is 0x2000.
enum : u8 {
	DGRAM_PLAIN = 3,
	DGRAM_ENCRYPT = 4,
	DGRAM_MAC = 5,
	DGRAM_ENCRYPT_MAC = 6,
	STREAM_PLAIN = 7,
	STREAM_ENCRYPT = 8,
	STREAM_MAC = 9,
	STREAM_ENCRYPT_MAC = 10,
};

const size_t CONN_DGRAM_HEADER_SIZE = 8;
const size_t STREAM_HEADER_SIZE = 4;

// In the order the firmware tests them. Every result but OK leaves the datagram to the next
// input stage.
enum class ParseResult {
	OK,
	TOO_SHORT,     // fewer than 2 bytes, or no room for the length field
	NOT_FRAMED,    // first byte is not 0xFF
	BAD_LENGTH,    // length field runs past the datagram (firmware counter DAT_00035ab0)
	BAD_MODE,      // low nibble outside this type's range
	VPORTS_SHORT,  // type 6 only: length does not cover the vports (DAT_00035aa8)
};

struct ConnDgramFrame {
	u8 mode = 0;
	u16 srcVport = 0;  // the sender's own vport
	u16 dstVport = 0;
	const u8 *payload = nullptr;
	size_t payloadLen = 0;
};

struct StreamFrame {
	u8 mode = 0;
	const u8 *segment = nullptr;
	size_t segmentLen = 0;
};

u8 ConnDgramMode(bool encrypt, bool mac);
u8 StreamMode(bool encrypt, bool mac);

// Write the header for a body of the given size. False if the length field cannot hold it.
bool BuildConnDgramHeader(u8 out[CONN_DGRAM_HEADER_SIZE], u8 mode, u16 ownVport, u16 peerVport, size_t payloadLen);
bool BuildStreamHeader(u8 out[STREAM_HEADER_SIZE], u8 mode, size_t segmentLen);

// data is the UDP payload. The frame points into it.
ParseResult ParseConnDgram(const u8 *data, size_t size, ConnDgramFrame *frame);
ParseResult ParseStream(const u8 *data, size_t size, StreamFrame *frame);

const char *ParseResultName(ParseResult result);

}  // namespace InetFrame
