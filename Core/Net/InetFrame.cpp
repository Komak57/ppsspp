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

#include "Core/Net/InetFrame.h"

namespace InetFrame {

// pspnet_inet FUN_0001dadc: 6 with both options, else 4 for encrypt, 5 for MAC, 3 for neither.
u8 ConnDgramMode(bool encrypt, bool mac) {
	if (encrypt && mac) {
		return DGRAM_ENCRYPT_MAC;
	}
	if (encrypt) {
		return DGRAM_ENCRYPT;
	}
	return mac ? DGRAM_MAC : DGRAM_PLAIN;
}

// pspnet_inet FUN_0001df34: the same choice, four higher.
u8 StreamMode(bool encrypt, bool mac) {
	if (encrypt && mac) {
		return STREAM_ENCRYPT_MAC;
	}
	if (encrypt) {
		return STREAM_ENCRYPT;
	}
	return mac ? STREAM_MAC : STREAM_PLAIN;
}

bool BuildConnDgramHeader(u8 out[CONN_DGRAM_HEADER_SIZE], u8 mode, u16 ownVport, u16 peerVport, size_t payloadLen) {
	// The length covers the two vports (FUN_0001dadc writes payload + 4).
	const size_t length = payloadLen + 4;
	if (length > 0xFFFF) {
		return false;
	}
	out[0] = MARKER;
	out[1] = mode;
	out[2] = (u8)(length >> 8);
	out[3] = (u8)length;
	memcpy(out + 4, &ownVport, 2);
	memcpy(out + 6, &peerVport, 2);
	return true;
}

bool BuildStreamHeader(u8 out[STREAM_HEADER_SIZE], u8 mode, size_t segmentLen) {
	if (segmentLen > 0xFFFF) {
		return false;
	}
	out[0] = MARKER;
	out[1] = mode;
	out[2] = (u8)(segmentLen >> 8);
	out[3] = (u8)segmentLen;
	return true;
}

// The part both parsers share (FUN_0001d47c and FUN_0001d938 open the same way): marker, mode,
// and where the body starts and how long it is.
static ParseResult ParseEnvelope(const u8 *data, size_t size, u8 *mode, size_t *bodyOffset, size_t *bodyLen) {
	if (size < 2) {
		return ParseResult::TOO_SHORT;
	}
	if (data[0] != MARKER) {
		return ParseResult::NOT_FRAMED;
	}
	*mode = data[1];
	if (data[1] & MODE_NO_LENGTH) {
		*bodyOffset = 2;
		*bodyLen = size - 2;
		return ParseResult::OK;
	}
	if (size < 4) {
		return ParseResult::TOO_SHORT;
	}
	const size_t length = ((size_t)data[2] << 8) | data[3];
	// Bytes after the stated length are ignored, as the firmware ignores them.
	if (size < 4 + length) {
		return ParseResult::BAD_LENGTH;
	}
	*bodyOffset = 4;
	*bodyLen = length;
	return ParseResult::OK;
}

ParseResult ParseConnDgram(const u8 *data, size_t size, ConnDgramFrame *frame) {
	u8 mode = 0;
	size_t offset = 0;
	size_t length = 0;
	const ParseResult envelope = ParseEnvelope(data, size, &mode, &offset, &length);
	if (envelope != ParseResult::OK) {
		return envelope;
	}
	const u8 kind = mode & MODE_KIND_MASK;
	if (kind < DGRAM_PLAIN || kind > DGRAM_ENCRYPT_MAC) {
		return ParseResult::BAD_MODE;
	}
	frame->mode = mode;
	if (mode & MODE_SHORT_VPORTS) {
		if (length < 2) {
			return ParseResult::VPORTS_SHORT;
		}
		// One byte is the low byte of the vport (FUN_0001d47c stores it shifted left 8 in a
		// little-endian u16, which is network order).
		const u8 src[2] = { 0, data[offset] };
		const u8 dst[2] = { 0, data[offset + 1] };
		memcpy(&frame->srcVport, src, 2);
		memcpy(&frame->dstVport, dst, 2);
		frame->payload = data + offset + 2;
		frame->payloadLen = length - 2;
		return ParseResult::OK;
	}
	if (length < 4) {
		return ParseResult::VPORTS_SHORT;
	}
	memcpy(&frame->srcVport, data + offset, 2);
	memcpy(&frame->dstVport, data + offset + 2, 2);
	frame->payload = data + offset + 4;
	frame->payloadLen = length - 4;
	return ParseResult::OK;
}

ParseResult ParseStream(const u8 *data, size_t size, StreamFrame *frame) {
	u8 mode = 0;
	size_t offset = 0;
	size_t length = 0;
	const ParseResult envelope = ParseEnvelope(data, size, &mode, &offset, &length);
	if (envelope != ParseResult::OK) {
		return envelope;
	}
	const u8 kind = mode & MODE_KIND_MASK;
	if (kind < STREAM_PLAIN || kind > STREAM_ENCRYPT_MAC) {
		return ParseResult::BAD_MODE;
	}
	frame->mode = mode;
	frame->segment = data + offset;
	frame->segmentLen = length;
	return ParseResult::OK;
}

const char *ParseResultName(ParseResult result) {
	switch (result) {
	case ParseResult::OK: return "ok";
	case ParseResult::TOO_SHORT: return "too-short";
	case ParseResult::NOT_FRAMED: return "not-0xff";
	case ParseResult::BAD_LENGTH: return "length";
	case ParseResult::BAD_MODE: return "mode";
	case ParseResult::VPORTS_SHORT: return "vports-short";
	default: return "?";
	}
}

}  // namespace InetFrame
