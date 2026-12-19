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

#include "Core/HLE/InetStream.h"
#include "Core/Net/InetCrypto.h"

namespace InetStream {

static const u16 SIGNALING_PORT = 3658;

// The u16 a network-order port is, whatever the host's endianness.
static u16 PortToHost(u16 netPort) {
	u8 b[2];
	memcpy(b, &netPort, 2);
	return (u16)((b[0] << 8) | b[1]);
}

static InetDropRule RuleOf(InetFrame::ParseResult result) {
	switch (result) {
	case InetFrame::ParseResult::BAD_LENGTH: return InetDropRule::LENGTH;
	case InetFrame::ParseResult::BAD_MODE: return InetDropRule::MODE;
	// Under 2 bytes there is no marker to read; 2 or 3 with a length field promised is a
	// length that does not fit.
	case InetFrame::ParseResult::TOO_SHORT: return InetDropRule::LENGTH;
	default: return InetDropRule::NOT_0XFF;
	}
}

static InetDropRule RuleOf(int framedResult) {
	switch (framedResult) {
	case InetTcp::FRAMED_SHORT: return InetDropRule::LENGTH;
	case InetTcp::FRAMED_UDP_PORT: return InetDropRule::STREAM_UDP_PORT;
	case InetTcp::FRAMED_CRYPTO_MODE: return InetDropRule::STREAM_CRYPTO_POLICY;
	default: return InetDropRule::STREAM_NO_TCPCB;
	}
}

static InetDropRule RuleOf(InetCrypto::OpenResult result) {
	switch (result) {
	case InetCrypto::OpenResult::NO_OWN_KEY: return InetDropRule::CRYPTO_NO_OWN_KEY;
	case InetCrypto::OpenResult::BAD_MAC: return InetDropRule::CRYPTO_BAD_MAC;
	case InetCrypto::OpenResult::EMPTY: return InetDropRule::CRYPTO_EMPTY;
	default: return InetDropRule::CRYPTO_SHORT;
	}
}

InputResult Input(InetTcp::Engine &engine, const InputPacket &in) {
	InputResult result;

	if (in.size < 2 || in.data[0] != InetFrame::MARKER) {
		result.rule = InetDropRule::NOT_0XFF;
		return result;
	}
	InetFrame::StreamFrame frame;
	const InetFrame::ParseResult parsed = InetFrame::ParseStream(in.data, in.size, &frame);
	if (parsed != InetFrame::ParseResult::OK) {
		result.rule = RuleOf(parsed);
		return result;
	}
	result.mode = frame.mode;
	result.segmentLen = frame.segmentLen;

	const u8 kind = frame.mode & InetFrame::MODE_KIND_MASK;
	const u8 *segment = frame.segment;
	size_t segmentLen = frame.segmentLen;
	std::vector<u8> opened;
	if (kind != InetFrame::STREAM_PLAIN) {
		if (!in.srcHasEntry) {
			result.rule = InetDropRule::MODE_NEEDS_ENTRY;
			return result;
		}
		const InetCrypto::OpenResult openResult = InetCrypto::Open(in.ownKey, frame.mode, frame.segment, frame.segmentLen, &opened);
		if (openResult != InetCrypto::OpenResult::OK) {
			result.rule = RuleOf(openResult);
			return result;
		}
		segment = opened.data();
		segmentLen = opened.size();
	}
	if (segmentLen >= 4) {
		result.tcpSrcPort = (u16)((segment[0] << 8) | segment[1]);
		result.tcpDstPort = (u16)((segment[2] << 8) | segment[3]);
	}

	// The mapped port is 3658 to the control blocks.
	u16 udpDstPort = PortToHost(in.dstPort);
	if (in.globalMappedPort == in.dstPort || (in.srcHasEntry && in.srcMappedPort == in.dstPort)) {
		udpDstPort = SIGNALING_PORT;
	}
	const u16 udpSrcPort = PortToHost(in.srcPort);

	int why = InetTcp::FRAMED_TAKEN;
	if (engine.InputFramed(in.srcAddr, udpSrcPort, in.dstAddr, udpDstPort, kind, segment, segmentLen, &why)) {
		result.verdict = Verdict::TAKEN;
		return result;
	}
	result.rule = RuleOf(why);
	return result;
}

OutputVerdict BuildPacket(const InetTcp::OutSegment &seg, const u8 *peerKey, const u8 *iv, std::vector<u8> *packet) {
	if (!seg.framed) {
		return OutputVerdict::NOT_FRAMED;
	}
	if ((seg.encrypt || seg.mac) && !peerKey) {
		return OutputVerdict::CRYPTO_NO_ENTRY;
	}
	packet->resize(InetFrame::STREAM_HEADER_SIZE);
	if (!InetFrame::BuildStreamHeader(packet->data(), InetFrame::StreamMode(seg.encrypt, seg.mac), seg.len + InetCrypto::Overhead(seg.encrypt, seg.mac))) {
		packet->clear();
		return OutputVerdict::TOO_LONG;
	}
	InetCrypto::Seal(peerKey, seg.encrypt, seg.mac, iv, seg.data, seg.len, packet);
	return OutputVerdict::SEND;
}

}  // namespace InetStream
