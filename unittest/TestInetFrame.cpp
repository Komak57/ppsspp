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
#include <cstdio>
#include <vector>

#include "Common/CommonTypes.h"
#include "Core/Net/InetCrypto.h"
#include "Core/Net/InetFrame.h"
#include "Core/HLE/InetConnDgram.h"
#include "UnitTest.h"

using namespace InetFrame;

// A vport as the firmware holds it: the two wire bytes read as a u16.
static u16 NetVport(u8 hi, u8 lo) {
	const u8 bytes[2] = { hi, lo };
	u16 v;
	memcpy(&v, bytes, 2);
	return v;
}

static bool TestConnDgramRoundTrip() {
	const u8 payload[] = { 'E', 'C', 'H', 'O', 1, 2, 3 };
	u8 packet[CONN_DGRAM_HEADER_SIZE + sizeof(payload)];
	EXPECT_TRUE(BuildConnDgramHeader(packet, ConnDgramMode(false, false), NetVport(0x00, 0x01), NetVport(0xFF, 0xFE), sizeof(payload)));
	memcpy(packet + CONN_DGRAM_HEADER_SIZE, payload, sizeof(payload));

	// [FF][03][00 0B][00 01][FF FE]
	const u8 expected[] = { 0xFF, 0x03, 0x00, 0x0B, 0x00, 0x01, 0xFF, 0xFE };
	EXPECT_TRUE(memcmp(packet, expected, sizeof(expected)) == 0);

	ConnDgramFrame frame;
	EXPECT_TRUE(ParseConnDgram(packet, sizeof(packet), &frame) == ParseResult::OK);
	EXPECT_EQ_INT(frame.mode, DGRAM_PLAIN);
	EXPECT_EQ_INT(frame.srcVport, NetVport(0x00, 0x01));
	EXPECT_EQ_INT(frame.dstVport, NetVport(0xFF, 0xFE));
	EXPECT_EQ_INT((int)frame.payloadLen, (int)sizeof(payload));
	EXPECT_TRUE(memcmp(frame.payload, payload, sizeof(payload)) == 0);

	// An empty payload is a valid datagram.
	EXPECT_TRUE(BuildConnDgramHeader(packet, DGRAM_PLAIN, 0, 0, 0));
	EXPECT_TRUE(ParseConnDgram(packet, CONN_DGRAM_HEADER_SIZE, &frame) == ParseResult::OK);
	EXPECT_EQ_INT((int)frame.payloadLen, 0);

	// Bytes after the stated length are not part of the payload.
	u8 padded[CONN_DGRAM_HEADER_SIZE + 6] = {};
	EXPECT_TRUE(BuildConnDgramHeader(padded, DGRAM_PLAIN, 0, 0, 2));
	EXPECT_TRUE(ParseConnDgram(padded, sizeof(padded), &frame) == ParseResult::OK);
	EXPECT_EQ_INT((int)frame.payloadLen, 2);
	return true;
}

static bool TestConnDgramModes() {
	EXPECT_EQ_INT(ConnDgramMode(false, false), 3);
	EXPECT_EQ_INT(ConnDgramMode(true, false), 4);
	EXPECT_EQ_INT(ConnDgramMode(false, true), 5);
	EXPECT_EQ_INT(ConnDgramMode(true, true), 6);
	EXPECT_EQ_INT(StreamMode(false, false), 7);
	EXPECT_EQ_INT(StreamMode(true, false), 8);
	EXPECT_EQ_INT(StreamMode(false, true), 9);
	EXPECT_EQ_INT(StreamMode(true, true), 10);

	// Every type-6 mode parses, the stream modes and the rest do not.
	for (int mode = 0; mode < 16; mode++) {
		u8 packet[CONN_DGRAM_HEADER_SIZE];
		EXPECT_TRUE(BuildConnDgramHeader(packet, (u8)mode, 0, 0, 0));
		ConnDgramFrame frame;
		const ParseResult result = ParseConnDgram(packet, sizeof(packet), &frame);
		if (mode >= 3 && mode <= 6) {
			EXPECT_TRUE(result == ParseResult::OK);
		} else {
			EXPECT_TRUE(result == ParseResult::BAD_MODE);
		}

		u8 segment[STREAM_HEADER_SIZE + 20] = {};
		EXPECT_TRUE(BuildStreamHeader(segment, (u8)mode, 20));
		StreamFrame stream;
		const ParseResult streamResult = ParseStream(segment, sizeof(segment), &stream);
		if (mode >= 7 && mode <= 10) {
			EXPECT_TRUE(streamResult == ParseResult::OK);
		} else {
			EXPECT_TRUE(streamResult == ParseResult::BAD_MODE);
		}
	}
	return true;
}

static bool TestConnDgramCompact() {
	ConnDgramFrame frame;

	// No length field: the body is the rest of the datagram.
	const u8 noLength[] = { 0xFF, 0x83, 0x12, 0x34, 0x56, 0x78, 'a', 'b', 'c' };
	EXPECT_TRUE(ParseConnDgram(noLength, sizeof(noLength), &frame) == ParseResult::OK);
	EXPECT_EQ_INT(frame.srcVport, NetVport(0x12, 0x34));
	EXPECT_EQ_INT(frame.dstVport, NetVport(0x56, 0x78));
	EXPECT_EQ_INT((int)frame.payloadLen, 3);
	EXPECT_TRUE(memcmp(frame.payload, "abc", 3) == 0);

	// One-byte vports, with a length field.
	const u8 shortVports[] = { 0xFF, 0x43, 0x00, 0x04, 0x01, 0x02, 'x', 'y' };
	EXPECT_TRUE(ParseConnDgram(shortVports, sizeof(shortVports), &frame) == ParseResult::OK);
	EXPECT_EQ_INT(frame.srcVport, NetVport(0x00, 0x01));
	EXPECT_EQ_INT(frame.dstVport, NetVport(0x00, 0x02));
	EXPECT_EQ_INT((int)frame.payloadLen, 2);
	EXPECT_TRUE(memcmp(frame.payload, "xy", 2) == 0);

	// Both at once.
	const u8 both[] = { 0xFF, 0xC3, 0x07, 0x09, 'z' };
	EXPECT_TRUE(ParseConnDgram(both, sizeof(both), &frame) == ParseResult::OK);
	EXPECT_EQ_INT(frame.srcVport, NetVport(0x00, 0x07));
	EXPECT_EQ_INT(frame.dstVport, NetVport(0x00, 0x09));
	EXPECT_EQ_INT((int)frame.payloadLen, 1);
	EXPECT_EQ_INT(frame.payload[0], 'z');
	return true;
}

static bool TestConnDgramErrors() {
	ConnDgramFrame frame;

	const u8 one[] = { 0xFF };
	EXPECT_TRUE(ParseConnDgram(one, 0, &frame) == ParseResult::TOO_SHORT);
	EXPECT_TRUE(ParseConnDgram(one, 1, &frame) == ParseResult::TOO_SHORT);

	// Plain traffic: the first byte decides before anything else is looked at.
	const u8 plain[] = { 'E', 'C', 'H', 'O', 0, 0, 0, 0, 0, 0 };
	EXPECT_TRUE(ParseConnDgram(plain, sizeof(plain), &frame) == ParseResult::NOT_FRAMED);
	EXPECT_TRUE(ParseConnDgram(plain, 2, &frame) == ParseResult::NOT_FRAMED);

	// Marker and mode, but the length field is cut off.
	const u8 cut[] = { 0xFF, 0x03, 0x00 };
	EXPECT_TRUE(ParseConnDgram(cut, 2, &frame) == ParseResult::TOO_SHORT);
	EXPECT_TRUE(ParseConnDgram(cut, 3, &frame) == ParseResult::TOO_SHORT);

	// Length says 8, only 6 follow.
	const u8 longLength[] = { 0xFF, 0x03, 0x00, 0x08, 0, 1, 0, 2, 'a', 'b' };
	EXPECT_TRUE(ParseConnDgram(longLength, sizeof(longLength), &frame) == ParseResult::BAD_LENGTH);

	// The length is tested before the mode.
	const u8 longLengthBadMode[] = { 0xFF, 0x0B, 0x00, 0x08, 0, 1, 0, 2 };
	EXPECT_TRUE(ParseConnDgram(longLengthBadMode, sizeof(longLengthBadMode), &frame) == ParseResult::BAD_LENGTH);

	// Length does not cover the vports.
	const u8 noVports[] = { 0xFF, 0x03, 0x00, 0x03, 0, 1, 0 };
	EXPECT_TRUE(ParseConnDgram(noVports, sizeof(noVports), &frame) == ParseResult::VPORTS_SHORT);
	const u8 noShortVports[] = { 0xFF, 0x43, 0x00, 0x01, 5 };
	EXPECT_TRUE(ParseConnDgram(noShortVports, sizeof(noShortVports), &frame) == ParseResult::VPORTS_SHORT);
	const u8 noLengthNoVports[] = { 0xFF, 0x83, 0, 1, 0 };
	EXPECT_TRUE(ParseConnDgram(noLengthNoVports, sizeof(noLengthNoVports), &frame) == ParseResult::VPORTS_SHORT);
	const u8 bare[] = { 0xFF, 0xC3, 9 };
	EXPECT_TRUE(ParseConnDgram(bare, 2, &frame) == ParseResult::VPORTS_SHORT);
	EXPECT_TRUE(ParseConnDgram(bare, 3, &frame) == ParseResult::VPORTS_SHORT);

	// A payload the 16-bit length cannot describe.
	u8 header[CONN_DGRAM_HEADER_SIZE];
	EXPECT_TRUE(BuildConnDgramHeader(header, DGRAM_PLAIN, 0, 0, 0xFFFB));
	EXPECT_FALSE(BuildConnDgramHeader(header, DGRAM_PLAIN, 0, 0, 0xFFFC));
	return true;
}

static bool TestStreamFrame() {
	std::vector<u8> packet(STREAM_HEADER_SIZE + 24, 0xAB);
	EXPECT_TRUE(BuildStreamHeader(packet.data(), StreamMode(false, false), 24));
	const u8 expected[] = { 0xFF, 0x07, 0x00, 0x18 };
	EXPECT_TRUE(memcmp(packet.data(), expected, sizeof(expected)) == 0);

	StreamFrame frame;
	EXPECT_TRUE(ParseStream(packet.data(), packet.size(), &frame) == ParseResult::OK);
	EXPECT_EQ_INT(frame.mode, STREAM_PLAIN);
	EXPECT_EQ_INT((int)frame.segmentLen, 24);
	EXPECT_TRUE(frame.segment == packet.data() + STREAM_HEADER_SIZE);

	// No length field.
	const u8 noLength[] = { 0xFF, 0x87, 1, 2, 3, 4, 5 };
	EXPECT_TRUE(ParseStream(noLength, sizeof(noLength), &frame) == ParseResult::OK);
	EXPECT_EQ_INT((int)frame.segmentLen, 5);
	EXPECT_TRUE(frame.segment == noLength + 2);

	EXPECT_TRUE(ParseStream(noLength, 1, &frame) == ParseResult::TOO_SHORT);
	const u8 plain[] = { 0x45, 0x07, 0x00, 0x00 };
	EXPECT_TRUE(ParseStream(plain, sizeof(plain), &frame) == ParseResult::NOT_FRAMED);
	const u8 cut[] = { 0xFF, 0x07, 0x00 };
	EXPECT_TRUE(ParseStream(cut, sizeof(cut), &frame) == ParseResult::TOO_SHORT);
	const u8 longLength[] = { 0xFF, 0x07, 0x00, 0x05, 1, 2, 3, 4 };
	EXPECT_TRUE(ParseStream(longLength, sizeof(longLength), &frame) == ParseResult::BAD_LENGTH);
	// A type-6 datagram is not a stream segment, and the other way round.
	const u8 dgram[] = { 0xFF, 0x03, 0x00, 0x04, 0, 1, 0, 2 };
	EXPECT_TRUE(ParseStream(dgram, sizeof(dgram), &frame) == ParseResult::BAD_MODE);
	ConnDgramFrame dgramFrame;
	EXPECT_TRUE(ParseConnDgram(packet.data(), packet.size(), &dgramFrame) == ParseResult::BAD_MODE);

	u8 header[STREAM_HEADER_SIZE];
	EXPECT_TRUE(BuildStreamHeader(header, STREAM_PLAIN, 0xFFFF));
	EXPECT_FALSE(BuildStreamHeader(header, STREAM_PLAIN, 0x10000));
	return true;
}

// ---- The type-6 rules (Core/HLE/InetConnDgram) ----

// An IPv4 address as the firmware holds it.
static u32 NetAddr(u8 a, u8 b, u8 c, u8 d) {
	const u8 bytes[4] = { a, b, c, d };
	u32 v;
	memcpy(&v, bytes, 4);
	return v;
}

static u16 NetPort(u16 port) {
	return NetVport((u8)(port >> 8), (u8)port);
}

static const u16 OPT_REUSEADDR = 0x0004;
static const u16 OPT_REUSEPORT = 0x0200;
static const u16 OPT_ENCRYPT = 0x1000;
static const u16 OPT_MAC = 0x2000;

// A few sockets and the list over them, newest first as PRU_ATTACH leaves it.
struct ConnDgramWorld {
	InetConnDgramPcb pcbs[6];
	u16 options[6]{};
	int count = 0;
	u16 nextVport = 0;

	int Add(u16 soOptions = 0) {
		options[count] = soOptions;
		return count++;
	}
	InetConnDgramList List() {
		InetConnDgramList list;
		for (int i = count - 1; i >= 0; i--) {
			InetConnDgramEntry entry;
			entry.pcb = &pcbs[i];
			entry.soOptions = options[i];
			entry.id = i;
			list.push_back(entry);
		}
		return list;
	}
	int Bind(int id, u32 addr, u16 port, u16 vport, bool own = true, int nameLen = 16, u8 family = 2) {
		return InetConnDgram::Bind(List(), &pcbs[id], options[id], true, nameLen, family, addr, NetPort(port), vport, own, &nextVport);
	}
	int Connect(int id, u32 addr, u16 port, u16 vport, u32 srcAddr, int nameLen = 16, u8 family = 2) {
		return InetConnDgram::Connect(List(), &pcbs[id], nameLen, family, addr, NetPort(port), vport, srcAddr);
	}
	// The result points into the list, which is kept here.
	InetConnDgram::DemuxResult Demux(const InetConnDgram::DemuxInput &in) {
		demuxList = List();
		return InetConnDgram::Demux(demuxList, in);
	}
	InetConnDgramList demuxList;
};

static bool TestConnDgramBind() {
	const u32 local = NetAddr(192, 168, 1, 10);
	ConnDgramWorld world;
	const int a = world.Add();

	// The name: null, wrong length, wrong family, port 0.
	EXPECT_EQ_INT(InetConnDgram::Bind(world.List(), &world.pcbs[a], 0, false, 16, 2, 0, NetPort(3658), NetVport(0, 1), true, &world.nextVport), 0x16);
	EXPECT_EQ_INT(world.Bind(a, 0, 3658, NetVport(0, 1), true, 8), 0x16);
	EXPECT_EQ_INT(world.Bind(a, 0, 3658, NetVport(0, 1), true, 16, 1), 0x6a);
	EXPECT_EQ_INT(world.Bind(a, 0, 0, NetVport(0, 1)), 0x16);
	// Multicast, and an address that is not the console's.
	EXPECT_EQ_INT(world.Bind(a, NetAddr(224, 0, 0, 1), 3658, NetVport(0, 1)), 0x7d);
	EXPECT_EQ_INT(world.Bind(a, NetAddr(10, 0, 0, 1), 3658, NetVport(0, 1), false), 0x7d);
	EXPECT_EQ_INT(world.pcbs[a].state, InetConnDgram::PCB_ATTACHED);

	EXPECT_EQ_INT(world.Bind(a, 0, 3658, NetVport(0, 1)), 0);
	EXPECT_EQ_INT(world.pcbs[a].state, InetConnDgram::PCB_BOUND);
	EXPECT_EQ_INT(world.pcbs[a].localPort, NetPort(3658));
	EXPECT_EQ_INT(world.pcbs[a].ownVport, NetVport(0, 1));
	EXPECT_FALSE(world.pcbs[a].vportPicked);
	// Bound once.
	EXPECT_EQ_INT(world.Bind(a, 0, 3658, NetVport(0, 2)), 0x16);

	// The same (port, vport) is taken, whatever the address, with no reuse option.
	const int b = world.Add();
	EXPECT_EQ_INT(world.Bind(b, 0, 3658, NetVport(0, 1)), 0x70);
	EXPECT_EQ_INT(world.Bind(b, local, 3658, NetVport(0, 1)), 0x70);
	// Another vport or another port is free.
	EXPECT_EQ_INT(world.Bind(b, 0, 3658, NetVport(0, 2)), 0);
	const int c = world.Add();
	EXPECT_EQ_INT(world.Bind(c, 0, 3659, NetVport(0, 1)), 0);

	// SO_REUSEADDR alone: only an exact address match collides.
	const int d = world.Add(OPT_REUSEADDR);
	EXPECT_EQ_INT(world.Bind(d, 0, 3658, NetVport(0, 1)), 0x70);
	EXPECT_EQ_INT(world.Bind(d, local, 3658, NetVport(0, 1)), 0);

	// SO_REUSEPORT shares only when both have it.
	ConnDgramWorld share;
	const int s1 = share.Add(OPT_REUSEPORT);
	const int s2 = share.Add(OPT_REUSEPORT);
	const int s3 = share.Add();
	EXPECT_EQ_INT(share.Bind(s1, 0, 3658, NetVport(0, 1)), 0);
	EXPECT_EQ_INT(share.Bind(s2, 0, 3658, NetVport(0, 1)), 0);
	EXPECT_EQ_INT(share.Bind(s3, 0, 3658, NetVport(0, 1)), 0x70);
	return true;
}

static bool TestConnDgramPickVport() {
	ConnDgramWorld world;
	const int a = world.Add();
	const int b = world.Add();
	const int c = world.Add();
	// Counting down from 39999, inside 0x8000..39999.
	EXPECT_EQ_INT(world.Bind(a, 0, 3658, 0), 0);
	EXPECT_EQ_INT(world.pcbs[a].ownVport, NetPort(39999));
	EXPECT_TRUE(world.pcbs[a].vportPicked);
	EXPECT_EQ_INT(world.Bind(b, 0, 3658, 0), 0);
	EXPECT_EQ_INT(world.pcbs[b].ownVport, NetPort(39998));
	// Below the range wraps to the top, and a taken vport is stepped over.
	world.nextVport = 0x8000;
	EXPECT_EQ_INT(world.Bind(c, 0, 3658, 0), 0);
	EXPECT_EQ_INT(world.pcbs[c].ownVport, NetPort(39997));

	// EAGAIN when 0x1c40 tries find nothing: one wildcard block per vport on the way down.
	std::vector<InetConnDgramPcb> taken(InetConnDgram::VPORT_PICK_TRIES);
	InetConnDgramList list;
	for (int i = 0; i < InetConnDgram::VPORT_PICK_TRIES; i++) {
		taken[i].state = InetConnDgram::PCB_BOUND;
		taken[i].localPort = NetPort(5000);
		taken[i].ownVport = NetPort((u16)(39999 - i));
		InetConnDgramEntry entry;
		entry.pcb = &taken[i];
		list.push_back(entry);
	}
	InetConnDgramPcb fresh;
	u16 next = 0;
	EXPECT_EQ_INT(InetConnDgram::Bind(list, &fresh, 0, true, 16, 2, 0, NetPort(5000), 0, true, &next), 0x0b);
	EXPECT_EQ_INT(fresh.state, InetConnDgram::PCB_ATTACHED);
	return true;
}

static bool TestConnDgramConnect() {
	const u32 local = NetAddr(192, 168, 1, 10);
	const u32 peer = NetAddr(203, 0, 113, 7);
	ConnDgramWorld world;
	const int a = world.Add();

	// Not bound yet.
	EXPECT_EQ_INT(world.Connect(a, peer, 3658, NetVport(0, 1), local), 0x7d);
	EXPECT_EQ_INT(world.Bind(a, 0, 3658, NetVport(0, 1)), 0);

	EXPECT_EQ_INT(world.Connect(a, peer, 3658, NetVport(0, 1), local, 8), 0x16);
	EXPECT_EQ_INT(world.Connect(a, peer, 3658, NetVport(0, 1), local, 16, 1), 0x6a);
	// No address, no port, no vport, multicast, no route.
	EXPECT_EQ_INT(world.Connect(a, 0, 3658, NetVport(0, 1), local), 0x7d);
	EXPECT_EQ_INT(world.Connect(a, peer, 0, NetVport(0, 1), local), 0x7d);
	EXPECT_EQ_INT(world.Connect(a, peer, 3658, 0, local), 0x7d);
	EXPECT_EQ_INT(world.Connect(a, NetAddr(239, 1, 2, 3), 3658, NetVport(0, 1), local), 0x7d);
	EXPECT_EQ_INT(world.Connect(a, peer, 3658, NetVport(0, 1), 0), 0x7d);
	EXPECT_EQ_INT(world.pcbs[a].state, InetConnDgram::PCB_BOUND);

	EXPECT_EQ_INT(world.Connect(a, peer, 40000, NetVport(0, 2), local), 0);
	EXPECT_EQ_INT(world.pcbs[a].state, InetConnDgram::PCB_CONNECTED);
	EXPECT_TRUE(world.pcbs[a].peerAddr == peer);
	EXPECT_EQ_INT(world.pcbs[a].peerPort, NetPort(40000));
	EXPECT_EQ_INT(world.pcbs[a].peerVport, NetVport(0, 2));
	// A socket bound to INADDR_ANY takes the route's source address.
	EXPECT_TRUE(world.pcbs[a].localAddr == local);

	// A second socket with the same six values.
	const int b = world.Add(OPT_REUSEPORT);
	world.options[a] = OPT_REUSEPORT;
	world.pcbs[b].state = InetConnDgram::PCB_BOUND;
	world.pcbs[b].localPort = NetPort(3658);
	world.pcbs[b].ownVport = NetVport(0, 1);
	EXPECT_EQ_INT(world.Connect(b, peer, 40000, NetVport(0, 2), local), 0x70);
	EXPECT_EQ_INT(world.Connect(b, peer, 40000, NetVport(0, 3), local), 0);

	// Disconnect leaves the socket bound, with no peer and no local address.
	InetConnDgram::Disconnect(&world.pcbs[a]);
	EXPECT_EQ_INT(world.pcbs[a].state, InetConnDgram::PCB_BOUND);
	EXPECT_TRUE(world.pcbs[a].peerAddr == 0 && world.pcbs[a].peerPort == 0 && world.pcbs[a].peerVport == 0);
	EXPECT_TRUE(world.pcbs[a].localAddr == 0);
	EXPECT_EQ_INT(world.pcbs[a].localPort, NetPort(3658));
	EXPECT_EQ_INT(world.pcbs[a].ownVport, NetVport(0, 1));
	return true;
}

// [FF][mode][len][src vport][dst vport][payload]
static std::vector<u8> Frame(u8 mode, u16 srcVport, u16 dstVport, size_t payloadLen) {
	std::vector<u8> packet(CONN_DGRAM_HEADER_SIZE + payloadLen, 0x5A);
	BuildConnDgramHeader(packet.data(), mode, srcVport, dstVport, payloadLen);
	return packet;
}

static bool TestConnDgramDemux() {
	const u32 local = NetAddr(192, 168, 1, 10);
	const u32 peer = NetAddr(203, 0, 113, 7);
	const u32 other = NetAddr(198, 51, 100, 9);
	ConnDgramWorld world;
	const int game = world.Add();       // 3658, vport 1
	const int signaling = world.Add();  // 3658, vport 0xFFFE
	const int side = world.Add();       // 5000, vport 1
	EXPECT_EQ_INT(world.Bind(game, 0, 3658, NetVport(0, 1)), 0);
	EXPECT_EQ_INT(world.Bind(signaling, 0, 3658, NetVport(0xFF, 0xFE)), 0);
	EXPECT_EQ_INT(world.Bind(side, 0, 5000, NetVport(0, 1)), 0);

	InetConnDgram::DemuxInput in;
	in.srcAddr = peer;
	in.srcPort = NetPort(40000);
	in.dstAddr = local;
	in.dstPort = NetPort(3658);
	in.globalMappedPort = NetPort(3658);

	// By own vport.
	std::vector<u8> packet = Frame(DGRAM_PLAIN, NetVport(0, 7), NetVport(0, 1), 5);
	in.data = packet.data();
	in.size = packet.size();
	InetConnDgram::DemuxResult result = world.Demux(in);
	EXPECT_TRUE(result.entry != nullptr);
	EXPECT_EQ_INT(result.entry->id, game);
	EXPECT_EQ_INT(result.frame.srcVport, NetVport(0, 7));
	EXPECT_EQ_INT((int)result.frame.payloadLen, 5);

	packet = Frame(DGRAM_PLAIN, NetVport(0xFF, 0xFE), NetVport(0xFF, 0xFE), 0x58);
	in.data = packet.data();
	in.size = packet.size();
	result = world.Demux(in);
	EXPECT_TRUE(result.entry != nullptr);
	EXPECT_EQ_INT(result.entry->id, signaling);

	// Destination vport 0 is any socket on the port: the first on the list, the newest.
	packet = Frame(DGRAM_PLAIN, NetVport(0, 7), 0, 5);
	in.data = packet.data();
	in.size = packet.size();
	result = world.Demux(in);
	EXPECT_TRUE(result.entry != nullptr);
	EXPECT_EQ_INT(result.entry->id, signaling);

	// A vport nobody has.
	packet = Frame(DGRAM_PLAIN, NetVport(0, 7), NetVport(0, 9), 5);
	in.data = packet.data();
	in.size = packet.size();
	result = world.Demux(in);
	EXPECT_TRUE(result.entry == nullptr);
	EXPECT_TRUE(result.rule == InetDropRule::NO_VPORT_MATCH);

	// A port with no type-6 socket, checked before the datagram is read.
	in.dstPort = NetPort(6000);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry == nullptr);
	EXPECT_TRUE(result.rule == InetDropRule::NO_TYPE6_SOCKET_ON_PORT);

	// The mapped port is 3658 to the sockets: the global one, or the sender's entry's.
	packet = Frame(DGRAM_PLAIN, NetVport(0, 7), NetVport(0, 1), 5);
	in.data = packet.data();
	in.size = packet.size();
	in.dstPort = NetPort(51234);
	in.globalMappedPort = NetPort(51234);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry != nullptr && result.entry->id == game);
	in.globalMappedPort = NetPort(3658);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry == nullptr);
	in.srcHasEntry = true;
	in.srcMappedPort = NetPort(51234);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry != nullptr && result.entry->id == game);
	in.srcHasEntry = false;
	in.srcMappedPort = 0;
	// A port other than 3658 is not rewritten.
	in.dstPort = NetPort(5000);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry != nullptr && result.entry->id == side);
	in.dstPort = NetPort(3658);

	// Not framed, and each malformed frame, in the firmware's order.
	const u8 plain[] = { 'E', 'C', 'H', 'O', 0, 0, 0, 0, 0, 0 };
	in.data = plain;
	in.size = sizeof(plain);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry == nullptr && result.rule == InetDropRule::NOT_0XFF);
	const u8 one[] = { 0xFF };
	in.data = one;
	in.size = 1;
	result = world.Demux(in);
	EXPECT_TRUE(result.entry == nullptr && result.rule == InetDropRule::NOT_0XFF);
	const u8 longLength[] = { 0xFF, 0x03, 0x00, 0x09, 0, 7, 0, 1, 0xAA };
	in.data = longLength;
	in.size = sizeof(longLength);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry == nullptr && result.rule == InetDropRule::LENGTH);
	const u8 streamMode[] = { 0xFF, 0x07, 0x00, 0x04, 0, 7, 0, 1 };
	in.data = streamMode;
	in.size = sizeof(streamMode);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry == nullptr && result.rule == InetDropRule::MODE);
	const u8 shortVports[] = { 0xFF, 0x03, 0x00, 0x03, 0, 7, 0 };
	in.data = shortVports;
	in.size = sizeof(shortVports);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry == nullptr && result.rule == InetDropRule::VPORTS_SHORT);

	// Modes 4 to 6 need a registry entry for the sender, asked before the vports are read.
	for (u8 mode = DGRAM_ENCRYPT; mode <= DGRAM_ENCRYPT_MAC; mode++) {
		packet = Frame(mode, NetVport(0, 7), NetVport(0, 1), 5);
		in.data = packet.data();
		in.size = packet.size();
		in.srcHasEntry = false;
		result = world.Demux(in);
		EXPECT_TRUE(result.entry == nullptr && result.rule == InetDropRule::MODE_NEEDS_ENTRY);
		in.srcHasEntry = true;
		result = world.Demux(in);
		EXPECT_TRUE(result.entry != nullptr && result.entry->id == game);
		EXPECT_EQ_INT(result.frame.mode, mode);
	}
	const u8 shortCrypto[] = { 0xFF, 0x06, 0x00, 0x03, 0, 7, 0 };
	in.data = shortCrypto;
	in.size = sizeof(shortCrypto);
	in.srcHasEntry = false;
	result = world.Demux(in);
	EXPECT_TRUE(result.entry == nullptr && result.rule == InetDropRule::MODE_NEEDS_ENTRY);

	// The compact forms: no length field, one-byte vports.
	const u8 compact[] = { 0xFF, 0xC3, 0x07, 0x01, 0xAA, 0xBB };
	in.data = compact;
	in.size = sizeof(compact);
	result = world.Demux(in);
	EXPECT_TRUE(result.entry != nullptr && result.entry->id == game);
	EXPECT_EQ_INT(result.frame.srcVport, NetVport(0, 7));
	EXPECT_EQ_INT((int)result.frame.payloadLen, 2);

	// A connected socket matching all six values comes before the vport match, though it is
	// older than another socket bound to the same vport.
	ConnDgramWorld conn;
	const int connected = conn.Add(OPT_REUSEPORT);
	const int listener = conn.Add(OPT_REUSEPORT);
	EXPECT_EQ_INT(conn.Bind(connected, 0, 3658, NetVport(0, 1)), 0);
	EXPECT_EQ_INT(conn.Bind(listener, 0, 3658, NetVport(0, 1)), 0);
	EXPECT_EQ_INT(conn.Connect(connected, peer, 40000, NetVport(0, 7), local), 0);
	packet = Frame(DGRAM_PLAIN, NetVport(0, 7), NetVport(0, 1), 5);
	in.data = packet.data();
	in.size = packet.size();
	result = conn.Demux(in);
	EXPECT_TRUE(result.entry != nullptr && result.entry->id == connected);
	// From anyone else, or from another vport of the peer, it goes to the bound one. The
	// connected socket's local address is set now, and still matches the bound rule.
	in.srcAddr = other;
	result = conn.Demux(in);
	EXPECT_TRUE(result.entry != nullptr && result.entry->id == listener);
	in.srcAddr = peer;
	packet = Frame(DGRAM_PLAIN, NetVport(0, 8), NetVport(0, 1), 5);
	in.data = packet.data();
	in.size = packet.size();
	result = conn.Demux(in);
	EXPECT_TRUE(result.entry != nullptr && result.entry->id == listener);

	// A socket bound to another address of the console is not on the port for this one.
	ConnDgramWorld bound;
	const int loop = bound.Add();
	EXPECT_EQ_INT(bound.Bind(loop, NetAddr(127, 0, 0, 1), 3658, NetVport(0, 1)), 0);
	packet = Frame(DGRAM_PLAIN, NetVport(0, 7), NetVport(0, 1), 5);
	in.data = packet.data();
	in.size = packet.size();
	result = bound.Demux(in);
	EXPECT_TRUE(result.entry == nullptr && result.rule == InetDropRule::NO_TYPE6_SOCKET_ON_PORT);
	return true;
}

static bool TestConnDgramPolicy() {
	// FUN_0001fc94: encrypt wants 4 or 6, MAC wants 5 or 6, neither takes all four.
	for (u8 mode = DGRAM_PLAIN; mode <= DGRAM_ENCRYPT_MAC; mode++) {
		EXPECT_TRUE(InetConnDgram::SocketAcceptsMode(0, mode));
	}
	EXPECT_FALSE(InetConnDgram::SocketAcceptsMode(OPT_ENCRYPT, DGRAM_PLAIN));
	EXPECT_TRUE(InetConnDgram::SocketAcceptsMode(OPT_ENCRYPT, DGRAM_ENCRYPT));
	EXPECT_FALSE(InetConnDgram::SocketAcceptsMode(OPT_ENCRYPT, DGRAM_MAC));
	EXPECT_TRUE(InetConnDgram::SocketAcceptsMode(OPT_ENCRYPT, DGRAM_ENCRYPT_MAC));
	EXPECT_FALSE(InetConnDgram::SocketAcceptsMode(OPT_MAC, DGRAM_PLAIN));
	EXPECT_FALSE(InetConnDgram::SocketAcceptsMode(OPT_MAC, DGRAM_ENCRYPT));
	EXPECT_TRUE(InetConnDgram::SocketAcceptsMode(OPT_MAC, DGRAM_MAC));
	EXPECT_TRUE(InetConnDgram::SocketAcceptsMode(OPT_MAC, DGRAM_ENCRYPT_MAC));
	EXPECT_FALSE(InetConnDgram::SocketAcceptsMode(OPT_ENCRYPT | OPT_MAC, DGRAM_ENCRYPT));
	EXPECT_FALSE(InetConnDgram::SocketAcceptsMode(OPT_ENCRYPT | OPT_MAC, DGRAM_MAC));
	EXPECT_TRUE(InetConnDgram::SocketAcceptsMode(OPT_ENCRYPT | OPT_MAC, DGRAM_ENCRYPT_MAC));
	// The compact bits do not change the kind.
	EXPECT_TRUE(InetConnDgram::SocketAcceptsMode(OPT_ENCRYPT | OPT_MAC, DGRAM_ENCRYPT_MAC | MODE_NO_LENGTH | MODE_SHORT_VPORTS));

	// The largest datagram FUN_0001dadc sends: 0xFFFF with the IP, UDP and type-6 headers.
	EXPECT_EQ_INT((int)InetConnDgram::MAX_PAYLOAD, 0xFFFF - 20 - 8 - 8);
	return true;
}

// A datagram from conn_dgram_output (FUN_0001dadc) to the deliver step (FUN_0001fc94), for
// every pair of sender and receiver options.
static bool TestConnDgramCrypto() {
	// The receiver's own key, which the sender's registry entry for it holds.
	u8 key[InetCrypto::KEY_SIZE];
	u8 otherKey[InetCrypto::KEY_SIZE];
	for (size_t i = 0; i < sizeof(key); i++) {
		key[i] = (u8)(0xA0 + i);
		otherKey[i] = (u8)(0x50 + i);
	}
	const u8 iv[InetCrypto::FIELD_SIZE] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
	InetConnDgramPcb pcb;
	pcb.ownVport = NetVport(0x00, 0x01);
	pcb.peerVport = NetVport(0x00, 0x02);
	u8 payload[100];
	for (size_t i = 0; i < sizeof(payload); i++) {
		payload[i] = (u8)(i + 1);
	}
	const u16 optionSets[4] = { 0, OPT_ENCRYPT, OPT_MAC, OPT_ENCRYPT | OPT_MAC };

	for (u16 sendOptions : optionSets) {
		const bool encrypt = (sendOptions & OPT_ENCRYPT) != 0;
		const bool mac = (sendOptions & OPT_MAC) != 0;
		const size_t overhead = InetCrypto::Overhead(encrypt, mac);
		std::vector<u8> packet;
		EXPECT_EQ_INT(InetConnDgram::BuildPacket(pcb, sendOptions, key, iv, payload, sizeof(payload), &packet), 0);
		// [0xFF][mode][length BE][own vport][peer vport][IV][MAC][payload]
		EXPECT_EQ_INT((int)packet.size(), (int)(8 + overhead + sizeof(payload)));
		EXPECT_EQ_INT(packet[0], 0xFF);
		EXPECT_EQ_INT(packet[1], ConnDgramMode(encrypt, mac));
		EXPECT_EQ_INT((packet[2] << 8) | packet[3], (int)(4 + overhead + sizeof(payload)));
		// The vports stay readable: the crypto starts after them.
		EXPECT_EQ_INT(packet[5], 0x01);
		EXPECT_EQ_INT(packet[7], 0x02);
		if (encrypt) {
			EXPECT_TRUE(memcmp(packet.data() + 8, iv, 8) == 0);
			EXPECT_TRUE(memcmp(packet.data() + 8 + overhead, payload, sizeof(payload)) != 0);
		} else {
			EXPECT_TRUE(memcmp(packet.data() + 8 + overhead, payload, sizeof(payload)) == 0);
		}

		ConnDgramFrame frame;
		EXPECT_TRUE(ParseConnDgram(packet.data(), packet.size(), &frame) == ParseResult::OK);
		EXPECT_EQ_INT(frame.srcVport, pcb.ownVport);
		EXPECT_EQ_INT(frame.dstVport, pcb.peerVport);
		EXPECT_EQ_INT((int)frame.payloadLen, (int)(overhead + sizeof(payload)));

		for (u16 recvOptions : optionSets) {
			std::vector<u8> opened;
			InetDropRule rule = InetDropRule::NOT_0XFF;
			const bool taken = InetConnDgram::Open(recvOptions, key, frame, &opened, &rule);
			// FUN_0001fc94: the receiver's options must all be met by the mode. A socket
			// with none takes everything it can open.
			const bool expect = (recvOptions & sendOptions) == recvOptions;
			EXPECT_TRUE(taken == expect);
			if (taken) {
				EXPECT_EQ_INT((int)opened.size(), (int)sizeof(payload));
				EXPECT_TRUE(memcmp(opened.data(), payload, sizeof(payload)) == 0);
			} else {
				EXPECT_TRUE(rule == InetDropRule::CRYPTO_POLICY);
			}
		}

		// The wrong key, a changed byte and no key at all, on a socket that would take the mode.
		std::vector<u8> opened;
		InetDropRule rule = InetDropRule::NOT_0XFF;
		if (mac) {
			EXPECT_FALSE(InetConnDgram::Open(sendOptions, otherKey, frame, &opened, &rule));
			EXPECT_TRUE(rule == InetDropRule::CRYPTO_BAD_MAC);
			std::vector<u8> bad = packet;
			bad.back() ^= 0x01;
			ConnDgramFrame badFrame;
			EXPECT_TRUE(ParseConnDgram(bad.data(), bad.size(), &badFrame) == ParseResult::OK);
			EXPECT_FALSE(InetConnDgram::Open(sendOptions, key, badFrame, &opened, &rule));
			EXPECT_TRUE(rule == InetDropRule::CRYPTO_BAD_MAC);
		}
		if (encrypt || mac) {
			EXPECT_FALSE(InetConnDgram::Open(sendOptions, nullptr, frame, &opened, &rule));
			EXPECT_TRUE(rule == InetDropRule::CRYPTO_NO_OWN_KEY);
			// Cut short inside the IV or the MAC.
			ConnDgramFrame shortFrame = frame;
			shortFrame.payloadLen = overhead - 1;
			EXPECT_FALSE(InetConnDgram::Open(sendOptions, key, shortFrame, &opened, &rule));
			EXPECT_TRUE(rule == InetDropRule::CRYPTO_SHORT);
		} else {
			EXPECT_TRUE(InetConnDgram::Open(sendOptions, nullptr, frame, &opened, &rule));
		}

		// An empty datagram. Encrypted, FUN_0001f1e4 gives the receiver no packet for it.
		EXPECT_EQ_INT(InetConnDgram::BuildPacket(pcb, sendOptions, key, iv, nullptr, 0, &packet), 0);
		EXPECT_EQ_INT((int)packet.size(), (int)(8 + overhead));
		EXPECT_TRUE(ParseConnDgram(packet.data(), packet.size(), &frame) == ParseResult::OK);
		const bool emptyTaken = InetConnDgram::Open(sendOptions, key, frame, &opened, &rule);
		EXPECT_TRUE(emptyTaken == !encrypt);
		if (encrypt) {
			EXPECT_TRUE(rule == InetDropRule::CRYPTO_EMPTY);
		}

		// The 0xFFFF limit on the IP packet counts the IV and the MAC.
		std::vector<u8> big(InetConnDgram::MAX_PAYLOAD - overhead + 1, 0x77);
		EXPECT_EQ_INT(InetConnDgram::BuildPacket(pcb, sendOptions, key, iv, big.data(), big.size(), &packet), InetConnDgram::ERR_EMSGSIZE);
		EXPECT_EQ_INT(InetConnDgram::BuildPacket(pcb, sendOptions, key, iv, big.data(), big.size() - 1, &packet), 0);
		EXPECT_EQ_INT((int)packet.size(), 0xFFFF - 0x1c);
		EXPECT_TRUE(ParseConnDgram(packet.data(), packet.size(), &frame) == ParseResult::OK);
		EXPECT_TRUE(InetConnDgram::Open(sendOptions, key, frame, &opened, &rule));
		EXPECT_EQ_INT((int)opened.size(), (int)big.size() - 1);
		EXPECT_TRUE(memcmp(opened.data(), big.data(), opened.size()) == 0);
	}
	return true;
}

bool TestInetFrame() {
	RET(TestConnDgramRoundTrip());
	RET(TestConnDgramModes());
	RET(TestConnDgramCompact());
	RET(TestConnDgramErrors());
	RET(TestStreamFrame());
	RET(TestConnDgramBind());
	RET(TestConnDgramPickVport());
	RET(TestConnDgramConnect());
	RET(TestConnDgramDemux());
	RET(TestConnDgramPolicy());
	RET(TestConnDgramCrypto());
	return true;
}
