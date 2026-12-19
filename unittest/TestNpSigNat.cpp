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

// NP signaling's NAT handling: the NAT type from what was measured, the addresses of an offer
// in wire order, and the per-peer mapped port of the kernel registry on both the send and the
// receive side.

#include <cstring>
#include <cstdio>
#include <vector>

#include "Common/CommonTypes.h"
#include "Core/HLE/InetConnDgram.h"
#include "Core/HLE/InetPeerRegistry.h"
#include "Core/Net/InetFrame.h"
#include "Core/Net/NpSigNat.h"
#include "UnitTest.h"

using namespace NpSigNat;

static u16 Net16(u16 host) {
	const u8 bytes[2] = { (u8)(host >> 8), (u8)host };
	u16 v;
	memcpy(&v, bytes, 2);
	return v;
}

static u32 Addr(u8 a, u8 b, u8 c, u8 d) {
	const u8 bytes[4] = { a, b, c, d };
	u32 v;
	memcpy(&v, bytes, 4);
	return v;
}

static const u32 LOCAL = Addr(192, 168, 1, 5);
static const u32 PUBLIC = Addr(203, 0, 113, 7);
static const u32 PEER = Addr(198, 51, 100, 9);

static Observations Measured(u16 publicPort, const u16 local[], const u16 mapped[], int count) {
	Observations obs;
	obs.localAddr = LOCAL;
	obs.realPort = 3658;
	obs.publicAddr = PUBLIC;
	obs.publicPort = publicPort;
	obs.probeDone = true;
	obs.sampleCount = count;
	for (int i = 0; i < count; i++) {
		obs.samples[i].localPort = local[i];
		obs.samples[i].mappedAddr = PUBLIC;
		obs.samples[i].mappedPort = mapped[i];
	}
	return obs;
}

static bool TestClassify() {
	const u16 local[3] = { 50112, 50113, 50114 };

	// Nothing is decided before the server and the fresh sockets have answered.
	const u16 even[3] = { 23240, 23242, 23244 };
	Observations obs = Measured(23223, local, even, 3);
	obs.probeDone = false;
	EXPECT_EQ_INT(Classify(obs).status, 0);
	EXPECT_EQ_INT(Classify(obs).natType, 0);
	obs = Measured(0, local, even, 3);
	EXPECT_EQ_INT(Classify(obs).status, 0);

	// No NAT.
	obs = Measured(3658, local, local, 3);
	obs.publicAddr = LOCAL;
	Classification c = Classify(obs);
	EXPECT_EQ_INT(c.status, 2);
	EXPECT_EQ_INT(c.natType, 1);
	EXPECT_FALSE(c.usePair);

	// The server sees 3658 as 3658: type 2, whatever fresh sockets get.
	obs = Measured(3658, local, even, 3);
	c = Classify(obs);
	EXPECT_EQ_INT(c.natType, 2);
	EXPECT_EQ_INT(c.mappingType, MAPPING_INDEPENDENT);
	EXPECT_FALSE(c.usePair);
	EXPECT_TRUE(c.basis == Basis::PORT_KEPT);

	// Renumbered in even steps: type 3 until a peer says otherwise, delta the first step.
	obs = Measured(23223, local, even, 3);
	c = Classify(obs);
	EXPECT_EQ_INT(c.natType, 3);
	EXPECT_EQ_INT(c.mappingType, MAPPING_PER_DESTINATION);
	EXPECT_FALSE(c.preserved);
	EXPECT_EQ_INT(c.delta, 2);
	EXPECT_TRUE(c.deltaPlausible);
	EXPECT_TRUE(c.usePair);
	EXPECT_TRUE(c.basis == Basis::PORT_RENUMBERED);

	// A carrier NAT that picks ports at random. The firmware's one sample is still the delta;
	// it is only not called plausible.
	const u16 random[3] = { 38290, 13184, 51020 };
	obs = Measured(23223, local, random, 3);
	c = Classify(obs);
	EXPECT_EQ_INT(c.natType, 3);
	EXPECT_EQ_INT(c.delta, 13184 - 38290);
	EXPECT_FALSE(c.deltaPlausible);
	EXPECT_TRUE(c.usePair);
	EXPECT_EQ_INT(PredictedPort(40000, c.delta), (u16)(40000 + 13184 - 38290));

	// Uneven small steps, a step of 0, or another address per socket: not plausible either.
	const u16 uneven[3] = { 23240, 23242, 23247 };
	EXPECT_FALSE(Classify(Measured(23223, local, uneven, 3)).deltaPlausible);
	obs = Measured(23223, local, even, 3);
	obs.samples[2].mappedAddr = Addr(203, 0, 113, 8);
	EXPECT_FALSE(Classify(obs).deltaPlausible);
	// Two samples give a delta and no second step to check it against.
	c = Classify(Measured(23223, local, even, 2));
	EXPECT_EQ_INT(c.delta, 2);
	EXPECT_FALSE(c.deltaPlausible);
	EXPECT_TRUE(c.usePair);

	// Fresh sockets keep their port though 3658 did not.
	obs = Measured(23223, local, local, 3);
	c = Classify(obs);
	EXPECT_EQ_INT(c.natType, 3);
	EXPECT_TRUE(c.preserved);
	EXPECT_TRUE(c.usePair);

	// No fresh socket was answered: type 3 by the renumbered port, and no pair to observe.
	obs = Measured(23223, local, even, 0);
	c = Classify(obs);
	EXPECT_EQ_INT(c.natType, 3);
	EXPECT_FALSE(c.usePair);
	EXPECT_FALSE(c.preserved);
	EXPECT_EQ_INT(c.delta, 0);

	// A peer's pong settles it either way, and one disagreement outweighs the kept port.
	obs = Measured(23223, local, even, 3);
	obs.peers = PeerEvidence::SAME;
	c = Classify(obs);
	EXPECT_EQ_INT(c.natType, 2);
	EXPECT_FALSE(c.usePair);
	obs = Measured(3658, local, even, 3);
	obs.peers = PeerEvidence::DIFFERENT;
	c = Classify(obs);
	EXPECT_EQ_INT(c.natType, 3);
	EXPECT_TRUE(c.usePair);

	// UPnP, with the server seeing the mapped port: the firmware's direct case.
	obs = Measured(3658, local, even, 3);
	obs.upnpMapped = true;
	obs.peers = PeerEvidence::DIFFERENT;
	c = Classify(obs);
	EXPECT_EQ_INT(c.natType, 2);
	EXPECT_TRUE(c.direct);
	// UPnP behind a second NAT is classified by its mapping like any other.
	obs = Measured(23223, local, even, 3);
	obs.upnpMapped = true;
	c = Classify(obs);
	EXPECT_FALSE(c.direct);
	EXPECT_EQ_INT(c.natType, 3);
	return true;
}

static bool TestEvidence() {
	EXPECT_TRUE(CompareSeen(LOCAL, PUBLIC, 23223, PUBLIC, 23223) == PeerEvidence::SAME);
	EXPECT_TRUE(CompareSeen(LOCAL, PUBLIC, 23223, PUBLIC, 40608) == PeerEvidence::DIFFERENT);
	// Another outside address is another mapping too.
	EXPECT_TRUE(CompareSeen(LOCAL, PUBLIC, 23223, Addr(203, 0, 113, 8), 23223) == PeerEvidence::DIFFERENT);
	// A peer on the LAN sees our own address, one behind the same outer NAT an inner one.
	EXPECT_TRUE(CompareSeen(LOCAL, PUBLIC, 23223, LOCAL, 3658) == PeerEvidence::NONE);
	EXPECT_TRUE(CompareSeen(LOCAL, PUBLIC, 23223, Addr(100, 64, 3, 2), 5000) == PeerEvidence::NONE);
	EXPECT_TRUE(CompareSeen(LOCAL, PUBLIC, 23223, Addr(10, 0, 0, 2), 5000) == PeerEvidence::NONE);
	EXPECT_TRUE(CompareSeen(LOCAL, 0, 0, PUBLIC, 23223) == PeerEvidence::NONE);
	EXPECT_TRUE(IsPrivateAddr(Addr(172, 31, 0, 1)));
	EXPECT_FALSE(IsPrivateAddr(Addr(172, 32, 0, 1)));
	EXPECT_FALSE(IsPrivateAddr(Addr(100, 128, 0, 1)));

	PeerEvidence have = PeerEvidence::NONE;
	have = MergeEvidence(have, PeerEvidence::SAME);
	EXPECT_TRUE(have == PeerEvidence::SAME);
	have = MergeEvidence(have, PeerEvidence::NONE);
	EXPECT_TRUE(have == PeerEvidence::SAME);
	have = MergeEvidence(have, PeerEvidence::DIFFERENT);
	EXPECT_TRUE(have == PeerEvidence::DIFFERENT);
	have = MergeEvidence(have, PeerEvidence::SAME);
	EXPECT_TRUE(have == PeerEvidence::DIFFERENT);
	return true;
}

static bool Is(const OwnCandidate &cand, u32 type, u32 addr, u16 port) {
	return cand.type == type && cand.addr == addr && cand.port == port;
}

// np_matching2 0x23ac4, in the order 0x29214 writes the list.
static bool TestOwnCandidates() {
	OwnCandidateInput base;
	base.localAddr = LOCAL;
	base.realPort = 3658;
	base.mappedAddr = PUBLIC;
	base.globalAddr = PUBLIC;
	base.globalPort = 23223;
	base.globalValid = true;

	// No NAT status: the local address alone.
	std::vector<OwnCandidate> list = BuildOwnCandidates(base);
	EXPECT_EQ_INT((int)list.size(), 1);
	EXPECT_TRUE(Is(list[0], CAND_LOCAL, LOCAL, 3658));

	// Type 2: the main port's mapping, then local.
	OwnCandidateInput in = base;
	in.stunDone = true;
	list = BuildOwnCandidates(in);
	EXPECT_EQ_INT((int)list.size(), 2);
	EXPECT_TRUE(Is(list[0], CAND_MAPPED, PUBLIC, 23223));
	EXPECT_TRUE(Is(list[1], CAND_LOCAL, LOCAL, 3658));

	// A stale mapping is not offered.
	in.globalValid = false;
	EXPECT_EQ_INT((int)BuildOwnCandidates(in).size(), 1);

	// Type 1: the mapping is the local address, and is not said twice.
	in = base;
	in.stunDone = true;
	in.mappedAddr = LOCAL;
	in.globalAddr = LOCAL;
	in.globalPort = 3658;
	list = BuildOwnCandidates(in);
	EXPECT_EQ_INT((int)list.size(), 1);
	EXPECT_TRUE(Is(list[0], CAND_LOCAL, LOCAL, 3658));

	// UPnP on the only NAT: type 4 on the real port, and no type 3.
	in = base;
	in.stunDone = true;
	in.direct = true;
	in.upnpMapped = true;
	list = BuildOwnCandidates(in);
	EXPECT_EQ_INT((int)list.size(), 2);
	EXPECT_TRUE(Is(list[0], CAND_UPNP, PUBLIC, 3658));
	EXPECT_TRUE(Is(list[1], CAND_LOCAL, LOCAL, 3658));

	// UPnP behind another NAT: the gateway's address as type 4 before the mapping.
	const u32 gateway = Addr(100, 64, 0, 3);
	in = base;
	in.stunDone = true;
	in.upnpMapped = true;
	in.upnpAddr = gateway;
	list = BuildOwnCandidates(in);
	EXPECT_EQ_INT((int)list.size(), 3);
	EXPECT_TRUE(Is(list[0], CAND_MAPPED, PUBLIC, 23223));
	EXPECT_TRUE(Is(list[1], CAND_UPNP, gateway, 3658));
	EXPECT_TRUE(Is(list[2], CAND_LOCAL, LOCAL, 3658));

	// Type 3 with an observed pair: the guess first, then what the server saw, then local.
	// The main port's mapping is not offered.
	in = base;
	in.stunDone = true;
	in.hasPair = true;
	in.pairPort = 50377;
	in.pairMappedPort = 23274;
	in.delta = 17;
	list = BuildOwnCandidates(in);
	EXPECT_EQ_INT((int)list.size(), 3);
	EXPECT_TRUE(Is(list[0], CAND_MAPPED, PUBLIC, 23291));
	EXPECT_TRUE(Is(list[1], CAND_MAPPED, PUBLIC, 23274));
	EXPECT_TRUE(Is(list[2], CAND_LOCAL, LOCAL, 3658));

	// A negative step, a step past 65535, and the address the pair itself was seen on.
	in.delta = -25106;
	in.pairMappedAddr = Addr(203, 0, 113, 8);
	list = BuildOwnCandidates(in);
	EXPECT_EQ_INT((int)list.size(), 3);
	EXPECT_TRUE(Is(list[0], CAND_MAPPED, Addr(203, 0, 113, 8), (u16)(23274 - 25106 + 65536)));
	EXPECT_TRUE(Is(list[1], CAND_MAPPED, Addr(203, 0, 113, 8), 23274));
	in.delta = 50000;
	EXPECT_EQ_INT(BuildOwnCandidates(in)[0].port, (u16)(23274 + 50000 - 65536));

	// A step of 0 predicts the observed port, which is in the list already.
	in.delta = 0;
	list = BuildOwnCandidates(in);
	EXPECT_EQ_INT((int)list.size(), 2);
	EXPECT_EQ_INT(list[0].port, 23274);

	// A NAT that keeps ports: the pair's own port, nothing asked, nothing predicted.
	in = base;
	in.stunDone = true;
	in.hasPair = true;
	in.pairPort = 50377;
	in.delta = 17;
	list = BuildOwnCandidates(in);
	EXPECT_EQ_INT((int)list.size(), 2);
	EXPECT_TRUE(Is(list[0], CAND_MAPPED, PUBLIC, 50377));
	EXPECT_TRUE(Is(list[1], CAND_LOCAL, LOCAL, 3658));
	return true;
}

// pspnet_inet FUN_0001dadc / FUN_0001df34 on the way out and FUN_0001d47c step 1 on the way in,
// with a registry entry whose mapped port (+0x28) is a connection's own.
static bool TestMappedPortRouting() {
	const u16 sigPort = Net16(3658);
	const u16 pairPort = Net16(50377);
	const u16 peerPort = Net16(41000);
	const u16 sigVport = Net16(0xFFFE);
	u8 key[INET_PEER_KEY_SIZE];
	memset(key, 0x5A, sizeof(key));

	InetPeerRegistry registry;
	registry.SetGlobalMappedPort(sigPort);
	registry.Add(PEER, peerPort, key, pairPort);
	const u32 other = Addr(198, 51, 100, 10);
	registry.Add(other, peerPort, key, 0);

	// Send: 3658 leaves as the entry's mapped port, as the global one without an entry or
	// with a mapped port of 0, and any other local port leaves as it is.
	InetPeerEntry entry;
	EXPECT_TRUE(registry.Lookup(PEER, peerPort, &entry));
	EXPECT_EQ_INT(entry.mappedPort, pairPort);
	EXPECT_EQ_INT(InetConnDgram::SourcePort(sigPort, true, entry.mappedPort, registry.GlobalMappedPort()), pairPort);
	EXPECT_EQ_INT(InetConnDgram::SourcePort(pairPort, true, entry.mappedPort, registry.GlobalMappedPort()), pairPort);
	EXPECT_EQ_INT(InetConnDgram::SourcePort(Net16(5000), true, entry.mappedPort, registry.GlobalMappedPort()), Net16(5000));
	EXPECT_TRUE(registry.Lookup(other, peerPort, &entry));
	EXPECT_EQ_INT(InetConnDgram::SourcePort(sigPort, true, entry.mappedPort, registry.GlobalMappedPort()), sigPort);
	EXPECT_FALSE(registry.Lookup(Addr(198, 51, 100, 11), peerPort, &entry));
	EXPECT_EQ_INT(InetConnDgram::SourcePort(sigPort, false, 0, registry.GlobalMappedPort()), sigPort);
	// A real port behind 3658 that is not 3658.
	EXPECT_EQ_INT(InetConnDgram::SourcePort(sigPort, false, 0, Net16(40001)), Net16(40001));

	// Receive: the game's socket and signaling's on 3658, and the pair's type-6 socket.
	InetConnDgramPcb game, signaling, pair;
	game.state = InetConnDgram::PCB_BOUND;
	game.localPort = sigPort;
	game.ownVport = Net16(1);
	signaling.state = InetConnDgram::PCB_BOUND;
	signaling.localPort = sigPort;
	signaling.ownVport = sigVport;
	pair.state = InetConnDgram::PCB_BOUND;
	pair.localPort = pairPort;
	pair.ownVport = sigVport;
	InetConnDgramList list;
	list.push_back({ &pair, 0, 2 });
	list.push_back({ &game, 0, 1 });
	list.push_back({ &signaling, 0, 0 });

	u8 packet[InetFrame::CONN_DGRAM_HEADER_SIZE + 4];
	EXPECT_TRUE(InetFrame::BuildConnDgramHeader(packet, InetFrame::DGRAM_PLAIN, Net16(1), Net16(1), 4));
	memset(packet + InetFrame::CONN_DGRAM_HEADER_SIZE, 0x11, 4);

	// A game datagram from the registered peer, to the pair's port: the game's socket on 3658.
	EXPECT_TRUE(registry.Lookup(PEER, peerPort, &entry));
	InetConnDgram::DemuxInput in;
	in.srcAddr = PEER;
	in.srcPort = peerPort;
	in.dstAddr = LOCAL;
	in.dstPort = pairPort;
	in.data = packet;
	in.size = sizeof(packet);
	in.srcHasEntry = true;
	in.srcMappedPort = entry.mappedPort;
	in.globalMappedPort = registry.GlobalMappedPort();
	InetConnDgram::DemuxResult result = InetConnDgram::Demux(list, in);
	EXPECT_TRUE(result.entry != nullptr);
	EXPECT_EQ_INT(result.entry->id, 1);

	// Its ping (vport 0xFFFE) to that port: the main signaling socket, no longer the pair's.
	EXPECT_TRUE(InetFrame::BuildConnDgramHeader(packet, InetFrame::DGRAM_PLAIN, sigVport, sigVport, 4));
	result = InetConnDgram::Demux(list, in);
	EXPECT_TRUE(result.entry != nullptr);
	EXPECT_EQ_INT(result.entry->id, 0);

	// The same ping before the peer is registered, or from anyone else: the pair's socket.
	in.srcHasEntry = false;
	in.srcMappedPort = 0;
	result = InetConnDgram::Demux(list, in);
	EXPECT_TRUE(result.entry != nullptr);
	EXPECT_EQ_INT(result.entry->id, 2);

	// A peer whose entry has no mapped port, writing to the pair's port, stays on that port:
	// there is no game socket there, so its game datagram matches no vport.
	EXPECT_TRUE(InetFrame::BuildConnDgramHeader(packet, InetFrame::DGRAM_PLAIN, Net16(1), Net16(1), 4));
	in.srcAddr = other;
	in.srcHasEntry = true;
	in.srcMappedPort = 0;
	result = InetConnDgram::Demux(list, in);
	EXPECT_TRUE(result.entry == nullptr);
	EXPECT_TRUE(result.rule == InetDropRule::NO_VPORT_MATCH);

	// And on the global mapped port everything is 3658's, mapped port or not.
	in.dstPort = sigPort;
	result = InetConnDgram::Demux(list, in);
	EXPECT_TRUE(result.entry != nullptr);
	EXPECT_EQ_INT(result.entry->id, 1);

	// A second connection to the same peer with the same key adds a reference and keeps the
	// mapped port (FUN_0001eb98).
	registry.Add(PEER, peerPort, key, sigPort);
	EXPECT_TRUE(registry.Lookup(PEER, peerPort, &entry));
	EXPECT_EQ_INT(entry.mappedPort, pairPort);
	EXPECT_EQ_INT(entry.refCount, 2);
	return true;
}

bool TestNpSigNat() {
	RET(TestClassify());
	RET(TestEvidence());
	RET(TestOwnCandidates());
	RET(TestMappedPortRouting());
	return true;
}
