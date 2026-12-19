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

#include <vector>

#include "Common/CommonTypes.h"

// The NAT side of NP signaling as OFW 6.60 has it: what kind of NAT the console is behind
// (pspnet_upnp.prx 0x6ca8 and 0x30b4) and which addresses go into an offer (np_matching2.prx
// 0x23ac4). Nothing here touches a socket; the signaling agent feeds it what it measured.
//
// Addresses are in network order, ports in host order.
namespace NpSigNat {

// A fresh socket's local port and where the server saw it.
struct Sample {
	u16 localPort = 0;
	u32 mappedAddr = 0;
	u16 mappedPort = 0;
};

const int MAX_SAMPLES = 3;

// What peers' pongs have said about a socket whose mapping the server also reported.
enum class PeerEvidence {
	NONE,
	SAME,       // a peer saw the port the server saw
	DIFFERENT,  // a peer saw another one: the NAT maps per destination
};

struct Observations {
	u32 localAddr = 0;
	// The main socket: its real port, and where the server's keep-alive answer puts it.
	u16 realPort = 0;
	u32 publicAddr = 0;
	u16 publicPort = 0;
	bool upnpMapped = false;
	// The fresh-socket probe: over (answered or given up on), and what answered.
	bool probeDone = false;
	int sampleCount = 0;
	Sample samples[MAX_SAMPLES];
	PeerEvidence peers = PeerEvidence::NONE;
};

// pspnet_upnp's mapping type (netinfo +0x10). The firmware's type 1 (port changes with the
// destination address only) takes a second server address to tell from type 2.
enum : u8 {
	MAPPING_INDEPENDENT = 0,
	MAPPING_PER_DESTINATION = 2,
};

// Why the NAT type is what it is, for the log.
enum class Basis {
	PENDING,
	NO_NAT,            // the server sees the console's own address
	UPNP,              // a UPnP mapping the server sees unchanged
	PEER_DIFFERENT,
	PEER_SAME,
	PORT_KEPT,         // the server sees the main socket on its own port
	PORT_RENUMBERED,   // it does not, and nothing says whether that port holds for a peer
};

struct Classification {
	// netinfo +4: 0 still measuring, 2 done.
	int status = 0;
	// netinfo +8: 1 no NAT, 2, 3 the port depends on the destination. 0 while status is 0.
	u8 natType = 0;
	// netinfo +0x10.
	u8 mappingType = MAPPING_INDEPENDENT;
	// netinfo +0x2c == 2.
	bool direct = false;
	// netinfo +0x14: every fresh socket kept its port.
	bool preserved = false;
	// netinfo +0x18: the step between two mappings, signed. The firmware measures it between
	// two destinations of one socket; with one server address it is between two sockets.
	int delta = 0;
	// The steps repeat and are small, on one address. False for a NAT that picks ports at
	// random, where the one predicted port will almost never be right.
	bool deltaPlausible = false;
	int steps[MAX_SAMPLES - 1]{};
	int stepCount = 0;
	// Type 3 with a probe that was answered: a socket pair per connection can be observed.
	bool usePair = false;
	Basis basis = Basis::PENDING;
};

// Classification with one observing address (devtools/np_signaling_port_prediction.md 10.2,
// options a and b). A server with a second port or address would replace this with the
// firmware's tests B and C; the result struct is the firmware's either way.
Classification Classify(const Observations &obs);

const char *BasisText(Basis basis);

// 10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16 and 127/8: an address a pong can report
// without it being a NAT's outside.
bool IsPrivateAddr(u32 addr);

// What a pong said about the socket its ping left from, against what the server saw of that
// socket. NONE when the pong says nothing (a peer on the same LAN, or nothing to compare).
PeerEvidence CompareSeen(u32 localAddr, u32 serverAddr, u16 serverPort, u32 seenAddr, u16 seenPort);

// Sticky towards DIFFERENT: one peer seeing another port settles it for the session.
PeerEvidence MergeEvidence(PeerEvidence have, PeerEvidence add);

enum : u32 {
	CAND_LOCAL = 1,
	CAND_LEARNED = 2,
	CAND_MAPPED = 3,
	CAND_UPNP = 4,
};

struct OwnCandidate {
	u32 type = 0;
	u32 addr = 0;
	u16 port = 0;
};

// The inputs of np_matching2.prx 0x23ac4, by the offsets it reads.
struct OwnCandidateInput {
	u32 localAddr = 0;        // apctl info 8
	u16 realPort = 0;         // mgr+0x7c
	bool stunDone = false;    // netinfo +4 == 2
	bool direct = false;      // netinfo +0x2c == 2
	bool upnpMapped = false;  // netinfo +0 == 2
	u32 upnpAddr = 0;         // netinfo +0x26
	u32 mappedAddr = 0;       // netinfo +0xc
	bool globalValid = false; // mgr+0x50 == 2
	u32 globalAddr = 0;       // mgr+0x48
	u16 globalPort = 0;       // mgr+0x4c
	bool hasPair = false;     // conn+0x128 >= 0
	u16 pairPort = 0;         // conn+0x12c
	// conn+0x12e, 0 when the pair was not observed (a NAT that keeps ports). The address the
	// observation came back with; 0 for mappedAddr, which is all the firmware uses.
	u16 pairMappedPort = 0;
	u32 pairMappedAddr = 0;
	int delta = 0;            // netinfo +0x18
};

// The offer's addresses in the order they go on the wire. The firmware links each new node in
// front and its serialiser (0x29214) walks from the newest, so the order is the reverse of the
// one they are made in: predicted, observed, UPnP, local. An (address, port) already in the
// list is not added again (0x28600).
std::vector<OwnCandidate> BuildOwnCandidates(const OwnCandidateInput &in);

// The port 0x23ac4 predicts: observed + delta, in 16 bits.
u16 PredictedPort(u16 observedPort, int delta);

}  // namespace NpSigNat
