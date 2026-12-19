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

#include <algorithm>
#include <cstring>

#include "Core/Net/NpSigNat.h"

namespace NpSigNat {

// A step a NAT with one port counter plausibly takes between two sockets opened back to back.
static const int MAX_PLAUSIBLE_STEP = 64;

Classification Classify(const Observations &obs) {
	Classification c;
	// pspnet_upnp 0x30b4 reports status 0 until the STUN stage is over, and np_matching2
	// 0x23ef4 offers nothing until then.
	if (obs.publicAddr == 0 || obs.publicPort == 0 || !obs.probeDone) {
		return c;
	}
	c.status = 2;

	const int count = std::max(0, std::min(obs.sampleCount, (int)MAX_SAMPLES));
	c.preserved = count > 0;
	bool oneAddr = true;
	for (int i = 0; i < count; i++) {
		if (obs.samples[i].mappedPort != obs.samples[i].localPort) {
			c.preserved = false;
		}
		if (obs.samples[i].mappedAddr != obs.samples[0].mappedAddr) {
			oneAddr = false;
		}
		if (i > 0) {
			c.steps[c.stepCount++] = (int)obs.samples[i].mappedPort - (int)obs.samples[i - 1].mappedPort;
		}
	}
	// The firmware has one sample (M2 - M1, 0x6ca8) and uses it whatever it is.
	if (c.stepCount > 0) {
		c.delta = c.steps[0];
	}
	c.deltaPlausible = c.stepCount == MAX_SAMPLES - 1 && oneAddr && c.delta != 0 && c.delta > -MAX_PLAUSIBLE_STEP && c.delta < MAX_PLAUSIBLE_STEP;
	for (int i = 1; i < c.stepCount; i++) {
		if (c.steps[i] != c.steps[0]) {
			c.deltaPlausible = false;
		}
	}

	// 0x30b4: type 1 when the mapped address is the console's own.
	if (obs.publicAddr == obs.localAddr) {
		c.natType = 1;
		c.basis = Basis::NO_NAT;
		return c;
	}
	// Type 2 when UPnP mapped the port on the only NAT (+0x2c == 2). The firmware compares the
	// gateway's external address with the STUN one; here the server seeing the mapped port
	// unchanged stands for that.
	if (obs.upnpMapped && obs.publicPort == obs.realPort) {
		c.natType = 2;
		c.direct = true;
		c.basis = Basis::UPNP;
		return c;
	}
	// Otherwise by mapping type: 2 when the port is the same for every destination, 3 when
	// it is not. A peer's pong is the only second destination there is.
	if (obs.peers == PeerEvidence::DIFFERENT) {
		c.mappingType = MAPPING_PER_DESTINATION;
		c.basis = Basis::PEER_DIFFERENT;
	} else if (obs.peers == PeerEvidence::SAME) {
		c.basis = Basis::PEER_SAME;
	} else if (obs.publicPort == obs.realPort) {
		c.basis = Basis::PORT_KEPT;
	} else {
		c.mappingType = MAPPING_PER_DESTINATION;
		c.basis = Basis::PORT_RENUMBERED;
	}
	c.natType = c.mappingType == MAPPING_INDEPENDENT ? 2 : 3;
	c.usePair = c.natType == 3 && count > 0;
	return c;
}

const char *BasisText(Basis basis) {
	switch (basis) {
	case Basis::NO_NAT: return "the server sees our own address";
	case Basis::UPNP: return "UPnP mapped the port";
	case Basis::PEER_DIFFERENT: return "a peer saw another port than the server: maps per destination";
	case Basis::PEER_SAME: return "a peer saw the port the server saw";
	case Basis::PORT_KEPT: return "the server sees the signaling port unchanged";
	case Basis::PORT_RENUMBERED: return "the NAT renumbers the port, and no peer has said yet whether it holds per destination";
	default: return "not measured yet";
	}
}

bool IsPrivateAddr(u32 addr) {
	u8 b[4];
	memcpy(b, &addr, 4);
	return b[0] == 10 || b[0] == 127 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168) ||
		(b[0] == 100 && (b[1] & 0xC0) == 64) || (b[0] == 169 && b[1] == 254);
}

PeerEvidence CompareSeen(u32 localAddr, u32 serverAddr, u16 serverPort, u32 seenAddr, u16 seenPort) {
	if (seenAddr == 0 || seenPort == 0 || serverAddr == 0 || serverPort == 0) {
		return PeerEvidence::NONE;
	}
	// No NAT between us and that peer, or an inner one of several.
	if (seenAddr == localAddr || (seenAddr != serverAddr && IsPrivateAddr(seenAddr))) {
		return PeerEvidence::NONE;
	}
	return seenAddr == serverAddr && seenPort == serverPort ? PeerEvidence::SAME : PeerEvidence::DIFFERENT;
}

PeerEvidence MergeEvidence(PeerEvidence have, PeerEvidence add) {
	if (have == PeerEvidence::DIFFERENT || add == PeerEvidence::NONE) {
		return have;
	}
	return add;
}

u16 PredictedPort(u16 observedPort, int delta) {
	return (u16)((int)observedPort + delta);
}

std::vector<OwnCandidate> BuildOwnCandidates(const OwnCandidateInput &in) {
	std::vector<OwnCandidate> list;
	auto add = [&](u32 type, u32 addr, u16 port) {
		if (addr == 0 || port == 0) {
			return;
		}
		for (const OwnCandidate &have : list) {
			if (have.addr == addr && have.port == port) {
				return;
			}
		}
		OwnCandidate cand;
		cand.type = type;
		cand.addr = addr;
		cand.port = port;
		list.push_back(cand);
	};

	add(CAND_LOCAL, in.localAddr, in.realPort);
	if (in.stunDone) {
		if (in.direct) {
			add(CAND_UPNP, in.mappedAddr, in.realPort);
		} else {
			if (in.upnpMapped) {
				add(CAND_UPNP, in.upnpAddr, in.realPort);
			}
			if (!in.hasPair) {
				if (in.globalValid) {
					add(CAND_MAPPED, in.globalAddr, in.globalPort);
				}
			} else if (in.pairMappedPort == 0) {
				add(CAND_MAPPED, in.mappedAddr, in.pairPort);
			} else {
				const u32 addr = in.pairMappedAddr != 0 ? in.pairMappedAddr : in.mappedAddr;
				add(CAND_MAPPED, addr, in.pairMappedPort);
				// The loop at 0x23ac4 runs once: one guess.
				add(CAND_MAPPED, addr, PredictedPort(in.pairMappedPort, in.delta));
			}
		}
	}
	std::reverse(list.begin(), list.end());
	return list;
}

}  // namespace NpSigNat
