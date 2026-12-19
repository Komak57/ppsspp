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

#include <map>
#include <mutex>
#include <tuple>

#include "Common/Log.h"
#include "Common/TimeUtil.h"
#include "Core/Net/InetDropLog.h"

namespace {

struct DropState {
	double lastReport = 0.0;
	u32 unreported = 0;
};

// (rule, peer address, peer port)
typedef std::tuple<int, u32, u16> DropKey;

const size_t MAX_TRACKED_PEERS = 256;
const double REPEAT_REPORT_INTERVAL = 1.0;

std::mutex g_dropLock;
std::map<DropKey, DropState> g_dropStates;
u64 g_dropCounts[(int)InetDropRule::COUNT];

}  // namespace

const char *InetDropRuleName(InetDropRule rule) {
	switch (rule) {
	case InetDropRule::NO_TYPE6_SOCKET_ON_PORT: return "no-type6-socket-on-port";
	case InetDropRule::NOT_0XFF: return "not-0xff";
	case InetDropRule::LENGTH: return "length";
	case InetDropRule::MODE: return "mode";
	case InetDropRule::MODE_NEEDS_ENTRY: return "mode-needs-entry";
	case InetDropRule::VPORTS_SHORT: return "vports-short";
	case InetDropRule::NO_VPORT_MATCH: return "no-vport-match";
	case InetDropRule::CRYPTO_SHORT: return "crypto-short";
	case InetDropRule::CRYPTO_NO_OWN_KEY: return "crypto-no-own-key";
	case InetDropRule::CRYPTO_BAD_MAC: return "crypto-bad-mac";
	case InetDropRule::CRYPTO_EMPTY: return "crypto-empty";
	case InetDropRule::CRYPTO_POLICY: return "crypto-policy";
	case InetDropRule::RCVBUF_FULL: return "rcvbuf-full";
	case InetDropRule::STREAM_NO_TCPCB: return "stream-no-tcpcb";
	case InetDropRule::STREAM_UDP_PORT: return "stream-udp-port";
	case InetDropRule::STREAM_CRYPTO_POLICY: return "stream-crypto-policy";
	case InetDropRule::UDP_NO_SOCKET: return "udp-no-socket";
	case InetDropRule::SEND_CRYPTO_NO_ENTRY: return "send-crypto-no-entry";
	case InetDropRule::SEND_VPORT_0: return "send-vport-0";
	case InetDropRule::STREAM_RST_UNFRAMED: return "stream-rst-unframed";
	case InetDropRule::SIG_MALFORMED: return "sig-malformed";
	case InetDropRule::SIG_NOT_FOR_US: return "sig-not-for-us";
	case InetDropRule::SIG_NO_CONNECTION: return "sig-no-connection";
	case InetDropRule::SIG_CONNECTION_IDS: return "sig-connection-ids";
	case InetDropRule::SIG_STATE: return "sig-state";
	case InetDropRule::SIG_PONG_OTHER_ADDRESS: return "sig-pong-other-address";
	case InetDropRule::SIG_SOCKET_GONE: return "sig-socket-gone";
	case InetDropRule::SIG_NOT_SERVER_ANSWER: return "sig-not-server-answer";
	default: return "?";
	}
}

void InetDropLog(InetDropDir dir, InetDropRule rule, u32 peerAddr, u16 peerPort, u32 detail, int length) {
	if ((int)rule < 0 || rule >= InetDropRule::COUNT) {
		return;
	}
	const double now = time_now_d();
	u32 repeats = 0;
	bool first = false;
	{
		std::lock_guard<std::mutex> guard(g_dropLock);
		g_dropCounts[(int)rule]++;
		if (g_dropStates.size() >= MAX_TRACKED_PEERS) {
			g_dropStates.clear();
		}
		const DropKey key((int)rule, peerAddr, peerPort);
		auto it = g_dropStates.find(key);
		if (it == g_dropStates.end()) {
			DropState state;
			state.lastReport = now;
			g_dropStates[key] = state;
			first = true;
		} else {
			it->second.unreported++;
			if (now - it->second.lastReport < REPEAT_REPORT_INTERVAL) {
				return;
			}
			repeats = it->second.unreported;
			it->second.unreported = 0;
			it->second.lastReport = now;
		}
	}

	// Address bytes are in wire order whatever the host's endianness.
	const u8 *ip = (const u8 *)&peerAddr;
	const u8 *portBytes = (const u8 *)&peerPort;
	const int port = (portBytes[0] << 8) | portBytes[1];
	const char *dirName = dir == InetDropDir::RX ? "rx" : "tx";
	if (first) {
		WARN_LOG(Log::sceNet, "inet drop %s %s: peer %d.%d.%d.%d:%d detail %u (0x%x), %d bytes",
			dirName, InetDropRuleName(rule), ip[0], ip[1], ip[2], ip[3], port, detail, detail, length);
	} else {
		WARN_LOG(Log::sceNet, "inet drop %s %s: peer %d.%d.%d.%d:%d, %u more (last: detail %u, %d bytes)",
			dirName, InetDropRuleName(rule), ip[0], ip[1], ip[2], ip[3], port, repeats, detail, length);
	}
}

u64 InetDropCount(InetDropRule rule) {
	if ((int)rule < 0 || rule >= InetDropRule::COUNT) {
		return 0;
	}
	std::lock_guard<std::mutex> guard(g_dropLock);
	return g_dropCounts[(int)rule];
}

void InetDropLogReset() {
	std::lock_guard<std::mutex> guard(g_dropLock);
	g_dropStates.clear();
	for (u64 &count : g_dropCounts) {
		count = 0;
	}
}
