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

// Two TCP engines wired back to back over a link that can lose, repeat, delay and reorder,
// on a clock the test drives. The numbers asserted are the firmware's (OFW 6.60
// pspnet_inet.prx); see devtools/ofw_sockets_implementation_plan.md section 5.

#include <cstring>
#include <cstdio>
#include <deque>
#include <functional>
#include <vector>

#include "Common/CommonTypes.h"
#include "Core/HLE/InetStream.h"
#include "Core/Net/InetCrypto.h"
#include "Core/Net/tcp/TcpEngine.h"
#include "Core/Net/tcp/TcpVar.h"
#include "UnitTest.h"

using namespace InetTcp;

static u32 Addr(u8 a, u8 b, u8 c, u8 d) {
	const u8 bytes[4] = { a, b, c, d };
	u32 v;
	memcpy(&v, bytes, 4);
	return v;
}

struct Pkt {
	int from;
	int conn;
	u32 src;
	u32 dst;
	bool framed;
	bool encrypt;
	bool mac;
	u16 udpSrc;
	u16 udpDst;
	std::vector<u8> d;
	u32 tick;
	int dueStep;

	u8 Flags() const { return d[13]; }
	int HdrLen() const { return (d[12] >> 4) * 4; }
	int DataLen() const { return (int)d.size() - HdrLen(); }
	u32 Seq() const { return ((u32)d[4] << 24) | ((u32)d[5] << 16) | ((u32)d[6] << 8) | d[7]; }
	u32 Ack() const { return ((u32)d[8] << 24) | ((u32)d[9] << 16) | ((u32)d[10] << 8) | d[11]; }
	u16 Win() const { return (u16)((d[14] << 8) | d[15]); }
};

// One step is 100 ms: the fast timer runs every 2nd step, the slow timer every 5th (the
// firmware's callout periods of 20 and 50 at 100 Hz).
struct Net {
	Engine e[2];
	u32 addr[2];
	std::deque<Pkt> queue;
	std::deque<Pkt> log;
	int step = 0;
	std::function<bool(const Pkt &)> drop;
	int lossPct = 0;
	int dupPct = 0;
	int maxDelaySteps = 0;
	u32 rng = 12345;
	int refusedFramed = 0;

	Net(u32 a0 = Addr(192, 168, 1, 10), u32 a1 = Addr(192, 168, 1, 11)) {
		addr[0] = a0;
		addr[1] = a1;
		for (int i = 0; i < 2; i++) {
			Config cfg;
			cfg.ifAddr = addr[i];
			cfg.ifMask = Addr(255, 255, 255, 0);
			e[i].SetConfig(cfg);
			e[i].Seed(1000 + i);
			e[i].SetOutput([this, i](const OutSegment &o) {
				Pkt p;
				p.from = i;
				p.conn = o.conn;
				p.src = o.srcAddr;
				p.dst = o.dstAddr;
				p.framed = o.framed;
				p.encrypt = o.encrypt;
				p.mac = o.mac;
				p.udpSrc = o.udpSrcPort;
				p.udpDst = o.udpDstPort;
				p.d.assign(o.data, o.data + o.len);
				p.tick = e[i].Now();
				p.dueStep = step;
				log.push_back(p);
				if (drop && drop(p)) {
					return 0;
				}
				if (lossPct && (int)(Rand() % 100) < lossPct) {
					return 0;
				}
				if (maxDelaySteps) {
					p.dueStep = step + (int)(Rand() % (u32)(maxDelaySteps + 1));
				}
				queue.push_back(p);
				if (dupPct && (int)(Rand() % 100) < dupPct) {
					queue.push_back(p);
				}
				return 0;
			});
		}
	}

	u32 Rand() {
		rng = rng * 1664525u + 1013904223u;
		return rng >> 8;
	}

	void Deliver() {
		for (;;) {
			bool any = false;
			for (size_t i = 0; i < queue.size(); i++) {
				if (queue[i].dueStep <= step) {
					const Pkt p = queue[i];
					queue.erase(queue.begin() + i);
					Engine &to = e[1 - p.from];
					if (p.framed) {
						const int mode = 7 + (p.encrypt ? 1 : 0) + (p.mac ? 2 : 0);
						if (!to.InputFramed(p.src, p.udpSrc, p.dst, p.udpDst, mode, p.d.data(), p.d.size())) {
							refusedFramed++;
						}
					} else {
						to.Input(p.src, p.dst, p.d.data(), p.d.size());
					}
					any = true;
					break;
				}
			}
			if (!any) {
				return;
			}
		}
	}

	void Step() {
		step++;
		if (step % 2 == 0) {
			e[0].FastTick();
			e[1].FastTick();
		}
		if (step % 5 == 0) {
			e[0].SlowTick();
			e[1].SlowTick();
		}
		Deliver();
	}

	// Runs to the n-th slow tick from now.
	void Ticks(int n) {
		for (int i = 0; i < n * 5; i++) {
			Step();
		}
	}
};

static const u16 PORT = 5000;

// Listener on side 1, connection from side 0, accepted.
static bool Establish(Net &n, int *ca, int *cb, int *lb, bool framed = true, u16 optA = 0, u16 optB = 0) {
	EXPECT_EQ_INT(n.e[1].Attach(framed, lb), 0);
	n.e[1].SetSockOptions(*lb, optB, 0);
	EXPECT_EQ_INT(n.e[1].Bind(*lb, 0, PORT, 0), 0);
	EXPECT_EQ_INT(n.e[1].Listen(*lb, 5), 0);
	EXPECT_EQ_INT(n.e[0].Attach(framed, ca), 0);
	n.e[0].SetSockOptions(*ca, optA, 0);
	EXPECT_EQ_INT(n.e[0].Connect(*ca, n.addr[1], PORT, 0), ERR_INPROGRESS);
	n.Deliver();
	EXPECT_TRUE(n.e[0].IsConnected(*ca));
	EXPECT_FALSE(n.e[0].IsConnecting(*ca));
	EXPECT_EQ_INT(n.e[0].TakeError(*ca), 0);
	EXPECT_EQ_INT(n.e[1].Accept(*lb, cb), 0);
	return true;
}

static int StateOf(Engine &e, int conn) {
	ConnInfo info;
	if (!e.GetInfo(conn, &info)) {
		return -1;
	}
	return info.state;
}

static bool TestHandshake() {
	Net n;
	int ca, cb, lb;
	int accepted;
	EXPECT_EQ_INT(n.e[1].Attach(true, &lb), 0);
	EXPECT_EQ_INT(n.e[1].Bind(lb, 0, PORT, 0), 0);
	EXPECT_EQ_INT(n.e[1].Listen(lb, 5), 0);
	EXPECT_EQ_INT(n.e[1].Accept(lb, &accepted), ERR_WOULDBLOCK);
	EXPECT_EQ_INT(n.e[0].Attach(true, &ca), 0);
	EXPECT_EQ_INT(n.e[0].Connect(ca, n.addr[1], PORT, 0), ERR_INPROGRESS);
	EXPECT_EQ_INT(n.e[0].Connect(ca, n.addr[1], PORT, 0), ERR_ALREADY);
	EXPECT_TRUE(n.e[0].IsConnecting(ca));

	// The SYN: MSS 1460, window scale 0 (16 KB needs none), timestamps, no SACK. Framed, from
	// and to UDP 3658, checksum field left zero.
	EXPECT_EQ_INT((int)n.log.size(), 1);
	const Pkt &syn = n.log[0];
	EXPECT_EQ_INT(syn.Flags(), TH_SYN);
	EXPECT_EQ_INT(syn.HdrLen(), 40);
	const u8 synOpts[12] = { 2, 4, 0x05, 0xb4, 1, 3, 3, 0, 1, 1, 8, 10 };
	EXPECT_TRUE(memcmp(syn.d.data() + 20, synOpts, sizeof(synOpts)) == 0);
	EXPECT_TRUE(syn.framed);
	EXPECT_EQ_INT(syn.udpSrc, 3658);
	EXPECT_EQ_INT(syn.udpDst, 3658);
	EXPECT_EQ_INT(syn.d[16], 0);
	EXPECT_EQ_INT(syn.d[17], 0);
	EXPECT_EQ_INT(syn.Win(), 16384);

	n.Deliver();
	EXPECT_EQ_INT((int)n.log.size(), 3);
	const Pkt &synack = n.log[1];
	EXPECT_EQ_INT(synack.Flags(), TH_SYN | TH_ACK);
	EXPECT_EQ_INT(synack.HdrLen(), 40);
	EXPECT_TRUE(memcmp(synack.d.data() + 20, synOpts, sizeof(synOpts)) == 0);
	EXPECT_TRUE(synack.Ack() == syn.Seq() + 1);
	EXPECT_TRUE(synack.framed);
	EXPECT_EQ_INT(n.log[2].Flags(), TH_ACK);
	EXPECT_EQ_INT(n.log[2].HdrLen(), 32);

	EXPECT_TRUE(n.e[0].IsConnected(ca));
	EXPECT_EQ_INT(n.e[0].Connect(ca, n.addr[1], PORT, 0), ERR_ISCONN);
	EXPECT_TRUE(n.e[1].Readable(lb));
	EXPECT_EQ_INT(n.e[1].Accept(lb, &cb), 0);
	EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_ESTABLISHED);
	EXPECT_EQ_INT(StateOf(n.e[1], cb), TCPS_ESTABLISHED);

	// Buffers start at 16384 and are rounded up to whole segments: send by the peer's MSS less
	// the timestamp option (1448), receive by our MSS (1460).
	ConnInfo ia, ib;
	n.e[0].GetInfo(ca, &ia);
	n.e[1].GetInfo(cb, &ib);
	EXPECT_EQ_INT(ia.sndHiwat, 17376);
	EXPECT_EQ_INT(ia.rcvHiwat, 17520);
	EXPECT_EQ_INT(ib.sndHiwat, 17376);
	EXPECT_EQ_INT(ib.rcvHiwat, 17520);
	EXPECT_EQ_INT(ia.peerMss, 1460);
	// One segment of initial window. It is set as one peer MSS (1460) while t_segsz is 1448;
	// the first tcp_output then finds the framed segment size and tcp_segsize rescales the
	// window to the same count of segments: 1460 / 1448 * 1436.
	EXPECT_EQ_INT(ia.sndCwnd, 1436);
	// The accepting side ends up with two: the ACK that completes the handshake goes through
	// ordinary ACK processing there (the SYN cache left snd_una at iss) and opens the window
	// by a segment, 1460 + 1448, rescaled to 2 * 1436.
	EXPECT_EQ_INT(ib.sndCwnd, 2872);
	EXPECT_EQ_INT(ia.segsz, 1436);
	EXPECT_EQ_INT(ib.segsz, 1436);
	EXPECT_EQ_INT(ib.peerUdpPort, 3658);

	u32 a;
	u16 port, udp;
	EXPECT_TRUE(n.e[1].GetPeerName(cb, &a, &port, &udp));
	EXPECT_TRUE(a == n.addr[0]);
	EXPECT_EQ_INT(udp, 3658);
	EXPECT_TRUE(n.e[0].GetSockName(ca, &a, &port, &udp));
	EXPECT_TRUE(a == n.addr[0]);
	EXPECT_TRUE(port >= 49152);
	return true;
}

// tcp_segsize: interface MTU - 40, less the timestamp option, less 12 when framed, 8 more
// with encryption and 8 more with a MAC.
static bool TestSegmentSize() {
	ConnInfo info;
	{
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb, true));
		u8 b = 1;
		size_t sent;
		EXPECT_EQ_INT(n.e[0].Send(ca, &b, 1, 0, &sent), 0);
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.segsz, 1500 - 40 - 12 - 12);
	}
	{
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb, true, SO_OPT_ENCRYPT | SO_OPT_MAC, SO_OPT_ENCRYPT | SO_OPT_MAC));
		EXPECT_TRUE(n.log[0].encrypt && n.log[0].mac);
		u8 b = 1;
		size_t sent;
		EXPECT_EQ_INT(n.e[0].Send(ca, &b, 1, 0, &sent), 0);
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.segsz, 1500 - 40 - 12 - 12 - 8 - 8);
	}
	{
		// Type 1: no framing overhead.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb, false));
		EXPECT_FALSE(n.log[0].framed);
		u8 b = 1;
		size_t sent;
		EXPECT_EQ_INT(n.e[0].Send(ca, &b, 1, 0, &sent), 0);
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.segsz, 1500 - 40 - 12);
	}
	{
		// A peer on the loopback interface: its MTU is 33212.
		Net n(Addr(127, 0, 0, 1), Addr(127, 0, 0, 1));
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb, true));
		u8 b = 1;
		size_t sent;
		EXPECT_EQ_INT(n.e[0].Send(ca, &b, 1, 0, &sent), 0);
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.peerMss, 33212 - 40);
		EXPECT_EQ_INT(info.segsz, 33212 - 40 - 12 - 12);
	}
	{
		// A peer on another network keeps the MTU-sized segment until three retransmit
		// timeouts in a row switch path MTU discovery off; then it gets 512.
		Net n(Addr(192, 168, 1, 10), Addr(10, 0, 0, 5));
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb, true));
		u8 buf[100] = {};
		size_t sent;
		n.Ticks(1);
		n.drop = [](const Pkt &) { return true; };
		EXPECT_EQ_INT(n.e[0].Send(ca, buf, sizeof(buf), 0, &sent), 0);
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.segsz, 1436);
		n.Ticks(2 + 4);
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.rxtShift, 2);
		EXPECT_EQ_INT(info.segsz, 1436);
		n.Ticks(8);
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.rxtShift, 3);
		EXPECT_EQ_INT(info.segsz, 512 - 12 - 12);
	}
	{
		// The same on the console's own network changes nothing.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb, true));
		u8 buf[100] = {};
		size_t sent;
		n.Ticks(1);
		n.drop = [](const Pkt &) { return true; };
		EXPECT_EQ_INT(n.e[0].Send(ca, buf, sizeof(buf), 0, &sent), 0);
		n.Ticks(2 + 4 + 8);
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.rxtShift, 3);
		EXPECT_EQ_INT(info.segsz, 1436);
	}
	return true;
}

static bool TestSimultaneousOpen() {
	Net n;
	int c0, c1;
	EXPECT_EQ_INT(n.e[0].Attach(true, &c0), 0);
	EXPECT_EQ_INT(n.e[1].Attach(true, &c1), 0);
	EXPECT_EQ_INT(n.e[0].Bind(c0, 0, PORT, 0), 0);
	EXPECT_EQ_INT(n.e[1].Bind(c1, 0, PORT, 0), 0);
	EXPECT_EQ_INT(n.e[0].Connect(c0, n.addr[1], PORT, 0), ERR_INPROGRESS);
	EXPECT_EQ_INT(n.e[1].Connect(c1, n.addr[0], PORT, 0), ERR_INPROGRESS);
	n.Deliver();
	EXPECT_EQ_INT(StateOf(n.e[0], c0), TCPS_ESTABLISHED);
	EXPECT_EQ_INT(StateOf(n.e[1], c1), TCPS_ESTABLISHED);
	EXPECT_TRUE(n.e[0].IsConnected(c0));
	EXPECT_TRUE(n.e[1].IsConnected(c1));

	const u8 msg[] = "both ways";
	u8 buf[32];
	size_t moved;
	EXPECT_EQ_INT(n.e[0].Send(c0, msg, sizeof(msg), 0, &moved), 0);
	EXPECT_EQ_INT(n.e[1].Send(c1, msg, sizeof(msg), 0, &moved), 0);
	n.Deliver();
	EXPECT_EQ_INT(n.e[0].Recv(c0, buf, sizeof(buf), 0, &moved), 0);
	EXPECT_EQ_INT((int)moved, (int)sizeof(msg));
	EXPECT_EQ_INT(n.e[1].Recv(c1, buf, sizeof(buf), 0, &moved), 0);
	EXPECT_EQ_INT((int)moved, (int)sizeof(msg));
	return true;
}

static u8 Pattern(size_t i, int salt) {
	return (u8)((i * 7 + (i >> 8) * 13 + salt) & 0xff);
}

// Pushes total bytes each way at once and checks every byte. Returns how many sends would
// have blocked through *blocked.
static bool Transfer(Net &n, int ca, int cb, size_t total, int *blocked, int maxSteps) {
	const int conn[2] = { ca, cb };
	size_t sentCount[2] = { 0, 0 };
	size_t rcvCount[2] = { 0, 0 };
	// More than a send buffer holds, so a call moves part of it and reports would-block.
	std::vector<u8> chunk(40000);
	std::vector<u8> in(4096);
	*blocked = 0;
	for (int steps = 0; steps < maxSteps; steps++) {
		for (int i = 0; i < 2; i++) {
			if (sentCount[i] < total) {
				const size_t want = std::min(chunk.size(), total - sentCount[i]);
				for (size_t k = 0; k < want; k++) {
					chunk[k] = Pattern(sentCount[i] + k, i);
				}
				size_t moved;
				const int err = n.e[i].Send(conn[i], chunk.data(), want, 0, &moved);
				EXPECT_TRUE(err == 0 || err == ERR_WOULDBLOCK);
				if (err == ERR_WOULDBLOCK) {
					(*blocked)++;
					if (moved == 0) {
						EXPECT_FALSE(n.e[i].Writable(conn[i]) && want >= 2048);
					}
				}
				sentCount[i] += moved;
			}
			for (;;) {
				size_t moved;
				const int err = n.e[i].Recv(conn[i], in.data(), in.size(), 0, &moved);
				if (err == ERR_WOULDBLOCK) {
					EXPECT_FALSE(n.e[i].Readable(conn[i]));
					break;
				}
				EXPECT_EQ_INT(err, 0);
				EXPECT_TRUE(moved > 0);
				for (size_t k = 0; k < moved; k++) {
					if (in[k] != Pattern(rcvCount[i] + k, 1 - i)) {
						printf("data mismatch side %d at %d\n", i, (int)(rcvCount[i] + k));
						return false;
					}
				}
				rcvCount[i] += moved;
			}
		}
		if (rcvCount[0] == total && rcvCount[1] == total) {
			return true;
		}
		n.Step();
	}
	printf("transfer stalled: %d/%d and %d/%d of %d\n", (int)sentCount[0], (int)rcvCount[1], (int)sentCount[1], (int)rcvCount[0], (int)total);
	return false;
}

static bool TestTransfer() {
	{
		// Clean link, far more than the buffers hold: sends have to block and resume.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		int blocked;
		RET(Transfer(n, ca, cb, 200000, &blocked, 20000));
		EXPECT_TRUE(blocked > 0);
		int maxData = 0;
		for (const Pkt &p : n.log) {
			maxData = std::max(maxData, p.DataLen());
			EXPECT_TRUE(p.framed);
		}
		EXPECT_EQ_INT(maxData, 1436);
	}
	{
		// 1 MB each way with 5 % loss, duplicates and reordering.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		n.lossPct = 5;
		n.dupPct = 3;
		n.maxDelaySteps = 2;
		int blocked;
		RET(Transfer(n, ca, cb, 1000000, &blocked, 4000000));
		EXPECT_TRUE(n.e[0].state()->statSndRexmitPack > 0);
		EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_ESTABLISHED);
		EXPECT_EQ_INT(StateOf(n.e[1], cb), TCPS_ESTABLISHED);
	}
	return true;
}

// The retransmit timer against the firmware's table: backoff 1, 2, 4, 8, 16, 32, 64 x7, the
// timeout held between t_rttmin (2) and 128 ticks, 12 retransmissions, then ETIMEDOUT.
static bool TestRetransmit() {
	Net n;
	int ca, cb, lb;
	RET(Establish(n, &ca, &cb, &lb));
	ConnInfo info;
	n.e[0].GetInfo(ca, &info);
	// A round trip inside one tick: the timeout sits at its floor.
	EXPECT_EQ_INT(info.rxtCur, 2);

	n.Ticks(3);
	n.drop = [](const Pkt &) { return true; };
	const size_t before = n.log.size();
	u8 buf[100] = {};
	size_t sent;
	EXPECT_EQ_INT(n.e[0].Send(ca, buf, sizeof(buf), 0, &sent), 0);
	n.Ticks(1100);

	std::vector<u32> times;
	bool rst = false;
	u32 rstTick = 0;
	for (size_t i = before; i < n.log.size(); i++) {
		const Pkt &p = n.log[i];
		if (p.from != 0) {
			continue;
		}
		if (p.Flags() & TH_RST) {
			rst = true;
			rstTick = p.tick;
		} else if (p.DataLen() == 100) {
			times.push_back(p.tick);
		}
	}
	EXPECT_EQ_INT((int)times.size(), 13);
	const int gaps[12] = { 2, 4, 8, 16, 32, 64, 128, 128, 128, 128, 128, 128 };
	for (int i = 0; i < 12; i++) {
		EXPECT_EQ_INT((int)(times[i + 1] - times[i]), gaps[i]);
	}
	// Dropped one more full timeout after the 12th retransmission, with an RST.
	EXPECT_TRUE(rst);
	EXPECT_EQ_INT((int)(rstTick - times[12]), 128);
	EXPECT_EQ_INT(n.e[0].PeekError(ca), ERR_TIMEDOUT);
	EXPECT_FALSE(n.e[0].IsConnected(ca));
	size_t got;
	EXPECT_EQ_INT(n.e[0].Recv(ca, buf, sizeof(buf), 0, &got), ERR_TIMEDOUT);
	EXPECT_EQ_INT(n.e[0].state()->statTimeoutDrop, 1);
	return true;
}

// Connecting to nobody: the first timeout is 12 ticks, doubling, and the 150-tick connect
// timer ends it. Nothing is sent when it gives up.
static bool TestConnectTimeout() {
	Net n;
	int ca;
	n.drop = [](const Pkt &) { return true; };
	n.Ticks(2);
	const u32 start = n.e[0].Now();
	EXPECT_EQ_INT(n.e[0].Attach(true, &ca), 0);
	EXPECT_EQ_INT(n.e[0].Connect(ca, n.addr[1], PORT, 0), ERR_INPROGRESS);
	n.Ticks(149);
	EXPECT_TRUE(n.e[0].IsConnecting(ca));
	EXPECT_EQ_INT(n.e[0].PeekError(ca), 0);
	n.Ticks(1);
	EXPECT_FALSE(n.e[0].IsConnecting(ca));
	EXPECT_FALSE(n.e[0].IsConnected(ca));
	EXPECT_EQ_INT(n.e[0].TakeError(ca), ERR_TIMEDOUT);

	EXPECT_EQ_INT((int)n.log.size(), 4);
	const int at[4] = { 0, 12, 36, 84 };
	for (int i = 0; i < 4; i++) {
		EXPECT_EQ_INT(n.log[i].Flags(), TH_SYN);
		EXPECT_EQ_INT((int)(n.log[i].tick - start), at[i]);
	}
	n.Ticks(200);
	EXPECT_EQ_INT((int)n.log.size(), 4);
	return true;
}

// The SYN cache answers a SYN at once and repeats the SYN-ACK after 6, 18, 42 and 90 ticks;
// the entry is gone at 186.
static bool TestSynCache() {
	Net n;
	int lb;
	EXPECT_EQ_INT(n.e[1].Attach(true, &lb), 0);
	EXPECT_EQ_INT(n.e[1].Bind(lb, 0, PORT, 0), 0);
	EXPECT_EQ_INT(n.e[1].Listen(lb, 5), 0);
	n.drop = [](const Pkt &) { return true; };
	n.Ticks(2);
	const u32 start = n.e[1].Now();
	u8 syn[24] = {};
	TcpPutHeader(syn, 40000, PORT, 0x1000, 0, 24, TH_SYN, 16384, 0);
	syn[20] = 2;
	syn[21] = 4;
	syn[22] = 0x05;
	syn[23] = 0xb4;
	EXPECT_TRUE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 7, syn, sizeof(syn)));
	EXPECT_EQ_INT((int)n.e[1].state()->synCache.size(), 1);
	n.Ticks(185);
	EXPECT_EQ_INT((int)n.e[1].state()->synCache.size(), 1);
	n.Ticks(1);
	EXPECT_EQ_INT((int)n.e[1].state()->synCache.size(), 0);
	n.Ticks(100);

	EXPECT_EQ_INT((int)n.log.size(), 5);
	const int at[5] = { 0, 6, 18, 42, 90 };
	for (int i = 0; i < 5; i++) {
		EXPECT_EQ_INT(n.log[i].Flags(), TH_SYN | TH_ACK);
		EXPECT_EQ_INT((int)(n.log[i].tick - start), at[i]);
		// The peer offered neither scaling nor timestamps, so only the MSS comes back.
		EXPECT_EQ_INT(n.log[i].HdrLen(), 24);
		EXPECT_EQ_INT(n.log[i].udpDst, 3658);
	}
	ConnInfo info;
	n.e[1].GetInfo(lb, &info);
	EXPECT_EQ_INT(info.acceptQueueLen, 0);
	return true;
}

static bool TestKeepalive() {
	{
		// Firmware values. The idle counter runs at twice the tick rate, so when the keepalive
		// timer first expires (14400 ticks) the connection already counts as idle beyond
		// keepidle + 8 * 150 and is dropped without a single probe.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		n.e[0].SetSockOptions(ca, SO_OPT_KEEPALIVE, 0);
		const size_t before = n.log.size();
		n.Ticks(14399);
		EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_ESTABLISHED);
		EXPECT_EQ_INT((int)n.log.size(), (int)before);
		n.Ticks(1);
		EXPECT_FALSE(n.e[0].IsConnected(ca));
		EXPECT_EQ_INT(n.e[0].PeekError(ca), ERR_TIMEDOUT);
		EXPECT_EQ_INT(n.e[0].state()->statKeepProbe, 0);
		// The side without SO_KEEPALIVE only re-armed its timer; the RST then reset it.
		EXPECT_EQ_INT(n.e[1].PeekError(cb), ERR_CONNRESET);
	}
	{
		// Without the option nothing happens.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		const size_t before = n.log.size();
		n.Ticks(15000);
		EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_ESTABLISHED);
		EXPECT_EQ_INT(StateOf(n.e[1], cb), TCPS_ESTABLISHED);
		EXPECT_EQ_INT((int)n.log.size(), (int)before);
	}
	{
		// A short idle time shows the probe itself: seq = snd_una - 1, no data, and the peer
		// answers, which keeps the connection.
		Net n;
		n.e[0].state()->params.keepidle = 100;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		n.e[0].SetSockOptions(ca, SO_OPT_KEEPALIVE, 0);
		const size_t before = n.log.size();
		const u32 sndUna = n.e[0].state()->conns[ca]->tp.snd_una;
		n.Ticks(100);
		EXPECT_EQ_INT((int)n.log.size(), (int)before + 2);
		const Pkt &probe = n.log[before];
		EXPECT_EQ_INT(probe.from, 0);
		EXPECT_EQ_INT(probe.Flags(), TH_ACK);
		EXPECT_EQ_INT(probe.DataLen(), 0);
		EXPECT_TRUE(probe.Seq() == sndUna - 1);
		EXPECT_EQ_INT(n.log[before + 1].from, 1);
		EXPECT_EQ_INT(n.log[before + 1].Flags(), TH_ACK);
		n.Ticks(1000);
		EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_ESTABLISHED);
		EXPECT_EQ_INT(n.e[0].state()->statKeepProbe, 11);
	}
	{
		// The same against a dead peer: probes 150 ticks apart, dropped when the doubled idle
		// count passes 100 + 1200, which is after 4 probes instead of 8.
		Net n;
		n.e[0].state()->params.keepidle = 100;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		n.e[0].SetSockOptions(ca, SO_OPT_KEEPALIVE, 0);
		n.drop = [](const Pkt &) { return true; };
		n.Ticks(699);
		EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_ESTABLISHED);
		EXPECT_EQ_INT(n.e[0].state()->statKeepProbe, 4);
		n.Ticks(1);
		EXPECT_EQ_INT(n.e[0].PeekError(ca), ERR_TIMEDOUT);
		EXPECT_EQ_INT(n.e[0].state()->statKeepProbe, 4);
	}
	return true;
}

static bool TestClose() {
	u8 buf[64];
	size_t moved;
	ConnInfo info;
	for (int first = 0; first < 2; first++) {
		// One side closes, the other reads end of stream and closes. The first closer waits out
		// 2 MSL (120 ticks) in TIME_WAIT.
		Net n;
		int c[2], lb;
		RET(Establish(n, &c[0], &c[1], &lb));
		const int a = first, b = 1 - first;
		const u8 msg[] = "last words";
		EXPECT_EQ_INT(n.e[a].Send(c[a], msg, sizeof(msg), 0, &moved), 0);
		EXPECT_EQ_INT(n.e[a].Close(c[a]), 0);
		n.Deliver();
		EXPECT_EQ_INT(StateOf(n.e[b], c[b]), TCPS_CLOSE_WAIT);
		EXPECT_EQ_INT(StateOf(n.e[a], c[a]), TCPS_FIN_WAIT_2);
		EXPECT_EQ_INT(n.e[b].Recv(c[b], buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, (int)sizeof(msg));
		EXPECT_EQ_INT(n.e[b].Recv(c[b], buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 0);
		EXPECT_EQ_INT(n.e[b].Close(c[b]), 0);
		n.Deliver();
		// The passive closer is gone once its FIN is acknowledged.
		EXPECT_FALSE(n.e[b].GetInfo(c[b], &info));
		EXPECT_EQ_INT(StateOf(n.e[a], c[a]), TCPS_TIME_WAIT);
		n.Ticks(119);
		EXPECT_EQ_INT(StateOf(n.e[a], c[a]), TCPS_TIME_WAIT);
		n.Ticks(1);
		EXPECT_FALSE(n.e[a].GetInfo(c[a], &info));
	}
	{
		// Half close: after shutdown(write) the other direction still carries data.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		EXPECT_EQ_INT(n.e[0].Shutdown(ca, 1), 0);
		n.Deliver();
		EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_FIN_WAIT_2);
		EXPECT_EQ_INT(StateOf(n.e[1], cb), TCPS_CLOSE_WAIT);
		EXPECT_EQ_INT(n.e[0].Send(ca, buf, 1, 0, &moved), ERR_PIPE);
		EXPECT_EQ_INT(n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 0);
		const u8 msg[] = "still talking";
		EXPECT_EQ_INT(n.e[1].Send(cb, msg, sizeof(msg), 0, &moved), 0);
		n.Deliver();
		EXPECT_EQ_INT(n.e[0].Recv(ca, buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, (int)sizeof(msg));
		EXPECT_EQ_INT(n.e[0].Recv(ca, buf, sizeof(buf), 0, &moved), ERR_WOULDBLOCK);
		EXPECT_EQ_INT(n.e[1].Close(cb), 0);
		n.Deliver();
		EXPECT_EQ_INT(n.e[0].Recv(ca, buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 0);
		EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_TIME_WAIT);
		EXPECT_EQ_INT(n.e[0].Close(ca), 0);
		n.Ticks(120);
		EXPECT_FALSE(n.e[0].GetInfo(ca, &info));
	}
	{
		// Both close at once: FINs cross, both pass through CLOSING to TIME_WAIT.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		EXPECT_EQ_INT(n.e[0].Shutdown(ca, 1), 0);
		EXPECT_EQ_INT(n.e[1].Shutdown(cb, 1), 0);
		EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_FIN_WAIT_1);
		EXPECT_EQ_INT(StateOf(n.e[1], cb), TCPS_FIN_WAIT_1);
		n.Deliver();
		EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_TIME_WAIT);
		EXPECT_EQ_INT(StateOf(n.e[1], cb), TCPS_TIME_WAIT);
		n.Ticks(120);
		// The descriptors are still open, so the sockets remain, without a control block.
		EXPECT_TRUE(n.e[0].GetInfo(ca, &info));
		EXPECT_EQ_INT(info.state, 0);
		EXPECT_EQ_INT(n.e[0].Recv(ca, buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 0);
		EXPECT_EQ_INT(n.e[0].Close(ca), 0);
		EXPECT_FALSE(n.e[0].GetInfo(ca, &info));
	}
	{
		// A lost FIN is retransmitted.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		int dropped = 0;
		n.drop = [&dropped](const Pkt &p) {
			if ((p.Flags() & TH_FIN) && dropped == 0) {
				dropped++;
				return true;
			}
			return false;
		};
		EXPECT_EQ_INT(n.e[0].Close(ca), 0);
		n.Deliver();
		EXPECT_EQ_INT(StateOf(n.e[1], cb), TCPS_ESTABLISHED);
		n.Ticks(2);
		EXPECT_EQ_INT(StateOf(n.e[1], cb), TCPS_CLOSE_WAIT);
	}
	return true;
}

static bool TestReset() {
	u8 buf[64];
	size_t moved;
	ConnInfo info;
	{
		// Abort sends an RST; the peer's next call reports ECONNRESET once.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		const size_t before = n.log.size();
		EXPECT_EQ_INT(n.e[0].Abort(ca), 0);
		EXPECT_EQ_INT((int)n.log.size(), (int)before + 1);
		EXPECT_TRUE((n.log[before].Flags() & TH_RST) != 0);
		EXPECT_TRUE(n.log[before].framed);
		EXPECT_FALSE(n.e[0].GetInfo(ca, &info));
		n.Deliver();
		EXPECT_TRUE(n.e[1].Readable(cb));
		EXPECT_TRUE(n.e[1].Writable(cb));
		EXPECT_EQ_INT(n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved), ERR_CONNRESET);
		EXPECT_EQ_INT(n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 0);
		EXPECT_EQ_INT(n.e[1].Send(cb, buf, 1, 0, &moved), ERR_PIPE);
	}
	{
		// SO_LINGER on with time 0: close is an RST (PSP2i closes every stream this way).
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		n.e[0].SetLinger(ca, true, 0);
		const size_t before = n.log.size();
		EXPECT_EQ_INT(n.e[0].Close(ca), 0);
		EXPECT_TRUE((n.log[before].Flags() & TH_RST) != 0);
		n.Deliver();
		EXPECT_EQ_INT(n.e[1].TakeError(cb), ERR_CONNRESET);
	}
	{
		// Type 1, nobody listening: RST, and the connect fails with ECONNREFUSED.
		Net n;
		int ca;
		EXPECT_EQ_INT(n.e[0].Attach(false, &ca), 0);
		EXPECT_EQ_INT(n.e[0].Connect(ca, n.addr[1], PORT, 0), ERR_INPROGRESS);
		n.Deliver();
		EXPECT_FALSE(n.e[0].IsConnecting(ca));
		EXPECT_EQ_INT(n.e[0].TakeError(ca), ERR_CONNREFUSED);
		EXPECT_EQ_INT((int)n.log.size(), 2);
		EXPECT_EQ_INT(n.log[1].Flags(), TH_RST | TH_ACK);
	}
	{
		// The firmware does not discard a segment that lies wholly left of the window: an RST
		// with an old sequence number still resets. One beyond the window does not.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		const Tcpcb &tb = n.e[1].state()->conns[cb]->tp;
		const Inpcb &ib = n.e[1].state()->conns[cb]->inp;
		u8 rst[20];
		TcpPutHeader(rst, ib.inp_fport, ib.inp_lport, tb.rcv_nxt + 100000, 0, 20, TH_RST, 0, 0);
		EXPECT_TRUE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 7, rst, sizeof(rst)));
		EXPECT_EQ_INT(StateOf(n.e[1], cb), TCPS_ESTABLISHED);
		TcpPutHeader(rst, ib.inp_fport, ib.inp_lport, tb.rcv_nxt - 5000, 0, 20, TH_RST, 0, 0);
		EXPECT_TRUE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 7, rst, sizeof(rst)));
		EXPECT_EQ_INT(n.e[1].PeekError(cb), ERR_CONNRESET);
		EXPECT_FALSE(n.e[1].IsConnected(cb));
	}
	{
		// Registry removal of a peer: every framed stream to it is reset at once.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		n.e[0].ResetPeer(n.addr[1], 1234);
		EXPECT_TRUE(n.e[0].IsConnected(ca));
		const size_t before = n.log.size();
		n.e[0].ResetPeer(n.addr[1], 3658);
		EXPECT_FALSE(n.e[0].IsConnected(ca));
		EXPECT_EQ_INT(n.e[0].PeekError(ca), ERR_CONNRESET);
		EXPECT_TRUE((n.log[before].Flags() & TH_RST) != 0);
		n.Deliver();
		EXPECT_EQ_INT(n.e[1].PeekError(cb), ERR_CONNRESET);
	}
	return true;
}

// A listener takes SYNs while its queue is not above the backlog, and the SYN it refuses gets
// no answer at all.
static bool TestBacklog() {
	Net n;
	int lb;
	EXPECT_EQ_INT(n.e[1].Attach(true, &lb), 0);
	EXPECT_EQ_INT(n.e[1].Bind(lb, 0, PORT, 0), 0);
	EXPECT_EQ_INT(n.e[1].Listen(lb, 2), 0);
	n.Ticks(1);
	int c[5];
	for (int i = 0; i < 5; i++) {
		EXPECT_EQ_INT(n.e[0].Attach(true, &c[i]), 0);
		EXPECT_EQ_INT(n.e[0].Connect(c[i], n.addr[1], PORT, 0), ERR_INPROGRESS);
		n.Deliver();
	}
	ConnInfo info;
	n.e[1].GetInfo(lb, &info);
	EXPECT_EQ_INT(info.acceptQueueLen, 3);
	EXPECT_TRUE(n.e[0].IsConnected(c[0]) && n.e[0].IsConnected(c[1]) && n.e[0].IsConnected(c[2]));
	EXPECT_TRUE(n.e[0].IsConnecting(c[3]) && n.e[0].IsConnecting(c[4]));
	int synAcks = 0, resets = 0;
	for (const Pkt &p : n.log) {
		if (p.from == 1 && p.Flags() == (TH_SYN | TH_ACK)) {
			synAcks++;
		}
		if (p.Flags() & TH_RST) {
			resets++;
		}
	}
	EXPECT_EQ_INT(synAcks, 3);
	EXPECT_EQ_INT(resets, 0);

	// Accepting makes room; the refused SYNs come again on their own timer, 12 ticks on.
	int got[5];
	EXPECT_EQ_INT(n.e[1].Accept(lb, &got[0]), 0);
	EXPECT_EQ_INT(n.e[1].Accept(lb, &got[1]), 0);
	EXPECT_EQ_INT(n.e[1].Accept(lb, &got[2]), 0);
	EXPECT_EQ_INT(n.e[1].Accept(lb, &got[3]), ERR_WOULDBLOCK);
	n.Ticks(11);
	EXPECT_TRUE(n.e[0].IsConnecting(c[3]));
	n.Ticks(1);
	EXPECT_TRUE(n.e[0].IsConnected(c[3]) && n.e[0].IsConnected(c[4]));
	EXPECT_EQ_INT(n.e[1].Accept(lb, &got[3]), 0);
	EXPECT_EQ_INT(n.e[1].Accept(lb, &got[4]), 0);

	// Closing the listener aborts what is still queued.
	int extra;
	EXPECT_EQ_INT(n.e[0].Attach(true, &extra), 0);
	EXPECT_EQ_INT(n.e[0].Connect(extra, n.addr[1], PORT, 0), ERR_INPROGRESS);
	n.Deliver();
	EXPECT_TRUE(n.e[0].IsConnected(extra));
	EXPECT_EQ_INT(n.e[1].Close(lb), 0);
	n.Deliver();
	EXPECT_EQ_INT(n.e[0].PeekError(extra), ERR_CONNRESET);
	return true;
}

// What sets type 10 apart on the wire.
static bool TestFramedSpecifics() {
	{
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb, true));
		u8 msg[10] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
		size_t moved;
		EXPECT_EQ_INT(n.e[0].Send(ca, msg, sizeof(msg), 0, &moved), 0);
		// No checksum is sent...
		for (const Pkt &p : n.log) {
			EXPECT_TRUE(p.framed);
			EXPECT_EQ_INT(p.d[16], 0);
			EXPECT_EQ_INT(p.d[17], 0);
		}
		// ...and none is checked: a segment with a nonsense checksum field is taken.
		EXPECT_EQ_INT((int)n.queue.size(), 1);
		n.queue[0].d[16] = 0xde;
		n.queue[0].d[17] = 0xad;
		n.Deliver();
		u8 buf[32];
		EXPECT_EQ_INT(n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 10);
		EXPECT_EQ_INT(n.e[1].state()->statRcvBadSum, 0);
	}
	{
		// Type 1 sends a real checksum and drops a segment that fails it.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb, false));
		u8 msg[10] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
		size_t moved;
		EXPECT_EQ_INT(n.e[0].Send(ca, msg, sizeof(msg), 0, &moved), 0);
		for (const Pkt &p : n.log) {
			EXPECT_FALSE(p.framed);
			EXPECT_EQ_INT(TcpChecksum(p.src, p.dst, p.d.data(), p.d.size()), 0);
		}
		EXPECT_EQ_INT((int)n.queue.size(), 1);
		n.queue[0].d[n.queue[0].d.size() - 1] ^= 0x40;
		n.Deliver();
		u8 buf[32];
		EXPECT_EQ_INT(n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved), ERR_WOULDBLOCK);
		EXPECT_EQ_INT(n.e[1].state()->statRcvBadSum, 1);
		// The retransmission gets through.
		n.Ticks(3);
		EXPECT_EQ_INT(n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 10);
	}
	{
		// A framed segment for no socket: not taken, and nothing is sent back (the firmware
		// passes the datagram on to plain UDP).
		Net n;
		u8 syn[20];
		TcpPutHeader(syn, 40000, PORT, 0x1000, 0, 20, TH_SYN, 16384, 0);
		EXPECT_FALSE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 7, syn, sizeof(syn)));
		EXPECT_EQ_INT((int)n.log.size(), 0);
		// The same segment as TCP over IP is answered with an RST, checksummed, not framed.
		n.e[1].Input(n.addr[0], n.addr[1], syn, sizeof(syn));
		EXPECT_EQ_INT((int)n.log.size(), 1);
		EXPECT_EQ_INT(n.log[0].Flags(), TH_RST | TH_ACK);
		EXPECT_FALSE(n.log[0].framed);
		EXPECT_EQ_INT(n.log[0].conn, -1);
		EXPECT_TRUE(n.log[0].Ack() == 0x1001);
		EXPECT_EQ_INT(TcpChecksum(n.log[0].src, n.log[0].dst, n.log[0].d.data(), n.log[0].d.size()), 0);
	}
	{
		Net n;
		int lb;
		EXPECT_EQ_INT(n.e[1].Attach(true, &lb), 0);
		EXPECT_EQ_INT(n.e[1].Bind(lb, 0, PORT, 4000), 0);
		EXPECT_EQ_INT(n.e[1].Listen(lb, 5), 0);
		u8 syn[20];
		TcpPutHeader(syn, 40000, PORT, 0x1000, 0, 20, TH_SYN, 16384, 0);
		// The UDP port it arrived on has to be the one the socket was bound over.
		EXPECT_FALSE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 7, syn, sizeof(syn)));
		EXPECT_EQ_INT((int)n.log.size(), 0);
		// A plain socket takes any mode; the SYN-ACK goes back to the UDP port the SYN came
		// from.
		EXPECT_TRUE(n.e[1].InputFramed(n.addr[0], 7777, n.addr[1], 4000, 7, syn, sizeof(syn)));
		EXPECT_EQ_INT((int)n.log.size(), 1);
		EXPECT_EQ_INT(n.log[0].udpSrc, 4000);
		EXPECT_EQ_INT(n.log[0].udpDst, 7777);

		// A stray ACK at a framed listener: the RST has no control block behind it, so the
		// firmware sends it as TCP over IP.
		u8 ack[20];
		TcpPutHeader(ack, 40001, PORT, 0x2000, 0x3000, 20, TH_ACK, 16384, 0);
		EXPECT_TRUE(n.e[1].InputFramed(n.addr[0], 7777, n.addr[1], 4000, 7, ack, sizeof(ack)));
		EXPECT_EQ_INT((int)n.log.size(), 2);
		EXPECT_EQ_INT(n.log[1].Flags(), TH_RST);
		EXPECT_FALSE(n.log[1].framed);
	}
	{
		// A socket with the encrypt option takes only modes 8 and 10.
		Net n;
		int lb;
		EXPECT_EQ_INT(n.e[1].Attach(true, &lb), 0);
		n.e[1].SetSockOptions(lb, SO_OPT_ENCRYPT, 0);
		EXPECT_EQ_INT(n.e[1].Bind(lb, 0, PORT, 0), 0);
		EXPECT_EQ_INT(n.e[1].Listen(lb, 5), 0);
		u8 syn[20];
		TcpPutHeader(syn, 40000, PORT, 0x1000, 0, 20, TH_SYN, 16384, 0);
		EXPECT_FALSE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 7, syn, sizeof(syn)));
		EXPECT_FALSE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 9, syn, sizeof(syn)));
		EXPECT_TRUE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 8, syn, sizeof(syn)));
		EXPECT_EQ_INT((int)n.log.size(), 1);
		EXPECT_TRUE(n.log[0].encrypt);
		EXPECT_FALSE(n.log[0].mac);
	}
	return true;
}

// A reader that stops reading: the window closes, the sender probes on the persist timer (5
// to 60 s) and the transfer picks up when the window opens.
static bool TestZeroWindow() {
	Net n;
	int ca, cb, lb;
	RET(Establish(n, &ca, &cb, &lb));
	std::vector<u8> data(60000);
	for (size_t i = 0; i < data.size(); i++) {
		data[i] = Pattern(i, 3);
	}
	size_t sentTotal = 0;
	for (int i = 0; i < 400; i++) {
		size_t moved;
		const int err = n.e[0].Send(ca, data.data() + sentTotal, data.size() - sentTotal, 0, &moved);
		EXPECT_TRUE(err == 0 || err == ERR_WOULDBLOCK);
		sentTotal += moved;
		n.Step();
	}
	ConnInfo ia, ib;
	n.e[0].GetInfo(ca, &ia);
	n.e[1].GetInfo(cb, &ib);
	// Receiver full, sender full, nothing more moves.
	EXPECT_EQ_INT(ib.rcvCc, 17520);
	EXPECT_EQ_INT(ia.sndWnd, 0);
	EXPECT_TRUE(sentTotal < data.size());
	EXPECT_FALSE(n.e[0].Writable(ca));
	EXPECT_EQ_INT((int)sentTotal, (int)(ib.rcvCc + ia.sndCc));

	// What the sender did while stalled, against the persist timer (the retransmit value times
	// the backoff, held between 10 and 120 ticks):
	//  - tick 0: 288 bytes of window left, less than a segment, so nothing goes and the timer
	//    is set for 10 ticks;
	//  - tick 10: it fires with the window still open, so the 288 bytes are forced out. They
	//    leave from inside the slow timer, and the timestamp clock steps twice before the
	//    echo is back, so this round trip measures 3 where it took no time: srtt 64, rttvar
	//    16, and a persist base of 4;
	//  - the window now reads 0, and one-byte probes follow at 4 x 1, 2, 4, 8, 16, 32 ticks
	//    after clamping: 10, 10, 16, 32, 64, 120.
	n.Ticks(200);
	EXPECT_EQ_INT(ia.srtt, 64);
	EXPECT_EQ_INT(ia.rttvar, 16);
	std::vector<u32> probes;
	u32 forcedTick = 0;
	u32 probeSeq = 0;
	for (const Pkt &p : n.log) {
		if (p.from == 0 && p.DataLen() == 288) {
			forcedTick = p.tick;
		}
		if (p.from == 0 && p.DataLen() == 1) {
			if (probes.empty()) {
				probeSeq = p.Seq();
			}
			EXPECT_TRUE(p.Seq() == probeSeq);
			probes.push_back(p.tick);
		}
	}
	EXPECT_EQ_INT((int)forcedTick, 10);
	EXPECT_EQ_INT((int)probes.size(), 6);
	EXPECT_EQ_INT((int)probes[0], 20);
	const int gaps[5] = { 10, 16, 32, 64, 120 };
	for (int i = 0; i < 5; i++) {
		EXPECT_EQ_INT((int)(probes[i + 1] - probes[i]), gaps[i]);
	}
	// The peer answers each probe, so the sender never gives up.
	EXPECT_EQ_INT(StateOf(n.e[0], ca), TCPS_ESTABLISHED);

	std::vector<u8> in;
	u8 buf[4096];
	for (int i = 0; i < 3000 && in.size() < data.size(); i++) {
		size_t moved;
		if (sentTotal < data.size()) {
			n.e[0].Send(ca, data.data() + sentTotal, data.size() - sentTotal, 0, &moved);
			sentTotal += moved;
		}
		while (n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved) == 0 && moved > 0) {
			in.insert(in.end(), buf, buf + moved);
		}
		n.Step();
	}
	EXPECT_EQ_INT((int)in.size(), (int)data.size());
	EXPECT_TRUE(memcmp(in.data(), data.data(), data.size()) == 0);
	return true;
}

// sosend hands TCP one mbuf at a time (0xd0 bytes, or a 0x800 cluster) and marks all but the
// last as "more to come", which holds the Nagle test off; and the receiver acknowledges the
// second in-order segment at once but delays a lone one until the fast timer.
static bool TestSegmentation() {
	{
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		n.Ticks(1);
		std::vector<u8> data(3000, 0x55);
		size_t moved;
		size_t before = n.log.size();
		EXPECT_EQ_INT(n.e[0].Send(ca, data.data(), 300, 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 300);
		// 208 + 92 bytes in two mbufs, one segment.
		EXPECT_EQ_INT((int)n.log.size(), (int)before + 1);
		EXPECT_EQ_INT(n.log[before].DataLen(), 300);
		EXPECT_TRUE((n.log[before].Flags() & TH_PUSH) != 0);
		EXPECT_EQ_INT((int)n.e[0].state()->conns[ca]->so.so_snd.sb_mbcnt, 0x200);

		// A lone segment: no ACK when it arrives, one when the fast timer next runs.
		n.Deliver();
		EXPECT_EQ_INT((int)n.log.size(), (int)before + 1);
		EXPECT_TRUE((n.e[1].state()->conns[cb]->tp.t_flags & TF_DELACK) != 0);
		n.e[1].FastTick();
		EXPECT_EQ_INT((int)n.log.size(), (int)before + 2);
		EXPECT_TRUE((n.e[1].state()->conns[cb]->tp.t_flags & TF_DELACK) == 0);
		n.Deliver();
		EXPECT_EQ_INT(n.log[before + 1].from, 1);
		EXPECT_EQ_INT(n.log[before + 1].Flags(), TH_ACK);
		EXPECT_EQ_INT((int)n.e[0].state()->conns[ca]->so.so_snd.sb_mbcnt, 0);

		// 3000 bytes with Nagle on: two full segments, and the 128-byte tail waits for an ACK.
		// The window opens by a segment per ACK, so let it grow first, with no slow tick in
		// between (see the idle restart below).
		u8 sink[4096];
		ConnInfo info;
		n.e[1].Recv(cb, sink, sizeof(sink), 0, &moved);
		for (int i = 0; i < 6; i++) {
			EXPECT_EQ_INT(n.e[0].Send(ca, data.data(), 1436, 0, &moved), 0);
			n.Deliver();
			n.e[1].FastTick();
			n.Deliver();
			n.e[1].Recv(cb, sink, sizeof(sink), 0, &moved);
		}
		n.e[0].GetInfo(ca, &info);
		EXPECT_TRUE(info.sndCwnd >= 3 * 1436);
		before = n.log.size();
		EXPECT_EQ_INT(n.e[0].Send(ca, data.data(), 3000, 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 3000);
		EXPECT_EQ_INT((int)n.log.size(), (int)before + 2);
		EXPECT_EQ_INT(n.log[before].DataLen(), 1436);
		EXPECT_EQ_INT(n.log[before + 1].DataLen(), 1436);
		// The second segment is acknowledged without waiting, and that releases the tail.
		n.Deliver();
		EXPECT_EQ_INT((int)n.log.size(), (int)before + 4);
		EXPECT_EQ_INT(n.log[before + 2].from, 1);
		EXPECT_EQ_INT(n.log[before + 2].DataLen(), 0);
		EXPECT_EQ_INT(n.log[before + 3].from, 0);
		EXPECT_EQ_INT(n.log[before + 3].DataLen(), 128);

		// Idle restart: with nothing in flight and t_idle at or past the retransmit timeout,
		// the window goes back to one segment. t_idle counts two per tick and the timeout
		// sits at 2 here, so one tick of silence is enough, and the same write now leaves one
		// segment at a time.
		n.Deliver();
		n.e[1].FastTick();
		n.Deliver();
		n.e[1].Recv(cb, sink, sizeof(sink), 0, &moved);
		n.e[0].GetInfo(ca, &info);
		EXPECT_TRUE(info.sndCwnd >= 3 * 1436);
		EXPECT_EQ_INT(info.sndCc, 0);
		n.Ticks(1);
		before = n.log.size();
		EXPECT_EQ_INT(n.e[0].Send(ca, data.data(), 3000, 0, &moved), 0);
		EXPECT_EQ_INT((int)n.log.size(), (int)before + 1);
		EXPECT_EQ_INT(n.log[before].DataLen(), 1436);
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.sndCwnd, 1436);
	}
	{
		// TCP_NODELAY: the tail goes out with the rest.
		Net n;
		int ca, cb, lb;
		RET(Establish(n, &ca, &cb, &lb));
		EXPECT_EQ_INT(n.e[0].SetTcpOption(ca, TCP_OPT_NODELAY, 1), 0);
		std::vector<u8> data(3000, 0x55);
		size_t moved;
		u8 sink[4096];
		for (int i = 0; i < 6; i++) {
			EXPECT_EQ_INT(n.e[0].Send(ca, data.data(), 1436, 0, &moved), 0);
			n.Deliver();
			n.e[1].FastTick();
			n.Deliver();
			n.e[1].Recv(cb, sink, sizeof(sink), 0, &moved);
		}
		const size_t before = n.log.size();
		EXPECT_EQ_INT(n.e[0].Send(ca, data.data(), 3000, 0, &moved), 0);
		EXPECT_EQ_INT((int)n.log.size(), (int)before + 3);
		EXPECT_EQ_INT(n.log[before + 2].DataLen(), 128);
	}
	return true;
}

// Out-of-band data, MSG_PEEK and MSG_WAITALL.
static bool TestReceiveFlags() {
	Net n;
	int ca, cb, lb;
	RET(Establish(n, &ca, &cb, &lb));
	u8 buf[64];
	size_t moved;
	const u8 msg[] = { 'a', 'b', 'c', 'd', 'e', 'f' };
	EXPECT_EQ_INT(n.e[0].Send(ca, msg, 6, 0, &moved), 0);
	n.Deliver();
	EXPECT_EQ_INT(n.e[1].Recv(cb, buf, 4, MSG_FLAG_PEEK, &moved), 0);
	EXPECT_EQ_INT((int)moved, 4);
	EXPECT_EQ_INT(n.e[1].Recv(cb, buf, 32, MSG_FLAG_WAITALL, &moved), ERR_WOULDBLOCK);
	EXPECT_EQ_INT(n.e[1].Recv(cb, buf, 6, MSG_FLAG_WAITALL, &moved), 0);
	EXPECT_EQ_INT((int)moved, 6);
	EXPECT_TRUE(memcmp(buf, msg, 6) == 0);

	EXPECT_EQ_INT(n.e[1].Recv(cb, buf, 1, MSG_FLAG_OOB, &moved), ERR_INVAL);
	const u8 urgent = '!';
	EXPECT_EQ_INT(n.e[0].Send(ca, msg, 3, 0, &moved), 0);
	EXPECT_EQ_INT(n.e[0].Send(ca, &urgent, 1, MSG_FLAG_OOB, &moved), 0);
	n.Ticks(2);
	EXPECT_TRUE(n.e[1].HasOobData(cb));
	EXPECT_EQ_INT(n.e[1].Recv(cb, buf, 1, MSG_FLAG_OOB, &moved), 0);
	EXPECT_EQ_INT((int)moved, 1);
	EXPECT_EQ_INT(buf[0], '!');
	// The urgent byte is not in the normal stream.
	EXPECT_EQ_INT(n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved), 0);
	EXPECT_EQ_INT((int)moved, 3);
	EXPECT_EQ_INT(n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved), ERR_WOULDBLOCK);
	return true;
}

// A port as it sits in a sockaddr.
static u16 NetPort(u16 port) {
	const u8 bytes[2] = { (u8)(port >> 8), (u8)port };
	u16 v;
	memcpy(&v, bytes, 2);
	return v;
}

// Two engines joined through InetStream: every segment is built into a datagram by
// BuildPacket and taken apart by Input, as SocketManager does with the port table between.
struct StreamNet {
	Engine e[2];
	u32 addr[2];
	// The real UDP port behind each side's 3658.
	u16 realPort[2] = { 3658, 3658 };
	bool entryFor[2] = { false, false };  // side i has a registry entry for the other
	// Each side's own key: what the other's registry entry for it holds.
	u8 key[2][InetCrypto::KEY_SIZE];
	bool hasOwnKey[2] = { true, true };
	u8 ivCounter = 0;
	struct Datagram {
		int from;
		u16 udpSrc;
		u16 udpDst;
		std::vector<u8> d;
	};
	std::deque<Datagram> queue;
	std::vector<Datagram> sent;
	std::vector<InetStream::OutputVerdict> refusedOut;
	std::vector<InetStream::InputResult> results;

	StreamNet() {
		addr[0] = Addr(192, 168, 1, 10);
		addr[1] = Addr(192, 168, 1, 11);
		for (int i = 0; i < 2; i++) {
			for (size_t k = 0; k < InetCrypto::KEY_SIZE; k++) {
				key[i][k] = (u8)(0x40 * (i + 1) + k);
			}
			Config cfg;
			cfg.ifAddr = addr[i];
			cfg.ifMask = Addr(255, 255, 255, 0);
			e[i].SetConfig(cfg);
			e[i].Seed(2000 + i);
			e[i].SetOutput([this, i](const OutSegment &o) {
				Datagram dg;
				dg.from = i;
				u8 iv[InetCrypto::FIELD_SIZE];
				for (u8 &b : iv) {
					b = ivCounter++;
				}
				const InetStream::OutputVerdict verdict = InetStream::BuildPacket(o, entryFor[i] ? key[1 - i] : nullptr, iv, &dg.d);
				if (verdict != InetStream::OutputVerdict::SEND) {
					refusedOut.push_back(verdict);
					return 0;
				}
				// FUN_0001df34: source port 3658 leaves as the mapped port.
				dg.udpSrc = o.udpSrcPort == 3658 ? realPort[i] : o.udpSrcPort;
				dg.udpDst = o.udpDstPort;
				sent.push_back(dg);
				queue.push_back(dg);
				return 0;
			});
		}
	}

	InetStream::InputResult Offer(int to, u16 udpSrc, u16 udpDst, const std::vector<u8> &d) {
		InetStream::InputPacket in;
		in.srcAddr = addr[1 - to];
		in.srcPort = NetPort(udpSrc);
		in.dstAddr = addr[to];
		in.dstPort = NetPort(udpDst);
		in.data = d.data();
		in.size = d.size();
		in.srcHasEntry = entryFor[to];
		in.globalMappedPort = NetPort(realPort[to]);
		in.ownKey = hasOwnKey[to] ? key[to] : nullptr;
		return InetStream::Input(e[to], in);
	}

	void Deliver() {
		while (!queue.empty()) {
			const Datagram dg = queue.front();
			queue.pop_front();
			results.push_back(Offer(1 - dg.from, dg.udpSrc, dg.udpDst, dg.d));
		}
	}
};

static bool TestStreamStage() {
	{
		// The wire format, and a whole connection through it with both sides behind a mapped
		// port: the connect names the peer's real port, as GetConnectionStatus reports it.
		StreamNet n;
		n.realPort[0] = 40001;
		n.realPort[1] = 40002;
		int lb, ca, cb;
		EXPECT_EQ_INT(n.e[1].Attach(true, &lb), 0);
		EXPECT_EQ_INT(n.e[1].Bind(lb, 0, 12000, 3658), 0);
		EXPECT_EQ_INT(n.e[1].Listen(lb, 100), 0);
		EXPECT_EQ_INT(n.e[0].Attach(true, &ca), 0);
		EXPECT_EQ_INT(n.e[0].Connect(ca, n.addr[1], 12000, 40002), ERR_INPROGRESS);
		EXPECT_EQ_INT((int)n.sent.size(), 1);
		const StreamNet::Datagram &syn = n.sent[0];
		EXPECT_EQ_INT(syn.udpSrc, 40001);
		EXPECT_EQ_INT(syn.udpDst, 40002);
		// [0xFF][7][length BE][TCP header: 20 bytes + 20 of options]
		EXPECT_EQ_INT((int)syn.d.size(), 44);
		EXPECT_EQ_INT(syn.d[0], 0xFF);
		EXPECT_EQ_INT(syn.d[1], 7);
		EXPECT_EQ_INT(syn.d[2], 0);
		EXPECT_EQ_INT(syn.d[3], 40);
		EXPECT_EQ_INT((syn.d[6] << 8) | syn.d[7], 12000);
		EXPECT_EQ_INT(syn.d[4 + 13], TH_SYN);
		// th_sum is left zero.
		EXPECT_EQ_INT(syn.d[4 + 16], 0);
		EXPECT_EQ_INT(syn.d[4 + 17], 0);
		n.Deliver();
		EXPECT_TRUE(n.e[0].IsConnected(ca));
		EXPECT_EQ_INT(n.e[1].Accept(lb, &cb), 0);
		for (const InetStream::InputResult &r : n.results) {
			EXPECT_TRUE(r.verdict == InetStream::Verdict::TAKEN);
		}
		// The accepted block answers to the port the SYN came from.
		ConnInfo info;
		EXPECT_TRUE(n.e[1].GetInfo(cb, &info));
		EXPECT_EQ_INT(info.localUdpPort, 3658);
		EXPECT_EQ_INT(info.peerUdpPort, 40001);
		const u8 msg[5] = { 'h', 'e', 'l', 'l', 'o' };
		size_t moved;
		EXPECT_EQ_INT(n.e[1].Send(cb, msg, sizeof(msg), 0, &moved), 0);
		n.Deliver();
		u8 buf[16];
		EXPECT_EQ_INT(n.e[0].Recv(ca, buf, sizeof(buf), 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 5);
		EXPECT_TRUE(memcmp(buf, msg, 5) == 0);
	}
	{
		// What the stage passes on, in the firmware's order.
		StreamNet n;
		n.realPort[1] = 40002;
		int lb;
		EXPECT_EQ_INT(n.e[1].Attach(true, &lb), 0);
		EXPECT_EQ_INT(n.e[1].Bind(lb, 0, 12000, 0), 0);
		EXPECT_EQ_INT(n.e[1].Listen(lb, 5), 0);
		u8 synSeg[20];
		TcpPutHeader(synSeg, 50000, 12000, 0x1000, 0, 20, TH_SYN, 16384, 0);
		std::vector<u8> good = { 0xFF, 7, 0, 20 };
		good.insert(good.end(), synSeg, synSeg + 20);

		std::vector<u8> d = good;
		d[0] = 0x00;
		InetStream::InputResult r = n.Offer(1, 3658, 40002, d);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::NOT_0XFF);
		d = good;
		d[3] = 21;
		r = n.Offer(1, 3658, 40002, d);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::LENGTH);
		// A type-6 mode is not this stage's.
		d = good;
		d[1] = 3;
		r = n.Offer(1, 3658, 40002, d);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::MODE);
		// Any mode but 7 needs a registry entry for the sender...
		d = good;
		d[1] = 8;
		r = n.Offer(1, 3658, 40002, d);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::MODE_NEEDS_ENTRY);
		// ...and with one FUN_0001f1e4 opens it. These bytes were never sealed: mode 8 has no
		// MAC and decrypts to 12 bytes of nothing, the other two fail theirs. All pass on.
		n.entryFor[1] = true;
		r = n.Offer(1, 3658, 40002, d);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::LENGTH);
		for (u8 mode = 9; mode <= 10; mode++) {
			d[1] = mode;
			r = n.Offer(1, 3658, 40002, d);
			EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::CRYPTO_BAD_MAC);
		}
		// A sealed SYN is the listener's whatever its options: a block with neither flag
		// takes all four modes (FUN_00020450).
		for (u8 mode = 8; mode <= 10; mode++) {
			TcpPutHeader(synSeg, (u16)(50010 + mode), 12000, 0x3000, 0, 20, TH_SYN, 16384, 0);
			const u8 iv[8] = { 1, 2, 3, 4, 5, 6, 7, mode };
			d = { 0xFF, mode, 0, (u8)(20 + InetCrypto::Overhead(InetCrypto::ModeEncrypts(mode), InetCrypto::ModeHasMac(mode))) };
			InetCrypto::Seal(n.key[1], InetCrypto::ModeEncrypts(mode), InetCrypto::ModeHasMac(mode), iv, synSeg, 20, &d);
			const size_t before = n.sent.size();
			r = n.Offer(1, 3658, 40002, d);
			EXPECT_TRUE(r.verdict == InetStream::Verdict::TAKEN);
			EXPECT_EQ_INT(r.tcpSrcPort, 50010 + mode);
			EXPECT_EQ_INT((int)n.sent.size(), (int)before + 1);
			// With no own key (ioctl 0x802450c9 not run) nothing sealed opens.
			n.hasOwnKey[1] = false;
			r = n.Offer(1, 3658, 40002, d);
			EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::CRYPTO_NO_OWN_KEY);
			n.hasOwnKey[1] = true;
		}
		n.sent.clear();
		n.queue.clear();
		n.entryFor[1] = false;
		d = good;
		// Too short for a TCP header.
		d = { 0xFF, 7, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
		r = n.Offer(1, 3658, 40002, d);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::LENGTH);
		// No control block on that TCP port.
		d = good;
		d[6] = 0x12;
		r = n.Offer(1, 3658, 40002, d);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::STREAM_NO_TCPCB);
		EXPECT_EQ_INT(r.tcpSrcPort, 50000);
		// The right TCP port on a UDP port that is neither 3658 nor mapped to it.
		r = n.Offer(1, 3658, 40003, good);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::STREAM_UDP_PORT);
		EXPECT_TRUE(n.sent.empty());
		// On the mapped port it is the listener's, and the SYN is answered.
		r = n.Offer(1, 3658, 40002, good);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::TAKEN);
		EXPECT_EQ_INT((int)n.sent.size(), 1);
		EXPECT_EQ_INT(n.sent[0].d[4 + 13], TH_SYN | TH_ACK);
		EXPECT_EQ_INT(n.sent[0].udpSrc, 40002);
		// The compact form with no length field is taken too.
		std::vector<u8> compact = { 0xFF, 0x87 };
		TcpPutHeader(synSeg, 50001, 12000, 0x2000, 0, 20, TH_SYN, 16384, 0);
		compact.insert(compact.end(), synSeg, synSeg + 20);
		r = n.Offer(1, 3658, 40002, compact);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::TAKEN);
		EXPECT_EQ_INT((int)n.sent.size(), 2);
	}
	for (int combo = 1; combo <= 3; combo++) {
		// Sockets with a crypto option on both ends (PSP2i sets both): segments leave sealed
		// in mode 8, 9 or 10, nothing leaves for a peer with no registry entry, and no
		// datagram is larger than the interface takes (tcp_segsize, FUN_00026084).
		const bool encrypt = (combo & 1) != 0;
		const bool mac = (combo & 2) != 0;
		const u16 options = (encrypt ? SO_OPT_ENCRYPT : 0) | (mac ? SO_OPT_MAC : 0);
		const u8 mode = (u8)(7 + combo);
		const size_t overhead = InetCrypto::Overhead(encrypt, mac);
		StreamNet n;
		int lb, ca, cb;
		EXPECT_EQ_INT(n.e[1].Attach(true, &lb), 0);
		n.e[1].SetSockOptions(lb, options, 0);
		EXPECT_EQ_INT(n.e[1].Bind(lb, 0, 12000, 0), 0);
		EXPECT_EQ_INT(n.e[1].Listen(lb, 5), 0);
		EXPECT_EQ_INT(n.e[0].Attach(true, &ca), 0);
		n.e[0].SetSockOptions(ca, options, 0);
		EXPECT_EQ_INT(n.e[0].Connect(ca, n.addr[1], 12000, 0), ERR_INPROGRESS);
		EXPECT_TRUE(n.sent.empty());
		EXPECT_EQ_INT((int)n.refusedOut.size(), 1);
		EXPECT_TRUE(n.refusedOut[0] == InetStream::OutputVerdict::CRYPTO_NO_ENTRY);
		n.entryFor[0] = true;
		n.entryFor[1] = true;
		// The SYN is repeated when its timer runs out (12 ticks).
		for (int i = 0; i < 13 && n.sent.empty(); i++) {
			n.e[0].SlowTick();
		}
		EXPECT_EQ_INT((int)n.sent.size(), 1);
		// [0xFF][mode][length BE][IV][MAC][40 bytes of SYN]
		const std::vector<u8> syn = n.sent[0].d;
		EXPECT_EQ_INT((int)syn.size(), (int)(4 + overhead + 40));
		EXPECT_EQ_INT(syn[1], mode);
		EXPECT_EQ_INT((syn[2] << 8) | syn[3], (int)(overhead + 40));
		if (encrypt) {
			// The TCP ports are not readable on the wire.
			EXPECT_TRUE(((syn[4 + overhead + 2] << 8) | syn[4 + overhead + 3]) != 12000);
		} else {
			EXPECT_EQ_INT((syn[4 + overhead + 2] << 8) | syn[4 + overhead + 3], 12000);
		}
		n.Deliver();
		EXPECT_TRUE(n.e[0].IsConnected(ca));
		EXPECT_EQ_INT(n.e[1].Accept(lb, &cb), 0);
		EXPECT_FALSE(n.results.empty());
		for (const InetStream::InputResult &r : n.results) {
			EXPECT_TRUE(r.verdict == InetStream::Verdict::TAKEN);
			EXPECT_EQ_INT(r.mode, mode);
			EXPECT_EQ_INT(r.tcpDstPort == 12000 || r.tcpSrcPort == 12000, 1);
		}

		// 40000 bytes across, in full segments.
		std::vector<u8> data(40000);
		for (size_t i = 0; i < data.size(); i++) {
			data[i] = (u8)(i * 13 + (i >> 9));
		}
		std::vector<u8> got;
		size_t offered = 0;
		for (int round = 0; round < 400 && got.size() < data.size(); round++) {
			size_t moved = 0;
			if (offered < data.size()) {
				n.e[0].Send(ca, data.data() + offered, data.size() - offered, 0, &moved);
				offered += moved;
			}
			n.Deliver();
			u8 buf[4096];
			while (n.e[1].Recv(cb, buf, sizeof(buf), 0, &moved) == 0 && moved > 0) {
				got.insert(got.end(), buf, buf + moved);
			}
			n.Deliver();
			n.e[0].FastTick();
			n.e[1].FastTick();
			n.Deliver();
		}
		EXPECT_TRUE(got == data);
		size_t largest = 0;
		for (const StreamNet::Datagram &dg : n.sent) {
			EXPECT_EQ_INT(dg.d[1], mode);
			EXPECT_EQ_INT((dg.d[2] << 8) | dg.d[3], (int)dg.d.size() - 4);
			largest = std::max(largest, dg.d.size());
		}
		// A full segment fills the 1500-byte MTU exactly: IP 20, UDP 8, header 4, the crypto
		// fields, TCP 20 and timestamps 12, data.
		EXPECT_EQ_INT((int)largest, 1500 - 28);
		ConnInfo info;
		n.e[0].GetInfo(ca, &info);
		EXPECT_EQ_INT(info.segsz, (int)(1500 - 40 - 12 - 12 - overhead));

		// What such a block passes on. A plain segment, as a revision-2 build sends:
		u8 seg[20];
		TcpPutHeader(seg, 50000, 12000, 0x1000, 0, 20, TH_SYN, 16384, 0);
		std::vector<u8> plain = { 0xFF, 7, 0, 20 };
		plain.insert(plain.end(), seg, seg + 20);
		InetStream::InputResult r = n.Offer(1, 3658, 3658, plain);
		EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::STREAM_CRYPTO_POLICY);
		// One sealed with a lesser mode than the block asks for.
		if (combo == 3) {
			for (u8 lesser = 8; lesser <= 9; lesser++) {
				const u8 iv[8] = { 9, 9, 9, 9, 9, 9, 9, lesser };
				std::vector<u8> d = { 0xFF, lesser, 0, 28 };
				InetCrypto::Seal(n.key[1], lesser == 8, lesser == 9, iv, seg, 20, &d);
				r = n.Offer(1, 3658, 3658, d);
				EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::STREAM_CRYPTO_POLICY);
			}
		}
		if (mac) {
			// One of its own segments with a bit changed, and one sealed with the wrong key
			// (the sender's own instead of the receiver's).
			std::vector<u8> bad = syn;
			bad.back() ^= 0x10;
			r = n.Offer(1, 3658, 3658, bad);
			EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::CRYPTO_BAD_MAC);
			const u8 iv[8] = { 7, 7, 7, 7, 7, 7, 7, 7 };
			std::vector<u8> wrong = { 0xFF, mode, 0, (u8)(20 + overhead) };
			InetCrypto::Seal(n.key[0], encrypt, mac, iv, seg, 20, &wrong);
			r = n.Offer(1, 3658, 3658, wrong);
			EXPECT_TRUE(r.verdict == InetStream::Verdict::PASS && r.rule == InetDropRule::CRYPTO_BAD_MAC);
		}
		// The engine itself holds to the firmware's rule.
		int why = -1;
		EXPECT_FALSE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 7, seg, sizeof(seg), &why));
		EXPECT_EQ_INT(why, FRAMED_CRYPTO_MODE);
		EXPECT_FALSE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3659, 10, seg, sizeof(seg), &why));
		EXPECT_EQ_INT(why, FRAMED_UDP_PORT);
		EXPECT_FALSE(n.e[1].InputFramed(n.addr[0], 3658, n.addr[1], 3658, 10, seg, 19, &why));
		EXPECT_EQ_INT(why, FRAMED_SHORT);
	}
	{
		// An RST with no control block is TCP over IP on a PSP: there is no datagram for it.
		StreamNet n;
		u8 syn[20];
		TcpPutHeader(syn, 40000, PORT, 0x1000, 0, 20, TH_SYN, 16384, 0);
		n.e[1].Input(n.addr[0], n.addr[1], syn, sizeof(syn));
		EXPECT_TRUE(n.sent.empty());
		EXPECT_EQ_INT((int)n.refusedOut.size(), 1);
		EXPECT_TRUE(n.refusedOut[0] == InetStream::OutputVerdict::NOT_FRAMED);
	}
	return true;
}

// PSP2i sets SO_SNDBUF and SO_RCVBUF to 1 on its type-10 sockets (EBOOT FUN_08d9d78c). sbreserve
// (FUN_000056d4) has no lower bound, so sosend moves one byte at a time and the window is one
// byte: a byte crosses for each one the receiver has read.
static bool TestOneByteBuffers() {
	StreamNet n;
	int lb, ca, cb;
	EXPECT_EQ_INT(n.e[1].Attach(true, &lb), 0);
	EXPECT_EQ_INT(n.e[1].SetBufferSizes(lb, 1, 1), 0);
	EXPECT_EQ_INT(n.e[1].Bind(lb, 0, 12000, 0), 0);
	EXPECT_EQ_INT(n.e[1].Listen(lb, 5), 0);
	EXPECT_EQ_INT(n.e[0].Attach(true, &ca), 0);
	EXPECT_EQ_INT(n.e[0].SetBufferSizes(ca, 1, 1), 0);
	EXPECT_EQ_INT(n.e[0].Connect(ca, n.addr[1], 12000, 0), ERR_INPROGRESS);
	n.Deliver();
	EXPECT_TRUE(n.e[0].IsConnected(ca));
	EXPECT_EQ_INT(n.e[1].Accept(lb, &cb), 0);
	ConnInfo info;
	EXPECT_TRUE(n.e[0].GetInfo(ca, &info));
	EXPECT_EQ_INT(info.sndHiwat, 1);
	EXPECT_EQ_INT(info.rcvHiwat, 1);
	EXPECT_TRUE(n.e[1].GetInfo(cb, &info));
	EXPECT_EQ_INT(info.sndHiwat, 1);
	EXPECT_EQ_INT(info.rcvHiwat, 1);

	const u8 msg[4] = { 'p', 's', 'p', '2' };
	u8 got[4] = {};
	size_t offered = 0;
	size_t read = 0;
	for (int round = 0; round < 4; round++) {
		size_t moved = 0;
		// One byte is taken, and no more until it has been acknowledged.
		EXPECT_EQ_INT(n.e[0].Send(ca, msg + offered, sizeof(msg) - offered, 0, &moved), round == 3 ? 0 : ERR_WOULDBLOCK);
		EXPECT_EQ_INT((int)moved, 1);
		offered += moved;
		if (round < 3) {
			EXPECT_EQ_INT(n.e[0].Send(ca, msg + offered, sizeof(msg) - offered, 0, &moved), ERR_WOULDBLOCK);
			EXPECT_EQ_INT((int)moved, 0);
			EXPECT_FALSE(n.e[0].Writable(ca));
		}
		n.Deliver();
		EXPECT_TRUE(n.e[1].Readable(cb));
		EXPECT_EQ_INT(n.e[1].Recv(cb, got + read, sizeof(got) - read, 0, &moved), 0);
		EXPECT_EQ_INT((int)moved, 1);
		read += moved;
		// The read opens the window again, and the update acknowledges the byte.
		n.Deliver();
		EXPECT_TRUE(n.e[0].Writable(ca));
	}
	EXPECT_TRUE(memcmp(got, msg, 4) == 0);
	return true;
}

bool TestInetTcp() {
	RET(TestHandshake());
	RET(TestSegmentSize());
	RET(TestSimultaneousOpen());
	RET(TestTransfer());
	RET(TestRetransmit());
	RET(TestConnectTimeout());
	RET(TestSynCache());
	RET(TestKeepalive());
	RET(TestClose());
	RET(TestReset());
	RET(TestBacklog());
	RET(TestFramedSpecifics());
	RET(TestZeroWindow());
	RET(TestSegmentation());
	RET(TestReceiveFlags());
	RET(TestStreamStage());
	RET(TestOneByteBuffers());
	return true;
}
