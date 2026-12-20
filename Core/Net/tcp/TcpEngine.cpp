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

// The engine's public calls, the slice of the sockets layer TCP leans on, the pcb table and the
// SYN cache. Nothing here is ported source: it is written from what OFW 6.60 pspnet_inet.prx
// does, and each function names the firmware function it follows.

#include <algorithm>
#include <cstring>

#include "Core/Net/tcp/TcpEngine.h"
#include "Core/Net/tcp/TcpVar.h"

namespace InetTcp {

// --- Helpers ---

static void Wake(EngineState *s, Conn *c, int flags) {
	if (s->wakeup) {
		s->wakeup(c->id, flags);
	}
}

static u8 AddrByte(u32 addr, int i) {
	u8 b[4];
	memcpy(b, &addr, 4);
	return b[i];
}

static u32 MakeAddr(u8 a, u8 b, u8 c, u8 d) {
	const u8 bytes[4] = { a, b, c, d };
	u32 v;
	memcpy(&v, bytes, 4);
	return v;
}

bool AddrIsMulticast(u32 addr) {
	return (AddrByte(addr, 0) & 0xf0) == 0xe0;
}

// A destination the firmware routes through lo0: 127.x, or one of the console's own addresses.
bool AddrIsLoopback(const EngineState *s, u32 addr) {
	if (AddrByte(addr, 0) == 127) {
		return true;
	}
	return s->config.ifAddr != 0 && addr == s->config.ifAddr;
}

// in_localaddr (FUN_0001389c). subnetsarelocal is 1, so the test is the classful network of
// the interface address, not its subnet.
bool in_localaddr(const EngineState *s, u32 addr) {
	if (s->config.ifAddr == 0) {
		return false;
	}
	u32 mask;
	if (s->params.subnetsarelocal) {
		const u8 first = AddrByte(s->config.ifAddr, 0);
		if (first < 128) {
			mask = MakeAddr(255, 0, 0, 0);
		} else if (first < 192) {
			mask = MakeAddr(255, 255, 0, 0);
		} else {
			mask = MakeAddr(255, 255, 255, 0);
		}
	} else {
		mask = s->config.ifMask;
	}
	return (addr & mask) == (s->config.ifAddr & mask);
}

// The firmware takes these from sceNetRand. A generator of our own keeps a run repeatable.
u32 EngineRand(EngineState *s) {
	u32 x = s->rngState;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	s->rngState = x;
	return x;
}

Conn *ConnAlloc(EngineState *s) {
	for (auto &slot : s->conns) {
		if (!slot->used) {
			const int id = slot->id;
			*slot = Conn();
			slot->id = id;
			slot->used = true;
			return slot.get();
		}
	}
	s->conns.push_back(std::unique_ptr<Conn>(new Conn()));
	Conn *c = s->conns.back().get();
	c->id = (int)s->conns.size() - 1;
	c->used = true;
	return c;
}

Conn *ConnGet(EngineState *s, int id) {
	if (id < 0 || id >= (int)s->conns.size()) {
		return nullptr;
	}
	Conn *c = s->conns[id].get();
	return c->used ? c : nullptr;
}

// --- Socket buffers ---

// sbreserve (FUN_000056d4).
bool sbreserve(SockBuf *sb, u32 cc) {
	if (cc == 0 || cc > 0x38e38) {
		return false;
	}
	sb->sb_hiwat = cc;
	sb->sb_mbmax = std::min(cc * 2, SB_MAX);
	if (sb->sb_lowat > (s32)cc) {
		sb->sb_lowat = (s32)cc;
	}
	return true;
}

// soreserve (FUN_0000562c): receive low-water mark 1, send low-water mark 0x800.
int soreserve(Socket *so, u32 sndcc, u32 rcvcc) {
	if (!sbreserve(&so->so_snd, sndcc) || !sbreserve(&so->so_rcv, rcvcc)) {
		return ERR_NOBUFS;
	}
	if (so->so_rcv.sb_lowat == 0) {
		so->so_rcv.sb_lowat = 1;
	}
	if (so->so_snd.sb_lowat == 0) {
		so->so_snd.sb_lowat = MBUF_CLUSTER;
	}
	if (so->so_snd.sb_lowat > (s32)so->so_snd.sb_hiwat) {
		so->so_snd.sb_lowat = (s32)so->so_snd.sb_hiwat;
	}
	return 0;
}

// The receive buffer counts bytes only. The firmware also charges 0x100 per mbuf against
// sb_mbmax; how the WLAN driver chunks a received segment is not known, so that limit is not
// modelled and a flood of tiny segments closes the window later here than on a PSP.
void sbappend_rcv(SockBuf *sb, const u8 *data, size_t len) {
	sb->data.insert(sb->data.end(), data, data + len);
}

// sbappend (FUN_000063a4) of one mbuf from sosend. It is merged into the last mbuf when that
// one is not a cluster and has the room (sbcompress, assumed to be BSD's: FUN_0000594c was not
// read); otherwise it costs a new mbuf.
void sbappend_snd(SockBuf *sb, const u8 *data, size_t len, bool cluster) {
	sb->data.insert(sb->data.end(), data, data + len);
	if (!cluster && !sb->mbufs.empty()) {
		MbufRec &last = sb->mbufs.back();
		if (!last.cluster && last.len + len < MBUF_HDR_DATA) {
			last.len += (u32)len;
			return;
		}
	}
	sb->mbufs.push_back(MbufRec{ (u32)len, cluster });
	sb->sb_mbcnt += MBUF_SIZE + (cluster ? MBUF_CLUSTER : 0);
}

// sbdrop (FUN_00005b74).
void sbdrop_snd(SockBuf *sb, u32 len) {
	len = std::min(len, sb->cc());
	sb->data.erase(sb->data.begin(), sb->data.begin() + len);
	while (len > 0 && !sb->mbufs.empty()) {
		MbufRec &m = sb->mbufs.front();
		if (m.len > len) {
			m.len -= len;
			break;
		}
		len -= m.len;
		sb->sb_mbcnt -= MBUF_SIZE + (m.cluster ? MBUF_CLUSTER : 0);
		sb->mbufs.pop_front();
	}
}

void sbflush(SockBuf *sb) {
	sb->data.clear();
	sb->mbufs.clear();
	sb->sb_mbcnt = 0;
}

// --- Socket state ---

void sorwakeup(EngineState *s, Conn *c) {
	Wake(s, c, WAKE_READ);
}

void sowwakeup(EngineState *s, Conn *c) {
	Wake(s, c, WAKE_WRITE);
}

void sohasoutofband(EngineState *s, Conn *c) {
	Wake(s, c, WAKE_READ);
}

void soisconnecting(EngineState *s, Conn *c) {
	c->so.so_state &= ~(SS_ISCONNECTED | SS_ISDISCONNECTING);
	c->so.so_state |= SS_ISCONNECTING;
}

// Takes a socket off its listener's queue. Mirrors soqremque(so, 1) (FUN_00005520).
bool soqremque(EngineState *s, Conn *c) {
	Conn *head = ConnGet(s, c->so.so_head);
	if (!head) {
		return false;
	}
	auto it = std::find(head->so.so_q.begin(), head->so.so_q.end(), c->id);
	if (it == head->so.so_q.end()) {
		return false;
	}
	head->so.so_q.erase(it);
	c->so.so_head = -1;
	return true;
}

// soisconnected (FUN_00005224). A socket made by the SYN cache is queued on its listener when
// it is created (sonewconn with SS_ISCONNECTED), so only the wake-ups remain here.
void soisconnected(EngineState *s, Conn *c) {
	c->so.so_state &= ~(SS_ISCONNECTING | SS_ISDISCONNECTING);
	c->so.so_state |= SS_ISCONNECTED;
	Wake(s, c, WAKE_STATE | WAKE_READ | WAKE_WRITE);
}

void soisdisconnecting(EngineState *s, Conn *c) {
	c->so.so_state &= ~SS_ISCONNECTING;
	c->so.so_state |= SS_ISDISCONNECTING | SS_CANTRCVMORE | SS_CANTSENDMORE;
	Wake(s, c, WAKE_STATE | WAKE_READ | WAKE_WRITE);
}

void soisdisconnected(EngineState *s, Conn *c) {
	c->so.so_state &= ~(SS_ISCONNECTING | SS_ISCONNECTED | SS_ISDISCONNECTING);
	c->so.so_state |= SS_CANTRCVMORE | SS_CANTSENDMORE;
	Wake(s, c, WAKE_STATE | WAKE_READ | WAKE_WRITE);
}

void socantsendmore(EngineState *s, Conn *c) {
	c->so.so_state |= SS_CANTSENDMORE;
	sowwakeup(s, c);
}

void socantrcvmore(EngineState *s, Conn *c) {
	c->so.so_state |= SS_CANTRCVMORE;
	sorwakeup(s, c);
}

// sofree (FUN_00003144): a socket with no pcb and no descriptor goes away, unless it still
// waits on a listener's queue of completed connections.
void sofree(EngineState *s, Conn *c) {
	if (c->hasPcb || !(c->so.so_state & SS_NOFDREF)) {
		return;
	}
	if (c->so.so_head >= 0) {
		return;
	}
	c->used = false;
	c->so = Socket();
	c->tp = Tcpcb();
}

// sonewconn (FUN_00005308), as the SYN cache calls it. Refuses when the queue holds more than
// 3/2 of the backlog; the new socket takes the listener's options, linger and buffer sizes.
Conn *sonewconn(EngineState *s, Conn *head, u16 connstatus) {
	if ((int)head->so.so_q.size() > head->so.so_qlimit * 3 / 2) {
		return nullptr;
	}
	const int headId = head->id;
	Conn *c = ConnAlloc(s);
	head = ConnGet(s, headId);
	c->so.type10 = head->so.type10;
	c->so.so_options = head->so.so_options & ~SO_OPT_ACCEPTCONN;
	c->so.so_linger = head->so.so_linger;
	c->so.so_state = head->so.so_state | SS_NOFDREF;
	soreserve(&c->so, head->so.so_snd.sb_hiwat, head->so.so_rcv.sb_hiwat);
	c->so.so_head = headId;
	head->so.so_q.push_back(c->id);
	if (tcp_attach(s, c) != 0) {
		soqremque(s, c);
		c->used = false;
		return nullptr;
	}
	if (connstatus) {
		sorwakeup(s, head);
		Wake(s, head, WAKE_STATE);
		c->so.so_state |= connstatus;
	}
	return c;
}

// soabort (FUN_00003368): PRU_ABORT.
void soabort(EngineState *s, Conn *c) {
	if (c->hasPcb) {
		tcp_drop(s, c, ERR_CONNABORTED);
	}
}

// --- pcb table ---

Conn *in_pcblookup_connect(EngineState *s, u32 faddr, u16 fport, u32 laddr, u16 lport) {
	for (auto &slot : s->conns) {
		Conn *c = slot.get();
		if (c->used && c->hasPcb && c->inp.inp_fport == fport && c->inp.inp_lport == lport && c->inp.inp_faddr == faddr && c->inp.inp_laddr == laddr && faddr != 0) {
			return c;
		}
	}
	return nullptr;
}

// in_pcblookup_bind (FUN_00014a30): a bound, unconnected pcb on the port, the exact local
// address before the wildcard.
Conn *in_pcblookup_bind(EngineState *s, u32 laddr, u16 lport) {
	Conn *wild = nullptr;
	for (auto &slot : s->conns) {
		Conn *c = slot.get();
		if (!c->used || !c->hasPcb || c->inp.inp_lport != lport || c->inp.inp_faddr != 0) {
			continue;
		}
		if (c->inp.inp_laddr == laddr) {
			return c;
		}
		// A listener bound to no address sits on the interface's (in_pcbbind), and still takes
		// what the console sends itself over loopback.
		if (!wild && (c->inp.inp_laddr == 0 || (AddrByte(laddr, 0) == 127 && c->inp.inp_laddr == s->config.ifAddr))) {
			wild = c;
		}
	}
	return wild;
}

// in_pcbbind (FUN_000142bc). The anonymous range is BSD's 49152..65535 counting down; the
// firmware's own bounds were not read.
int in_pcbbind(EngineState *s, Conn *c, u32 addr, u16 port) {
	if (c->inp.inp_lport != 0 || c->inp.inp_laddr != 0) {
		return ERR_INVAL;
	}
	if (addr != 0 && s->config.ifAddr != 0 && !AddrIsLoopback(s, addr)) {
		return ERR_ADDRNOTAVAIL;
	}
	// Unlike the firmware, which keeps INADDR_ANY here: a socket bound to no address is bound to
	// the interface's, so no listener is open on every address.
	if (addr == 0) {
		addr = s->config.ifAddr;
	}
	if (port != 0) {
		const bool reuse = (c->so.so_options & (SO_OPT_REUSEADDR | SO_OPT_REUSEPORT)) != 0;
		for (auto &slot : s->conns) {
			Conn *o = slot.get();
			if (o == c || !o->used || !o->hasPcb || o->inp.inp_lport != port) {
				continue;
			}
			// Addresses are compared only when this socket asked to share.
			if (reuse && o->inp.inp_laddr != 0 && addr != 0 && o->inp.inp_laddr != addr) {
				continue;
			}
			if (!(c->so.so_options & SO_OPT_REUSEPORT) || !(o->so.so_options & SO_OPT_REUSEPORT)) {
				return ERR_ADDRINUSE;
			}
		}
	} else {
		int tries = 0;
		for (;;) {
			if (s->anonPort <= 49152) {
				s->anonPort = 65535;
			} else {
				s->anonPort--;
			}
			bool taken = false;
			for (auto &slot : s->conns) {
				Conn *o = slot.get();
				if (o->used && o->hasPcb && o->inp.inp_lport == s->anonPort) {
					taken = true;
					break;
				}
			}
			if (!taken) {
				break;
			}
			if (++tries > 65535 - 49152) {
				return ERR_WOULDBLOCK;
			}
		}
		port = s->anonPort;
	}
	c->inp.inp_laddr = addr;
	c->inp.inp_lport = port;
	return 0;
}

// in_pcbconnect (FUN_00014510).
int in_pcbconnect(EngineState *s, Conn *c, u32 addr, u16 port) {
	if (port == 0) {
		return ERR_ADDRNOTAVAIL;
	}
	// A connect to INADDR_ANY goes to the console itself: the firmware swaps in the address of
	// the first interface on its list. PSP2i's host reaches its own party server this way
	// ("TSocketStream( 0.0.0.0 12000 )").
	if (addr == 0) {
		addr = s->config.ifAddr;
		if (addr == 0) {
			return ERR_ADDRNOTAVAIL;
		}
	}
	u32 laddr = c->inp.inp_laddr;
	if (laddr == 0) {
		// The source is the address of the interface the route leaves by.
		if (AddrByte(addr, 0) == 127) {
			laddr = MakeAddr(127, 0, 0, 1);
		} else {
			laddr = s->config.ifAddr;
		}
	}
	if (in_pcblookup_connect(s, addr, port, laddr, c->inp.inp_lport)) {
		return ERR_ADDRINUSE;
	}
	c->inp.inp_laddr = laddr;
	c->inp.inp_faddr = addr;
	c->inp.inp_fport = port;
	return 0;
}

// --- SYN cache (NetBSD 1.5's, with the UDP port Sony added) ---
//
// Written from the firmware: syn_cache_add FUN_0002478c, syn_cache_get FUN_00023b94,
// syn_cache_respond FUN_00024c54, syn_cache_timer FUN_000235dc, syn_cache_reset FUN_00024264,
// syn_cache_cleanup FUN_00023a2c. The hash buckets are not modelled: the cache limit of 10255
// and the bucket limit of 105 only decide which old entry a flood evicts.

static SynCacheEntry *syn_cache_lookup(EngineState *s, const Segment *seg) {
	for (auto &sc : s->synCache) {
		if (sc.src == seg->src && sc.dst == seg->dst && sc.sport == seg->sport && sc.dport == seg->dport) {
			return &sc;
		}
	}
	return nullptr;
}

static void syn_cache_timer_arm(EngineState *s, SynCacheEntry *sc) {
	// TCPTV_SRTTDFLT is 6 ticks here.
	sc->rxtcur = (s16)TcpRangeSet(s->params.rttdflt * PR_SLOWHZ * s->params.backoff[sc->rxtshift], TCPTV_MIN, TCPTV_REXMTMAX);
	sc->rexmtDeadline = s->slowTicks + sc->rxtcur;
}

// The SYN-ACK. tcp_output never sends one. Framing follows the listener's flags as they are
// now, the window is not scaled, and timestamps and scaling go out only if the peer offered.
static int syn_cache_respond(EngineState *s, SynCacheEntry *sc) {
	Conn *listener = ConnGet(s, sc->listener);
	u8 buf[TCP_HDR_SIZE + MAX_TCPOPTLEN];
	int optlen = 0;
	u8 *opt = buf + TCP_HDR_SIZE;
	opt[optlen++] = TCPOPT_MAXSEG;
	opt[optlen++] = TCPOLEN_MAXSEG;
	opt[optlen++] = (u8)(sc->ourMss >> 8);
	opt[optlen++] = (u8)sc->ourMss;
	if (sc->scaling) {
		opt[optlen++] = TCPOPT_NOP;
		opt[optlen++] = TCPOPT_WINDOW;
		opt[optlen++] = TCPOLEN_WINDOW;
		opt[optlen++] = sc->request_r_scale;
	}
	if (sc->timestamps) {
		const u32 words[3] = { TCPOPT_TSTAMP_HDR, s->tcp_now, sc->timestamp };
		for (u32 w : words) {
			opt[optlen++] = (u8)(w >> 24);
			opt[optlen++] = (u8)(w >> 16);
			opt[optlen++] = (u8)(w >> 8);
			opt[optlen++] = (u8)w;
		}
	}
	TcpPutHeader(buf, sc->dport, sc->sport, sc->iss, sc->irs + 1, TCP_HDR_SIZE + optlen, TH_SYN | TH_ACK, (u16)sc->peerWin, 0);
	u32 tflags = 0;
	u16 udpSrc = 0;
	if (listener && listener->hasPcb) {
		tflags = listener->tp.t_flags & (TF_FRAMED | TF_ENCRYPT | TF_MAC);
		udpSrc = listener->tp.t_udp_lport;
	}
	return TcpTransmit(s, -1, sc->dst, sc->src, tflags, udpSrc, sc->udpSrcPort, buf, TCP_HDR_SIZE + optlen);
}

void syn_cache_add(EngineState *s, Conn *listener, const Segment *seg, const u8 *optp, int optlen) {
	Tcpcb tb;
	TcpOptInfo oi;
	if (optp) {
		tb.t_flags = s->params.do_rfc1323 ? (TF_REQ_SCALE | TF_REQ_TSTMP) : 0;
		tcp_dooptions(s, &tb, optp, optlen, seg->flags, &oi);
	}

	// A repeated SYN gets the SYN-ACK again at once. The retransmit timer is left alone.
	if (SynCacheEntry *old = syn_cache_lookup(s, seg)) {
		old->timestamp = tb.ts_recent;
		syn_cache_respond(s, old);
		return;
	}

	if ((int)s->synCache.size() >= s->params.syn_cache_limit) {
		s->synCache.erase(s->synCache.begin());
		s->statSynCacheDropped++;
	}

	SynCacheEntry sc{};
	sc.src = seg->src;
	sc.dst = seg->dst;
	sc.sport = seg->sport;
	sc.dport = seg->dport;
	sc.udpSrcPort = seg->udpSrcPort;
	sc.listener = listener->id;
	sc.irs = seg->seq;
	sc.iss = tcp_new_iss(s, 0);
	sc.peerMss = oi.maxseg;
	sc.ourMss = (u16)tcp_mss_to_advertise(s, seg->src, listener->tp.t_usermss);
	const s32 space = listener->so.so_rcv.space();
	sc.peerWin = (u32)std::min(std::max(space, (s32)0), (s32)TCP_MAXWIN);
	sc.timestamps = s->params.do_rfc1323 && (tb.t_flags & TF_RCVD_TSTMP);
	sc.timestamp = tb.ts_recent;
	if ((tb.t_flags & (TF_RCVD_SCALE | TF_REQ_SCALE)) == (TF_RCVD_SCALE | TF_REQ_SCALE)) {
		sc.scaling = true;
		sc.requested_s_scale = tb.requested_s_scale;
		sc.request_r_scale = 0;
		while (sc.request_r_scale < TCP_MAX_WINSHIFT && (TCP_MAXWIN << sc.request_r_scale) < listener->so.so_rcv.sb_hiwat) {
			sc.request_r_scale++;
		}
	}
	if (syn_cache_respond(s, &sc) != 0) {
		s->statSynCacheDropped++;
		return;
	}
	sc.rxtshift = 0;
	sc.rxttot = 0;
	syn_cache_timer_arm(s, &sc);
	s->synCache.push_back(sc);
}

static void syn_cache_remove(EngineState *s, SynCacheEntry *sc) {
	s->synCache.erase(s->synCache.begin() + (sc - s->synCache.data()));
}

Conn *syn_cache_get(EngineState *s, Conn *listener, const Segment *seg) {
	SynCacheEntry *found = syn_cache_lookup(s, seg);
	if (!found) {
		return nullptr;
	}
	// The ACK has to be for our SYN and the segment inside the window we offered.
	if (seg->ack != found->iss + 1 || SEQ_LEQ(seg->seq, found->irs) || SEQ_GT(seg->seq, found->irs + 1 + found->peerWin)) {
		syn_cache_respond(s, found);
		return listener;
	}
	const SynCacheEntry sc = *found;
	syn_cache_remove(s, found);

	const int listenerId = listener->id;
	Conn *c = sonewconn(s, listener, SS_ISCONNECTED);
	listener = ConnGet(s, listenerId);
	if (c) {
		c->inp.inp_laddr = sc.dst;
		c->inp.inp_lport = sc.dport;
		if (in_pcbconnect(s, c, sc.src, sc.sport) != 0) {
			soqremque(s, c);
			c->so.so_state |= SS_NOFDREF;
			tcp_close(s, c);
			c = nullptr;
		}
	}
	if (!c) {
		// Accept queue full. This RST has no control block behind it, so it leaves as TCP over
		// IP even when the SYN came framed.
		tcp_respond(s, nullptr, seg, seg->seq + seg->len, 0, TH_RST | TH_ACK);
		return listener;
	}

	Tcpcb *tp = &c->tp;
	tp->t_udp_lport = listener->tp.t_udp_lport;
	tp->t_flags |= listener->tp.t_flags & (TF_FRAMED | TF_ENCRYPT | TF_MAC);
	tp->t_udp_fport = sc.udpSrcPort;
	if (sc.scaling) {
		tp->requested_s_scale = sc.requested_s_scale;
		tp->request_r_scale = sc.request_r_scale;
		tp->snd_scale = sc.requested_s_scale;
		tp->rcv_scale = sc.request_r_scale;
		tp->t_flags |= TF_RCVD_SCALE;
	}
	if (sc.timestamps) {
		tp->t_flags |= TF_RCVD_TSTMP;
	}
	tp->t_template = true;
	tp->t_state = TCPS_SYN_RECEIVED;
	tp->iss = sc.iss;
	tp->irs = sc.irs;
	tcp_sendseqinit(tp);
	tcp_rcvseqinit(tp);
	tp->t_timer[TCPT_KEEP] = s->slowTicks + TCPTV_KEEP_INIT;
	tp->t_ourmss = sc.ourMss;
	tcp_mss_from_peer(s, c, sc.peerMss);
	// One segment if the SYN-ACK had to be repeated, else the initial window.
	if (sc.rxtshift) {
		tp->snd_cwnd = tp->t_peermss;
	} else {
		tp->snd_cwnd = tcp_initial_window(s, tp->t_peermss);
	}
	// The SYN-ACK already went out.
	tp->snd_nxt = tp->snd_max = tp->iss + 1;
	tp->t_timer[TCPT_REXMT] = s->slowTicks + tp->t_rxtcur;
	if (sc.peerWin > 0 && SEQ_GT(tp->rcv_nxt + sc.peerWin, tp->rcv_adv)) {
		tp->rcv_adv = tp->rcv_nxt + sc.peerWin;
	}
	tp->last_ack_sent = tp->rcv_nxt;
	tp->snd_wl1 = sc.irs;
	tp->rcv_up = sc.irs + 1;
	return c;
}

void syn_cache_reset(EngineState *s, const Segment *seg) {
	SynCacheEntry *sc = syn_cache_lookup(s, seg);
	if (!sc) {
		return;
	}
	if (SEQ_LT(seg->seq, sc->irs) || SEQ_GT(seg->seq, sc->irs + 1)) {
		return;
	}
	syn_cache_remove(s, sc);
}

// Resends each due SYN-ACK with the next backoff, and gives an entry up once its waits add up
// to the connect timeout of 150 ticks: sent at 0, again after 6, 18, 42 and 90 ticks, gone at
// 186.
void syn_cache_timer(EngineState *s) {
	for (size_t i = 0; i < s->synCache.size();) {
		SynCacheEntry *sc = &s->synCache[i];
		if (s->slowTicks < sc->rexmtDeadline) {
			i++;
			continue;
		}
		sc->rxttot += sc->rxtcur;
		if (sc->rxttot >= TCPTV_KEEP_INIT) {
			s->synCache.erase(s->synCache.begin() + i);
			continue;
		}
		syn_cache_respond(s, sc);
		sc = &s->synCache[i];
		if (sc->rxtshift < TCP_MAXRXTSHIFT) {
			sc->rxtshift++;
		}
		syn_cache_timer_arm(s, sc);
		i++;
	}
}

void syn_cache_cleanup(EngineState *s, int listener) {
	s->synCache.erase(std::remove_if(s->synCache.begin(), s->synCache.end(), [listener](const SynCacheEntry &sc) {
		return sc.listener == listener;
	}), s->synCache.end());
}

// --- Engine ---

Engine::Engine() : s_(new EngineState()) {}
Engine::~Engine() {}

void Engine::SetConfig(const Config &config) {
	s_->config = config;
}

void Engine::SetOutput(OutputFunc func) {
	s_->output = func;
}

void Engine::SetWakeup(WakeFunc func) {
	s_->wakeup = func;
}

void Engine::Seed(u32 seed) {
	s_->rngState = seed ? seed : 0x2545f491;
}

u32 Engine::Now() const {
	return s_->slowTicks;
}

void Engine::Reset() {
	const Config config = s_->config;
	OutputFunc output = s_->output;
	WakeFunc wakeup = s_->wakeup;
	const u32 rng = s_->rngState;
	s_.reset(new EngineState());
	s_->config = config;
	s_->output = output;
	s_->wakeup = wakeup;
	s_->rngState = rng;
}

int Engine::Attach(bool framed, int *conn) {
	EngineState *s = s_.get();
	Conn *c = ConnAlloc(s);
	c->so.type10 = framed;
	const int err = tcp_attach(s, c);
	if (err != 0) {
		c->used = false;
		return err;
	}
	*conn = c->id;
	return 0;
}

// tcp_usrreq (FUN_00028358) case 2.
int Engine::Bind(int conn, u32 addr, u16 port, u16 udpPort) {
	EngineState *s = s_.get();
	Conn *c = ConnGet(s, conn);
	if (!c || !c->hasPcb) {
		return ERR_INVAL;
	}
	const int err = in_pcbbind(s, c, addr, port);
	if (err == 0 && c->so.type10) {
		c->tp.t_udp_lport = udpPort ? udpPort : DEFAULT_UDP_PORT;
	}
	return err;
}

static void SetFramedFlags(Conn *c) {
	Tcpcb *tp = &c->tp;
	if (tp->t_udp_lport == 0) {
		tp->t_udp_lport = DEFAULT_UDP_PORT;
	}
	tp->t_flags |= TF_FRAMED;
	if (c->so.so_options & SO_OPT_ENCRYPT) {
		tp->t_flags |= TF_ENCRYPT;
	}
	if (c->so.so_options & SO_OPT_MAC) {
		tp->t_flags |= TF_MAC;
	}
}

// solisten (FUN_00004ee4) and tcp_usrreq case 3.
int Engine::Listen(int conn, int backlog) {
	EngineState *s = s_.get();
	Conn *c = ConnGet(s, conn);
	if (!c || !c->hasPcb) {
		return ERR_INVAL;
	}
	if (c->inp.inp_lport == 0) {
		const int err = in_pcbbind(s, c, 0, 0);
		if (err != 0) {
			return err;
		}
	}
	if (c->so.type10) {
		SetFramedFlags(c);
	}
	c->tp.t_state = TCPS_LISTEN;
	if (backlog < 0) {
		backlog = 0;
	}
	if (c->so.so_q.empty()) {
		c->so.so_options |= SO_OPT_ACCEPTCONN;
	}
	c->so.so_qlimit = (s16)std::min(backlog, s->params.somaxconn);
	return 0;
}

// sceNetInetConnect (FUN_000069b4), soconnect (FUN_00005028) and tcp_usrreq case 4.
int Engine::Connect(int conn, u32 addr, u16 port, u16 udpPort) {
	EngineState *s = s_.get();
	Conn *c = ConnGet(s, conn);
	if (!c) {
		return ERR_INVAL;
	}
	if (c->so.so_state & SS_ISCONNECTING) {
		return ERR_ALREADY;
	}
	if (c->so.so_options & SO_OPT_ACCEPTCONN) {
		return ERR_OPNOTSUPP;
	}
	if (c->so.so_state & (SS_ISCONNECTED | SS_ISCONNECTING)) {
		return ERR_ISCONN;
	}
	if (!c->hasPcb) {
		return ERR_INVAL;
	}
	Tcpcb *tp = &c->tp;
	if (c->inp.inp_lport == 0) {
		const int err = in_pcbbind(s, c, 0, 0);
		if (err != 0) {
			return err;
		}
	}
	const int err = in_pcbconnect(s, c, addr, port);
	if (err != 0) {
		return err;
	}
	if (c->so.type10) {
		SetFramedFlags(c);
		tp->t_udp_fport = udpPort ? udpPort : DEFAULT_UDP_PORT;
	}
	tp->t_template = true;
	// The window scale to ask for: the smallest that lets 16 bits cover the receive buffer.
	while (tp->request_r_scale < TCP_MAX_WINSHIFT && (TCP_MAXWIN << tp->request_r_scale) < c->so.so_rcv.sb_hiwat) {
		tp->request_r_scale++;
	}
	soisconnecting(s, c);
	tp->t_state = TCPS_SYN_SENT;
	tp->t_timer[TCPT_KEEP] = s->slowTicks + TCPTV_KEEP_INIT;
	tp->iss = tcp_new_iss(s, 0);
	tcp_sendseqinit(tp);
	const int oerr = tcp_output(s, c);
	if (oerr != 0) {
		return oerr;
	}
	return ERR_INPROGRESS;
}

// sceNetInetAccept (FUN_000066dc) and soaccept (FUN_00004f9c).
int Engine::Accept(int conn, int *newConn) {
	EngineState *s = s_.get();
	Conn *head = ConnGet(s, conn);
	if (!head) {
		return ERR_INVAL;
	}
	if (!(head->so.so_options & SO_OPT_ACCEPTCONN)) {
		return ERR_INVAL;
	}
	if (head->so.so_q.empty()) {
		if (head->so.so_error) {
			const int err = head->so.so_error;
			head->so.so_error = 0;
			return err;
		}
		if (head->so.so_state & SS_CANTRCVMORE) {
			return ERR_CONNABORTED;
		}
		return ERR_WOULDBLOCK;
	}
	Conn *c = ConnGet(s, head->so.so_q.front());
	head->so.so_q.pop_front();
	c->so.so_head = -1;
	c->so.so_state &= ~SS_NOFDREF;
	if (!c->hasPcb) {
		// The peer reset it while it waited. tcp_usrreq answers any request on a socket with
		// no pcb with EINVAL.
		c->so.so_state |= SS_NOFDREF;
		sofree(s, c);
		return ERR_INVAL;
	}
	*newConn = c->id;
	return 0;
}

// sosend (FUN_00003420) for a stream. One PRU_SEND per mbuf: 0x800 bytes in a cluster when at
// least 0x1bd bytes remain and the buffer has 0x800 free, otherwise at most 0xd0.
int Engine::Send(int conn, const u8 *data, size_t len, int flags, size_t *sent) {
	EngineState *s = s_.get();
	*sent = 0;
	Conn *c = ConnGet(s, conn);
	if (!c) {
		return ERR_INVAL;
	}
	Socket *so = &c->so;
	s32 resid = (s32)len;
	const bool oob = (flags & MSG_FLAG_OOB) != 0;
	do {
		if (so->so_state & SS_CANTSENDMORE) {
			return ERR_PIPE;
		}
		if (so->so_error) {
			const int err = so->so_error;
			so->so_error = 0;
			return err;
		}
		if (!(so->so_state & SS_ISCONNECTED)) {
			return ERR_NOTCONN;
		}
		s32 space = so->so_snd.space();
		if (oob) {
			space += 1024;
		}
		if (space < resid && space < so->so_snd.sb_lowat) {
			return ERR_WOULDBLOCK;
		}
		do {
			u32 chunk;
			bool cluster = false;
			if (resid >= (s32)MBUF_MINCLSIZE && space >= (s32)MBUF_CLUSTER) {
				chunk = std::min((u32)resid, MBUF_CLUSTER);
				cluster = true;
			} else {
				chunk = std::min(std::min((u32)resid, MBUF_HDR_DATA), (u32)std::max(space, (s32)0));
			}
			space -= chunk;
			resid -= chunk;
			if (so->so_state & SS_CANTSENDMORE) {
				return ERR_PIPE;
			}
			if (!c->hasPcb) {
				return ERR_INVAL;
			}
			if (resid > 0) {
				so->so_state |= SS_MORETOCOME;
			}
			int err = 0;
			Tcpcb *tp = &c->tp;
			if (oob) {
				// PRU_SENDOOB (tcp_usrreq case 0xe).
				if (so->so_snd.space() < -512) {
					err = ERR_NOBUFS;
				} else {
					sbappend_snd(&so->so_snd, data + *sent, chunk, cluster);
					tp->snd_up = tp->snd_una + so->so_snd.cc();
					tp->t_force = 1;
					err = tcp_output(s, c);
					tp->t_force = 0;
				}
			} else {
				sbappend_snd(&so->so_snd, data + *sent, chunk, cluster);
				err = tcp_output(s, c);
			}
			so->so_state &= ~SS_MORETOCOME;
			if (err != 0) {
				return err;
			}
			*sent += chunk;
		} while (resid > 0 && space > 0);
	} while (resid > 0);
	return 0;
}

// soreceive (FUN_00003afc) for a stream, and PRU_RCVOOB (tcp_usrreq case 0xd).
int Engine::Recv(int conn, u8 *data, size_t len, int flags, size_t *got) {
	EngineState *s = s_.get();
	*got = 0;
	Conn *c = ConnGet(s, conn);
	if (!c) {
		return ERR_INVAL;
	}
	Socket *so = &c->so;
	if (flags & MSG_FLAG_OOB) {
		if (!c->hasPcb) {
			return ERR_INVAL;
		}
		Tcpcb *tp = &c->tp;
		if ((so->so_oobmark == 0 && !(so->so_state & SS_RCVATMARK)) || (so->so_options & SO_OPT_OOBINLINE) || (tp->t_oobflags & TCPOOB_HADDATA)) {
			return ERR_INVAL;
		}
		if (!(tp->t_oobflags & TCPOOB_HAVEDATA)) {
			return ERR_WOULDBLOCK;
		}
		if (len > 0) {
			data[0] = tp->t_iobc;
			*got = 1;
		}
		if (!(flags & MSG_FLAG_PEEK)) {
			tp->t_oobflags ^= TCPOOB_HAVEDATA | TCPOOB_HADDATA;
		}
		return 0;
	}

	const u32 cc = so->so_rcv.cc();
	const bool waitAll = (flags & MSG_FLAG_WAITALL) && len <= so->so_rcv.sb_hiwat;
	if (cc == 0 || (cc < len && (cc < (u32)so->so_rcv.sb_lowat || waitAll))) {
		bool block = true;
		if (so->so_error) {
			if (cc == 0) {
				const int err = so->so_error;
				if (!(flags & MSG_FLAG_PEEK)) {
					so->so_error = 0;
				}
				return err;
			}
			block = false;
		} else if (so->so_state & SS_CANTRCVMORE) {
			if (cc == 0) {
				return 0;
			}
			block = false;
		} else if (!(so->so_state & (SS_ISCONNECTED | SS_ISCONNECTING))) {
			return ERR_NOTCONN;
		} else if (len == 0) {
			return 0;
		}
		if (block) {
			return ERR_WOULDBLOCK;
		}
	}

	size_t n = std::min(len, (size_t)cc);
	// A read stops at the out-of-band mark.
	if (so->so_oobmark != 0 && n > so->so_oobmark) {
		n = so->so_oobmark;
	}
	if (n > 0 && !(flags & MSG_FLAG_PEEK)) {
		so->so_state &= ~SS_RCVATMARK;
	}
	std::copy(so->so_rcv.data.begin(), so->so_rcv.data.begin() + n, data);
	*got = n;
	if (!(flags & MSG_FLAG_PEEK)) {
		so->so_rcv.data.erase(so->so_rcv.data.begin(), so->so_rcv.data.begin() + n);
		if (so->so_oobmark != 0) {
			so->so_oobmark -= (u32)n;
			if (so->so_oobmark == 0) {
				so->so_state |= SS_RCVATMARK;
			}
		}
		// PRU_RCVD: the window may have opened enough to tell the peer.
		if (n > 0 && c->hasPcb) {
			tcp_output(s, c);
		}
	}
	return 0;
}

// soshutdown (FUN_000050ec).
int Engine::Shutdown(int conn, int how) {
	EngineState *s = s_.get();
	Conn *c = ConnGet(s, conn);
	if (!c || how < 0 || how > 2) {
		return ERR_INVAL;
	}
	if (how == 0 || how == 2) {
		// sorflush
		socantrcvmore(s, c);
		c->so.so_rcv.data.clear();
	}
	if (how == 1 || how == 2) {
		if (!c->hasPcb) {
			return ERR_INVAL;
		}
		socantsendmore(s, c);
		Conn *left = tcp_usrclosed(s, c);
		if (left) {
			return tcp_output(s, left);
		}
	}
	return 0;
}

// soclose (FUN_000031d8), up to the linger sleep.
int Engine::CloseBegin(int conn) {
	EngineState *s = s_.get();
	Conn *c = ConnGet(s, conn);
	if (!c) {
		return ERR_INVAL;
	}
	if (c->so.so_options & SO_OPT_ACCEPTCONN) {
		while (!c->so.so_q.empty()) {
			Conn *q = ConnGet(s, c->so.so_q.front());
			c->so.so_q.pop_front();
			if (q) {
				q->so.so_head = -1;
				soabort(s, q);
				sofree(s, q);
			}
		}
	}
	if (c->hasPcb && (c->so.so_state & SS_ISCONNECTED) && !(c->so.so_state & SS_ISDISCONNECTING)) {
		// sodisconnect: PRU_DISCONNECT
		tcp_disconnect(s, c);
	}
	return 0;
}

bool Engine::IsLingering(int conn) const {
	const Conn *c = ConnGet(s_.get(), conn);
	if (!c || !c->hasPcb) {
		return false;
	}
	return (c->so.so_options & SO_OPT_LINGER) && c->so.so_linger != 0 && (c->so.so_state & SS_ISCONNECTED);
}

// The rest of soclose: PRU_DETACH, which the firmware runs as tcp_disconnect, then the
// descriptor is gone.
int Engine::CloseFinish(int conn) {
	EngineState *s = s_.get();
	Conn *c = ConnGet(s, conn);
	if (!c) {
		return ERR_INVAL;
	}
	if (c->hasPcb) {
		tcp_disconnect(s, c);
	}
	if (c->used) {
		c->so.so_state |= SS_NOFDREF;
		sofree(s, c);
	}
	return 0;
}

int Engine::Close(int conn) {
	const int err = CloseBegin(conn);
	if (err != 0) {
		return err;
	}
	return CloseFinish(conn);
}

int Engine::Abort(int conn) {
	EngineState *s = s_.get();
	Conn *c = ConnGet(s, conn);
	if (!c) {
		return ERR_INVAL;
	}
	soabort(s, c);
	return Close(conn);
}

void Engine::SetSockOptions(int conn, u16 setBits, u16 clearBits) {
	Conn *c = ConnGet(s_.get(), conn);
	if (c) {
		c->so.so_options = (c->so.so_options & ~clearBits) | setBits;
	}
}

void Engine::SetLinger(int conn, bool on, int time) {
	Conn *c = ConnGet(s_.get(), conn);
	if (!c) {
		return;
	}
	if (on) {
		c->so.so_options |= SO_OPT_LINGER;
	} else {
		c->so.so_options &= ~SO_OPT_LINGER;
	}
	c->so.so_linger = time;
}

int Engine::SetBufferSizes(int conn, int sndBuf, int rcvBuf) {
	Conn *c = ConnGet(s_.get(), conn);
	if (!c) {
		return ERR_INVAL;
	}
	if (sndBuf > 0 && !sbreserve(&c->so.so_snd, (u32)sndBuf)) {
		return ERR_NOBUFS;
	}
	if (rcvBuf > 0 && !sbreserve(&c->so.so_rcv, (u32)rcvBuf)) {
		return ERR_NOBUFS;
	}
	return 0;
}

// tcp_ctloutput (FUN_000289b0).
int Engine::SetTcpOption(int conn, int name, int value) {
	Conn *c = ConnGet(s_.get(), conn);
	if (!c || !c->hasPcb) {
		return ERR_INVAL;
	}
	Tcpcb *tp = &c->tp;
	switch (name) {
	case TCP_OPT_NODELAY:
		if (value) {
			tp->t_flags |= TF_NODELAY;
		} else {
			tp->t_flags &= ~TF_NODELAY;
		}
		return 0;
	case TCP_OPT_MAXSEG:
		if (value > 0 && value <= tp->t_peermss) {
			tp->t_peermss = (u16)value;
			return 0;
		}
		return ERR_INVAL;
	case 3:
		tp->t_usermss = (u16)value;
		return 0;
	default:
		return ERR_NOPROTOOPT;
	}
}

int Engine::GetTcpOption(int conn, int name, int *value) const {
	const Conn *c = ConnGet(s_.get(), conn);
	if (!c || !c->hasPcb) {
		return ERR_INVAL;
	}
	switch (name) {
	case TCP_OPT_NODELAY:
		*value = c->tp.t_flags & TF_NODELAY;
		return 0;
	case TCP_OPT_MAXSEG:
		*value = c->tp.t_peermss;
		return 0;
	case 3:
		*value = c->tp.t_usermss;
		return 0;
	default:
		return ERR_NOPROTOOPT;
	}
}

bool Engine::Readable(int conn) const {
	const Conn *c = ConnGet(s_.get(), conn);
	if (!c) {
		return false;
	}
	const Socket &so = c->so;
	return (s32)so.so_rcv.cc() >= so.so_rcv.sb_lowat || (so.so_state & SS_CANTRCVMORE) || !so.so_q.empty() || so.so_error;
}

bool Engine::Writable(int conn) const {
	const Conn *c = ConnGet(s_.get(), conn);
	if (!c) {
		return false;
	}
	const Socket &so = c->so;
	return (so.so_snd.space() >= so.so_snd.sb_lowat && (so.so_state & SS_ISCONNECTED)) || (so.so_state & SS_CANTSENDMORE) || so.so_error;
}

bool Engine::IsConnected(int conn) const {
	const Conn *c = ConnGet(s_.get(), conn);
	return c && (c->so.so_state & SS_ISCONNECTED);
}

bool Engine::IsConnecting(int conn) const {
	const Conn *c = ConnGet(s_.get(), conn);
	return c && (c->so.so_state & SS_ISCONNECTING);
}

bool Engine::HasOobData(int conn) const {
	const Conn *c = ConnGet(s_.get(), conn);
	return c && (c->so.so_oobmark != 0 || (c->so.so_state & SS_RCVATMARK));
}

int Engine::PeekError(int conn) const {
	const Conn *c = ConnGet(s_.get(), conn);
	return c ? c->so.so_error : 0;
}

int Engine::TakeError(int conn) {
	Conn *c = ConnGet(s_.get(), conn);
	if (!c) {
		return 0;
	}
	const int err = c->so.so_error;
	c->so.so_error = 0;
	return err;
}

bool Engine::GetInfo(int conn, ConnInfo *info) const {
	memset(info, 0, sizeof(*info));
	const Conn *c = ConnGet(s_.get(), conn);
	if (!c) {
		return false;
	}
	info->valid = true;
	info->soState = c->so.so_state;
	info->soOptions = c->so.so_options;
	info->soError = c->so.so_error;
	info->sndCc = c->so.so_snd.cc();
	info->sndHiwat = c->so.so_snd.sb_hiwat;
	info->rcvCc = c->so.so_rcv.cc();
	info->rcvHiwat = c->so.so_rcv.sb_hiwat;
	info->acceptQueueLen = (int)c->so.so_q.size();
	if (!c->hasPcb) {
		return true;
	}
	const Tcpcb &tp = c->tp;
	info->state = tp.t_state;
	info->flags = tp.t_flags;
	info->localAddr = c->inp.inp_laddr;
	info->peerAddr = c->inp.inp_faddr;
	info->localPort = c->inp.inp_lport;
	info->peerPort = c->inp.inp_fport;
	info->localUdpPort = tp.t_udp_lport;
	info->peerUdpPort = tp.t_udp_fport;
	info->sndCwnd = tp.snd_cwnd;
	info->sndSsthresh = tp.snd_ssthresh;
	info->sndWnd = tp.snd_wnd;
	info->rcvWnd = tp.rcv_wnd;
	info->segsz = tp.t_segsz;
	info->peerMss = tp.t_peermss;
	info->rxtShift = tp.t_rxtshift;
	info->rxtCur = tp.t_rxtcur;
	info->srtt = tp.t_srtt;
	info->rttvar = tp.t_rttvar;
	info->idle = tp.t_idle;
	info->unacked = tp.snd_max - tp.snd_una;
	info->dupAcks = tp.t_dupacks;
	info->rexmtTimer = tp.t_timer[TCPT_REXMT];
	info->persistTimer = tp.t_timer[TCPT_PERSIST];
	info->fastRexmits = tp.dbg_fastRexmits;
	info->dupWithData = tp.dbg_dupWithData;
	info->dupWndChanged = tp.dbg_dupWndChanged;
	return true;
}

// tcp_usrreq case 0xf: in_setsockaddr, then the UDP port in bytes 8-9 on a type-10 socket.
bool Engine::GetSockName(int conn, u32 *addr, u16 *port, u16 *udpPort) const {
	const Conn *c = ConnGet(s_.get(), conn);
	if (!c || !c->hasPcb) {
		return false;
	}
	*addr = c->inp.inp_laddr;
	*port = c->inp.inp_lport;
	*udpPort = c->so.type10 ? c->tp.t_udp_lport : 0;
	return true;
}

// tcp_usrreq cases 5 and 0x10.
bool Engine::GetPeerName(int conn, u32 *addr, u16 *port, u16 *udpPort) const {
	const Conn *c = ConnGet(s_.get(), conn);
	if (!c || !c->hasPcb) {
		return false;
	}
	*addr = c->inp.inp_faddr;
	*port = c->inp.inp_fport;
	*udpPort = c->so.type10 ? c->tp.t_udp_fport : 0;
	return true;
}

static bool ParseSegment(Segment *seg, const u8 **optp, int *optlen, const u8 *p, size_t len) {
	if (len < (size_t)TCP_HDR_SIZE) {
		return false;
	}
	const int off = (p[12] >> 4) << 2;
	if (off < TCP_HDR_SIZE || (size_t)off > len) {
		return false;
	}
	seg->sport = (u16)((p[0] << 8) | p[1]);
	seg->dport = (u16)((p[2] << 8) | p[3]);
	seg->seq = ((u32)p[4] << 24) | ((u32)p[5] << 16) | ((u32)p[6] << 8) | p[7];
	seg->ack = ((u32)p[8] << 24) | ((u32)p[9] << 16) | ((u32)p[10] << 8) | p[11];
	seg->flags = p[13];
	seg->win = (u32)((p[14] << 8) | p[15]);
	seg->urp = (p[18] << 8) | p[19];
	seg->data = p + off;
	seg->len = (s32)(len - off);
	*optp = off > TCP_HDR_SIZE ? p + TCP_HDR_SIZE : nullptr;
	*optlen = off - TCP_HDR_SIZE;
	return true;
}

void Engine::Input(u32 srcAddr, u32 dstAddr, const u8 *segment, size_t len) {
	EngineState *s = s_.get();
	if (AddrIsMulticast(dstAddr)) {
		return;
	}
	Segment seg{};
	const u8 *optp;
	int optlen;
	seg.src = srcAddr;
	seg.dst = dstAddr;
	if (!ParseSegment(&seg, &optp, &optlen, segment, len)) {
		return;
	}
	// The checksum is verified only once a control block is found, and only if that block is
	// not framed (FUN_00020748 at 0x20980). With no block the RST goes out unverified.
	Conn *c = in_pcblookup_connect(s, seg.src, seg.sport, seg.dst, seg.dport);
	if (!c) {
		c = in_pcblookup_bind(s, seg.dst, seg.dport);
	}
	if (c && c->hasPcb && !(c->tp.t_flags & TF_FRAMED)) {
		if (TcpChecksum(srcAddr, dstAddr, segment, len) != 0) {
			s->statRcvBadSum++;
			return;
		}
	}
	tcp_input(s, &seg, optp, optlen);
}

// FUN_00020450. The registry and decrypt steps before it belong to the caller.
bool Engine::InputFramed(u32 srcAddr, u16 udpSrcPort, u32 dstAddr, u16 udpDstPort, int mode, const u8 *segment, size_t len, int *why) {
	EngineState *s = s_.get();
	int unused;
	if (!why) {
		why = &unused;
	}
	*why = FRAMED_TAKEN;
	if (len < (size_t)TCP_HDR_SIZE) {
		*why = FRAMED_SHORT;
		return false;
	}
	const u16 sport = (u16)((segment[0] << 8) | segment[1]);
	const u16 dport = (u16)((segment[2] << 8) | segment[3]);
	Conn *c = in_pcblookup_connect(s, srcAddr, sport, dstAddr, dport);
	if (!c) {
		c = in_pcblookup_bind(s, dstAddr, dport);
	}
	if (!c || !c->hasPcb) {
		*why = FRAMED_NO_TCPCB;
		return false;
	}
	const u32 tflags = c->tp.t_flags;
	if (!(tflags & TF_FRAMED)) {
		*why = FRAMED_NO_TCPCB;
		return false;
	}
	if (c->tp.t_udp_lport != udpDstPort) {
		*why = FRAMED_UDP_PORT;
		return false;
	}
	if ((tflags & TF_ENCRYPT) && mode != 8 && mode != 10) {
		*why = FRAMED_CRYPTO_MODE;
		return false;
	}
	if ((tflags & TF_MAC) && mode != 9 && mode != 10) {
		*why = FRAMED_CRYPTO_MODE;
		return false;
	}
	if (AddrIsMulticast(dstAddr)) {
		return true;
	}
	Segment seg{};
	const u8 *optp;
	int optlen;
	seg.src = srcAddr;
	seg.dst = dstAddr;
	seg.framed = true;
	seg.udpSrcPort = udpSrcPort;
	if (!ParseSegment(&seg, &optp, &optlen, segment, len)) {
		return true;
	}
	tcp_input(s, &seg, optp, optlen);
	return true;
}

void Engine::FastTick() {
	tcp_fasttimo(s_.get());
}

// pfslowtimo (FUN_00002e60): the tick counter goes up once, then every protosw row's slow
// timer runs. Rows 3 (type 1) and 7 (type 10) both hold tcp_slowtimo (0x31fb0 and 0x32080), and
// they share one control block list, so it runs twice.
//
// The second run looks like an oversight of Sony's (the type-10 row was copied from TCP's and
// the timer came with it). It is kept on purpose: it is what a PSP does, and it changes timing
// a peer and a game can see. Deadlines are not affected, but everything counted per run is
// doubled: measured round trips (so the retransmit timeout comes out about twice as long),
// the idle time (a stream quiet for about half a second restarts from a one-segment window,
// and an idle keep-alive connection is dropped without a probe), the timestamp clock and the
// initial sequence step. Run it once and those all differ from hardware.
void Engine::SlowTick() {
	EngineState *s = s_.get();
	s->slowTicks++;
	tcp_slowtimo(s);
	tcp_slowtimo(s);
}

// FUN_00027a9c.
void Engine::ResetPeer(u32 addr, u16 udpPort) {
	EngineState *s = s_.get();
	for (size_t i = 0; i < s->conns.size(); i++) {
		Conn *c = s->conns[i].get();
		if (!c->used || !c->hasPcb) {
			continue;
		}
		Tcpcb *tp = &c->tp;
		if (!(tp->t_flags & TF_FRAMED) || c->inp.inp_faddr != addr || tp->t_udp_fport != udpPort) {
			continue;
		}
		c->so.so_error = ERR_CONNRESET;
		if (tp->t_state > TCPS_SYN_SENT) {
			tp->t_state = TCPS_CLOSED;
			tcp_output(s, c);
		}
		tcp_close(s, c);
	}
}

}  // namespace InetTcp
