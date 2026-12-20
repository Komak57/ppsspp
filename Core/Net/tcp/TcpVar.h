/*
 * Copyright (c) 1982, 1986, 1993, 1994, 1995
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 4. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)tcp_var.h	8.4 (Berkeley) 5/24/95
 *	@(#)tcp_timer.h	8.1 (Berkeley) 6/10/93
 *	@(#)tcp_seq.h	8.3 (Berkeley) 6/21/95
 *	@(#)tcp_fsm.h	8.1 (Berkeley) 6/10/93
 *	@(#)tcp.h	8.1 (Berkeley) 6/10/93
 */

// Derived from the five 4.4BSD-Lite2 sys/netinet headers named above, for PPSSPP's TCP engine.
// Clause 3 of the original licence (the advertising clause) is omitted as the Regents' letter of
// 1999-07-22 directs (ftp://ftp.cs.berkeley.edu/pub/4bsd/README.Impt.License.Change).
//
// Changed from the originals: one header; kernel types replaced (socket, sockbuf and inpcb are
// plain structures holding only what TCP reads; mbuf chains are byte queues); the control block
// follows the layout of OFW 6.60 pspnet_inet.prx where the firmware has fields Lite2 lacks
// (offsets in comments are the firmware's tcpcb, 0xbc bytes, FUN_00026b84); timer values are the
// firmware's. Everything is plain data so a state can be saved later.

#pragma once

#include <deque>
#include <vector>

#include "Common/CommonTypes.h"
#include "Core/Net/tcp/TcpEngine.h"

namespace InetTcp {

typedef u32 tcp_seq;

// TCP header flags.
enum : u8 {
	TH_FIN = 0x01,
	TH_SYN = 0x02,
	TH_RST = 0x04,
	TH_PUSH = 0x08,
	TH_ACK = 0x10,
	TH_URG = 0x20,
};

enum : u8 {
	TCPOPT_EOL = 0,
	TCPOPT_NOP = 1,
	TCPOPT_MAXSEG = 2,
	TCPOLEN_MAXSEG = 4,
	TCPOPT_WINDOW = 3,
	TCPOLEN_WINDOW = 3,
	TCPOPT_TIMESTAMP = 8,
	TCPOLEN_TIMESTAMP = 10,
	TCPOLEN_TSTAMP_APPA = 12,
};
const u32 TCPOPT_TSTAMP_HDR = (TCPOPT_NOP << 24) | (TCPOPT_NOP << 16) | (TCPOPT_TIMESTAMP << 8) | TCPOLEN_TIMESTAMP;

const int TCP_HDR_SIZE = 20;
const int MAX_TCPOPTLEN = 32;
const u32 TCP_MAXWIN = 65535;
const int TCP_MAX_WINSHIFT = 14;

// User-settable options (tcp_ctloutput).
const int TCP_OPT_NODELAY = 0x01;
const int TCP_OPT_MAXSEG = 0x02;

// Sequence comparisons.
inline bool SEQ_LT(tcp_seq a, tcp_seq b) { return (s32)(a - b) < 0; }
inline bool SEQ_LEQ(tcp_seq a, tcp_seq b) { return (s32)(a - b) <= 0; }
inline bool SEQ_GT(tcp_seq a, tcp_seq b) { return (s32)(a - b) > 0; }
inline bool SEQ_GEQ(tcp_seq a, tcp_seq b) { return (s32)(a - b) >= 0; }
inline bool TSTMP_LT(u32 a, u32 b) { return (s32)(a - b) < 0; }
inline bool TSTMP_GEQ(u32 a, u32 b) { return (s32)(a - b) >= 0; }

inline bool TCPS_HAVERCVDSYN(int s) { return s >= TCPS_SYN_RECEIVED; }
inline bool TCPS_HAVEESTABLISHED(int s) { return s >= TCPS_ESTABLISHED; }
inline bool TCPS_HAVERCVDFIN(int s) { return s >= TCPS_TIME_WAIT || s == TCPS_CLOSE_WAIT || s == TCPS_CLOSING || s == TCPS_LAST_ACK; }

// Timers. The firmware keeps each as an absolute deadline against the slow tick counter
// DAT_00034a38, 0 meaning not armed (tcp_slowtimo FUN_00027bf4).
enum {
	TCPT_REXMT = 0,
	TCPT_PERSIST = 1,
	TCPT_KEEP = 2,
	TCPT_2MSL = 3,
	TCPT_NTIMERS = 4,
};

// Time constants, in slow ticks. Values are the firmware's; those it keeps in variables are in
// TcpParams.
const int PR_SLOWHZ = 2;
const int TCPTV_MSL = 30 * PR_SLOWHZ;
const int TCPTV_PERSMIN = 5 * PR_SLOWHZ;
const int TCPTV_PERSMAX = 60 * PR_SLOWHZ;
const int TCPTV_KEEP_INIT = 75 * PR_SLOWHZ;     // 0x96, tcp_usrreq FUN_00028358 case 4
const int TCPTV_MIN = 1 * PR_SLOWHZ;            // t_rttmin, FUN_00026b84
const int TCPTV_REXMTMAX = 64 * PR_SLOWHZ;      // 0x80, FUN_00027dcc
const int TCP_LINGERTIME = 120;                 // 0x78, FUN_00028358 case 0
const int TCP_MAXRXTSHIFT = 12;
const int TCPREXMTTHRESH = 3;
const u32 TCP_PAWS_IDLE = 24 * 24 * 60 * 60 * PR_SLOWHZ;
const u32 TCP_ISSINCR = 0x1000000;              // FUN_00027a20, FUN_00027bf4

inline int TcpRangeSet(int value, int tvmin, int tvmax) {
	if (value < tvmin) {
		return tvmin;
	}
	if (value > tvmax) {
		return tvmax;
	}
	return value;
}

// t_flags. Values are the firmware's (NetBSD's numbering; FUN_00026b84 sets the defaults).
enum : u32 {
	TF_ACKNOW = 0x0001,
	TF_DELACK = 0x0002,
	TF_NODELAY = 0x0004,
	TF_NOOPT = 0x0008,
	TF_REQ_SCALE = 0x0020,
	TF_RCVD_SCALE = 0x0040,
	TF_REQ_TSTMP = 0x0080,
	TF_RCVD_TSTMP = 0x0100,
	TF_SACK_PERMIT = 0x0200,
	TF_SYN_REXMT = 0x0400,      // the retransmit timer fired on our SYN (FUN_00027dcc)
	TF_WILL_SACK = 0x0800,      // set by default, never acted on: no SACK option is built
	TF_CANT_TXSACK = 0x1000,
	TF_IGNR_RXSACK = 0x2000,
	TF_REASSEMBLING = 0x4000,
	// Sony's: set at listen and connect on a type-10 socket (FUN_00028358 cases 3 and 4).
	TF_FRAMED = 0x10000,        // segments travel in UDP behind the 4-byte header, no checksum
	TF_ENCRYPT = 0x20000,       // socket option 0x1000
	TF_MAC = 0x40000,           // socket option 0x2000
};

enum : u8 {
	TCPOOB_HAVEDATA = 0x01,
	TCPOOB_HADDATA = 0x02,
};

// so_state bits, firmware values (soclose FUN_000031d8, sosend FUN_00003420).
enum : u16 {
	SS_NOFDREF = 0x001,
	SS_ISCONNECTED = 0x002,
	SS_ISCONNECTING = 0x004,
	SS_ISDISCONNECTING = 0x008,
	SS_CANTSENDMORE = 0x010,
	SS_CANTRCVMORE = 0x020,
	SS_RCVATMARK = 0x040,
	SS_MORETOCOME = 0x400,         // sosend has more of this write to hand over
};

// The module's tunables, data at 0x320f0..0x32294 with the values found there.
struct TcpParams {
	int mssdflt = 512;              // 0x32228
	int rttdflt = 3;                // 0x3222c, seconds
	int do_rfc1323 = 1;             // 0x32230
	int do_sack = 1;                // 0x32234, only picks the TF_*SACK defaults
	int do_win_scale = 1;           // 0x32238
	int do_timestamps = 1;          // 0x3223c
	int init_win = 1;               // 0x32240, segments
	int keepidle = 14400;           // 0x32248
	int keepintvl = 150;            // 0x3224c
	int keepcnt = 8;                // 0x32250
	int maxpersistidle = 14400;     // 0x32254
	int backoff[TCP_MAXRXTSHIFT + 1] = { 1, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64, 64 };  // 0x32258
	int totbackoff = 511;           // 0x3228c
	u32 sendspace = 16384;          // 0x32290
	u32 recvspace = 16384;          // 0x32294
	int mtudisc = 1;                // 0x32114 (ip_mtudisc), copied to t_mtudisc
	int compat_42 = 0;              // 0x324d8
	int do_newreno = 0;             // 0x324cc
	int mss_ifmtu = 0;              // 0x324d4
	int subnetsarelocal = 1;        // 0x31ecc
	int syn_cache_limit = 10255;    // 0x320f0
	int syn_bucket_limit = 105;     // 0x320f4
	int syn_cache_interval = 1;     // 0x320f8, slow timer runs between SYN cache sweeps
	int somaxconn = 128;            // 0x31d70
	int ttl = 64;                   // 0x32108
};

// sosend's mbuf sizes (FUN_00003420): each mbuf is 0x100 bytes, holding 0xd0 of data when it
// leads a packet; data of 0x1bd bytes or more goes in a 0x800 cluster when that much room is
// left in the buffer. The send buffer counts them as sb_mbcnt (FUN_000063a4).
const u32 MBUF_SIZE = 0x100;
const u32 MBUF_HDR_DATA = 0xd0;
const u32 MBUF_CLUSTER = 0x800;
const u32 MBUF_MINCLSIZE = 0x1bd;
const u32 SB_MAX = 0x40000;         // FUN_000056d4

struct MbufRec {
	u32 len;
	bool cluster;
};

struct SockBuf {
	u32 sb_hiwat = 0;
	u32 sb_mbmax = 0;
	u32 sb_mbcnt = 0;
	s32 sb_lowat = 0;
	std::deque<u8> data;            // sb_cc is data.size()
	std::deque<MbufRec> mbufs;      // send buffer only

	u32 cc() const { return (u32)data.size(); }
	// sbspace: the smaller of the byte room and the mbuf room. Can be negative.
	s32 space() const {
		s32 a = (s32)sb_hiwat - (s32)cc();
		s32 b = (s32)sb_mbmax - (s32)sb_mbcnt;
		return a < b ? a : b;
	}
};

struct Socket {
	u16 so_options = 0;
	s32 so_linger = 0;
	u16 so_state = 0;
	u16 so_error = 0;
	s16 so_qlimit = 0;
	int so_head = -1;               // listener while queued for accept
	std::deque<int> so_q;           // completed connections, as handles
	u32 so_oobmark = 0;
	SockBuf so_rcv;
	SockBuf so_snd;
	bool type10 = false;
};

struct Inpcb {
	u32 inp_laddr = 0;
	u32 inp_faddr = 0;
	u16 inp_lport = 0;
	u16 inp_fport = 0;
};

struct ReassSeg {
	tcp_seq seq;
	u8 flags;
	std::vector<u8> data;
};

struct Tcpcb {
	std::vector<ReassSeg> segq;     // reassembly queue, in sequence order
	u32 t_timer[TCPT_NTIMERS] = {}; // +0x08
	s16 t_state = TCPS_CLOSED;      // +0x18
	s16 t_rxtshift = 0;             // +0x1a
	s16 t_rxtcur = 0;               // +0x1c
	s16 t_dupacks = 0;              // +0x1e
	u16 t_peermss = 0;              // +0x20
	u16 t_ourmss = 0;               // +0x22
	u16 t_usermss = 0;              // +0x24, cap on the advertised MSS (TCP option 3)
	u16 t_segsz = 0;                // +0x26
	u8 t_force = 0;                 // +0x28
	u32 t_flags = 0;                // +0x2c
	bool t_template = false;        // +0x30, here only "addresses are filled in"

	tcp_seq snd_una = 0;            // +0x44
	tcp_seq snd_nxt = 0;            // +0x48
	tcp_seq snd_up = 0;             // +0x4c
	tcp_seq snd_wl1 = 0;            // +0x50
	tcp_seq snd_wl2 = 0;            // +0x54
	tcp_seq iss = 0;                // +0x58
	u32 snd_wnd = 0;                // +0x5c
	tcp_seq snd_recover = 0;        // +0x60, set with the other send variables, never read (no NewReno)

	u32 rcv_wnd = 0;                // +0x64
	tcp_seq rcv_nxt = 0;            // +0x68
	tcp_seq rcv_up = 0;             // +0x6c
	tcp_seq irs = 0;                // +0x70
	tcp_seq rcv_adv = 0;            // +0x74

	tcp_seq snd_max = 0;            // +0x78
	u32 snd_cwnd = 0;               // +0x7c
	u32 snd_ssthresh = 0;           // +0x80

	u16 t_idle = 0;                 // +0x84
	u16 t_rtt = 0;                  // +0x86
	tcp_seq t_rtseq = 0;            // +0x88
	s16 t_srtt = 0;                 // +0x8c
	s16 t_rttvar = 0;               // +0x8e
	s16 t_rttmin = 0;               // +0x90
	u32 max_sndwnd = 0;             // +0x94

	u8 t_oobflags = 0;              // +0x98
	u8 t_iobc = 0;                  // +0x99
	s16 t_softerror = 0;            // +0x9a

	u8 snd_scale = 0;               // +0x9c
	u8 rcv_scale = 0;               // +0x9d
	u8 request_r_scale = 0;         // +0x9e
	u8 requested_s_scale = 0;       // +0x9f
	u32 ts_recent = 0;              // +0xa0
	u32 ts_recent_age = 0;
	tcp_seq last_ack_sent = 0;      // +0xa8

	u32 t_mtudisc = 0;              // +0xb0
	u16 t_udp_lport = 0;            // +0xb8, UDP port the framed segments leave from
	u16 t_udp_fport = 0;            // +0xba, UDP port they go to

	// Not in the firmware's block: counters for the retransmit log.
	u32 dbg_fastRexmits = 0;        // fast retransmits sent
	u32 dbg_dupWithData = 0;        // repeated ACKs not counted, the segment carried data
	u32 dbg_dupWndChanged = 0;      // repeated ACKs not counted, the window changed
};

// NetBSD's scaling, which the firmware has: srtt carries 5 fraction bits and rttvar 4, and the
// retransmit value is (srtt / 8 + rttvar) / 4 ticks (FUN_00022f54, FUN_00027dcc, FUN_00026b84).
const int TCP_RTT_SHIFT = 3;
const int TCP_RTTVAR_SHIFT = 2;
inline int TCP_REXMTVAL(const Tcpcb *tp) {
	return ((tp->t_srtt >> TCP_RTT_SHIFT) + tp->t_rttvar) >> 2;
}

// One slot: the socket, and its inpcb and tcpcb while they exist.
struct Conn {
	int id = -1;
	bool used = false;
	bool hasPcb = false;            // so_pcb != 0 (inpcb and tcpcb live and die together here)
	Socket so;
	Inpcb inp;
	Tcpcb tp;
};

// A parsed segment, fields in host order (Lite2 keeps these in the tcpiphdr overlay).
struct Segment {
	u32 src;
	u32 dst;
	u16 sport;
	u16 dport;
	tcp_seq seq;
	tcp_seq ack;
	u8 flags;
	u32 win;
	s32 urp;
	// Payload after trimming.
	const u8 *data;
	s32 len;
	// Framed arrival: the UDP source port, which a new connection records as t_udp_fport.
	bool framed;
	u16 udpSrcPort;
};

// SYN cache entry (written from the firmware's behaviour, see TcpEngine.cpp).
struct SynCacheEntry {
	u32 src;
	u32 dst;
	u16 sport;
	u16 dport;
	u16 udpSrcPort;
	int listener;
	tcp_seq irs;
	tcp_seq iss;
	u32 peerWin;
	u16 peerMss;
	u16 ourMss;
	u8 requested_s_scale;
	u8 request_r_scale;
	bool timestamps;                // the SYN carried a timestamp (entry flag 2)
	bool scaling;                   // both sides scale (scale byte not 0xff)
	u32 timestamp;                  // the peer's ts_val, echoed in the SYN-ACK
	s16 rxtshift;
	s16 rxtcur;
	s32 rxttot;
	u32 rexmtDeadline;
};

struct EngineState {
	Config config;
	TcpParams params;
	OutputFunc output;
	WakeFunc wakeup;

	std::vector<std::unique_ptr<Conn>> conns;
	std::vector<SynCacheEntry> synCache;

	u32 slowTicks = 0;              // DAT_00034a38
	u32 tcp_now = 0;                // DAT_00035b6c, the timestamp clock
	tcp_seq tcp_iss = 0;            // DAT_000324dc
	int tcp_maxidle = 0;            // DAT_00035d90
	int synCacheCount = 0;          // DAT_000324e0
	u16 anonPort = 0;
	u32 rngState = 0x2545f491;
	// Control blocks owing a delayed ACK, newest first (the list at DAT_00035d94).
	std::vector<int> delack;

	// Statistics the tests and the debugger read.
	u32 statRcvBadSum = 0;
	u32 statRexmtTimeo = 0;
	u32 statSndRexmitPack = 0;
	u32 statTimeoutDrop = 0;
	u32 statKeepProbe = 0;
	u32 statKeepDrops = 0;
	u32 statPersistDrop = 0;
	u32 statConnDrops = 0;
	u32 statSynCacheDropped = 0;
};

// --- Functions shared by the engine's files. ---

// Options of one segment, as tcp_dooptions (FUN_00022c2c) leaves them.
struct TcpOptInfo {
	bool ts_present = false;
	u32 ts_val = 0;
	u32 ts_ecr = 0;
	u16 maxseg = 0;
};

// TcpSubr.cpp (tcp_subr.c, tcp_timer.c, tcp_usrreq.c)
void tcp_newtcpcb(EngineState *s, Conn *c);
int tcp_attach(EngineState *s, Conn *c);
Conn *tcp_close(EngineState *s, Conn *c);
Conn *tcp_drop(EngineState *s, Conn *c, int err);
Conn *tcp_disconnect(EngineState *s, Conn *c);
Conn *tcp_usrclosed(EngineState *s, Conn *c);
void tcp_canceltimers(Tcpcb *tp);
tcp_seq tcp_new_iss(EngineState *s, u32 addin);
void tcp_sendseqinit(Tcpcb *tp);
void tcp_rcvseqinit(Tcpcb *tp);
// seg is the segment being answered, or nullptr for a keepalive probe built from the template.
void tcp_respond(EngineState *s, Conn *c, const Segment *seg, tcp_seq ack, tcp_seq seq, int flags);
void tcp_slowtimo(EngineState *s);
void tcp_fasttimo(EngineState *s);
Conn *tcp_timers(EngineState *s, Conn *c, int timer);
void tcp_quench(EngineState *s, Conn *c);
int tcp_mss_to_advertise(const EngineState *s, u32 peerAddr, u16 userMss);
void tcp_mss_from_peer(EngineState *s, Conn *c, int offer);
int tcp_optlen(const Tcpcb *tp);
// FUN_00026084: sizes for a segment we send and one we expect, and t_segsz kept in step.
void tcp_segsize(EngineState *s, Conn *c, int *txsegsize, int *rxsegsize);
void tcp_established(EngineState *s, Conn *c);
u32 tcp_initial_window(const EngineState *s, u32 mss);
void tcp_delack_set(EngineState *s, Conn *c);
void tcp_delack_clear(EngineState *s, Conn *c);
u32 EngineRand(EngineState *s);
bool AddrIsLoopback(const EngineState *s, u32 addr);
bool AddrIsMulticast(u32 addr);
bool in_localaddr(const EngineState *s, u32 addr);

// TcpOutput.cpp
int tcp_output(EngineState *s, Conn *c);
void tcp_setpersist(EngineState *s, Tcpcb *tp);
// Hands one finished segment to the output callback, adding the checksum when it is not framed.
int TcpTransmit(EngineState *s, int conn, u32 src, u32 dst, u32 tflags, u16 udpSrc, u16 udpDst, u8 *segment, size_t len);
void TcpPutHeader(u8 *p, u16 sport, u16 dport, tcp_seq seq, tcp_seq ack, int hdrlen, u8 flags, u16 win, u16 urp);

// TcpInput.cpp
void tcp_input(EngineState *s, Segment *seg, const u8 *optp, int optlen);
void tcp_dooptions(EngineState *s, Tcpcb *tp, const u8 *cp, int cnt, u8 thflags, TcpOptInfo *oi);
void tcp_xmit_timer(Tcpcb *tp, int rtt);
int tcp_reass(EngineState *s, Conn *c, const Segment *seg);
u16 TcpChecksum(u32 src, u32 dst, const u8 *segment, size_t len);

// TcpEngine.cpp: the pieces of the socket layer TCP calls, the pcb table and the SYN cache.
Conn *ConnAlloc(EngineState *s);
Conn *ConnGet(EngineState *s, int id);
void sofree(EngineState *s, Conn *c);
void soisconnecting(EngineState *s, Conn *c);
void soisconnected(EngineState *s, Conn *c);
void soisdisconnecting(EngineState *s, Conn *c);
void soisdisconnected(EngineState *s, Conn *c);
void socantsendmore(EngineState *s, Conn *c);
void socantrcvmore(EngineState *s, Conn *c);
void sorwakeup(EngineState *s, Conn *c);
void sowwakeup(EngineState *s, Conn *c);
void sohasoutofband(EngineState *s, Conn *c);
Conn *sonewconn(EngineState *s, Conn *head, u16 connstatus);
bool soqremque(EngineState *s, Conn *c);
void soabort(EngineState *s, Conn *c);
bool sbreserve(SockBuf *sb, u32 cc);
int soreserve(Socket *so, u32 sndcc, u32 rcvcc);
void sbappend_rcv(SockBuf *sb, const u8 *data, size_t len);
void sbappend_snd(SockBuf *sb, const u8 *data, size_t len, bool cluster);
void sbdrop_snd(SockBuf *sb, u32 len);
void sbflush(SockBuf *sb);
Conn *in_pcblookup_connect(EngineState *s, u32 faddr, u16 fport, u32 laddr, u16 lport);
Conn *in_pcblookup_bind(EngineState *s, u32 laddr, u16 lport);
int in_pcbbind(EngineState *s, Conn *c, u32 addr, u16 port);
int in_pcbconnect(EngineState *s, Conn *c, u32 addr, u16 port);

void syn_cache_add(EngineState *s, Conn *listener, const Segment *seg, const u8 *optp, int optlen);
// The connection the ACK completes; nullptr when no entry matches; the listener itself when the
// segment was dealt with and must be dropped.
Conn *syn_cache_get(EngineState *s, Conn *listener, const Segment *seg);
void syn_cache_reset(EngineState *s, const Segment *seg);
void syn_cache_timer(EngineState *s);
void syn_cache_cleanup(EngineState *s, int listener);

}  // namespace InetTcp
