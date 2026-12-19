/*
 * Copyright (c) 1982, 1986, 1988, 1990, 1993, 1995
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
 *	@(#)tcp_subr.c	8.2 (Berkeley) 5/24/95
 *	@(#)tcp_timer.c	8.2 (Berkeley) 5/24/95
 *	@(#)tcp_usrreq.c	8.5 (Berkeley) 6/21/95
 */

// Derived from 4.4BSD-Lite2 sys/netinet/tcp_subr.c, tcp_timer.c and tcp_usrreq.c for PPSSPP's
// TCP engine. Clause 3 of the original licence (the advertising clause) is omitted as the
// Regents' letter of 1999-07-22 directs.
//
// Changed from the originals: C++, on the engine's own structures (no mbufs, routes or
// kernel sockets); tcp_usrreq's cases live in TcpEngine.cpp as the public calls; and every
// place OFW 6.60 pspnet_inet.prx differs from Lite2 follows the firmware, with the function it
// was read from named. Functions Lite2 does not have (tcp_segsize, tcp_mss_from_peer,
// tcp_mss_to_advertise, tcp_established, tcp_new_iss, the delayed-ACK list) are written from
// the firmware's behaviour.

#include <algorithm>
#include <cstring>

#include "Core/Net/tcp/TcpVar.h"

namespace InetTcp {

// tcp_newtcpcb (FUN_00026b84).
void tcp_newtcpcb(EngineState *s, Conn *c) {
	const TcpParams &p = s->params;
	Tcpcb *tp = &c->tp;
	*tp = Tcpcb();
	tp->t_peermss = (u16)p.mssdflt;
	tp->t_ourmss = (u16)p.mssdflt;
	tp->t_segsz = (u16)p.mssdflt;
	if (p.do_rfc1323 && p.do_win_scale) {
		tp->t_flags |= TF_REQ_SCALE;
	}
	if (p.do_rfc1323 && p.do_timestamps) {
		tp->t_flags |= TF_REQ_TSTMP;
	}
	if (p.do_sack == 2) {
		tp->t_flags |= TF_WILL_SACK;
	} else if (p.do_sack == 1) {
		tp->t_flags |= TF_WILL_SACK | TF_IGNR_RXSACK;
	}
	tp->t_flags |= TF_CANT_TXSACK;
	tp->t_mtudisc = p.mtudisc;
	// No rtt estimate yet: srtt 0, and a variance that makes the first timeout rttdflt
	// seconds (48 >> 2 = 12 ticks).
	tp->t_srtt = 0;
	tp->t_rttvar = (s16)(p.rttdflt << 4);
	tp->t_rttmin = TCPTV_MIN;
	tp->t_rxtcur = (s16)TcpRangeSet(TCP_REXMTVAL(tp), TCPTV_MIN, TCPTV_REXMTMAX);
	tp->snd_cwnd = TCP_MAXWIN << TCP_MAX_WINSHIFT;
	tp->snd_ssthresh = TCP_MAXWIN << TCP_MAX_WINSHIFT;
	c->hasPcb = true;
}

// tcp_attach (FUN_00028c0c) and the linger default of tcp_usrreq case 0.
int tcp_attach(EngineState *s, Conn *c) {
	Socket *so = &c->so;
	if (so->so_snd.sb_hiwat == 0 || so->so_rcv.sb_hiwat == 0) {
		const int err = soreserve(so, s->params.sendspace, s->params.recvspace);
		if (err != 0) {
			return err;
		}
	}
	c->inp = Inpcb();
	tcp_newtcpcb(s, c);
	c->tp.t_state = TCPS_CLOSED;
	if ((so->so_options & SO_OPT_LINGER) && so->so_linger == 0) {
		so->so_linger = TCP_LINGERTIME;
	}
	return 0;
}

void tcp_delack_set(EngineState *s, Conn *c) {
	if (!(c->tp.t_flags & TF_DELACK)) {
		c->tp.t_flags |= TF_DELACK;
		s->delack.insert(s->delack.begin(), c->id);
	}
}

void tcp_delack_clear(EngineState *s, Conn *c) {
	if (c->tp.t_flags & TF_DELACK) {
		c->tp.t_flags &= ~TF_DELACK;
		s->delack.erase(std::remove(s->delack.begin(), s->delack.end(), c->id), s->delack.end());
	}
}

/*
 * Drop a TCP connection, reporting
 * the specified error.  If connection is synchronized,
 * then send a RST to peer.
 */
// tcp_drop (FUN_00027544).
Conn *tcp_drop(EngineState *s, Conn *c, int err) {
	if (!c->hasPcb) {
		return nullptr;
	}
	Tcpcb *tp = &c->tp;
	if (TCPS_HAVERCVDSYN(tp->t_state)) {
		tp->t_state = TCPS_CLOSED;
		tcp_output(s, c);
		s->statConnDrops++;
	}
	if (err == ERR_TIMEDOUT && tp->t_softerror) {
		err = tp->t_softerror;
	}
	c->so.so_error = (u16)err;
	return tcp_close(s, c);
}

/*
 * Close a TCP control block:
 *	discard all space held by the tcp
 *	discard internet protocol block
 *	wake up any sleepers
 */
// tcp_close (FUN_00026d38). The firmware first saves rtt, variance and ssthresh in the route;
// there is no route table here, so every connection starts from the defaults.
Conn *tcp_close(EngineState *s, Conn *c) {
	if (!c->hasPcb) {
		return nullptr;
	}
	Tcpcb *tp = &c->tp;
	tp->segq.clear();
	tcp_delack_clear(s, c);
	syn_cache_cleanup(s, c->id);
	tp->t_template = false;
	c->hasPcb = false;
	c->inp = Inpcb();
	soisdisconnected(s, c);
	sofree(s, c);
	return nullptr;
}

void tcp_canceltimers(Tcpcb *tp) {
	for (int i = 0; i < TCPT_NTIMERS; i++) {
		tp->t_timer[i] = 0;
	}
}

/*
 * When a source quench is received, close congestion window
 * to one segment.  We will gradually open it again as we proceed.
 */
void tcp_quench(EngineState *s, Conn *c) {
	if (c->hasPcb) {
		c->tp.snd_cwnd = c->tp.t_segsz;
	}
}

// tcp_new_iss (FUN_00027a20): 24 random bits on top of a counter that steps 0x1000000 per use
// and per slow timer run.
tcp_seq tcp_new_iss(EngineState *s, u32 addin) {
	tcp_seq iss = EngineRand(s) & 0xffffff;
	if (addin == 0) {
		iss += s->tcp_iss;
		s->tcp_iss += TCP_ISSINCR;
	} else {
		iss += addin + TCP_ISSINCR;
	}
	if (s->params.compat_42 && (s32)iss < 0) {
		iss &= 0x7fffffff;
	}
	return iss;
}

void tcp_sendseqinit(Tcpcb *tp) {
	tp->snd_una = tp->snd_nxt = tp->snd_max = tp->snd_up = tp->snd_recover = tp->iss;
}

void tcp_rcvseqinit(Tcpcb *tp) {
	tp->rcv_adv = tp->rcv_nxt = tp->irs + 1;
}

// The initial congestion window: init_win segments (1), or RFC 2414's when that is 0.
u32 tcp_initial_window(const EngineState *s, u32 mss) {
	if (s->params.init_win) {
		return s->params.init_win * mss;
	}
	return std::min(4 * mss, std::max(2 * mss, (u32)4380));
}

// tcp_optlen (FUN_0002752c): 12 bytes once both sides use timestamps.
int tcp_optlen(const Tcpcb *tp) {
	if ((tp->t_flags & (TF_REQ_TSTMP | TF_RCVD_TSTMP | TF_NOOPT)) == (TF_REQ_TSTMP | TF_RCVD_TSTMP)) {
		return TCPOLEN_TSTAMP_APPA;
	}
	return 0;
}

static int RouteMtu(const EngineState *s, u32 peerAddr) {
	return AddrIsLoopback(s, peerAddr) ? s->config.loMtu : s->config.ifMtu;
}

// tcp_segsize (FUN_00026084). With t_mtudisc set (the default, from ip_mtudisc at 0x32114) the
// base is the interface MTU less 40. With it cleared (three retransmit timeouts in a row,
// FUN_00027dcc) only loopback and same-network peers keep that; anyone else gets 512. A framed
// control block then gives up 12 more bytes for the 4-byte header and UDP, 8 with encryption
// and 8 with a MAC, so a framed segment still fits the MTU.
void tcp_segsize(EngineState *s, Conn *c, int *txsegsize, int *rxsegsize) {
	Tcpcb *tp = &c->tp;
	int size = s->params.mssdflt;
	const u32 faddr = c->inp.inp_faddr;
	if (faddr != 0) {
		if (tp->t_mtudisc) {
			size = RouteMtu(s, faddr) - 40;
		} else if (AddrIsLoopback(s, faddr) || in_localaddr(s, faddr)) {
			size = RouteMtu(s, faddr) - 40;
		}
	}
	int optlen = tcp_optlen(tp);
	if (tp->t_flags & TF_FRAMED) {
		optlen += 12;
		if (tp->t_flags & TF_ENCRYPT) {
			optlen += 8;
		}
		if (tp->t_flags & TF_MAC) {
			optlen += 8;
		}
	}
	size -= optlen;
	*rxsegsize = (int)std::min((u32)(tp->t_ourmss - optlen), (u32)size);
	*txsegsize = (int)std::min((u32)(tp->t_peermss - optlen), (u32)size);
	if (*txsegsize != tp->t_segsz) {
		// A smaller segment keeps the same number of segments in the windows.
		if (*txsegsize < tp->t_segsz) {
			tp->snd_cwnd = std::max((tp->snd_cwnd / tp->t_segsz) * *txsegsize, (u32)*txsegsize);
			tp->snd_ssthresh = std::max((tp->snd_ssthresh / tp->t_segsz) * *txsegsize, (u32)*txsegsize);
		}
		tp->t_segsz = (u16)*txsegsize;
	}
}

// tcp_mss_to_advertise (FUN_000278dc): the larger of the route's interface MTU and the
// biggest non-loopback MTU, less 40, at least 512, capped by TCP option 3 when set. The
// framing overhead is not taken off what is advertised.
int tcp_mss_to_advertise(const EngineState *s, u32 peerAddr, u16 userMss) {
	int mss = RouteMtu(s, peerAddr);
	if (userMss == 0 && s->params.mss_ifmtu == 0) {
		mss = std::max(mss, s->config.ifMtu);
	}
	if (mss > 40) {
		mss -= 40;
	}
	if (userMss != 0 && mss > userMss) {
		return userMss;
	}
	return std::max(mss, s->params.mssdflt);
}

// tcp_mss_from_peer (FUN_000272d4).
void tcp_mss_from_peer(EngineState *s, Conn *c, int offer) {
	Tcpcb *tp = &c->tp;
	int mss = offer ? offer : s->params.mssdflt;
	mss = std::max(mss, 32);
	tp->t_peermss = (u16)mss;
	mss -= tcp_optlen(tp);
	u32 bufsize = c->so.so_snd.sb_hiwat;
	if (bufsize < (u32)mss) {
		mss = (int)bufsize;
	} else {
		bufsize = (bufsize + mss - 1) / mss * mss;
		if (bufsize > SB_MAX) {
			bufsize = SB_MAX;
		}
		sbreserve(&c->so.so_snd, bufsize);
	}
	tp->t_segsz = (u16)mss;
}

// tcp_established (FUN_00027960): the receive buffer becomes a whole number of our segments.
void tcp_established(EngineState *s, Conn *c) {
	Tcpcb *tp = &c->tp;
	tp->t_state = TCPS_ESTABLISHED;
	tp->t_timer[TCPT_KEEP] = s->slowTicks + s->params.keepidle;
	u32 bufsize = c->so.so_rcv.sb_hiwat;
	if (bufsize > tp->t_ourmss) {
		bufsize = (bufsize + tp->t_ourmss - 1) / tp->t_ourmss * tp->t_ourmss;
		if (bufsize > SB_MAX) {
			bufsize = SB_MAX;
		}
		sbreserve(&c->so.so_rcv, bufsize);
	}
}

/*
 * Send a single message to the TCP at address specified by
 * the given TCP/IP header.  If m == 0, then we make a copy
 * of the tcpiphdr at ti and send directly to the addressed host.
 * This is used to force keep alive messages out using the TCP
 * template for a connection tp->t_template.  If flags are given
 * then we send a message back to the TCP which originated the
 * segment ti, and discard the mbuf containing it and any other
 * attached mbufs.
 *
 * In any case the ack and sequence number of the transmitted
 * segment are as specified by the parameters.
 */
// tcp_respond (FUN_0002651c). Framed only when there is a control block with TF_FRAMED; with
// none, the reply is TCP over IP with a checksum whatever the segment it answers came in.
void tcp_respond(EngineState *s, Conn *c, const Segment *seg, tcp_seq ack, tcp_seq seq, int flags) {
	Tcpcb *tp = (c && c->hasPcb) ? &c->tp : nullptr;
	s32 win = 0;
	if (tp && !(flags & TH_RST)) {
		win = c->so.so_rcv.space();
	}
	u32 src, dst;
	u16 sport, dport;
	if (!seg) {
		if (!tp || !tp->t_template) {
			return;
		}
		flags = TH_ACK;
		src = c->inp.inp_laddr;
		dst = c->inp.inp_faddr;
		sport = c->inp.inp_lport;
		dport = c->inp.inp_fport;
	} else {
		src = seg->dst;
		dst = seg->src;
		sport = seg->dport;
		dport = seg->sport;
	}
	u32 w = 0;
	if (tp) {
		w = (u32)std::max(win, (s32)0) >> tp->rcv_scale;
		if (w > TCP_MAXWIN) {
			w = TCP_MAXWIN;
		}
	}
	u8 buf[TCP_HDR_SIZE];
	TcpPutHeader(buf, sport, dport, seq, ack, TCP_HDR_SIZE, (u8)flags, (u16)w, 0);
	if (tp) {
		TcpTransmit(s, c->id, src, dst, tp->t_flags, tp->t_udp_lport, tp->t_udp_fport, buf, TCP_HDR_SIZE);
	} else {
		TcpTransmit(s, -1, src, dst, 0, 0, 0, buf, TCP_HDR_SIZE);
	}
}

/*
 * User issued close, and wish to trail through shutdown states:
 * if never received SYN, just forget it.  If got a SYN from peer,
 * but haven't sent FIN, then go to FIN_WAIT_1 state to send peer a FIN.
 * If already got a FIN from peer, then almost done; go to LAST_ACK
 * state.  In all other cases, have already sent FIN to peer (e.g.
 * after PRU_SHUTDOWN), and just have to play tedious game waiting
 * for peer to send FIN or not respond to keep-alives, etc.
 * We can let the user exit from the close as soon as the FIN is acked.
 */
// tcp_usrclosed (FUN_00028dac).
Conn *tcp_usrclosed(EngineState *s, Conn *c) {
	Tcpcb *tp = &c->tp;
	switch (tp->t_state) {
	case TCPS_CLOSED:
	case TCPS_LISTEN:
	case TCPS_SYN_SENT:
		tp->t_state = TCPS_CLOSED;
		c = tcp_close(s, c);
		break;

	case TCPS_SYN_RECEIVED:
	case TCPS_ESTABLISHED:
		tp->t_state = TCPS_FIN_WAIT_1;
		break;

	case TCPS_CLOSE_WAIT:
		tp->t_state = TCPS_LAST_ACK;
		break;
	}
	if (c && tp->t_state >= TCPS_FIN_WAIT_2) {
		soisdisconnected(s, c);
		/*
		 * If we are in FIN_WAIT_2, we arrived here because the
		 * application did a shutdown of the send side.  Like the
		 * case of a transition from FIN_WAIT_1 to FIN_WAIT_2 after
		 * a full close, we start a timer to make sure sockets are
		 * not left in FIN_WAIT_2 forever.
		 */
		if (tp->t_state == TCPS_FIN_WAIT_2 && s->tcp_maxidle > 0) {
			tp->t_timer[TCPT_2MSL] = s->slowTicks + s->tcp_maxidle;
		}
	}
	return c;
}

/*
 * Initiate (or continue) disconnect.
 * If embryonic state, just send reset (once).
 * If in ``let data drain'' option and linger null, just drop.
 * Otherwise (hard), mark socket disconnecting and drop
 * current input data; switch states based on user close, and
 * send segment to peer (with FIN).
 */
// tcp_disconnect (FUN_00028cf8).
Conn *tcp_disconnect(EngineState *s, Conn *c) {
	Tcpcb *tp = &c->tp;
	if (!TCPS_HAVEESTABLISHED(tp->t_state)) {
		return tcp_close(s, c);
	}
	if ((c->so.so_options & SO_OPT_LINGER) && c->so.so_linger == 0) {
		return tcp_drop(s, c, 0);
	}
	soisdisconnecting(s, c);
	c->so.so_rcv.data.clear();
	c = tcp_usrclosed(s, c);
	if (c) {
		tcp_output(s, c);
	}
	return c;
}

/*
 * Fast timeout routine for processing delayed acks
 */
// tcp_fasttimo (FUN_0002828c) walks the delayed-ACK list.
void tcp_fasttimo(EngineState *s) {
	const std::vector<int> pending = s->delack;
	for (int id : pending) {
		Conn *c = ConnGet(s, id);
		if (c && c->hasPcb && (c->tp.t_flags & TF_DELACK)) {
			c->tp.t_flags |= TF_ACKNOW;
			tcp_output(s, c);
		}
	}
}

/*
 * Tcp protocol timeout routine called every 500 ms.
 * Updates the timers in all active tcb's and
 * causes finite state machine actions if timers expire.
 */
// tcp_slowtimo (FUN_00027bf4). A timer is a deadline against the tick counter, which
// pfslowtimo steps once; this function runs twice per tick, so the second run finds nothing
// due but still steps t_idle, t_rtt, the timestamp clock and the sequence base. Every time
// measured in those counters (round trips, idle periods) therefore reads double.
void tcp_slowtimo(EngineState *s) {
	s->tcp_maxidle = s->params.keepcnt * s->params.keepintvl;
	bool any = false;
	for (size_t n = 0; n < s->conns.size(); n++) {
		Conn *c = s->conns[n].get();
		if (!c->used || !c->hasPcb) {
			continue;
		}
		any = true;
		Tcpcb *tp = &c->tp;
		if (tp->t_state == TCPS_LISTEN) {
			continue;
		}
		bool gone = false;
		for (int i = 0; i < TCPT_NTIMERS; i++) {
			if (tp->t_timer[i] != 0 && s->slowTicks >= tp->t_timer[i]) {
				tp->t_timer[i] = 0;
				if (!tcp_timers(s, c, i)) {
					gone = true;
					break;
				}
			}
		}
		if (gone) {
			continue;
		}
		tp->t_idle++;
		if (tp->t_rtt) {
			tp->t_rtt++;
		}
	}
	// With no control block at all the firmware returns here.
	if (!any) {
		return;
	}
	s->tcp_iss += TCP_ISSINCR;
	s->tcp_now++;
	if (++s->synCacheCount >= s->params.syn_cache_interval) {
		syn_cache_timer(s);
		s->synCacheCount = 0;
	}
}

/*
 * TCP timer processing.
 */
// tcp_timers (FUN_00027dcc). Returns nullptr when the connection went away.
Conn *tcp_timers(EngineState *s, Conn *c, int timer) {
	const TcpParams &p = s->params;
	Tcpcb *tp = &c->tp;
	int rexmt;

	switch (timer) {

	/*
	 * 2 MSL timeout in shutdown went off.  If we're closed but
	 * still waiting for peer to close and connection has been idle
	 * too long, or if 2MSL time is up from TIME_WAIT, delete connection
	 * control block.  Otherwise, check again in a bit.
	 */
	case TCPT_2MSL:
		if (tp->t_state != TCPS_TIME_WAIT && (s->tcp_maxidle == 0 || (s16)tp->t_idle <= s->tcp_maxidle)) {
			tp->t_timer[TCPT_2MSL] = s->slowTicks + p.keepintvl;
		} else {
			return tcp_close(s, c);
		}
		break;

	/*
	 * Retransmission timer went off.  Message has not
	 * been acked within retransmit interval.  Back off
	 * to a longer retransmit interval and retransmit one segment.
	 */
	case TCPT_REXMT:
		if (++tp->t_rxtshift > TCP_MAXRXTSHIFT) {
			tp->t_rxtshift = TCP_MAXRXTSHIFT;
			s->statTimeoutDrop++;
			return tcp_drop(s, c, tp->t_softerror ? (int)tp->t_softerror : (int)ERR_TIMEDOUT);
		}
		s->statRexmtTimeo++;
		rexmt = std::max(TCP_REXMTVAL(tp), (int)tp->t_rttmin) * p.backoff[tp->t_rxtshift];
		tp->t_rxtcur = (s16)TcpRangeSet((s16)rexmt, tp->t_rttmin, TCPTV_REXMTMAX);
		tp->t_timer[TCPT_REXMT] = s->slowTicks + tp->t_rxtcur;
		// Three timeouts in a row with path MTU discovery on: assume a black hole and stop
		// relying on the interface MTU for peers off this network (0x280e0).
		if (p.mtudisc && tp->t_rxtshift > TCP_MAXRXTSHIFT / 6) {
			tp->t_mtudisc = 0;
		}
		/*
		 * If losing, let the lower level know and try for
		 * a better route.  Also, if we backed off this far,
		 * our srtt estimate is probably bogus.  Clobber it
		 * so we'll take the next rtt measurement as our srtt;
		 * move the current srtt into rttvar to keep the current
		 * retransmit times until then.
		 */
		if (tp->t_rxtshift > TCP_MAXRXTSHIFT / 4) {
			tp->t_rttvar += (tp->t_srtt >> TCP_RTT_SHIFT);
			tp->t_srtt = 0;
		}
		tp->snd_nxt = tp->snd_una;
		/*
		 * If timing a segment in this window, stop the timer.
		 */
		tp->t_rtt = 0;
		// Remember that the SYN had to be repeated: the connection then starts at one segment.
		if (tp->t_state == TCPS_SYN_SENT) {
			tp->t_flags |= TF_SYN_REXMT;
		}
		/*
		 * Close the congestion window down to one segment
		 * (we'll open it by one segment for each ack we get).
		 * Since we probably have a window's worth of unacked
		 * data accumulated, this "slow start" keeps us from
		 * dumping all that data as back-to-back packets (which
		 * might overwhelm an intermediate gateway).
		 *
		 * There are two phases to the opening: Initially we
		 * open by one mss on each ack.  This makes the window
		 * size increase exponentially with time.  If the
		 * window is larger than the path can handle, this
		 * exponential growth results in dropped packet(s)
		 * almost immediately.  To get more time between
		 * drops but still "push" the network to take advantage
		 * of improving conditions, we switch from exponential
		 * to linear window opening at some threshhold size.
		 * For a threshhold, we use half the current window
		 * size, truncated to a multiple of the mss.
		 *
		 * (the minimum cwnd that will give us exponential
		 * growth is 2 mss.  We don't allow the threshhold
		 * to go below this.)
		 */
		{
			u32 win = std::min(tp->snd_wnd, tp->snd_cwnd) / 2 / tp->t_segsz;
			if (win < 2) {
				win = 2;
			}
			tp->snd_cwnd = tp->t_segsz;
			tp->snd_ssthresh = win * tp->t_segsz;
			tp->t_dupacks = 0;
		}
		tcp_output(s, c);
		break;

	/*
	 * Persistance timer into zero window.
	 * Force a byte to be output, if possible.
	 */
	case TCPT_PERSIST:
		/*
		 * Hack: if the peer is dead/unreachable, we do not
		 * time out if the window is closed.  After a full
		 * backoff, drop the connection if the idle time
		 * (no responses to probes) reaches the maximum
		 * backoff that we would use if retransmitting.
		 */
		rexmt = std::max(TCP_REXMTVAL(tp), (int)tp->t_rttmin);
		if (tp->t_rxtshift == TCP_MAXRXTSHIFT && ((s16)tp->t_idle >= p.maxpersistidle || (s16)tp->t_idle >= rexmt * p.totbackoff)) {
			s->statPersistDrop++;
			return tcp_drop(s, c, ERR_TIMEDOUT);
		}
		tcp_setpersist(s, tp);
		tp->t_force = 1;
		tcp_output(s, c);
		tp->t_force = 0;
		break;

	/*
	 * Keep-alive timer went off; send something
	 * or drop connection if idle for too long.
	 */
	case TCPT_KEEP:
		if (!TCPS_HAVEESTABLISHED(tp->t_state)) {
			// The connect timeout.
			s->statKeepDrops++;
			return tcp_drop(s, c, ERR_TIMEDOUT);
		}
		if ((c->so.so_options & SO_OPT_KEEPALIVE) && tp->t_state <= TCPS_CLOSE_WAIT) {
			// t_idle counts two per tick while this timer's period is in ticks. With the
			// default values the first expiry already finds t_idle past keepidle + maxidle
			// and drops the connection before any probe is sent.
			if (s->tcp_maxidle > 0 && (s16)tp->t_idle >= p.keepidle + s->tcp_maxidle) {
				s->statKeepDrops++;
				return tcp_drop(s, c, ERR_TIMEDOUT);
			}
			/*
			 * Send a packet designed to force a response
			 * if the peer is up and reachable:
			 * either an ACK if the connection is still alive,
			 * or an RST if the peer has closed the connection
			 * due to timeout or reboot.
			 * Using sequence number tp->snd_una-1
			 * causes the transmitted zero-length segment
			 * to lie outside the receive window;
			 * by the protocol spec, this requires the
			 * correspondent TCP to respond.
			 */
			s->statKeepProbe++;
			tcp_respond(s, c, nullptr, p.compat_42 ? tp->rcv_nxt - 1 : tp->rcv_nxt, tp->snd_una - 1, 0);
			tp->t_timer[TCPT_KEEP] = s->slowTicks + p.keepintvl;
		} else {
			tp->t_timer[TCPT_KEEP] = s->slowTicks + p.keepidle;
		}
		break;
	}
	return c;
}

}  // namespace InetTcp
