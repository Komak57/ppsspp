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
 *	@(#)tcp_output.c	8.4 (Berkeley) 5/24/95
 */

// Derived from 4.4BSD-Lite2 sys/netinet/tcp_output.c for PPSSPP's TCP engine. Clause 3 of the
// original licence (the advertising clause) is omitted as the Regents' letter of 1999-07-22
// directs.
//
// Changed from the original: C++, on the engine's own structures; the segment is built in a
// flat buffer and handed to a callback where Lite2 calls ip_output; and the logic follows OFW
// 6.60 pspnet_inet.prx tcp_output (FUN_0002516c) wherever that differs from Lite2. The
// differences, all read from the firmware: the segment size comes from tcp_segsize on every
// call; an idle restart only lowers the window; there is no TF_SENTFIN; a write still being
// handed over by sosend defers the Nagle test; a framed segment carries no checksum.

#include <algorithm>
#include <cstring>

#include "Core/Net/tcp/TcpVar.h"

namespace InetTcp {

// Flags to send in each state (data at 0x32218).
static const u8 tcp_outflags[11] = {
	TH_RST | TH_ACK, 0, TH_SYN, TH_SYN | TH_ACK,
	TH_ACK, TH_ACK,
	TH_FIN | TH_ACK, TH_FIN | TH_ACK, TH_FIN | TH_ACK, TH_ACK, TH_ACK,
};

static void Put16(u8 *p, u16 v) {
	p[0] = (u8)(v >> 8);
	p[1] = (u8)v;
}

static void Put32(u8 *p, u32 v) {
	p[0] = (u8)(v >> 24);
	p[1] = (u8)(v >> 16);
	p[2] = (u8)(v >> 8);
	p[3] = (u8)v;
}

void TcpPutHeader(u8 *p, u16 sport, u16 dport, tcp_seq seq, tcp_seq ack, int hdrlen, u8 flags, u16 win, u16 urp) {
	Put16(p, sport);
	Put16(p + 2, dport);
	Put32(p + 4, seq);
	Put32(p + 8, ack);
	p[12] = (u8)((hdrlen >> 2) << 4);
	p[13] = flags;
	Put16(p + 14, win);
	Put16(p + 16, 0);
	Put16(p + 18, urp);
}

// A framed segment leaves with th_sum 00 00: the template is zeroed and nothing fills it in
// (FUN_0002516c, FUN_0002651c, FUN_00024c54).
int TcpTransmit(EngineState *s, int conn, u32 src, u32 dst, u32 tflags, u16 udpSrc, u16 udpDst, u8 *segment, size_t len) {
	OutSegment out;
	out.conn = conn;
	out.srcAddr = src;
	out.dstAddr = dst;
	out.framed = (tflags & TF_FRAMED) != 0;
	out.encrypt = (tflags & TF_ENCRYPT) != 0;
	out.mac = (tflags & TF_MAC) != 0;
	out.udpSrcPort = out.framed ? udpSrc : 0;
	out.udpDstPort = out.framed ? udpDst : 0;
	out.data = segment;
	out.len = len;
	if (!out.framed) {
		Put16(segment + 16, TcpChecksum(src, dst, segment, len));
	}
	if (!s->output) {
		return 0;
	}
	return s->output(out);
}

/*
 * Tcp output routine: figure out what should be sent and send it.
 */
int tcp_output(EngineState *s, Conn *c) {
	if (!c->hasPcb) {
		return ERR_INVAL;
	}
	Tcpcb *tp = &c->tp;
	Socket *so = &c->so;
	s32 len, win;
	int off, flags, error;
	u8 opt[MAX_TCPOPTLEN];
	int optlen, hdrlen;
	int idle, sendalot;
	int txsegsize, rxsegsize;

	tcp_segsize(s, c, &txsegsize, &rxsegsize);

	/*
	 * Determine length of data that should be transmitted,
	 * and flags that will be used.
	 * If there is some data or critical controls (SYN, RST)
	 * to send, then transmit; otherwise, investigate further.
	 */
	idle = (tp->snd_max == tp->snd_una);
	if (idle && (s16)tp->t_idle >= tp->t_rxtcur) {
		/*
		 * We have been idle for "a while" and no acks are
		 * expected to clock out any data we send --
		 * slow start to get ack "clock" running again.
		 */
		// The firmware lowers the window to the initial one; it never raises it here.
		tp->snd_cwnd = std::min(tp->snd_cwnd, tcp_initial_window(s, (u32)txsegsize));
	}
again:
	sendalot = 0;
	off = (int)(tp->snd_nxt - tp->snd_una);
	win = (s32)std::min(tp->snd_wnd, tp->snd_cwnd);

	flags = tcp_outflags[tp->t_state];
	/*
	 * If in persist timeout with window of 0, send 1 byte.
	 * Otherwise, if window is small but nonzero
	 * and timer expired, we will send what we can
	 * and go to transmit state.
	 */
	if (tp->t_force) {
		if (win == 0) {
			/*
			 * If we still have some data to send, then
			 * clear the FIN bit.  Usually this would
			 * happen below when it realizes that we
			 * aren't sending all the data.  However,
			 * if we have exactly 1 byte of unset data,
			 * then it won't clear the FIN bit below,
			 * and if we are in persist state, we wind
			 * up sending the packet without recording
			 * that we sent the FIN bit.
			 *
			 * We can't just blindly clear the FIN bit,
			 * because if we don't have any more data
			 * to send then the probe will be the FIN
			 * itself.
			 */
			if (off < (int)so->so_snd.cc()) {
				flags &= ~TH_FIN;
			}
			win = 1;
		} else {
			tp->t_timer[TCPT_PERSIST] = 0;
			tp->t_rxtshift = 0;
		}
	}

	if (win < (s32)so->so_snd.cc()) {
		len = win - off;
		flags &= ~TH_FIN;
	} else {
		len = (s32)so->so_snd.cc() - off;
	}

	if (len < 0) {
		/*
		 * If FIN has been sent but not acked,
		 * but we haven't been called to retransmit,
		 * len will be -1.  Otherwise, window shrank
		 * after we sent into it.  If window shrank to 0,
		 * cancel pending retransmit, pull snd_nxt back
		 * to (closed) window, and set the persist timer
		 * if it isn't already going.  If the window didn't
		 * close completely, just wait for an ACK.
		 */
		// With snd_nxt already past the FIN this is what keeps the FIN from being sent
		// again; the firmware has no TF_SENTFIN.
		len = 0;
		flags &= ~TH_FIN;
		if (win == 0) {
			tp->t_timer[TCPT_REXMT] = 0;
			tp->t_rxtshift = 0;
			tp->snd_nxt = tp->snd_una;
			if (tp->t_timer[TCPT_PERSIST] == 0) {
				tcp_setpersist(s, tp);
			}
		}
	}
	if (len > txsegsize) {
		len = txsegsize;
		flags &= ~TH_FIN;
		sendalot = 1;
	}

	win = so->so_rcv.space();

	/*
	 * Sender silly window avoidance.  If connection is idle
	 * and can send all data, a maximum segment,
	 * at least a maximum default-size segment do it,
	 * or are forced, do it; otherwise don't bother.
	 * If peer's buffer is tiny, then send
	 * when window is at least half open.
	 * If retransmitting (possibly after persist timer forced us
	 * to send into a small window), then must resend.
	 */
	if (len) {
		if (len == txsegsize) {
			goto send;
		}
		if (!(so->so_state & SS_MORETOCOME) && (idle || (tp->t_flags & TF_NODELAY)) && len + off >= (s32)so->so_snd.cc()) {
			goto send;
		}
		if (tp->t_force) {
			goto send;
		}
		if ((u32)len >= tp->max_sndwnd / 2) {
			goto send;
		}
		if (SEQ_LT(tp->snd_nxt, tp->snd_max)) {
			goto send;
		}
	}

	/*
	 * Compare available window to amount of window
	 * known to peer (as advertised window less
	 * next expected input).  If the difference is at least two
	 * max size segments, or at least 50% of the maximum possible
	 * window, then want to send a window update to peer.
	 */
	if (win > 0) {
		/*
		 * "adv" is the amount we can increase the window,
		 * taking into account that we are limited by
		 * TCP_MAXWIN << tp->rcv_scale.
		 */
		const s32 adv = std::min(win, (s32)(TCP_MAXWIN << tp->rcv_scale)) - (s32)(tp->rcv_adv - tp->rcv_nxt);

		if (adv >= (s32)(2 * rxsegsize)) {
			goto send;
		}
		if (2 * adv >= (s32)so->so_rcv.sb_hiwat) {
			goto send;
		}
	}

	/*
	 * Send if we owe peer an ACK.
	 */
	if (tp->t_flags & TF_ACKNOW) {
		goto send;
	}
	if (flags & (TH_SYN | TH_FIN | TH_RST)) {
		goto send;
	}
	if (SEQ_GT(tp->snd_up, tp->snd_una)) {
		goto send;
	}

	/*
	 * TCP window updates are not reliable, rather a polling protocol
	 * using ``persist'' packets is used to insure receipt of window
	 * updates.  The three ``states'' for the output side are:
	 *	idle			not doing retransmits or persists
	 *	persisting		to move a small or zero window
	 *	(re)transmitting	and thereby not persisting
	 *
	 * tp->t_timer[TCPT_PERSIST]
	 *	is set when we are in persist state.
	 * tp->t_force
	 *	is set when we are called to send a persist packet.
	 * tp->t_timer[TCPT_REXMT]
	 *	is set when we are retransmitting
	 * The output side is idle when both timers are zero.
	 *
	 * If send window is too small, there is data to transmit, and no
	 * retransmit or persist is pending, then go to persist state.
	 * If nothing happens soon, send when timer expires:
	 * if window is nonzero, transmit what we can,
	 * otherwise force out a byte.
	 */
	if (so->so_snd.cc() && tp->t_timer[TCPT_REXMT] == 0 && tp->t_timer[TCPT_PERSIST] == 0) {
		tp->t_rxtshift = 0;
		tcp_setpersist(s, tp);
	}

	/*
	 * No reason to send a segment, just return.
	 */
	return 0;

send:
	/*
	 * Before ESTABLISHED, force sending of initial options
	 * unless TCP set not to do any options.
	 */
	optlen = 0;
	if (flags & TH_SYN) {
		tp->snd_nxt = tp->iss;
		tp->t_ourmss = (u16)tcp_mss_to_advertise(s, c->inp.inp_faddr, tp->t_usermss);
		if ((tp->t_flags & TF_NOOPT) == 0) {
			opt[0] = TCPOPT_MAXSEG;
			opt[1] = TCPOLEN_MAXSEG;
			Put16(opt + 2, tp->t_ourmss);
			optlen = 4;

			if ((tp->t_flags & TF_REQ_SCALE) && ((flags & TH_ACK) == 0 || (tp->t_flags & TF_RCVD_SCALE))) {
				opt[optlen] = TCPOPT_NOP;
				opt[optlen + 1] = TCPOPT_WINDOW;
				opt[optlen + 2] = TCPOLEN_WINDOW;
				opt[optlen + 3] = tp->request_r_scale;
				optlen += 4;
			}
		}
	}

	/*
	 * Send a timestamp and echo-reply if this is a SYN and our side
	 * wants to use timestamps (TF_REQ_TSTMP is set) or both our side
	 * and our peer have sent timestamps in our SYN's.
	 */
	if ((tp->t_flags & (TF_REQ_TSTMP | TF_NOOPT)) == TF_REQ_TSTMP && (flags & TH_RST) == 0 &&
		((flags & (TH_SYN | TH_ACK)) == TH_SYN || (tp->t_flags & TF_RCVD_TSTMP))) {
		/* Form timestamp option as shown in appendix A of RFC 1323. */
		Put32(opt + optlen, TCPOPT_TSTAMP_HDR);
		Put32(opt + optlen + 4, s->tcp_now);
		Put32(opt + optlen + 8, tp->ts_recent);
		optlen += TCPOLEN_TSTAMP_APPA;
	}

	hdrlen = TCP_HDR_SIZE + optlen;

	{
		std::vector<u8> pkt((size_t)hdrlen + (size_t)len);
		if (len) {
			std::copy(so->so_snd.data.begin() + off, so->so_snd.data.begin() + off + len, pkt.begin() + hdrlen);
			/*
			 * If we're sending everything we've got, set PUSH.
			 * (This will keep happy those implementations which only
			 * give data to the user when a buffer fills or
			 * a PUSH comes in.)
			 */
			if (off + len == (s32)so->so_snd.cc()) {
				flags |= TH_PUSH;
			}
			if (!(tp->t_force && len == 1) && SEQ_LT(tp->snd_nxt, tp->snd_max)) {
				s->statSndRexmitPack++;
			}
		}

		/*
		 * If we are doing retransmissions, then snd_nxt will
		 * not reflect the first unsent octet.  For ACK only
		 * packets, we do not want the sequence number of the
		 * retransmitted packet, we want the sequence number
		 * of the next unsent octet.  So, if there is no data
		 * (and no SYN or FIN), use snd_max instead of snd_nxt
		 * when filling in ti_seq.  But if we are in persist
		 * state, snd_max might reflect one byte beyond the
		 * right edge of the window, so use snd_nxt in that
		 * case, since we know we aren't doing a retransmission.
		 * (retransmit and persist are mutually exclusive...)
		 */
		tcp_seq seq;
		if (len || (flags & (TH_SYN | TH_FIN)) || tp->t_timer[TCPT_PERSIST]) {
			seq = tp->snd_nxt;
		} else {
			seq = tp->snd_max;
		}

		/*
		 * Calculate receive window.  Don't shrink window,
		 * but avoid silly window syndrome.
		 */
		if (win < (s32)(so->so_rcv.sb_hiwat / 4) && win < (s32)rxsegsize) {
			win = 0;
		}
		if (win > (s32)(TCP_MAXWIN << tp->rcv_scale)) {
			win = (s32)(TCP_MAXWIN << tp->rcv_scale);
		}
		if (win < (s32)(tp->rcv_adv - tp->rcv_nxt)) {
			win = (s32)(tp->rcv_adv - tp->rcv_nxt);
		}

		u16 urp = 0;
		u8 thflags = (u8)flags;
		if (SEQ_GT(tp->snd_up, tp->snd_nxt)) {
			urp = (u16)std::min(tp->snd_up - tp->snd_nxt, (u32)65535);
			thflags |= TH_URG;
		} else {
			/*
			 * If no urgent pointer to send, then we pull
			 * the urgent pointer to the left edge of the send window
			 * so that it doesn't drift into the send window on sequence
			 * number wraparound.
			 */
			tp->snd_up = tp->snd_una;		/* drag it along */
		}

		TcpPutHeader(pkt.data(), c->inp.inp_lport, c->inp.inp_fport, seq, tp->rcv_nxt, hdrlen, thflags, (u16)(win >> tp->rcv_scale), urp);
		if (optlen) {
			memcpy(pkt.data() + TCP_HDR_SIZE, opt, optlen);
		}

		/*
		 * In transmit state, time the transmission and arrange for
		 * the retransmit.  In persist state, just set snd_max.
		 */
		if (tp->t_force == 0 || tp->t_timer[TCPT_PERSIST] == 0) {
			const tcp_seq startseq = tp->snd_nxt;

			/*
			 * Advance snd_nxt over sequence space of this segment.
			 */
			if (flags & (TH_SYN | TH_FIN)) {
				tp->snd_nxt++;
			}
			tp->snd_nxt += len;
			if (SEQ_GT(tp->snd_nxt, tp->snd_max)) {
				tp->snd_max = tp->snd_nxt;
				/*
				 * Time this transmission if not a retransmission and
				 * not currently timing anything.
				 */
				if (tp->t_rtt == 0) {
					tp->t_rtt = 1;
					tp->t_rtseq = startseq;
				}
			}

			/*
			 * Set retransmit timer if not currently set,
			 * and not doing an ack or a keep-alive probe.
			 * Initial value for retransmit timer is smoothed
			 * round-trip time + 2 * round-trip time variance.
			 * Initialize shift counter which is used for backoff
			 * of retransmit time.
			 */
			if (tp->t_timer[TCPT_REXMT] == 0 && tp->snd_nxt != tp->snd_una) {
				tp->t_timer[TCPT_REXMT] = s->slowTicks + tp->t_rxtcur;
				if (tp->t_timer[TCPT_PERSIST]) {
					tp->t_timer[TCPT_PERSIST] = 0;
					tp->t_rxtshift = 0;
				}
			}
		} else if (SEQ_GT(tp->snd_nxt + len, tp->snd_max)) {
			tp->snd_max = tp->snd_nxt + len;
		}

		error = TcpTransmit(s, c->id, c->inp.inp_laddr, c->inp.inp_faddr, tp->t_flags, tp->t_udp_lport, tp->t_udp_fport, pkt.data(), pkt.size());
	}
	// The callback may not call back into the engine, so c and tp are still good.
	if (error) {
		if (error == ERR_NOBUFS) {
			tcp_quench(s, c);
			return 0;
		}
		// EHOSTUNREACH 0x76 and ENETDOWN 0x73 are remembered, not reported.
		if ((error == 0x76 || error == 0x73) && TCPS_HAVERCVDSYN(tp->t_state)) {
			tp->t_softerror = (s16)error;
			return 0;
		}
		return error;
	}

	/*
	 * Data sent (as far as we can tell).
	 * If this advertises a larger window than any other segment,
	 * then remember the size of the advertised window.
	 * Any pending ACK has now been sent.
	 */
	if (win > 0 && SEQ_GT(tp->rcv_nxt + win, tp->rcv_adv)) {
		tp->rcv_adv = tp->rcv_nxt + win;
	}
	tp->last_ack_sent = tp->rcv_nxt;
	tp->t_flags &= ~TF_ACKNOW;
	tcp_delack_clear(s, c);
	if (sendalot) {
		goto again;
	}
	return 0;
}

// tcp_setpersist (FUN_00026000): the retransmit value, at least t_rttmin, times the backoff,
// held between 10 and 120 ticks.
void tcp_setpersist(EngineState *s, Tcpcb *tp) {
	int t = ((tp->t_srtt >> 2) + tp->t_rttvar) >> 3;
	if (t < tp->t_rttmin) {
		t = tp->t_rttmin;
	}
	/*
	 * Start/restart persistance timer.
	 */
	tp->t_timer[TCPT_PERSIST] = s->slowTicks + TcpRangeSet(t * s->params.backoff[tp->t_rxtshift], TCPTV_PERSMIN, TCPTV_PERSMAX);
	if (tp->t_rxtshift < TCP_MAXRXTSHIFT) {
		tp->t_rxtshift++;
	}
}

}  // namespace InetTcp
