/*
 * Copyright (c) 1982, 1986, 1988, 1990, 1993, 1994, 1995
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
 *	@(#)tcp_input.c	8.12 (Berkeley) 5/24/95
 */

// Derived from 4.4BSD-Lite2 sys/netinet/tcp_input.c for PPSSPP's TCP engine. Clause 3 of the
// original licence (the advertising clause) is omitted as the Regents' letter of 1999-07-22
// directs.
//
// Changed from the original: C++, on the engine's own structures, the segment already parsed
// to host order; and the logic follows OFW 6.60 pspnet_inet.prx tcp_input (FUN_00020748)
// wherever that differs from Lite2. The differences, all read from the firmware:
//  - a listening socket hands SYNs and their ACKs to the SYN cache; Lite2's in-line LISTEN
//    case is gone;
//  - the keepalive timer is re-armed by a segment only once established;
//  - SYN_RECEIVED rejects a bad ACK before any trimming;
//  - a segment wholly left of the window is not dropped: it is emptied and processed, so an
//    old RST still resets;
//  - the second in-order segment while an ACK is delayed is acknowledged at once;
//  - a FIN counts only from ESTABLISHED on;
//  - ts_recent only moves forward, a zero echo is not an RTT sample, and srtt and rttvar use
//    NetBSD's scaling;
//  - the window update's third clause stands on its own;
//  - the reassembly queue merges adjacent segments (written from the behaviour of
//    FUN_0001fe74, not from NetBSD's source).

#include <algorithm>
#include <cstring>

#include "Core/Net/tcp/TcpVar.h"

namespace InetTcp {

// Internet checksum over the pseudo header and the segment. 0 for a segment that verifies.
u16 TcpChecksum(u32 src, u32 dst, const u8 *segment, size_t len) {
	u32 sum = 0;
	u8 pseudo[12];
	memcpy(pseudo, &src, 4);
	memcpy(pseudo + 4, &dst, 4);
	pseudo[8] = 0;
	pseudo[9] = 6;
	pseudo[10] = (u8)(len >> 8);
	pseudo[11] = (u8)len;
	for (int i = 0; i < 12; i += 2) {
		sum += (u32)((pseudo[i] << 8) | pseudo[i + 1]);
	}
	size_t i = 0;
	for (; i + 1 < len; i += 2) {
		sum += (u32)((segment[i] << 8) | segment[i + 1]);
	}
	if (i < len) {
		sum += (u32)(segment[i] << 8);
	}
	while (sum >> 16) {
		sum = (sum & 0xffff) + (sum >> 16);
	}
	return (u16)~sum;
}

// TCP_SETUP_ACK: delay the first in-order segment's ACK, send the second's at once.
// tcp_ack_on_push (0x324d0) is 0, so PUSH does not force one.
static void tcp_setup_ack(EngineState *s, Conn *c) {
	if (c->tp.t_flags & TF_DELACK) {
		c->tp.t_flags |= TF_ACKNOW;
	} else {
		tcp_delack_set(s, c);
	}
}

// tcp_reass (FUN_0001fe74). seg == nullptr only presents what is queued. Queued segments that
// touch are joined into one, and one call hands at most one (joined) segment to the socket.
// On a partial overlap the bytes already queued win.
int tcp_reass(EngineState *s, Conn *c, const Segment *seg) {
	Tcpcb *tp = &c->tp;
	if (seg) {
		ReassSeg in;
		in.seq = seg->seq;
		in.flags = seg->flags;
		in.data.assign(seg->data, seg->data + seg->len);
		size_t i = 0;
		while (i < tp->segq.size()) {
			ReassSeg &q = tp->segq[i];
			const tcp_seq qend = q.seq + (u32)q.data.size();
			const tcp_seq inend = in.seq + (u32)in.data.size();
			if (SEQ_GT(in.seq, qend)) {
				i++;
				continue;
			}
			if (SEQ_GT(q.seq, inend)) {
				break;
			}
			if (in.seq == qend) {
				// Queued segment ends where this one starts.
				q.data.insert(q.data.end(), in.data.begin(), in.data.end());
				q.flags |= in.flags;
				in = q;
				tp->segq.erase(tp->segq.begin() + i);
				continue;
			}
			if (q.seq == inend) {
				in.data.insert(in.data.end(), q.data.begin(), q.data.end());
				in.flags |= q.flags;
				tp->segq.erase(tp->segq.begin() + i);
				break;
			}
			if (SEQ_GEQ(in.seq, q.seq) && SEQ_LEQ(inend, qend)) {
				// Nothing new in it.
				return 0;
			}
			if (SEQ_LEQ(in.seq, q.seq) && SEQ_GEQ(inend, qend)) {
				tp->segq.erase(tp->segq.begin() + i);
				continue;
			}
			if (SEQ_LT(q.seq, in.seq)) {
				// Queued segment covers our front: keep its bytes, add our tail.
				const u32 overlap = qend - in.seq;
				q.data.insert(q.data.end(), in.data.begin() + overlap, in.data.end());
				q.flags |= in.flags;
				in = q;
				tp->segq.erase(tp->segq.begin() + i);
				continue;
			}
			// Queued segment covers our tail: cut ours and join.
			in.data.resize(q.seq - in.seq);
			in.data.insert(in.data.end(), q.data.begin(), q.data.end());
			in.flags = q.flags;
			tp->segq.erase(tp->segq.begin() + i);
			break;
		}
		tp->segq.insert(tp->segq.begin() + i, in);
	}

	/*
	 * Present data to user, advancing rcv_nxt through
	 * completed sequence space.
	 */
	if (!TCPS_HAVEESTABLISHED(tp->t_state)) {
		return 0;
	}
	if (tp->segq.empty() || tp->segq[0].seq != tp->rcv_nxt) {
		return 0;
	}
	ReassSeg &q = tp->segq[0];
	tp->rcv_nxt += (u32)q.data.size();
	const int flags = q.flags & TH_FIN;
	if (!(c->so.so_state & SS_CANTRCVMORE)) {
		sbappend_rcv(&c->so.so_rcv, q.data.data(), q.data.size());
	}
	tp->segq.erase(tp->segq.begin());
	sorwakeup(s, c);
	return flags;
}

// tcp_dooptions (FUN_00022c2c). The MSS is only recorded; the caller applies it.
void tcp_dooptions(EngineState *s, Tcpcb *tp, const u8 *cp, int cnt, u8 thflags, TcpOptInfo *oi) {
	int opt, optlen;

	for (; cnt > 0; cnt -= optlen, cp += optlen) {
		opt = cp[0];
		if (opt == TCPOPT_EOL) {
			break;
		}
		if (opt == TCPOPT_NOP) {
			optlen = 1;
		} else {
			if (cnt < 2) {
				break;
			}
			optlen = cp[1];
			if (optlen < 2 || optlen > cnt) {
				break;
			}
		}
		switch (opt) {

		default:
			continue;

		case TCPOPT_MAXSEG:
			if (optlen != TCPOLEN_MAXSEG) {
				continue;
			}
			if (!(thflags & TH_SYN)) {
				continue;
			}
			oi->maxseg = (u16)((cp[2] << 8) | cp[3]);
			break;

		case TCPOPT_WINDOW:
			if (optlen != TCPOLEN_WINDOW) {
				continue;
			}
			if (!(thflags & TH_SYN)) {
				continue;
			}
			tp->t_flags |= TF_RCVD_SCALE;
			tp->requested_s_scale = (u8)std::min((int)cp[2], TCP_MAX_WINSHIFT);
			break;

		case 4:
			// SACK permitted. Noted and never used: no SACK option is ever sent.
			if (optlen != 2) {
				continue;
			}
			if (!(thflags & TH_SYN)) {
				continue;
			}
			tp->t_flags &= ~TF_CANT_TXSACK;
			break;

		case TCPOPT_TIMESTAMP:
			if (optlen != TCPOLEN_TIMESTAMP) {
				continue;
			}
			oi->ts_present = true;
			oi->ts_val = ((u32)cp[2] << 24) | ((u32)cp[3] << 16) | ((u32)cp[4] << 8) | cp[5];
			oi->ts_ecr = ((u32)cp[6] << 24) | ((u32)cp[7] << 16) | ((u32)cp[8] << 8) | cp[9];

			/*
			 * A timestamp received in a SYN makes
			 * it ok to send timestamp requests and replies.
			 */
			if (thflags & TH_SYN) {
				tp->t_flags |= TF_RCVD_TSTMP;
				tp->ts_recent = oi->ts_val;
				tp->ts_recent_age = s->tcp_now;
			}
			break;
		}
	}
}

/*
 * Collect new round-trip time estimate
 * and update averages and current timeout.
 */
// tcp_xmit_timer (FUN_00022f54): srtt with 5 fraction bits, rttvar with 4, and a floor of the
// sample plus one tick under the retransmit value.
void tcp_xmit_timer(Tcpcb *tp, int rtt) {
	s16 delta;

	rtt--;
	if (tp->t_srtt != 0) {
		delta = (s16)((rtt << 2) - (tp->t_srtt >> TCP_RTT_SHIFT));
		if ((tp->t_srtt += delta) <= 0) {
			tp->t_srtt = 1 << 2;
		}
		if (delta < 0) {
			delta = -delta;
		}
		delta -= (tp->t_rttvar >> TCP_RTTVAR_SHIFT);
		if ((tp->t_rttvar += delta) <= 0) {
			tp->t_rttvar = 1 << 2;
		}
	} else {
		/*
		 * No rtt measurement yet - use the unsmoothed rtt.
		 * Set the variance to half the rtt (so our first
		 * retransmit happens at 3*rtt).
		 */
		tp->t_srtt = (s16)(rtt << (TCP_RTT_SHIFT + 2));
		tp->t_rttvar = (s16)(rtt << (TCP_RTTVAR_SHIFT + 2 - 1));
	}
	tp->t_rtt = 0;
	tp->t_rxtshift = 0;

	tp->t_rxtcur = (s16)TcpRangeSet(TCP_REXMTVAL(tp), std::max((int)tp->t_rttmin, rtt + 2), TCPTV_REXMTMAX);

	/*
	 * We received an ack for a packet that wasn't retransmitted;
	 * it is probably safe to discard any error indications we've
	 * received recently.  This isn't quite right, but close enough
	 * for now (a route might have failed after we sent a segment,
	 * and the return path might not be symmetrical).
	 */
	tp->t_softerror = 0;
}

/*
 * Pull out of band byte out of a segment so
 * it doesn't appear in the user's data queue.
 * It is still reflected in the segment length for
 * sequencing purposes.
 */
static void tcp_pulloutofband(Tcpcb *tp, std::vector<u8> *data, int urp) {
	const int cnt = urp - 1;
	if (cnt >= 0 && cnt < (int)data->size()) {
		tp->t_iobc = (*data)[cnt];
		tp->t_oobflags |= TCPOOB_HAVEDATA;
		data->erase(data->begin() + cnt);
	}
}

static u32 Swap32(u32 v) {
	return (v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24);
}

/*
 * TCP input routine, follows pages 65-76 of the
 * protocol specification dated September, 1981 very closely.
 */
void tcp_input(EngineState *s, Segment *seg, const u8 *optp, int optlen) {
	Conn *c;
	// tc is c while it still has a control block; nullptr is Lite2's "tp == 0".
	Conn *tc = nullptr;
	Tcpcb *tp = nullptr;
	Socket *so = nullptr;
	int tiflags;
	s32 todrop, acked;
	int ourfinisacked, needoutput = 0;
	u32 tiwin;
	TcpOptInfo oi;
	bool retried = false;
	// A copy of the payload, made only when an urgent byte has to be cut out of it.
	std::vector<u8> pulled;
	bool didPull = false;

	tiflags = seg->flags;

	/*
	 * Locate pcb for segment.
	 */
findpcb:
	c = in_pcblookup_connect(s, seg->src, seg->sport, seg->dst, seg->dport);
	if (!c) {
		c = in_pcblookup_bind(s, seg->dst, seg->dport);
	}

	/*
	 * If the state is CLOSED (i.e., TCB does not exist) then
	 * all data in the incoming segment is discarded.
	 * If the TCB exists but is in CLOSED state, it is embryonic,
	 * but should either do a listen or a connect soon.
	 */
	if (!c || !c->hasPcb) {
		goto dropwithreset;
	}
	tc = c;
	tp = &c->tp;
	so = &c->so;
	if (retried && !(tp->t_flags & TF_FRAMED)) {
		// Second pass after a TIME_WAIT restart: the firmware checksums a header it has
		// already rewritten, which fails.
		s->statRcvBadSum++;
		return;
	}
	if (tp->t_state == TCPS_CLOSED) {
		return;
	}

	/* Unscale the window into a 32-bit value. */
	if ((tiflags & TH_SYN) == 0) {
		tiwin = seg->win << tp->snd_scale;
	} else {
		tiwin = seg->win;
	}

	if (so->so_options & SO_OPT_ACCEPTCONN) {
		if ((tiflags & (TH_RST | TH_ACK | TH_SYN)) != TH_SYN) {
			if (tiflags & TH_RST) {
				syn_cache_reset(s, seg);
				return;
			}
			if ((tiflags & (TH_ACK | TH_SYN)) == (TH_ACK | TH_SYN) || !(tiflags & TH_ACK)) {
				// The RST for a bad segment at a listener has no control block behind it.
				tc = nullptr;
				goto dropwithreset;
			}
			Conn *nc = syn_cache_get(s, c, seg);
			if (!nc) {
				tc = nullptr;
				goto dropwithreset;
			}
			if (nc == c) {
				return;
			}
			c = tc = nc;
			tp = &c->tp;
			so = &c->so;
			tiwin <<= tp->snd_scale;
		} else {
			/*
			 * Received a SYN.
			 */
			// A socket connecting to itself, or a full accept queue: no answer at all.
			if (seg->sport == seg->dport && seg->src == seg->dst) {
				return;
			}
			if ((int)so->so_q.size() > so->so_qlimit) {
				return;
			}
			syn_cache_add(s, c, seg, optp, optlen);
			return;
		}
	} else if (tp->t_state == TCPS_LISTEN) {
		// Listening state without SO_ACCEPTCONN cannot be reached through the socket calls.
		return;
	}

	/*
	 * Segment received on connection.
	 * Reset idle time and keep-alive timer.
	 */
	tp->t_idle = 0;
	if (TCPS_HAVEESTABLISHED(tp->t_state)) {
		tp->t_timer[TCPT_KEEP] = s->slowTicks + s->params.keepidle;
	}

	if (optp) {
		tcp_dooptions(s, tp, optp, optlen, seg->flags, &oi);
	}

	/*
	 * Header prediction: check for the two common cases
	 * of a uni-directional data xfer.  If the packet has
	 * no control flags, is in-sequence, the window didn't
	 * change and we're not retransmitting, it's a
	 * candidate.  If the length is zero and the ack moved
	 * forward, we're the sender side of the xfer.  Just
	 * free the data acked & wake any higher level process
	 * that was blocked waiting for space.  If the length
	 * is non-zero and the ack didn't move, we're the
	 * receiver side.  If we're getting packets in-order
	 * (the reassembly queue is empty), add the data to
	 * the socket buffer and note that we need a delayed ack.
	 */
	if (tp->t_state == TCPS_ESTABLISHED &&
		(tiflags & (TH_SYN | TH_FIN | TH_RST | TH_URG | TH_ACK)) == TH_ACK &&
		(!oi.ts_present || TSTMP_GEQ(oi.ts_val, tp->ts_recent)) &&
		seg->seq == tp->rcv_nxt &&
		tiwin && tiwin == tp->snd_wnd &&
		tp->snd_nxt == tp->snd_max) {

		/*
		 * If last ACK falls within this segment's sequence numbers,
		 *  record the timestamp.
		 */
		if (oi.ts_present && SEQ_LEQ(seg->seq, tp->last_ack_sent) && SEQ_LT(tp->last_ack_sent, seg->seq + seg->len)) {
			tp->ts_recent_age = s->tcp_now;
			tp->ts_recent = oi.ts_val;
		}

		if (seg->len == 0) {
			if (SEQ_GT(seg->ack, tp->snd_una) && SEQ_LEQ(seg->ack, tp->snd_max) &&
				tp->snd_cwnd >= tp->snd_wnd && tp->t_dupacks < TCPREXMTTHRESH) {
				/*
				 * this is a pure ack for outstanding data.
				 */
				if (oi.ts_present && oi.ts_ecr) {
					tcp_xmit_timer(tp, (int)(s->tcp_now - oi.ts_ecr + 1));
				} else if (tp->t_rtt && SEQ_GT(seg->ack, tp->t_rtseq)) {
					tcp_xmit_timer(tp, tp->t_rtt);
				}
				acked = (s32)(seg->ack - tp->snd_una);
				sbdrop_snd(&so->so_snd, (u32)acked);
				tp->snd_una = tp->snd_recover = seg->ack;

				/*
				 * If all outstanding data are acked, stop
				 * retransmit timer, otherwise restart timer
				 * using current (possibly backed-off) value.
				 * If process is waiting for space,
				 * wakeup/selwakeup/signal.  If data
				 * are ready to send, let tcp_output
				 * decide between more output or persist.
				 */
				if (tp->snd_una == tp->snd_max) {
					tp->t_timer[TCPT_REXMT] = 0;
				} else if (tp->t_timer[TCPT_PERSIST] == 0) {
					tp->t_timer[TCPT_REXMT] = s->slowTicks + tp->t_rxtcur;
				}

				sowwakeup(s, c);
				if (so->so_snd.cc()) {
					tcp_output(s, c);
				}
				return;
			}
		} else if (seg->ack == tp->snd_una && tp->segq.empty() && seg->len <= so->so_rcv.space()) {
			/*
			 * this is a pure, in-sequence data packet
			 * with nothing on the reassembly queue and
			 * we have enough buffer space to take it.
			 */
			tp->rcv_nxt += (u32)seg->len;
			// Data for a socket that was shut down for reading is acknowledged and thrown
			// away.
			if (!(so->so_state & SS_CANTRCVMORE)) {
				sbappend_rcv(&so->so_rcv, seg->data, (size_t)seg->len);
			}
			sorwakeup(s, c);
			tcp_setup_ack(s, c);
			if (tp->t_flags & TF_ACKNOW) {
				tcp_output(s, c);
			}
			return;
		}
	}

	/*
	 * Calculate amount of space in receive window,
	 * and then do TCP input processing.
	 * Receive window is amount of space in rcv queue,
	 * but not less than advertised window.
	 */
	{
		s32 win = so->so_rcv.space();
		if (win < 0) {
			win = 0;
		}
		tp->rcv_wnd = (u32)std::max(win, (s32)(tp->rcv_adv - tp->rcv_nxt));
	}

	switch (tp->t_state) {

	// An ACK that cannot be for our SYN-ACK is refused before anything else is looked at.
	case TCPS_SYN_RECEIVED:
		if ((tiflags & TH_ACK) && (SEQ_LEQ(seg->ack, tp->iss) || SEQ_GT(seg->ack, tp->snd_max))) {
			goto dropwithreset;
		}
		break;

	/*
	 * If the state is SYN_SENT:
	 *	if seg contains an ACK, but not for our SYN, drop the input.
	 *	if seg contains a RST, then drop the connection.
	 *	if seg does not contain SYN, then drop it.
	 * Otherwise this is an acceptable SYN segment
	 *	initialize tp->rcv_nxt and tp->irs
	 *	if seg contains ack then advance tp->snd_una
	 *	if SYN has been acked change to ESTABLISHED else SYN_RCVD state
	 *	arrange for segment to be acked (eventually)
	 *	continue processing rest of data/controls, beginning with URG
	 */
	case TCPS_SYN_SENT:
		if ((tiflags & TH_ACK) && (SEQ_LEQ(seg->ack, tp->iss) || SEQ_GT(seg->ack, tp->snd_max))) {
			goto dropwithreset;
		}
		if (tiflags & TH_RST) {
			if (tiflags & TH_ACK) {
				tcp_drop(s, c, ERR_CONNREFUSED);
			}
			return;
		}
		if ((tiflags & TH_SYN) == 0) {
			return;
		}
		if (tiflags & TH_ACK) {
			tp->snd_una = tp->snd_recover = seg->ack;
			if (SEQ_LT(tp->snd_nxt, tp->snd_una)) {
				tp->snd_nxt = tp->snd_una;
			}
			// Only an ACK stops the SYN's retransmit timer; a bare SYN (both ends opening at
			// once) leaves it running.
			tp->t_timer[TCPT_REXMT] = 0;
		}
		tp->irs = seg->seq;
		tcp_rcvseqinit(tp);
		tp->t_flags |= TF_ACKNOW;
		tcp_mss_from_peer(s, c, oi.maxseg);
		// One segment if our SYN was repeated, else the initial window.
		if (tp->t_flags & TF_SYN_REXMT) {
			tp->snd_cwnd = tp->t_peermss;
		} else {
			tp->snd_cwnd = tcp_initial_window(s, tp->t_peermss);
		}
		if ((tiflags & TH_ACK) && SEQ_GT(tp->snd_una, tp->iss)) {
			soisconnected(s, c);
			tcp_established(s, c);
			/* Do window scaling on this connection? */
			if ((tp->t_flags & (TF_RCVD_SCALE | TF_REQ_SCALE)) == (TF_RCVD_SCALE | TF_REQ_SCALE)) {
				tp->snd_scale = tp->requested_s_scale;
				tp->rcv_scale = tp->request_r_scale;
			}
			tcp_reass(s, c, nullptr);
			/*
			 * if we didn't have to retransmit the SYN,
			 * use its rtt as our initial srtt & rtt var.
			 */
			if (tp->t_rtt) {
				tcp_xmit_timer(tp, tp->t_rtt);
			}
		} else {
			tp->t_state = TCPS_SYN_RECEIVED;
		}

		/*
		 * Advance ti->ti_seq to correspond to first data byte.
		 * If data, trim to stay within window,
		 * dropping FIN if necessary.
		 */
		seg->seq++;
		if (seg->len > (s32)tp->rcv_wnd) {
			seg->len = (s32)tp->rcv_wnd;
			tiflags &= ~TH_FIN;
		}
		tp->snd_wl1 = seg->seq - 1;
		tp->rcv_up = seg->seq;
		goto step6;
	}

	/*
	 * States other than LISTEN or SYN_SENT.
	 * First check timestamp, if present.
	 * Then check that at least some bytes of segment are within
	 * receive window.  If segment begins before rcv_nxt,
	 * drop leading data (and SYN); if nothing left, just ack.
	 *
	 * RFC 1323 PAWS: If we have a timestamp reply on this segment
	 * and it's less than ts_recent, drop it.
	 */
	if (oi.ts_present && (tiflags & TH_RST) == 0 && tp->ts_recent && TSTMP_LT(oi.ts_val, tp->ts_recent)) {

		/* Check to see if ts_recent is over 24 days old.  */
		if ((s32)(s->tcp_now - tp->ts_recent_age) > (s32)TCP_PAWS_IDLE) {
			/*
			 * Invalidate ts_recent.  If this segment updates
			 * ts_recent, the age will be reset later and ts_recent
			 * will get a valid value.  If it does not, setting
			 * ts_recent to zero will at least satisfy the
			 * requirement that zero be placed in the timestamp
			 * echo reply when ts_recent isn't valid.  The
			 * age isn't reset until we get a valid ts_recent
			 * because we don't want out-of-order segments to be
			 * dropped when ts_recent is old.
			 */
			tp->ts_recent = 0;
		} else {
			goto dropafterack;
		}
	}

	todrop = (s32)(tp->rcv_nxt - seg->seq);
	if (todrop > 0) {
		if (tiflags & TH_SYN) {
			tiflags &= ~TH_SYN;
			seg->seq++;
			if (seg->urp > 1) {
				seg->urp--;
			} else {
				tiflags &= ~TH_URG;
			}
			todrop--;
		}
		if (todrop > seg->len || (todrop == seg->len && (tiflags & TH_FIN) == 0)) {
			// All of it is old. Lite2 acknowledges and drops here; the firmware empties the
			// segment and goes on, so its RST and ACK are still acted on.
			tiflags &= ~TH_FIN;
			tp->t_flags |= TF_ACKNOW;
			todrop = seg->len;
		}
		seg->data += todrop;
		seg->seq += (u32)todrop;
		seg->len -= todrop;
		if (seg->urp > todrop) {
			seg->urp -= todrop;
		} else {
			tiflags &= ~TH_URG;
			seg->urp = 0;
		}
	}

	/*
	 * If new data are received on a connection after the
	 * user processes are gone, then RST the other end.
	 */
	if ((so->so_state & SS_NOFDREF) && tp->t_state > TCPS_CLOSE_WAIT && seg->len) {
		tcp_close(s, c);
		tc = nullptr;
		goto dropwithreset;
	}

	/*
	 * If segment ends after window, drop trailing data
	 * (and PUSH and FIN); if nothing left, just ACK.
	 */
	todrop = (s32)((seg->seq + (u32)seg->len) - (tp->rcv_nxt + tp->rcv_wnd));
	if (todrop > 0) {
		if (todrop >= seg->len) {
			/*
			 * If a new connection request is received
			 * while in TIME_WAIT, drop the old connection
			 * and start over if the sequence numbers
			 * are above the previous ones.
			 */
			if ((tiflags & TH_SYN) && tp->t_state == TCPS_TIME_WAIT && SEQ_GT(seg->seq, tp->rcv_nxt)) {
				// The firmware computes a new sequence base and discards it, closes the old
				// block and looks the segment up again (0x20d78..0x20d88) without putting
				// the header back in network order, so the second pass reads these four
				// fields byte-swapped.
				tcp_new_iss(s, tp->snd_nxt);
				tcp_close(s, c);
				tc = nullptr;
				seg->seq = Swap32(seg->seq);
				seg->ack = Swap32(seg->ack);
				seg->win = (u32)(((seg->win & 0xff) << 8) | ((seg->win >> 8) & 0xff));
				seg->urp = ((seg->urp & 0xff) << 8) | ((seg->urp >> 8) & 0xff);
				retried = true;
				goto findpcb;
			}
			/*
			 * If window is closed can only take segments at
			 * window edge, and have to drop data and PUSH from
			 * incoming segments.  Continue processing, but
			 * remember to ack.  Otherwise, drop segment
			 * and ack.
			 */
			if (tp->rcv_wnd == 0 && seg->seq == tp->rcv_nxt) {
				tp->t_flags |= TF_ACKNOW;
			} else {
				goto dropafterack;
			}
		}
		seg->len -= todrop;
		tiflags &= ~(TH_PUSH | TH_FIN);
	}

	/*
	 * If last ACK falls within this segment's sequence numbers,
	 * record its timestamp.
	 */
	if (oi.ts_present && TSTMP_GEQ(oi.ts_val, tp->ts_recent) && SEQ_LEQ(seg->seq, tp->last_ack_sent) &&
		SEQ_LT(tp->last_ack_sent, seg->seq + (u32)seg->len + ((tiflags & (TH_SYN | TH_FIN)) != 0))) {
		tp->ts_recent_age = s->tcp_now;
		tp->ts_recent = oi.ts_val;
	}

	/*
	 * If the RST bit is set examine the state:
	 *    SYN_RECEIVED STATE:
	 *	If passive open, return to LISTEN state.
	 *	If active open, inform user that connection was refused.
	 *    ESTABLISHED, FIN_WAIT_1, FIN_WAIT2, CLOSE_WAIT STATES:
	 *	Inform user that connection was reset, and close tcb.
	 *    CLOSING, LAST_ACK, TIME_WAIT STATES
	 *	Close the tcb.
	 */
	if (tiflags & TH_RST) {
		switch (tp->t_state) {

		case TCPS_SYN_RECEIVED:
			so->so_error = ERR_CONNREFUSED;
			goto close;

		case TCPS_ESTABLISHED:
		case TCPS_FIN_WAIT_1:
		case TCPS_FIN_WAIT_2:
		case TCPS_CLOSE_WAIT:
			so->so_error = ERR_CONNRESET;
		close:
			tp->t_state = TCPS_CLOSED;
			s->statConnDrops++;
			tcp_close(s, c);
			return;

		case TCPS_CLOSING:
		case TCPS_LAST_ACK:
		case TCPS_TIME_WAIT:
			tcp_close(s, c);
			return;
		}
	}

	/*
	 * If a SYN is in the window, then this is an
	 * error and we send an RST and drop the connection.
	 */
	if (tiflags & TH_SYN) {
		tcp_drop(s, c, ERR_CONNRESET);
		tc = nullptr;
		goto dropwithreset;
	}

	/*
	 * If the ACK bit is off we drop the segment and return.
	 */
	if ((tiflags & TH_ACK) == 0) {
		// The firmware still sends an ACK it already decided it owes.
		if (tp->t_flags & TF_ACKNOW) {
			goto dropafterack;
		}
		return;
	}

	/*
	 * Ack processing.
	 */
	switch (tp->t_state) {

	/*
	 * In SYN_RECEIVED state if the ack ACKs our SYN then enter
	 * ESTABLISHED state and continue processing, otherwise
	 * send an RST.
	 */
	case TCPS_SYN_RECEIVED:
		if (SEQ_GT(tp->snd_una, seg->ack) || SEQ_GT(seg->ack, tp->snd_max)) {
			goto dropwithreset;
		}
		soisconnected(s, c);
		tcp_established(s, c);
		/* Do window scaling? */
		if ((tp->t_flags & (TF_RCVD_SCALE | TF_REQ_SCALE)) == (TF_RCVD_SCALE | TF_REQ_SCALE)) {
			tp->snd_scale = tp->requested_s_scale;
			tp->rcv_scale = tp->request_r_scale;
		}
		tcp_reass(s, c, nullptr);
		tp->snd_wl1 = seg->seq - 1;
		[[fallthrough]];

	/*
	 * In ESTABLISHED state: drop duplicate ACKs; ACK out of range
	 * ACKs.  If the ack is in the range
	 *	tp->snd_una < ti->ti_ack <= tp->snd_max
	 * then advance tp->snd_una to ti->ti_ack and drop
	 * data from the retransmission queue.  If this ACK reflects
	 * more up to date window information we update our window information.
	 */
	case TCPS_ESTABLISHED:
	case TCPS_FIN_WAIT_1:
	case TCPS_FIN_WAIT_2:
	case TCPS_CLOSE_WAIT:
	case TCPS_CLOSING:
	case TCPS_LAST_ACK:
	case TCPS_TIME_WAIT:

		if (SEQ_LEQ(seg->ack, tp->snd_una)) {
			if (seg->len == 0 && tiwin == tp->snd_wnd) {
				/*
				 * If we have outstanding data (other than
				 * a window probe), this is a completely
				 * duplicate ack (ie, window info didn't
				 * change), the ack is the biggest we've
				 * seen and we've seen exactly our rexmt
				 * threshhold of them, assume a packet
				 * has been dropped and retransmit it.
				 * Kludge snd_nxt & the congestion
				 * window so we send only this one
				 * packet.
				 *
				 * We know we're losing at the current
				 * window size so do congestion avoidance
				 * (set ssthresh to half the current window
				 * and pull our congestion window back to
				 * the new ssthresh).
				 *
				 * Dup acks mean that packets have left the
				 * network (they're now cached at the receiver)
				 * so bump cwnd by the amount in the receiver
				 * to keep a constant cwnd packets in the
				 * network.
				 */
				if (tp->t_timer[TCPT_REXMT] == 0 || seg->ack != tp->snd_una) {
					tp->t_dupacks = 0;
				} else if (++tp->t_dupacks == TCPREXMTTHRESH) {
					// The NewReno branches around here are compiled into the firmware but
					// switched off (tcp_do_newreno at 0x324cc is 0), so they are left out.
					const tcp_seq onxt = tp->snd_nxt;
					u32 win = std::min(tp->snd_wnd, tp->snd_cwnd) / 2 / tp->t_segsz;

					if (win < 2) {
						win = 2;
					}
					tp->dbg_fastRexmits++;
					tp->snd_ssthresh = win * tp->t_segsz;
					tp->snd_recover = tp->snd_max;
					tp->t_timer[TCPT_REXMT] = 0;
					tp->t_rtt = 0;
					tp->snd_nxt = seg->ack;
					tp->snd_cwnd = tp->t_segsz;
					tcp_output(s, c);
					tp->snd_cwnd = tp->snd_ssthresh + tp->t_segsz * tp->t_dupacks;
					if (SEQ_GT(onxt, tp->snd_nxt)) {
						tp->snd_nxt = onxt;
					}
					return;
				} else if (tp->t_dupacks > TCPREXMTTHRESH) {
					tp->snd_cwnd += tp->t_segsz;
					tcp_output(s, c);
					return;
				}
			} else {
				if (tp->t_timer[TCPT_REXMT] != 0 && seg->ack == tp->snd_una) {
					if (seg->len != 0) {
						tp->dbg_dupWithData++;
					} else {
						tp->dbg_dupWndChanged++;
					}
				}
				tp->t_dupacks = 0;
			}
			break;
		}
		/*
		 * If the congestion window was inflated to account
		 * for the other side's cached packets, retract it.
		 */
		if (tp->t_dupacks >= TCPREXMTTHRESH && tp->snd_cwnd > tp->snd_ssthresh) {
			tp->snd_cwnd = tp->snd_ssthresh;
		}
		tp->t_dupacks = 0;
		if (SEQ_GT(seg->ack, tp->snd_max)) {
			goto dropafterack;
		}
		acked = (s32)(seg->ack - tp->snd_una);

		/*
		 * If we have a timestamp reply, update smoothed
		 * round trip time.  If no timestamp is present but
		 * transmit timer is running and timed sequence
		 * number was acked, update smoothed round trip time.
		 * Since we now have an rtt measurement, cancel the
		 * timer backoff (cf., Phil Karn's retransmit alg.).
		 * Recompute the initial retransmit timer.
		 */
		if (oi.ts_present && oi.ts_ecr) {
			tcp_xmit_timer(tp, (int)(s->tcp_now - oi.ts_ecr + 1));
		} else if (tp->t_rtt && SEQ_GT(seg->ack, tp->t_rtseq)) {
			tcp_xmit_timer(tp, tp->t_rtt);
		}

		/*
		 * If all outstanding data is acked, stop retransmit
		 * timer and remember to restart (more output or persist).
		 * If there is more data to be acked, restart retransmit
		 * timer, using current (possibly backed-off) value.
		 */
		if (seg->ack == tp->snd_max) {
			tp->t_timer[TCPT_REXMT] = 0;
			needoutput = 1;
		} else if (tp->t_timer[TCPT_PERSIST] == 0) {
			tp->t_timer[TCPT_REXMT] = s->slowTicks + tp->t_rxtcur;
		}
		/*
		 * When new data is acked, open the congestion window.
		 * If the window gives us less than ssthresh packets
		 * in flight, open exponentially (maxseg per packet).
		 * Otherwise open linearly: maxseg per window
		 * (maxseg * (maxseg / cwnd) per packet).
		 */
		{
			const u32 cw = tp->snd_cwnd;
			u32 incr = tp->t_segsz;

			if (cw > tp->snd_ssthresh) {
				incr = incr * incr / cw;
			}
			tp->snd_cwnd = std::min(cw + incr, TCP_MAXWIN << tp->snd_scale);
		}
		if (acked > (s32)so->so_snd.cc()) {
			tp->snd_wnd -= so->so_snd.cc();
			sbdrop_snd(&so->so_snd, so->so_snd.cc());
			ourfinisacked = 1;
		} else {
			sbdrop_snd(&so->so_snd, (u32)acked);
			tp->snd_wnd -= (u32)acked;
			ourfinisacked = 0;
		}
		sowwakeup(s, c);
		tp->snd_una = tp->snd_recover = seg->ack;
		if (SEQ_LT(tp->snd_nxt, tp->snd_una)) {
			tp->snd_nxt = tp->snd_una;
		}

		switch (tp->t_state) {

		/*
		 * In FIN_WAIT_1 STATE in addition to the processing
		 * for the ESTABLISHED state if our FIN is now acknowledged
		 * then enter FIN_WAIT_2.
		 */
		case TCPS_FIN_WAIT_1:
			if (ourfinisacked) {
				/*
				 * If we can't receive any more
				 * data, then closing user can proceed.
				 * Starting the timer is contrary to the
				 * specification, but if we don't get a FIN
				 * we'll hang forever.
				 */
				if (so->so_state & SS_CANTRCVMORE) {
					soisdisconnected(s, c);
					if (s->tcp_maxidle > 0) {
						tp->t_timer[TCPT_2MSL] = s->slowTicks + s->tcp_maxidle;
					}
				}
				tp->t_state = TCPS_FIN_WAIT_2;
			}
			break;

		/*
		 * In CLOSING STATE in addition to the processing for
		 * the ESTABLISHED state if the ACK acknowledges our FIN
		 * then enter the TIME-WAIT state, otherwise ignore
		 * the segment.
		 */
		case TCPS_CLOSING:
			if (ourfinisacked) {
				tp->t_state = TCPS_TIME_WAIT;
				tcp_canceltimers(tp);
				tp->t_timer[TCPT_2MSL] = s->slowTicks + 2 * TCPTV_MSL;
				soisdisconnected(s, c);
			}
			break;

		/*
		 * In LAST_ACK, we may still be waiting for data to drain
		 * and/or to be acked, as well as for the ack of our FIN.
		 * If our FIN is now acknowledged, delete the TCB,
		 * enter the closed state and return.
		 */
		case TCPS_LAST_ACK:
			if (ourfinisacked) {
				tcp_close(s, c);
				return;
			}
			break;

		/*
		 * In TIME_WAIT state the only thing that should arrive
		 * is a retransmission of the remote FIN.  Acknowledge
		 * it and restart the finack timer.
		 */
		case TCPS_TIME_WAIT:
			tp->t_timer[TCPT_2MSL] = s->slowTicks + 2 * TCPTV_MSL;
			goto dropafterack;
		}
	}

step6:
	/*
	 * Update window information.
	 * Don't look at window if no ACK: TAC's send garbage on first SYN.
	 */
	// The last clause is not tied to snd_wl1 == seq in the firmware (0x211c4).
	if ((tiflags & TH_ACK) &&
		(SEQ_LT(tp->snd_wl1, seg->seq) ||
		 (tp->snd_wl1 == seg->seq && SEQ_LT(tp->snd_wl2, seg->ack)) ||
		 (tp->snd_wl2 == seg->ack && tiwin > tp->snd_wnd))) {
		tp->snd_wnd = tiwin;
		tp->snd_wl1 = seg->seq;
		tp->snd_wl2 = seg->ack;
		if (tp->snd_wnd > tp->max_sndwnd) {
			tp->max_sndwnd = tp->snd_wnd;
		}
		needoutput = 1;
	}

	/*
	 * Process segments with URG.
	 */
	if ((tiflags & TH_URG) && seg->urp && TCPS_HAVERCVDFIN(tp->t_state) == 0) {
		/*
		 * This is a kludge, but if we receive and accept
		 * random urgent pointers, we'll crash in
		 * soreceive.  It's hard to imagine someone
		 * actually wanting to send this much urgent data.
		 */
		if ((u32)seg->urp + so->so_rcv.cc() > SB_MAX) {
			seg->urp = 0;			/* XXX */
			tiflags &= ~TH_URG;		/* XXX */
			goto dodata;			/* XXX */
		}
		/*
		 * If this segment advances the known urgent pointer,
		 * then mark the data stream.  This should not happen
		 * in CLOSE_WAIT, CLOSING, LAST_ACK or TIME_WAIT STATES since
		 * a FIN has been received from the remote side.
		 * In these states we ignore the URG.
		 *
		 * According to RFC961 (Assigned Protocols),
		 * the urgent pointer points to the last octet
		 * of urgent data.  We continue, however,
		 * to consider it to indicate the first octet
		 * of data past the urgent section as the original
		 * spec states (in one of two places).
		 */
		if (SEQ_GT(seg->seq + (u32)seg->urp, tp->rcv_up)) {
			tp->rcv_up = seg->seq + (u32)seg->urp;
			so->so_oobmark = so->so_rcv.cc() + (tp->rcv_up - tp->rcv_nxt) - 1;
			if (so->so_oobmark == 0) {
				so->so_state |= SS_RCVATMARK;
			}
			sohasoutofband(s, c);
			tp->t_oobflags &= ~(TCPOOB_HAVEDATA | TCPOOB_HADDATA);
		}
		/*
		 * Remove out of band data so doesn't get presented to user.
		 * This can happen independent of advancing the URG pointer,
		 * but if two URG's are pending at once, some out-of-band
		 * data may creep in... ick.
		 */
		if (seg->urp <= seg->len && (so->so_options & SO_OPT_OOBINLINE) == 0) {
			pulled.assign(seg->data, seg->data + seg->len);
			tcp_pulloutofband(tp, &pulled, seg->urp);
			didPull = true;
		}
	} else {
		/*
		 * If no out of band data is expected,
		 * pull receive urgent pointer along
		 * with the receive window.
		 */
		if (SEQ_GT(tp->rcv_nxt, tp->rcv_up)) {
			tp->rcv_up = tp->rcv_nxt;
		}
	}
dodata:							/* XXX */

	/*
	 * Process the segment text, merging it into the TCP sequencing queue,
	 * and arranging for acknowledgment of receipt if necessary.
	 * This process logically involves adjusting tp->rcv_wnd as data
	 * is presented to the user (this happens in tcp_usrreq.c,
	 * case PRU_RCVD).  If a FIN has already been received on this
	 * connection then we just ignore the text.
	 */
	if ((seg->len || (tiflags & TH_FIN)) && TCPS_HAVERCVDFIN(tp->t_state) == 0) {
		if (seg->seq == tp->rcv_nxt && tp->segq.empty() && tp->t_state == TCPS_ESTABLISHED) {
			tcp_setup_ack(s, c);
			tp->rcv_nxt += (u32)seg->len;
			// From the header as it arrived, as the firmware has it (0x21580): a FIN that
			// the window trim above took off comes back here.
			tiflags = seg->flags & TH_FIN;
			if (!(so->so_state & SS_CANTRCVMORE)) {
				if (didPull) {
					// One byte shorter than the sequence space it covers.
					sbappend_rcv(&so->so_rcv, pulled.data(), pulled.size());
				} else {
					sbappend_rcv(&so->so_rcv, seg->data, (size_t)seg->len);
				}
			}
			sorwakeup(s, c);
		} else {
			// Out of order with an urgent byte in it: the byte stays in the data here, where
			// the firmware queues an mbuf one byte short of its sequence length.
			tiflags = tcp_reass(s, c, seg);
			tp->t_flags |= TF_ACKNOW;
		}
	} else {
		tiflags &= ~TH_FIN;
	}

	/*
	 * If FIN is received ACK the FIN and let the user know
	 * that the connection is closing.
	 */
	if ((tiflags & TH_FIN) && TCPS_HAVEESTABLISHED(tp->t_state)) {
		if (TCPS_HAVERCVDFIN(tp->t_state) == 0) {
			socantrcvmore(s, c);
			tp->t_flags |= TF_ACKNOW;
			tp->rcv_nxt++;
		}
		switch (tp->t_state) {

		/*
		 * In ESTABLISHED STATE enter the CLOSE_WAIT state.
		 */
		case TCPS_ESTABLISHED:
			tp->t_state = TCPS_CLOSE_WAIT;
			break;

		/*
		 * If still in FIN_WAIT_1 STATE FIN has not been acked so
		 * enter the CLOSING state.
		 */
		case TCPS_FIN_WAIT_1:
			tp->t_state = TCPS_CLOSING;
			break;

		/*
		 * In FIN_WAIT_2 state enter the TIME_WAIT state,
		 * starting the time-wait timer, turning off the other
		 * standard timers.
		 */
		case TCPS_FIN_WAIT_2:
			tp->t_state = TCPS_TIME_WAIT;
			tcp_canceltimers(tp);
			tp->t_timer[TCPT_2MSL] = s->slowTicks + 2 * TCPTV_MSL;
			soisdisconnected(s, c);
			break;

		/*
		 * In TIME_WAIT state restart the 2 MSL time_wait timer.
		 */
		case TCPS_TIME_WAIT:
			tp->t_timer[TCPT_2MSL] = s->slowTicks + 2 * TCPTV_MSL;
			break;
		}
	}

	/*
	 * Return any desired output.
	 */
	if (needoutput || (tp->t_flags & TF_ACKNOW)) {
		tcp_output(s, c);
	}
	return;

dropafterack:
	/*
	 * Generate an ACK dropping incoming segment if it occupies
	 * sequence space, where the ACK reflects our state.
	 */
	if (tiflags & TH_RST) {
		return;
	}
	tp->t_flags |= TF_ACKNOW;
	tcp_output(s, c);
	return;

dropwithreset:
	/*
	 * Generate a RST, dropping incoming segment.
	 * Make ACK acceptable to originator of segment.
	 * Don't bother to respond if destination was broadcast/multicast.
	 */
	// There is no rate limit, and nothing here looks at the framed flag: tcp_respond frames
	// the RST only when it is given a control block that is framed.
	if ((tiflags & TH_RST) || AddrIsMulticast(seg->dst)) {
		return;
	}
	if (tiflags & TH_ACK) {
		tcp_respond(s, tc, seg, (tcp_seq)0, seg->ack, TH_RST);
	} else {
		if (tiflags & TH_SYN) {
			seg->len++;
		}
		tcp_respond(s, tc, seg, seg->seq + (u32)seg->len, (tcp_seq)0, TH_RST | TH_ACK);
	}
}

}  // namespace InetTcp
