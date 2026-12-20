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

#include <cstddef>
#include <functional>
#include <memory>
#include <vector>

#include "Common/CommonTypes.h"

// The TCP of OFW 6.60 pspnet_inet.prx, as a library: no threads, no host sockets, no clock.
// The caller feeds it segments and ticks and gets segments back through a callback.
//
// The firmware's TCP is a NetBSD 1.5 era BSD stack. Socket type 1 runs it over IP; type 10 runs
// the same code with each segment put in a UDP datagram behind a 4-byte header (FUN_0001df34)
// and no TCP checksum. The protocol code here is a port of 4.4BSD-Lite2 (TcpInput.cpp,
// TcpOutput.cpp, TcpSubr.cpp, TcpVar.h carry its licence) changed to match what the firmware
// does; each change names the firmware function it was read from.
//
// Every call is non-blocking. Where the firmware would tsleep, a call returns ERR_WOULDBLOCK (or
// ERR_INPROGRESS for connect) and the caller parks and retries; the wake-up callback says when a
// retry can make progress.
//
// Addresses are the 4 bytes of an in_addr read as a u32 (only ever compared and copied back).
// Ports are host order.
namespace InetTcp {

// Errno values as the PSP reports them (newlib numbering).
enum Errno : int {
	ERR_OK = 0,
	ERR_WOULDBLOCK = 0x0b,
	ERR_INVAL = 0x16,
	ERR_MFILE = 0x18,
	ERR_PIPE = 0x20,
	ERR_OPNOTSUPP = 0x5f,
	ERR_CONNRESET = 0x68,
	ERR_NOBUFS = 0x69,
	ERR_AFNOSUPPORT = 0x6a,
	ERR_NOPROTOOPT = 0x6d,
	ERR_CONNREFUSED = 0x6f,
	ERR_ADDRINUSE = 0x70,
	ERR_CONNABORTED = 0x71,
	ERR_TIMEDOUT = 0x74,
	ERR_INPROGRESS = 0x77,
	ERR_ALREADY = 0x78,
	ERR_MSGSIZE = 0x7a,
	ERR_ADDRNOTAVAIL = 0x7d,
	ERR_ISCONN = 0x7f,
	ERR_NOTCONN = 0x80,
};

// t_state, as sceNetInetGetTcpcbstat reports it.
enum State : s16 {
	TCPS_CLOSED = 0,
	TCPS_LISTEN = 1,
	TCPS_SYN_SENT = 2,
	TCPS_SYN_RECEIVED = 3,
	TCPS_ESTABLISHED = 4,
	TCPS_CLOSE_WAIT = 5,
	TCPS_FIN_WAIT_1 = 6,
	TCPS_CLOSING = 7,
	TCPS_LAST_ACK = 8,
	TCPS_FIN_WAIT_2 = 9,
	TCPS_TIME_WAIT = 10,
};

// so_options bits the engine acts on (sosetopt FUN_00004734 keeps each as its own bit).
enum SockOpt : u16 {
	SO_OPT_DEBUG = 0x0001,
	SO_OPT_ACCEPTCONN = 0x0002,
	SO_OPT_REUSEADDR = 0x0004,
	SO_OPT_KEEPALIVE = 0x0008,
	SO_OPT_LINGER = 0x0080,
	SO_OPT_OOBINLINE = 0x0100,
	SO_OPT_REUSEPORT = 0x0200,
	SO_OPT_ENCRYPT = 0x1000,
	SO_OPT_MAC = 0x2000,
};

// Send and receive flags (soreceive FUN_00003afc, sosend FUN_00003420).
enum MsgFlags : int {
	MSG_FLAG_OOB = 0x01,
	MSG_FLAG_PEEK = 0x02,
	MSG_FLAG_WAITALL = 0x40,
};

// What changed on a connection, for the caller's parked operations.
enum WakeFlags : int {
	WAKE_READ = 1,      // sorwakeup: data, FIN, error, or a connection to accept
	WAKE_WRITE = 2,     // sowwakeup: send buffer space, or an error
	WAKE_STATE = 4,     // connected or disconnected (so_timeo sleepers: connect, linger)
};

// Why InputFramed passed on a segment, in the order FUN_00020450 tests.
enum FramedResult : int {
	FRAMED_TAKEN = 0,
	FRAMED_SHORT,       // no room for a TCP header (sceNetMPullup of 0x14 fails)
	FRAMED_NO_TCPCB,    // no control block for the ports, or one that is not framed yet
	FRAMED_UDP_PORT,    // the block's UDP port (+0xb8) is not the one the datagram came to
	FRAMED_CRYPTO_MODE, // the block wants encryption (0x20000) or a MAC (0x40000) the mode lacks
};

// UDP port a type-10 socket uses when the sockaddr's bytes 8-9 are zero (tcp_usrreq
// FUN_00028358, cases 2 to 4).
const u16 DEFAULT_UDP_PORT = 3658;

struct Config {
	// Interface MTU. tcp_segsize (FUN_00026084) and the advertised MSS start from it.
	int ifMtu = 1500;
	// MTU of the loopback interface, used for a peer at 127.x or at the console's own address
	// (0x81bc, set at 0xfccc).
	int loMtu = 33212;
	// The console's address and netmask, for the "peer is on this subnet" test of tcp_segsize.
	u32 ifAddr = 0;
	u32 ifMask = 0;
};

// A segment for the caller to put on the wire.
struct OutSegment {
	// Connection it belongs to, or -1 for a reply sent with no control block.
	int conn;
	u32 srcAddr;
	u32 dstAddr;
	// Framed: wrap as [0xFF][mode][len BE][data] in UDP from udpSrcPort to udpDstPort. The mode
	// is 7, plus 1 with encrypt, plus 2 with mac. Not framed: the firmware would send it as TCP
	// over IP (it does that for type 1, and for an RST answering a segment that matched nothing).
	bool framed;
	bool encrypt;
	bool mac;
	u16 udpSrcPort;
	u16 udpDstPort;
	// TCP header, options and payload.
	const u8 *data;
	size_t len;
};

// Returns 0 or the errno ip_output would have (ERR_NOBUFS makes TCP back off, as a full
// interface queue does).
typedef std::function<int(const OutSegment &seg)> OutputFunc;
typedef std::function<void(int conn, int wakeFlags)> WakeFunc;

// Counters and state of one connection (sceNetInetGetTcpcbstat, the debugger, tests).
struct ConnInfo {
	bool valid;
	s16 state;
	u32 flags;
	u16 soState;
	u16 soOptions;
	u16 soError;
	u32 localAddr;
	u32 peerAddr;
	u16 localPort;
	u16 peerPort;
	u16 localUdpPort;
	u16 peerUdpPort;
	u32 sndCc;
	u32 sndHiwat;
	u32 rcvCc;
	u32 rcvHiwat;
	u32 sndCwnd;
	u32 sndSsthresh;
	u32 sndWnd;
	u32 rcvWnd;
	u16 segsz;
	u16 peerMss;
	s16 rxtShift;
	s16 rxtCur;
	s16 srtt;
	s16 rttvar;
	u16 idle;
	int acceptQueueLen;
	// For the retransmit log.
	u32 unacked;      // sent and not acknowledged (snd_max - snd_una)
	s16 dupAcks;
	u32 rexmtTimer;   // slow timer runs left, 0 = not armed
	u32 persistTimer;
	u32 fastRexmits;
	u32 dupWithData;
	u32 dupWndChanged;
};

struct EngineState;
struct Conn;

class Engine {
public:
	Engine();
	~Engine();
	Engine(const Engine &) = delete;
	Engine &operator=(const Engine &) = delete;

	void SetConfig(const Config &config);
	void SetOutput(OutputFunc func);
	void SetWakeup(WakeFunc func);
	// Seeds the generator behind the initial sequence numbers (the firmware uses sceNetRand).
	void Seed(u32 seed);

	// --- Socket calls. Each returns 0 or a PSP errno. ---

	// socreate + PRU_ATTACH. framed selects socket type 10; otherwise type 1 behaviour (checksums,
	// no UDP ports). soOptions are the SO_ bits already set on the socket.
	int Attach(bool framed, int *conn);
	// PRU_BIND. udpPort is bytes 8-9 of the sockaddr (0 becomes 3658 on a framed socket).
	int Bind(int conn, u32 addr, u16 port, u16 udpPort);
	// solisten + PRU_LISTEN.
	int Listen(int conn, int backlog);
	// soconnect + PRU_CONNECT. Sends the SYN and returns ERR_INPROGRESS; the connection is up when
	// IsConnecting() turns false with TakeError() == 0. A second call while connecting returns
	// ERR_ALREADY, and ERR_ISCONN once connected.
	int Connect(int conn, u32 addr, u16 port, u16 udpPort);
	// soaccept. ERR_WOULDBLOCK when nothing is queued.
	int Accept(int conn, int *newConn);
	// sosend for a stream. Moves what fits and reports it in *sent. Returns ERR_WOULDBLOCK when
	// the firmware would sleep (less room than the data and less than the low-water mark); as in
	// sendit, the caller treats that as success if *sent is not 0.
	int Send(int conn, const u8 *data, size_t len, int flags, size_t *sent);
	// soreceive for a stream. Returns 0 with *got == 0 at end of stream, ERR_WOULDBLOCK when there
	// is nothing yet.
	int Recv(int conn, u8 *data, size_t len, int flags, size_t *got);
	// soshutdown: how is 0 read, 1 write, 2 both.
	int Shutdown(int conn, int how);
	// soclose without the linger sleep: disconnects (FIN, or RST when SO_LINGER is set with time
	// 0), then releases the handle. The connection finishes closing on its own.
	int Close(int conn);
	// The two halves of soclose, for a caller that honours a non-zero SO_LINGER: CloseBegin, park
	// while IsLingering(), then CloseFinish.
	int CloseBegin(int conn);
	bool IsLingering(int conn) const;
	int CloseFinish(int conn);
	// soabort then soclose (sceNetInetCloseWithRST).
	int Abort(int conn);

	// SOL_SOCKET options that TCP reads. Set before Listen/Connect where the firmware samples
	// them there (ENCRYPT, MAC).
	void SetSockOptions(int conn, u16 setBits, u16 clearBits);
	void SetLinger(int conn, bool on, int time);
	int SetBufferSizes(int conn, int sndBuf, int rcvBuf);
	// IPPROTO_TCP options of tcp_ctloutput (FUN_000289b0): TCP_NODELAY 1, TCP_MAXSEG 2.
	int SetTcpOption(int conn, int name, int value);
	int GetTcpOption(int conn, int name, int *value) const;

	// --- Readiness (what select, poll and a parked op look at). ---

	// soreadable: data at or above the low-water mark, end of stream, a queued connection, or
	// an error.
	bool Readable(int conn) const;
	// sowriteable: room at or above the low-water mark while connected, or can't-send, or error.
	bool Writable(int conn) const;
	bool IsConnected(int conn) const;
	bool IsConnecting(int conn) const;
	bool HasOobData(int conn) const;
	// so_error; TakeError also clears it, as SO_ERROR and a failed call do.
	int PeekError(int conn) const;
	int TakeError(int conn);
	bool GetInfo(int conn, ConnInfo *info) const;
	// PRU_SOCKADDR / PRU_PEERADDR.
	bool GetSockName(int conn, u32 *addr, u16 *port, u16 *udpPort) const;
	bool GetPeerName(int conn, u32 *addr, u16 *port, u16 *udpPort) const;

	// --- Wire side. ---

	// A segment that arrived as TCP over IP: tcp_input (FUN_00020748) for type 1. Verifies the
	// checksum and answers an unknown connection with an RST.
	void Input(u32 srcAddr, u32 dstAddr, const u8 *segment, size_t len);
	// A segment that arrived framed in UDP: the lookup of FUN_00020450, then tcp_input. mode is
	// the header's low nibble (7 to 10). udpDstPort is the port after the mapped-port rewrite
	// (3658 when it came in on the signaling port). Returns false when no framed control block
	// takes it; the firmware then offers the datagram to plain UDP and sends no RST. *why, when
	// given, is the FramedResult.
	bool InputFramed(u32 srcAddr, u16 udpSrcPort, u32 dstAddr, u16 udpDstPort, int mode, const u8 *segment, size_t len, int *why = nullptr);

	// --- Time. The firmware's callout runs FastTick every 20 callout ticks and SlowTick every 50.

	// pffasttimo: flushes delayed ACKs.
	void FastTick();
	// pfslowtimo: one protocol tick. Runs the TCP slow timer twice, as the firmware does (both the
	// type-1 and the type-10 protosw rows name it).
	void SlowTick();

	// FUN_00027a9c: registry removal of a peer resets every framed connection to it.
	void ResetPeer(u32 addr, u16 udpPort);

	// Drops everything without sending (module unload).
	void Reset();

	// Ticks counted by SlowTick (the firmware's DAT_00034a38).
	u32 Now() const;

	EngineState *state() { return s_.get(); }

private:
	std::unique_ptr<EngineState> s_;
};

}  // namespace InetTcp
