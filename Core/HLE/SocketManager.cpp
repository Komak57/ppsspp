#include "Common/Net/SocketCompat.h"
#include "Core/HLE/NetInetConstants.h"
#include "Core/HLE/SocketManager.h"
#include "Core/HLE/sceNetInet.h"
#include <cstring> // Required by linux
#include <mutex>
#include <random>
#include "sceKernelThread.h"
#include "proAdhoc.h"
#include "Core/Net/NPAgent.h"
#include "Core/HLE/sceNpSignaling.h"
#include "Common/TimeUtil.h"
#include "sceNp.h"
#include "Core/Net/InetCrypto.h"
#include "Core/Net/InetDropLog.h"
#include "Core/Net/InetFrame.h"
#include "Core/HLE/InetPort.h"
#include "Core/HLE/InetPeerRegistry.h"
#include "Core/HLE/InetStream.h"
#include "Core/Config.h"
#include "Core/CoreTiming.h"

SocketManager g_socketManager;
static std::mutex g_socketMutex;  // TODO: Remove once the adhoc thread is gone

/* DOCUMENTATION:

 - PSP_NET_INET_SOCK_DGRAM is plain UDP through the port table (InetPort.h)
 - PSP_NET_INET_SOCK_CONN_DGRAM is the firmware's vport datagram framed inside UDP (InetConnDgram.h)
 - PSP_NET_INET_SOCK_STREAM is TCP to Internet hosts on a host TCP socket
 - PSP_NET_INET_SOCK_STREAM2 (type 10) is the firmware's TCP with each segment framed inside UDP
   (InetStream.h, Core/Net/tcp)
*/

u32 InetNextPcbSerial() {
	static u32 serial = 0;
	return ++serial;
}

// PSP errno values with no ERROR_INET_ name yet.
static const int ERROR_INET_ENOMEM = 12;
static const int ERROR_INET_EMFILE = 24;

static void StreamSweepPorts(int forgetConn);

// The PSP errno of the last call that failed by the firmware's rules with no host call behind
// it, and the host error it left for socket_errno. Each thread has its own, as it has its
// own socket_errno.
static thread_local int g_pspSocketError = 0;
static thread_local int g_pspSocketErrorHost = 0;

// Sets what a failed call reports. socket_errno reads back the nearest host error, and
// InetSocketErrorPSP the exact PSP one (the host's set has no name for some of them).
static void SetPspSocketError(int pspErrno) {
	int hostErrno;
	switch (pspErrno) {
	case ERROR_INET_EAGAIN: hostErrno = INET_HOST_ERR(EWOULDBLOCK); break;
	case ERROR_INET_EINVAL: hostErrno = INET_HOST_ERR(EINVAL); break;
	case ERROR_INET_EMFILE: hostErrno = INET_HOST_ERR(EMFILE); break;
	case ERROR_INET_EOPNOTSUPP: hostErrno = INET_HOST_ERR(EOPNOTSUPP); break;
	case ERROR_INET_ECONNRESET: hostErrno = INET_HOST_ERR(ECONNRESET); break;
	case ERROR_INET_ENOBUFS: hostErrno = INET_HOST_ERR(ENOBUFS); break;
	case ERROR_INET_EAFNOSUPPORT: hostErrno = INET_HOST_ERR(EAFNOSUPPORT); break;
	case ERROR_INET_ENOPROTOOPT: hostErrno = INET_HOST_ERR(ENOPROTOOPT); break;
	case ERROR_INET_ECONNREFUSED: hostErrno = INET_HOST_ERR(ECONNREFUSED); break;
	case ERROR_INET_EADDRINUSE: hostErrno = INET_HOST_ERR(EADDRINUSE); break;
	case ERROR_INET_ECONNABORTED: hostErrno = INET_HOST_ERR(ECONNABORTED); break;
	case ERROR_INET_ETIMEDOUT: hostErrno = INET_HOST_ERR(ETIMEDOUT); break;
	case ERROR_INET_EINPROGRESS: hostErrno = INET_HOST_ERR(EINPROGRESS); break;
	case ERROR_INET_EALREADY: hostErrno = INET_HOST_ERR(EALREADY); break;
	case ERROR_INET_EMSGSIZE: hostErrno = INET_HOST_ERR(EMSGSIZE); break;
	case ERROR_INET_EADDRNOTAVAIL: hostErrno = INET_HOST_ERR(EADDRNOTAVAIL); break;
	case ERROR_INET_EISCONN: hostErrno = INET_HOST_ERR(EISCONN); break;
	case ERROR_INET_ENOTCONN: hostErrno = INET_HOST_ERR(ENOTCONN); break;
	// EPIPE and the rest have no Winsock name. The PSP value is what the game is given.
	default: hostErrno = INET_HOST_ERR(EINVAL); break;
	}
	InetSetHostSocketError(hostErrno);
	g_pspSocketError = pspErrno;
	g_pspSocketErrorHost = hostErrno;
}

int InetSocketErrorPSP() {
	const int hostErrno = socket_errno;
	const int pspErrno = g_pspSocketError;
	g_pspSocketError = 0;
	if (pspErrno != 0 && hostErrno == g_pspSocketErrorHost) {
		return pspErrno;
	}
	return convertInetErrnoHost2PSP(hostErrno);
}

// The address and vport of a PSP sockaddr, as the host lays them out.
static sockaddr_in SockaddrFromPsp(const SceNetInetSockaddr *name) {
	SockAddrIN4 saddr{};
	if (name) {
		saddr.addr.sa_family = name->sa_family;
		memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));
	}
	return saddr.in;
}

static void SockaddrToPsp(const sockaddr_in &in, SceNetInetSockaddr *name, socklen_t *namelen) {
	if (name) {
		SockAddrIN4 saddr{};
		saddr.in = in;
		name->sa_len = sizeof(sockaddr_in);
		name->sa_family = PSP_NET_INET_AF_INET;
		memcpy(name->sa_data, saddr.addr.sa_data, sizeof(name->sa_data));
	}
	if (namelen) {
		*namelen = sizeof(sockaddr_in);
	}
}

// Bytes 8-9 of a sockaddr: the vport, in network order.
static u16 SockaddrVport(const sockaddr_in &in) {
	u16 vport;
	memcpy(&vport, in.sin_zero, sizeof(vport));
	return vport;
}

// What ifa_ifwithaddr (pspnet_inet FUN_00009a0c) finds for a bind: an address of the console's,
// or the broadcast address of its interface.
static bool InetBindAddressOk(u32 addr) {
	if (addr == 0 || InetIsOwnAddress(addr)) {
		return true;
	}
	const u32 local = netInfo.localAddr.load();
	const u32 mask = netInfo.subnetMask.load();
	return local != 0 && mask != 0 && addr == (local | ~mask);
}

// A bind to INADDR_ANY is a bind to the network configuration's address, in the emulated socket
// as on the host: nothing sits on every interface. Unlike a PSP, which keeps INADDR_ANY there.
static u32 InetGuestBindAddress(u32 addr) {
	return addr != 0 ? addr : netInfo.localAddr.load();
}

// The local address in_selectsrc (pspnet_inet FUN_00014c60) picks to reach addr: the loopback
// interface for itself, else the one interface the console has.
static u32 InetSelectSource(u32 addr) {
	const u8 *first = (const u8 *)&addr;
	if (first[0] == 127) {
		return htonl(INADDR_LOOPBACK);
	}
	return netInfo.localAddr.load();
}

int SocketManager::NextUnusedSystemSocket() {
	for (int i = 0; i < MIN_VALID_INET_SOCKET; i++) {
		if (inetSockets_[i].state == SocketState::Unused) {
			return i;
		}
	}
	// The reserved slots hold signaling's two main sockets. Its per-connection ones
	// (np_matching2 FUN_00027f2c) come from the far end of the table, so the numbers a game
	// gets for its own sockets stay what they were.
	for (int i = ARRAY_SIZE(inetSockets_) - 1; i >= MIN_VALID_INET_SOCKET; i--) {
		if (inetSockets_[i].state == SocketState::Unused) {
			return i;
		}
	}
	return -1;
}

int SocketManager::NextUnusedSocket() {
	for (int i = MIN_VALID_INET_SOCKET; i < ARRAY_SIZE(inetSockets_); i++) {
		if (inetSockets_[i].state == SocketState::Unused) {
			return i;
		}
	}
	return -1;
}

// A slot back to its unused state. The socket holds containers, so it cannot be reset by {}.
void InetSocket::clear() {
	sock = INVALID_SOCKET;
	state = SocketState::Unused;
	domain = 0;
	protocol = 0;
	nonblocking = false;
	src.host = sockaddr_in{};
	memset(&dbg, 0, sizeof(dbg));

	type = 0;
	dst.host = sockaddr_in{};
	threadID = -1;
	abortPending.exchange(false);
	so_storage.clear();
	so_options = 0;
	sndTimeo = 0;
	rcvTimeo = 0;
	hostPort = 0;
	bindAddr = 0;
	bound = false;
	rcv.clear();
	rcvCc = 0;
	sndHiwat = 0;
	rcvHiwat = 0;
	pcb = InetConnDgramPcb();
	pcbSerial = 0;
	tcpConn = -1;
	tcpState = 0;
}

// What socreate (pspnet_inet FUN_00002fa8) finds in the AF_INET protosw table at 0x31eec. With
// protocol 0 it takes the first row of that type (FUN_00002bc8); otherwise the row must match
// type and protocol both (FUN_00002c44), except that a raw socket falls back to the protocol-0
// raw row. Rows: stream 6, dgram 17, raw 1 / 2 / 255 / 0, conn dgram 0, type 10 with 6.
static bool InetProtoExists(int domain, int type, int protocol) {
	if (domain != PSP_NET_INET_AF_INET) {
		return false;
	}
	switch (type) {
	case PSP_NET_INET_SOCK_STREAM:
	case PSP_NET_INET_SOCK_STREAM2:
		return protocol == 0 || protocol == PSP_NET_INET_IPPROTO_TCP;
	case PSP_NET_INET_SOCK_DGRAM:
		return protocol == 0 || protocol == PSP_NET_INET_IPPROTO_UDP;
	case PSP_NET_INET_SOCK_RAW:
		return true;
	case PSP_NET_INET_SOCK_CONN_DGRAM:
		return protocol == 0;
	default:
		return false;
	}
}

// systemSlot picks from the slots below MIN_VALID_INET_SOCKET, which no game fd reaches, and
// once those are taken from the top of the table down.
// *pspErrno is the PSP's errno.
InetSocket *SocketManager::CreateSocket(int *index, int *pspErrno, SocketState state, int domain, int type, int protocol, bool systemSlot) {
	_dbg_assert_(state != SocketState::Unused);

	// No row is EPROTONOSUPPORT (0x7b), and that includes a known type asked for with a
	// protocol it has no row for. socreate's EPROTOTYPE (0x6b) needs a row of another type to
	// come back from the lookup, which neither lookup can do.
	if (!InetProtoExists(domain, type, protocol) || type < 0 || type >= (int)ARRAY_SIZE(InetSocketFactory) || !InetSocketFactory[type]) {
		*pspErrno = ERROR_INET_EPROTONOSUPPORT;
		WARN_LOG(Log::sceNet, "socket(%d, %d, %d): no such protocol on a PSP (EPROTONOSUPPORT)", domain, type, protocol);
		return nullptr;
	}

	std::lock_guard<std::mutex> guard(g_socketMutex);
	InetSocket* inetSock = nullptr;
	{
		int i = systemSlot ? NextUnusedSystemSocket() : NextUnusedSocket();
		if (i < 0) {
			// The fd table is full: EMFILE (0x18), pspnet_inet FUN_00006024.
			*pspErrno = ERROR_INET_EMFILE;
			WARN_LOG(Log::sceNet, "socket(%d, %d, %d): no free %s slot (EMFILE)", domain, type, protocol, systemSlot ? "system" : "socket");
			return nullptr;
		}

		*index = i;
		inetSock = inetSockets_ + i;

		// Destroy the old object and construct the appropriate derived type using placement new
		inetSock->~InetSocket();

#pragma push_macro("new")
#undef new
		inetSock = InetSocketFactory[type](inetSock, domain, protocol);
#pragma pop_macro("new")
	}

	if (type == PSP_NET_INET_SOCK_STREAM2) {
		// PRU_ATTACH: the control block, with the 16384-byte buffers of 0x32214 / 0x32218.
		const int err = Tcp().Attach(true, &inetSock->tcpConn);
		if (err != 0) {
			ERROR_LOG(Log::sceNet, "socket(%d, %d, %d): no TCP control block (%s)", domain, type, protocol, convertInetErrno2str(err));
			inetSock->tcpConn = -1;
			*index = 0;
			*pspErrno = err;
			return nullptr;
		}
		StreamSweepPorts(inetSock->tcpConn);
	} else if (inetSock->sock == INVALID_SOCKET && type != PSP_NET_INET_SOCK_DGRAM && type != PSP_NET_INET_SOCK_CONN_DGRAM) {
		// Most Wanted creates a socket 2,3,1 for ICMP (Internet Control Message Protocol)
		// but SOCK_RAW may require elevated permissions
		// (Types 2, 6 and 10 have no host socket of their own.)
		ERROR_LOG(Log::sceNet, "socket(%d, %d, %d): the host gave no socket", domain, type, protocol);
		_dbg_assert_(false);
		*index = 0;
		*pspErrno = ERROR_INET_ENOMEM;
		return nullptr;
	}
	inetSock->state = state;
	INFO_LOG(Log::sceNet, "socket(%d, %d, %d) = #%d%s", domain, type, protocol, *index, systemSlot ? " (system)" : "");
	return inetSock;
}

InetSocket *SocketManager::AdoptSocket(int *index, SOCKET hostSocket, const InetSocket *derive) {
	std::lock_guard<std::mutex> guard(g_socketMutex);

	for (int i = MIN_VALID_INET_SOCKET; i < ARRAY_SIZE(inetSockets_); i++) {
		if (inetSockets_[i].state == SocketState::Unused) {
			*index = i;

			InetSocket *inetSock = inetSockets_ + i;

			// Determine the type from derive and reconstruct with the correct derived class
			// This ensures the vtable matches the socket type
			inetSock->~InetSocket();
#pragma push_macro("new")
#undef new
		inetSock = InetSocketFactory[derive->type](inetSock, derive->domain, derive->protocol);
#pragma pop_macro("new")

			// The constructor opened a host socket of its own. The accepted one takes its place.
			if (inetSock->sock != INVALID_SOCKET) {
				closesocket(inetSock->sock);
			}
			inetSock->sock = hostSocket;
			inetSock->state = derive->state;
			inetSock->domain = derive->domain;
			inetSock->type = derive->type;
			inetSock->protocol = derive->protocol;
			inetSock->nonblocking = derive->nonblocking;  // should we inherit blocking state?
			return inetSock;
		}
	}

	// No space? Return nullptr and let the caller handle it. Shouldn't ever happen.
	*index = 0;
	return nullptr;
}

bool SocketManager::HasFreeSocket() {
	std::lock_guard<std::mutex> guard(g_socketMutex);
	return NextUnusedSocket() >= 0;
}

// The slot of an accepted type-10 connection. sonewconn copied the listener into the engine's
// socket: its type, options with SO_ACCEPTCONN off, linger, state (SO_NBIO with it) and
// buffer sizes. The slot follows, and takes its own reference on the listener's UDP port.
InetSocket *SocketManager::AdoptStream(int *index, int conn, const InetSocket *listener) {
	InetSocket *inetSock = nullptr;
	{
		std::lock_guard<std::mutex> guard(g_socketMutex);
		const int i = NextUnusedSocket();
		if (i < 0) {
			*index = 0;
			return nullptr;
		}
		*index = i;
		inetSock = inetSockets_ + i;
		inetSock->~InetSocket();
#pragma push_macro("new")
#undef new
		inetSock = InetSocketFactory[PSP_NET_INET_SOCK_STREAM2](inetSock, listener->domain, listener->protocol);
#pragma pop_macro("new")
		inetSock->state = listener->state;
	}
	inetSock->tcpConn = conn;
	inetSock->nonblocking = listener->nonblocking;
	inetSock->so_options = listener->so_options & ~PSP_NET_INET_SO_ACCEPTCONN;
	inetSock->so_storage = listener->so_storage;
	inetSock->sndHiwat = listener->sndHiwat;
	inetSock->rcvHiwat = listener->rcvHiwat;
	inetSock->bindAddr = listener->bindAddr;
	inetSock->bound = true;
	InetTcp::ConnInfo info;
	if (Tcp().GetInfo(conn, &info)) {
		inetSock->tcpState = info.state;
	}
	if (listener->hostPort != 0) {
		TakeStreamPort(inetSock, listener->hostPort);
	}
	return inetSock;
}

// ============================================================================
// SOCK_CONN_STREAM (type 10): the TCP engine and what sits either side of it
// ============================================================================
// Only the emu thread calls the engine: socket calls, the pump and SceNetCallout.

static InetTcp::Engine g_inetTcp;
static bool g_inetTcpReady = false;
// Set by the engine's wake-up callback (sorwakeup, sowwakeup, soisconnected and the like): a
// parked operation may be able to finish, and a connection may have changed state.
static bool g_streamWake = false;
static bool g_streamStateDirty = false;

// Peers whose registry entry went away. The registry's hook can run on any thread; the resets
// run on the emu thread, at the next look at the streams.
static std::mutex g_streamResetLock;
static std::vector<std::pair<u32, u16>> g_streamResets;
static std::atomic<bool> g_streamResetPending(false);

// The engine goes on using a closed socket's UDP port until its control block is gone (the
// FIN and its ACK, 2MSL). The port table reference is held until then.
static std::vector<std::pair<int, u16>> g_streamLingerPorts;

// SceNetCallout runs pffasttimo every 20 callout ticks and pfslowtimo every 50: the handlers
// at pspnet_inet 0x2f04 and 0x2e60 re-arm themselves with _sce_pspnet_callout_reset(c, 20) and
// (c, 50). A callout tick is 10 ms: pspnet sceNet_lib_7C86FBA4 (0x3cbc) sets a kernel alarm of
// ticks * 10000 microseconds.
static const s64 STREAM_FAST_PERIOD_US = 200000;
static const s64 STREAM_SLOW_PERIOD_US = 500000;
static s64 g_streamNextFastUs = -1;
static s64 g_streamNextSlowUs = -1;
// Per socket, for logging each fast retransmit once.
static u32 g_streamFastRexmitsSeen[SocketManager::VALID_INET_SOCKET_COUNT];

static void StreamResetHook(u32 addr, u16 port) {
	std::lock_guard<std::mutex> guard(g_streamResetLock);
	g_streamResets.emplace_back(addr, port);
	g_streamResetPending = true;
}

static void StreamWakeup(int conn, int wakeFlags) {
	g_streamWake = true;
	g_streamStateDirty = true;
}

// The 8 IV bytes of one encrypted packet. FUN_0001ed68 takes two words from sceNetRand.
static void InetCryptoIv(u8 iv[InetCrypto::FIELD_SIZE]) {
	static std::mutex lock;
	static std::mt19937_64 rng{ std::random_device{}() ^ (u64)(time_now_d() * 1000000.0) };
	std::lock_guard<std::mutex> guard(lock);
	const u64 value = rng();
	memcpy(iv, &value, InetCrypto::FIELD_SIZE);
}

// The console's own key for FUN_0001f1e4, false when ioctl 0x802450c9 has not set one.
static bool InetOwnKey(u8 key[INET_PEER_KEY_SIZE]) {
	if (!g_inetPeers.Enabled()) {
		return false;
	}
	g_inetPeers.GetOwnKey(key);
	return true;
}

// The port table entry a datagram for a registered peer leaves through. The firmware writes
// the source port into the UDP header (InetConnDgram::SourcePort); here a port is a host
// socket, so the datagram goes out of the entry that is on that port. For the global mapped
// port that is the socket's own entry (3658), for a peer's mapped port the entry signaling
// holds open for that connection (np_matching2 FUN_00027f2c).
static u16 InetSendPort(u16 hostPort, u16 localPort, bool hasEntry, const InetPeerEntry &peer) {
	const u16 source = InetConnDgram::SourcePort(localPort, hasEntry, peer.mappedPort, g_inetPeers.GlobalMappedPort());
	if (source == 0 || ntohs(source) == g_inetPorts.RealPort(hostPort)) {
		return hostPort;
	}
	const u16 entry = g_inetPorts.PortOfReal(ntohs(source));
	if (entry == 0) {
		// The firmware would still send from that port. With nothing open on it, the
		// socket's own port is the best there is.
		static u16 lastMissing = 0;
		if (lastMissing != source) {
			lastMissing = source;
			WARN_LOG(Log::sceNet, "inet: peer %s:%d has mapped port %d, which is not open; sending from port %d", ip2str(peer.addr).c_str(), ntohs(peer.port), ntohs(source), hostPort);
		}
		return hostPort;
	}
	return entry;
}

// A finished segment from tcp_output, tcp_respond or the SYN cache, in ip_output's place.
// FUN_0001df34 encrypts and signs it as the control block's flags say (FUN_0001ed68, with the
// key of the peer's registry entry), frames it and sends it from the control block's UDP port
// (+0xb8) to the peer's (+0xba). Source port 3658 leaves as the peer's mapped port, or the
// global one (InetSendPort).
static int StreamOutput(const InetTcp::OutSegment &seg) {
	const u16 peerPort = htons(seg.udpDstPort);
	// detail for the drop log: the TCP ports.
	u32 tcpPorts = 0;
	if (seg.len >= 4) {
		tcpPorts = ((u32)seg.data[0] << 24) | ((u32)seg.data[1] << 16) | ((u32)seg.data[2] << 8) | seg.data[3];
	}
	// No ApplyQueued here: this runs inside the engine, and a removal would reset streams.
	InetPeerEntry peer;
	const bool hasEntry = seg.framed && g_inetPeers.Lookup(seg.dstAddr, peerPort, &peer);
	u8 iv[InetCrypto::FIELD_SIZE]{};
	if (seg.encrypt) {
		InetCryptoIv(iv);
	}
	std::vector<u8> packet;
	switch (InetStream::BuildPacket(seg, hasEntry ? peer.key : nullptr, iv, &packet)) {
	case InetStream::OutputVerdict::NOT_FRAMED:
		// An RST for a segment that matched no control block (FUN_0002651c). The firmware
		// sends it as checksummed TCP over IP even when the segment came framed.
		InetDropLog(InetDropDir::TX, InetDropRule::STREAM_RST_UNFRAMED, seg.dstAddr, 0, tcpPorts, (int)seg.len);
		return 0;
	case InetStream::OutputVerdict::CRYPTO_NO_ENTRY:
		// Freed, and tcp_output is told it went.
		InetDropLog(InetDropDir::TX, InetDropRule::SEND_CRYPTO_NO_ENTRY, seg.dstAddr, peerPort, tcpPorts, (int)seg.len);
		return 0;
	case InetStream::OutputVerdict::TOO_LONG:
		return InetTcp::ERR_MSGSIZE;
	default:
		break;
	}
	sockaddr_in to{};
	to.sin_family = AF_INET;
	to.sin_addr.s_addr = seg.dstAddr;
	to.sin_port = peerPort;
	const u16 sendPort = InetSendPort(seg.udpSrcPort, htons(seg.udpSrcPort), hasEntry, peer);
	if (g_inetPorts.SendTo(sendPort, (const char *)packet.data(), (int)packet.size(), 0, to) < 0) {
		const int hostErrno = socket_errno;
		// A full host queue is a full interface queue: tcp_output backs off on ENOBUFS.
		if (hostErrno == INET_HOST_ERR(EWOULDBLOCK) || hostErrno == INET_HOST_ERR(ENOBUFS)) {
			return InetTcp::ERR_NOBUFS;
		}
		// Lost on the way out, as far as TCP can tell. It retransmits.
		DEBUG_LOG(Log::sceNet, "inet: stream segment to %s:%d not sent from UDP port %d (host error %d)", ip2str(to.sin_addr).c_str(), seg.udpDstPort, seg.udpSrcPort, hostErrno);
	}
	return 0;
}

InetTcp::Engine &SocketManager::Tcp() {
	if (!g_inetTcpReady) {
		g_inetTcpReady = true;
		g_inetTcp.SetOutput(&StreamOutput);
		g_inetTcp.SetWakeup(&StreamWakeup);
		// The firmware seeds its sequence numbers from sceNetRand.
		g_inetTcp.Seed((u32)(time_now_d() * 1000000.0) ^ (u32)rand());
		g_inetPeers.SetResetHook(&StreamResetHook);
	}
	// The interface is the network configuration's, which can change under a running game.
	InetTcp::Config config;
	config.ifAddr = netInfo.localAddr.load();
	config.ifMask = netInfo.subnetMask.load();
	g_inetTcp.SetConfig(config);
	// Signaling registers and removes peers from its own threads, through the queue. A
	// socket with a crypto option sends nothing to a peer with no entry, so the registry has
	// to be current before the engine is asked to send.
	g_inetPeers.ApplyQueued();
	if (g_streamResetPending.load()) {
		StreamService();
	}
	return g_inetTcp;
}

static void StreamReleasePort(int conn, u16 port) {
	if (port == 0) {
		return;
	}
	InetTcp::ConnInfo info;
	if (conn >= 0 && g_inetTcp.GetInfo(conn, &info)) {
		g_streamLingerPorts.emplace_back(conn, port);
		return;
	}
	g_inetPorts.Close(port);
}

// Releases the ports of control blocks that are gone. forgetConn is a handle the engine has
// just given out again, so whatever held it before is gone too.
static void StreamSweepPorts(int forgetConn) {
	for (size_t i = 0; i < g_streamLingerPorts.size(); ) {
		InetTcp::ConnInfo info;
		const int conn = g_streamLingerPorts[i].first;
		if (conn == forgetConn || !g_inetTcp.GetInfo(conn, &info)) {
			g_inetPorts.Close(g_streamLingerPorts[i].second);
			g_streamLingerPorts.erase(g_streamLingerPorts.begin() + i);
		} else {
			i++;
		}
	}
}

static const char *TcpStateName(int state) {
	static const char *const names[] = {
		"CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED", "CLOSE_WAIT",
		"FIN_WAIT_1", "CLOSING", "LAST_ACK", "FIN_WAIT_2", "TIME_WAIT",
	};
	return state >= 0 && state < (int)ARRAY_SIZE(names) ? names[state] : "?";
}

// A type-10 control block sends and receives through the port table entry of its UDP port
// (+0xb8, host order here). The firmware needs no socket for that: udp_input sees every
// datagram the console is sent.
bool SocketManager::TakeStreamPort(InetSocket *inetSock, u16 port) {
	if (inetSock->hostPort == port) {
		return true;
	}
	int hostErrno = 0;
	const u16 opened = g_inetPorts.Open(port, inetSock->bindAddr, &hostErrno);
	if (opened == 0) {
		InetSetHostSocketError(hostErrno);
		return false;
	}
	if (inetSock->hostPort != 0) {
		g_inetPorts.Close(inetSock->hostPort);
	}
	inetSock->hostPort = opened;
	return true;
}

bool SocketManager::TakeStreamWake() {
	const bool wake = g_streamWake;
	g_streamWake = false;
	return wake;
}

// What the firmware does at once under spl and here waits for the emu thread: the stream
// resets of removed registry entries (FUN_00027a9c, from FUN_0001ecbc and FUN_0001ea58). Then
// one log line per connection whose state changed.
void SocketManager::StreamService() {
	if (!g_inetTcpReady) {
		return;
	}
	if (g_streamResetPending.exchange(false)) {
		std::vector<std::pair<u32, u16>> resets;
		{
			std::lock_guard<std::mutex> guard(g_streamResetLock);
			resets.swap(g_streamResets);
		}
		for (const auto &[addr, port] : resets) {
			INFO_LOG(Log::sceNet, "inet: registry entry %s:%d removed, resetting its streams", ip2str(addr).c_str(), ntohs(port));
			g_inetTcp.ResetPeer(addr, ntohs(port));
		}
	}
	if (!g_streamStateDirty) {
		return;
	}
	g_streamStateDirty = false;
	for (int i = 0; i < VALID_INET_SOCKET_COUNT; i++) {
		InetSocket &inetSock = inetSockets_[i];
		if (inetSock.state == SocketState::Unused || inetSock.type != PSP_NET_INET_SOCK_STREAM2 || inetSock.tcpConn < 0) {
			continue;
		}
		InetTcp::ConnInfo info;
		if (!g_inetTcp.GetInfo(inetSock.tcpConn, &info) || info.state == inetSock.tcpState) {
			continue;
		}
		INFO_LOG(Log::sceNet, "inet stream #%d: %s -> %s, TCP %d -> %s:%d, UDP %d -> %d%s%s", i, TcpStateName(inetSock.tcpState), TcpStateName(info.state),
			info.localPort, ip2str(info.peerAddr).c_str(), info.peerPort, info.localUdpPort, info.peerUdpPort,
			info.soError != 0 ? ", so_error " : "", info.soError != 0 ? convertInetErrno2str(info.soError) : "");
		inetSock.tcpState = info.state;
	}
}

// SceNetCallout's part in TCP: pffasttimo (delayed ACKs) and pfslowtimo (every other timer),
// in emulated time. Each is due one period after it last ran, as the firmware re-arms them.
// Returns how long the caller may sleep, in microseconds.
u32 SocketManager::StreamTimers() {
	if (!g_inetTcpReady) {
		return (u32)STREAM_FAST_PERIOD_US;
	}
	InetTcp::Engine &tcp = Tcp();
	StreamService();
	const s64 now = (s64)CoreTiming::GetGlobalTimeUs();
	if (g_streamNextFastUs < 0) {
		g_streamNextFastUs = now + STREAM_FAST_PERIOD_US;
		g_streamNextSlowUs = now + STREAM_SLOW_PERIOD_US;
	}
	if (now >= g_streamNextFastUs) {
		tcp.FastTick();
		g_streamNextFastUs = now + STREAM_FAST_PERIOD_US;
	}
	if (now >= g_streamNextSlowUs) {
		// One call is one tick. The engine runs the TCP slow timer twice inside it, as the
		// firmware does: see Engine::SlowTick for why that is kept. Don't call it twice here.
		tcp.SlowTick();
		g_streamNextSlowUs = now + STREAM_SLOW_PERIOD_US;
		StreamSweepPorts(-1);
		// Once a second, the connections that are retransmitting or probing a closed window
		// (both back off through rxtShift; the armed timer tells them apart), and any fast
		// retransmit since the last look.
		if ((tcp.Now() & 1) == 0) {
			for (int i = 0; i < VALID_INET_SOCKET_COUNT; i++) {
				const InetSocket &inetSock = inetSockets_[i];
				InetTcp::ConnInfo info;
				if (inetSock.state == SocketState::Unused || inetSock.type != PSP_NET_INET_SOCK_STREAM2 || !tcp.GetInfo(inetSock.tcpConn, &info)) {
					g_streamFastRexmitsSeen[i] = 0;
					continue;
				}
				if (info.fastRexmits != g_streamFastRexmitsSeen[i]) {
					INFO_LOG(Log::sceNet, "inet stream #%d: fast retransmit (%u so far), %u bytes in flight, cwnd %u, ssthresh %u, peer %s:%d", i, info.fastRexmits, info.unacked, info.sndCwnd, info.sndSsthresh, ip2str(info.peerAddr).c_str(), info.peerUdpPort);
					g_streamFastRexmitsSeen[i] = info.fastRexmits;
				}
				if (info.rxtShift <= 0) {
					continue;
				}
				const char *timer = info.persistTimer != 0 ? "persist" : info.rexmtTimer != 0 ? "retransmit" : "none";
				INFO_LOG(Log::sceNet, "inet stream #%d: retransmit %d of 12, %u bytes unacknowledged, timeout %d ticks, peer %s:%d", i, info.rxtShift, info.sndCc, info.rxtCur, ip2str(info.peerAddr).c_str(), info.peerUdpPort);
				INFO_LOG(Log::sceNet, "inet stream #%d: timer %s (%u left), in flight %u, peer window %u, cwnd %u, ssthresh %u, segment %u, srtt %d, repeated ACKs %d (not counted: %u with data, %u window changed)", i, timer, info.persistTimer != 0 ? info.persistTimer : info.rexmtTimer, info.unacked, info.sndWnd, info.sndCwnd, info.sndSsthresh, info.segsz, info.srtt, info.dupAcks, info.dupWithData, info.dupWndChanged);
			}
		}
	}
	StreamService();
	const s64 next = std::min(g_streamNextFastUs, g_streamNextSlowUs) - now;
	return (u32)std::max<s64>(next, 1000);
}

// Stage 2 of udp_input: the stream receive (pspnet_inet FUN_0001d938 and FUN_00020450). False
// leaves the datagram to plain UDP, with *rule naming the check that passed on it.
bool SocketManager::StreamInput(u16 port, const u8 *data, int len, const sockaddr_in &from, InetDropRule *rule) {
	if (!g_inetTcpReady) {
		*rule = InetDropRule::STREAM_NO_TCPCB;
		return false;
	}
	InetPeerEntry peer;
	const bool hasEntry = g_inetPeers.Lookup(from.sin_addr.s_addr, from.sin_port, &peer);

	InetStream::InputPacket in;
	in.srcAddr = from.sin_addr.s_addr;
	in.srcPort = from.sin_port;
	// The host does not say which address a datagram was sent to. The console has one.
	in.dstAddr = netInfo.localAddr.load();
	// The port it really arrived on. The stage turns the mapped port back into 3658.
	const u16 realPort = g_inetPorts.RealPort(port);
	in.dstPort = htons(realPort != 0 ? realPort : port);
	in.data = data;
	in.size = (size_t)len;
	in.srcHasEntry = hasEntry;
	in.srcMappedPort = hasEntry ? peer.mappedPort : 0;
	in.globalMappedPort = g_inetPeers.GlobalMappedPort();
	u8 ownKey[INET_PEER_KEY_SIZE];
	in.ownKey = InetOwnKey(ownKey) ? ownKey : nullptr;

	const InetStream::InputResult result = InetStream::Input(Tcp(), in);
	if (result.verdict == InetStream::Verdict::TAKEN) {
		return true;
	}
	*rule = result.rule;
	// A segment that failed its MAC, or came in a mode the control block does not take, goes
	// on to plain UDP on a PSP. Said here as well, since a type-2 socket on the port would
	// swallow it without a line. detail: the mode.
	switch (result.rule) {
	case InetDropRule::CRYPTO_SHORT:
	case InetDropRule::CRYPTO_NO_OWN_KEY:
	case InetDropRule::CRYPTO_BAD_MAC:
	case InetDropRule::CRYPTO_EMPTY:
	case InetDropRule::STREAM_CRYPTO_POLICY:
		InetDropLog(InetDropDir::RX, result.rule, from.sin_addr.s_addr, from.sin_port, result.mode, (int)result.segmentLen);
		break;
	default:
		break;
	}
	return false;
}

int SocketManager::IndexOf(const InetSocket *inetSocket) const {
	return (int)(inetSocket - inetSockets_);
}

InetConnDgramList SocketManager::ConnDgramList() {
	InetConnDgramList list;
	for (int i = 0; i < VALID_INET_SOCKET_COUNT; i++) {
		InetSocket &inetSock = inetSockets_[i];
		if (inetSock.state == SocketState::Unused || inetSock.type != PSP_NET_INET_SOCK_CONN_DGRAM) {
			continue;
		}
		InetConnDgramEntry entry;
		entry.pcb = &inetSock.pcb;
		entry.soOptions = inetSock.so_options;
		entry.id = i;
		list.push_back(entry);
	}
	std::sort(list.begin(), list.end(), [this](const InetConnDgramEntry &a, const InetConnDgramEntry &b) {
		return inetSockets_[a.id].pcbSerial > inetSockets_[b.id].pcbSerial;
	});
	return list;
}

// Stage 1 of udp_input: the type-6 demux (pspnet_inet FUN_0001d47c) and deliver (FUN_0001fc94).
// False leaves the datagram to the next stage, with *rule naming the check that passed on it.
bool SocketManager::ConnDgramInput(u16 port, const u8 *data, int len, const sockaddr_in &from, InetDropRule *rule) {
	InetPeerEntry peer;
	const bool hasEntry = g_inetPeers.Lookup(from.sin_addr.s_addr, from.sin_port, &peer);

	InetConnDgram::DemuxInput in;
	in.srcAddr = from.sin_addr.s_addr;
	in.srcPort = from.sin_port;
	// The host does not say which address a datagram was sent to. The console has one.
	in.dstAddr = netInfo.localAddr.load();
	// The port it really arrived on. The demux turns the mapped port back into 3658.
	const u16 realPort = g_inetPorts.RealPort(port);
	in.dstPort = htons(realPort != 0 ? realPort : port);
	in.data = data;
	in.size = (size_t)len;
	in.srcHasEntry = hasEntry;
	in.srcMappedPort = hasEntry ? peer.mappedPort : 0;
	in.globalMappedPort = g_inetPeers.GlobalMappedPort();

	const InetConnDgramList list = ConnDgramList();
	const InetConnDgram::DemuxResult result = InetConnDgram::Demux(list, in);
	if (!result.entry) {
		*rule = result.rule;
		return false;
	}

	InetSocket &inetSock = inetSockets_[result.entry->id];
	// FUN_0001fc94: the MAC check and decrypt with the console's own key, then the socket's
	// options against the mode. Either way the packet was this socket's, and is freed.
	u8 ownKey[INET_PEER_KEY_SIZE];
	std::vector<u8> payload;
	InetDropRule cryptoRule = InetDropRule::CRYPTO_POLICY;
	if (!InetConnDgram::Open(inetSock.so_options, InetOwnKey(ownKey) ? ownKey : nullptr, result.frame, &payload, &cryptoRule)) {
		// detail: the mode above the destination vport.
		InetDropLog(InetDropDir::RX, cryptoRule, from.sin_addr.s_addr, from.sin_port, ((u32)result.frame.mode << 16) | ntohs(result.frame.dstVport), (int)result.frame.payloadLen);
		return true;
	}

	// The game is told the sender's vport in bytes 8-9 of the source address.
	sockaddr_in sender{};
	sender.sin_family = AF_INET;
	sender.sin_addr = from.sin_addr;
	sender.sin_port = from.sin_port;
	memcpy(sender.sin_zero, &result.frame.srcVport, sizeof(result.frame.srcVport));
	if (!inetSock.DatagramAppend(sender, payload.data(), (int)payload.size())) {
		// Counted at DAT_00035ab8. detail: the destination vport.
		InetDropLog(InetDropDir::RX, InetDropRule::RCVBUF_FULL, from.sin_addr.s_addr, from.sin_port, ntohs(result.frame.dstVport), (int)payload.size());
	}
	return true;
}

// sbappendaddr (pspnet_inet FUN_00005750) wants room for the data and the sender's 16-byte
// sockaddr. The mbuf-count limit it also applies is not modelled.
bool InetSocket::DatagramAppend(const sockaddr_in &from, const u8 *data, int len) {
	const u32 cost = (u32)len + sizeof(sockaddr_in);
	if (rcvCc + cost > rcvHiwat) {
		return false;
	}
	InetDatagram datagram;
	datagram.from = from;
	datagram.data.assign(data, data + len);
	rcv.push_back(std::move(datagram));
	rcvCc += cost;
	return true;
}

// Plain UDP, the last stage of udp_input (pspnet_inet FUN_0001c900). in_pcblookup finds the
// socket connected to the sender; failing that the bound lookup (FUN_00014a30) finds one that
// is not connected. The host does not say which address a datagram was sent to, so a broadcast
// is delivered as unicast is, to one socket.
bool SocketManager::UdpInput(u16 port, const u8 *data, int len, const sockaddr_in &from) {
	InetSocket *target = nullptr;
	for (InetSocket &inetSock : inetSockets_) {
		if (inetSock.state == SocketState::Unused || inetSock.type != PSP_NET_INET_SOCK_DGRAM || inetSock.hostPort != port) {
			continue;
		}
		if (inetSock.pcb.state == InetConnDgram::PCB_CONNECTED) {
			if (inetSock.pcb.peerAddr == from.sin_addr.s_addr && inetSock.pcb.peerPort == from.sin_port) {
				target = &inetSock;
				break;
			}
			continue;
		}
		if (!target) {
			target = &inetSock;
		}
	}
	if (!target) {
		return false;
	}
	// The caller of sbappendaddr here (FUN_0001d2d4) frees the datagram when there is no room.
	if (!target->DatagramAppend(from, data, len)) {
		InetDropLog(InetDropDir::RX, InetDropRule::RCVBUF_FULL, from.sin_addr.s_addr, from.sin_port, port, len);
	}
	return true;
}

// In udp_input's place (pspnet_inet FUN_0001c5cc): one datagram off a port, offered to the
// type-6 demux (FUN_0001d47c), the stream receive (FUN_0001d938) and plain UDP (FUN_0001c900)
// in turn.
void SocketManager::InetInput(u16 port, const u8 *data, int len, const sockaddr_in &from) {
	g_inetPeers.ApplyQueued();
	StreamService();

	InetDropRule dgramRule = InetDropRule::NO_TYPE6_SOCKET_ON_PORT;
	if (ConnDgramInput(port, data, len, from, &dgramRule)) {
		return;
	}
	InetDropRule streamRule = InetDropRule::NOT_0XFF;
	if (StreamInput(port, data, len, from, &streamRule)) {
		return;
	}
	if (UdpInput(port, data, len, from)) {
		return;
	}
	// Nobody's. The firmware answers with ICMP port unreachable. A framed datagram also says
	// why the stage it was framed for passed on it. detail: the port it came to.
	if (len >= 2 && data[0] == InetFrame::MARKER) {
		const u8 kind = data[1] & InetFrame::MODE_KIND_MASK;
		const bool stream = kind >= InetFrame::STREAM_PLAIN && kind <= InetFrame::STREAM_ENCRYPT_MAC;
		InetDropLog(InetDropDir::RX, stream ? streamRule : dgramRule, from.sin_addr.s_addr, from.sin_port, port, len);
	}
	InetDropLog(InetDropDir::RX, InetDropRule::UDP_NO_SOCKET, from.sin_addr.s_addr, from.sin_port, port, len);
}

static void PortTableInput(u16 port, const u8 *data, int len, const sockaddr_in &from) {
	g_socketManager.InetInput(port, data, len, from);
}

int SocketManager::PumpPorts() {
	const int count = g_inetPorts.Pump(&PortTableInput);
	StreamService();
	return count;
}

bool SocketManager::OpenSignalingPort() {
	if (signalingPortHeld_) {
		return true;
	}
	int hostErrno = 0;
	// On the network configuration's address (InetHostBindAddress), whatever the ad hoc settings say.
	if (g_inetPorts.Open(SCE_SIGN_PORT, 0, &hostErrno) == 0) {
		// EADDRINUSE here usually means another PPSSPP instance owns 3658.
		ERROR_LOG(Log::Signaling, "Unable to open the signaling port (port %d taken?)", SCE_SIGN_PORT);
		return false;
	}
	signalingPortHeld_ = true;
	if (g_Config.bEnableUPnP) {
		g_PortManager.Add("UDP", SCE_SIGN_PORT, SCE_SIGN_PORT, "P2P Infra Socket");
	}
	return true;
}

// abort is sceNetInetCloseWithRST (pspnet_inet 0x8ea4): soabort before soclose.
bool SocketManager::Close(InetSocket *inetSocket, bool abort) {
	_dbg_assert_(inetSocket->state != SocketState::Unused);

	if (inetSocket->type == PSP_NET_INET_SOCK_STREAM2 && inetSocket->tcpConn >= 0) {
		// soclose (FUN_000031d8): the queued connections of a listener are aborted, a connected
		// socket is disconnected (FIN, or RST with SO_LINGER and time 0), and the control block
		// finishes on its own. The sleep a blocking socket with a linger time takes there is
		// not taken.
		const int conn = inetSocket->tcpConn;
		if (abort) {
			g_inetTcp.Abort(conn);
		} else {
			g_inetTcp.Close(conn);
		}
		StreamReleasePort(conn, inetSocket->hostPort);
		inetSocket->hostPort = 0;
		inetSocket->tcpConn = -1;
	}
	if (inetSocket->hostPort != 0) {
		g_inetPorts.Close(inetSocket->hostPort);
		inetSocket->hostPort = 0;
	}
	inetSocket->rcv.clear();
	inetSocket->rcvCc = 0;
	if (inetSocket->sock != INVALID_SOCKET) {
		int ret = closesocket(inetSocket->sock);
		if (ret != 0) {
			ERROR_LOG(Log::sceNet, "closesocket(%d) failed", inetSocket->sock);
			return false;
		}
	}
	inetSocket->state = SocketState::Unused;
	inetSocket->sock = 0;
	return true;
}

bool SocketManager::GetInetSocket(int sock, InetSocket **inetSocket) {
	std::lock_guard<std::mutex> guard(g_socketMutex);
	if (/*sock < MIN_VALID_INET_SOCKET || */sock >= ARRAY_SIZE(inetSockets_) || inetSockets_[sock].state == SocketState::Unused) {
		*inetSocket = nullptr;
		return false;
	}
	*inetSocket = inetSockets_ + sock;
	return true;
}

// Simplified mappers, only really useful in select/poll
SOCKET SocketManager::GetHostSocketFromInetSocket(int sock) {
	std::lock_guard<std::mutex> guard(g_socketMutex);
	if (sock < MIN_VALID_INET_SOCKET || sock >= ARRAY_SIZE(inetSockets_) || inetSockets_[sock].state == SocketState::Unused) {
		//_dbg_assert_(false); // Triggers error when quitting Np2 Matching
		return -1;
	}
	if (sock == 0) {
		// Map 0 to 0, special case.
		return 0;
	}
	return inetSockets_[sock].sock;
}

void SocketManager::CloseAll() {
	for (auto &sock : inetSockets_) {
		if (sock.state != SocketState::Unused && sock.sock != INVALID_SOCKET) {
			closesocket(sock.sock);
		}
		sock.hostPort = 0;
		sock.rcv.clear();
		sock.rcvCc = 0;
		sock.tcpConn = -1;
		sock.state = SocketState::Unused;
		sock.sock = 0;
	}
	// Every control block goes with no segment sent, as at module unload.
	g_inetTcp.Reset();
	g_streamLingerPorts.clear();
	g_streamNextFastUs = -1;
	g_streamNextSlowUs = -1;
	g_streamWake = false;
	g_streamStateDirty = false;
	{
		std::lock_guard<std::mutex> guard(g_streamResetLock);
		g_streamResets.clear();
		g_streamResetPending = false;
	}
	// Every port goes too, the signaling port with them, or the next game boot inherits host
	// sockets bound under the previous session.
	g_inetPorts.CloseAll();
	signalingPortHeld_ = false;
}

const char *SocketStateToString(SocketState state) {
	switch (state) {
	case SocketState::Unused: return "unused";
	case SocketState::UsedNetInet: return "netInet";
	case SocketState::UsedProAdhoc: return "proAdhoc";
	default:
		return "N/A";
	}
}

// ============================================================================
// Base Socket Class
// Default fallback functions for things not yet implemented by other sockets
// ============================================================================
int InetSocket::send(const char* buf, int len, int flags) { errno = EOPNOTSUPP; return -1; }
int InetSocket::recv(char* buf, int len, int flags) { errno = EOPNOTSUPP; return -1; }
int InetSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) { errno = EOPNOTSUPP; return -1; }
int InetSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) { errno = EOPNOTSUPP; return -1; }

// The option names and value sizes are sosetopt's (pspnet_inet FUN_00004734). optval points
// at optlen bytes laid out as the PSP has them. Host-backed sockets still hand most options to
// the host.
int InetSocket::setsockopt(int level, int optname, const char* optval, socklen_t optlen) {
	const std::string host_optname_str = inetSockoptName2str(optname, level);

	// save the flag for lookup
	uint64_t optkey = ((uint64_t)level << 32) | (uint32_t)optname;
	auto& so_flags = so_storage[optkey];
	if (optval && optlen > 0) {
		so_flags.assign(reinterpret_cast<const uint8_t*>(optval), reinterpret_cast<const uint8_t*>(optval) + optlen);
	} else {
		so_flags.clear();
	}
	int value = 0;
	if (optval && optlen > 0) {
		memcpy(&value, optval, std::min((size_t)optlen, sizeof(value)));
	}

	// Handle PSP-specific socket options
	if (level == PSP_NET_INET_SOL_SOCKET) {
		// The options sosetopt keeps as one bit each in so_options (so+2). SO_LINGER's bit
		// follows l_onoff, the first word of its value.
		switch (optname) {
		case 0x0001: case 0x0004: case 0x0008: case 0x0010: case 0x0020: case 0x0040: case 0x0080:
		case 0x0100: case 0x0200: case 0x0400: case 0x0800: case 0x1000: case 0x2000:
			if (value) {
				so_options |= (u16)optname;
			} else {
				so_options &= ~(u16)optname;
			}
			break;
		default:
			break;
		}

		switch (optname) {
		case PSP_NET_INET_SO_NBIO:
			// so_state 0x80. Blocking is simulated by the op scheduler: a host socket is
			// always non-blocking.
			nonblocking = value != 0;
			return 0;
		case PSP_NET_INET_SO_NOSIGPIPE:
			WARN_LOG(Log::sceNet, "%s not supported, ignoring", host_optname_str.c_str());
			return 0;
		case SCE_NET_INET_SO_USECRYPTO_RX:
		case SCE_NET_INET_SO_USECRYPTO_TX:
			// Kept in so_options above: 0x1000 encrypts and 0x2000 signs what a type-6 or
			// type-10 socket sends, and makes it refuse anything less (pspnet_inet
			// FUN_0001dadc, FUN_0001fc94, FUN_00028358).
			return 0;
		case PSP_NET_INET_SO_RCVTIMEO:
		case PSP_NET_INET_SO_SNDTIMEO:
			// Microseconds in, kept as 10 ms ticks (so+0x68 / so+0x90); fewer than 4 bytes is
			// EINVAL. The op scheduler turns them into the deadline of a parked call.
			if (!optval || optlen < (socklen_t)sizeof(value)) {
				SetPspSocketError(ERROR_INET_EINVAL);
				return -1;
			}
			if (optname == PSP_NET_INET_SO_RCVTIMEO) {
				rcvTimeo = (u32)value / 10000;
			} else {
				sndTimeo = (u32)value / 10000;
			}
			INFO_LOG(Log::sceNet, "%s: %u ticks of 10 ms", host_optname_str.c_str(), (u32)value / 10000);
			return 0;
		default:
			break;  // Fall through to host socket options
		}
	}
	const SOCKET hostSock = OptionSocket();
	if (hostSock == INVALID_SOCKET) {
		return 0;
	}
	int host_level = convertSockoptLevelPSP2Host(level);
	int host_optname = convertSockoptNamePSP2Host(optname, level);

	const char *hostVal = optval;
	socklen_t hostLen = optlen;
	// The PSP's linger is two 32-bit words (sosetopt wants exactly 8 bytes). The host's differs
	// by platform.
	struct linger hostLinger{};
	if (level == PSP_NET_INET_SOL_SOCKET && optname == PSP_NET_INET_SO_LINGER && optval && optlen >= (socklen_t)sizeof(SceNetInetLinger)) {
		SceNetInetLinger pspLinger;
		memcpy(&pspLinger, optval, sizeof(pspLinger));
		hostLinger.l_onoff = pspLinger.l_onoff != 0;
		hostLinger.l_linger = pspLinger.l_linger;
		hostVal = reinterpret_cast<const char *>(&hostLinger);
		hostLen = sizeof(hostLinger);
	}

	int ret = ::setsockopt(hostSock, host_level, host_optname, hostVal, hostLen);
	if (ret < 0) {
		WARN_LOG(Log::sceNet, "InetSocket::setsockopt: failed for level=%d optname=%d, accepting gracefully", level, optname);
		return 0;
	}
	return ret;
}
int InetSocket::getsockopt(int level, int optname, char* optval, socklen_t* optlen) {
	if (!optval || !optlen) return -1;

    // 1. Check our Internal Shadow Registry first
    uint64_t optkey = ((uint64_t)level << 32) | (uint32_t)optname;
    
    if (so_storage.count(optkey)) {
        auto& cached_data = so_storage[optkey];
        
        // Copy only what fits in the caller's buffer to prevent overflows
        socklen_t copy_len = std::min(*optlen, (socklen_t)cached_data.size());
        memcpy(optval, cached_data.data(), copy_len);
        
        // Update the caller on how many bytes were actually written
        *optlen = copy_len;

		// SO_ERROR should clear itself after being read
		if (level == PSP_NET_INET_SOL_SOCKET && optname == PSP_NET_INET_SO_ERROR) {
			so_storage.erase(optkey);
		}
        return 0;
    }

    // 2. Fallback: Ask the Host OS
    int host_level = convertSockoptLevelPSP2Host(level);
    int host_optname = convertSockoptNamePSP2Host(optname, level);

    const SOCKET hostSock = OptionSocket();
    if (host_optname != -1 && hostSock != INVALID_SOCKET) {
        int ret = ::getsockopt(hostSock, host_level, host_optname, reinterpret_cast<char*>(optval), optlen);
        
        // If the host call succeeds, cache it for next time
        if (ret == 0) {
			// Cache it for next time, but SO_ERROR shouldn't be cached
			// since it clears itself
			if (!(level == PSP_NET_INET_SOL_SOCKET && optname == PSP_NET_INET_SO_ERROR)) {
				auto& so_flags = so_storage[optkey];
				so_flags.assign(reinterpret_cast<const uint8_t*>(optval), 
					         reinterpret_cast<const uint8_t*>(optval) + *optlen);
			}
        }
        return ret;
    }

    // 3. Last Resort: Silent Failure
    DEBUG_LOG(Log::sceNet, "getsockopt: Option level=%d name=%d not found in cache or host", level, optname);
    return -1;
}
int InetSocket::bind(SceNetInetSockaddr* name, int namelen) { errno = EOPNOTSUPP; return -1; }
int InetSocket::connect(SceNetInetSockaddr* name, int namelen) { errno = EOPNOTSUPP; return -1; }
int InetSocket::ConnectResult() { errno = EOPNOTSUPP; return -1; }
int InetSocket::listen(int backlog) { errno = EOPNOTSUPP; return -1; }
int InetSocket::accept(sockaddr* addr, socklen_t* addrlen) { errno = EOPNOTSUPP; return -1; }
int InetSocket::shutdown(int how) { errno = EOPNOTSUPP; return -1; }
void InetSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) { (void)readReady; (void)writeReady; (void)exceptReady; } // Base: no virtual readiness (error/unused socket). Every P2P type overrides.

// ============================================================================
// SOCK_STREAM (type 1): TCP to Internet hosts, on a host TCP socket
// ============================================================================
// The host socket is always non-blocking: a blocking PSP call is parked by the op scheduler
// and tried again. It never sits on INADDR_ANY (InetHostBindAddress).

// Puts a host socket the game has not bound on the network configuration's address, before
// the host would pick an interface for it. destAddr is where it is about to send, 0 for
// anywhere. False with the host's socket error set.
static bool HostBindIfUnbound(InetSocket *inetSock, u32 destAddr) {
	if (inetSock->bound) {
		return true;
	}
	const u32 hostAddr = InetHostBindAddress(destAddr);
	if (hostAddr == 0) {
		ERROR_LOG(Log::sceNet, "socket #%d: no local address to bind to, refusing to use every interface", g_socketManager.IndexOf(inetSock));
		InetSetHostSocketError(INET_HOST_ERR(EADDRNOTAVAIL));
		return false;
	}
	sockaddr_in local{};
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = hostAddr;
	if (::bind(inetSock->sock, (const sockaddr *)&local, sizeof(local)) < 0) {
		const int hostErrno = socket_errno;
		ERROR_LOG(Log::sceNet, "socket #%d: the host refused the bind to %s", g_socketManager.IndexOf(inetSock), ip2str(local.sin_addr).c_str());
		InetSetHostSocketError(hostErrno);
		return false;
	}
	inetSock->bound = true;
	return true;
}

// The address and port the host gave the socket, for the debugger and UPnP. Leaves the
// host's socket error as it was.
static void HostNoteLocal(InetSocket *inetSock) {
	const int hostErrno = socket_errno;
	sockaddr_in local{};
	socklen_t localLen = sizeof(local);
	if (getsockname(inetSock->sock, (sockaddr *)&local, &localLen) == 0) {
		inetSock->src.host.sin_family = AF_INET;
		inetSock->src.virt.addr = local.sin_addr;
		inetSock->src.virt.port = local.sin_port;
	}
	InetSetHostSocketError(hostErrno);
}

int StreamSocket::send(const char* buf, int len, int flags) {
	dbg.send++;
	const int hostFlags = convertMSGFlagsPSP2Host(flags & ~PSP_NET_INET_MSG_DONTWAIT);
	const int ret = (int)::send(sock, buf, len, hostFlags | MSG_NOSIGNAL);
	if (ret < 0) {
		return ret;
	}
	dbg.sent++;
	if (GenericLogEnabled(Log::sceNet, LogLevel::LINFO)) {
		const std::string msg = "send #" + std::to_string(g_socketManager.IndexOf(this)) + " " + ip2str(dst.virt.addr) + ":" + std::to_string(ntohs(dst.virt.port));
		INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);
	}
	return ret;
}

int StreamSocket::recv(char* buf, int len, int flags) {
	const int hostFlags = convertMSGFlagsPSP2Host(flags & ~PSP_NET_INET_MSG_DONTWAIT);
	const int ret = (int)::recv(sock, buf, len, hostFlags | MSG_NOSIGNAL);
	if (ret < 0) {
		return ret;
	}
	dbg.recv++;
	if (ret > 0 && GenericLogEnabled(Log::sceNet, LogLevel::LINFO)) {
		const std::string msg = "recv #" + std::to_string(g_socketManager.IndexOf(this)) + " " + ip2str(dst.virt.addr) + ":" + std::to_string(ntohs(dst.virt.port));
		INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);
	}
	return ret;
}

int StreamSocket::connect(SceNetInetSockaddr* name, int namelen) {
	sockaddr_in peer = SockaddrFromPsp(name);
	peer.sin_family = AF_INET;
	// Bytes 8-9 mean nothing to TCP over IP.
	memset(peer.sin_zero, 0, sizeof(peer.sin_zero));
	// The console's own address, loopback included, is the network configuration's address
	// to the host: that is where this console's listening sockets are.
	const u32 localAddr = netInfo.localAddr.load();
	if (localAddr != 0 && (peer.sin_addr.s_addr == htonl(INADDR_ANY) || InetIsOwnAddress(peer.sin_addr.s_addr))) {
		peer.sin_addr.s_addr = localAddr;
	}
	if (!HostBindIfUnbound(this, peer.sin_addr.s_addr)) {
		return -1;
	}
	dst.host = peer;
	const int ret = ::connect(sock, (const sockaddr *)&peer, sizeof(peer));
	const int hostErrno = ret < 0 ? socket_errno : 0;
	if (ret == 0 || hostErrno == INET_HOST_ERR(EISCONN)) {
		tcpState = InetTcp::TCPS_ESTABLISHED;
	} else if (tcpState == InetTcp::TCPS_CLOSED) {
		tcpState = InetTcp::TCPS_SYN_SENT;
		INFO_LOG(Log::sceNet, "connect::StreamSocket #%d: %s:%d", g_socketManager.IndexOf(this), ip2str(peer.sin_addr).c_str(), ntohs(peer.sin_port));
	}
	HostNoteLocal(this);
	return ret;
}

// A connect in flight, for a parked blocking connect: still going, failed with the host's
// error, or done. Asking the host with connect() again does not tell these apart on Windows.
int StreamSocket::ConnectResult() {
	fd_set writable;
	fd_set failed;
	FD_ZERO(&writable);
	FD_ZERO(&failed);
	FD_SET(sock, &writable);
	FD_SET(sock, &failed);
	timeval zero{0, 0};
	if (::select((int)sock + 1, nullptr, &writable, &failed, &zero) <= 0) {
		InetSetHostSocketError(INET_HOST_ERR(EWOULDBLOCK));
		return -1;
	}
	int hostErrno = 0;
	socklen_t len = sizeof(hostErrno);
	::getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&hostErrno, &len);
	if (hostErrno != 0) {
		tcpState = InetTcp::TCPS_CLOSED;
		InetSetHostSocketError(hostErrno);
		return -1;
	}
	tcpState = InetTcp::TCPS_ESTABLISHED;
	return 0;
}

int StreamSocket::listen(int backlog) {
	if (!HostBindIfUnbound(this, 0)) {
		return -1;
	}
	const int ret = ::listen(sock, backlog == PSP_NET_INET_SOMAXCONN ? SOMAXCONN : backlog);
	if (ret < 0) {
		return ret;
	}
	tcpState = InetTcp::TCPS_LISTEN;
	HostNoteLocal(this);
	INFO_LOG(Log::sceNet, "listen::StreamSocket #%d: port %d, backlog %d", g_socketManager.IndexOf(this), ntohs(src.virt.port), backlog);
	return ret;
}

int StreamSocket::accept(sockaddr* addr, socklen_t* addrlen) {
	sockaddr_in peer{};
	socklen_t peerLen = sizeof(peer);
	const SOCKET hostSocket = ::accept(sock, (sockaddr *)&peer, &peerLen);
	if (hostSocket == INVALID_SOCKET) {
		return -1;
	}
	changeBlockingMode((int)hostSocket, 1);
	int index = -1;
	InetSocket *accepted = g_socketManager.AdoptSocket(&index, hostSocket, this);
	if (!accepted) {
		// FUN_00006024 finds no free descriptor.
		closesocket(hostSocket);
		SetPspSocketError(ERROR_INET_EMFILE);
		return -1;
	}
	accepted->bound = true;
	accepted->bindAddr = bindAddr;
	accepted->tcpState = InetTcp::TCPS_ESTABLISHED;
	accepted->dst.host = peer;
	HostNoteLocal(accepted);
	if (addr && addrlen) {
		const socklen_t copy = std::min(*addrlen, (socklen_t)sizeof(peer));
		memcpy(addr, &peer, copy);
		*addrlen = copy;
	}
	INFO_LOG(Log::sceNet, "accept::StreamSocket #%d: #%d from %s:%d", g_socketManager.IndexOf(this), index, ip2str(peer.sin_addr).c_str(), ntohs(peer.sin_port));
	return index;
}

int StreamSocket::bind(SceNetInetSockaddr* name, int namelen) {
	sockaddr_in local = SockaddrFromPsp(name);
	local.sin_family = AF_INET;
	memset(local.sin_zero, 0, sizeof(local.sin_zero));
	const u32 guestAddr = InetGuestBindAddress(local.sin_addr.s_addr);
	local.sin_addr.s_addr = guestAddr;
	if (guestAddr == htonl(INADDR_ANY)) {
		local.sin_addr.s_addr = InetHostBindAddress(guestAddr);
		if (local.sin_addr.s_addr == 0) {
			ERROR_LOG(Log::sceNet, "bind::StreamSocket #%d: no local address to bind to, refusing to bind to every interface", g_socketManager.IndexOf(this));
			InetSetHostSocketError(INET_HOST_ERR(EADDRNOTAVAIL));
			return -1;
		}
	}
	const int ret = ::bind(sock, (const sockaddr *)&local, sizeof(local));
	if (ret < 0) {
		return ret;
	}
	bound = true;
	bindAddr = guestAddr;
	src.host = local;
	HostNoteLocal(this);
	INFO_LOG(Log::sceNet, "bind::StreamSocket #%d: Address = %s (host %s), Port = %d", g_socketManager.IndexOf(this), ip2str(guestAddr).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port));
	return ret;
}

int StreamSocket::shutdown(int how) {
	INFO_LOG(Log::sceNet, "shutdown::StreamSocket #%d (how=%d)", g_socketManager.IndexOf(this), how);
	return ::shutdown(sock, how);
}

// ============================================================================
// 
// ============================================================================
// Type 2 is plain UDP (udp_usrreq, pspnet_inet 0x1cd68). It has no host socket of its own: it
// binds, sends and receives through the port table, and its datagrams go out unframed whoever
// they are for.

SOCKET DgramSocket::OptionSocket() const {
	return hostPort != 0 ? g_inetPorts.HostSocket(hostPort) : INVALID_SOCKET;
}

// Takes a reference on the port table entry for port (0 for one the host picks) and makes it
// this socket's. False with the host's socket error set.
bool DgramSocket::TakePort(u16 port, u32 addr) {
	int hostErrno = 0;
	const u16 opened = g_inetPorts.Open(port, addr, &hostErrno);
	if (opened == 0) {
		InetSetHostSocketError(hostErrno);
		return false;
	}
	hostPort = opened;
	// Options set before this had no host socket to land on. The SOL_SOCKET ones are kept
	// here, except SO_BROADCAST, which the host enforces on its own socket.
	const SOCKET hostSock = OptionSocket();
	for (const auto &[key, bytes] : so_storage) {
		const int optLevel = (int)(key >> 32);
		const int optName = (int)(u32)key;
		if (bytes.empty() || (optLevel == PSP_NET_INET_SOL_SOCKET && optName != PSP_NET_INET_SO_BROADCAST)) {
			continue;
		}
		::setsockopt(hostSock, convertSockoptLevelPSP2Host(optLevel), convertSockoptNamePSP2Host(optName, optLevel), reinterpret_cast<const char *>(bytes.data()), (socklen_t)bytes.size());
	}
	return true;
}

int InetSocket::DatagramSetsockopt(int level, int optname, const char* optval, socklen_t optlen) {
	if (level == PSP_NET_INET_SOL_SOCKET && (optname == PSP_NET_INET_SO_SNDBUF || optname == PSP_NET_INET_SO_RCVBUF)) {
		// sosetopt (FUN_00004734): at least 4 bytes and a value of 1 or more, else EINVAL. The
		// limits are kept here, since the host socket is shared by the port.
		int value = 0;
		if (optval && optlen >= (socklen_t)sizeof(value)) {
			memcpy(&value, optval, sizeof(value));
		}
		if (value < 1) {
			InetSetHostSocketError(INET_HOST_ERR(EINVAL));
			return -1;
		}
		if (optname == PSP_NET_INET_SO_SNDBUF) {
			sndHiwat = (u32)value;
		} else {
			rcvHiwat = (u32)value;
		}
		return 0;
	}
	return InetSocket::setsockopt(level, optname, optval, optlen);
}

int InetSocket::DatagramGetsockopt(int level, int optname, char* optval, socklen_t* optlen) {
	if (!optval || !optlen) {
		return -1;
	}
	if (level != PSP_NET_INET_SOL_SOCKET) {
		return InetSocket::getsockopt(level, optname, optval, optlen);
	}
	// sogetopt (pspnet_inet FUN_00004a6c): one 32-bit word, and a boolean option reads back as
	// its own bit of so_options.
	u32 value = 0;
	switch (optname) {
	case 0x0001: case 0x0004: case 0x0008: case 0x0010: case 0x0020: case 0x0040:
	case 0x0100: case 0x0200: case 0x0400: case 0x0800: case 0x1000: case 0x2000:
		value = so_options & (u32)optname;
		break;
	case PSP_NET_INET_SO_SNDBUF:
		value = sndHiwat;
		break;
	case PSP_NET_INET_SO_RCVBUF:
		value = rcvHiwat;
		break;
	case PSP_NET_INET_SO_ERROR:
		// Nothing here sets so_error on a datagram socket.
		value = 0;
		break;
	case PSP_NET_INET_SO_TYPE:
		value = (u32)type;
		break;
	case PSP_NET_INET_SO_NBIO:
		value = nonblocking ? 0x80 : 0;
		break;
	default:
		// Linger, low-water marks and timeouts read back as the game last set them.
		return InetSocket::getsockopt(level, optname, optval, optlen);
	}
	const socklen_t copy = std::min(*optlen, (socklen_t)sizeof(value));
	memcpy(optval, &value, copy);
	*optlen = copy;
	return 0;
}

// soreceive (pspnet_inet FUN_00003afc) on an atomic protocol: one record per call. What does
// not fit the buffer is dropped with the record, and MSG_PEEK leaves the record where it is.
// Every caller asks without blocking; the op scheduler does the waiting.
int InetSocket::DatagramRecv(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	if (rcv.empty()) {
		InetSetHostSocketError(INET_HOST_ERR(EWOULDBLOCK));
		return -1;
	}
	const InetDatagram &datagram = rcv.front();
	const int copied = std::min(len > 0 ? len : 0, (int)datagram.data.size());
	if (copied > 0) {
		memcpy(buf, datagram.data.data(), copied);
	}
	const sockaddr_in sender = datagram.from;
	if (!(flags & PSP_NET_INET_MSG_PEEK)) {
		rcvCc -= (u32)datagram.data.size() + sizeof(sockaddr_in);
		rcv.pop_front();
	}
	SockaddrToPsp(sender, from, fromlen);
	dbg.recv++;
	if (GenericLogEnabled(Log::sceNet, LogLevel::LINFO)) {
		std::string msg = "recvfrom #" + std::to_string(g_socketManager.IndexOf(this)) + " " + ip2str(sender.sin_addr) + ":" + std::to_string(ntohs(sender.sin_port)) + "|" + std::to_string(ntohs(SockaddrVport(sender)));
		INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, copied, 386);
	}
	return copied;
}

int DgramSocket::setsockopt(int level, int optname, const char* optval, socklen_t optlen) {
	return DatagramSetsockopt(level, optname, optval, optlen);
}

int DgramSocket::getsockopt(int level, int optname, char* optval, socklen_t* optlen) {
	return DatagramGetsockopt(level, optname, optval, optlen);
}

int DgramSocket::bind(SceNetInetSockaddr* name, int namelen) {
	// in_pcbbind (pspnet_inet FUN_000142bc): a socket that already has a port, or a name that
	// is not 16 bytes, is EINVAL.
	if (bound || namelen != (int)sizeof(sockaddr_in)) {
		InetSetHostSocketError(INET_HOST_ERR(EINVAL));
		return -1;
	}
	SockAddrIN4 saddr{};
	saddr.in = SockaddrFromPsp(name);
	saddr.in.sin_addr.s_addr = InetGuestBindAddress(saddr.in.sin_addr.s_addr);
	const u32 addr = saddr.in.sin_addr.s_addr;
	u16 port = ntohs(saddr.in.sin_port);

	// A nonzero address that is not the console's is EADDRNOTAVAIL (multicast is let through).
	const u8 *firstByte = (const u8 *)&addr;
	if ((firstByte[0] & 0xF0) != 0xE0 && !InetBindAddressOk(addr)) {
		WARN_LOG(Log::sceNet, "bind::DgramSocket #%d: %s is not this console's address (EADDRNOTAVAIL)", g_socketManager.IndexOf(this), ip2str(addr).c_str());
		InetSetHostSocketError(INET_HOST_ERR(EADDRNOTAVAIL));
		return -1;
	}

	// The signaling agent's socket (a system slot) stands in for the one np_matching2 keeps on
	// the mapped port, which on a PSP is seldom the port a game binds. It takes no part here.
	const bool systemSlot = g_socketManager.IndexOf(this) < SocketManager::MIN_VALID_INET_SOCKET;
	if (port != 0 && !systemSlot) {
		// A taken (address, port) is EADDRINUSE unless both sockets have SO_REUSEPORT (0x200).
		// A socket with neither SO_REUSEADDR nor SO_REUSEPORT collides with any address on
		// that port; with either, only with the same address.
		const bool wild = (so_options & (PSP_NET_INET_SO_REUSEADDR | PSP_NET_INET_SO_REUSEPORT)) == 0;
		const InetSocket *sockets = g_socketManager.Sockets();
		for (int i = SocketManager::MIN_VALID_INET_SOCKET; i < SocketManager::VALID_INET_SOCKET_COUNT; i++) {
			const InetSocket &other = sockets[i];
			if (&other == this || other.state == SocketState::Unused || other.type != PSP_NET_INET_SOCK_DGRAM || !other.bound) {
				continue;
			}
			if (ntohs(other.src.virt.port) != port) {
				continue;
			}
			const bool sameAddr = other.bindAddr == addr;
			if (!sameAddr && !(wild && (other.bindAddr == 0 || addr == 0))) {
				continue;
			}
			if ((so_options & other.so_options & PSP_NET_INET_SO_REUSEPORT) == 0) {
				InetSetHostSocketError(INET_HOST_ERR(EADDRINUSE));
				return -1;
			}
		}
	}

	if (!TakePort(port, addr)) {
		return -1;
	}
	port = hostPort;

	// Update socket debug metadata
	src.host = saddr.in;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	src.virt.port = htons(port);
	bindAddr = addr;
	bound = true;

	INFO_LOG(Log::sceNet, "bind::DgramSocket: Family = %s, Address = %s, Port = %d", inetSocketDomain2str(src.virt.family).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port));
	return 0;
}

// PRU_CONNECT is in_pcbconnect (pspnet_inet FUN_00014510): the name must be 16 bytes of
// AF_INET with a port, INADDR_ANY means the console itself, an unbound socket takes an
// anonymous port, and a second socket with the same four values is EADDRINUSE. soconnect
// (FUN_00005028) disconnects a connected datagram socket first.
int DgramSocket::connect(SceNetInetSockaddr* name, int namelen) {
	if (!name || namelen != (int)sizeof(sockaddr_in)) {
		InetSetHostSocketError(INET_HOST_ERR(EINVAL));
		return -1;
	}
	if (name->sa_family != PSP_NET_INET_AF_INET) {
		InetSetHostSocketError(INET_HOST_ERR(EAFNOSUPPORT));
		return -1;
	}
	sockaddr_in peer = SockaddrFromPsp(name);
	if (peer.sin_port == 0) {
		InetSetHostSocketError(INET_HOST_ERR(EADDRNOTAVAIL));
		return -1;
	}
	if (peer.sin_addr.s_addr == 0) {
		peer.sin_addr.s_addr = netInfo.localAddr.load();
	}
	pcb.state = InetConnDgram::PCB_BOUND;
	pcb.peerAddr = 0;
	pcb.peerPort = 0;

	const InetSocket *sockets = g_socketManager.Sockets();
	for (int i = 0; i < SocketManager::VALID_INET_SOCKET_COUNT; i++) {
		const InetSocket &other = sockets[i];
		if (&other == this || other.state == SocketState::Unused || other.type != PSP_NET_INET_SOCK_DGRAM || other.pcb.state != InetConnDgram::PCB_CONNECTED) {
			continue;
		}
		if (hostPort != 0 && other.hostPort == hostPort && other.pcb.peerAddr == peer.sin_addr.s_addr && other.pcb.peerPort == peer.sin_port) {
			InetSetHostSocketError(INET_HOST_ERR(EADDRINUSE));
			return -1;
		}
	}
	if (hostPort == 0) {
		if (!TakePort(0, netInfo.localAddr.load())) {
			return -1;
		}
		if (!bound) {
			bindAddr = netInfo.localAddr.load();
			src.host.sin_family = AF_INET;
			src.host.sin_addr.s_addr = netInfo.localAddr.load();
			src.virt.port = htons(hostPort);
			bound = true;
		}
	}
	pcb.peerAddr = peer.sin_addr.s_addr;
	pcb.peerPort = peer.sin_port;
	pcb.state = InetConnDgram::PCB_CONNECTED;
	dst.host = peer;
	INFO_LOG(Log::sceNet, "connect::DgramSocket #%d: %s:%d", g_socketManager.IndexOf(this), ip2str(peer.sin_addr).c_str(), ntohs(peer.sin_port));
	return 0;
}

int DgramSocket::send(const char* buf, int len, int flags) {
	return sendto(buf, len, flags, nullptr, 0);
}

int DgramSocket::recv(char* buf, int len, int flags) {
	return DatagramRecv(buf, len, flags, nullptr, nullptr);
}

int DgramSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	dbg.send++;
	const bool connected = pcb.state == InetConnDgram::PCB_CONNECTED;
	// udp_usrreq PRU_SEND (0x1cf48): an address on a connected socket is EISCONN, and none on
	// one that is not connected is ENOTCONN.
	if (to && connected) {
		InetSetHostSocketError(INET_HOST_ERR(EISCONN));
		return -1;
	}
	if (!to && !connected) {
		InetSetHostSocketError(INET_HOST_ERR(ENOTCONN));
		return -1;
	}
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);
	SockAddrIN4 saddr{};
	if (to) {
		saddr.in = SockaddrFromPsp(to);
	} else {
		saddr.in.sin_family = AF_INET;
		saddr.in.sin_addr.s_addr = pcb.peerAddr;
		saddr.in.sin_port = pcb.peerPort;
	}
	// udp_output (FUN_0001cb24) reads neither the vport slot nor the registry.
	memset(saddr.in.sin_zero, 0, sizeof(saddr.in.sin_zero));

	// A socket with no port takes an anonymous one first, as in_pcbconnect does through
	// in_pcbbind. The host picks it.
	if (hostPort == 0) {
		if (!TakePort(0, netInfo.localAddr.load())) {
			return -1;
		}
		if (!bound) {
			bindAddr = netInfo.localAddr.load();
			src.host.sin_family = AF_INET;
			src.host.sin_addr.s_addr = netInfo.localAddr.load();
			src.virt.port = htons(hostPort);
			bound = true;
		}
	}

	// The port's host socket is never blocking; a send that would block comes back as
	// EWOULDBLOCK and a blocking caller is retried by the op scheduler.
	int ret = g_inetPorts.SendTo(hostPort, buf, len, flgs, saddr.in);
	if (ret < 0) {
		return ret;
	}
	dbg.sent++;
	DEBUG_LOG(Log::sceNet, "sendto::DgramSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}

int DgramSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	return DatagramRecv(buf, len, flags, from, fromlen);
}

int DgramSocket::shutdown(int how) {
	// udp_usrreq PRU_SHUTDOWN is socantsendmore (FUN_00006284). There is no host socket to tell.
	INFO_LOG(Log::sceNet, "shutdown::DgramSocket(how=%d)", how);
	return 0;
}

void DgramSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) {
	if (readReady) {
		*readReady = *readReady || !rcv.empty();
	}
	// A datagram send never waits for buffer space.
	if (writeReady) {
		*writeReady = true;
	}
}

// ============================================================================
// SOCK_RAW (type 3): host pass-through
// ============================================================================
// As type 1: the host socket is always non-blocking and never on INADDR_ANY.

int RawSocket::send(const char* buf, int len, int flags) {
	dbg.send++;
	if (!HostBindIfUnbound(this, dst.virt.addr.s_addr)) {
		return -1;
	}
	const int hostFlags = convertMSGFlagsPSP2Host(flags & ~PSP_NET_INET_MSG_DONTWAIT);
	const int ret = (int)::send(sock, buf, len, hostFlags | MSG_NOSIGNAL);
	if (ret >= 0) {
		dbg.sent++;
	}
	return ret;
}

int RawSocket::recv(char* buf, int len, int flags) {
	if (!HostBindIfUnbound(this, 0)) {
		return -1;
	}
	const int hostFlags = convertMSGFlagsPSP2Host(flags & ~PSP_NET_INET_MSG_DONTWAIT);
	const int ret = (int)::recv(sock, buf, len, hostFlags | MSG_NOSIGNAL);
	if (ret >= 0) {
		dbg.recv++;
	}
	return ret;
}

int RawSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	if (!to) {
		return send(buf, len, flags);
	}
	dbg.send++;
	sockaddr_in dest = SockaddrFromPsp(to);
	dest.sin_family = AF_INET;
	memset(dest.sin_zero, 0, sizeof(dest.sin_zero));
	if (!HostBindIfUnbound(this, dest.sin_addr.s_addr)) {
		return -1;
	}
	const int hostFlags = convertMSGFlagsPSP2Host(flags & ~PSP_NET_INET_MSG_DONTWAIT);
	const int ret = (int)::sendto(sock, buf, len, hostFlags | MSG_NOSIGNAL, (const sockaddr *)&dest, sizeof(dest));
	if (ret >= 0) {
		dbg.sent++;
		DEBUG_LOG(Log::sceNet, "sendto::RawSocket: Address = %s, Port = %d", ip2str(dest.sin_addr).c_str(), ntohs(dest.sin_port));
	}
	return ret;
}

int RawSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	if (!HostBindIfUnbound(this, 0)) {
		return -1;
	}
	sockaddr_in sender{};
	socklen_t senderLen = sizeof(sender);
	const int hostFlags = convertMSGFlagsPSP2Host(flags & ~PSP_NET_INET_MSG_DONTWAIT);
	const int ret = (int)::recvfrom(sock, buf, len, hostFlags | MSG_NOSIGNAL, (sockaddr *)&sender, &senderLen);
	if (ret < 0) {
		return ret;
	}
	sender.sin_family = AF_INET;
	SockaddrToPsp(sender, from, fromlen);
	dbg.recv++;
	DEBUG_LOG(Log::sceNet, "recvfrom::RawSocket: Address = %s, Port = %d", ip2str(sender.sin_addr).c_str(), ntohs(sender.sin_port));
	return ret;
}

int RawSocket::bind(SceNetInetSockaddr* name, int namelen) {
	sockaddr_in local = SockaddrFromPsp(name);
	local.sin_family = AF_INET;
	memset(local.sin_zero, 0, sizeof(local.sin_zero));
	const u32 guestAddr = InetGuestBindAddress(local.sin_addr.s_addr);
	local.sin_addr.s_addr = guestAddr;
	if (guestAddr == htonl(INADDR_ANY)) {
		local.sin_addr.s_addr = InetHostBindAddress(guestAddr);
		if (local.sin_addr.s_addr == 0) {
			ERROR_LOG(Log::sceNet, "bind::RawSocket #%d: no local address to bind to, refusing to bind to every interface", g_socketManager.IndexOf(this));
			InetSetHostSocketError(INET_HOST_ERR(EADDRNOTAVAIL));
			return -1;
		}
	}
	const int ret = ::bind(sock, (const sockaddr *)&local, sizeof(local));
	if (ret < 0) {
		return ret;
	}
	bound = true;
	bindAddr = guestAddr;
	src.host = local;
	INFO_LOG(Log::sceNet, "bind::RawSocket #%d: Address = %s (host %s), Port = %d", g_socketManager.IndexOf(this), ip2str(guestAddr).c_str(), ip2str(local.sin_addr).c_str(), ntohs(local.sin_port));
	return ret;
}

// ============================================================================
// SOCK_CONN_DGRAM (type 6): conn_dgram_usrreq, pspnet_inet FUN_0001e294
// ============================================================================

// A call the firmware refuses. Each is logged, so a game that leaned on the 1.x behaviour
// shows up in a tester's log.
static int ConnDgramRefuse(const InetSocket *inetSock, const char *call, int pspErrno, const sockaddr_in *name) {
	const int id = g_socketManager.IndexOf(inetSock);
	if (name) {
		WARN_LOG(Log::sceNet, "%s::ConnDgramSocket #%d (own %d|%d): %s:%d vport %d refused as on a PSP: %s",
			call, id, ntohs(inetSock->pcb.localPort), ntohs(inetSock->pcb.ownVport),
			ip2str(name->sin_addr).c_str(), ntohs(name->sin_port), ntohs(SockaddrVport(*name)), convertInetErrno2str(pspErrno));
	} else {
		WARN_LOG(Log::sceNet, "%s::ConnDgramSocket #%d (own %d|%d) refused as on a PSP: %s",
			call, id, ntohs(inetSock->pcb.localPort), ntohs(inetSock->pcb.ownVport), convertInetErrno2str(pspErrno));
	}
	SetPspSocketError(pspErrno);
	return -1;
}

SOCKET ConnDgramSocket::OptionSocket() const {
	return INVALID_SOCKET;
}

int ConnDgramSocket::setsockopt(int level, int optname, const char* optval, socklen_t optlen) {
	// The protosw row has no ctloutput, so sosetopt (FUN_00004734) has nowhere to send any
	// level but SOL_SOCKET.
	if (level != PSP_NET_INET_SOL_SOCKET) {
		WARN_LOG(Log::sceNet, "setsockopt::ConnDgramSocket #%d: level %d option %d refused as on a PSP: ENOPROTOOPT", g_socketManager.IndexOf(this), level, optname);
		SetPspSocketError(ERROR_INET_ENOPROTOOPT);
		return -1;
	}
	const int ret = DatagramSetsockopt(level, optname, optval, optlen);
	// ip_output is given so_options & 0x30. The port's host socket has to allow a broadcast.
	if (ret == 0 && optname == PSP_NET_INET_SO_BROADCAST && hostPort != 0 && (so_options & PSP_NET_INET_SO_BROADCAST)) {
		int on = 1;
		::setsockopt(g_inetPorts.HostSocket(hostPort), SOL_SOCKET, SO_BROADCAST, (const char *)&on, sizeof(on));
	}
	return ret;
}

int ConnDgramSocket::getsockopt(int level, int optname, char* optval, socklen_t* optlen) {
	if (level != PSP_NET_INET_SOL_SOCKET) {
		WARN_LOG(Log::sceNet, "getsockopt::ConnDgramSocket #%d: level %d option %d refused as on a PSP: ENOPROTOOPT", g_socketManager.IndexOf(this), level, optname);
		SetPspSocketError(ERROR_INET_ENOPROTOOPT);
		return -1;
	}
	return DatagramGetsockopt(level, optname, optval, optlen);
}

// PRU_BIND, FUN_0001f768.
int ConnDgramSocket::bind(SceNetInetSockaddr* name, int namelen) {
	const sockaddr_in local = SockaddrFromPsp(name);
	const u32 addr = InetGuestBindAddress(local.sin_addr.s_addr);
	const InetConnDgramList list = g_socketManager.ConnDgramList();
	const int err = InetConnDgram::Bind(list, &pcb, so_options, name != nullptr, namelen, name ? name->sa_family : 0,
		addr, local.sin_port, SockaddrVport(local), InetBindAddressOk(addr), &g_socketManager.nextVport);
	if (err != 0) {
		return ConnDgramRefuse(this, "bind", err, name ? &local : nullptr);
	}

	// The UDP port is the port table's. On 3658 it is the entry signaling opened, whose real
	// port is the mapped one.
	int hostErrno = 0;
	const u16 opened = g_inetPorts.Open(ntohs(pcb.localPort), pcb.localAddr, &hostErrno);
	if (opened == 0) {
		pcb = InetConnDgramPcb();
		InetSetHostSocketError(hostErrno);
		return -1;
	}
	hostPort = opened;
	if (so_options & PSP_NET_INET_SO_BROADCAST) {
		int on = 1;
		::setsockopt(g_inetPorts.HostSocket(hostPort), SOL_SOCKET, SO_BROADCAST, (const char *)&on, sizeof(on));
	}

	// Update socket debug metadata
	src.host = local;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	src.virt.port = pcb.localPort;
	src.virt.vport = pcb.ownVport;
	bindAddr = addr;
	bound = true;
	INFO_LOG(Log::sceNet, "bind::ConnDgramSocket #%d: Address = %s, Port = %d, VPort = %d%s", g_socketManager.IndexOf(this), ip2str(addr).c_str(), ntohs(pcb.localPort), ntohs(pcb.ownVport), pcb.vportPicked ? " (picked)" : "");
	return 0;
}

// PRU_CONNECT, FUN_0001f9f8. soconnect (FUN_00005028) disconnects a connected datagram socket
// first.
int ConnDgramSocket::connect(SceNetInetSockaddr* name, int namelen) {
	if (!name) {
		return ConnDgramRefuse(this, "connect", ERROR_INET_EINVAL, nullptr);
	}
	if (pcb.state == InetConnDgram::PCB_CONNECTED) {
		InetConnDgram::Disconnect(&pcb);
		// PRU_DISCONNECT leaves INADDR_ANY; the socket goes back to the address it was bound to.
		pcb.localAddr = bindAddr;
	}
	const sockaddr_in peer = SockaddrFromPsp(name);
	const InetConnDgramList list = g_socketManager.ConnDgramList();
	const int err = InetConnDgram::Connect(list, &pcb, namelen, name->sa_family, peer.sin_addr.s_addr, peer.sin_port, SockaddrVport(peer), InetSelectSource(peer.sin_addr.s_addr));
	if (err != 0) {
		return ConnDgramRefuse(this, "connect", err, &peer);
	}
	dst.host = peer;
	INFO_LOG(Log::sceNet, "connect::ConnDgramSocket #%d: %s:%d vport %d", g_socketManager.IndexOf(this), ip2str(peer.sin_addr).c_str(), ntohs(peer.sin_port), ntohs(pcb.peerVport));
	return 0;
}

// conn_dgram_output, FUN_0001dadc: [0xFF][mode][length BE][own vport][peer vport], then the
// payload as FUN_0001ed68 leaves it (IV and MAC in front for options 0x1000 and 0x2000, keyed
// by the peer's registry entry), in one UDP datagram from the socket's port to the peer's.
int ConnDgramSocket::Output(const char* buf, int len, int flags) {
	if (len < 0) {
		len = 0;
	}
	// Signaling registers and removes peers from its own threads, through the queue.
	g_inetPeers.ApplyQueued();
	InetPeerEntry peer;
	const bool hasEntry = g_inetPeers.Lookup(pcb.peerAddr, pcb.peerPort, &peer);
	// sosend (FUN_00003420) turns the two per-send flags into the options for this send.
	u16 options = so_options;
	if (flags & PSP_NET_INET_MSG_CRYPT_TX) {
		options |= SCE_NET_INET_SO_USECRYPTO_RX;
	}
	if (flags & PSP_NET_INET_MSG_CRYPT_RX) {
		options |= SCE_NET_INET_SO_USECRYPTO_TX;
	}
	const bool crypto = (options & (SCE_NET_INET_SO_USECRYPTO_RX | SCE_NET_INET_SO_USECRYPTO_TX)) != 0;
	if (crypto && !hasEntry) {
		// Freed, and the caller is told it went. detail: the destination vport.
		InetDropLog(InetDropDir::TX, InetDropRule::SEND_CRYPTO_NO_ENTRY, pcb.peerAddr, pcb.peerPort, ntohs(pcb.peerVport), len);
		return len;
	}
	u8 iv[InetCrypto::FIELD_SIZE]{};
	if (options & SCE_NET_INET_SO_USECRYPTO_RX) {
		InetCryptoIv(iv);
	}
	std::vector<u8> packet;
	if (InetConnDgram::BuildPacket(pcb, options, hasEntry ? peer.key : nullptr, iv, (const u8 *)buf, (size_t)len, &packet) != 0) {
		SetPspSocketError(ERROR_INET_EMSGSIZE);
		return -1;
	}
	sockaddr_in to{};
	to.sin_family = AF_INET;
	to.sin_addr.s_addr = pcb.peerAddr;
	to.sin_port = pcb.peerPort;
	// Source port 3658 leaves as the peer's mapped port, or the global one.
	const int hostFlags = convertMSGFlagsPSP2Host(flags & ~PSP_NET_INET_MSG_DONTWAIT);
	const int ret = g_inetPorts.SendTo(InetSendPort(hostPort, pcb.localPort, hasEntry, peer), (const char *)packet.data(), (int)packet.size(), hostFlags, to);
	if (ret < 0) {
		return ret;
	}
	dbg.sent++;
	return len;
}

// PRU_SEND. With an address the socket is connected for the one datagram and put back.
int ConnDgramSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	dbg.send++;
	// sosend (FUN_00003420): an atomic send that cannot fit the send buffer is EMSGSIZE.
	if (len > 0 && (u32)len > sndHiwat) {
		return ConnDgramRefuse(this, "send", ERROR_INET_EMSGSIZE, nullptr);
	}
	const bool connected = pcb.state == InetConnDgram::PCB_CONNECTED;
	if (!to) {
		if (!connected) {
			return ConnDgramRefuse(this, "send", ERROR_INET_ENOTCONN, nullptr);
		}
		return Output(buf, len, flags);
	}
	const sockaddr_in peer = SockaddrFromPsp(to);
	if (connected) {
		return ConnDgramRefuse(this, "sendto", ERROR_INET_EISCONN, &peer);
	}
	const u32 savedLocalAddr = pcb.localAddr;
	const InetConnDgramList list = g_socketManager.ConnDgramList();
	const int err = InetConnDgram::Connect(list, &pcb, tolen, to->sa_family, peer.sin_addr.s_addr, peer.sin_port, SockaddrVport(peer), InetSelectSource(peer.sin_addr.s_addr));
	if (err != 0) {
		if (err == ERROR_INET_EADDRNOTAVAIL && tolen == (int)sizeof(sockaddr_in) && to->sa_family == PSP_NET_INET_AF_INET &&
			peer.sin_addr.s_addr != 0 && peer.sin_port != 0 && SockaddrVport(peer) == 0 && pcb.localPort != 0) {
			// The common case, so it is counted and not written out every time: a send to
			// vport 0, which 1.x delivered to every socket of the peer. detail: own vport.
			InetDropLog(InetDropDir::TX, InetDropRule::SEND_VPORT_0, peer.sin_addr.s_addr, peer.sin_port, ntohs(pcb.ownVport), len);
			SetPspSocketError(err);
			return -1;
		}
		return ConnDgramRefuse(this, "sendto", err, &peer);
	}
	const int ret = Output(buf, len, flags);
	InetConnDgram::Disconnect(&pcb);
	pcb.localAddr = savedLocalAddr;
	return ret;
}

int ConnDgramSocket::send(const char* buf, int len, int flags) {
	return sendto(buf, len, flags, nullptr, 0);
}

int ConnDgramSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	return DatagramRecv(buf, len, flags, from, fromlen);
}

int ConnDgramSocket::recv(char* buf, int len, int flags) {
	return DatagramRecv(buf, len, flags, nullptr, nullptr);
}

int ConnDgramSocket::shutdown(int how) {
	// PRU_SHUTDOWN is socantsendmore (FUN_00006284). There is no host socket to tell.
	INFO_LOG(Log::sceNet, "shutdown::ConnDgramSocket(how=%d)", how);
	return 0;
}

void ConnDgramSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) {
	if (readReady) {
		*readReady = *readReady || !rcv.empty();
	}
	// A datagram send never waits for buffer space.
	if (writeReady) {
		*writeReady = true;
	}
}

// ============================================================================
// SOCK_CONN_STREAM (type 10): tcp_usrreq, pspnet_inet FUN_00028358, on Core/Net/tcp
// ============================================================================
// The socket is a control block in the engine. It has no host socket: its segments leave and
// arrive through the port table entry of its UDP port, framed by InetStream.h. Every call is
// one attempt; the op scheduler does the waiting.

static bool StreamWouldBlock(int pspErrno) {
	return pspErrno == ERROR_INET_EWOULDBLOCK || pspErrno == ERROR_INET_EINPROGRESS || pspErrno == ERROR_INET_EALREADY;
}

// A call that fails as it would on a PSP. Logged unless it only means "not yet", so a game
// that leaned on the 1.x behaviour shows up in a tester's log.
static int StreamRefuse(const InetSocket *inetSock, const char *call, int pspErrno, const sockaddr_in *name) {
	if (!StreamWouldBlock(pspErrno)) {
		const int id = g_socketManager.IndexOf(inetSock);
		if (name) {
			WARN_LOG(Log::sceNet, "%s::StreamSocket2 #%d: %s:%d udp %d: %s", call, id,
				ip2str(name->sin_addr).c_str(), ntohs(name->sin_port), ntohs(SockaddrVport(*name)), convertInetErrno2str(pspErrno));
		} else {
			WARN_LOG(Log::sceNet, "%s::StreamSocket2 #%d: %s", call, id, convertInetErrno2str(pspErrno));
		}
	}
	SetPspSocketError(pspErrno);
	return -1;
}

SOCKET StreamSocket2::OptionSocket() const {
	return INVALID_SOCKET;
}

// The local address, TCP port and UDP port as the control block has them now, for the
// debugger and the log.
static void StreamNoteLocal(InetSocket *inetSock) {
	u32 addr = 0;
	u16 port = 0;
	u16 udpPort = 0;
	if (g_socketManager.Tcp().GetSockName(inetSock->tcpConn, &addr, &port, &udpPort)) {
		inetSock->src.host.sin_family = AF_INET;
		inetSock->src.virt.addr.s_addr = addr;
		inetSock->src.virt.port = htons(port);
		inetSock->src.virt.vport = htons(udpPort);
	}
}

// sosetopt (FUN_00004734) for what TCP reads from the socket, and tcp_ctloutput (FUN_000289b0).
int StreamSocket2::setsockopt(int level, int optname, const char* optval, socklen_t optlen) {
	InetTcp::Engine &tcp = g_socketManager.Tcp();
	int value = 0;
	const bool hasValue = optval && optlen >= (socklen_t)sizeof(value);
	if (hasValue) {
		memcpy(&value, optval, sizeof(value));
	}
	if (level == PSP_NET_INET_IPPROTO_TCP) {
		if (!hasValue) {
			return StreamRefuse(this, "setsockopt", ERROR_INET_EINVAL, nullptr);
		}
		const int err = tcp.SetTcpOption(tcpConn, optname, value);
		if (err != 0) {
			return StreamRefuse(this, "setsockopt", err, nullptr);
		}
		return 0;
	}
	if (level != PSP_NET_INET_SOL_SOCKET) {
		// tcp_ctloutput hands every other level to ip_ctloutput. No IP header is ours to set.
		WARN_LOG(Log::sceNet, "setsockopt::StreamSocket2 #%d: level %d option %d accepted, not applied", g_socketManager.IndexOf(this), level, optname);
		return 0;
	}
	switch (optname) {
	case PSP_NET_INET_SO_SNDBUF:
	case PSP_NET_INET_SO_RCVBUF:
	{
		// At least 4 bytes and a value of 1 or more, else EINVAL; ENOBUFS when sbreserve
		// (FUN_000056d4) refuses the size. There is no lower bound: PSP2i asks for 1 and
		// gets a one-byte buffer.
		if (!hasValue || value < 1) {
			return StreamRefuse(this, "setsockopt", ERROR_INET_EINVAL, nullptr);
		}
		const bool snd = optname == PSP_NET_INET_SO_SNDBUF;
		const int err = tcp.SetBufferSizes(tcpConn, snd ? value : 0, snd ? 0 : value);
		if (err != 0) {
			return StreamRefuse(this, "setsockopt", err, nullptr);
		}
		if (snd) {
			sndHiwat = (u32)value;
		} else {
			rcvHiwat = (u32)value;
		}
		INFO_LOG(Log::sceNet, "setsockopt::StreamSocket2 #%d: %s buffer %d bytes", g_socketManager.IndexOf(this), snd ? "send" : "receive", value);
		return 0;
	}
	case PSP_NET_INET_SO_LINGER:
	{
		// Exactly 8 bytes: the first word sets the bit, the second is the time.
		if (!optval || optlen != (socklen_t)sizeof(SceNetInetLinger)) {
			return StreamRefuse(this, "setsockopt", ERROR_INET_EINVAL, nullptr);
		}
		SceNetInetLinger linger;
		memcpy(&linger, optval, sizeof(linger));
		tcp.SetLinger(tcpConn, linger.l_onoff != 0, linger.l_linger);
		break;
	}
	default:
		break;
	}
	// The option bits, SO_NBIO and the timeouts are the socket's.
	const int ret = InetSocket::setsockopt(level, optname, optval, optlen);
	// SO_ACCEPTCONN is the engine's own, and SO_LINGER went through SetLinger.
	const u16 mirrored = (u16)~(PSP_NET_INET_SO_ACCEPTCONN | PSP_NET_INET_SO_LINGER);
	tcp.SetSockOptions(tcpConn, (u16)(so_options & mirrored), (u16)(~so_options & mirrored));
	return ret;
}

// sogetopt (FUN_00004a6c), answered from the engine's socket.
int StreamSocket2::getsockopt(int level, int optname, char* optval, socklen_t* optlen) {
	if (!optval || !optlen) {
		return -1;
	}
	InetTcp::Engine &tcp = g_socketManager.Tcp();
	u32 value = 0;
	if (level == PSP_NET_INET_IPPROTO_TCP) {
		int option = 0;
		const int err = tcp.GetTcpOption(tcpConn, optname, &option);
		if (err != 0) {
			return StreamRefuse(this, "getsockopt", err, nullptr);
		}
		value = (u32)option;
	} else if (level != PSP_NET_INET_SOL_SOCKET) {
		return InetSocket::getsockopt(level, optname, optval, optlen);
	} else {
		InetTcp::ConnInfo info;
		tcp.GetInfo(tcpConn, &info);
		switch (optname) {
		case 0x0001: case 0x0004: case 0x0008: case 0x0010: case 0x0020: case 0x0040:
		case 0x0100: case 0x0200: case 0x0400: case 0x0800: case 0x1000: case 0x2000:
			value = so_options & (u32)optname;
			break;
		case PSP_NET_INET_SO_SNDBUF:
			value = info.sndHiwat;
			break;
		case PSP_NET_INET_SO_RCVBUF:
			value = info.rcvHiwat;
			break;
		case PSP_NET_INET_SO_SNDTIMEO:
			value = sndTimeo;
			break;
		case PSP_NET_INET_SO_RCVTIMEO:
			value = rcvTimeo;
			break;
		case PSP_NET_INET_SO_ERROR:
		{
			// so_error as a PSP error code, 0 when clear, and cleared by the read.
			const int err = tcp.TakeError(tcpConn);
			value = err != 0 ? (0x80010000 | (u32)err) : 0;
			break;
		}
		case PSP_NET_INET_SO_TYPE:
			value = (u32)type;
			break;
		case PSP_NET_INET_SO_NBIO:
			value = nonblocking ? 0x80 : 0;
			break;
		default:
			// Linger and the low-water marks read back as the game last set them.
			return InetSocket::getsockopt(level, optname, optval, optlen);
		}
	}
	const socklen_t copy = std::min(*optlen, (socklen_t)sizeof(value));
	memcpy(optval, &value, copy);
	*optlen = copy;
	return 0;
}

// PRU_BIND: in_pcbbind (FUN_000142bc), then tcp_usrreq case 2 copies bytes 8-9 of the name to
// the control block's UDP port (+0xb8), 0 becoming 3658.
int StreamSocket2::bind(SceNetInetSockaddr* name, int namelen) {
	if (!name || namelen != (int)sizeof(sockaddr_in)) {
		return StreamRefuse(this, "bind", ERROR_INET_EINVAL, nullptr);
	}
	const sockaddr_in local = SockaddrFromPsp(name);
	const u16 udpPort = ntohs(SockaddrVport(local));
	const int err = g_socketManager.Tcp().Bind(tcpConn, local.sin_addr.s_addr, ntohs(local.sin_port), udpPort);
	if (err != 0) {
		return StreamRefuse(this, "bind", err, &local);
	}
	bindAddr = InetGuestBindAddress(local.sin_addr.s_addr);
	bound = true;
	StreamNoteLocal(this);
	// The firmware has nothing to open here. A host that refuses the UDP port leaves the block
	// bound and the call failed.
	if (!g_socketManager.TakeStreamPort(this, udpPort != 0 ? udpPort : SCE_SIGN_PORT)) {
		ERROR_LOG(Log::sceNet, "bind::StreamSocket2 #%d: the host refused UDP port %d", g_socketManager.IndexOf(this), udpPort != 0 ? udpPort : SCE_SIGN_PORT);
		return -1;
	}
	INFO_LOG(Log::sceNet, "bind::StreamSocket2 #%d: Address = %s, TCP port = %d, UDP port = %d", g_socketManager.IndexOf(this),
		ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));
	return 0;
}

// solisten (FUN_00004ee4) and tcp_usrreq case 3: a socket with no port takes an anonymous TCP
// port, the UDP port becomes 3658 if it is still 0, and the framed flag goes on with the
// crypto flags of the options the socket has at this moment.
int StreamSocket2::listen(int backlog) {
	InetTcp::Engine &tcp = g_socketManager.Tcp();
	if (hostPort == 0 && !g_socketManager.TakeStreamPort(this, SCE_SIGN_PORT)) {
		ERROR_LOG(Log::sceNet, "listen::StreamSocket2 #%d: the host refused UDP port %d", g_socketManager.IndexOf(this), SCE_SIGN_PORT);
		return -1;
	}
	const int err = tcp.Listen(tcpConn, backlog);
	if (err != 0) {
		return StreamRefuse(this, "listen", err, nullptr);
	}
	bound = true;
	StreamNoteLocal(this);
	INFO_LOG(Log::sceNet, "listen::StreamSocket2 #%d: TCP port %d on UDP port %d, backlog %d", g_socketManager.IndexOf(this), ntohs(src.virt.port), ntohs(src.virt.vport), backlog);
	return 0;
}

// sceNetInetConnect (FUN_000069b4), soconnect (FUN_00005028) and tcp_usrreq case 4, as one
// attempt. A non-blocking socket still connecting is EALREADY; a listening one EOPNOTSUPP; a
// connected one EISCONN; then in_pcbconnect's checks (FUN_00014510). The destination's bytes
// 8-9 are the peer's UDP port (+0xba), 0 meaning 3658. The SYN goes out and the answer is
// EINPROGRESS.
int StreamSocket2::connect(SceNetInetSockaddr* name, int namelen) {
	InetTcp::Engine &tcp = g_socketManager.Tcp();
	InetTcp::ConnInfo info;
	tcp.GetInfo(tcpConn, &info);
	if (tcp.IsConnecting(tcpConn)) {
		return StreamRefuse(this, "connect", ERROR_INET_EALREADY, nullptr);
	}
	if (info.soOptions & PSP_NET_INET_SO_ACCEPTCONN) {
		return StreamRefuse(this, "connect", ERROR_INET_EOPNOTSUPP, nullptr);
	}
	if (tcp.IsConnected(tcpConn)) {
		return StreamRefuse(this, "connect", ERROR_INET_EISCONN, nullptr);
	}
	if (!name || namelen != (int)sizeof(sockaddr_in)) {
		return StreamRefuse(this, "connect", ERROR_INET_EINVAL, nullptr);
	}
	const sockaddr_in peer = SockaddrFromPsp(name);
	if (name->sa_family != PSP_NET_INET_AF_INET) {
		return StreamRefuse(this, "connect", ERROR_INET_EAFNOSUPPORT, &peer);
	}
	// The SYN leaves inside the call, so the UDP port has to be open first.
	if (hostPort == 0 && !g_socketManager.TakeStreamPort(this, SCE_SIGN_PORT)) {
		ERROR_LOG(Log::sceNet, "connect::StreamSocket2 #%d: the host refused UDP port %d", g_socketManager.IndexOf(this), SCE_SIGN_PORT);
		return -1;
	}
	const int err = tcp.Connect(tcpConn, peer.sin_addr.s_addr, ntohs(peer.sin_port), ntohs(SockaddrVport(peer)));
	if (err != InetTcp::ERR_INPROGRESS) {
		return StreamRefuse(this, "connect", err, &peer);
	}
	bound = true;
	dst.host = peer;
	StreamNoteLocal(this);
	u32 peerAddr = 0;
	u16 peerPort = 0;
	u16 peerUdpPort = 0;
	tcp.GetPeerName(tcpConn, &peerAddr, &peerPort, &peerUdpPort);
	INFO_LOG(Log::sceNet, "connect::StreamSocket2 #%d: TCP %s:%d -> %s:%d, UDP %d -> %d", g_socketManager.IndexOf(this),
		ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ip2str(peer.sin_addr).c_str(), peerPort, ntohs(src.virt.vport), peerUdpPort);
	SetPspSocketError(ERROR_INET_EINPROGRESS);
	return -1;
}

// The sleep of a blocking connect (FUN_000069b4): it ends when SS_ISCONNECTING clears or
// so_error is set, and so_error is then the answer, and cleared.
int StreamSocket2::ConnectResult() {
	InetTcp::Engine &tcp = g_socketManager.Tcp();
	if (tcp.IsConnecting(tcpConn) && tcp.PeekError(tcpConn) == 0) {
		SetPspSocketError(ERROR_INET_EINPROGRESS);
		return -1;
	}
	const int err = tcp.TakeError(tcpConn);
	if (err != 0) {
		return StreamRefuse(this, "connect", err, nullptr);
	}
	return 0;
}

// sceNetInetAccept (FUN_000066dc) and soaccept (FUN_00004f9c), as one attempt. Not listening
// is EINVAL. A non-blocking socket with nothing queued is EWOULDBLOCK before so_error is
// looked at. The descriptor is taken before the connection leaves the queue, so EMFILE keeps
// it queued. PRU_ACCEPT writes the peer's address with its UDP port (+0xba) in bytes 8-9.
int StreamSocket2::accept(sockaddr* addr, socklen_t* addrlen) {
	InetTcp::Engine &tcp = g_socketManager.Tcp();
	InetTcp::ConnInfo info;
	tcp.GetInfo(tcpConn, &info);
	if (!(info.soOptions & PSP_NET_INET_SO_ACCEPTCONN)) {
		return StreamRefuse(this, "accept", ERROR_INET_EINVAL, nullptr);
	}
	if (info.acceptQueueLen == 0 && nonblocking) {
		return StreamRefuse(this, "accept", ERROR_INET_EWOULDBLOCK, nullptr);
	}
	if (info.acceptQueueLen != 0 && !g_socketManager.HasFreeSocket()) {
		return StreamRefuse(this, "accept", ERROR_INET_EMFILE, nullptr);
	}
	int newConn = -1;
	const int err = tcp.Accept(tcpConn, &newConn);
	if (err != 0) {
		return StreamRefuse(this, "accept", err, nullptr);
	}
	int index = -1;
	InetSocket *accepted = g_socketManager.AdoptStream(&index, newConn, this);
	if (!accepted) {
		tcp.Abort(newConn);
		return StreamRefuse(this, "accept", ERROR_INET_EMFILE, nullptr);
	}
	StreamNoteLocal(accepted);

	u32 peerAddr = 0;
	u16 peerPort = 0;
	u16 peerUdpPort = 0;
	tcp.GetPeerName(newConn, &peerAddr, &peerPort, &peerUdpPort);
	sockaddr_in peer{};
	peer.sin_family = AF_INET;
	peer.sin_addr.s_addr = peerAddr;
	peer.sin_port = htons(peerPort);
	const u16 udpPortNet = htons(peerUdpPort);
	memcpy(peer.sin_zero, &udpPortNet, sizeof(udpPortNet));
	accepted->dst.host = peer;
	if (addr && addrlen) {
		const socklen_t copy = std::min(*addrlen, (socklen_t)sizeof(peer));
		memcpy(addr, &peer, copy);
		*addrlen = copy;
	}
	INFO_LOG(Log::sceNet, "accept::StreamSocket2 #%d: #%d is TCP %s:%d from %s:%d, UDP %d from %d", g_socketManager.IndexOf(this), index,
		ip2str(accepted->src.virt.addr).c_str(), ntohs(accepted->src.virt.port), ip2str(peer.sin_addr).c_str(), peerPort, ntohs(accepted->src.virt.vport), peerUdpPort);
	return index;
}

// sosend (FUN_00003420) for a stream, as one pass: what the send buffer takes goes to
// tcp_output, and the rest is the caller's to offer again. sendit (FUN_00006ea4) calls
// EWOULDBLOCK success once some bytes have moved.
int StreamSocket2::send(const char* buf, int len, int flags) {
	dbg.send++;
	size_t sent = 0;
	const int err = g_socketManager.Tcp().Send(tcpConn, (const u8 *)buf, len > 0 ? (size_t)len : 0, flags & PSP_NET_INET_MSG_OOB, &sent);
	if (err != 0 && !(sent > 0 && err == InetTcp::ERR_WOULDBLOCK)) {
		return StreamRefuse(this, "send", err, nullptr);
	}
	dbg.sent++;
	if (sent > 0 && GenericLogEnabled(Log::sceNet, LogLevel::LINFO)) {
		const std::string msg = "send #" + std::to_string(g_socketManager.IndexOf(this)) + " " + ip2str(dst.virt.addr) + ":" + std::to_string(ntohs(dst.virt.port));
		INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, (int)sent, 386);
	}
	return (int)sent;
}

// soreceive (FUN_00003afc) for a stream: what is there, up to len. 0 is the end of the stream.
int StreamSocket2::recv(char* buf, int len, int flags) {
	size_t got = 0;
	const int engineFlags = flags & (PSP_NET_INET_MSG_OOB | PSP_NET_INET_MSG_PEEK | PSP_NET_INET_MSG_WAITALL);
	const int err = g_socketManager.Tcp().Recv(tcpConn, (u8 *)buf, len > 0 ? (size_t)len : 0, engineFlags, &got);
	if (err != 0) {
		return StreamRefuse(this, "recv", err, nullptr);
	}
	if (got > 0) {
		dbg.recv++;
		if (GenericLogEnabled(Log::sceNet, LogLevel::LINFO)) {
			const std::string msg = "recv #" + std::to_string(g_socketManager.IndexOf(this)) + " " + ip2str(dst.virt.addr) + ":" + std::to_string(ntohs(dst.virt.port));
			INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, (int)got, 386);
		}
	}
	return (int)got;
}

// tcp_usrreq PRU_SEND (case 9) does not read the address: a stream sends to its peer.
int StreamSocket2::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	return send(buf, len, flags);
}

// A stream has no address per record: soreceive hands recvit none, and the length reads 0.
int StreamSocket2::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	const int ret = recv(buf, len, flags);
	if (ret >= 0 && fromlen) {
		*fromlen = 0;
	}
	return ret;
}

// soshutdown (FUN_000050ec): how 0 or 2 flushes the receive side, 1 or 2 is PRU_SHUTDOWN, which
// sends the FIN.
int StreamSocket2::shutdown(int how) {
	const int err = g_socketManager.Tcp().Shutdown(tcpConn, how);
	if (err != 0) {
		return StreamRefuse(this, "shutdown", err, nullptr);
	}
	INFO_LOG(Log::sceNet, "shutdown::StreamSocket2 #%d (how=%d)", g_socketManager.IndexOf(this), how);
	return 0;
}

// soreadable, sowriteable, and for the exception set the out-of-band mark.
void StreamSocket2::select(bool* readReady, bool* writeReady, bool* exceptReady) {
	InetTcp::Engine &tcp = g_socketManager.Tcp();
	if (readReady) {
		*readReady = *readReady || tcp.Readable(tcpConn);
	}
	if (writeReady) {
		*writeReady = *writeReady || tcp.Writable(tcpConn);
	}
	if (exceptReady) {
		*exceptReady = *exceptReady || tcp.HasOobData(tcpConn);
	}
}
