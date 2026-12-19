#pragma once

#include <mutex>
#include <atomic>
#include <queue>
#include <map>
#include <list>
#include <condition_variable>
#include <memory>
#include <unordered_map>
#include <vector>
#include "Common/Net/SocketCompat.h"
#include "Common/Log.h"
#include "Common/Swap.h"
#include "Core/HLE/NetInetTypes.h"
#include "Core/HLE/NetInetConstants.h"
#include "Core/Util/PortManager.h"
#include "Core/HLE/proAdhoc.h"
#include "Core/HLE/NpTypes.h"
#include "Core/HLE/InetConnDgram.h"
#include "Core/Net/tcp/TcpEngine.h"
#include <thread>
#include <cstring>

// Keep track of who's using a socket.
enum class SocketState {
	Unused = 0,
	UsedNetInet,
	UsedProAdhoc,
};

const char *SocketStateToString(SocketState state);

struct SOCK_DBG {
	s64 send; // send/sendto packets
	s64 sent; // delivered packets
	s64 recv; // recv/recvfrom packets
	s64 read; // received packets
};

struct sockaddr_vin {
	uint16_t		family;
    uint16_t		port;
    in_addr 		addr;
    uint16_t		vport;        // 2 bytes (Maps to sin_zero[0] and sin_zero[1])
    uint8_t			zero[6];
};

union VirtualSockAddr {
    sockaddr_in  host;
    sockaddr_vin virt;
};

// One received datagram: a record in a datagram socket's receive buffer (so+0x44), which
// sbappendaddr (pspnet_inet FUN_00005750) stores as the sender's sockaddr followed by the data.
struct InetDatagram {
	sockaddr_in from{};
	std::vector<u8> data;
};

// What soreserve gives a UDP socket at attach (pspnet_inet 0x32204 / 0x32208).
const u32 INET_UDP_SNDBUF = 9216;
const u32 INET_UDP_RCVBUF = 41600;

// The order type-6 control blocks were attached in (the firmware's list is newest first).
u32 InetNextPcbSerial();

#pragma pack(push, 8)
// Internal socket state tracking
struct InetSocket {
	SOCKET sock;  // native socket
	SocketState state;
	// NOTE: These are the PSP types. Can be converted to the host types if needed.
	int domain;
	int protocol;
	bool nonblocking;

	// Metadata for debug use only.
	VirtualSockAddr src;
	SOCK_DBG dbg;

	int type; // The PSP socket type
	VirtualSockAddr dst;
	std::atomic<int> threadID = -1;
	std::atomic<bool> abortPending = false;

	// Option values as the game last set them, keyed by (level, name).
	std::unordered_map<uint64_t, std::vector<uint8_t>> so_storage;
	// so_options (so+2): one bit per boolean SOL_SOCKET option, the option's own number.
	u16 so_options = 0;
	// SO_SNDTIMEO / SO_RCVTIMEO as sosetopt keeps them (so+0x90 / so+0x68): 10 ms ticks, 0 for
	// no timeout.
	u32 sndTimeo = 0;
	u32 rcvTimeo = 0;

	// Types 2, 6 and 10. hostPort is the port table entry the socket sends and receives through
	// (host order, 0 while it has none), bindAddr the address the game bound it to (for types
	// 1 and 3 too, whose host socket sits on another: see InetHostBindAddress). rcv is the
	// receive buffer and rcvCc its byte count as the firmware keeps it: every record costs its
	// data plus the 16-byte sockaddr. The two limits are sb_hiwat of each direction.
	u16 hostPort = 0;
	u32 bindAddr = 0;
	bool bound = false;
	std::deque<InetDatagram> rcv;
	u32 rcvCc = 0;
	u32 sndHiwat = 0;
	u32 rcvHiwat = 0;
	// Type 6: the control block, and where it sits in the list. Type 2 keeps its connected
	// peer here (state, peerAddr, peerPort).
	InetConnDgramPcb pcb;
	u32 pcbSerial = 0;
	// Type 10: the socket's connection in the TCP engine (g_socketManager.Tcp()), -1 for none.
	int tcpConn = -1;
	// t_state (InetTcp::State). Type 10: as last logged. Type 1: what its calls imply, since the
	// host keeps the real one.
	s16 tcpState = 0;

	// Virtual destructor for proper cleanup of derived types
	virtual ~InetSocket() = default;
	void clear();
	InetSocket(int domain = 0, int protocol = 0) {
		clear();
		this->domain = domain;
		this->protocol = protocol;
	}
	// What the socket's own buffers say for select and poll. Each non-null out-param is OR'd
	// with readiness for that set. A socket with a host fd reports nothing here: the host is
	// asked.
	virtual void select(bool* readReady, bool* writeReady, bool* exceptReady);

	// Virtual methods - override in derived classes for type-specific behavior
	// Base implementations return EOPNOTSUPP for unsupported operations
	// The host socket that host-level options are applied to, or INVALID_SOCKET.
	virtual SOCKET OptionSocket() const { return sock; }
	// False for the types that live on the port table.
	bool HasHostSocket() const { return sock != INVALID_SOCKET && sock != 0; }
	virtual int setsockopt(int level, int optname, const char* optval, socklen_t optlen);
	virtual int getsockopt(int level, int optname, char* optval, socklen_t* optlen);
	// SOL_SOCKET for the types with no host socket (2 and 6): buffer sizes and the stored
	// options, as sosetopt / sogetopt keep them.
	int DatagramSetsockopt(int level, int optname, const char* optval, socklen_t optlen);
	int DatagramGetsockopt(int level, int optname, char* optval, socklen_t* optlen);
	// One record off rcv, as soreceive gives an atomic protocol's.
	int DatagramRecv(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen);
	// sbappendaddr: a record onto rcv if the buffer has room for it.
	bool DatagramAppend(const sockaddr_in &from, const u8 *data, int len);

	virtual int bind(SceNetInetSockaddr* name, int namelen);
	virtual int shutdown(int how);

	virtual int send(const char* buf, int len, int flags);
	virtual int recv(char* buf, int len, int flags);
	virtual int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen);
	virtual int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen);
	virtual int connect(SceNetInetSockaddr* name, int namelen);
	// The outcome of a connect that answered "in progress", for a parked blocking connect:
	// still going (a would-block error), failed, or 0.
	virtual int ConnectResult();
	virtual int listen(int backlog);
	// The new socket's slot number, with the peer's address written to addr.
	virtual int accept(sockaddr* addr, socklen_t* addrlen);
};
#pragma pack(pop)

// Derived socket type implementations - each supports only the operations for its type
// NOTE: These classes must NOT add member variables to maintain placement new compatibility

#pragma pack(push, 8)
/* TCP over IP (protosw row 3: tcp_usrreq, pspnet_inet 0x28358), on a host TCP socket.
 */
class StreamSocket : public InetSocket {
public:
	StreamSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_STREAM;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);
		if (this->sock == INVALID_SOCKET) {
			return;
		}
		// The op scheduler does the waiting.
		changeBlockingMode((int)this->sock, 1);

		int send_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_SNDBUF, (const char*)&send_buf, sizeof(send_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set StreamSocket SendBuf");
		}
		int recv_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&recv_buf, sizeof(recv_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set StreamSocket RecvBuf");
		}
	}
	int send(const char* buf, int len, int flags) override;
	int recv(char* buf, int len, int flags) override;
	int connect(SceNetInetSockaddr* name, int namelen) override;
	int ConnectResult() override;
	int listen(int backlog) override;
	int accept(sockaddr* addr, socklen_t* addrlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	int shutdown(int how) override;
};
#pragma pack(pop)
static_assert(sizeof(StreamSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)
/* Plain UDP (protosw row 2: udp_usrreq, pspnet_inet 0x1cd68)
 */
class DgramSocket : public InetSocket {
public:
	DgramSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_DGRAM;
		this->src.virt.vport = 0;
		this->domain = domain;
		this->protocol = protocol;
		this->sndHiwat = INET_UDP_SNDBUF;
		this->rcvHiwat = INET_UDP_RCVBUF;
		// No host socket: it binds, sends and receives through the port table (InetPort.h).
	}
	SOCKET OptionSocket() const override;
	bool TakePort(u16 port, u32 addr);
	int setsockopt(int level, int optname, const char* optval, socklen_t optlen) override;
	int getsockopt(int level, int optname, char* optval, socklen_t* optlen) override;
	int send(const char* buf, int len, int flags) override;
	int recv(char* buf, int len, int flags) override;
	int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) override;
	int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	int connect(SceNetInetSockaddr* name, int namelen) override;
	int shutdown(int how) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
};
#pragma pack(pop)
static_assert(sizeof(DgramSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)
/* Raw IP (protosw rows 1, 4, 5 and 8), on a host raw socket.
 */
class RawSocket : public InetSocket {
public:
	RawSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_RAW;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);
		if (this->sock == INVALID_SOCKET) {
			return;
		}
		// The op scheduler does the waiting.
		changeBlockingMode((int)this->sock, 1);

		int send_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_SNDBUF, (const char*)&send_buf, sizeof(send_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set RawSocket SendBuf");
		}
		int recv_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&recv_buf, sizeof(recv_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set RawSocket RecvBuf");
		}
	}
	int send(const char* buf, int len, int flags) override;
	int recv(char* buf, int len, int flags) override;
	int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) override;
	int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
};
#pragma pack(pop)
static_assert(sizeof(RawSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)
/* SOCK_CONN_DGRAM (protosw row 6: conn_dgram_usrreq, pspnet_inet 0x1e294): datagrams between
 * vports, framed inside UDP. The rules are in InetConnDgram.h.
 */
class ConnDgramSocket : public InetSocket {
public:
	ConnDgramSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_CONN_DGRAM;
		this->domain = domain;
		this->protocol = protocol;
		this->sndHiwat = InetConnDgram::SNDBUF;
		this->rcvHiwat = InetConnDgram::RCVBUF;
		this->pcbSerial = InetNextPcbSerial();
		// No host socket: it sends and receives through the port table (InetPort.h).
	}
	SOCKET OptionSocket() const override;
	int setsockopt(int level, int optname, const char* optval, socklen_t optlen) override;
	int getsockopt(int level, int optname, char* optval, socklen_t* optlen) override;
	int send(const char* buf, int len, int flags) override;
	int recv(char* buf, int len, int flags) override;
	int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) override;
	int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	int connect(SceNetInetSockaddr* name, int namelen) override;
	int shutdown(int how) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
	// conn_dgram_output (FUN_0001dadc) for the connected block.
	int Output(const char* buf, int len, int flags);
};
#pragma pack(pop)
static_assert(sizeof(ConnDgramSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)

// What soreserve gives a TCP socket at attach (pspnet_inet 0x32214 / 0x32218).
const u32 INET_TCP_SNDBUF = 16384;
const u32 INET_TCP_RCVBUF = 16384;

/* SOCK_CONN_STREAM (protosw row 7: tcp_usrreq, pspnet_inet 0x28358): the firmware's TCP with each
 * segment framed inside UDP. The control block is in the engine (Core/Net/tcp), the framing
 * rules in InetStream.h. PSP2i's log calls it a stream socket.
 */
class StreamSocket2 : public InetSocket {
public:
	StreamSocket2(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_STREAM2;
		this->domain = domain;
		this->protocol = protocol;
		this->sndHiwat = INET_TCP_SNDBUF;
		this->rcvHiwat = INET_TCP_RCVBUF;
		// No host socket, and the control block is SocketManager's to attach: a new one for
		// socket(), the one the engine made for accept().
	}
	SOCKET OptionSocket() const override;
	int setsockopt(int level, int optname, const char* optval, socklen_t optlen) override;
	int getsockopt(int level, int optname, char* optval, socklen_t* optlen) override;
	int send(const char* buf, int len, int flags) override;
	int recv(char* buf, int len, int flags) override;
	int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) override;
	int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) override;
	int connect(SceNetInetSockaddr* name, int namelen) override;
	int ConnectResult() override;
	int listen(int backlog) override;
	int accept(sockaddr* addr, socklen_t* addrlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	int shutdown(int how) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
};
#pragma pack(pop)
static_assert(sizeof(StreamSocket2) == sizeof(InetSocket), "Socket size mismatch!");

#pragma push_macro("new")
#undef new

#if PPSSPP_PLATFORM(WINDOWS)
#include <new>
#endif
using SocketFactoryFn = InetSocket* (*)(void*, int, int);
// Indexed by PSP socket type. The types with no row in the firmware's protosw table (0, 4, 5, 7,
// 8, 9) have no factory: SocketManager::CreateSocket fails them with EPROTONOSUPPORT.
const SocketFactoryFn InetSocketFactory[] = {
	nullptr,																											// 0
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) StreamSocket(domain, protocol); },			// 1:  PSP_NET_INET_SOCK_STREAM
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) DgramSocket(domain, protocol); },			// 2:  PSP_NET_INET_SOCK_DGRAM
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) RawSocket(domain, protocol); },				// 3:  PSP_NET_INET_SOCK_RAW
	nullptr,																											// 4:  PSP_NET_INET_SOCK_RDM
	nullptr,																											// 5:  PSP_NET_INET_SOCK_SEQPACKET
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) ConnDgramSocket(domain, protocol); },		// 6:  PSP_NET_INET_SOCK_CONN_DGRAM
	nullptr,																											// 7:  PSP_NET_INET_SOCK_DCCP
	nullptr,																											// 8
	nullptr,																											// 9
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) StreamSocket2(domain, protocol); }			// 10: PSP_NET_INET_SOCK_STREAM2
};
#pragma pop_macro("new")

// Only use this for sockets whose ID are exposed to the game.
// Don't really need to bother with the others, as the game doesn't know about them.
class SocketManager {
public:
	enum {
		VALID_INET_SOCKET_COUNT = 256,	// Maximum networking sockets
		MIN_VALID_INET_SOCKET = 3,		// Reserved system sockets
	};

	InetSocket *CreateSocket(int *index, int *pspErrno, SocketState state, int domain, int type, int protocol, bool systemSlot = false);
	// for accept()
	InetSocket *AdoptSocket(int *index, SOCKET hostSocket, const InetSocket *derive);
	InetSocket *AdoptStream(int *index, int conn, const InetSocket *listener);
	bool HasFreeSocket();
	// The slot number of a socket in the table.
	int IndexOf(const InetSocket *inetSocket) const;
	// Every type-6 control block, newest first.
	InetConnDgramList ConnDgramList();
	// DAT_000324b4: the vport the last type-6 bind with vport 0 was given, host order.
	u16 nextVport = 0;

	bool GetInetSocket(int sock, InetSocket **inetSocket);
	SOCKET GetHostSocketFromInetSocket(int sock);
	bool Close(InetSocket *inetSocket, bool abort = false);
	void CloseAll();

	// The TCP engine behind the type-10 sockets, with the console's address as it is now.
	InetTcp::Engine &Tcp();
	// Gives a type-10 socket the port table entry of its UDP port (host order).
	bool TakeStreamPort(InetSocket *inetSock, u16 port);
	// SceNetCallout's TCP timers. Returns the microseconds until the next one is due.
	u32 StreamTimers();
	// Applies the stream resets of removed registry entries, and logs state changes.
	void StreamService();
	// Whether the engine woke a sleeper since the last call.
	bool TakeStreamWake();

	// Opens the host side of the signaling port (3658) and holds it until CloseAll.
	bool OpenSignalingPort();
	// Drains the port table into the sockets. Returns the number of datagrams.
	int PumpPorts();
	// One datagram from a port, in udp_input's place.
	void InetInput(u16 port, const u8 *data, int len, const sockaddr_in &from);

	// For debugger
	const InetSocket *Sockets() {
		return inetSockets_;
	}
private:
	int NextUnusedSystemSocket();
	int NextUnusedSocket();
	// The three stages a datagram is offered to. True when the stage took it.
	bool ConnDgramInput(u16 port, const u8 *data, int len, const sockaddr_in &from, InetDropRule *rule);
	bool StreamInput(u16 port, const u8 *data, int len, const sockaddr_in &from, InetDropRule *rule);
	bool UdpInput(u16 port, const u8 *data, int len, const sockaddr_in &from);
	
	// We use this array from MIN_VALID_INET_SOCKET and forward. It's probably not a good idea to return 0 as a socket.
	InetSocket inetSockets_[VALID_INET_SOCKET_COUNT];
	bool signalingPortHeld_ = false;
};

extern SocketManager g_socketManager;

// The PSP errno of a socket call that has just returned -1: what the firmware's rule gave it,
// or the host's error converted.
int InetSocketErrorPSP();
