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
#include <thread>
#include <cstring>

// These should be safe between Windows and Linux?
#ifndef SOCK_DCCP
#define SOCK_DCCP 18
#endif
#ifndef SOCK_CONN_DGRAM
#define SOCK_CONN_DGRAM 19
#endif

// Keep track of who's using a socket.
enum class SocketState {
	Unused = 0,
	UsedNetInet,
	UsedProAdhoc,
};

enum class TCPState {
	Closed 		= 0,  // Disconnected socket
	Listening 	= 1,  // listen() called, waiting for incoming SYN
	SynSent 	= 2,  // connect() called, SYN sent, waiting for SYN-ACK
	SynReceived = 3,  // received SYN, queued as pending connection
	Established = 4,  // connection established (handshake complete)
	CloseWait 	= 5,  // connected socket sent FIN
	FinWait 	= 6,  // shutdown() called, FIN sent
	Closing		= 7,
	LastAck		= 8,
	FinWait2	= 9,
	TimeWait	= 10,
};
const char *SocketStateToString(SocketState state);

// RPCS3 implemented RDP stack for TCP flags
enum p2ps_tcp_flags : u8
{
	FIN = (1 << 0),
	SYN = (1 << 1),
	RST = (1 << 2),
	PSH = (1 << 3),
	ACK = (1 << 4),
	UNUSED1 = (1 << 5),
	UNUSED2 = (1 << 6),
	TCP = (1 << 7), // Is using TCP protocols
};

inline std::string FlagsToStr(u8 f) {
    std::string s;
    if (f & p2ps_tcp_flags::SYN) s += "SYN|";
    if (f & p2ps_tcp_flags::ACK) s += "ACK|";
    if (f & p2ps_tcp_flags::PSH) s += "PSH|";
    if (f & p2ps_tcp_flags::FIN) s += "FIN|";
    if (f & p2ps_tcp_flags::RST) s += "RST|";
    if (f & p2ps_tcp_flags::TCP) s += "TCP|";
    if (!s.empty()) s.pop_back();
    return s.empty() ? "0" : s;
}

enum p2p_type : u8
{
	DISABLED = 0xFF,
	RELIABLE = 0x00,
	UNRELIABLE = 0x01
};

struct VPORT_HEADER {
	u16 dest;
	// UDP uses SUBSET, TCP uses FLAGS
	u8 flags;
};
const int VPORT_HEADER_SIZE = 3;

// Wildcard vport for UNRELIABLE game traffic whose sender supplied no dest vport
// (games that address peers by the real IP:port from signaling). The receiver
// delivers to every game socket (vport != 0) of that peer. 0 stays reserved for
// RPCN/signaling. Byte-order invariant by construction.
const u16 VPORT_ANY = 0xFFFF;

// Must be exactly 3 bytes: (u8 flags) + (u16 data_len in network order)
// struct DGRAM_HEADER {
// 	u8 flags;
// 	u16 data_len;
// };
// const int DGRAM_HEADER_SIZE = 3;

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

// Extended on-wire header for ALL p2p game packets (RELIABLE and UNRELIABLE),
// following the 3-byte VPORT_HEADER: [src_port u16][src_vport u16][dst_vport u16][sockType u8],
// maintaining network order, then the u32 seq_id.
// PORT for TCP packets and the dest VPORT for UDP packets (where the ext
// dst_vport duplicates it, keeping the parse uniform). The src vport lets the
// receiver hand the game a reply-able source address in recvfrom.
// RPCN/signaling packets (header.dest == 0) MUST stay exactly
// [VPORT_HEADER][payload] - the receiver matches vport 0 on the 3-byte header
// alone before ever looking for this extension.
const int VPKT_HEADER_SIZE = 11;
// The most one P2P datagram may be on the wire, headers included, and so the most a receiver
// has to have room for. A longer stream send goes out as several packets; a longer datagram
// send is refused, since a datagram can't arrive in pieces.
const int P2P_MAX_DATAGRAM = 0x3000;
const int P2P_MAX_PAYLOAD = P2P_MAX_DATAGRAM - VPORT_HEADER_SIZE - VPKT_HEADER_SIZE;

// Packet structure for virtual socket queuing
struct VirtualPacket {
	// Every field is default-initialized: a default-constructed VirtualPacket (`VirtualPacket p;`)
	// otherwise leaves the src/dst unions and the scalars as indeterminate garbage. That bit UDP
	// receive - P2PRecv never sets dst.virt.port for UDP (it addresses by vport), so an uninit
	// dst.virt.port (seen as 0xCCCC=52428) made Process_Unreliable's port check reject the packet.
	std::unique_ptr<char[]> data;  // Payload (heap allocated)
	size_t len = 0;                 // Payload length
	VirtualSockAddr src{};          // Source address (for recvfrom)
	VirtualSockAddr dst{};          // Destination address (for distribution)
	u8 header_flags = 0;            // TCP flags from DGRAM_HEADER for control packets
	u8 sockType = 0;                // raw PSP socket type (the sender's InetSocket::type); the
	                                // demux matches it so a DGRAM side-channel and a CONN_DGRAM
	                                // game socket never cross-deliver
	uint32_t seq_id = 0;			// key for packet order
	bool seq_ack = false;			// key for packet order
	u16 physPort = 0;				// The peer's real UDP port, network order: where a received packet
									// came from, or where a sent one goes
	u64 enqueue_time_us = 0;		// Microseconds since received (for TTL checking)
	u64 last_sent_us = 0;			// Microseconds since re-sent
	int sent_count = 0;				// Number of attempts to re-send

    VirtualPacket clone() const {
        VirtualPacket new_pkt;
        new_pkt.len = len;
        new_pkt.src = src;
        new_pkt.dst = dst;
        new_pkt.header_flags = header_flags;
		new_pkt.sockType = sockType;
		new_pkt.seq_id = seq_id;
		new_pkt.physPort = physPort;
        new_pkt.enqueue_time_us = enqueue_time_us;
		new_pkt.last_sent_us = last_sent_us;
		new_pkt.sent_count = sent_count;

        if (len > 0 && data) {
            new_pkt.data = std::make_unique<char[]>(len);
            std::memcpy(new_pkt.data.get(), data.get(), len);
        }

        return new_pkt;
    }
	VPORT_HEADER GetHeader(u16 dest) {
		// Pack DGRAM_HEADER (3 bytes): [flags][data_len]
		VPORT_HEADER header;
		header.flags = header_flags;
		header.dest = dest;
		return header;
	}
	std::tuple<int, std::unique_ptr<char[]>> Pack(VirtualSockAddr dest) {
		memcpy(&dst.virt, &dest.virt, sizeof(sockaddr_vin));
		// Wire formats (selected by the receiver in the same order):
		//   key == 0 (RPCN/signaling):  [VPORT_HEADER][payload] - 3-byte header ONLY.
		//   p2p (TCP and UDP):          [VPORT_HEADER][VPKT ext header][seq_id][payload]
		// The single u16 header key differs by transport: TCP routes on the dest
		// GAME PORT; UDP routes on the dest VPORT (0 = signaling - dst.virt.port
		// holds the sockaddr's real sin_port there and must NOT be used as key).
		bool include_vpkt = dst.virt.port != 0; // RPCN socket or no
		int packet_size = VPORT_HEADER_SIZE + (include_vpkt ? VPKT_HEADER_SIZE : 0) + (int)len;
		std::unique_ptr<char[]> packet = std::make_unique<char[]>(packet_size);

		// Pack DGRAM_HEADER (3 bytes): [flags][data_len]
		VPORT_HEADER header = GetHeader(dst.virt.port);
		memcpy(packet.get(), &header, VPORT_HEADER_SIZE);
		int off = VPORT_HEADER_SIZE;
		if (include_vpkt) {
			memcpy(packet.get() + off, &dst.virt.vport, 2); off += 2;
			memcpy(packet.get() + off, &src.virt.port, 2); off += 2;
			memcpy(packet.get() + off, &src.virt.vport, 2); off += 2;
			memcpy(packet.get() + off, &sockType, 1); off += 1;  // raw type, single byte
			auto net_seq_id = htonl(seq_id);
			memcpy(packet.get() + off, &net_seq_id, sizeof(net_seq_id));
			off += sizeof(net_seq_id);
		}

		// Pack the message body
		if (len > 0) {
			memcpy(packet.get() + off, data.get(), len);
		}
		return {packet_size, std::move(packet)};
	}
};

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

	// Virtual Socket fields
	TCPState tcp_state; // Used by SOCK_PACKET
	int type; // WARNING: vsocks rely on this, will break if changed
	VirtualSockAddr dst;
	std::atomic<int> threadID = -1;
	std::thread thread;
	std::atomic<bool> abortPending = false;

	// Async-op completion handoff. Worker threads (the bridge that provides REAL
	// host blocking/non-blocking semantics, unlike adhoc's simulated blocking)
	// must NEVER touch kernel state - scheduler mutation from a foreign thread
	// corrupts the ready queue (GetFast asserts, then faults). The worker stores
	// its outcome here and the emu thread's poll event (__NetInetResume) applies
	// errno + resumes the waiting PSP thread.
	std::atomic<bool> opDone = false;
	std::atomic<int> pendingResult = 0;
	std::atomic<int> pendingErrno = 0;   // PSP errno (already converted), 0 = none

	// Subscription and Broadcasting flags
	std::unordered_map<uint64_t, std::vector<uint8_t>> so_storage;
	u32 broadcast_mask = 0;              // Bitfield tracking which "rooms/sessions" this socket participates in

	// SO_USECRYPTO_RX|TX (0x1000/0x2000) bits, set via setsockopt. A socket with
	// these is a permanent P2P socket (CONN_DGRAM). See IsP2P().
	u16 soCrypto = 0;
	// The real UDP port of the peer a reliable P2P socket is connected to, network order: the
	// vport slot of the connect address, or where an accepted connection's SYN came from. With
	// dst's address it names the peer in the session table.
	u16 peerPort = 0;
	s64 readReadySinceUs = -1;

	// Packet queue for virtual sockets (SOCK_PACKET and SOCK_CONN_DGRAM)
	uint32_t rx_seq;		// Next sequential packet
	uint32_t tx_seq;		// Next sequential packet
	mutable std::mutex queue_lock;
	std::deque<VirtualPacket> rx_queue; 		// for received packets
	mutable std::mutex buffer_lock;
	std::map<uint32_t, VirtualPacket> rx_buffer; // for sent packets
	std::map<uint32_t, VirtualPacket> tx_buffer; // for sent packets

	mutable std::mutex conn_lock;
	std::list<InetSocket*> pending_connections; // Pending connection for SOCK_PACKET
	int backlog; // limit to buffered pending connections

	// Virtual destructor for proper cleanup of derived types
	virtual ~InetSocket() = default;
	void clear();
	InetSocket(int domain, int protocol) {
		// Basic types
		sock = INVALID_SOCKET;
		state = SocketState::Unused;
		this->domain = domain;
		this->protocol = protocol;
		nonblocking = false;

		src.host = sockaddr_in{};
		memset(&dbg, 0, sizeof(dbg));

		// Virtual fields
		tcp_state = TCPState::Closed;
		type = 0;
		dst.host = sockaddr_in{};
		threadID = -1;
		abortPending = false;

		so_storage.clear();
		broadcast_mask = 0;
		soCrypto = 0;

		// Clear the queue safely
		{
			std::lock_guard<std::mutex> queues(queue_lock);
			std::deque<VirtualPacket> empty;
			std::swap(rx_queue, empty);
		}
		{
			std::lock_guard<std::mutex> buffers(buffer_lock);
			std::map<u32, VirtualPacket> _empty;
			std::swap(rx_buffer, _empty);
			std::swap(tx_buffer, _empty);
			rx_seq = 0;
			tx_seq = 0;
		}
		{
			std::lock_guard<std::mutex> connections(conn_lock);
			pending_connections.clear();
		}
	}
	InetSocket() {
		// Basic types
		sock = INVALID_SOCKET;
		state = SocketState::Unused;
		domain = 0;
		protocol = 0;
		nonblocking = false;

		src.host = sockaddr_in{};
		memset(&dbg, 0, sizeof(dbg));

		// Virtual fields
		tcp_state = TCPState::Closed;
		type = 0;
		dst.host = sockaddr_in{};
		threadID = -1;
		abortPending = false;
		
		so_storage.clear();
		broadcast_mask = 0;
		soCrypto = 0;

		// Clear the queue safely
		{
			std::lock_guard<std::mutex> queues(queue_lock);
			std::deque<VirtualPacket> empty;
			std::swap(rx_queue, empty);
		}
		{
			std::lock_guard<std::mutex> buffers(buffer_lock);
			std::map<u32, VirtualPacket> _empty;
			std::swap(rx_buffer, _empty);
			std::swap(tx_buffer, _empty);
			rx_seq = 0;
			tx_seq = 0;
		}
		{
			std::lock_guard<std::mutex> connections(conn_lock);
			pending_connections.clear();
		}
	};
	// --- P2P routing (firmware-faithful: traffic-driven, not socket-flag-driven) ---
	// A send/sendto is P2P when its DESTINATION is a known peer, or the call
	// carries the per-packet crypto flags, or the socket is a permanent crypto
	// (CONN_DGRAM) socket. Evaluated per-operation by the type's own send path;
	// consults the sceNetInet session registry (IsSessionPeer) - never the NP layer.
	bool IsP2P(int flags, u32 destAddr) const;

	// Reports this socket's VIRTUAL (relay-queue) readiness for select/poll. Each
	// non-null out-param is OR'd with readiness for that op. Host-socket readiness
	// is still tested separately via FD_ISSET. Base reports nothing; a type that
	// participates in the relay (e.g. StreamSocket2) overrides to report its own.
	virtual void select(bool* readReady, bool* writeReady, bool* exceptReady);
	// Distributes an inbound relay packet to this socket per its transport;
	// base does nothing (error/unused), P2P types override. Replaces processP2P.
	virtual bool ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest);
	// Shared readiness bodies the per-type select() overrides delegate to, so the
	// TCP/UDP logic lives in one place instead of being copied per socket class.
	void selectReliable(bool* readReady, bool* writeReady, bool* exceptReady);    // TCP-compliant
	void selectUnreliable(bool* readReady, bool* writeReady, bool* exceptReady);  // UDP-compliant

	// Virtual methods - override in derived classes for type-specific behavior
	// Base implementations return EOPNOTSUPP for unsupported operations
	virtual int setsockopt(int level, int optname, int optval, socklen_t optlen);
	virtual int setsockopt(int level, int optname, const char* optval, socklen_t optlen);
	virtual int getsockopt(int level, int optname, char* optval, socklen_t* optlen);
	virtual bool is_broadcast_enabled() const;

	virtual int bind(SceNetInetSockaddr* name, int namelen);
	virtual int shutdown(int how);

	virtual int send(const char* buf, int len, int flags);
	virtual int recv(char* buf, int len, int flags);
	virtual int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen);
	virtual int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen);
	virtual int connect(SceNetInetSockaddr* name, int namelen);
	virtual int listen(int backlog);
	virtual int accept(sockaddr* addr, socklen_t* addrlen);

	virtual int Send_Reliable(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen);
	virtual int Recv_Reliable(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen);
	virtual int Connect_Reliable(SceNetInetSockaddr* name, int namelen);
	virtual int Accept_Reliable(sockaddr* addr, socklen_t* addrlen);
	virtual int Shutdown_Reliable(int how);
	virtual bool Process_Reliable(VirtualPacket&& vpkt, VirtualSockAddr dest);
	// Process P2P as UDP
	virtual int Send_Unreliable(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen);
	virtual int Recv_Unrealiable(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen);
	virtual bool Process_Unreliable(VirtualPacket&& vpkt, VirtualSockAddr dest);

	// Helper methods for virtual socket packet handling
	virtual void enqueue_packet(VirtualPacket packet);
	virtual int dequeue_packet(char* buf, int len, sockaddr_in* out_addr, bool seq = false);
	virtual int dequeue_stream(char* buf, int len, sockaddr_in* out_addr, bool seq = false);
	virtual bool has_pending_data(bool seq = false) const;
	virtual bool set_pending_connection(InetSocket* conn);
	virtual bool update_pending_connection(const VirtualSockAddr& peer_addr);
	virtual InetSocket* get_pending_connection();
	virtual void remove_pending_connection(InetSocket* conn);
	virtual bool has_pending_connection() const;
	virtual void mark_ack(InetSocket* inetSock, int seq_id);
};
#pragma pack(pop)

// Derived socket type implementations - each supports only the operations for its type
// NOTE: These classes must NOT add member variables to maintain placement new compatibility

#pragma pack(push, 8)
/* Unknown
 * @note Not much is known about this socket type's use
 * @note May be mis-labeled from StreamSocket2
 */
class StreamSocket : public InetSocket {
public:
	StreamSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_STREAM;
		this->nonblocking = false;
		this->tcp_state = TCPState::Closed;
		this->src.virt.vport = 0;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);
		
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
	int listen(int backlog) override;
	int accept(sockaddr* addr, socklen_t* addrlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	int shutdown(int how) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
	bool ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest) override;
};
#pragma pack(pop)
static_assert(sizeof(StreamSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)
/* Unknown
 * @note Not much is known about this socket type's use
 */
class DgramSocket : public InetSocket {
public:
	DgramSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_DGRAM;
		this->src.virt.vport = 0;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);

		// Real hardware has no actual P2P socket: enabling signaling just redirects all
		// port-3658 traffic through a kernel-level hijack, so any number of vports can
		// share the port. Here that means multiple real sockets (one per vport, plus the
		// signaling PING/PONG listener) all need to bind the same real port, which requires
		// SO_REUSEADDR set before bind() ever happens.
		int reuse = 1;
#if defined(SO_REUSEPORT)
		::setsockopt(this->sock, SOL_SOCKET, SO_REUSEPORT, (const char*)&reuse, sizeof(reuse));
#endif
		::setsockopt(this->sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));
		
		int send_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_SNDBUF, (const char*)&send_buf, sizeof(send_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set DgramSocket SendBuf");
		}
		int recv_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&recv_buf, sizeof(recv_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set DgramSocket RecvBuf");
		}
	}
	int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) override;
	int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	int shutdown(int how) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
	bool ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest) override;
};
#pragma pack(pop)
static_assert(sizeof(DgramSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)
/* Unknown
 * @note Not much is known about this socket type's use
 */
class RawSocket : public InetSocket {
public:
	RawSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_RAW;
		this->nonblocking = false;
		this->tcp_state = TCPState::Closed;
		this->src.virt.vport = 0;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);
		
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
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
	bool ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest) override;
};
#pragma pack(pop)
static_assert(sizeof(RawSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)
/* Unknown
 * @note Not much is known about this socket type's use
 */
class RdmSocket : public InetSocket {
public:
	RdmSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_RDM;
		this->nonblocking = false;
		this->tcp_state = TCPState::Closed;
		this->src.virt.vport = 0;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);

		int send_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_SNDBUF, (const char*)&send_buf, sizeof(send_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set RdmSocket SendBuf");
		}
		int recv_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&recv_buf, sizeof(recv_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set RdmSocket RecvBuf");
		}
	}
	int send(const char* buf, int len, int flags) override;
	int recv(char* buf, int len, int flags) override;
	int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) override;
	int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
	bool ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest) override;
};
#pragma pack(pop)
static_assert(sizeof(RdmSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)
/* Depicted as a standard TCP Socket
 */
class SeqpacketSocket : public InetSocket {
public:
	SeqpacketSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_SEQPACKET;
		this->nonblocking = false;
		this->tcp_state = TCPState::Closed;
		this->src.virt.vport = 0;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);

		int send_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_SNDBUF, (const char*)&send_buf, sizeof(send_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set SeqpacketSocket SendBuf");
		}
		int recv_buf = 8192; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&recv_buf, sizeof(recv_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set SeqpacketSocket RecvBuf");
		}
	}
	int send(const char* buf, int len, int flags) override;
	int recv(char* buf, int len, int flags) override;
	int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) override;
	int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) override;
	int connect(SceNetInetSockaddr* name, int namelen) override;
	int listen(int backlog) override;
	int accept(sockaddr* addr, socklen_t* addrlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	int shutdown(int how) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
	bool ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest) override;
};
#pragma pack(pop)
static_assert(sizeof(SeqpacketSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)
/* Standard UDP socket type commonly. Sometimes used for P2P communications.
 * @note Ace Combat uses this to test peer latency with a blocking socket
 * @note May require reliable, as Ace Combat sends, and awaits a response
 */
class DccpSocket : public InetSocket {
public:
	DccpSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_DCCP;
		this->src.virt.vport = 0;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);

		// Real hardware has no actual P2P socket: enabling signaling just redirects all
		// port-3658 traffic through a kernel-level hijack, so any number of vports can
		// share the port. Here that means multiple real sockets (one per vport, plus the
		// signaling PING/PONG listener) all need to bind the same real port, which requires
		// SO_REUSEADDR set before bind() ever happens.
		int reuse = 1;
#if defined(SO_REUSEPORT)
		::setsockopt(this->sock, SOL_SOCKET, SO_REUSEPORT, (const char*)&reuse, sizeof(reuse));
#endif
		::setsockopt(this->sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));

		int send_buf = 41600; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_SNDBUF, (const char*)&send_buf, sizeof(send_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set DccpSocket SendBuf");
		}
		int recv_buf = 9216; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&recv_buf, sizeof(recv_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set DccpSocket RecvBuf");
		}
	}
	int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) override;
	int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	int shutdown(int how) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
	bool ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest) override;
};
#pragma pack(pop)
static_assert(sizeof(DccpSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)
/* UDP socket type commonly used for P2P encyrpted traffic.
 * @note Uses SO_CRYPTO options for TX / RX encryption
 */
class ConnDgramSocket : public InetSocket {
public:
	ConnDgramSocket(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_CONN_DGRAM;
		this->src.virt.vport = 0;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);

		// Real hardware has no actual P2P socket: enabling signaling just redirects all
		// port-3658 traffic through a kernel-level hijack, so any number of vports can
		// share the port. Here that means multiple real sockets (one per vport, plus the
		// signaling PING/PONG listener) all need to bind the same real port, which requires
		// SO_REUSEADDR set before bind() ever happens.
		int reuse = 1;
#if defined(SO_REUSEPORT)
		::setsockopt(this->sock, SOL_SOCKET, SO_REUSEPORT, (const char*)&reuse, sizeof(reuse));
#endif
		::setsockopt(this->sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));

		int send_buf = 124800; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_SNDBUF, (const char*)&send_buf, sizeof(send_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set ConnDgramSocket SendBuf");
		}
		int recv_buf = 9216; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&recv_buf, sizeof(recv_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set ConnDgramSocket RecvBuf");
		}
	}
	int sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) override;
	int recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
	bool ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest) override;
};
#pragma pack(pop)
static_assert(sizeof(ConnDgramSocket) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pack(push, 8)

/* TCP socket type commonly used for P2P streams.
 * @note Likely named StreamSocket based on PSP2i debug logs
 */
class StreamSocket2 : public InetSocket {
public:
	StreamSocket2(int domain, int protocol) : InetSocket() {
		this->clear();  // Reset to default.
		this->type = PSP_NET_INET_SOCK_STREAM2;
		this->nonblocking = false;
		this->tcp_state = TCPState::Closed;
		this->src.virt.vport = 0;
		this->domain = domain;
		this->protocol = protocol;

		int hostDomain = convertSocketDomainPSP2Host(domain);
		int hostType = convertSocketTypePSP2Host(type);
		int hostProtocol = convertSocketProtoPSP2Host(protocol);

		this->sock = ::socket(hostDomain, hostType, hostProtocol);

		int send_buf = 16384; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_SNDBUF, (const char*)&send_buf, sizeof(send_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set StreamSocket2 SendBuf");
		}
		int recv_buf = 16384; 
		if (::setsockopt(this->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&recv_buf, sizeof(recv_buf)) < 0) {
			ERROR_LOG(Log::sceNet, "Unable to set StreamSocket2 RecvBuf");
		}
	}
	int send(const char* buf, int len, int flags) override;
	int recv(char* buf, int len, int flags) override;
	int connect(SceNetInetSockaddr* name, int namelen) override;
	int listen(int backlog) override;
	int accept(sockaddr* addr, socklen_t* addrlen) override;
	int bind(SceNetInetSockaddr* name, int namelen) override;
	int shutdown(int how) override;
	void select(bool* readReady, bool* writeReady, bool* exceptReady) override;
	bool ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest) override;
};
#pragma pack(pop)
static_assert(sizeof(StreamSocket2) == sizeof(InetSocket), "Socket size mismatch!");

#pragma push_macro("new")
#undef new

#if PPSSPP_PLATFORM(WINDOWS)
#include <new>
#endif
using SocketFactoryFn = InetSocket* (*)(void*, int, int);
const SocketFactoryFn InetSocketFactory[] = {
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) InetSocket(domain, protocol); },			// 0:  Default
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) StreamSocket(domain, protocol); },			// 1:  PSP_NET_INET_SOCK_STREAM
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) DgramSocket(domain, protocol); },			// 2:  PSP_NET_INET_SOCK_DGRAM
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) RawSocket(domain, protocol); },				// 3:  PSP_NET_INET_SOCK_RAW
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) InetSocket(domain, protocol); },			// 4:  PSP_NET_INET_SOCK_RDM
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) SeqpacketSocket(domain, protocol); },		// 5:  PSP_NET_INET_SOCK_SEQPACKET
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) ConnDgramSocket(domain, protocol); },		// 6:  PSP_NET_INET_SOCK_CONN_DGRAM
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) DccpSocket(domain, protocol); },			// 7:  PSP_NET_INET_SOCK_DCCP
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) InetSocket(domain, protocol); },			// 8:  UNDOCUMENTED
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) InetSocket(domain, protocol); },			// 9:  UNDOCUMENTED
	[](void* p, int domain, int protocol) -> InetSocket* { return ::new (p) StreamSocket2(domain, protocol); }			// 10: PSP_NET_INET_SOCK_STREAM2
};
#pragma pop_macro("new")

// VPort Bus subscription entry (replaced SwitchEntry)
struct VPortSubscriber {
	InetSocket* socket;
	std::string subscriber_id;  // For debugging: helps identify which game/module subscribes
	u8 vport_subset = 0xFF;     // For VPort 0: subset filter (0=RPCN, 1=Signaling, 0xFF=all). Ignored for other VPorts.
};

// Only use this for sockets whose ID are exposed to the game.
// Don't really need to bother with the others, as the game doesn't know about them.
class SocketManager {
public:
	enum {
		VALID_INET_SOCKET_COUNT = 256,	// Maximum networking sockets
		MIN_VALID_INET_SOCKET = 3,		// Reserved system sockets
	};

	InetSocket *CreateSystemSocket(int *index, int *returned_errno, SocketState state, int domain, int type, int protocol);
	InetSocket *CreateSocket(int *index, int *returned_errno, SocketState state, int domain, int type, int protocol);
	// for accept()
	InetSocket *AdoptSocket(int *index, SOCKET hostSocket, const InetSocket *derive);
	int vBroadcast(VirtualPacket&& vpkt, VirtualSockAddr dest);

	bool GetInetSocket(int sock, InetSocket **inetSocket);
	void exhaustEphemeralPort(u16 port);
	u16 generateEphemeralPort();
	u16 generateVPort();
	SOCKET GetHostSocketFromInetSocket(int sock);
	bool Close(InetSocket *inetSocket);
	void CloseAll();
	void RetransmitSweep();
	bool P2PRecv();

	// For debugger
	const InetSocket *Sockets() {
		return inetSockets_;
	}
	SOCKET GetP2PSocket() { return p2p_sock; }
	SOCKET CreateP2PSocket() {
		// This is a master socket only available when signaling is set up.
		// There is no reason any system should call this twice legitimately.
		_dbg_assert_msg_(p2p_sock == INVALID_SOCKET, "Illegal attempt to recreate the p2p socket.");
		p2p_sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
		if (p2p_sock == INVALID_SOCKET) {
			ERROR_LOG(Log::Signaling, "Unable to create p2p socket");
			return INVALID_SOCKET;
		}

		// Bind socket for listening
		sockaddr_in src{};
		getLocalIp(&src);
		src.sin_family = AF_INET;
		src.sin_port = htons(SCE_SIGN_PORT);

		int ret = ::bind(p2p_sock, (sockaddr*)&src, sizeof(sockaddr_in));
		if (ret < 0) {
			// EADDRINUSE here usually means another PPSSPP instance owns 3658.
			ERROR_LOG(Log::Signaling, "Unable to bind p2p socket for listening (port %d taken?)", SCE_SIGN_PORT);
			closesocket(p2p_sock);
			p2p_sock = INVALID_SOCKET;
			return INVALID_SOCKET;
		}

		// Ignore SIGPIPE when supported (ie. BSD/MacOS)
		// setSockNoSIGPIPE(inetSocket->sock, 1);
		// TODO: We should always use non-blocking mode and simulate blocking mode
		changeBlockingMode(p2p_sock, 1);
		// This is a master socket. All p2p traffic MUST arrive here.
		// setSockReuseAddrPort(p2p_sock);
		// Disable Connection Reset error on UDP to avoid strange behavior
		setUDPConnReset(p2p_sock, false);

		if (g_Config.bEnableUPnP)
			bool ok = g_PortManager.Add("UDP", SCE_SIGN_PORT, SCE_SIGN_PORT, "P2P Infra Socket"); // host order - src.sin_port is htons'd
		return p2p_sock;
	}
private:
	int NextUnusedSystemSocket();
	int NextUnusedSocket();
	
	// We use this array from MIN_VALID_INET_SOCKET and forward. It's probably not a good idea to return 0 as a socket.
	InetSocket inetSockets_[VALID_INET_SOCKET_COUNT];
	std::unordered_map<u16, u64> exhausted_ports;
	// SOCK_DCCP should only have 1 instance, ever. Each CONN_DGRAM should point to this for it's sock
	SOCKET p2p_sock = INVALID_SOCKET;
};

extern SocketManager g_socketManager;
