#include "Common/Net/SocketCompat.h"
#include "Core/HLE/NetInetConstants.h"
#include "Core/HLE/SocketManager.h"
#include "Core/HLE/sceNetInet.h"
#include <cstring> // Required by linux
#include <mutex>
#include "sceKernelThread.h"
#include "proAdhoc.h"
#include "Core/Net/NPAgent.h"
#include "Core/HLE/sceNpSignaling.h"
#include "Common/TimeUtil.h"
#include "sceNp.h"

#define TIME_WAIT_US 60000000; // TCP waits 60 seconds
#define BASE_RTO_US 500000.0 // Wait 500ms before first retry
#define MAX_RETRIES 5
// Data is retried for longer than a handshake, each wait twice the last up to MAX_RTO_US:
// 0.5, 1, 2, 4, then 8 seconds, about 40 seconds in all. A link that drops for a few
// seconds must not cost the connection: the game's own timeout decides when a peer is gone.
#define MAX_RTO_US 8000000.0
#define MAX_DATA_RETRIES 7
SocketManager g_socketManager;
static std::mutex g_socketMutex;  // TODO: Remove once the adhoc thread is gone
// Unique Signature for Tagged Packets
static constexpr u32 TAG_SIGNATURE = (static_cast<u32>('P') << 24 | static_cast<u32>('S') << 16 | static_cast<u32>('P') << 8 | static_cast<u32>('T'));
std::condition_variable trigger;

/* DOCUMENTATION:

 - PSP_NET_INET_SOCK_DCCP is being used as the "MASTER" P2P socket for all inbound and outbound traffic
 - PSP_NET_INET_SOCK_CONN_DGRAM is a virtual UDP port for various P2P channels
 - PSP_NET_INET_SOCK_STREAM2 is a TCP port for local, or virtual P2P traffic
*/
int SocketManager::NextUnusedSystemSocket() {
	for (int i = 0; i < MIN_VALID_INET_SOCKET; i++) {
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
void SocketManager::exhaustEphemeralPort(u16 port) {
	u64 release_time = (u64)(time_now_d() * 1000000.0) + TIME_WAIT_US;
	exhausted_ports[port] = release_time;
}
// TODO: With the creation of PSN services available for newly developed PSP games,
//   this ratchet-based vport assignment could become problematic if abused.
//   It would be wiser to adhere to a POSIX "first available" vport instead.
u16 SocketManager::generateEphemeralPort() {
    std::lock_guard<std::mutex> guard(g_socketMutex);
	// Start port at 49152, and be 1 higher than all other existing vports
	u64 current_time_us = (u64)(time_now_d() * 1000000.0);
	
    for (auto it = exhausted_ports.begin(); it != exhausted_ports.end(); ) {
        if (current_time_us >= it->second) {
            it = exhausted_ports.erase(it); // Port is clean and ready for reuse
        } else {
            ++it;
        }
    }
	u16 _vport = 49152;
	auto sockets = g_socketManager.Sockets();
	for (int i = SocketManager::MIN_VALID_INET_SOCKET; i < SocketManager::VALID_INET_SOCKET_COUNT; i++) {
		if (sockets[i].state != SocketState::Unused && ntohs(sockets[i].src.virt.vport) >= _vport)
			_vport = ntohs(sockets[i].src.virt.vport) + 1;
		while (exhausted_ports.find(_vport) != exhausted_ports.end())
			_vport++;
		if (_vport > 65535) {
#if PPSSPP_PLATFORM(WINDOWS)
			SetLastError(EADDRINUSE);
#else
			socket_errno = EADDRINUSE;
#endif
			ERROR_LOG(Log::sceNet, "Unable to allocate PORT, no free ports");
			return 0;
		}
	}
	return _vport;
}

u16 SocketManager::generateVPort() {
	// Start vport at 30000, and be 1 higher than all other existing vports
	u16 _vport = 30000;
	auto sockets = g_socketManager.Sockets();
	for (int i = SocketManager::MIN_VALID_INET_SOCKET; i < SocketManager::VALID_INET_SOCKET_COUNT; i++) {
		if (sockets[i].state != SocketState::Unused && ntohs(sockets[i].src.virt.vport) >= _vport)
			_vport = ntohs(sockets[i].src.virt.vport) + 1;
		if (_vport > 65535) {
#if PPSSPP_PLATFORM(WINDOWS)
			SetLastError(EADDRINUSE);
#else
			socket_errno = EADDRINUSE;
#endif
			ERROR_LOG(Log::sceNet, "Unable to bind VPORT, no free ports");
			return 0;
		}
	}
	return _vport;
}

bool InetSocket::is_broadcast_enabled() const {
    // 1. Reconstruct the unique key for the Broadcast option
    uint64_t optkey = ((uint64_t)PSP_NET_INET_SOL_SOCKET << 32) | (uint32_t)PSP_NET_INET_SO_DCCP_BROADCAST;

    // 2. Look up the key in our Shadow Registry
    auto it = so_storage.find(optkey);
    if (it != so_storage.end()) {
        const std::vector<uint8_t>& data = it->second;

        // 3. Ensure we actually have data to read
        if (data.size() >= sizeof(int)) {
            // Interpret the first 4 bytes as an integer
            int val = *reinterpret_cast<const int*>(data.data());
            return val != 0;
        }
    }

    // Default to false if the option was never set or is malformed
    return false;
}

bool isLocalTarget(const u32 addr) {
	return (addr == htonl(INADDR_LOOPBACK) || 
				addr == htonl(INADDR_ANY) ||
				(addr == netInfo.localAddr.load()));
}

// InetSocket now has mutex and condition variable, it can't be reset by {}
void InetSocket::clear() {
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
	abortPending.exchange(false);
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
    
    // Reset pointers
    pending_connections.clear();

    // Reset receive arrival-delay timer
    readReadySinceUs = -1;
}

InetSocket* SocketManager::CreateSystemSocket(int* index, int* returned_errno, SocketState state, int domain, int type, int protocol) {
	_dbg_assert_(state != SocketState::Unused);

	int hostDomain = convertSocketDomainPSP2Host(domain);
	int hostType = convertSocketTypePSP2Host(type);
	int hostProtocol = convertSocketProtoPSP2Host(protocol);

	std::lock_guard<std::mutex> guard(g_socketMutex);
	InetSocket* inetSock = nullptr;
	{
		int i = NextUnusedSystemSocket();
		if (i < 0 || i > MIN_VALID_INET_SOCKET) {
			*returned_errno = ENOMEM; // or something..
			return nullptr;
		}

		*index = i;
		inetSock = inetSockets_ + i;

		// Destroy the old object and construct the appropriate derived type using placement new
		inetSock->~InetSocket();

#pragma push_macro("new")
#undef new
		inetSock = InetSocketFactory[type](inetSock, domain, protocol);
		_dbg_assert_msg_(sizeof(*inetSock) == sizeof(InetSocket), "Socket size mismatch!");
#pragma pop_macro("new")
	}

	// Most Wanted creates a socket 2,3,1 for ICMP (Internet Control Message Protocol)
	// but SOCK_RAW may require elevated permissions
	if (inetSock->sock <= 0)
	{
		ERROR_LOG(Log::sceNet, "Ran out of socket handles! This is BAD.");
		_dbg_assert_(false);
		::closesocket(inetSock->sock);
		*index = 0;
		*returned_errno = ENOMEM; // or something..
		return nullptr;
	}
	inetSock->state = state;
	return inetSock;
}

InetSocket *SocketManager::CreateSocket(int *index, int *returned_errno, SocketState state, int domain, int type, int protocol) {
	_dbg_assert_(state != SocketState::Unused);

	int hostDomain = convertSocketDomainPSP2Host(domain);
	int hostType = convertSocketTypePSP2Host(type);
	int hostProtocol = convertSocketProtoPSP2Host(protocol);

	std::lock_guard<std::mutex> guard(g_socketMutex);
	InetSocket* inetSock = nullptr;
	{
		int i = NextUnusedSocket();
		if (i < 0 || i > VALID_INET_SOCKET_COUNT) {
			*returned_errno = ENOMEM; // or something..
			return nullptr;
		}

		*index = i;
		inetSock = inetSockets_ + i;

		// Clean up threads
		if (inetSock->thread.joinable())
			inetSock->thread.join();
		// Destroy the old object and construct the appropriate derived type using placement new
		inetSock->~InetSocket();
		
#pragma push_macro("new")
#undef new
		inetSock = InetSocketFactory[type](inetSock, domain, protocol);
#pragma pop_macro("new")
	}

	// Most Wanted creates a socket 2,3,1 for ICMP (Internet Control Message Protocol)
	// but SOCK_RAW may require elevated permissions
	if (inetSock->sock < 0) {
		ERROR_LOG(Log::sceNet, "Ran out of socket handles! This is BAD.");
		_dbg_assert_(false);
		closesocket(inetSock->sock);
		*index = 0;
		*returned_errno = ENOMEM; // or something..
		return nullptr;
	}
	inetSock->state = state;
	return inetSock;
}

InetSocket *SocketManager::AdoptSocket(int *index, SOCKET hostSocket, const InetSocket *derive) {
	std::lock_guard<std::mutex> guard(g_socketMutex);

	for (int i = MIN_VALID_INET_SOCKET; i < ARRAY_SIZE(inetSockets_); i++) {
		if (inetSockets_[i].state == SocketState::Unused) {
			*index = i;

			InetSocket *inetSock = inetSockets_ + i;
			
			// Clean up threads
			if (inetSock->thread.joinable())
				inetSock->thread.join();
			// Determine the type from derive and reconstruct with the correct derived class
			// This ensures the vtable matches the socket type
			inetSock->~InetSocket();
#pragma push_macro("new")
#undef new
		inetSock = InetSocketFactory[derive->type](inetSock, derive->domain, derive->protocol);
#pragma pop_macro("new")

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

// Retransmit any un-acked reliable packets. 
void SocketManager::RetransmitSweep() {
	// Every buffered VirtualPacket carries its own src and dst (Send_Reliable / Shutdown_Reliable stamp pkt.dst),
	// so delivery reads the packet, not the owning socket - which also lets a connectionless-reliable socket
	// fan out to different peers per send. Local traffic no longer rides virtual sockets, so there is no loopback
	// re-injection here; everything goes straight to the peer's real UDP endpoint (the game vport).
	auto retransmit_buffer = [](InetSocket* owner) -> bool {
		auto p2p_sock = g_socketManager.GetP2PSocket();
		if (p2p_sock == INVALID_SOCKET)
			return false;
		// Only the control packet matching the current handshake stage is retransmitted; a
		// data (PSH) socket sits in Established/CloseWait, where expected_flag stays 0 (any).
		uint8_t expected_flag = 0;
		switch (owner->tcp_state) {
			case TCPState::SynSent:			expected_flag = (p2ps_tcp_flags::SYN | p2ps_tcp_flags::TCP); break;
			case TCPState::SynReceived:		expected_flag = (p2ps_tcp_flags::SYN | p2ps_tcp_flags::ACK | p2ps_tcp_flags::TCP); break;
			case TCPState::Closed:	expected_flag = (p2ps_tcp_flags::FIN | p2ps_tcp_flags::TCP); break;
			default: break; // Established/Closed/etc. don't need control retransmit
		}

		std::lock_guard<std::mutex> buffer(owner->buffer_lock);
		for (auto& [seq, pkt] : owner->tx_buffer) {
			if (pkt.seq_ack)											// already acknowledged
				continue;
			if (expected_flag != 0 && pkt.header_flags != expected_flag)// wrong stage
				continue;
			if (pkt.sent_count > (expected_flag != 0 ? MAX_RETRIES : MAX_DATA_RETRIES)) {	// given up
				if (expected_flag != 0) // Control flag
					return true;
				continue;
			}
			u64 now_us = (u64)(time_now_d() * 1000000);
			double rto_us = BASE_RTO_US;
			if (expected_flag == 0) {
				for (int i = 0; i < pkt.sent_count && rto_us < MAX_RTO_US; i++)
					rto_us *= 2.0;
				rto_us = std::min(rto_us, MAX_RTO_US);
			}
			if (now_us - pkt.last_sent_us < rto_us)						// too soon
				continue;

			auto vpkt = pkt.clone();
			std::string flags;
			if (vpkt.header_flags & p2ps_tcp_flags::SYN) flags += "SYN|";
			if (vpkt.header_flags & p2ps_tcp_flags::PSH) flags += "PSH|";
			if (vpkt.header_flags & p2ps_tcp_flags::ACK) flags += "ACK|";
			if (vpkt.header_flags & p2ps_tcp_flags::FIN) flags += "FIN|";
			if (vpkt.header_flags & p2ps_tcp_flags::RST) flags += "RST|";
			if (vpkt.header_flags & p2ps_tcp_flags::TCP) flags += "TCP|";
			if (!flags.empty()) flags.pop_back(); // strip trailing '|'

			WARN_LOG(Log::sceNet, "NetworkDemultiplexer: Re-Sending %s from %s:%u|%u to %s:%u|%u",
				flags.c_str(), ip2str(vpkt.src.virt.addr).c_str(), ntohs(vpkt.src.virt.port), ntohs(vpkt.src.virt.vport),
				ip2str(vpkt.dst.virt.addr).c_str(), ntohs(vpkt.dst.virt.port), ntohs(vpkt.dst.virt.vport));

			const u16 physPort = ResolveSessionPeerPort(vpkt.dst.host.sin_addr.s_addr, vpkt.physPort);
			if (physPort == 0) {
				WARN_LOG(Log::sceNet, "NetworkDemultiplexer: Peer %s Not Found, Nowhere to send", ip2str(vpkt.dst.host.sin_addr).c_str());
				pkt.last_sent_us = now_us;
				pkt.sent_count++;
				return false;
			}

			auto [_len, _data] = vpkt.Pack(vpkt.dst);
			// Physical delivery goes to the peer's real UDP endpoint (the game vport).
			sockaddr_in phys = vpkt.dst.host;
			phys.sin_port = physPort;
			int ret = ::sendto(p2p_sock, _data.get(), _len, 0, (struct sockaddr*)&phys, sizeof(sockaddr_in));
			if (ret < 0)
				ERROR_LOG(Log::sceNet, "NetworkDemultiplexer: retransmit sendto failed");
			else
				pkt.last_sent_us = now_us;
			pkt.sent_count++;
		}
		return false;
	};

	// Reliable sockets (the function pointer, not the type, marks them) drive retransmission for
	// their own tx_buffer plus every pending (half-open) connection they are still handshaking.
	for (int i = MIN_VALID_INET_SOCKET; i < VALID_INET_SOCKET_COUNT; i++) {
		InetSocket* s = &inetSockets_[i];
		// Only reliable (TCP-family) sockets carry a tx_buffer to retransmit.
		if (s->state == SocketState::Unused)
			continue;
		switch (s->type) {
		case PSP_NET_INET_SOCK_STREAM: case PSP_NET_INET_SOCK_RAW: case PSP_NET_INET_SOCK_RDM:
		case PSP_NET_INET_SOCK_SEQPACKET: case PSP_NET_INET_SOCK_STREAM2: break;
		default: continue;  // unreliable: nothing to retransmit
		}
		retransmit_buffer(s);
		std::lock_guard<std::mutex> connections(s->conn_lock);
		for (auto it = s->pending_connections.begin(); it != s->pending_connections.end(); ) {
			if (retransmit_buffer(*it)) {
				INFO_LOG(Log::sceNet, "Reaping abandoned pending connection from %s:%u",
					ip2str((*it)->dst.virt.addr.s_addr).c_str(), ntohs((*it)->dst.virt.port));
				delete *it;                            // pending conns are bare `new InetSocket()`
				it = s->pending_connections.erase(it); // std::list: erase-while-iterating is safe
			} else {
				++it;
			}
    	}
	}
}

bool SocketManager::P2PRecv() {
	// Clear the error
#if PPSSPP_PLATFORM(WINDOWS)
	SetLastError(0);
#else
	socket_errno = 0;
#endif

	char data[P2P_MAX_DATAGRAM]; // Supplied by many psp buffers
	sockaddr_in _from{};
	socklen_t _fromlen = sizeof(_from);
	int ret = ::recvfrom(p2p_sock, data, sizeof(data), 0 | MSG_NOSIGNAL, reinterpret_cast<sockaddr*>(&_from), &_fromlen);
	if (ret <= 0) {
		// This is normal if no packet is available (non-blocking mode)
		return false;
	}
	
	// Extract VPORT_HEADER (first 3 bytes: vport + flags)
	if (ret < VPORT_HEADER_SIZE) {
		ERROR_LOG(Log::sceNet, "P2PRecv: Packet too small (%d bytes) from %s:%u, ignoring", 
			ret, ip2str(_from.sin_addr).c_str(), ntohs(_from.sin_port));
		return false; // Packet too small, ignore
	}

	VPORT_HEADER header;
	memcpy(&header, data, VPORT_HEADER_SIZE);
	
	int i = VPORT_HEADER_SIZE;
	// Generate the transmission vpacket
	VirtualPacket vpkt;
	vpkt.seq_id = 0;
	vpkt.src.host = _from;
	vpkt.src.host.sin_family = AF_INET;
	// The ext header's game port takes sin_port's place below. This keeps the real one.
	vpkt.physPort = _from.sin_port;
	vpkt.header_flags = header.flags;
	vpkt.dst.virt.addr.s_addr = netInfo.localAddr.load();
	vpkt.dst.virt.port = header.dest;
	// Fix for RPCN related packets
	if (header.dest == 0)
		vpkt.sockType = PSP_NET_INET_SOCK_CONN_DGRAM;
	// vport 0 (RPCN/signaling) is matched on the 3-byte header ALONE - no extended
	// header, no seq_id. All p2p game packets (dest != 0) carry the ext header.
	bool has_vpkt = false;
	if (header.dest != 0 && ret - i >= VPKT_HEADER_SIZE) {
		u16 wire_src_port = 0;
		memcpy(&vpkt.dst.virt.vport, data + i, 2); i += 2;
		memcpy(&vpkt.src.virt.port, data + i, 2); i += 2;
		memcpy(&vpkt.src.virt.vport, data + i, 2); i += 2;
		memcpy(&vpkt.sockType, data + i, 1); i += 1;  // raw type, single byte
		uint32_t net_seq_id = 0;
		memcpy(&net_seq_id, data + i, sizeof(net_seq_id));
		vpkt.seq_id = ntohl(net_seq_id);
		i += sizeof(net_seq_id);
		has_vpkt = true;
	}

	vpkt.len = ret - i;
	if (vpkt.len > 0) {
		vpkt.data = std::make_unique<char[]>(vpkt.len);
		memcpy(vpkt.data.get(), data+i, vpkt.len);
	}
	// Add timestamp for TTL tracking
	vpkt.enqueue_time_us = (u64)(time_now_d() * 1000000.0);

	// Log incoming packet details (convert vport from network to host byte order for
	// display). For TCP packets show the sender's GAME endpoint from the ext header;
	// the real sockaddr's sin_zero always displays as vport 0.
	INFO_LOG(Log::sceNet, "P2PRecv: Received %d bytes from %s:%u|%u -> %u|%u (flags=0x%s, sockType=%d)",
		ret, ip2str(vpkt.src.virt.addr).c_str(), ntohs(vpkt.src.virt.port), ntohs(vpkt.src.virt.vport), ntohs(vpkt.dst.virt.port), ntohs(vpkt.dst.virt.vport), FlagsToStr(vpkt.header_flags).c_str(), vpkt.sockType);

	VirtualSockAddr dest{};
	dest.host.sin_addr.s_addr = netInfo.localAddr.load();
	if (has_vpkt) {
		// Flip back to game-space: the datagram physically arrived on our real UDP
		// port (3658), but it's addressed to the game endpoint in the ext header.
		dest.virt.port = vpkt.dst.virt.port;
		dest.virt.vport = vpkt.dst.virt.vport;
	} else {
		dest.virt.port = header.dest;
		dest.virt.vport = ntohs(header.flags);
	}
	g_socketManager.vBroadcast(std::move(vpkt), dest);

	return true;
}

bool SocketManager::Close(InetSocket *inetSocket) {
	_dbg_assert_(inetSocket->state != SocketState::Unused);

	int ret = closesocket(inetSocket->sock);
	if (ret != 0) {
		ERROR_LOG(Log::sceNet, "closesocket(%d) failed", inetSocket->sock);
		return false;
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
		if (sock.state != SocketState::Unused) {
			if (sock.thread.joinable())
        		sock.thread.join();
			closesocket(sock.sock);
		}
		sock.state = SocketState::Unused;
		sock.sock = 0;
	}
	// The p2p master must go too, or the next game boot trips the recreate
	// assert and inherits a socket bound under the previous session.
	if (p2p_sock != INVALID_SOCKET) {
		::shutdown(p2p_sock, SHUT_RDWR);
		closesocket(p2p_sock);
		p2p_sock = INVALID_SOCKET;
	}
}

int SocketManager::vBroadcast(VirtualPacket&& vpkt, VirtualSockAddr dest) {
    int delivered_count = 0;

	// Every p2p-capable socket decides for itself whether the packet is addressed to it and,
	// if so, clones/enqueues/processes it (processP2P -> ProcessP2P_Reliable/Unreliable). This
	// replaces the inline reliable/unreliable matching and the p2p_mode gate entirely.
	for (int i = 0; i < SocketManager::VALID_INET_SOCKET_COUNT; i++) {
		InetSocket* target_sock = &inetSockets_[i];
		if (!target_sock || target_sock->state == SocketState::Unused)
			continue;

		// Each socket delivers per its own transport (virtual ProcessP2P); base
		// InetSocket (error/unused) returns false and simply doesn't accept.
		int got = target_sock->ProcessP2P(vpkt.clone(), dest);
		delivered_count += got;
		// A vport-0 ("system") packet carries no ext header, so vpkt.sockType is not real sender
		// info - print "n/a" rather than a number that looks like a specific (and possibly wrong)
		// socket type.
		if (got) {
			INFO_LOG(Log::sceNet, "vBroadcast: %s:%u|%u %s sock #%d %s:%u|%u (type=%d)",
				ip2str(dest.virt.addr).c_str(), ntohs(dest.virt.port), ntohs(dest.virt.vport),
				got ? "DELIVERED to" : "REJECTED by",
				i, ip2str(target_sock->src.virt.addr).c_str(), ntohs(target_sock->src.virt.port), ntohs(target_sock->src.virt.vport), target_sock->type);
		} else {
			DEBUG_LOG(Log::sceNet, "vBroadcast: %s:%u|%u %s sock #%d %s:%u|%u (type=%d)",
				ip2str(dest.virt.addr).c_str(), ntohs(dest.virt.port), ntohs(dest.virt.vport),
				got ? "DELIVERED to" : "REJECTED by",
				i, ip2str(target_sock->src.virt.addr).c_str(), ntohs(target_sock->src.virt.port), ntohs(target_sock->src.virt.vport), target_sock->type);
		}
	}

	if (delivered_count == 0) {
		ERROR_LOG(Log::sceNet, "vBroadcast: NO socket accepted %s:%u|%u (flags=0x%s, sockType=%d)",
			ip2str(dest.virt.addr).c_str(), ntohs(dest.virt.port), ntohs(dest.virt.vport), FlagsToStr(vpkt.header_flags).c_str(), vpkt.sockType);
	}

	return delivered_count;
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
// P2P routing / dispatch (replaces the sendP2P/recvP2P/processP2P pointers)
// ============================================================================

// The game addresses a peer by its public UDP port (SCE_SIGN_PORT, or whatever a NAT remapped
// it to). That port is only the physical destination; the peer itself is bound to
// SCE_SIGN_PORT, so that is the vport the wire header must carry. Network order.
static u16 WireVport(u32 peerAddr, u16 vport) {
	if (IsSessionPeerEndpoint(peerAddr, vport))
		return htons(SCE_SIGN_PORT);
	return vport;
}

bool InetSocket::IsP2P(int flags, u32 destAddr) const {
	// Traffic-driven: the destination is a known peer (session registry), OR the
	// call carries a per-packet crypto flag, OR the socket is a permanent crypto
	// (CONN_DGRAM) socket. Never consults the NP/signaling layer.
	return IsSessionPeer(destAddr)
		|| (flags & (PSP_NET_INET_MSG_CRYPT_TX | PSP_NET_INET_MSG_CRYPT_RX)) != 0
		|| (soCrypto & (SCE_NET_INET_SO_USECRYPTO_RX | SCE_NET_INET_SO_USECRYPTO_TX)) != 0;
}

// ============================================================================
// Base Socket Class
// Default fallback functions for things not yet implemented by other sockets
// ============================================================================
bool InetSocket::ProcessP2P(VirtualPacket&& vpkt, VirtualSockAddr dest)      { (void)vpkt; (void)dest; return false; }
int InetSocket::send(const char* buf, int len, int flags) { errno = EOPNOTSUPP; return -1; }
int InetSocket::recv(char* buf, int len, int flags) { errno = EOPNOTSUPP; return -1; }
int InetSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) { errno = EOPNOTSUPP; return -1; }
int InetSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) { errno = EOPNOTSUPP; return -1; }

int InetSocket::setsockopt(int level, int optname, int optval, socklen_t optlen) {
	const char* host_level_srt = inetSockoptLevel2str(level).c_str();
	const std::string host_optname_str = inetSockoptName2str(optname, level);

	// save the flag for lookup
	uint64_t optkey = ((uint64_t)level << 32) | (uint32_t)optname;
	auto& so_flags = so_storage[optkey];
	const uint8_t* optval_ptr = reinterpret_cast<const uint8_t*>(&optval);
	so_flags.assign(optval_ptr, 
                 optval_ptr + optlen);

	// Handle PSP-specific socket options
	if (level == PSP_NET_INET_SOL_SOCKET) {
		switch (optname) {
		case PSP_NET_INET_SO_NBIO:// TODO: Ignoring SO_NBIO/SO_NONBLOCK flag if we always use non-bloking mode (ie. simulated blocking mode)
			{
				nonblocking = optval == 1;
				// return hleLogWarning(Log::sceNet, 0, "%s emulated", host_optname_str.c_str());

				// WARN_LOG(Log::sceNet, "%s emulated", host_optname_str.c_str());
				changeBlockingMode(sock, nonblocking);
			}
			WARN_LOG(Log::sceNet, "%s emulated", host_optname_str.c_str());
			return 0;
			// break;
		case 0x1022:// TODO: Ignoring SO_NOSIGPIPE flag to prevent crashing PPSSPP (not sure if PSP has NOSIGPIPE or not tho, defined as 0x1022 on Darwin)
			WARN_LOG(Log::sceNet, "%s not supported, ignoring", host_optname_str.c_str());
			return 0;
		case SCE_NET_INET_SO_USECRYPTO_RX:
		case SCE_NET_INET_SO_USECRYPTO_TX:
			// The crypto payload transform is unimplemented, but the bit is the
			// firmware's permanent-P2P marker (see IsP2P) - record it so a
			// CONN_DGRAM socket routes P2P even before its peer is registered.
			if (optval) soCrypto |= (u16)optname; else soCrypto &= ~(u16)optname;
			WARN_LOG(Log::sceNet, "%s recorded as permanent p2p marker", host_optname_str.c_str());
			return 0;
		case PSP_NET_INET_SO_RCVTIMEO:
		case PSP_NET_INET_SO_SNDTIMEO:
		{
			timeval tval{};
			socklen_t tvlen = sizeof(tval);

			int retval = getsockopt(convertSockoptLevelPSP2Host(level), convertSockoptNamePSP2Host(optname, level), (char*)&tval, &tvlen);
			//retval = getsockopt(inetSock->sock, convertSockoptLevelPSP2Host(level), convertSockoptNamePSP2Host(optname, level), (char*)&tval, &tvlen);
			if (retval != SOCKET_ERROR) {
				u64_le val = (tval.tv_sec * 1000000LL) + tval.tv_usec;
				memcpy(&optval, &val, std::min(static_cast<socklen_t>(sizeof(val)), std::min(static_cast<socklen_t>(sizeof(optval)), optlen)));
			}
			WARN_LOG(Log::sceNet, "%s emulated", host_optname_str.c_str());
			return 0;
		}
		default:
			break;  // Fall through to host socket options
		}
	}
	int host_level = convertSockoptLevelPSP2Host(level);
	int host_optname = convertSockoptNamePSP2Host(optname, level);

	int ret = ::setsockopt(sock, host_level, host_optname, reinterpret_cast<char*>(&optval), optlen);
	if (ret < 0) {
		WARN_LOG(Log::sceNet, "InetSocket::setsockopt: failed for level=%d optname=%d, accepting gracefully", level, optname);
		return 0;
	}
	return ret;
}
int InetSocket::setsockopt(int level, int optname, const char* optval, socklen_t optlen) {
	const char* host_level_srt = inetSockoptLevel2str(level).c_str();
	const std::string host_optname_str = inetSockoptName2str(optname, level);

	// save the flag for lookup
	uint64_t optkey = ((uint64_t)level << 32) | (uint32_t)optname;
	auto& so_flags = so_storage[optkey];
	const uint8_t* optval_ptr = reinterpret_cast<const uint8_t*>(&optval);
	so_flags.assign(optval_ptr, 
                 optval_ptr + optlen);

	// Handle PSP-specific socket options
	if (level == PSP_NET_INET_SOL_SOCKET) {
		switch (optname) {
		case PSP_NET_INET_SO_NBIO:
			{
				if (so_flags.size() >= sizeof(int)) {
					int flag = *reinterpret_cast<const int*>(so_flags.data());
					nonblocking = (flag != 0);
				} else if (!so_flags.empty()) {
					nonblocking = (so_flags[0] != 0);
				}

				WARN_LOG(Log::sceNet, "%s emulated", host_optname_str.c_str());
			}
			WARN_LOG(Log::sceNet, "%s emulated", host_optname_str.c_str());
			return 0;
			// break;
		case PSP_NET_INET_SO_BROADCAST:
			WARN_LOG(Log::sceNet, "%s not supported, ignoring", host_optname_str.c_str());
			return 0;
		case PSP_NET_INET_SO_NOSIGPIPE:
			WARN_LOG(Log::sceNet, "NOSIGPIPE should never be modified (should always be off)");
			return 0;
		case PSP_NET_INET_SO_RCVBUF:
		case PSP_NET_INET_SO_SNDBUF:
			// TODO: For SOCK_STREAM max buffer size is 8 Mb on BSD, while max SOCK_DGRAM is 65535 minus the IP & UDP Header size
			if (*(const u32*)optval > (u32)(8 * 1024 * 1024)) {
				if (type == PSP_NET_INET_SOCK_STREAM2) {
#if PPSSPP_PLATFORM(WINDOWS)
					SetLastError(ENOBUFS);
#else
					socket_errno = ENOBUFS;
#endif
				} else {
#if PPSSPP_PLATFORM(WINDOWS)
					SetLastError(EINVAL);
#else
					socket_errno = EINVAL;
#endif
				}
				ERROR_LOG(Log::sceNet, "buffer size too large?");
				return -1;
			}
			WARN_LOG(Log::sceNet, "%s emulated", host_optname_str.c_str());
			return 0;
		case PSP_NET_INET_SO_ONESBCAST:
			WARN_LOG(Log::sceNet, "%s not supported, ignoring", host_optname_str.c_str());
			return 0;
		case PSP_NET_INET_SO_RCVTIMEO:
		case PSP_NET_INET_SO_SNDTIMEO:
			{
				timeval tval{};
				tval.tv_sec = *(const u32*)optval / 1000000; // seconds
				tval.tv_usec = (*(const u32*)optval % 1000000); // microseconds
				
				optval = (char*)&tval;
				optlen = sizeof(tval);
				break;
			}
		case SCE_NET_INET_SO_USECRYPTO_RX:
		case SCE_NET_INET_SO_USECRYPTO_TX:
		{
			// See the int-overload above: record the permanent-P2P marker bit.
			int v = (optval && optlen >= (socklen_t)sizeof(int)) ? *reinterpret_cast<const int*>(optval) : 1;
			if (v) soCrypto |= (u16)optname; else soCrypto &= ~(u16)optname;
			WARN_LOG(Log::sceNet, "%s recorded as permanent p2p marker", host_optname_str.c_str());
			return 0;
		}
		default:
			break;  // Fall through to host socket options
		}
	}
	int host_level = convertSockoptLevelPSP2Host(level);
	int host_optname = convertSockoptNamePSP2Host(optname, level);

	int ret = ::setsockopt(sock, host_level, host_optname, const_cast<char*>(optval), optlen);
	if (ret < 0) {
		WARN_LOG(Log::sceNet, "InetSocket::setsockopt: failed for level=%d optname=%d, accepting gracefully", level, optname);
		return 0;
	}
	return ret;
}
int InetSocket::getsockopt(int level, int optname, char* optval, socklen_t* optlen) {
	if (!optval || !optlen) return -1;

	// SPECIAL CASE: SO_ERROR for hybrid/virtual sockets needs custom handling
	// (previously gated on recvP2P being set, i.e. any real P2P-capable socket).
	if (level == PSP_NET_INET_SOL_SOCKET && optname == PSP_NET_INET_SO_ERROR &&
	    state != SocketState::Unused) {
		// For hybrid sockets, check if connection succeeded locally
		if (tcp_state == TCPState::Established) {
			// Local connection succeeded, return 0
			if (*optlen >= sizeof(int)) {
				*(int*)optval = 0;
				*optlen = sizeof(int);
				// Clear our cached error too
				uint64_t optkey = ((uint64_t)level << 32) | (uint32_t)optname;
				so_storage.erase(optkey);
				return 0;
			}
		}
		// Fall through to normal handling for other states
	}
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

    if (host_optname != -1) {
        int ret = ::getsockopt(sock, host_level, host_optname, reinterpret_cast<char*>(optval), optlen);
        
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
int InetSocket::listen(int backlog) { errno = EOPNOTSUPP; return -1; }
int InetSocket::accept(sockaddr* addr, socklen_t* addrlen) { errno = EOPNOTSUPP; return -1; }
int InetSocket::shutdown(int how) { errno = EOPNOTSUPP; return -1; }
void InetSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) { (void)readReady; (void)writeReady; (void)exceptReady; } // Base: no virtual readiness (error/unused socket). Every P2P type overrides.
void InetSocket::enqueue_packet(VirtualPacket packet) {
	std::lock_guard<std::mutex> queue(queue_lock);
	// Add timestamp for TTL tracking
	packet.enqueue_time_us = (u64)(time_now_d() * 1000000.0);
	rx_queue.push_back(std::move(packet));
	DEBUG_LOG(Log::sceNet, "Enqueued packet for vport %d (queue size: %zu)", ntohs(src.virt.vport), rx_queue.size());
}
int InetSocket::dequeue_packet(char* buf, int len, sockaddr_in* out_addr, bool seq) {
	std::lock_guard<std::mutex> buffers(buffer_lock);
	const u64 MAX_PACKET_AGE_US = 30000000;  // 30 seconds
	
    int total_copied = 0;
	bool have_src = false;
	sockaddr_in first_src{};
	while (((seq && (rx_buffer.find(rx_seq + 1) != rx_buffer.end())) || !seq) && !rx_buffer.empty()) {

		u32 seq_id = (seq? rx_seq + 1 : rx_buffer.begin()->first);
		// One call only ever returns one peer's data, stream or datagram: the caller gets a
		// single source address for all of it. Another peer's packets wait for the next call.
		const sockaddr_in &next_src = rx_buffer.find(seq_id)->second.src.host;
		if (have_src && (next_src.sin_addr.s_addr != first_src.sin_addr.s_addr || next_src.sin_port != first_src.sin_port)) {
			break;
		}
		// A datagram goes to the caller whole. One that won't fit in what is left of the buffer
		// waits for the next call.
		if (!seq && total_copied > 0 && (int)rx_buffer.find(seq_id)->second.len > len - total_copied) {
			break;
		}
		first_src = next_src;
		have_src = true;
		rx_seq++;
		VirtualPacket packet = std::move(rx_buffer.find(seq_id)->second);
		rx_buffer.erase(seq_id);

        int pkt_len = packet.len;
        int room_in_buf = len - total_copied;
        int bytes_to_copy = std::min(pkt_len, room_in_buf);
        
        // Copy data to the caller's buffer
        if (bytes_to_copy > 0 && packet.data != nullptr) {
            memcpy(buf + total_copied, packet.data.get(), bytes_to_copy);
            total_copied += bytes_to_copy;
        }
        
		if (out_addr) {
			*out_addr = packet.src.host;
		}
        // If we didn't consume the whole packet, push the remainder back to the FRONT
        if (bytes_to_copy < pkt_len) {
			// Only a stream's. A datagram longer than the caller's whole buffer loses the rest,
			// as it does on a real socket.
			if (!seq)
				break;
            VirtualPacket remainder;
            int remaining_len = pkt_len - bytes_to_copy;
            
            remainder.data = std::make_unique<char[]>(remaining_len);
            memcpy(remainder.data.get(), packet.data.get() + bytes_to_copy, remaining_len);
            
            remainder.len = remaining_len;
            remainder.header_flags = packet.header_flags;
            remainder.src.virt = packet.src.virt;
            remainder.enqueue_time_us = packet.enqueue_time_us; // Preserve TTL
            
			rx_buffer[seq_id] = std::move(remainder);
			rx_seq--; // mark this as the next packet to receive
            break; // Buffer is full
        }
	}
	
	return total_copied;  // Queue is empty
}
int InetSocket::dequeue_stream(char* buf, int len, sockaddr_in* out_addr, bool seq) {
	std::lock_guard<std::mutex> buffers(buffer_lock);
    const u64 MAX_PACKET_AGE_US = 30000000;  // 30 seconds
    u64 current_time_us = (u64)(time_now_d() * 1000000.0);
    
    int total_copied = 0;
    bool target_locked = false;
    sockaddr_in target_addr{};

	if ((seq && (rx_buffer.find(rx_seq + 1) == rx_buffer.end()) || !seq) && !rx_buffer.empty())
		WARN_LOG(Log::sceNet, "dequeue_stream: Missing next packet at %d", rx_seq+1);
    
    while (total_copied < len && (((seq && (rx_buffer.find(rx_seq + 1) != rx_buffer.end())) || !seq) && !rx_buffer.empty())) {
        // Peek at the front packet (do NOT pop yet)
		u32 seq_id = (seq? rx_seq + 1 : rx_buffer.begin()->first);
        VirtualPacket& peek_pkt = rx_buffer.find(seq_id)->second;
        
        // Check packet TTL
        u64 packet_age_us = current_time_us - peek_pkt.enqueue_time_us;
        if (packet_age_us > MAX_PACKET_AGE_US) {
            WARN_LOG(Log::sceNet, "dequeue_stream: Receiving stale packet (age: %.2f seconds)", (float)packet_age_us / 1000000.0f);
        }

        // Lock onto the first valid packet's source address
        if (!target_locked) {
            target_addr = peek_pkt.src.host;
            target_locked = true;
            if (out_addr) {
                *out_addr = target_addr;
            }
        } else {
            // If we are continuing to fill the buffer, ensure this next packet is from the SAME source
            if (peek_pkt.src.virt.addr.s_addr != target_addr.sin_addr.s_addr ||
                peek_pkt.src.virt.port != target_addr.sin_port ||
				(peek_pkt.src.host.sin_zero[0] != target_addr.sin_zero[0] || peek_pkt.src.host.sin_zero[1] != target_addr.sin_zero[1])) {
                
                ERROR_LOG(Log::sceNet, "dequeue_stream: Source mismatch detected. Halting coalescing. (Expected %s:%u, got %s:%u)",
                    ip2str(target_addr.sin_addr).c_str(), ntohs(target_addr.sin_port),
                    ip2str(peek_pkt.src.virt.addr).c_str(), ntohs(peek_pkt.src.virt.port));
                break; // Stop coalescing and leave this packet in the queue
            }
        }
        
        // Now we know we are consuming this packet (at least partially), so pop it
		rx_seq++;
        VirtualPacket packet = std::move(peek_pkt);
        rx_buffer.erase(seq_id);
        
        int available_in_pkt = packet.len;
        int room_in_buf = len - total_copied;
        int bytes_to_copy = std::min(available_in_pkt, room_in_buf);
        
        // Copy data to the caller's buffer
        if (bytes_to_copy > 0 && packet.data != nullptr) {
            memcpy(buf + total_copied, packet.data.get(), bytes_to_copy);
            total_copied += bytes_to_copy;
        }
        
        // If we didn't consume the whole packet, push the remainder back to the FRONT
        if (bytes_to_copy < available_in_pkt) {
            VirtualPacket remainder;
            int remaining_len = available_in_pkt - bytes_to_copy;
            
            remainder.data = std::make_unique<char[]>(remaining_len);
            memcpy(remainder.data.get(), packet.data.get() + bytes_to_copy, remaining_len);
            
            remainder.len = remaining_len;
            remainder.header_flags = packet.header_flags;
            remainder.src.virt = packet.src.virt;
            remainder.enqueue_time_us = packet.enqueue_time_us; // Preserve TTL
            
			rx_buffer[seq_id] = std::move(remainder);
			rx_seq--; // mark this as the next packet to receive
            break; // Buffer is full
        }
    }
    
    return total_copied;
}
bool InetSocket::has_pending_data(bool seq) const {
	std::lock_guard<std::mutex> buffers(buffer_lock);
	return (((seq && ((rx_buffer.find(rx_seq + 1) != rx_buffer.end()) || tcp_state == TCPState::CloseWait)) || !seq) && !rx_buffer.empty());
}
bool InetSocket::set_pending_connection(InetSocket* conn) {
	std::lock_guard<std::mutex> connections(conn_lock);
	if ((int)pending_connections.size() >= backlog) {
		ERROR_LOG(Log::sceNet, "Backlog full, dropping SYN from %s:%u", ip2str(conn->dst.virt.addr.s_addr).c_str(), ntohs(conn->dst.virt.port));
		delete conn;
		return false;
	}
	// Check for an existing connection. The game port is the distinguishing key -
	// every p2p socket shares the same vport (3658), so it alone can't identify a
	// connector (two joins from one IP, e.g. multi-instance, differ only by port).
	for (auto& existing : pending_connections) {
        if (existing->dst.virt.addr.s_addr == conn->dst.virt.addr.s_addr &&
            existing->dst.virt.port == conn->dst.virt.port &&
            existing->dst.virt.vport == conn->dst.virt.vport) {
			ERROR_LOG(Log::sceNet, "Request already exists, dropping SYN from %s:%u", ip2str(conn->dst.virt.addr.s_addr).c_str(), ntohs(conn->dst.virt.vport));
            delete conn; // discard the duplicate
            return false;
        }
    }

	pending_connections.push_back(conn);
	DEBUG_LOG(Log::sceNet, "Set pending connection on vport %d from %s:%u",
		ntohs(src.virt.vport), ip2str(conn->dst.virt.addr.s_addr).c_str(), ntohs(conn->dst.virt.port));
	return true;
}
bool InetSocket::update_pending_connection(const VirtualSockAddr& peer) {
	std::lock_guard<std::mutex> connections(conn_lock);
	for (auto& conn : pending_connections) {
        if (conn->dst.virt.addr.s_addr == peer.virt.addr.s_addr && 
            (conn->dst.virt.port == peer.virt.port) &&
			(peer.virt.vport == 0 || conn->dst.virt.vport == peer.virt.vport)) {
            
            if (conn->tcp_state == TCPState::SynReceived) {
                conn->tcp_state = TCPState::Established;
				{
					mark_ack(conn, 1); // (p2ps_tcp_flags::SYN|p2ps_tcp_flags::ACK|p2ps_tcp_flags::TCP)
					conn->rx_seq++; // ACK received
				}
                DEBUG_LOG(Log::sceNet, "Promoted connection to Established for %s:%u",
                    ip2str(conn->dst.virt.addr.s_addr).c_str(), ntohs(conn->dst.virt.port));
                return true;
            }
        }
    }
	return false;
}
InetSocket* InetSocket::get_pending_connection() {
	std::lock_guard<std::mutex> connections(conn_lock);
	// Find the first connection that has finished the 3-way handshake
    for (auto& conn : pending_connections) {
        if (conn->tcp_state == TCPState::Established) {
			return conn;
        }
    }
	return nullptr;
}
void InetSocket::remove_pending_connection(InetSocket* conn) {
    std::lock_guard<std::mutex> connections(conn_lock);
    // pending_connections.erase(
    //     std::remove_if(pending_connections.begin(), pending_connections.end(),
    //         [conn](const std::unique_ptr<InetSocket>& p) { return p.get() == conn; }),
    //     pending_connections.end()
    // );
	// pending_connections.remove(conn);
    // for (auto it = pending_connections.begin(); it != pending_connections.end(); ++it) {
    //     if (&*it == conn) {
    //         pending_connections.erase(it);
    //         return;
    //     }
    // }
    auto it = std::find(pending_connections.begin(), pending_connections.end(), conn);
    if (it != pending_connections.end()) {
        delete *it;          // free the heap allocation
        pending_connections.erase(it);
    }
}
bool InetSocket::has_pending_connection() const {
	std::lock_guard<std::mutex> connections(conn_lock);
	for (const auto& conn : pending_connections) {
        if (conn->tcp_state == TCPState::Established) {
            return true;
        }
    }
    return false;
}
void InetSocket::mark_ack(InetSocket* inetSock, int seq_id) {
	std::lock_guard<std::mutex> buffers(inetSock->buffer_lock);
	// Flag SYN|ACK as acquired
	auto psh_syn = std::find_if(inetSock->tx_buffer.begin(), inetSock->tx_buffer.end(), [seq_id](const auto& pair) { return pair.second.seq_id == seq_id; });
	if (psh_syn != inetSock->tx_buffer.end())
		psh_syn->second.seq_ack = true;
}

int InetSocket::Send_Unreliable(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	// DCCP must exist for P2P traffic
	auto p2p_sock = g_socketManager.GetP2PSocket();
	if (p2p_sock == INVALID_SOCKET) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EINVAL);
#else
		socket_errno = EINVAL;
#endif
		ERROR_LOG(Log::sceNet, "send::UNRELIABLE: P2P_SOCK Not Present");
		return -1;
	}

	// A datagram is delivered whole or not at all.
	if (len > P2P_MAX_PAYLOAD) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(WSAEMSGSIZE);
#else
		socket_errno = EMSGSIZE;
#endif
		ERROR_LOG(Log::sceNet, "send::UNRELIABLE: %d bytes is more than one datagram holds (%d)", len, P2P_MAX_PAYLOAD);
		return -1;
	}

	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);
	// Create the transmission vpacket
	VirtualPacket vpkt;
	vpkt.data = std::make_unique<char[]>(len);
	memcpy(vpkt.data.get(), buf, len);
	vpkt.len = len;
	vpkt.header_flags = p2ps_tcp_flags::PSH;
	// Tag with the sender's raw socket type so the receiver's demux keeps a DGRAM side-channel
	// (INFRA_PING) and a game CONN_DGRAM apart even under VPORT_ANY delivery.
	vpkt.sockType = (u8)type;
	vpkt.src.host = src.host;
	vpkt.seq_id = tx_seq+1;
	// Add timestamp for TTL tracking
	vpkt.enqueue_time_us = (u64)(time_now_d() * 1000000.0);
	// Build the host destination from the caller's address and read its vport. This was
	// previously done in ConnDgramSocket::sendto; keeping it here lets any socket type reach
	// the unreliable P2P path through sendP2P (dest_vport is the per-call destination from the
	// caller's `to`, NOT this->dst.virt.vport - connectionless sends never populate dst).
	SockAddrIN4 saddr{};
	if (to) {
		saddr.addr.sa_family = to->sa_family;
		memcpy(saddr.addr.sa_data, to->sa_data, sizeof(to->sa_data));
	}
	// sin_zero holds the vport in the same network-order representation bind() copies into
	// src.virt.vport. 0 -> wildcard to every game socket of this peer (wire key 0 = signaling).
	u16 dest_vport = (saddr.in.sin_zero[1] << 8) | saddr.in.sin_zero[0];
	if (dest_vport == 0)
		dest_vport = VPORT_ANY;

	VirtualSockAddr dest{};
	memcpy(&dest.host, &saddr.in, sizeof(sockaddr_in));
	dest.virt.vport = dest_vport;

	auto [_len, _data] = vpkt.Pack(dest);
	// Send through DCCP to the peer's real endpoint, which is what the game addressed.
	int ret = ::sendto(p2p_sock, _data.get(), _len, flgs | MSG_NOSIGNAL, (struct sockaddr*)&saddr.addr, sizeof(sockaddr));
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "send::UNRELIABLE: Failed to send to peer (%i)", ret);
		return ret;
	}
	tx_seq++;
	// Report PAYLOAD bytes, not wire bytes (see Send_Reliable)
	return (int)len;
}
int InetSocket::Recv_Unrealiable(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	dbg.read++;
	SockAddrIN4 saddr{};
	if (fromlen)
		*fromlen = std::min((*fromlen) > 0 ? *fromlen : 0, static_cast<socklen_t>(sizeof(saddr)));
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);

	// The caller wants non-blocking either via the socket flag or per-call
	// MSG_DONTWAIT (games poll their p2p socket this way).
	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;

	if (!has_pending_data()) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EAGAIN);
#else
		socket_errno = EAGAIN;
#endif
		return -1;
	}
	// NOTICE_LOG(Log::sceNet, "Recv_Unreliable taking the Virtual route.");
	// Dequeue from local packet queue for virtual sockets
	sockaddr_in source_addr{};
	int copy_len = dequeue_packet(buf, len, &source_addr);
	_dbg_assert_msg_(copy_len > 0, "Impossibly empty virtual queue");

	VERBOSE_LOG(Log::sceNet, "%d bytes received from (%s:%u); [tx=%d/rx=%d]",
		copy_len, ip2str(source_addr.sin_addr).c_str(), ntohs(source_addr.sin_port),
		tx_seq, rx_seq);
		
	if (copy_len == 0) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(WSAEWOULDBLOCK);
#else
		socket_errno = EWOULDBLOCK;
#endif
		return -1;
	}
	
	// Copy source address (only update sin_addr and sin_port, preserve other fields)
	if (from && fromlen) {
		sockaddr_in* from_in = (sockaddr_in*)from;
		// Preserve caller's structure but update only the address and port
		from_in->sin_addr = source_addr.sin_addr;
		from_in->sin_port = source_addr.sin_port;
		from_in->sin_zero[0] = source_addr.sin_zero[0]; // Copy vport
		from_in->sin_zero[1] = source_addr.sin_zero[1];
		*fromlen = sizeof(sockaddr_in);  // Always set to actual size
	}
	u16 _vport = (source_addr.sin_zero[0] << 8) | source_addr.sin_zero[1];

	std::string msg = "recv::UNRELIABLE " + ip2str(source_addr.sin_addr.s_addr) + ":" + std::to_string(ntohs(source_addr.sin_port)) +
	"[" + std::to_string(ntohs(_vport)) + "] (" + std::to_string(dbg.send) + ", " +
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, copy_len, 386);

	WARN_LOG(Log::sceNet, "%d bytes received from virtual (%s:%u);",
		copy_len, ip2str(source_addr.sin_addr.s_addr).c_str(), ntohs(source_addr.sin_port));

	dbg.recv++;
	return copy_len;
}
bool InetSocket::Process_Unreliable(VirtualPacket&& vpkt, VirtualSockAddr dest) {
	// sockType demuxes game p2p sockets that share a vport (DGRAM side-channel vs CONN_DGRAM game).
	// Signaling (vport 0) carries no ext header and no sockType, so it is matched on vport alone.
	if (vpkt.sockType != type)
		return false;
	if (src.virt.addr.s_addr != INADDR_ANY && src.virt.addr.s_addr != dest.virt.addr.s_addr)
		return false;
	if (src.virt.port != dest.virt.port)
		return false;
	if (dest.virt.vport == VPORT_ANY) {
		if (src.virt.port == 0)
			return false;
	} else if (src.virt.vport != dest.virt.vport) {
		return false;
	}

	enqueue_packet(std::move(vpkt));
    std::lock_guard<std::mutex> queue(queue_lock);
    const u64 MAX_PACKET_AGE_US = 30000000; // 30 seconds
    u64 current_time_us = (u64)(time_now_d() * 1000000.0);

    auto it = rx_queue.begin();
    while (it != rx_queue.end()) {
        VirtualPacket pkt = (*it).clone();
		it = rx_queue.erase(it);
		// FIXME: Should technically support non-broadcast sends
		// if (!target_sock->is_broadcast_enabled())
			// continue;

        // 1. Cleanup Stale Packets (Protocol Housekeeping)
        u64 packet_age_us = current_time_us - pkt.enqueue_time_us;
        if (packet_age_us > MAX_PACKET_AGE_US) {
            WARN_LOG(Log::sceNet, "process::UNRELIABLE: Discarding stale packet (age: %.2f s)", 
                (float)packet_age_us / 1000000.0f);
            continue;
        }
		{
			std::lock_guard<std::mutex> buffers(buffer_lock);
			int next_id = 1;
			if (!rx_buffer.empty())
				next_id = rx_buffer.rbegin()->first + 1;
			rx_buffer[next_id] = std::move(pkt);
		}
		// DEBUG_LOG(Log::sceNet, "%d=recvfrom(%s:%u) -> vport %d{%02X} (type=%d); [%lld/%lld, %lld/%lld]", 
		// 	pkt.len, inet_ntoa(pkt.src_addr.sin_addr), ntohs(pkt.src_addr.sin_port), 
		// 	vport, pkt.header_flags, type,
		// 	dbg.send, dbg.sent, dbg.recv, dbg.read);
	}
	return true;
}

int InetSocket::Send_Reliable(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	// A stream has no message boundaries, so a send too long for one datagram goes out as
	// whole packets in sequence and the receiver's recv calls pick them up in turn. Sent as
	// one, it would not fit the receiver's buffer: Windows fails that read and discards the
	// datagram, and elsewhere it arrives cut short (Patapon 3 sends 16384 bytes at a time).
	if (len > P2P_MAX_PAYLOAD) {
		int sent = 0;
		while (sent < len) {
			const int chunk = std::min(len - sent, P2P_MAX_PAYLOAD);
			const int ret = Send_Reliable(buf + sent, chunk, flags, to, tolen);
			if (ret < 0)
				return sent > 0 ? sent : ret;
			sent += chunk;
		}
		return sent;
	}

	// A connected reliable socket sends to this->dst. A connectionless-reliable socket
	// (e.g. UDP, which never handshakes - set Established up front) supplies its
	// destination per-call through sendto's to/tolen; adopt it as an override, decoded exactly
	// like a connect target (game port in sin_port, peer's real UDP vport in sin_zero).
	VirtualSockAddr dest = dst;
	u16 destPeerPort = peerPort;
	if (to && tolen >= (int)sizeof(sockaddr_in)) {
		const sockaddr_in* _to = reinterpret_cast<const sockaddr_in*>(to);
		u16 _vport = (_to->sin_zero[0] << 8) | _to->sin_zero[1];
		destPeerPort = htons(_vport);
		dest.host.sin_family = AF_INET;
		dest.host.sin_addr.s_addr = _to->sin_addr.s_addr;
		dest.virt.port = _to->sin_port;
		dest.virt.vport = WireVport(_to->sin_addr.s_addr, htons(_vport));
	}

	// A data push (PSH) needs an established connection - the sceNetInetSend path used to gate
	// this; it now lives here and reports NOTCONN. Control packets (SYN/ACK/FIN handshake, sent
	// internally) are exempt. A UDP socket wanting reliable delivery can set tcp_state to
	// Established at the right time to skip the TCP handshake entirely.
	if ((flags & p2ps_tcp_flags::PSH) && tcp_state != TCPState::Established && tcp_state != TCPState::CloseWait) {
		ERROR_LOG(Log::sceNet, "send::RELIABLE: Socket not Established (state=%d)", (int)tcp_state);
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(ENOTCONN);
#else
		socket_errno = ENOTCONN;
#endif
		return -1;
	}

	// DCCP must exist for P2P traffic
	auto p2p_sock = g_socketManager.GetP2PSocket();
	if (p2p_sock == INVALID_SOCKET) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EINVAL);
#else
		socket_errno = EINVAL;
#endif
		ERROR_LOG(Log::sceNet, "send::RELIABLE: P2P_SOCK Not Present");
		return -1;
	}

	// Create the transmission vpacket
	VirtualPacket vpkt;
	vpkt.data = std::make_unique<char[]>(len);
	memcpy(vpkt.data.get(), buf, len);
	vpkt.len = len;
	vpkt.header_flags = flags;
	vpkt.sockType = (u8)type;  // raw type, matched in the demux
	vpkt.src.host = src.host;
	vpkt.seq_id = tx_seq+1;
	// Game-space addressing for the extended wire header (dest may be the override, above)
	vpkt.src.virt.port = src.virt.port;
	vpkt.src.virt.vport = src.virt.vport;
	vpkt.dst = dest;
	vpkt.physPort = destPeerPort;
	// Add timestamp for TTL tracking
	vpkt.enqueue_time_us = (u64)(time_now_d() * 1000000.0);
	vpkt.last_sent_us = (u64)(time_now_d() * 1000000);

	auto send_pkt = vpkt.clone();
	{
		// Add to transmit buffer
		std::lock_guard<std::mutex> lock(queue_lock);
		// Place at end
		tx_buffer[tx_seq+1] = std::move(vpkt);
	}

	auto [_len, _data] = send_pkt.Pack(dest);
	// Flip port/vport for physical delivery: the datagram must reach the peer's
	// REAL UDP endpoint - their DCCP master, i.e. the game vport (3658) - while the
	// game port (12000/ephemeral) rides in the vport header + ext header for routing.
	const u16 physPort = ResolveSessionPeerPort(dest.host.sin_addr.s_addr, destPeerPort);
	if (physPort == 0) {
		WARN_LOG(Log::sceNet, "send::RELIABLE: Peer %s Not Found, Nowhere to send", ip2str(dest.host.sin_addr).c_str());
		tx_seq++;
		return (int)len;
	}
	sockaddr_in phys = dest.host;
	phys.sin_port = physPort;
	int ret = ::sendto(p2p_sock, _data.get(), _len, 0, (const sockaddr*)&phys, sizeof(sockaddr_in));
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "send::RELIABLE: Failed to send to peer");
		return ret;
	}
	tx_seq++;
	// Report PAYLOAD bytes, not wire bytes: ::sendto's result includes the vport +
	// ext + seq headers (e.g. 32 -> 47), and a stream layer that believes 47 bytes
	// of its 32-byte buffer were consumed desyncs its framing.
	return (int)len;
}
int InetSocket::Recv_Reliable(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	(void)from; (void)fromlen;  // reliable/TCP receive is connected - no per-packet source address
	VERBOSE_LOG(Log::sceNet, "recv::RELIABLE(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);

	if (tcp_state == TCPState::SynSent || tcp_state == TCPState::SynReceived) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(WSAEWOULDBLOCK);
#else
		socket_errno = EWOULDBLOCK;
#endif
		DEBUG_LOG(Log::sceNet, "recv::RELIABLE: Socket waiting for Established state (state=%d)", (int)tcp_state);
		return -1;
	}
	if (tcp_state != TCPState::Established && tcp_state != TCPState::CloseWait) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(WSAENOTCONN);
#else
		socket_errno = ENOTCONN;
#endif
		ERROR_LOG(Log::sceNet, "recv::RELIABLE: Socket not connected (state=%d)", (int)tcp_state);
		return -1;
	}
	if (!has_pending_data(true)) {
		if (tcp_state == TCPState::CloseWait)
			return 0; // Peer closed and the queue is drained - EOF
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(WSAEWOULDBLOCK);
#else
		socket_errno = EWOULDBLOCK;
#endif
		DEBUG_LOG(Log::sceNet, "recv::RELIABLE: No virtual data pending (state=%d)", (int)tcp_state);
		return -1;
	}

	sockaddr_in source_addr{};
	int copy_len = dequeue_stream(buf, len, &source_addr, true);
	// int copy_len = dequeue_packet(buf, len, &source_addr, true);

	VERBOSE_LOG(Log::sceNet, "%d bytes received from (%s:%u); [tx=%d/rx=%d]",
		copy_len, ip2str(source_addr.sin_addr).c_str(), ntohs(source_addr.sin_port),
		tx_seq, rx_seq);

	if (copy_len == 0 && tcp_state != TCPState::CloseWait) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(WSAEWOULDBLOCK);
#else
		socket_errno = EWOULDBLOCK;
#endif
		return -1;
	}

	std::string msg = "recv::RELIABLE " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) +
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " +
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, copy_len, 386);

	WARN_LOG(Log::sceNet, "%d bytes received from virtual (%s:%u);",
		copy_len, ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port));

	dbg.recv++;
	return copy_len;
}
int InetSocket::Connect_Reliable(SceNetInetSockaddr* name, int namelen) {
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(name);
	u16 _vport = (_dest->sin_zero[0] << 8) | _dest->sin_zero[1];

	auto p2p_sock = g_socketManager.GetP2PSocket();
	if (p2p_sock == INVALID_SOCKET) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EINVAL);
#else
		socket_errno = EINVAL;
#endif
		ERROR_LOG(Log::sceNet, "connect::RELIABLE: P2P_SOCK Not Present");
		return -1;
	}
	if (tcp_state == TCPState::Established || tcp_state == TCPState::CloseWait) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EISCONN);
#else
		socket_errno = EISCONN;
#endif
		ERROR_LOG(Log::sceNet, "connect::RELIABLE: Socket already Connected (state=%d)", (int)tcp_state);
		return -1;
	}
	if (tcp_state == TCPState::SynSent || tcp_state == TCPState::SynReceived) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EALREADY);
#else
		socket_errno = EALREADY;
#endif
	}

	// Peer (game-space) endpoint.
	dst.host.sin_family = AF_INET;
	dst.host.sin_addr.s_addr = _dest->sin_addr.s_addr;
	dst.virt.port = _dest->sin_port;
	dst.virt.vport = WireVport(_dest->sin_addr.s_addr, htons(_vport));
	// The vport slot is the peer's real UDP port (pspnet_inet tcp_usrreq @0x28358 reads it from
	// offset 8 of the address on a type-10 connect).
	peerPort = htons(_vport);

	// Set state to SynSent (waiting for ACK)
	tcp_state = TCPState::SynSent;
	rx_seq = 0;
	tx_seq = 0;
	
	// Where the peer addresses its replies to.
	src.virt.addr.s_addr = netInfo.localAddr.load();
	src.virt.port = htons(g_socketManager.generateEphemeralPort());
	if (src.virt.vport == 0)
		src.virt.vport = htons(SCE_SIGN_PORT);

	auto data = std::make_unique<char[]>(2);
	memcpy(data.get(), &src.virt.vport, 2);
	// Send_Reliable increments tx_seq itself.
	int ret = Send_Reliable(data.get(), 2, p2ps_tcp_flags::SYN | p2ps_tcp_flags::TCP, nullptr, 0);
	if (ret < 0) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(ECONNABORTED);
#else
		socket_errno = ECONNABORTED;
#endif
		ERROR_LOG(Log::sceNet, "connect::RELIABLE: Failed to send SYN");
		return -1;
	}
	// Non-blocking: the handshake completes asynchronously.
#if PPSSPP_PLATFORM(WINDOWS)
	SetLastError(EAGAIN);
#else
	socket_errno = EINPROGRESS;
#endif
	return -1;
}
int InetSocket::Accept_Reliable(sockaddr* addr, socklen_t* addrlen) {
	if (tcp_state != TCPState::Listening) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EINVAL);
#else
		socket_errno = EINVAL;
#endif
		ERROR_LOG(Log::sceNet, "accept::RELIABLE: Socket not Listening (state=%d)", (int)tcp_state);
		return -1;
	}
	InetSocket* pending_conn = get_pending_connection();
	if (!pending_conn) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(WSAEWOULDBLOCK);
#else
		socket_errno = EWOULDBLOCK;
#endif
		DEBUG_LOG(Log::sceNet, "accept::RELIABLE: No pending connections.");
		return -1;
	}
	if (addr && addrlen) {
		VirtualSockAddr peer = pending_conn->dst;
		memcpy(addr, &peer.host, std::min((size_t)*addrlen, sizeof(sockaddr_in)));
		*addrlen = sizeof(sockaddr_in);
	}
	int new_socket_idx = -1;
	int err = 0;
	InetSocket* new_sock = g_socketManager.CreateSocket(&new_socket_idx, &err, SocketState::UsedNetInet, domain, type, protocol);
	if (!new_sock) {
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EMFILE);
#else
		socket_errno = EMFILE;
#endif
		ERROR_LOG(Log::sceNet, "accept::RELIABLE: Failed to create new socket (errno=%d)", err);
		return -1;
	}
	// Top level copy
	new_sock->domain = this->domain;
	new_sock->type = this->type;
	new_sock->protocol = this->protocol;
	new_sock->nonblocking = this->nonblocking;  // should we inherit blocking state?
	// Copy metadata from listening socket to new socket
	new_sock->src.host = this->src.host;

	new_sock->tcp_state = pending_conn->tcp_state;
	// Store connected peer
	new_sock->dst.virt = pending_conn->dst.virt;
	// Store buffer states?
	std::swap(new_sock->rx_queue, pending_conn->rx_queue);
	std::swap(new_sock->rx_buffer, pending_conn->rx_buffer);
	new_sock->rx_seq = pending_conn->rx_seq;
	std::swap(new_sock->tx_buffer, pending_conn->tx_buffer);
	new_sock->tx_seq = pending_conn->tx_seq; // sync with ACK

	new_sock->state = SocketState::UsedNetInet;
	// new_sock was created by the factory with the listener's (reliable) type, so
	// its virtual send/recv/select/ProcessP2P already resolve to the reliable path.
	INFO_LOG(Log::sceNet, "accept::RELIABLE: accepted from %s:%u on %s:%u (vport=%u) -> socket %d",
		ip2str(new_sock->dst.virt.addr.s_addr).c_str(), ntohs(new_sock->dst.virt.port),
		ip2str(new_sock->src.virt.addr.s_addr).c_str(), ntohs(new_sock->src.virt.port), ntohs(new_sock->src.virt.vport), new_socket_idx);
	remove_pending_connection(pending_conn);
	return new_socket_idx;
}
int InetSocket::Shutdown_Reliable(int how) {
	auto p2p_sock = g_socketManager.GetP2PSocket();
	if (p2p_sock == INVALID_SOCKET || (tcp_state != TCPState::Established && tcp_state != TCPState::SynReceived))
		return ::shutdown(sock, how); // not a live virtual connection - nothing to tear down

	tcp_state = TCPState::Closed;
	g_socketManager.exhaustEphemeralPort(ntohs(src.virt.vport));

	VirtualPacket vpkt;
	vpkt.len = 0;
	vpkt.header_flags = p2ps_tcp_flags::FIN | p2ps_tcp_flags::TCP;
	vpkt.sockType = (u8)type;
	vpkt.src.host = src.host;
	vpkt.src.virt.port = src.virt.port;
	vpkt.src.virt.vport = src.virt.vport;
	vpkt.dst = dst;  // the retransmit loop delivers to the packet's own dst
	vpkt.physPort = peerPort;
	vpkt.seq_id = tx_seq + 1;
	vpkt.enqueue_time_us = (u64)(time_now_d() * 1000000.0);
	auto send_pkt = vpkt.clone();
	{
		std::lock_guard<std::mutex> lock(buffer_lock);
		tx_buffer[tx_seq + 1] = vpkt.clone();
	}
	auto [_len, _data] = send_pkt.Pack(dst);
	// Physical delivery goes to the peer's real UDP endpoint (the game vport, 3658) - dst.host's
	// sin_port aliases dst.virt.port (the destination GAME port, e.g. 12000), which nothing is
	// physically listening on. Mirrors Send_Reliable's phys construction.
	const u16 physPort = ResolveSessionPeerPort(dst.host.sin_addr.s_addr, peerPort);
	if (physPort == 0) {
		WARN_LOG(Log::sceNet, "send::RELIABLE: Peer %s Not Found, Nowhere to send", ip2str(dst.host.sin_addr).c_str());
		tx_seq++;
		return 0;
	}
	sockaddr_in phys = dst.host;
	phys.sin_port = physPort;
	int ret = ::sendto(p2p_sock, _data.get(), _len, 0, (struct sockaddr*)&phys, sizeof(sockaddr_in));
	if (ret < 0)
		ERROR_LOG(Log::sceNet, "shutdown::RELIABLE: Failed to send FIN");
	return ::shutdown(sock, how);
}
bool InetSocket::Process_Reliable(VirtualPacket&& vpkt, VirtualSockAddr dest) {
	if (src.virt.port != dest.virt.port)
		return false;
	if (src.virt.vport != dest.virt.vport)
		return false;
	if (src.virt.addr.s_addr != INADDR_ANY && src.virt.addr.s_addr != dest.virt.addr.s_addr)
		return false;
	// sockType demuxes game p2p sockets that share a vport (e.g. a DGRAM side-channel vs a
	// CONN_DGRAM/PACKET game socket). A vport-0 ("system") packet carries no ext header and no
	// real sockType - it's matched on vport alone, same as Process_Unreliable - so ANY socket type
	// (ConnDgram or Packet) bound to vport 0 can receive it, not just whichever type P2PRecv
	// happens to default to for display purposes.
	if (dest.virt.vport != 0 && vpkt.sockType != type)
		return false;

	if (tcp_state == TCPState::Listening) {
		// Only accepts new-connection related packets
		if (!(vpkt.header_flags == (p2ps_tcp_flags::SYN | p2ps_tcp_flags::TCP) || 
			vpkt.header_flags == (p2ps_tcp_flags::SYN | p2ps_tcp_flags::ACK | p2ps_tcp_flags::TCP) || 
			vpkt.header_flags == (p2ps_tcp_flags::ACK | p2ps_tcp_flags::TCP)))
			return false;
	} else {
		// The packet's game-space source must be our connected peer.
		if (dst.virt.addr.s_addr != INADDR_ANY && dst.virt.addr.s_addr != vpkt.src.host.sin_addr.s_addr)
			return false;
		// Another peer behind the same address.
		if (peerPort != 0 && vpkt.physPort != peerPort && IsSessionPeerEndpoint(vpkt.src.host.sin_addr.s_addr, vpkt.physPort))
			return false;
		if (dst.virt.port != vpkt.src.virt.port)
			return false;
		if (dst.virt.vport != vpkt.src.virt.vport)
			return false;
	}

	enqueue_packet(std::move(vpkt));
    const u64 MAX_PACKET_AGE_US = 30000000; // 30 seconds
    u64 current_time_us = (u64)(time_now_d() * 1000000.0);

	std::deque<VirtualPacket> local_queue;
	{
		std::lock_guard<std::mutex> queue(queue_lock);
		std::swap(local_queue, rx_queue);
	}

    auto it = local_queue.begin();
    while (it != local_queue.end()) {
        VirtualPacket pkt = (*it).clone();
		it = local_queue.erase(it);

        // 1. Cleanup Stale Packets (Protocol Housekeeping)
        u64 packet_age_us = current_time_us - pkt.enqueue_time_us;
        if (packet_age_us > MAX_PACKET_AGE_US) {
            WARN_LOG(Log::sceNet, "process::RELIABLE: Discarding stale packet (age: %.2f seconds)", (float)packet_age_us / 1000000.0f);
            continue;
        }

        // if (pkt.header_flags == (p2ps_tcp_flags::PSH | p2ps_tcp_flags::FIN)) {
		// 	INFO_LOG(Log::sceNet, "PACKET: Received PSH|FIN at listening socket from %s:%u to port %u",
		// 		inet_ntoa(pkt.src_addr.sin_addr), ntohs(pkt.src_addr.sin_port), port);
		// }
        // else 
		if (pkt.header_flags == (p2ps_tcp_flags::PSH | p2ps_tcp_flags::ACK | p2ps_tcp_flags::TCP)) {
			if (tcp_state != TCPState::Listening) {
				INFO_LOG(Log::sceNet, "process::RELIABLE: Received PSH|ACK at listening socket on %s:%u|%u",
					ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));
				// Do not increment rx_seq, this is just a confirmation

				mark_ack(this, pkt.seq_id);
			}
		}
        else if (pkt.header_flags == (p2ps_tcp_flags::PSH | p2ps_tcp_flags::TCP)) {
			if (tcp_state != TCPState::Listening) {
				INFO_LOG(Log::sceNet, "process::RELIABLE: Received PSH at listening socket from on %s:%u|%u [seq=%d,tx=%d/rx=%d,hpd=%d]",
					ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport), pkt.seq_id, tx_seq, rx_seq, has_pending_data(true));

				// Store the payload for recv()/dequeue_stream, keyed by wire seq so
				// the stream is reassembled in order. A duplicate (retransmit) or an
				// already-consumed seq is not re-stored - just re-ACKed below.
				{
					std::lock_guard<std::mutex> buffers(buffer_lock);
					if (pkt.seq_id > rx_seq && rx_buffer.find(pkt.seq_id) == rx_buffer.end())
						rx_buffer[pkt.seq_id] = pkt.clone();
				}

				INFO_LOG(Log::sceNet, "process::RELIABLE: Returning PSH|ACK to %s:%u|%u",
					ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port), ntohs(dst.virt.vport));

				// Pure acknowledgement: echoes the RECEIVED seq (so the peer's
				// mark_ack hits the right tx_buffer entry), sent directly - it does
				// not consume a tx seq and is never itself retransmitted.
				VirtualPacket ack{};
				ack.len = 0;
				ack.header_flags = (p2ps_tcp_flags::PSH | p2ps_tcp_flags::ACK | p2ps_tcp_flags::TCP);
				ack.seq_id = pkt.seq_id;
				ack.src.host = src.host;
				ack.src.virt.port = src.virt.port;
				ack.src.virt.vport = src.virt.vport;
				ack.dst.virt.port = dst.virt.port;
				ack.dst.virt.vport = dst.virt.vport;
				ack.sockType = type;
				auto p2p_sock = g_socketManager.GetP2PSocket();
				if (p2p_sock != INVALID_SOCKET) {
					auto [_len, _data] = ack.Pack(dst);
					sockaddr_in phys = dst.host;
					phys.sin_port = ResolveSessionPeerPort(dst.host.sin_addr.s_addr, peerPort);
					int ret = ::sendto(p2p_sock, _data.get(), _len, 0, (struct sockaddr*)&phys, sizeof(phys));
					if (ret < 0) {
						ERROR_LOG(Log::sceNet, "process::RELIABLE: Failed to send PSH|ACK");
					}
				}
			}
        }
        // 2. Process Control Plane (The "Kernel" Logic)
        else if (pkt.header_flags == (p2ps_tcp_flags::SYN | p2ps_tcp_flags::TCP)) {
			if (tcp_state == TCPState::Listening) {
				INFO_LOG(Log::sceNet, "process::RELIABLE: Received SYN at listening socket from %s:%u|%u",
					ip2str(pkt.src.virt.addr).c_str(), ntohs(pkt.src.virt.port), ntohs(pkt.src.virt.vport));

				// Accepted/pending connections are always a virtual reliable
				// (TCP-over-UDP) socket regardless of the listener's exact type, so
				// create the concrete StreamSocket2 - its vtable gives the reliable
				// send/recv/select/ProcessP2P without any function pointers. Drop the
				// host fd the ctor opens; a virtual connection rides the relay only.
				StreamSocket2* conn = new StreamSocket2(this->domain, this->protocol);
				if (conn->sock != INVALID_SOCKET) {
					::closesocket(conn->sock);
					conn->sock = INVALID_SOCKET;
				}
				// Default assume local connection
				conn->src.host = this->src.host;
				conn->src.host.sin_family = AF_INET;
				// Save the sender's address for replies
				conn->dst.host = pkt.src.host;
				conn->dst.host.sin_family = AF_INET;
				// Adopt the connector's game-space endpoint from the extended wire
				// header - the reply key is their (ephemeral) game port; the vport
				// alone (legacy 2-byte payload) is shared by every p2p socket and
				// cannot address the reply.
				conn->dst.virt.port = pkt.src.virt.port;
				conn->dst.virt.vport = pkt.src.virt.vport;
				conn->peerPort = pkt.physPort;
				conn->tcp_state = TCPState::SynReceived;
				conn->tx_seq = 0;
				conn->type = this->type;
				if (!set_pending_connection(conn))
					continue;
				conn->rx_seq = 1; // Mark this packet received
				

				INFO_LOG(Log::sceNet, "process::RELIABLE: Returning SYN-ACK from %s:%u|%u to %s:%u|%u",
					ip2str(conn->src.virt.addr.s_addr).c_str(), ntohs(conn->src.virt.port), ntohs(conn->src.virt.vport),
					ip2str(conn->dst.virt.addr.s_addr).c_str(), ntohs(conn->dst.virt.port), ntohs(conn->dst.virt.vport));

				// Reply from conn, not the listener: conn->dst holds the peer (the
				// listener's dst is empty), and this way the SYN-ACK lands in
				// conn->tx_buffer where the pending-connection retransmit loop
				// expects it. Send_Reliable increments conn->tx_seq itself.
				char data[1] = {};
				int ret = conn->Send_Reliable(data, 0, (p2ps_tcp_flags::SYN | p2ps_tcp_flags::ACK | p2ps_tcp_flags::TCP), nullptr, 0);
				if (ret < 0) {
					ERROR_LOG(Log::sceNet, "process::RELIABLE: Failed to send SYN-ACK");
				}
			}
        } 
        else if (pkt.header_flags == (p2ps_tcp_flags::SYN | p2ps_tcp_flags::ACK | p2ps_tcp_flags::TCP)) {
			if (tcp_state == TCPState::SynSent) {
				INFO_LOG(Log::sceNet, "process::RELIABLE: Received SYN|ACK at listening socket to %s:%u|%u",
					ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));
				dst.host.sin_family = AF_INET;
				// Adopt the real source address; do NOT overwrite sin_port - it
				// aliases dst.virt.port (the peer's GAME port, needed for routing),
				// while pkt's real source port is their DCCP transport port.
				dst.host.sin_addr = pkt.src.host.sin_addr;
				mark_ack(this, 1);
				tcp_state = TCPState::Established;
				rx_seq++;
				
                // Resume the thread that is currently blocked in sceNetInetConnect
				// int tid = threadID.exchange(-1);
                // if (tid > 0) {
                //     DEBUG_LOG(Log::sceNet, "Process_Reliable: SYN|ACK received, resuming thread %d", tid);
                //     __KernelResumeThreadFromWait(tid, 0);
                // }

				// TODO: Mark the tx_buffer SYN packet as acquired
				// pkt.seq_ack = true;

				// Do not resend. Let the peer re-send SYN|ACK if it hasn't connected yet

				INFO_LOG(Log::sceNet, "process::RELIABLE: Returning ACK to %s:%u|%u",
					ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port), ntohs(dst.virt.vport));
				
				char data[1] = {};
				// Send_Reliable increments tx_seq itself - no manual increment here
				int ret = Send_Reliable(data, 0, (p2ps_tcp_flags::ACK | p2ps_tcp_flags::TCP), nullptr, 0);
				if (ret < 0) {
					ERROR_LOG(Log::sceNet, "process::RELIABLE: Failed to send ACK");
				}
			}
		}
        else if (pkt.header_flags == (p2ps_tcp_flags::ACK | p2ps_tcp_flags::TCP)) {
            if (tcp_state == TCPState::Listening) {
				INFO_LOG(Log::sceNet, "process::RELIABLE: Received ACK at listening socket on %s:%u|%u",
					ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));

				
				// tcp_state = TCPState::Established;
				// Match the pending conn by the peer's GAME endpoint (from the
				// extended header) - pkt.src holds the real transport endpoint,
				// whose port is the peer's DCCP port, not their game port.
				VirtualSockAddr peer{};
				peer.virt.addr = pkt.src.host.sin_addr;
				peer.virt.port = pkt.src.virt.port;
				peer.virt.vport = pkt.src.virt.vport;
				update_pending_connection(peer); // Increments rx_seq

                // Resume the thread that is currently blocked in sceNetInetConnect
                // if (threadID > 0) {
                //     DEBUG_LOG(Log::sceNet, "Process_Reliable: ACK received, resuming thread %d", threadID);
                //     __KernelResumeThreadFromWait(threadID, 0);
                //     threadID = -1;
                // }
            }
        } 
        else if (pkt.header_flags == (p2ps_tcp_flags::FIN | p2ps_tcp_flags::TCP)) {
            if (tcp_state != TCPState::Listening) {
				INFO_LOG(Log::sceNet, "process::RELIABLE: Received FIN at listening socket on %s:%u|%u",
					ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));
                tcp_state = TCPState::CloseWait;
				rx_seq++;
            }
        }
    }

	return true;
}

// ============================================================================
// 
// ============================================================================
bool StreamSocket::ProcessP2P(VirtualPacket&& v, VirtualSockAddr d)     { return Process_Reliable(std::move(v), d); }
int StreamSocket::send(const char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Send_Reliable(buf, len, flags, nullptr, 0);
	VERBOSE_LOG(Log::sceNet, "send::StreamSocket(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);

	std::string msg = "send::StreamSocket2 " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, len, 386);
	
	int ret = ::send(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "send::StreamSocket: Failed to send to local");
		return ret;
	}
	dbg.sent++;
	return ret;
}
int StreamSocket::recv(char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Recv_Reliable(buf, len, flags, nullptr, nullptr);
	VERBOSE_LOG(Log::sceNet, "recv::StreamSocket(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);
	const bool restoreBlocking = !nonblocking && (flags & PSP_NET_INET_MSG_DONTWAIT);
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recv(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "SOCK_PACKET recv: Failed to receive");
		return ret; //return ret;
	}

	std::string msg = "recv::StreamSocket " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	WARN_LOG(Log::sceNet, "%d bytes received from (%s:%u);", 
		ret, ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port));
	return ret;
}
int StreamSocket::connect(SceNetInetSockaddr* name, int namelen) {
	{ const sockaddr_in* _pd = reinterpret_cast<const sockaddr_in*>(name); if (IsP2P(0, _pd->sin_addr.s_addr)) return Connect_Reliable(name, namelen); }
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(name);
	// Host Order
	auto _vport = (_dest->sin_zero[0] << 8) | _dest->sin_zero[1];
	INFO_LOG(Log::sceNet, "connect::StreamSocket(%s:%u|%u, %d): state=%d", ip2str(_dest->sin_addr).c_str(), ntohs(_dest->sin_port), _vport, namelen, (int)tcp_state);

	// The remote branch below validates against the state from BEFORE this call
	// overwrites it - otherwise the SynSent assignment here makes that check
	// always fail with EISCONN on the first connect to a non-local peer.
	TCPState prior_state = tcp_state;

	tcp_state = TCPState::SynSent;
	rx_seq = 0;
	tx_seq = 0;

	// Store connected socket
	dst.host.sin_family = AF_INET;
	dst.host.sin_addr.s_addr = _dest->sin_addr.s_addr;
	if (isLocalTarget(dst.host.sin_addr.s_addr))
		dst.host.sin_addr.s_addr = netInfo.localAddr.load();
	// Flip PSP port/vports
	dst.virt.port = _dest->sin_port;
	dst.virt.vport = htons(_vport);

	INFO_LOG(Log::sceNet, "connect::StreamSocket: Connecting to %s:%u on vport %u",
		ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port), ntohs(dst.virt.vport));

	int ret = ::connect(sock, reinterpret_cast<struct sockaddr*>(&dst.host), sizeof(sockaddr_in));

	if (socket_errno == EAGAIN || socket_errno == EINPROGRESS) {
		// Cache the socket information
		SockAddrIN4 saddr{};
		saddr.addr.sa_family = name->sa_family;
		int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
		name->sa_len = len;
		memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

		getsockname(sock, (sockaddr*)&saddr, (socklen_t*)&len);
		this->src.host.sin_family = saddr.in.sin_family;
		this->src.virt.addr = saddr.in.sin_addr;
		this->src.virt.port = saddr.in.sin_port; // Adopt the ephemeral port
		this->src.virt.vport = htons(_vport); // Adopt the vport as vport
		// getsockname resets the inet last error, so we need to swap it back
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EAGAIN);
#else
		socket_errno = EINPROGRESS;
#endif
	}
	return ret;  // Non-blocking: game will check connection status later
}
int StreamSocket::listen(int backlog) {
	// sceNetInetListen sets the virtual Listening state/backlog; this just opens the real backlog.
	VERBOSE_LOG(Log::sceNet, "listen::StreamSocket(%d): state=%d", backlog, (int)tcp_state);
	int ret = ::listen(sock, backlog);
	if (ret < 0)
		return ret;
	this->tcp_state = TCPState::Listening;
	this->backlog = (backlog == PSP_NET_INET_SOMAXCONN ? SOMAXCONN : backlog);
	INFO_LOG(Log::sceNet, "listen::StreamSocket: port %d now accepting %d connections", ntohs(src.virt.port), this->backlog);
	return ret;
}
int StreamSocket::accept(sockaddr* addr, socklen_t* addrlen) {
	// sceNetInetAccept promotes a pending virtual (relayed) SYN through Accept_Reliable; a call
	// reaching this override has no pending virtual connection, so it's a real host accept.
	INFO_LOG(Log::sceNet, "accept::StreamSocket(%s:%u, %d): state=%d (real)", ip2str(this->src.virt.addr).c_str(), ntohs(this->src.virt.port), addrlen ? static_cast<int>(*addrlen) : 0, (int)tcp_state);

	int new_socket_idx = -1;
	int ret = ::accept(sock, addr, addrlen);
	if (ret < 0)
		return ret;

	InetSocket* new_sock = g_socketManager.AdoptSocket(&new_socket_idx, ret, this);
	memcpy(&new_sock->src.host, &src.host, std::min((size_t)*addrlen, sizeof(sockaddr_in)));

	// Copy metadata from listening socket to new socket
	new_sock->src.host = this->src.host;

	new_sock->tcp_state = TCPState::Established;
	// Store connected peer
	memcpy(&new_sock->dst.host, addr, std::min((size_t)*addrlen, sizeof(sockaddr_in)));
	new_sock->dst.virt.vport = src.virt.vport;

	new_sock->state = SocketState::UsedNetInet;
	INFO_LOG(Log::sceNet, "accept::StreamSocket: Accepted connection on listening socket from %s:%u on %s:%u (vport=%u), created socket %d",
		ip2str(new_sock->dst.virt.addr.s_addr).c_str(), ntohs(new_sock->dst.virt.port),
		ip2str(new_sock->src.virt.addr.s_addr).c_str(), ntohs(new_sock->src.virt.port), ntohs(new_sock->src.virt.vport),
		new_socket_idx);
	return new_socket_idx;
}
int StreamSocket::bind(SceNetInetSockaddr* name, int namelen) {
	SockAddrIN4 saddr{};
	// TODO: Should've created convertSockaddrPSP2Host (and Host2PSP too) function as it's being used pretty often, thus fixing a bug on it will be tedious when scattered all over the places
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	// Update socket debug metadata
	src.host = saddr.in;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	if (src.virt.vport == 0)
		src.virt.vport = htons(user_id.load());
	// Re-bind p2p sockets
	if (src.host.sin_port == htons(SCE_SIGN_PORT))
		saddr.in.sin_port = 0;

	INFO_LOG(Log::sceNet, "bind::StreamSocket: Family = %s, Address = %s, Port = %d, VPort = %d", inetSocketDomain2str(src.virt.family).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));

	// changeBlockingMode(sock, 0);
	int ret = ::bind(sock, (struct sockaddr*)&saddr.in, sizeof(saddr.in));
	return ret;
}
int StreamSocket::shutdown(int how) {
	if (IsP2P(0, dst.virt.addr.s_addr)) return Shutdown_Reliable(how);
	// sceNetInetShutdown routes a live virtual (non-local) connection to Shutdown_Reliable, which
	// sends the FIN; a call reaching this override is a local/loopback teardown of the real fd.
	INFO_LOG(Log::sceNet, "shutdown::StreamSocket(how=%d): state=%d (real)", how, (int)tcp_state);
	tcp_state = TCPState::Closed;
	return ::shutdown(sock, how);
}
void StreamSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) { 
	if (readReady)
		*readReady = *readReady || has_pending_data(true) || has_pending_connection();
	if (writeReady)
		*writeReady = *writeReady || (tcp_state == TCPState::Established);
}
// ============================================================================
// 
// ============================================================================
bool DgramSocket::ProcessP2P(VirtualPacket&& v, VirtualSockAddr d)      { return Process_Unreliable(std::move(v), d); }
int DgramSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	{ const sockaddr_in* _pd = reinterpret_cast<const sockaddr_in*>(to); u32 _da = to ? _pd->sin_addr.s_addr : dst.virt.addr.s_addr; u16 _dp = to ? _pd->sin_port : dst.virt.port; if (IsP2P(flags, _da) || _dp == htons(SCE_SIGN_PORT)) return Send_Unreliable(buf, len, flags, to, tolen); }
	dbg.send++;
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);
	SockAddrIN4 saddr{};
	int dstlen = std::min(tolen > 0 ? tolen : 0, static_cast<int>(sizeof(saddr)));
	if (to) {
		saddr.addr.sa_family = to->sa_family;
		memcpy(saddr.addr.sa_data, to->sa_data, sizeof(to->sa_data));
	}
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(&saddr.addr);

	// sceNetInetSendto already routed peer-bound (port-3658) traffic to sendP2P; a call reaching
	// this override is a plain/local loopback send, so just hit the host socket. No per-call
	// non-blocking flip needed - a loopback UDP send doesn't block.

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::sendto(sock, buf, len, flgs, (struct sockaddr*)&saddr.addr, sizeof(sockaddr));
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret;
	dbg.sent++;
	DEBUG_LOG(Log::sceNet, "sendto::DgramSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int DgramSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	if (src.virt.port == htons(SCE_SIGN_PORT)) return Recv_Unrealiable(buf, len, flags, from, fromlen);
	// NOTICE_LOG(Log::sceNet, "ConnDgramSocket taking the Physical route.");
	SockAddrIN4 saddr{};
	if (fromlen)
		*fromlen = std::min((*fromlen) > 0 ? *fromlen : 0, static_cast<socklen_t>(sizeof(saddr)));
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recvfrom(sock, buf, len, flgs | MSG_NOSIGNAL, (struct sockaddr*)&saddr.addr, fromlen);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret; // Do not report, sceNetInetRecvfrom will handle the error reporting

	if (from) {
		from->sa_family = saddr.addr.sa_family;
		memcpy(from->sa_data, saddr.addr.sa_data, sizeof(from->sa_data));
		from->sa_len = fromlen ? *fromlen : 0;
	}
	dbg.recv++;
	std::string msg = "recvfrom::DgramSocket " + ip2str(saddr.in.sin_addr) + ":" + std::to_string(ntohs(saddr.in.sin_port));
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	DEBUG_LOG(Log::sceNet, "PORT %u s(%lld/%lld) r(%lld,%lld)", ntohs(saddr.in.sin_port), dbg.sent, dbg.send, dbg.recv, dbg.read);
		// Return actual bytes copied (NOT padded to requested size)
	DEBUG_LOG(Log::sceNet, "recvfrom::DgramSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int DgramSocket::bind(SceNetInetSockaddr* name, int namelen) {
	SockAddrIN4 saddr{};
	// TODO: Should've created convertSockaddrPSP2Host (and Host2PSP too) function as it's being used pretty often, thus fixing a bug on it will be tedious when scattered all over the places
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	// Update socket debug metadata
	src.host = saddr.in;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	if (src.virt.vport == 0)
		src.virt.vport = htons(user_id.load());
	// Re-bind p2p sockets
	if (src.host.sin_port == htons(SCE_SIGN_PORT))
		saddr.in.sin_port = 0;

	INFO_LOG(Log::sceNet, "bind::DgramSocket: Family = %s, Address = %s, Port = %d, VPort = %d", inetSocketDomain2str(src.virt.family).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));

	// changeBlockingMode(sock, 0);
	int ret = ::bind(sock, (struct sockaddr*)&saddr.in, sizeof(saddr.in));
	return ret;
}
int DgramSocket::shutdown(int how) {
	if (IsP2P(0, dst.virt.addr.s_addr)) return Shutdown_Reliable(how);
	// sceNetInetShutdown routes a live virtual (non-local) connection to Shutdown_Reliable, which
	// sends the FIN; a call reaching this override is a local/loopback teardown of the real fd.
	INFO_LOG(Log::sceNet, "shutdown::DgramSocket(how=%d): state=%d (real)", how, (int)tcp_state);
	tcp_state = TCPState::Closed;
	return ::shutdown(sock, how);
}
void DgramSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) {
	(void)writeReady;
	if (readReady)
		*readReady = *readReady || has_pending_data();
}

// ============================================================================
// 
// ============================================================================
bool RawSocket::ProcessP2P(VirtualPacket&& v, VirtualSockAddr d)        { return Process_Reliable(std::move(v), d); }
int RawSocket::send(const char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Send_Reliable(buf, len, flags, nullptr, 0);
	VERBOSE_LOG(Log::sceNet, "send::RawSocket(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);

	std::string msg = "send::RawSocket " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, len, 386);
	
	int ret = ::send(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "send::RawSocket: Failed to send to local");
		return ret;
	}
	dbg.sent++;
	return ret;
}
int RawSocket::recv(char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Recv_Reliable(buf, len, flags, nullptr, nullptr);
	VERBOSE_LOG(Log::sceNet, "recv::RawSocket(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);
	const bool restoreBlocking = !nonblocking && (flags & PSP_NET_INET_MSG_DONTWAIT);
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recv(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "SOCK_PACKET recv: Failed to receive");
		return ret; //return ret;
	}

	std::string msg = "recv::RawSocket " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	WARN_LOG(Log::sceNet, "%d bytes received from (%s:%u);", 
		ret, ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port));
	return ret;
}
int RawSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	{ const sockaddr_in* _pd = reinterpret_cast<const sockaddr_in*>(to); u32 _da = to ? _pd->sin_addr.s_addr : dst.virt.addr.s_addr; u16 _dp = to ? _pd->sin_port : dst.virt.port; if (IsP2P(flags, _da) || _dp == htons(SCE_SIGN_PORT)) return Send_Reliable(buf, len, flags, to, tolen); }
	dbg.send++;
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);
	SockAddrIN4 saddr{};
	int dstlen = std::min(tolen > 0 ? tolen : 0, static_cast<int>(sizeof(saddr)));
	if (to) {
		saddr.addr.sa_family = to->sa_family;
		memcpy(saddr.addr.sa_data, to->sa_data, sizeof(to->sa_data));
	}
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(&saddr.addr);

	// sceNetInetSendto already routed peer-bound (port-3658) traffic to sendP2P; a call reaching
	// this override is a plain/local loopback send, so just hit the host socket. No per-call
	// non-blocking flip needed - a loopback UDP send doesn't block.

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::sendto(sock, buf, len, flgs, (struct sockaddr*)&saddr.addr, sizeof(sockaddr));
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret;
	dbg.sent++;
	DEBUG_LOG(Log::sceNet, "sendto::RawSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int RawSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	if (src.virt.port == htons(SCE_SIGN_PORT)) return Recv_Reliable(buf, len, flags, from, fromlen);
	// NOTICE_LOG(Log::sceNet, "ConnDgramSocket taking the Physical route.");
	SockAddrIN4 saddr{};
	if (fromlen)
		*fromlen = std::min((*fromlen) > 0 ? *fromlen : 0, static_cast<socklen_t>(sizeof(saddr)));
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recvfrom(sock, buf, len, flgs | MSG_NOSIGNAL, (struct sockaddr*)&saddr.addr, fromlen);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret; // Do not report, sceNetInetRecvfrom will handle the error reporting

	if (from) {
		from->sa_family = saddr.addr.sa_family;
		memcpy(from->sa_data, saddr.addr.sa_data, sizeof(from->sa_data));
		from->sa_len = fromlen ? *fromlen : 0;
	}
	dbg.recv++;
	std::string msg = "recvfrom::RawSocket " + ip2str(saddr.in.sin_addr) + ":" + std::to_string(ntohs(saddr.in.sin_port));
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	DEBUG_LOG(Log::sceNet, "PORT %u s(%lld/%lld) r(%lld,%lld)", ntohs(saddr.in.sin_port), dbg.sent, dbg.send, dbg.recv, dbg.read);
		// Return actual bytes copied (NOT padded to requested size)
	DEBUG_LOG(Log::sceNet, "recvfrom::RawSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int RawSocket::bind(SceNetInetSockaddr* name, int namelen) {
	SockAddrIN4 saddr{};
	// TODO: Should've created convertSockaddrPSP2Host (and Host2PSP too) function as it's being used pretty often, thus fixing a bug on it will be tedious when scattered all over the places
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	// Update socket debug metadata
	src.host = saddr.in;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	if (src.virt.vport == 0)
		src.virt.vport = htons(user_id.load());
	// Re-bind p2p sockets
	if (src.host.sin_port == htons(SCE_SIGN_PORT))
		saddr.in.sin_port = 0;

	INFO_LOG(Log::sceNet, "bind::RawSocket: Family = %s, Address = %s, Port = %d, VPort = %d", inetSocketDomain2str(src.virt.family).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));

	// changeBlockingMode(sock, 0);
	int ret = ::bind(sock, (struct sockaddr*)&saddr.in, sizeof(saddr.in));
	return ret;
}
void RawSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) { 
	if (readReady)
		*readReady = *readReady || has_pending_data(true) || has_pending_connection();
	if (writeReady)
		*writeReady = *writeReady || (tcp_state == TCPState::Established);
}

// ============================================================================
// 
// ============================================================================
bool RdmSocket::ProcessP2P(VirtualPacket&& v, VirtualSockAddr d)        { return Process_Reliable(std::move(v), d); }
int RdmSocket::send(const char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Send_Reliable(buf, len, flags, nullptr, 0);
	VERBOSE_LOG(Log::sceNet, "send::RdmSocket(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);

	std::string msg = "send::RdmSocket " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, len, 386);
	
	int ret = ::send(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "send::RdmSocket: Failed to send to local");
		return ret;
	}
	dbg.sent++;
	return ret;
}
int RdmSocket::recv(char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Recv_Reliable(buf, len, flags, nullptr, nullptr);
	VERBOSE_LOG(Log::sceNet, "recv::RdmSocket(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);
	const bool restoreBlocking = !nonblocking && (flags & PSP_NET_INET_MSG_DONTWAIT);
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recv(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "SOCK_PACKET recv: Failed to receive");
		return ret; //return ret;
	}

	std::string msg = "recv::RdmSocket " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	WARN_LOG(Log::sceNet, "%d bytes received from (%s:%u);", 
		ret, ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port));
	return ret;
}
int RdmSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	{ const sockaddr_in* _pd = reinterpret_cast<const sockaddr_in*>(to); u32 _da = to ? _pd->sin_addr.s_addr : dst.virt.addr.s_addr; u16 _dp = to ? _pd->sin_port : dst.virt.port; if (IsP2P(flags, _da) || _dp == htons(SCE_SIGN_PORT)) return Send_Reliable(buf, len, flags, to, tolen); }
	dbg.send++;
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);
	SockAddrIN4 saddr{};
	int dstlen = std::min(tolen > 0 ? tolen : 0, static_cast<int>(sizeof(saddr)));
	if (to) {
		saddr.addr.sa_family = to->sa_family;
		memcpy(saddr.addr.sa_data, to->sa_data, sizeof(to->sa_data));
	}
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(&saddr.addr);

	// sceNetInetSendto already routed peer-bound (port-3658) traffic to sendP2P; a call reaching
	// this override is a plain/local loopback send, so just hit the host socket. No per-call
	// non-blocking flip needed - a loopback UDP send doesn't block.

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::sendto(sock, buf, len, flgs, (struct sockaddr*)&saddr.addr, sizeof(sockaddr));
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret;
	dbg.sent++;
	DEBUG_LOG(Log::sceNet, "sendto::RdmSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int RdmSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	if (src.virt.port == htons(SCE_SIGN_PORT)) return Recv_Reliable(buf, len, flags, from, fromlen);
	// NOTICE_LOG(Log::sceNet, "ConnDgramSocket taking the Physical route.");
	SockAddrIN4 saddr{};
	if (fromlen)
		*fromlen = std::min((*fromlen) > 0 ? *fromlen : 0, static_cast<socklen_t>(sizeof(saddr)));
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recvfrom(sock, buf, len, flgs | MSG_NOSIGNAL, (struct sockaddr*)&saddr.addr, fromlen);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret; // Do not report, sceNetInetRecvfrom will handle the error reporting

	if (from) {
		from->sa_family = saddr.addr.sa_family;
		memcpy(from->sa_data, saddr.addr.sa_data, sizeof(from->sa_data));
		from->sa_len = fromlen ? *fromlen : 0;
	}
	dbg.recv++;
	std::string msg = "recvfrom::RdmSocket " + ip2str(saddr.in.sin_addr) + ":" + std::to_string(ntohs(saddr.in.sin_port));
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	DEBUG_LOG(Log::sceNet, "PORT %u s(%lld/%lld) r(%lld,%lld)", ntohs(saddr.in.sin_port), dbg.sent, dbg.send, dbg.recv, dbg.read);
		// Return actual bytes copied (NOT padded to requested size)
	DEBUG_LOG(Log::sceNet, "recvfrom::RdmSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int RdmSocket::bind(SceNetInetSockaddr* name, int namelen) {
	SockAddrIN4 saddr{};
	// TODO: Should've created convertSockaddrPSP2Host (and Host2PSP too) function as it's being used pretty often, thus fixing a bug on it will be tedious when scattered all over the places
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	// Update socket debug metadata
	src.host = saddr.in;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	if (src.virt.vport == 0)
		src.virt.vport = htons(user_id.load());
	// Re-bind p2p sockets
	if (src.host.sin_port == htons(SCE_SIGN_PORT))
		saddr.in.sin_port = 0;

	INFO_LOG(Log::sceNet, "bind::RdmSocket: Family = %s, Address = %s, Port = %d, VPort = %d", inetSocketDomain2str(src.virt.family).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));

	// changeBlockingMode(sock, 0);
	int ret = ::bind(sock, (struct sockaddr*)&saddr.in, sizeof(saddr.in));
	return ret;
}
void RdmSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) { 
	if (readReady)
		*readReady = *readReady || has_pending_data(true) || has_pending_connection();
	if (writeReady)
		*writeReady = *writeReady || (tcp_state == TCPState::Established);
}

// ============================================================================
// 
// ============================================================================
bool SeqpacketSocket::ProcessP2P(VirtualPacket&& v, VirtualSockAddr d)  { return Process_Reliable(std::move(v), d); }
int SeqpacketSocket::send(const char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Send_Reliable(buf, len, flags, nullptr, 0);
	VERBOSE_LOG(Log::sceNet, "send::SeqpacketSocket(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);

	std::string msg = "send::SeqpacketSocket " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, len, 386);
	
	int ret = ::send(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "send::SeqpacketSocket: Failed to send to local");
		return ret;
	}
	dbg.sent++;
	return ret;
}
int SeqpacketSocket::recv(char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Recv_Reliable(buf, len, flags, nullptr, nullptr);
	VERBOSE_LOG(Log::sceNet, "recv::SeqpacketSocket(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);
	const bool restoreBlocking = !nonblocking && (flags & PSP_NET_INET_MSG_DONTWAIT);
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recv(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "SOCK_PACKET recv: Failed to receive");
		return ret; //return ret;
	}

	std::string msg = "recv::SeqpacketSocket " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	WARN_LOG(Log::sceNet, "%d bytes received from (%s:%u);", 
		ret, ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port));
	return ret;
}
int SeqpacketSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	{ const sockaddr_in* _pd = reinterpret_cast<const sockaddr_in*>(to); u32 _da = to ? _pd->sin_addr.s_addr : dst.virt.addr.s_addr; u16 _dp = to ? _pd->sin_port : dst.virt.port; if (IsP2P(flags, _da) || _dp == htons(SCE_SIGN_PORT)) return Send_Reliable(buf, len, flags, to, tolen); }
	dbg.send++;
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);
	SockAddrIN4 saddr{};
	int dstlen = std::min(tolen > 0 ? tolen : 0, static_cast<int>(sizeof(saddr)));
	if (to) {
		saddr.addr.sa_family = to->sa_family;
		memcpy(saddr.addr.sa_data, to->sa_data, sizeof(to->sa_data));
	}
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(&saddr.addr);

	// sceNetInetSendto already routed peer-bound (port-3658) traffic to sendP2P; a call reaching
	// this override is a plain/local loopback send, so just hit the host socket. No per-call
	// non-blocking flip needed - a loopback UDP send doesn't block.

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::sendto(sock, buf, len, flgs, (struct sockaddr*)&saddr.addr, sizeof(sockaddr));
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret;
	dbg.sent++;
	DEBUG_LOG(Log::sceNet, "sendto::SeqpacketSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int SeqpacketSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	if (src.virt.port == htons(SCE_SIGN_PORT)) return Recv_Reliable(buf, len, flags, from, fromlen);
	// NOTICE_LOG(Log::sceNet, "ConnDgramSocket taking the Physical route.");
	SockAddrIN4 saddr{};
	if (fromlen)
		*fromlen = std::min((*fromlen) > 0 ? *fromlen : 0, static_cast<socklen_t>(sizeof(saddr)));
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recvfrom(sock, buf, len, flgs | MSG_NOSIGNAL, (struct sockaddr*)&saddr.addr, fromlen);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret; // Do not report, sceNetInetRecvfrom will handle the error reporting

	if (from) {
		from->sa_family = saddr.addr.sa_family;
		memcpy(from->sa_data, saddr.addr.sa_data, sizeof(from->sa_data));
		from->sa_len = fromlen ? *fromlen : 0;
	}
	dbg.recv++;
	std::string msg = "recvfrom::SeqpacketSocket " + ip2str(saddr.in.sin_addr) + ":" + std::to_string(ntohs(saddr.in.sin_port));
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	DEBUG_LOG(Log::sceNet, "PORT %u s(%lld/%lld) r(%lld,%lld)", ntohs(saddr.in.sin_port), dbg.sent, dbg.send, dbg.recv, dbg.read);
		// Return actual bytes copied (NOT padded to requested size)
	DEBUG_LOG(Log::sceNet, "recvfrom::SeqpacketSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int SeqpacketSocket::connect(SceNetInetSockaddr* name, int namelen) {
	{ const sockaddr_in* _pd = reinterpret_cast<const sockaddr_in*>(name); if (IsP2P(0, _pd->sin_addr.s_addr)) return Connect_Reliable(name, namelen); }
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(name);
	// Host Order
	auto _vport = (_dest->sin_zero[0] << 8) | _dest->sin_zero[1];
	INFO_LOG(Log::sceNet, "connect::SeqpacketSocket(%s:%u|%u, %d): state=%d", ip2str(_dest->sin_addr).c_str(), ntohs(_dest->sin_port), _vport, namelen, (int)tcp_state);

	// The remote branch below validates against the state from BEFORE this call
	// overwrites it - otherwise the SynSent assignment here makes that check
	// always fail with EISCONN on the first connect to a non-local peer.
	TCPState prior_state = tcp_state;

	tcp_state = TCPState::SynSent;
	rx_seq = 0;
	tx_seq = 0;

	// Store connected socket
	dst.host.sin_family = AF_INET;
	dst.host.sin_addr.s_addr = _dest->sin_addr.s_addr;
	if (isLocalTarget(dst.host.sin_addr.s_addr))
		dst.host.sin_addr.s_addr = netInfo.localAddr.load();
	// Flip PSP port/vports
	dst.virt.port = _dest->sin_port;
	dst.virt.vport = htons(_vport);

	INFO_LOG(Log::sceNet, "connect::SeqpacketSocket: Connecting to %s:%u on vport %u",
		ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port), ntohs(dst.virt.vport));

	int ret = ::connect(sock, reinterpret_cast<struct sockaddr*>(&dst.host), sizeof(sockaddr_in));

	if (socket_errno == EAGAIN || socket_errno == EINPROGRESS) {
		// Cache the socket information
		SockAddrIN4 saddr{};
		saddr.addr.sa_family = name->sa_family;
		int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
		name->sa_len = len;
		memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

		getsockname(sock, (sockaddr*)&saddr, (socklen_t*)&len);
		this->src.host.sin_family = saddr.in.sin_family;
		this->src.virt.addr = saddr.in.sin_addr;
		this->src.virt.port = saddr.in.sin_port; // Adopt the ephemeral port
		this->src.virt.vport = htons(_vport); // Adopt the vport as vport
		// getsockname resets the inet last error, so we need to swap it back
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EAGAIN);
#else
		socket_errno = EINPROGRESS;
#endif
	}
	return ret;  // Non-blocking: game will check connection status later
}
int SeqpacketSocket::listen(int backlog) {
	// sceNetInetListen sets the virtual Listening state/backlog; this just opens the real backlog.
	VERBOSE_LOG(Log::sceNet, "listen::SeqpacketSocket(%d): state=%d", backlog, (int)tcp_state);
	int ret = ::listen(sock, backlog);
	if (ret < 0)
		return ret;
	this->tcp_state = TCPState::Listening;
	this->backlog = (backlog == PSP_NET_INET_SOMAXCONN ? SOMAXCONN : backlog);
	INFO_LOG(Log::sceNet, "listen::SeqpacketSocket: port %d now accepting %d connections", ntohs(src.virt.port), this->backlog);
	return ret;
}
int SeqpacketSocket::accept(sockaddr* addr, socklen_t* addrlen) {
	// sceNetInetAccept promotes a pending virtual (relayed) SYN through Accept_Reliable; a call
	// reaching this override has no pending virtual connection, so it's a real host accept.
	INFO_LOG(Log::sceNet, "accept::SeqpacketSocket(%s:%u, %d): state=%d (real)", ip2str(this->src.virt.addr).c_str(), ntohs(this->src.virt.port), addrlen ? static_cast<int>(*addrlen) : 0, (int)tcp_state);

	int new_socket_idx = -1;
	int ret = ::accept(sock, addr, addrlen);
	if (ret < 0)
		return ret;

	InetSocket* new_sock = g_socketManager.AdoptSocket(&new_socket_idx, ret, this);
	memcpy(&new_sock->src.host, &src.host, std::min((size_t)*addrlen, sizeof(sockaddr_in)));

	// Copy metadata from listening socket to new socket
	new_sock->src.host = this->src.host;

	new_sock->tcp_state = TCPState::Established;
	// Store connected peer
	memcpy(&new_sock->dst.host, addr, std::min((size_t)*addrlen, sizeof(sockaddr_in)));
	new_sock->dst.virt.vport = src.virt.vport;

	new_sock->state = SocketState::UsedNetInet;
	INFO_LOG(Log::sceNet, "accept::SeqpacketSocket: Accepted connection on listening socket from %s:%u on %s:%u (vport=%u), created socket %d",
		ip2str(new_sock->dst.virt.addr.s_addr).c_str(), ntohs(new_sock->dst.virt.port),
		ip2str(new_sock->src.virt.addr.s_addr).c_str(), ntohs(new_sock->src.virt.port), ntohs(new_sock->src.virt.vport),
		new_socket_idx);
	return new_socket_idx;
}
int SeqpacketSocket::bind(SceNetInetSockaddr* name, int namelen) {
	SockAddrIN4 saddr{};
	// TODO: Should've created convertSockaddrPSP2Host (and Host2PSP too) function as it's being used pretty often, thus fixing a bug on it will be tedious when scattered all over the places
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	// Update socket debug metadata
	src.host = saddr.in;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	if (src.virt.vport == 0)
		src.virt.vport = htons(user_id.load());
	// Re-bind p2p sockets
	if (src.host.sin_port == htons(SCE_SIGN_PORT))
		saddr.in.sin_port = 0;

	INFO_LOG(Log::sceNet, "bind::SeqpacketSocket: Family = %s, Address = %s, Port = %d, VPort = %d", inetSocketDomain2str(src.virt.family).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));

	// changeBlockingMode(sock, 0);
	int ret = ::bind(sock, (struct sockaddr*)&saddr.in, sizeof(saddr.in));
	return ret;
}
int SeqpacketSocket::shutdown(int how) {
	if (IsP2P(0, dst.virt.addr.s_addr)) return Shutdown_Reliable(how);
	// sceNetInetShutdown routes a live virtual (non-local) connection to Shutdown_Reliable, which
	// sends the FIN; a call reaching this override is a local/loopback teardown of the real fd.
	INFO_LOG(Log::sceNet, "shutdown::SeqpacketSocket(how=%d): state=%d (real)", how, (int)tcp_state);
	tcp_state = TCPState::Closed;
	return ::shutdown(sock, how);
}
void SeqpacketSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) { 
	if (readReady)
		*readReady = *readReady || has_pending_data(true) || has_pending_connection();
	if (writeReady)
		*writeReady = *writeReady || (tcp_state == TCPState::Established);
}

// ============================================================================
// 
// ============================================================================
bool DccpSocket::ProcessP2P(VirtualPacket&& v, VirtualSockAddr d)       { return Process_Unreliable(std::move(v), d); }
int DccpSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	{ const sockaddr_in* _pd = reinterpret_cast<const sockaddr_in*>(to); u32 _da = to ? _pd->sin_addr.s_addr : dst.virt.addr.s_addr; u16 _dp = to ? _pd->sin_port : dst.virt.port; if (IsP2P(flags, _da) || _dp == htons(SCE_SIGN_PORT)) return Send_Unreliable(buf, len, flags, to, tolen); }
	dbg.send++;
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);
	SockAddrIN4 saddr{};
	int dstlen = std::min(tolen > 0 ? tolen : 0, static_cast<int>(sizeof(saddr)));
	if (to) {
		saddr.addr.sa_family = to->sa_family;
		memcpy(saddr.addr.sa_data, to->sa_data, sizeof(to->sa_data));
	}
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(&saddr.addr);

	// sceNetInetSendto already routed peer-bound (port-3658) traffic to sendP2P; a call reaching
	// this override is a plain/local loopback send, so just hit the host socket. No per-call
	// non-blocking flip needed - a loopback UDP send doesn't block.

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::sendto(sock, buf, len, flgs, (struct sockaddr*)&saddr.addr, sizeof(sockaddr));
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret;
	dbg.sent++;
	DEBUG_LOG(Log::sceNet, "sendto::DccpSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int DccpSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	if (src.virt.port == htons(SCE_SIGN_PORT)) return Recv_Unrealiable(buf, len, flags, from, fromlen);
	// NOTICE_LOG(Log::sceNet, "ConnDgramSocket taking the Physical route.");
	SockAddrIN4 saddr{};
	if (fromlen)
		*fromlen = std::min((*fromlen) > 0 ? *fromlen : 0, static_cast<socklen_t>(sizeof(saddr)));
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recvfrom(sock, buf, len, flgs | MSG_NOSIGNAL, (struct sockaddr*)&saddr.addr, fromlen);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret; // Do not report, sceNetInetRecvfrom will handle the error reporting

	if (from) {
		from->sa_family = saddr.addr.sa_family;
		memcpy(from->sa_data, saddr.addr.sa_data, sizeof(from->sa_data));
		from->sa_len = fromlen ? *fromlen : 0;
	}
	dbg.recv++;
	std::string msg = "recvfrom::DccpSocket " + ip2str(saddr.in.sin_addr) + ":" + std::to_string(ntohs(saddr.in.sin_port));
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	DEBUG_LOG(Log::sceNet, "PORT %u s(%lld/%lld) r(%lld,%lld)", ntohs(saddr.in.sin_port), dbg.sent, dbg.send, dbg.recv, dbg.read);
		// Return actual bytes copied (NOT padded to requested size)
	DEBUG_LOG(Log::sceNet, "recvfrom::DccpSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int DccpSocket::bind(SceNetInetSockaddr* name, int namelen) {
	SockAddrIN4 saddr{};
	// TODO: Should've created convertSockaddrPSP2Host (and Host2PSP too) function as it's being used pretty often, thus fixing a bug on it will be tedious when scattered all over the places
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	// Update socket debug metadata
	src.host = saddr.in;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	if (src.virt.vport == 0)
		src.virt.vport = htons(user_id.load());
	// Re-bind p2p sockets
	if (src.host.sin_port == htons(SCE_SIGN_PORT))
		saddr.in.sin_port = 0;

	INFO_LOG(Log::sceNet, "bind::ccpSocket: Family = %s, Address = %s, Port = %d, VPort = %d", inetSocketDomain2str(src.virt.family).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));

	// changeBlockingMode(sock, 0);
	int ret = ::bind(sock, (struct sockaddr*)&saddr.in, sizeof(saddr.in));
	return ret;
}
int DccpSocket::shutdown(int how) {
	if (IsP2P(0, dst.virt.addr.s_addr)) return Shutdown_Reliable(how);
	// sceNetInetShutdown routes a live virtual (non-local) connection to Shutdown_Reliable, which
	// sends the FIN; a call reaching this override is a local/loopback teardown of the real fd.
	INFO_LOG(Log::sceNet, "shutdown::DccpSocket(how=%d): state=%d (real)", how, (int)tcp_state);
	tcp_state = TCPState::Closed;
	return ::shutdown(sock, how);
}
void DccpSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) {
	(void)writeReady;
	if (readReady)
		*readReady = *readReady || has_pending_data();
}

// ============================================================================
// Standard P2P Comm Channel (UDP)
// ============================================================================
bool ConnDgramSocket::ProcessP2P(VirtualPacket&& v, VirtualSockAddr d)  { return Process_Unreliable(std::move(v), d); }
int ConnDgramSocket::sendto(const char* buf, int len, int flags, const SceNetInetSockaddr* to, int tolen) {
	{ const sockaddr_in* _pd = reinterpret_cast<const sockaddr_in*>(to); u32 _da = to ? _pd->sin_addr.s_addr : dst.virt.addr.s_addr; u16 _dp = to ? _pd->sin_port : dst.virt.port; if (IsP2P(flags, _da) || _dp == htons(SCE_SIGN_PORT)) return Send_Unreliable(buf, len, flags, to, tolen); }
	dbg.send++;
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);
	SockAddrIN4 saddr{};
	int dstlen = std::min(tolen > 0 ? tolen : 0, static_cast<int>(sizeof(saddr)));
	if (to) {
		saddr.addr.sa_family = to->sa_family;
		memcpy(saddr.addr.sa_data, to->sa_data, sizeof(to->sa_data));
	}
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(&saddr.addr);

	// sceNetInetSendto already routed peer-bound (port-3658) traffic to sendP2P; a call reaching
	// this override is a plain/local loopback send, so just hit the host socket. No per-call
	// non-blocking flip needed - a loopback UDP send doesn't block.

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::sendto(sock, buf, len, flgs, (struct sockaddr*)&saddr.addr, sizeof(sockaddr));
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret;
	dbg.sent++;
	DEBUG_LOG(Log::sceNet, "sendto::ConnDgramSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int ConnDgramSocket::recvfrom(char* buf, int len, int flags, SceNetInetSockaddr* from, socklen_t* fromlen) {
	if (src.virt.port == htons(SCE_SIGN_PORT)) return Recv_Unrealiable(buf, len, flags, from, fromlen);
	// NOTICE_LOG(Log::sceNet, "ConnDgramSocket taking the Physical route.");
	SockAddrIN4 saddr{};
	if (fromlen)
		*fromlen = std::min((*fromlen) > 0 ? *fromlen : 0, static_cast<socklen_t>(sizeof(saddr)));
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);

	const bool dontwait = nonblocking || (flags & PSP_NET_INET_MSG_DONTWAIT) != 0;
	const bool restoreBlocking = dontwait && !nonblocking;
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recvfrom(sock, buf, len, flgs | MSG_NOSIGNAL, (struct sockaddr*)&saddr.addr, fromlen);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0)
		return ret; // Do not report, sceNetInetRecvfrom will handle the error reporting

	if (from) {
		from->sa_family = saddr.addr.sa_family;
		memcpy(from->sa_data, saddr.addr.sa_data, sizeof(from->sa_data));
		from->sa_len = fromlen ? *fromlen : 0;
	}
	dbg.recv++;
	std::string msg = "recvfrom::ConnDgramSocket " + ip2str(saddr.in.sin_addr) + ":" + std::to_string(ntohs(saddr.in.sin_port));
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	DEBUG_LOG(Log::sceNet, "PORT %u s(%lld/%lld) r(%lld,%lld)", ntohs(saddr.in.sin_port), dbg.sent, dbg.send, dbg.recv, dbg.read);
		// Return actual bytes copied (NOT padded to requested size)
	DEBUG_LOG(Log::sceNet, "recvfrom::ConnDgramSocket: Address = %s, Port = %d", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	return ret;
}
int ConnDgramSocket::bind(SceNetInetSockaddr* name, int namelen) {
	SockAddrIN4 saddr{};
	// TODO: Should've created convertSockaddrPSP2Host (and Host2PSP too) function as it's being used pretty often, thus fixing a bug on it will be tedious when scattered all over the places
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	// Update socket debug metadata
	src.host = saddr.in;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	if (src.virt.vport == 0)
		src.virt.vport = htons(user_id.load());
	// Re-bind p2p sockets
	if (src.host.sin_port == htons(SCE_SIGN_PORT))
		saddr.in.sin_port = 0;

	INFO_LOG(Log::sceNet, "bind::ConnDgramSocket: Family = %s, Address = %s, Port = %d, VPort = %d", inetSocketDomain2str(src.virt.family).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));

	// changeBlockingMode(sock, 0);
	int ret = ::bind(sock, (struct sockaddr*)&saddr.in, sizeof(saddr.in));
	return ret;
}
void ConnDgramSocket::select(bool* readReady, bool* writeReady, bool* exceptReady) {
	(void)writeReady;
	if (readReady)
		*readReady = *readReady || has_pending_data();
}

// ============================================================================
// TCP Virtual Socket with UPnP transmission capabilities
// Commonly used in peer-to-peer networking for lossless sequential packets
// ============================================================================
bool StreamSocket2::ProcessP2P(VirtualPacket&& v, VirtualSockAddr d)     { return Process_Reliable(std::move(v), d); }
int StreamSocket2::send(const char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Send_Reliable(buf, len, (p2ps_tcp_flags::PSH | p2ps_tcp_flags::TCP), nullptr, 0);
	VERBOSE_LOG(Log::sceNet, "send::StreamSocket2(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);

	std::string msg = "send::StreamSocket2 " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, len, 386);
	
	int ret = ::send(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "send::StreamSocket2: Failed to send to local");
		return ret;
	}
	dbg.sent++;
	return ret;
}
int StreamSocket2::recv(char* buf, int len, int flags) {
	if (IsP2P(flags, dst.virt.addr.s_addr)) return Recv_Reliable(buf, len, flags, nullptr, nullptr);
	VERBOSE_LOG(Log::sceNet, "recv::StreamSocket2(buf, %d, %d): state=%d", len, flags, (int)tcp_state);

	// int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	int flgs = convertMSGFlagsPSP2Host(flags);
	const bool restoreBlocking = !nonblocking && (flags & PSP_NET_INET_MSG_DONTWAIT);
	if (restoreBlocking) changeBlockingMode(sock, 1);
	int ret = ::recv(sock, buf, len, flgs | MSG_NOSIGNAL);
	if (restoreBlocking) changeBlockingMode(sock, 0);
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "SOCK_PACKET recv: Failed to receive");
		return ret; //return ret;
	}

	std::string msg = "recv::StreamSocket2 " + ip2str(dst.virt.addr.s_addr) + ":" + std::to_string(ntohs(dst.virt.port)) + 
	"[" + std::to_string(ntohs(dst.virt.vport)) + "] (" + std::to_string(dbg.send) + ", " + 
	std::to_string(dbg.recv) + "/" + std::to_string(dbg.read) + ")";
	INFO_HEXLOG(Log::sceNet, msg.c_str(), buf, ret, 386);

	WARN_LOG(Log::sceNet, "%d bytes received from (%s:%u);", 
		ret, ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port));
	return ret;
}
int StreamSocket2::connect(SceNetInetSockaddr* name, int namelen) {
	{ const sockaddr_in* _pd = reinterpret_cast<const sockaddr_in*>(name); if (IsP2P(0, _pd->sin_addr.s_addr)) return Connect_Reliable(name, namelen); }
	const sockaddr_in* _dest = reinterpret_cast<const sockaddr_in*>(name);
	// Host Order
	auto _vport = (_dest->sin_zero[0] << 8) | _dest->sin_zero[1];
	INFO_LOG(Log::sceNet, "connect::StreamSocket2(%s:%u|%u, %d): state=%d", ip2str(_dest->sin_addr).c_str(), ntohs(_dest->sin_port), _vport, namelen, (int)tcp_state);

	// The remote branch below validates against the state from BEFORE this call
	// overwrites it - otherwise the SynSent assignment here makes that check
	// always fail with EISCONN on the first connect to a non-local peer.
	TCPState prior_state = tcp_state;

	tcp_state = TCPState::SynSent;
	rx_seq = 0;
	tx_seq = 0;

	// Store connected socket
	dst.host.sin_family = AF_INET;
	dst.host.sin_addr.s_addr = _dest->sin_addr.s_addr;
	if (isLocalTarget(dst.host.sin_addr.s_addr))
		dst.host.sin_addr.s_addr = netInfo.localAddr.load();
	// Flip PSP port/vports
	dst.virt.port = _dest->sin_port;
	dst.virt.vport = htons(_vport);

	INFO_LOG(Log::sceNet, "connect::StreamSocket2: Connecting to %s:%u on vport %u",
		ip2str(dst.virt.addr.s_addr).c_str(), ntohs(dst.virt.port), ntohs(dst.virt.vport));

	int ret = ::connect(sock, reinterpret_cast<struct sockaddr*>(&dst.host), sizeof(sockaddr_in));

	if (socket_errno == EAGAIN || socket_errno == EINPROGRESS) {
		// Cache the socket information
		SockAddrIN4 saddr{};
		saddr.addr.sa_family = name->sa_family;
		int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
		name->sa_len = len;
		memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

		getsockname(sock, (sockaddr*)&saddr, (socklen_t*)&len);
		this->src.host.sin_family = saddr.in.sin_family;
		this->src.virt.addr = saddr.in.sin_addr;
		this->src.virt.port = saddr.in.sin_port; // Adopt the ephemeral port
		this->src.virt.vport = htons(_vport); // Adopt the vport as vport
		// getsockname resets the inet last error, so we need to swap it back
#if PPSSPP_PLATFORM(WINDOWS)
		SetLastError(EAGAIN);
#else
		socket_errno = EINPROGRESS;
#endif
	}
	return ret;  // Non-blocking: game will check connection status later
}
int StreamSocket2::listen(int backlog) {
	// sceNetInetListen sets the virtual Listening state/backlog; this just opens the real backlog.
	VERBOSE_LOG(Log::sceNet, "listen::StreamSocket2(%d): state=%d", backlog, (int)tcp_state);
	int ret = ::listen(sock, backlog);
	if (ret < 0)
		return ret;
	this->tcp_state = TCPState::Listening;
	this->backlog = (backlog == PSP_NET_INET_SOMAXCONN ? SOMAXCONN : backlog);
	INFO_LOG(Log::sceNet, "listen::StreamSocket2: port %d now accepting %d connections", ntohs(src.virt.port), this->backlog);
	return ret;
}
int StreamSocket2::accept(sockaddr* addr, socklen_t* addrlen) {
	// sceNetInetAccept promotes a pending virtual (relayed) SYN through Accept_Reliable; a call
	// reaching this override has no pending virtual connection, so it's a real host accept.
	INFO_LOG(Log::sceNet, "accept::StreamSocket2(%s:%u, %d): state=%d (real)", ip2str(this->src.virt.addr).c_str(), ntohs(this->src.virt.port), addrlen ? static_cast<int>(*addrlen) : 0, (int)tcp_state);

	int new_socket_idx = -1;
	int ret = ::accept(sock, addr, addrlen);
	if (ret < 0)
		return ret;

	InetSocket* new_sock = g_socketManager.AdoptSocket(&new_socket_idx, ret, this);
	memcpy(&new_sock->src.host, &src.host, std::min((size_t)*addrlen, sizeof(sockaddr_in)));

	// Copy metadata from listening socket to new socket
	new_sock->src.host = this->src.host;

	new_sock->tcp_state = TCPState::Established;
	// Store connected peer
	memcpy(&new_sock->dst.host, addr, std::min((size_t)*addrlen, sizeof(sockaddr_in)));
	new_sock->dst.virt.vport = src.virt.vport;

	new_sock->state = SocketState::UsedNetInet;
	INFO_LOG(Log::sceNet, "accept::StreamSocket2: Accepted connection on listening socket from %s:%u on %s:%u (vport=%u), created socket %d",
		ip2str(new_sock->dst.virt.addr.s_addr).c_str(), ntohs(new_sock->dst.virt.port),
		ip2str(new_sock->src.virt.addr.s_addr).c_str(), ntohs(new_sock->src.virt.port), ntohs(new_sock->src.virt.vport),
		new_socket_idx);
	return new_socket_idx;
}
int StreamSocket2::bind(SceNetInetSockaddr* name, int namelen) {
	SockAddrIN4 saddr{};
	// TODO: Should've created convertSockaddrPSP2Host (and Host2PSP too) function as it's being used pretty often, thus fixing a bug on it will be tedious when scattered all over the places
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(namelen > 0 ? namelen : 0, static_cast<int>(sizeof(saddr)));
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	// Update socket debug metadata
	src.host = saddr.in;
	src.host.sin_addr.s_addr = netInfo.localAddr.load();
	if (src.virt.vport == 0)
		src.virt.vport = htons(user_id.load());
	// Re-bind p2p sockets
	if (src.host.sin_port == htons(SCE_SIGN_PORT))
		saddr.in.sin_port = 0;

	INFO_LOG(Log::sceNet, "bind::StreamSocket2: Family = %s, Address = %s, Port = %d, VPort = %d", inetSocketDomain2str(src.virt.family).c_str(), ip2str(src.virt.addr).c_str(), ntohs(src.virt.port), ntohs(src.virt.vport));

	// changeBlockingMode(sock, 0);
	int ret = ::bind(sock, (struct sockaddr*)&saddr.in, sizeof(saddr.in));
	return ret;
}
int StreamSocket2::shutdown(int how) {
	if (IsP2P(0, dst.virt.addr.s_addr)) return Shutdown_Reliable(how);
	// sceNetInetShutdown routes a live virtual (non-local) connection to Shutdown_Reliable, which
	// sends the FIN; a call reaching this override is a local/loopback teardown of the real fd.
	INFO_LOG(Log::sceNet, "shutdown::StreamSocket2(how=%d): state=%d (real)", how, (int)tcp_state);
	tcp_state = TCPState::Closed;
	return ::shutdown(sock, how);
}
void StreamSocket2::select(bool* readReady, bool* writeReady, bool* exceptReady) { 
	if (readReady)
		*readReady = *readReady || has_pending_data(true) || has_pending_connection();
	if (writeReady)
		*writeReady = *writeReady || (tcp_state == TCPState::Established);
}