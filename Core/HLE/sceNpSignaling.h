// Copyright (c) 2022- PPSSPP Project.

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
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "NpTypes.h"
#include "Np2Types.h"
#include "Core/HLE/NpMatching2Cache.h"
#include "Core/HLE/sceNetInet.h"
#include "Core/HLE/SocketManager.h"
#include "Core/Net/NpSigNat.h"
#include "Core/Util/BlockAllocator.h"

#define SCE_SIGNALING_OKAY									0x00000000

extern SceUID signalingThreadId;
extern SceUID signalingEchoThreadId;

/* DOCUMENTATION
SOCKETS:
	PSP_NET_INET_SOCK_DCCP is a real socket that has NAT Punchthrough enabled, performing send/recv on packed data
	PSP_NET_INET_SOCK_CONN_DGRAM are virtualized UDP sockets the game sets up for it's own internal communications. All games seem to use 1 of these.
	PSP_NET_INET_SOCK_STREAM2 are virtualized TCP sockets packed over P2P. Not all games use these, but PSP2i uses them heavily
PROCESS:
	SOCK_DCCP needs to ping-pong the UPnP server to keep the NAT open, and give players a way in without port forwarding
	CONN_DGRAM needs to pack a header to determine the vport destination?
*/

struct SceSignalingMemoryStat {
	int npMemSize;     // Memory allocated by the NP utility. Pool Size?
	int npMaxMemSize;  // Maximum memory used by the NP utility.
	int npFreeMemSize; // Free memory available to use by the NP utility.
	u32 priority;
};

// One address a peer might be reached on (the firmware's 0x24-byte candidate node).
struct NpSigCandidate {
	// 1 its own address, 2 one a ping came from, 3 what a server sees it as, 4 UPnP.
	u32 type = 0;
	// Network order.
	u32 addr = 0;
	// Host order.
	u16 port = 0;
	// Where its pong says our ping came from: us, as that address sees us.
	u32 mappedAddr = 0;
	u16 mappedPort = 0;
	bool replied = false;
	// A better kind of address has answered.
	bool disabled = false;
	u32 rtt = 0;
	u8 probes = 0;
	u8 replies = 0;
	// The socket it is pinged from, null until the first ping (+0x1c), and the real port
	// that socket stands for, host order (+0x20).
	InetSocket *sock = nullptr;
	u16 localPort = 0;
};

struct SceSignalingPeer
{
	SceNpSignalingState sig_status = SCE_NP_SIGNALING_EVENT_DEAD;
	SceNpSignalingConnectionState conn_status = SCE_NP_SIGNALING_CONN_STATUS_INACTIVE;
	// Network Order NAT bypass address for this Peer
	u32 addr = 0;
	// Host Order NAT bypass port for this Peer
	u16 port = 0;

	// Network Order address the Peer sees us as
	u32 mapped_addr = 0;
	// Host Order port the Peer sees us as
	u16 mapped_port = 0;

	// NAT type the Peer reported for itself (offer tag 0x14, conn+0x118). The firmware stores
	// it and never loads it, and no signaling decision here reads it either; the game is
	// told it.
	u8 nat_type = 0;

	// For handler
	std::chrono::steady_clock::time_point time_last_msg_recvd = std::chrono::steady_clock::now();
	bool self = false;
	SceNpId npid{};

	// Signaling
	u32 conn_id = 0;
	// The peer has sent Activate.
	bool op_activated = false;
	bool rejected = false;

	// Where the handshake is (the firmware's conn+8): 0 dead, 1 new, 5 offer sent, 6 offer
	// acknowledged, 7 probing, 8 choice sent, 9 choice acknowledged, 10 established.
	u32 state = 0;
	u32 flags = 0;
	// The connection ids the two sides put in every message and packet. 0 is "not known yet".
	u16 wire_id = 0;
	u16 peer_wire_id = 0;
	u8 peer_key[16]{};
	// The wire revision the peer's offer named, 0 for none (a PSP, or a build before 2.0).
	u32 peer_wire_revision = 0;
	// The relayed message the peer has yet to acknowledge.
	u32 pending_txid = 0;
	// The peer's addresses, from its offer.
	std::vector<NpSigCandidate> candidates;
	// Microseconds on the steady clock. 0 is "not running".
	u64 budget_deadline = 0;
	u64 deadline = 0;
	u64 next_tick = 0;

	// The socket pair a console behind a type-3 NAT opens for each connection (np_matching2
	// FUN_00027f2c): a type-2 socket on a port of its own, which asks the server where that
	// port is seen (conn+0x124), and a type-6 socket on the same port, vport 0xFFFE, which
	// pings the peer's type-3 addresses (conn+0x128). pair_port is that port, host order
	// (conn+0x12c).
	InetSocket *pair_dgram = nullptr;
	InetSocket *pair_sock = nullptr;
	u16 pair_port = 0;
	// Where the server saw the pair's port (conn+0x12e). 0 with no answer, or none asked for.
	u32 pair_mapped_addr = 0;
	u16 pair_mapped_port = 0;
	// The server's ping from the pair: how many went, on the firmware's STUN schedule.
	u8 stun_sends = 0;
	// The socket the connection settled on and the real port behind it (conn+0x130, +0x134).
	// That port is the peer's mapped port in the kernel registry.
	InetSocket *sock = nullptr;
	u16 local_port = 0;
	// The log has said what this peer's pong showed of our NAT.
	bool nat_noted = false;

	// Matching2
	SceNpMatching2RoomId room_id = 0;
	SceNpMatching2RoomMemberId member_id = 0;
	// Room and member the game was last told Established for.
	SceNpMatching2RoomId established_room_id = 0;
	SceNpMatching2RoomMemberId established_member_id = 0;

	// Stats
	u64 last_rtts[6] = {};
	std::size_t rtt_counters = 0;
	u32 rtt = 0;
	u32 pings_sent = 1, lost_pings = 0;
	u32 packet_loss = 0;
};

// A room message that is the signaling system's own (NpRoomMessageKind::Signaling). The game
// never hears of it.
int sceNpSignalingReceiveRelay(const NpRoomMessageInfo &info);

int sceNpSignalingInit(int threadStackSize, u32 theadPriority);
int sceNpSignalingStop();
int sceNpSignalingTerm();

int sceNpSignalingGetConnectionFromNpId(u32 ctxId, SceNpId npId, u32 conn_id);

void __NpSignalingInit();
void __NpSignalingShutdown();

int __StartSignalingThread(int threadStackSize, u32 priority);
int __StartSignalingEchoThread(u32 priority);
bool sceNpSignalingIsPeerAddress(np_in_addr_t peer_addr);

// Whether a room's signaling option parameter has us connect to one of its members. The
// firmware runs this over every member whenever the room changes: on create and join, when a
// member joins or leaves, when the owner changes and when the parameter is updated
// (np_matching2.prx FUN_00026168).
//  - mesh: everyone connects to everyone.
//  - star: only connections to or from the hub, which is the owner when none is named.
//  - anything else: no connections.
bool sceNpSignalingPolicyConnects(const SceNpMatching2SignalingOptions &options, SceNpMatching2RoomMemberId myMemberId, SceNpMatching2RoomMemberId ownerMemberId, SceNpMatching2RoomMemberId memberId);

void Register_sceNpSignaling();

// ---- The signaling agent ----

// Used for things like 10s
using namespace std::chrono_literals;

namespace net {
	struct NpSigRelay;

	// The one signaling agent, whichever server was signed in to. It speaks the firmware's
	// signaling to other players; what a server needs of the signaling socket is behind
	// NPAuthAgent (SignalingServer / SignalingPing / SignalingPong), and how a relayed message
	// travels is the matching backend's business.
	class SIGAgent {
	public:
		SIGAgent();
		~SIGAgent();

		// The server's UDP keep-alive, which is also how we learn our outside address.
		int NATKeepAlive();
		std::chrono::microseconds ProcessNATResponses();
		int MainThreadTick(BlockAllocator* signaling_memory);
		int EchoThreadTick(BlockAllocator* signaling_memory);

		bool IsRunning();
		bool IsInitialized();
		bool isSignalingPeer(u32 addr);
		// The slowest round trip to a connected peer, in microseconds. 0 with none measured.
		u32 WorstRtt();

		// For the matching side. Safe on any thread: what they ask for is done by the signaling
		// threads.
		void set_self_sig_info(SceNpId& npid);
		u32 init_sig(const SceNpId& npid, SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId member_id);
		std::optional<u32> get_conn_id_from_npid(const SceNpId& npid);
		std::optional<SceSignalingPeer> get_sig_infos(u32 conn_id);
		std::shared_ptr<SceSignalingPeer> GetPeer(u32 conn_id);
		void connect(u32 conn_id, u32 addr, u16 port);
		// Gives up on a peer the server sent no usable address for.
		void reject_sig(u32 conn_id);
		void update_si_status(std::shared_ptr<SceSignalingPeer>& si, s32 new_status, s32 error_code);
		void DisconnectUsers(SceNpMatching2RoomId room_id);
		void send_information_packets(u32 addr, u16 port, const SceNpId& npid);
		// A room message that was the signaling system's own.
		void ReceiveRelay(const NpRoomMessageInfo &info);

	public:
		int tries = 0;
		std::condition_variable sigv;

	private:
		struct Command {
			enum Type { Start, Relay, Observed } type = Start;
			u32 conn_id = 0;
			NpRoomMessageInfo relay;
			// Observed: where the server saw the connection's pair. Network order address,
			// host order port.
			u32 addr = 0;
			u16 port = 0;
		};
		struct UdpPacket {
			// The socket it arrived on (packet record +0x14).
			InetSocket *sock = nullptr;
			u32 addr = 0;
			u16 port = 0;
			// When it was read off the socket, on NowUs()'s clock.
			u64 time = 0;
			std::vector<u8> data;
		};

		void Post(Command &&command);
		bool WorkPending();
		u32 NextTxid();
		std::vector<NpSigCandidate> LocalCandidates(const SceSignalingPeer &si);
		void Reclassify();
		u16 MainRealPort();
		bool OpenPair(std::shared_ptr<SceSignalingPeer>& si);
		void ClosePair(std::shared_ptr<SceSignalingPeer>& si);
		void DrainClosing();
		void SendObservation(std::shared_ptr<SceSignalingPeer>& si);
		void ReleaseStunSlot(std::shared_ptr<SceSignalingPeer>& si);
		void SendOffer(std::shared_ptr<SceSignalingPeer>& si);
		void HandleObserved(u32 conn_id, u32 addr, u16 port);
		void NoteSeen(std::shared_ptr<SceSignalingPeer>& si, const NpSigCandidate &cand);
		void SendRelayTo(SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId member_id, const std::vector<u8> &msg);
		void SendRelay(std::shared_ptr<SceSignalingPeer>& si, NpSigRelay &msg);
		void SendPacket(InetSocket *from, const std::vector<u8> &payload, u32 addr, u16 port);
		void SendPing(std::shared_ptr<SceSignalingPeer>& si, InetSocket *from, u32 addr, u16 port);
		void Begin(std::shared_ptr<SceSignalingPeer>& si);
		void EnterProbing(std::shared_ptr<SceSignalingPeer>& si);
		void Select(std::shared_ptr<SceSignalingPeer>& si, const NpSigCandidate &cand);
		void Establish(std::shared_ptr<SceSignalingPeer>& si);
		void Die(std::shared_ptr<SceSignalingPeer>& si, s32 error_code, bool quiet = false);
		void Drop(std::shared_ptr<SceSignalingPeer>& si);
		void HandleAck(const NpSigRelay &msg);
		void HandleRelay(const NpRoomMessageInfo &info);
		void HandlePacket(const UdpPacket &udp);
		void RunTimers();

		std::vector<std::vector<u8>> get_rpcn_msgs() {
			std::vector<std::vector<u8>> msgs;
			{
				std::lock_guard lock(rpcn_mtx_);
				msgs = std::move(rpcn_msgs);
				rpcn_msgs.clear();
			}
			return msgs;
		}
		bool send_upnp_packet(const std::vector<u8>& data, sockaddr_in* dest);
		bool sendto(const std::vector<u8>& data, sockaddr_in dest);

		// Connections and who they are with.
		mutable std::recursive_mutex mtx_;
		u32 cur_conn_id = 1;
		std::unordered_map<std::string, u32> npid_to_conn_id;               // (npid, conn_id)
		std::unordered_map<u32, std::shared_ptr<SceSignalingPeer>> sig_peers; // (conn_id, sig_info)
		SceNpId self_npid_{};
		u8 local_key_[16]{};
		// Type 2, connected to the server: its keep-alive. Null with a server that has none.
		InetSocket *server_sock_ = nullptr;
		// Type 6 on port 3658, vport 0xFFFE: pings and pongs between players.
		InetSocket *signaling_sock_ = nullptr;
		u32 next_txid_ = 0;
		u16 next_wire_id_ = 0;

		// Our own NAT, as measured (pspnet_upnp's netinfo), and what peers' pongs added.
		NpSigNat::Classification nat_;
		NpSigNat::PeerEvidence nat_evidence_ = NpSigNat::PeerEvidence::NONE;
		// The connection between asking the server about its pair and its first ping from
		// it, 0 for none (mgr+0x52). One at a time, so no other connection of ours moves
		// the NAT's port counter in between.
		u32 stun_slot_ = 0;
		// Sockets of ended connections. Closed by the signaling threads: a connection can be
		// ended from any thread, a socket only on the emu thread.
		std::vector<InetSocket *> closing_;

		// What other threads have asked for, and what came in on the socket.
		std::mutex inbox_mtx_;
		std::vector<Command> inbox_;
		std::vector<UdpPacket> udp_;

		// The server's keep-alive answers.
		mutable std::mutex rpcn_mtx_;
		std::condition_variable rpcn_msg_cv;
		std::vector<std::vector<u8>> rpcn_msgs{};
		std::mutex sig_mutex;
		std::chrono::steady_clock::time_point last_ping_time_ipv4{}, last_pong_time_ipv4{};

		// Event flag the Echo thread signals when there is work for the Main thread, which
		// otherwise sleeps (the firmware's blocks on its message pipe). -1 until the Main
		// thread's first tick creates it.
		int sigWakeEvent = -1;

		bool cancelled = false;
		bool running = false;
		bool initialized = false;
	};

	inline std::unique_ptr<SIGAgent> InitSigAgent() {
		return std::make_unique<SIGAgent>();
	}

}

extern std::unique_ptr<net::SIGAgent> sigServer;
