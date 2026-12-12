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
#include "Core/HLE/sceNetInet.h"
#include "Core/HLE/SocketManager.h"
#include "Core/Util/BlockAllocator.h"

#define SCE_SIGNALING_OKAY									0x00000000

extern SceUID signalingThreadId;
extern SceUID signalingEchoThreadId;

/* DOCUMENTATION
SOCKETS:
	PSP_NET_INET_SOCK_DCCP is a real socket that has NAT Punchthrough enabled, performing send/recv on packed data
	PSP_NET_INET_SOCK_CONN_DGRAM are virtualized UDP sockets the game sets up for it's own internal communications. All games seem to use 1 of these.
	PSP_NET_INET_SOCK_PACKET are virtualized TCP sockets packed over P2P. Not all games use these, but PSP2i uses them heavily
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

	// NAT type the Peer reported for itself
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
	// The address the game knows this peer by while it is a session peer. See SessionPeerAlias().
	u32 alias = 0;

	// Where the handshake is (the firmware's conn+8): 0 dead, 1 new, 5 offer sent, 6 offer
	// acknowledged, 7 probing, 8 choice sent, 9 choice acknowledged, 10 established.
	u32 state = 0;
	u32 flags = 0;
	// The connection ids the two sides put in every message and packet. 0 is "not known yet".
	u16 wire_id = 0;
	u16 peer_wire_id = 0;
	u8 peer_key[16]{};
	// The relayed message the peer has yet to acknowledge.
	u32 pending_txid = 0;
	// The peer's addresses, from its offer.
	std::vector<NpSigCandidate> candidates;
	// Microseconds on the steady clock. 0 is "not running".
	u64 budget_deadline = 0;
	u64 deadline = 0;
	u64 next_tick = 0;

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

// Host-side forms of the PSP's matching structures: the same fields, with every pointer replaced
// by the value or list it points to. They belong to no server's protocol. A backend fills one
// in from whatever it received and passes it to sceNpSignalingReceiveNotification().
struct NpBinAttr {
	u16 id = 0;
	std::vector<u8> data;
};

struct NpRoomBinAttrInternal {
	u64 updateDate = 0;
	u16 updateMemberId = 0;
	NpBinAttr data;
};

struct NpRoomMemberBinAttrInternal {
	u64 updateDate = 0;
	NpBinAttr data;
};

struct NpRoomGroup {
	u8 groupId = 0;
	bool withPassword = false;
	bool withLabel = false;
	SceNpMatching2GroupLabel label{};
	u32 slotNum = 0;
	u32 curGroupMemberNum = 0;
};

struct NpUserInfo {
	SceNpId npId{};
	bool hasOnlineName = false;
	SceNpOnlineName onlineName{};
	bool hasAvatarUrl = false;
	SceNpAvatarUrl avatarUrl{};
};

struct NpRoomMemberDataInternal {
	NpUserInfo userInfo;
	u64 joinDate = 0;
	u16 memberId = 0;
	u8 teamId = 0;
	bool hasRoomGroup = false;
	NpRoomGroup roomGroup;
	u8 natType = 0;
	u32 flagAttr = 0;
	std::vector<NpRoomMemberBinAttrInternal> roomMemberBinAttrInternal;
};

struct NpRoomDataInternal {
	u16 serverId = 0;
	u32 worldId = 0;
	u64 lobbyId = 0;
	u64 roomId = 0;
	u64 passwordSlotMask = 0;
	u32 maxSlot = 0;
	std::vector<NpRoomMemberDataInternal> members;
	u16 ownerId = 0;
	std::vector<NpRoomGroup> roomGroup;
	u32 flagAttr = 0;
	std::vector<NpRoomBinAttrInternal> roomBinAttrInternal;
};

// What each notification carries. The comment names the NpNotificationType it goes with.

// UserJoinedRoom, UserLeftRoom
struct NpRoomMemberUpdateInfo {
	u64 roomId = 0;
	NpRoomMemberDataInternal roomMemberDataInternal;
	u8 eventCause = 0;
	SceNpMatching2PresenceOptionData optData{};
};

// RoomDestroyed
struct NpRoomUpdateInfo {
	u64 roomId = 0;
	u8 eventCause = 0;
	s32 errorCode = 0;
	SceNpMatching2PresenceOptionData optData{};
};

// UpdatedRoomDataInternal
struct NpRoomDataInternalUpdateInfo {
	u64 roomId = 0;
	NpRoomDataInternal newRoomDataInternal;
	u32 prevFlagAttr = 0;
	u64 prevRoomPasswordSlotMask = 0;
	// Ids of the attributes that changed.
	std::vector<u16> newRoomBinAttrInternal;
};

// UpdatedRoomMemberDataInternal
struct NpRoomMemberDataInternalUpdateInfo {
	u64 roomId = 0;
	NpRoomMemberDataInternal newRoomMemberDataInternal;
	u32 prevFlagAttr = 0;
	u8 prevTeamId = 0;
	// Ids of the attributes that changed.
	std::vector<u16> newRoomMemberBinAttrInternal;
};

// What a room message is for. PSN's server echoes the sender's request id to the receivers,
// and its top nibble says who the message is for: 0 the game, 2 the firmware's own signaling
// (np_matching2.prx FUN_00020f34). Chat is a request of its own there. How a server we speak
// to carries the difference is that backend's business.
enum class NpRoomMessageKind : u16 {
	Game = 0,
	Chat = 1,
	Signaling = 2,
};

// A room message on its way out: SceNpMatching2SendRoomMessageRequest with its pointers
// replaced by what they point to.
struct NpRoomMessageSend {
	u64 roomId = 0;
	u8 castType = 0;
	// One member id, a list of them, or a team id, as castType says. Empty for a broadcast.
	std::vector<u16> dst;
	std::vector<u8> msg;
	u8 option = 0;
	NpRoomMessageKind kind = NpRoomMessageKind::Game;
};

// RoomMessageReceived
struct NpRoomMessageInfo {
	NpRoomMessageKind kind = NpRoomMessageKind::Game;
	u64 roomId = 0;
	u16 memberId = 0;
	bool filtered = false;
	u8 castType = 0;
	// One member id, a list of them, or a team id, as castType says.
	std::vector<u16> dst;
	bool hasSrcMember = false;
	NpUserInfo srcMember;
	std::vector<u8> msg;
};

// The order of the function table in sceNpSignaling.cpp.
enum class NpNotificationType {
	UserJoinedRoom,
	UserLeftRoom,
	RoomDestroyed,
	UpdatedRoomDataInternal,
	UpdatedRoomMemberDataInternal,
	RoomMessageReceived,
	// An NpRoomMessageInfo as well, heard as a chat message.
	RoomChatMessageReceived,
	Count,
};

// The one way in for every notification, whichever server it came from. `object` is the
// struct that `type` names above. It is copied into PSP memory and the game's callback for
// the event is queued. Anything else a server's notification calls for is that backend's job.
int sceNpSignalingReceiveNotification(NpNotificationType type, const void *object);

// A room message that is the signaling system's own (NpRoomMessageKind::Signaling). The game
// never hears of it.
int sceNpSignalingReceiveRelay(const NpRoomMessageInfo &info);

// The same deep copy for a request's reply, where the backend has a whole room to hand over.
// Returns the address of the SceNpMatching2RoomDataInternal, or 0 if the context is unknown.
u32 sceNpSignalingCopyRoomData(SceNpMatching2ContextId ctxId, const NpRoomDataInternal &room);

int sceNpSignalingInit(int threadStackSize, u32 theadPriority);
int sceNpSignalingStop();
int sceNpSignalingTerm();

int sceNpSignalingGetConnectionFromNpId(u32 ctxId, SceNpId npId, u32 conn_id);
InetSocket* CreateSignalingSocket(u16 port, u16 vport, int domain, int type, int protocol);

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
			enum Type { Start, Relay } type = Start;
			u32 conn_id = 0;
			NpRoomMessageInfo relay;
		};
		struct UdpPacket {
			u32 addr = 0;
			u16 port = 0;
			std::vector<u8> data;
		};

		void Post(Command &&command);
		bool WorkPending();
		u32 NextTxid();
		std::vector<NpSigCandidate> LocalCandidates();
		void SendRelayTo(SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId member_id, const std::vector<u8> &msg);
		void SendRelay(std::shared_ptr<SceSignalingPeer>& si, NpSigRelay &msg);
		void SendPacket(const std::vector<u8> &payload, u32 addr, u16 port);
		void SendPing(std::shared_ptr<SceSignalingPeer>& si, u32 addr, u16 port);
		void Begin(std::shared_ptr<SceSignalingPeer>& si);
		void EnterProbing(std::shared_ptr<SceSignalingPeer>& si);
		void Select(std::shared_ptr<SceSignalingPeer>& si, const NpSigCandidate &cand);
		void Establish(std::shared_ptr<SceSignalingPeer>& si);
		void Die(std::shared_ptr<SceSignalingPeer>& si, s32 error_code);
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
		u32 next_txid_ = 0;
		u16 next_wire_id_ = 0;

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
