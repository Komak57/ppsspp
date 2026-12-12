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

static constexpr u32 SIGNALING_SIGNATURE = (static_cast<u32>('S') << 24 | static_cast<u32>('I') << 16 | static_cast<u32>('G') << 8 | static_cast<u32>('N'));
static constexpr u32_le SIGNALING_VERSION = 4;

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

enum class SignalingState {
    IDLE,
    WAIT_INITIAL_HANDSHAKE, // Sent SYN, waiting for peer ACK
    HANDSHAKE_RECEIVED,      // Received peer SYN, sending ACK
    MUTUAL_ACTIVATION,       // Both peers ready
    DISCONNECTING,           // Sent FIN
    CLOSED
};

enum SceNpSignalingCommand : u32_le {
	type_0x1 = 0x1, // Exit
	type_0x5 = 0x5,
	type_0x6 = 0x6,
	type_0x7 = 0x7, // Processes SCE_NP_MATCHING2_SIGNALING_EVENT_Established; Send Pipe 0x15
	type_0x8 = 0x8, // Processes SCE_NP_MATCHING2_SIGNALING_EVENT_Dead; Send Pipe 0x15
	type_0x9 = 0x9,
	type_0xa = 0xa,
	type_0xb = 0xb,
	type_0xc = 0xc,
	type_0xd = 0xd,
	type_0xe = 0xe,
	type_0x10 = 0x10, // Initializes Peer Connection Information in 0x24 byte struct
	type_0x11 = 0x11, // Processes Peer Connection Keep-Alive and Latency; Can Trigger PEER_UNREACHABLE || TIMEOUT
	type_0x14 = 0x14, // Triggers a loop that can exit with TERMINATED_BY_PEER
	type_0x15 = 0x15, // builds the connection based on information received, determines the host, and agrees on 4+ vports
	type_0x16 = 0x16,
	type_0x18 = 0x18, // Does some weird disconnect sanitation stuff
	type_0x19 = 0x19,
	type_0x1a = 0x1a, // Initialization when thread starts; Triggers multiple RecvFrom
	type_0x1e = 0x1e,
	type_0x1f = 0x1f,
	type_0x20 = 0x20,
	type_0x21 = 0x21,
	type_0x22 = 0x22,
	Ping = 0x23,
	Pong = 0x24,
	Connect = 0x25,
	ConnectAck = 0x26,
	Confirm = 0x27,
	Finished = 0x28,
	FinishedAck = 0x29,
	Info = 0x2a
};
inline const char *SceNpSignalingCommand_string(SceNpSignalingCommand cmd) {
	switch(cmd) {
		case Ping: return "PING";
		case Pong: return "PONG";
		case Connect: return "CONNECT";
		case ConnectAck: return "CONNECT_ACK";
		case Confirm: return "CONFIRM";
		case Finished: return "FINISHED";
		case FinishedAck: return "FINISHED_ACK";
		case Info: return "INFO";
		default: return "UNHANDLED";
	}
};

struct SceSignalingPeer
{
	SceNpSignalingState sig_status = SCE_NP_SIGNALING_EVENT_DEAD;
	SceNpSignalingConnectionState conn_status = SCE_NP_SIGNALING_CONN_STATUS_INACTIVE;
	// Network Order NAT bypass address for this Peer
	u32 addr = 0;
	// Host Order NAT bypass port for this Peer
	u16 port = 0;

	// Network Order address the Peer sends from
	u32 mapped_addr = 0;
	// Host Order port the Peer sends from
	u16 mapped_port = 0;

	// Calculated NAT type for this Peer
	u8 nat_type = 0;

	// For handler
	std::chrono::steady_clock::time_point time_last_msg_recvd = std::chrono::steady_clock::now();
	bool self = false;
	SceNpId npid{};

	// Signaling
	u32 conn_id = 0;
	bool op_activated = false;
	// The server gave no address for this peer when it joined. Set by reject_sig().
	bool rejected = false;
	// The address the game knows this peer by while it is a session peer. See SessionPeerAlias().
	u32 alias = 0;
	u32 info_counter = 10;

	// Matching2
	SceNpMatching2RoomId room_id = 0;
	SceNpMatching2RoomMemberId member_id = 0;
	// Room and member the game was last told Established for, so a quick reconnect in the
	// same room doesn't tell it twice.
	SceNpMatching2RoomId established_room_id = 0;
	SceNpMatching2RoomMemberId established_member_id = 0;

	// Stats
	u64 last_rtts[6] = {};
	std::size_t rtt_counters = 0;
	u32 rtt = 0;
	u32 pings_sent = 1, lost_pings = 0;
	u32 packet_loss = 0;
};

struct PipeType {
	u32 unk1;
	u32 unk2;
	u32 unk3;
	u32 unk4;
	PSPPointer<SceUID> uid;
};

struct SignalingPacket {
	u32_be signature = SIGNALING_SIGNATURE;
	u32_le version = SIGNALING_VERSION;
	u64_le timestamp_sender;
	u64_le timestamp_receiver;
	SceNpSignalingCommand command;
	u32_le sent_addr;
	u16_le sent_port;
	SceNpId npid;
};

// 16 || 0x10 bytes
struct PipePacket {
	SceNpSignalingCommand type;
	u32 conn_id;
	PSPPointer<SignalingPacket> sig_packet;
	PSPPointer<SceNetInetSockaddr> unk4;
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
	enum class SIGAgentType { NONE, PSN, RPCN };

	class SIGAgent {
	public:
		virtual ~SIGAgent() = default;

		virtual int NATKeepAlive();
		virtual int MainThreadTick(BlockAllocator* signaling_memory);
		virtual int EchoThreadTick(BlockAllocator* signaling_memory);
		virtual int HandleP2PPacket();
		virtual std::chrono::microseconds ProcessNATResponses();
		// virtual void ProcessP2PMessages(PSPPointer<PipePacket> packet);

		bool IsRunning();
		bool IsInitialized();

		bool isSignalingPeer(u32 addr) {
			for (auto const& [id, peer] : sig_peers) {
				if (peer && 
					peer->addr == addr &&
					peer->conn_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE) {
					
					return true;
				}
			}
			return false;
		}

		std::vector<SceNpMatching2RoomMemberId> GetPeerList() {
			std::vector<SceNpMatching2RoomMemberId> active_members;
			// Iterate through the unordered_map of shared_ptrs
			for (auto const& [id, peer] : sig_peers) {
				if (peer && 
					// peer->sig_status == SCE_NP_SIGNALING_EVENT_EXT_MUTUAL_ACTIVATED && 
					peer->conn_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE) {
					
					active_members.push_back(peer->member_id);
				}
			}
			
			return active_members;
		}
		
		SceNpMatching2RoomMemberId GetPeerFrom(uint32_t addr, uint16_t port) {
			for (auto const& [id, peer] : sig_peers) {
				if (peer && 
					peer->addr == addr && 
					peer->port == port &&
					// peer->sig_status == SCE_NP_SIGNALING_EVENT_EXT_MUTUAL_ACTIVATED && 
					peer->conn_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE) {
					
					return peer->member_id;
				}
			}
			
			return 0; // Return 0 as 'not found' or 'unidentified'
		}
		// Signaling Helpers

		virtual u32 init_sig(const SceNpId& npid);
		virtual u32 init_sig(const SceNpId& npid, SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId member_id);
		virtual u32 get_always_conn_id(const SceNpId& npid);
		virtual std::optional<u32> get_conn_id_from_npid(const SceNpId& npid);
		virtual std::optional<SceSignalingPeer> get_sig_infos(u32 conn_id);
		virtual void set_self_sig_info(SceNpId& npid);
		virtual std::shared_ptr<SceSignalingPeer> get_signaling_ptr(const SignalingPacket* sp);
		virtual void update_si_addr(std::shared_ptr<SceSignalingPeer>& si, u32 new_addr, u16 new_port);
		virtual void update_si_mapped_addr(std::shared_ptr<SceSignalingPeer>& si, u32 new_addr, u16 new_port);
		virtual void update_si_status(std::shared_ptr<SceSignalingPeer>& si, s32 new_status, s32 error_code);
		virtual void update_ext_si_status(std::shared_ptr<SceSignalingPeer>& si, bool op_activated);
		
		// Connection Helpers

		virtual void connect(u32 conn_id, u32 addr, u16 port);
		// Gives up on a peer the server sent no usable address for.
		virtual void reject_sig(u32 conn_id);
		virtual bool create_connection();
		virtual bool destroy_connection();
		virtual void stop(const char* reason);
		virtual void DisconnectUsers(SceNpMatching2RoomId room_id);
		// Tells a peer where we are, so it can reach us through its NAT.
		virtual void send_information_packets(u32 addr, u16 port, const SceNpId& npid) {}
		std::shared_ptr<SceSignalingPeer> GetPeer(u32 conn_id) {
			auto it = sig_peers.find(conn_id);
			return it == sig_peers.end() ? nullptr : it->second;
		}


	public:
		int tries = 0;
		std::condition_variable sigv;

	private:

	protected:
		mutable std::mutex rpcn_mtx_;
		u32 cur_conn_id = 1;
		std::unordered_map<std::string, u32> npid_to_conn_id;               // (npid, conn_id)
		std::unordered_map<u32, std::shared_ptr<SceSignalingPeer>> sig_peers; // (conn_id, sig_info)

		bool cancelled = false;
		bool running = false;
		bool initialized = false;
	};

    struct SignalingMessage
    {
        u32 src_addr = 0;
        u16 src_port = 0;

        std::vector<u8> data;
    };

	struct queued_packet
	{
		SignalingPacket packet{};
		std::shared_ptr<SceSignalingPeer> sig_info;
	};
	
	class RPCNSigAgent : public SIGAgent {
	public:
		~RPCNSigAgent();
		RPCNSigAgent();

        int NATKeepAlive() override;
		int MainThreadTick(BlockAllocator* signaling_memory) override;
		int EchoThreadTick(BlockAllocator* signaling_memory) override;
        int HandleP2PPacket() override;
		std::chrono::microseconds ProcessNATResponses() override;
		void ProcessP2PMessages(SignalingMessage msg);

		std::vector<std::vector<u8>> get_rpcn_msgs() {
			std::vector<std::vector<u8>> msgs;
			{
				std::lock_guard lock(rpcn_mtx_);
				msgs = std::move(rpcn_msgs);
				rpcn_msgs.clear();
			}
			return msgs;
		}
		std::vector<SignalingMessage> get_sign_msgs() {
			std::vector<SignalingMessage> msgs;
			std::lock_guard lock(sign_mtx_);
			msgs = std::move(sign_msgs);
			sign_msgs.clear();

			return msgs;
		}
		void handle_ping(const SignalingPacket* sp, SignalingPacket& sent_packet, u32 op_addr, u16 op_port);
		void handle_pong(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si);
		void handle_connect(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si, SignalingPacket& sent_packet, u32 op_addr, u16 op_port);
		void handle_connect_ack(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si, SignalingPacket& sent_packet, u32 op_addr, u16 op_port);
		void handle_confirm(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si, SignalingPacket& sent_packet, u32 op_addr, u16 op_port);
		void handle_finished(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si, SignalingPacket& sent_packet, u32 op_addr, u16 op_port);
		void handle_finished_ack(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si);

		// Signaling Helpers

		u32 init_sig(const SceNpId& npid) override;
		u32 init_sig(const SceNpId& npid, SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId member_id) override;
		u32 get_always_conn_id(const SceNpId& npid) override;
		std::optional<u32> get_conn_id_from_npid(const SceNpId& npid) override;
		std::optional<SceSignalingPeer> get_sig_infos(u32 conn_id) override;
		void set_self_sig_info(SceNpId& npid) override;
		std::shared_ptr<SceSignalingPeer> get_signaling_ptr(const SignalingPacket* sp) override;
		void update_si_addr(std::shared_ptr<SceSignalingPeer>& si, u32 new_addr, u16 new_port) override;
		void update_si_mapped_addr(std::shared_ptr<SceSignalingPeer>& si, u32 new_addr, u16 new_port) override;
		void update_si_status(std::shared_ptr<SceSignalingPeer>& si, s32 new_status, s32 error_code) override;
		void update_ext_si_status(std::shared_ptr<SceSignalingPeer>& si, bool op_activated) override;

		// Connection Helpers

		void connect(u32 conn_id, u32 addr, u16 port) override;
		void reject_sig(u32 conn_id) override;
		bool create_connection() override;
		bool destroy_connection() override;
		void stop(const char* reason) override;
		// bool send_packet_ipv4(const std::vector<u8>& data, sockaddr_in dest);
		void DisconnectUsers(SceNpMatching2RoomId room_id) override;
		void stop_sig_nl(u32 conn_id, bool forceful);
		void stop_sig(u32 conn_id, bool forceful);

		// Packet Helpers

		static u64 get_micro_timestamp(const std::chrono::steady_clock::time_point& time_point);
		bool send_upnp_packet(const std::vector<u8>& data, sockaddr_in* dest);
		void send_signaling_packet(SignalingPacket& sp, u32 addr, u16 port);
		void send_information_packets(u32 addr, u16 port, const SceNpId& npid) override;
		void reschedule_packet(std::shared_ptr<SceSignalingPeer>& si, SceNpSignalingCommand cmd, std::chrono::steady_clock::time_point new_timepoint);
		void retire_packet(std::shared_ptr<SceSignalingPeer>& si, SceNpSignalingCommand cmd);
		void retire_all_packets(std::shared_ptr<SceSignalingPeer>& si);
		void queue_signaling_packet(SignalingPacket& sp, std::shared_ptr<SceSignalingPeer> si, std::chrono::steady_clock::time_point wakeup_time);

	private:
		std::mutex buffer_mutex;
		std::condition_variable buffer_cv;

		// This mutex handles general Signaling variables
		mutable std::mutex mtx_;

		// This mutex controls RPCN Message Packets
		mutable std::mutex rpcn_mtx_;
		std::condition_variable rpcn_msg_cv;
		std::vector<std::vector<u8>> rpcn_msgs{};

		mutable std::mutex sign_mtx_;
		std::condition_variable sign_msg_cv;
		std::vector<SignalingMessage> sign_msgs{};

		std::map<std::chrono::steady_clock::time_point, queued_packet> qpackets;

		// Event flag the Echo thread signals when a signaling packet arrives (or a queued
		// retransmit comes due), so the Main thread wakes immediately instead of riding out a
		// fixed poll - mirrors the OFW SceNpSignalingMain_thread blocking on its MsgPipe.
		// -1 until lazily created on the Main thread's first tick.
		int sigWakeEvent = -1;

		std::mutex sig_mutex;
		std::chrono::steady_clock::time_point last_ping_time_ipv4{}, last_pong_time_ipv4{};
		std::chrono::steady_clock::time_point last_ping_time_ipv6{}, last_pong_time_ipv6{};
		bool sendto(const std::vector<u8>& data, sockaddr_in dest);
	};

	// The one signaling agent, whichever server was signed in to.
	inline std::unique_ptr<SIGAgent> InitSigAgent() {
		return std::make_unique<RPCNSigAgent>();
	}

}

extern std::unique_ptr<net::SIGAgent> sigServer;
