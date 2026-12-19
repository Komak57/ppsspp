#pragma once

#include "Core/Net/NPAgent.h"

namespace net {
	// A copy of RPCN that is taken to the next protocol version first. See RPCN.h.
	class RPCNBeta {
	public:
		static u32 GetVersion() { return 34; }

		// The ids this version of the protocol gives its commands and notifications.
		enum class CommandType : u16
		{
			Login,
			Terminate,
			Create,
			Delete,
			SendToken,
			SendResetToken,
			ResetPassword,
			ResetState,
			AddFriend,
			RemoveFriend,
			AddBlock,
			RemoveBlock,
			GetServerList,
			GetWorldList,
			CreateRoom,
			JoinRoom,
			LeaveRoom,
			SearchRoom,
			GetRoomDataExternalList,
			SetRoomDataExternal,
			GetRoomDataInternal,
			SetRoomDataInternal,
			GetRoomMemberDataInternal,
			SetRoomMemberDataInternal,
			SetUserInfo,
			PingRoomOwner,
			SendRoomMessage,
			RequestSignalingInfos,
			RequestTicket,
			SendMessage,
			GetBoardInfos,
			RecordScore,
			RecordScoreData,
			GetScoreData,
			GetScoreRange,
			GetScoreFriends,
			GetScoreNpid,
			GetNetworkTime,
			TusSetMultiSlotVariable,
			TusGetMultiSlotVariable,
			TusGetMultiUserVariable,
			TusGetFriendsVariable,
			TusAddAndGetVariable,
			TusTryAndSetVariable,
			TusDeleteMultiSlotVariable,
			TusSetData,
			TusGetData,
			TusGetMultiSlotDataStatus,
			TusGetMultiUserDataStatus,
			TusGetFriendsDataStatus,
			TusDeleteMultiSlotData,
			SetPresence,
			CreateRoomGUI,
			JoinRoomGUI,
			LeaveRoomGUI,
			GetRoomListGUI,
			SetRoomSearchFlagGUI,
			GetRoomSearchFlagGUI,
			SetRoomInfoGUI,
			GetRoomInfoGUI,
			QuickMatchGUI,
			SearchJoinRoomGUI,
			GetRoomMemberDataExternalList,
			UnlockTrophy,
			SyncTrophies,
			DeleteTrophies,
			GetTss,
		};

		enum class NotificationType : u16
		{
			UserJoinedRoom,
			UserLeftRoom,
			RoomDestroyed,
			UpdatedRoomDataInternal,
			UpdatedRoomMemberDataInternal,
			FriendQuery,  // Other user sent a friend request
			FriendNew,    // Add a friend to the friendlist(either accepted a friend request or friend accepted it)
			FriendLost,   // Remove friend from the friendlist(user removed friend or friend removed friend)
			FriendStatus, // Set status of friend to Offline or Online
			RoomMessageReceived,
			MessageReceived,
			FriendPresenceChanged,
			SignalingHelper,
			MemberJoinedRoomGUI,
			MemberLeftRoomGUI,
			RoomDisappearedGUI,
			RoomOwnerChangedGUI,
			UserKickedGUI,
			QuickMatchCompleteGUI,
		};
		static constexpr const char* NotificationTypeNames[] = {
			"UserJoinedRoom",
			"UserLeftRoom",
			"RoomDestroyed",
			"UpdatedRoomDataInternal",
			"UpdatedRoomMemberDataInternal",
			"FriendQuery",
			"FriendNew",
			"FriendLost",
			"FriendStatus",
			"RoomMessageReceived",
			"MessageReceived",
			"FriendPresenceChanged",
			"SignalingHelper",
			"MemberJoinedRoomGUI",
			"MemberLeftRoomGUI",
			"RoomDisappearedGUI",
			"RoomOwnerChangedGUI",
			"UserKickedGUI",
			"QuickMatchCompleteGUI",
		};

		class Auth;

		// The matching requests, and where the server's notifications arrive.
		class Matching : public NPAgent {
		public:
			~Matching();
			// With a session, this agent has no connection of its own: it sends on the one the
			// sign-in dialog logged in on, and that agent's read thread hands it its replies.
			Matching(std::string host, int port, Auth* session = nullptr);

			bool Connect(int maxTries = 1, double timeout = 10.0f, bool* cancelConnect = nullptr) override;
			// On a shared session this only lets go of it. The session itself stays signed in.
			void Disconnect() override;
			bool Send(Packet* packet, double timeout, bool* cancelled) override;
			bool IsConnected() override;
			// Handles one reply or notification. Returns false if the connection has to be dropped.
			bool Dispatch(RPCNResponse& buf);
			// A notification from the server: decodes it, does what RPCN needs done for it (the
			// room cache, signaling to the peer), and hands the game's part to sceNpSignaling.
			int Notify(NotificationType type, RPCNResponse& resp);
			// The session is being destroyed.
			void SessionClosed() { session_ = nullptr; }
			bool Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb = std::nullopt) override;
			bool Login_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb = std::nullopt) override;
			int GetServers_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			u64 GetNetworkTime(std::optional<NpCallback> cb = std::nullopt) override;
			u64 GetNetworkTime_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);

			int GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) override;
			int GetWorldInfo_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int RequestSignalingInfo(std::string npid, u32 conn_id, bool isNetInfo = false) override;
			int RequestSignalingInfo_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId conn_id, RPCNResponse resp);
			int SearchRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2SearchRoomRequest> req) override;
			int SearchRoom_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int CreateJoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2CreateJoinRoomRequest> req) override;
			int CreateJoinRoom_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int JoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2JoinRoomRequest> req) override;
			int JoinRoom_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int LeaveRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2LeaveRoomRequest> req) override;
			int LeaveRoom_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int GetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataInternalRequest* req) override;
			int GetRoomDataInternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int SetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataInternalRequest* req) override;
			int SetRoomDataInternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int SetRoomDataExternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataExternalRequest* req) override;
			int SetRoomDataExternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int SetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomMemberDataInternalRequest* req) override;
			int SetRoomMemberDataInternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int GetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomMemberDataInternalRequest* req) override;
			int GetRoomMemberDataInternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int SendRoomMessage(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpRoomMessageSend& send) override;
			int SendRoomMessage_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int SetUserInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetUserInfoRequest* req) override;
			int SetUserInfo_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int GetUserInfoList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpUserInfoListRequest& req) override;
			int GetUserInfoList_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpUserInfoList& list, int errorCode);
			int GetRoomDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataExternalListRequest* req) override;
			int GetRoomDataExternalList_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int GetRoomMemberDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2RoomId roomId) override;
			int GetRoomMemberDataExternalList_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);

			void start_read_thread() override;
			void stop_read_thread() override;

			u64 generate_uid(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId app_req);
			std::vector<u8> GetCommHeader() {
				std::array<char, COMMUNICATION_ID_SIZE+1> buffer{};
				// Format directly into buffer: 9-char ID + "_%02d"
				snprintf(buffer.data(), buffer.size(), "%.9s_%02d", commId.data, commId.num);
				//std::vector<u8> ret(data, data + COMMUNICATION_ID_SIZE);
				return std::vector<u8>(buffer.begin(), buffer.end()-1);
			}
		private:
			void read_loop();
			bool WaitReply(BlockingCB& slot, u64 uid);

			// Not owned. Cleared by SessionClosed() and Disconnect().
			Auth* session_ = nullptr;
			const bool shared_;

			std::thread read_thread;
			std::thread signaling_thread;
			bool running = false;

			std::mutex buffer_mutex;
			std::condition_variable buffer_cv;

			std::map<u64, NpCallback> pending;
			std::unordered_map<u64, RPCNResponse> notifications;
		};

		// The sign-in connection, which the matching side shares.
		class Auth : public NPAuthAgent {
		public:
			~Auth();
			Auth(std::string host, int port);
			std::unique_ptr<NPAgent> CreateAgent() override;
			bool Connect(int maxTries = 2, double timeout = 20.0f, bool* cancelConnect = nullptr) override;
			void Disconnect() override;
			static std::string generate_npid();
			bool Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb = std::nullopt) override;
			bool Login_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			bool CreateAccount(const char* npid, const char* password, const char* online_name, const char* avatar_url, const char* email, std::optional<NpCallback> cb) override;
			bool CreateAccount_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			bool ResendToken(const char* npid, const char* password, std::optional<NpCallback> cb = std::nullopt) override;
			bool ResendToken_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			bool SendResetToken(const char* npid, const char* email, std::optional<NpCallback> cb = std::nullopt) override;
			bool SendResetToken_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			bool ResetPassword(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb = std::nullopt) override;
			bool ResetPassword_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			u64 GetNetworkTime(std::optional<NpCallback> cb = std::nullopt) override;
			u64 GetNetworkTime_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			int GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb = std::nullopt) override;
			int GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) override;
			int GetWorldInfo_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp);
			bool RequestTicket(const NpTicketRequest& request, NpTicketCallback cb) override;
			bool RequestTicket_Reply(u64 uid, RPCNResponse resp);
			bool GetTss(const SceNpCommunicationId& commId, int slot, NpTssCallback cb) override;
			bool GetTss_Reply(u64 uid, RPCNResponse resp);

			NPAgentType GetAuthType() const override { return NPAgentType::RPCN; }
			bool IsLoggedIn() const override { return loggedIn; }
			u32 ServerVersion() const override { return serverVersion_; }
			bool VersionRefused() const override { return versionRefused_; }
			addrinfo* SignalingServer() override;
			std::vector<u8> SignalingPing() override;
			bool SignalingPong(const std::vector<u8>& msg, u32* addr, u16* port) override;
			std::vector<u8> SignalingProbe() override;
			void start_read_thread();
			void stop_read_thread();

			// The matching agent that shares this connection. Replies this agent has no request
			// for, and all notifications, go to it.
			void Attach(Matching* agent);
			void Detach(Matching* agent);
			// Request ids for both agents, so they can't collide on the shared connection.
			static u64 NextUid();

			u64 generate_uid(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId);
			std::vector<u8> GetCommHeader() {
				std::array<char, COMMUNICATION_ID_SIZE + 1> buffer{};
				// Format directly into buffer: 9-char ID + "_%02d"
				snprintf(buffer.data(), buffer.size(), "%.9s_%02d", commId.data, commId.num);
				//std::vector<u8> ret(data, data + COMMUNICATION_ID_SIZE);
				return std::vector<u8>(buffer.begin(), buffer.end() - 1);
			}
		private:
			void read_loop();
			bool WaitReply(BlockingCB& slot, u64 uid);
			// Waits for the server to announce a protocol this build speaks. Disconnects otherwise.
			bool WaitServerInfo();

			std::thread read_thread;
			bool running = false;
			std::atomic<bool> loggedIn{false};
			std::atomic<u32> serverVersion_{0};
			std::atomic<bool> versionRefused_{false};
			Matching* attached_ = nullptr;  // guarded by buffer_mutex

			std::mutex buffer_mutex;
			std::condition_variable buffer_cv;

			std::map<u64, NpCallback> pending;
			std::map<u64, NpTicketCallback> pendingTickets;  // guarded by buffer_mutex
			std::map<u64, NpTssCallback> pendingTss;  // guarded by buffer_mutex
			std::unordered_map<u64, RPCNResponse> notifications;
		};
	};
}
