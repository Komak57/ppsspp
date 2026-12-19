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

#include <map>

#include "Core/Net/NPAgent.h"
#include "Core/HLE/sceNpSignaling.h"

namespace net {
	// A PSN that isn't there. Nothing is connected to: sign-in succeeds, the ticket is made
	// here, and every matching request is answered from this file, with the player alone in
	// whatever room they create. For testing a game's online flow without a server.
	class FakePSN {
	public:
		class Matching : public NPAgent {
		public:
			Matching();

			bool Connect(int maxTries = 1, double timeout = 10.0f, bool* cancelConnect = nullptr) override;
			void Disconnect() override;
			bool IsConnected() override { return true; }
			bool Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb = std::nullopt) override;
			int GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb = std::nullopt) override;

			int GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) override;
			int SearchRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2SearchRoomRequest> req) override;
			int CreateJoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2CreateJoinRoomRequest> req) override;
			int JoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2JoinRoomRequest> req) override;
			int LeaveRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2LeaveRoomRequest> req) override;
			int GetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataInternalRequest* req) override;
			int SetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataInternalRequest* req) override;
			int GetRoomDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataExternalListRequest* req) override;
			int SetRoomDataExternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataExternalRequest* req) override;
			int SetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomMemberDataInternalRequest* req) override;
			int GetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomMemberDataInternalRequest* req) override;
			int SendRoomMessage(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpRoomMessageSend& send) override;
			int SetUserInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetUserInfoRequest* req) override;
			int GetUserInfoList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpUserInfoListRequest& req) override;
			int GetRoomMemberDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2RoomId roomId) override;
			int RequestSignalingInfo(std::string npid, u32 conn_id, bool isNetInfo = false) override;

			void start_read_thread() override {}
			void stop_read_thread() override {}

		private:
			// The rooms the player has made, as they were when created.
			std::map<u64, NpRoomDataInternal> rooms_;
			u64 nextRoomId_ = 1;
		};

		class Auth : public NPAuthAgent {
		public:
			Auth();
			std::unique_ptr<NPAgent> CreateAgent() override;
			bool NeedsServer() const override { return false; }
			bool Connect(int maxTries = 1, double timeout = 20.0f, bool* cancelConnect = nullptr) override;
			void Disconnect() override;
			bool Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb = std::nullopt) override;
			NPAgentType GetAuthType() const override { return NPAgentType::FAKE_PSN; }
			bool IsLoggedIn() const override { return loggedIn_; }
			bool RequestTicket(const NpTicketRequest& request, NpTicketCallback cb) override;
			// The unsigned ticket this agent hands out.
			static std::vector<u8> BuildTicket(const NpTicketRequest& request);

		private:
			bool loggedIn_ = false;
		};

		// Some games want more than one server before they go on (Ace Combat).
		static const int SERVER_COUNT = 2;
		static const int WORLDS_PER_SERVER = 8;
		// The first member id a room gives out, as on the real thing.
		static const u16 FIRST_MEMBER_ID = 16;
	};
}
