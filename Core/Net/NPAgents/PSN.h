#pragma once

#include "Core/Net/NPAgent.h"

namespace net {
	// Sony's own servers. Finds a title's matching servers the way the firmware does, from the
	// matching.xml resource, and goes no further: the protocol behind them isn't known. There
	// is no ticket to be had either.
	class PSN {
	public:
		class Matching : public NPAgent {
		public:
			~Matching();
			Matching(std::string host, int port);

			bool Connect(int maxTries = 1, double timeout = 10.0f, bool* cancelConnect = nullptr) override;
			void Disconnect() override;
			bool Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb = std::nullopt) override;
			int GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb = std::nullopt) override;

			int GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) override;
			int RequestSignalingInfo(std::string npid, u32 conn_id, bool isNetInfo = false) override;
			int SearchRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2SearchRoomRequest> req) override;
			int CreateJoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2CreateJoinRoomRequest> req) override;

			void start_read_thread() override;
			void stop_read_thread() override;
		private:
			bool running = false;
		};

		class Auth : public NPAuthAgent {
		public:
			~Auth();
			Auth(std::string host, int port);
			std::unique_ptr<NPAgent> CreateAgent() override;
			bool Connect(int maxTries = 2, double timeout = 20.0f, bool* cancelConnect = nullptr) override;
			void Disconnect() override;
			bool Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb = std::nullopt) override;
			NPAgentType GetAuthType() const override { return NPAgentType::PSN; }
			int GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb = std::nullopt) override;
		};
	};
}
