// A copy of RPCN.cpp that is taken to the next RPCN protocol version first.

#include "Core/Net/NPAgent.h"
#include "Common/Thread/ThreadUtil.h"
#include "Core/Net/NPAgents/RPCN.h"
#include "Core/HLE/sceNpSignaling.h"
#include <TimeUtil.h>
#include <chrono>
#include <Core/HLE/HLE.h>
#include <Common/File/FileDescriptor.h>
#include "Common/File/FileUtil.h"
#include "Core/MemMapHelpers.h"
// #include <Core/Net/SignalingHandler.h>
#include <Core/HLE/proAdhoc.h>
#include <System/OSD.h>
#include <Core/HLE/sceNp.h>
#include <Core/HLE/sceNp2.h>
#include <Core/Net/NPAgents/RPCNHelpers.h>
#include <Data/Text/I18n.h>
#include <Core/CoreTiming.h>
#include <Core/Config.h>
#include <Core/Util/PortManager.h>
#include <Core/Debugger/Np2Printer.h>
#include "Core/Net/NPAgent.h"
#include "Core/HLE/sceNpSignaling.h"
#include <Core/System.h>
#include "Core/HLE/sceRtc.h"
#include <Core/HLE/SocketManager.h>
#include <Core/HLE/sceNetInet.h>
#include <Core/HLE/sceNetApctl.h>
#include <Core/HLE/NetInetConstants.h>
#include <Core/HLE/sceKernelEventFlag.h>
#include "Common/StringUtils.h"

using namespace std::literals::chrono_literals;

namespace net {
	// The wire room as the cache keeps it. Defined with the notifications.
	static NpRoomDataInternal ToHost(np2::RoomDataInternal w);
	static NpUserInfo ToHost(np2::UserInfo w);

	// A room's signaling options, which the server sends back with the room from protocol 30
	// (rpcn room_manager.rs, to_OptParam): what the creator asked for, or nothing at all.
	static SceNpMatching2SignalingOptions ToHost(np2::OptParam w) {
		SceNpMatching2SignalingOptions options{};
		options.type = (SceNpMatching2SignalingType)w.type();
		options.flag = (SceNpMatching2SignalingFlag)w.flag();
		options.hubMemberId = (SceNpMatching2RoomMemberId)w.hubMemberId();
		return options;
	}

	// FIXME: Populate with actual connection credentials for RPCN
	RPCN::Matching::Matching(std::string host, int port, RPCN::Auth* session) : session_(session), shared_(session != nullptr) {
		this->host_ = host;
		this->port_ = port;

		this->cache.clear();
		//std::string certificate = "";
		//InitializeSSL(certificate);
	}

	RPCN::Matching::~Matching() {
		NOTICE_LOG(Log::sceNet, "~NPAgent");
		// Always: the read thread has to be joined even if the server already closed on us.
		Disconnect();
	}

	void RPCN::Matching::Disconnect() {
		if (shared_) {
			NOTICE_LOG(Log::sceNet, "NPAgent::Disconnect() - leaving the shared session");
			if (session_) {
				session_->Detach(this);
				session_ = nullptr;
			}
			return;
		}
		NOTICE_LOG(Log::sceNet, "NPAgent::Disconnect()");
		cancelled = true;
		// Also when the loop already ended by itself, so its thread gets joined.
		stop_read_thread();
		// Not only while `connected`: the read loop clears that when the server closes on us.
		if (tls.enabled) {
			EndSession(0.5);
			// First shut down network I/O so ssl_read unblocks
			ResetSSL();
		}
		else {
			if ((intptr_t)sock_ != -1) {
				closesocket(sock_);
				sock_ = -1;
			}
		}
		connected = false;
	}

	u64 RPCN::Matching::generate_uid(SceNpMatching2ContextId ctxId = 0, SceNpMatching2RequestId reqId = 0)
	{
		if (ctxId != 0 || reqId != 0)
			return static_cast<u64>(ctxId) << 32 | static_cast<u64>(reqId);

		return RPCN::Auth::NextUid();
	}

	bool RPCN::Matching::IsConnected() {
		if (shared_)
			return session_ && session_->IsLoggedIn();
		return connected;
	}

	bool RPCN::Matching::Send(Packet* packet, double timeout, bool* cancelled) {
		if (!shared_)
			return NPAgent::Send(packet, timeout, cancelled);
		if (!session_ || !session_->IsLoggedIn()) {
			ERROR_LOG(Log::IO, "Send Failed - Not signed in");
			return false;
		}
		// A failed send closes the session, for every user of it.
		return session_->Send(packet, timeout, nullptr);
	}

	// Waits for the reply to a blocking request. Gives up when the connection goes down, so a
	// lost server can't hang the calling thread.
	bool RPCN::Matching::WaitReply(BlockingCB& slot, u64 uid) {
		std::unique_lock<std::mutex> lk(slot.m);
		while (!slot.cv.wait_for(lk, std::chrono::milliseconds(100), [&] { return slot.done; })) {
			if (IsConnected())
				continue;
			lk.unlock();
			// The callback refers to slot, which is about to go away.
			std::lock_guard<std::mutex> lock(buffer_mutex);
			pending.erase(uid);
			return false;
		}
		return true;
	}

	void RPCN::Matching::start_read_thread() {
		if (running) return;
		// A loop that ended by itself (the server closed the connection) still has to be joined.
		if (read_thread.joinable())
			read_thread.join();
		running = true;
		read_thread = std::thread(&RPCN::Matching::read_loop, this);
	}

	void RPCN::Matching::stop_read_thread() {
		cancelled = true;
		running = false;
		// Reply callbacks run on the read thread and may disconnect. It can't join itself: the
		// loop sees `running` and ends, and the next start or stop from outside joins it.
		if (read_thread.joinable() && read_thread.get_id() != std::this_thread::get_id())
			read_thread.join();
	}

	namespace np {
		static bool is_valid_npid(const SceNpId& npid)
		{
			if (!std::all_of(npid.handle.data, npid.handle.data + 16, [](char c) { return std::isalnum(c) || c == '-' || c == '_' || c == 0; })
				|| npid.handle.data[16] != 0
				|| !std::all_of(npid.handle.dummy, npid.handle.dummy + 3, [](char val) { return val == 0; }))
			{
				return false;
			}

			return true;
		}
	}

	void RPCN::Matching::read_loop() {
		// Attached for anything a reply handler does that reaches Java on Android (file access).
		AndroidJNIThreadContext jniContext;
		while (running && !cancelled) {
			Packet packet;
			int ret = Recv(&packet, &cancelled); // Uses NPAuthAgent::Recv
			if (cancelled)
				return;
			if (ret <= 0) {
				ERROR_LOG(Log::sceNet, "RPCN matching connection lost (read returned %d, connected=%d)", ret, (int)connected);
				Disconnect();
				return;
			}

			//int i;
			std::string hexdata = "";
			//for (i = 0; i < packet.Length(); i++) {
			//	char const c = packet.Data()[i];
			//	hexdata += hex_chars[(c & 0xF0) >> 4];
			//	hexdata += hex_chars[(c & 0x0F) >> 0];
			//}
			//DEBUG_LOG(Log::sceNet, "NPAgent::Recv('%s')", hexdata.c_str());

			if (packet.Length() < RPCN_HEADER_SIZE) {
				ERROR_LOG(Log::sceNet, "RPCN Malformed Packet Length (%d)", packet.Length());
				Disconnect();
				return;
			}

			PacketHeader header;
			memcpy(&header, packet.Data(), sizeof(PacketHeader));
			// Get data and assign it to the request id related buffer
			RPCNResponse buf;
			buf.header = header;
			buf.data.insert(buf.data.end(), packet.Data() + RPCN_HEADER_SIZE, packet.Data() + packet.Length());
			buf.stream = new vec_stream(buf.data);

			if (!Dispatch(buf)) {
				running = false;
				Disconnect();
				return;
			}

			buffer_cv.notify_all();
		}
	}

	// On a shared session this runs on the session's read thread.
	bool RPCN::Matching::Dispatch(RPCNResponse& buf) {
		const PacketHeader& header = buf.header;
		std::string hexdata = "";
		{
			SceNpMatching2ContextId ctxId = static_cast<u32>(header.uid >> 32);
			SceNpMatching2RequestId reqId = header.uid & 0xFFFFFFFF;
			u64 retval = 0;

			std::lock_guard<std::mutex> lock(buffer_mutex);
			switch ((PacketType)header.request) {
				case PacketType::Reply:
					if (buf.data.empty()) {
						ERROR_LOG(Log::sceNet, "RPCN Malformed Packet Length (%d)", (int)(RPCN_HEADER_SIZE + buf.data.size()));
						return false;
					}
					buf.error = buf.stream->get<u8>();
					if ((ErrorType)buf.error != ErrorType::NoError) {
						if (buf.error > sizeof(PacketTypeNames))
							ERROR_LOG(Log::sceNet, "RPCN Read Error %d: %s", buf.error, hexdata.c_str());
						else
							ERROR_LOG(Log::sceNet, "RPCN Read Error 0x0%01X: %s", buf.error, PacketTypeNames[buf.error]);
					}
					INFO_LOG(Log::Matching, "REPLY to command %d (ctx %d, req %08x): error %d, %d bytes", (int)header.command, ctxId, reqId, buf.error, (int)buf.data.size());
					switch ((CommandType)header.command) {
					case CommandType::GetServerList: GetServers_Reply(ctxId, reqId, buf); break;
					case CommandType::GetWorldList: GetWorldInfo_Reply(ctxId, reqId, buf); break;
					case CommandType::SearchRoom: SearchRoom_Reply(ctxId, reqId, buf); break;
					case CommandType::CreateRoom: CreateJoinRoom_Reply(ctxId, reqId, buf); break;
					case CommandType::JoinRoom: JoinRoom_Reply(ctxId, reqId, buf); break;
					case CommandType::LeaveRoom: LeaveRoom_Reply(ctxId, reqId, buf); break;
					case CommandType::GetRoomDataInternal: GetRoomDataInternal_Reply(ctxId, reqId, buf); break;
					case CommandType::SetRoomDataInternal: SetRoomDataInternal_Reply(ctxId, reqId, buf); break;
					case CommandType::SetRoomDataExternal: SetRoomDataExternal_Reply(ctxId, reqId, buf); break;
					case CommandType::GetRoomDataExternalList: GetRoomDataExternalList_Reply(ctxId, reqId, buf); break;
					case CommandType::GetRoomMemberDataExternalList: GetRoomMemberDataExternalList_Reply(ctxId, reqId, buf); break;
					case CommandType::SetRoomMemberDataInternal: SetRoomMemberDataInternal_Reply(ctxId, reqId, buf); break;
					case CommandType::GetRoomMemberDataInternal: GetRoomMemberDataInternal_Reply(ctxId, reqId, buf); break;
					case CommandType::SendRoomMessage: SendRoomMessage_Reply(ctxId, reqId, buf); break;
					case CommandType::SetUserInfo: SetUserInfo_Reply(ctxId, reqId, buf); break;
					case CommandType::RequestSignalingInfos: RequestSignalingInfo_Reply(ctxId, reqId, buf); break;
					case CommandType::Login: retval = Login_Reply(ctxId, reqId, buf); break;
					case CommandType::GetNetworkTime: retval = GetNetworkTime_Reply(ctxId, reqId, buf); break;
					default: break; // Response is synchronous
				}

				if (pending.find(header.uid) != pending.end()) {
					NOTICE_LOG(Log::sceNet, "Triggering Callback");
					if (pending[header.uid].callback != nullptr) {
						NpResponse resp{};
						resp.error = buf.error;
						resp.value = retval;
						pending[header.uid].callback(resp);
					}
					pending.erase(header.uid);
				}
				// The server treats this one as fatal too. The request's own handler has
				// already told the game about the failure.
				if ((ErrorType)buf.error == ErrorType::Malformed) {
					ERROR_LOG(Log::sceNet, "RPCN rejected a request as malformed, disconnecting");
					return false;
				}
				break;
				case PacketType::Notification:
				switch ((NotificationType)header.command) {
				case NotificationType::UserJoinedRoom: Notify(NotificationType::UserJoinedRoom, buf); break;
				case NotificationType::RoomMessageReceived: Notify(NotificationType::RoomMessageReceived, buf); break;
				case NotificationType::UserLeftRoom: Notify(NotificationType::UserLeftRoom, buf); break;
				case NotificationType::RoomDestroyed: Notify(NotificationType::RoomDestroyed, buf); break;
				case NotificationType::UpdatedRoomDataInternal: Notify(NotificationType::UpdatedRoomDataInternal, buf); break;
				case NotificationType::UpdatedRoomMemberDataInternal: Notify(NotificationType::UpdatedRoomMemberDataInternal, buf); break;
				case NotificationType::SignalingHelper: Notify(NotificationType::SignalingHelper, buf); break;
					// GUI
				case NotificationType::MemberJoinedRoomGUI:
				case NotificationType::MemberLeftRoomGUI:
				case NotificationType::RoomDisappearedGUI:
				case NotificationType::RoomOwnerChangedGUI:
				case NotificationType::UserKickedGUI:
				case NotificationType::QuickMatchCompleteGUI:
					ERROR_LOG(Log::sceNet, "Unhandled GUI Notification: %s", NotificationTypeNames[header.command]);
					break;
				default:
					NOTICE_LOG(Log::sceNet, "RPCN Unknown Notification: %d", header.command);
					notifications[header.uid] = buf;
				}
				break;
			case PacketType::ServerInfo:
			{
				// Only on a connection of its own. A shared session checks this in its Connect().
				const u32 version = buf.stream->get<u32>();
				if (buf.stream->is_error() || version != RPCN::GetVersion()) {
					ERROR_LOG(Log::sceNet, "RPCN server speaks protocol %u, this build speaks %u. Disconnecting.", version, RPCN::GetVersion());
					return false;
				}
				INFO_LOG(Log::sceNet, "Server is communicating on version %u", version);
				break;
			}
			default:
				WARN_LOG(Log::sceNet, "RPCN Responded with UNHANDLED PacketType (%d)", header.request);
				break;
			}
		}
		return true;
	}

	bool RPCN::Matching::Connect(int maxTries, double timeout, bool* cancelConnect) {
		// The session is connected and logged in by the sign-in dialog, never from here.
		if (shared_)
			return IsConnected();
		// Finish off any previous connection first.
		Disconnect();

		std::string certPem = ""; // No cert, obtain through handshake
		auto cert_path = GetSysDirectory(DIRECTORY_CACHE) / (host_ + ".pem");
		if (File::Exists(cert_path)) {
			File::ReadTextFileToString(cert_path, &certPem);
		}
		InitializeSSL(certPem);
		mbedtls_ssl_conf_ciphersuites(&tls.sslConfig, forceCiphers);
		mbedtls_ssl_conf_max_version(&tls.sslConfig, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
		if (cancelConnect)
			WARN_LOG(Log::sceNet, "UNTESTED RPCN::Auth::Connect(%i, %f, %s)", maxTries, timeout, (*cancelConnect? "true":"false"));
		else
			WARN_LOG(Log::sceNet, "UNTESTED RPCN::Auth::Connect(%i, %f, %s)", maxTries, timeout, "NULL");
		cancelled = false;
		if (port_ <= 0) {
			ERROR_LOG(Log::IO, "Connect - Bad port");
			return false;
		}
		if (connected) {
			ResetSSL();
			connected = false;
		}

		sockaddr_in client_addr;
		socklen_t client_addr_size;

		auto start_time = std::chrono::high_resolution_clock::now();
		auto end_time = std::chrono::high_resolution_clock::now();
		long long duration_ms = 0;
		for (int tries = maxTries; tries > 0; --tries) {
			mbedtls_ssl_setup(&tls.sslCtx, &tls.sslConfig);
			for (addrinfo* possible = resolved_; possible != nullptr; possible = possible->ai_next) {
				if (possible->ai_family != AF_INET && possible->ai_family != AF_INET6)
					continue;

				Packet packet = Packet();
				int ret;
				/*
				 * 1. Start the connection
				 */
				char ip_address[INET6_ADDRSTRLEN]{};
				const void* host_addr = possible->ai_family == AF_INET6
					? (const void*)&((sockaddr_in6*)possible->ai_addr)->sin6_addr
					: (const void*)&((sockaddr_in*)possible->ai_addr)->sin_addr;
				inet_ntop(possible->ai_family, host_addr, ip_address, sizeof(ip_address));
				char portStr[8]{};
				memcpy(portStr, std::to_string(port_).c_str(), std::to_string(port_).length());
				if ((ret = NetConnectFromConfig(&tls.netCtx, ip_address, portStr)) != 0) {
					char errbuf[128];
					mbedtls_strerror(ret, errbuf, sizeof(errbuf));
					ERROR_LOG(Log::sceNet, "Connect - mbedtls_net_connect(netCtx, %s, %s, PROTO_TCP) call failed with -0x%04x (%s))", ip_address, portStr, ret, errbuf);
					goto sslretry;
				}
				// Set NonBlocking
				fd_util::SetNonBlocking(tls.netCtx.fd, true);
				/*
				 * 2. Setup stuff
				 */
				if ((ret = mbedtls_ssl_setup(&tls.sslCtx, &tls.sslConfig)) != 0) {
					ERROR_LOG(Log::sceNet, "Connect - mbedtls_ssl_setup returned 0x%04x", ret);
					goto sslretry;
				}

				//if ((ret = mbedtls_ssl_set_hostname(&sslCtx, possible->ai_addr->sa_data)) != 0) {
				if ((ret = mbedtls_ssl_set_hostname(&tls.sslCtx, host_.c_str())) != 0) {
					char errbuf[128];
					mbedtls_strerror(ret, errbuf, sizeof(errbuf));
					ERROR_LOG(Log::sceNet, "Connect - mbedtls_ssl_set_hostname returned -0x%04x (%s)", (unsigned int)-ret, errbuf);
					goto sslretry;
				}

				mbedtls_ssl_set_bio(&tls.sslCtx, &tls.netCtx, mbedtls_net_send, mbedtls_net_recv, NULL);

				/*
				 * 4. Handshake
				 */
				NOTICE_LOG(Log::sceNet, "Connect - Performing the SSL/TLS handshake...");

				start_time = std::chrono::high_resolution_clock::now();
				while ((ret = mbedtls_ssl_handshake(&tls.sslCtx)) != 0) {
					if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
						char errbuf[128];
						mbedtls_strerror(ret, errbuf, sizeof(errbuf));
						ERROR_LOG(Log::sceNet, "SSLConnect - mbedtls_ssl_handshake ERROR -0x%x: %s", (unsigned int)-ret, errbuf);
						goto sslretry;
					}
				}
				end_time = std::chrono::high_resolution_clock::now();
				duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time).count();
				if (duration_ms > 100)
					ERROR_LOG(Log::sceNet, "SSLConnect - Handshake took %dms", duration_ms);
				else if (duration_ms > 60)
					WARN_LOG(Log::sceNet, "SSLConnect - Handshake took %dms", duration_ms);
				else
					NOTICE_LOG(Log::sceNet, "SSLConnect - Handshake took %dms", duration_ms);
				/*
				 * 5. Verify the server certificate
				 */
				 // HTTPS Option 28 may relate to disabling this check
				NOTICE_LOG(Log::sceNet, "Connect - Verifying peer X.509 certificate...");

				/* In real life, we probably want to bail out when ret != 0 */
				u32 flags;
				if ((flags = mbedtls_ssl_get_verify_result(&tls.sslCtx)) != 0) {
					char vrfy_buf[512];

					mbedtls_x509_crt_verify_info(vrfy_buf, sizeof(vrfy_buf), "  ! ", flags);

					ERROR_LOG(Log::sceNet, "Connect - mbedtls_ssl_get_verify_result failed: %s", vrfy_buf);
					goto sslretry;
				}
				
				// 6. Certificate Generation / Caching (The new logic)
				if (!File::Exists(cert_path)) {
					const mbedtls_x509_crt* peer_cert = mbedtls_ssl_get_peer_cert(&tls.sslCtx);
					if (peer_cert != nullptr) {
						INFO_LOG(Log::sceNet, "Generating local PEM from server certificate...");
						
						// MbedTLS stores the raw DER format in peer_cert->raw
						// We need to Base64 encode it to create a PEM
						size_t b64_len = 0;
						mbedtls_base64_encode(nullptr, 0, &b64_len, peer_cert->raw.p, peer_cert->raw.len);
						
						std::vector<unsigned char> b64_buf(b64_len + 1);
						mbedtls_base64_encode(b64_buf.data(), b64_buf.size(), &b64_len, peer_cert->raw.p, peer_cert->raw.len);
						
						// Format into standard PEM with 64-character line breaks
						std::string generatedPem = "-----BEGIN CERTIFICATE-----\n";
						std::string b64_str((char*)b64_buf.data(), b64_len);
						
						for (size_t i = 0; i < b64_str.length(); i += 64) {
							generatedPem += b64_str.substr(i, 64) + "\n";
						}
						generatedPem += "-----END CERTIFICATE-----\n";
						
						// Save to disk so next time InitializeSSL(certPem) uses it securely
						File::WriteStringToFile(true, generatedPem, cert_path);
						INFO_LOG(Log::sceNet, "Saved server certificate to %s", cert_path.ToString().c_str());
					} else {
						ERROR_LOG(Log::sceNet, "Server did not provide a certificate during handshake.");
						goto sslretry;
					}
				}

				INFO_LOG(Log::sceNet, "Connect - Connection Successful. TLS: %s, Cipher: %s", mbedtls_ssl_get_version(&tls.sslCtx), mbedtls_ssl_get_ciphersuite(&tls.sslCtx));
				connected = true;
				// STUN_addr = std::move(possible);

				// Obtain our local IP address related to our connection to the RPCN server
				client_addr_size = sizeof(client_addr);
				if (getsockname(tls.netCtx.fd, reinterpret_cast<struct sockaddr*>(&client_addr), &client_addr_size) != 0)
				{
					ERROR_LOG(Log::sceNet, "Failed to get the client address from the socket!");
				}
				// Start reading data
				start_read_thread();
				return true;
			sslretry:
				INFO_LOG(Log::sceNet, "Connect - Connection Failed, retrying");
				// Drop this attempt only. The TLS config has to survive for the next address, and
				// ResetSSL() must not run twice on one context.
				mbedtls_net_free(&tls.netCtx);
				mbedtls_ssl_free(&tls.sslCtx);
				mbedtls_ssl_init(&tls.sslCtx);
				continue;
			}
			sleep_ms(1, "connect");
		}
		// Every address failed. Release the TLS state so the next Connect() starts clean.
		mbedtls_net_free(&tls.netCtx);
		mbedtls_ssl_free(&tls.sslCtx);
		mbedtls_ssl_init(&tls.sslCtx);
		mbedtls_ssl_config_free(&tls.sslConfig);
		tls.enabled = false;
		return false;
	}

	bool RPCN::Matching::Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
		// npid
		// password
		// token

		// Send CommandType::Login, req_id, data, packet_data

		// Get Reply
		// online_name
		// avatar_url
		// user_id 
		// friends (PS3)

		// Disconnect on Error
		// Disconnect on malformed data
		if (shared_)
			return IsConnected();
		Packet packet = Packet();
		packet.Write(npid);
		packet.Write((u8)0);
		packet.Write(password);
		packet.Write((u8)0);
		packet.Write(token);
		packet.Write((u8)0);

		auto reqId = generate_uid();
		packet.Pack(CommandType::Login, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot{};
		if (isBlocking) {
			cb = NpCallback();
			cb->callback = [&slot](NpResponse resp) {
				std::lock_guard<std::mutex> lk(slot.m);
				slot.response = resp;
				slot.done = true;
				slot.cv.notify_one();
			};
			cb->timeout = 10*1000*1000;
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::Matching, "Sending Login Request");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			return false;
		}

		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return 0;
			return slot.response.value;
		}
		/*Packet response = Packet();
		int ret = Recv(&response);
		if (ret < 0) {
			ERROR_LOG(Log::Matching, "Failed to read response -0x%04x", -ret);
			return false;
		}*/
		/*auto resp = take_pending_request(reqId);

		switch ((ErrorType)resp.error) {
		case ErrorType::NoError:
			break;
		case ErrorType::LoginError:
			ERROR_LOG(Log::Matching, "Login Error");
			return SCE_NP_MATCHING2_SERVER_ERROR_BUSY;
		case ErrorType::LoginAlreadyLoggedIn:
			ERROR_LOG(Log::Matching, "User is already signed in");
			return SCE_NP_MATCHING2_SERVER_ERROR_ALREADY_JOINED;
		case ErrorType::LoginInvalidUsername:
			ERROR_LOG(Log::Matching, "Invalid Login Credentials");
			return SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_USER;
		case ErrorType::LoginInvalidPassword:
			ERROR_LOG(Log::Matching, "Invalid Login Credentials");
			return SCE_NP_MATCHING2_SERVER_ERROR_PASSWORD_MISMATCH;
		case ErrorType::LoginInvalidToken:
			ERROR_LOG(Log::Matching, "Invalid Token");
			return SCE_NP_MATCHING2_SERVER_ERROR_INVALID_TICKET;
		default:
			ERROR_LOG(Log::Matching, "Unable to Log In (%d)", resp.error);
			return SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST;
		}
		resp.stream = new vec_stream(resp.data, 1);

		auto name = resp.stream->get_string(false);
		memcpy(&online_name.data, name.c_str(),
			std::min<size_t>(49, name.length()));
		auto avatar = resp.stream->get_string(false);
		memcpy(&avatar_url.data, avatar.c_str(),
			std::min<size_t>(127, avatar.length()));
		user_id.store(resp.stream->get<s64>());

		NpSetNpId(g_Config.sInfraNpId);*/

		return true;
	}
	bool RPCN::Matching::Login_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		resp.stream = new vec_stream(resp.data, 1);

		auto name = resp.stream->get_string(false);
		memcpy(&online_name.data, name.c_str(),
			std::min<size_t>(49, name.length()));
		auto avatar = resp.stream->get_string(false);
		memcpy(&avatar_url.data, avatar.c_str(),
			std::min<size_t>(127, avatar.length()));
		user_id.store(resp.stream->get<s64>());

		NpSetNpId(g_Config.sInfraNpId);

		return true;
	}

	int RPCN::Matching::GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb) {
		memcpy(&this->commId, &npTitleId, sizeof(SceNpCommunicationId));

		Packet packet = Packet();
		packet.Write(this->GetCommHeader());

		auto reqId = generate_uid();
		packet.Pack(CommandType::GetServerList, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot{};
		if (isBlocking) {
			cb = {
				[&slot](NpResponse resp) {
					std::lock_guard<std::mutex> lk(slot.m);
					slot.response = resp;
					slot.done = true;
					slot.cv.notify_one();
				}, 
				10*1000*1000
			};
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::Matching, "Sending Server List Request: %llu", reqId);

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			return SCE_NP_MATCHING2_ERROR_CONNECTION_CLOSED_BY_SERVER;
		}

		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return SCE_NP_MATCHING2_ERROR_CONNECTION_CLOSED_BY_SERVER;
			return slot.response.value;
		}
		/*auto resp = take_pending_request(reqId);
		if (resp.error != (u8)ErrorType::NoError)
			return resp.error;
		resp.stream = new vec_stream(resp.data, 1);

		u16 num_servs = resp.stream->get<u16>();

		INFO_LOG(Log::Matching, "%d servers returned", num_servs);
		selected = nullptr;
		if (npServer)
			npServer->servers.clear();
		for (u16 i = 0; i < num_servs; i++)
		{
			NPServerInfo server{};
			server.nptype = NPAgentType::RPCN;
			server.id = resp.stream->get<SceNpMatching2ServerId>();
			//server.num = i+1;
			server.host = this->host_;
			server.port = this->port_;
			server.status = SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE;

			INFO_LOG(Log::Matching, " - ID: %d", server.id);
			//INFO_LOG(Log::Matching, " - Num: %d", server.num);
			INFO_LOG(Log::Matching, " - Availability: %d", server.status);

			npServer->servers.push_back(server);
			//serversPtr->emplace(server_id, net::CreateNPAgent(net::NPAgentType::RPCN, server_id, this->host_, this->port_, SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE));
		}
		if (resp.stream->is_error()) {
			npServer->servers.clear();
			ERROR_LOG(Log::Matching, "Malformed reply to GetServerList command");
			return SCE_NP_MATCHING2_ERROR_CONNECTION_CLOSED_BY_SERVER;
		}*/
		//serversPtr->emplace(1, net::CreateNPAgent(net::NPAgentType::RPCN, 1, "rpcn.revurb.us", 31313, SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE));
		//serversPtr->emplace(2, net::CreateNPAgent(net::NPAgentType::RPCN, 2, "rpcn.revurb.us", 3657, SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE));
		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::GetServers_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return -resp.error;
		resp.stream = new vec_stream(resp.data, 1);

		u16 num_servs = resp.stream->get<u16>();

		INFO_LOG(Log::Matching, "%d servers returned", num_servs);
		selected = nullptr;
		if (npServer)
			npServer->servers.clear();
		for (u16 i = 0; i < num_servs; i++)
		{
			NPServerInfo server{};
			server.nptype = NPAgentType::RPCN;
			server.id = resp.stream->get<SceNpMatching2ServerId>();
			//server.num = i+1;
			server.host = this->host_;
			server.port = this->port_;
			server.status = SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE;

			INFO_LOG(Log::Matching, " - ID: %d", server.id);
			//INFO_LOG(Log::Matching, " - Num: %d", server.num);
			INFO_LOG(Log::Matching, " - Availability: %d", server.status);

			npServer->servers.push_back(server);
			//serversPtr->emplace(server_id, net::CreateNPAgent(net::NPAgentType::RPCN, server_id, this->host_, this->port_, SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE));
		}
		if (resp.stream->is_error()) {
			npServer->servers.clear();
			ERROR_LOG(Log::Matching, "Malformed reply to GetServerList command");
			return SCE_NP_MATCHING2_ERROR_CONNECTION_CLOSED_BY_SERVER;
		}
		return SCE_NP_MATCHING2_OKAY;
	}

	u64 RPCN::Matching::GetNetworkTime(std::optional<NpCallback> cb) {
		Packet packet = Packet();

		auto reqId = generate_uid();
		packet.Pack(CommandType::GetNetworkTime, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot{};
		if (isBlocking) {
			cb = NpCallback();
			cb->callback = [&slot](NpResponse resp) {
				std::lock_guard<std::mutex> lk(slot.m);
				slot.response = resp;
				slot.done = true;
				slot.cv.notify_one();
			};
			cb->timeout = 10*1000*1000;
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::Matching, "Sending Get Network Time Request");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			return false;
		}

		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return 0;
			return slot.response.value;
		}
		/*auto resp = take_pending_request(reqId);
		if (resp.error != (u8)ErrorType::NoError)
			return -2;
		resp.stream = new vec_stream(resp.data, 1);

		u64 tick = resp.stream->get<u64>();

		if (resp.stream->is_error()) {
			ERROR_LOG(Log::Matching, "Malformed reply to GetNetworkTime command");
			return -3;
		}
		return tick;*/
		return true;
	}
	u64 RPCN::Matching::GetNetworkTime_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return 0;
		resp.stream = new vec_stream(resp.data, 1);

		u64 tick = resp.stream->get<u64>();

		if (resp.stream->is_error()) {
			ERROR_LOG(Log::sceNet, "Malformed reply to GetNetworkTime command");
			resp.error = (u8)ErrorType::Malformed;
			return 0;
		}
		return tick;
	}

	int RPCN::Matching::GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) {
		memcpy(&this->commId, &npTitleId, sizeof(SceNpCommunicationId));

		Packet packet = Packet();
		packet.Write(this->GetCommHeader());
		// RPCN takes server_id in Big Endian
		packet.Write(u8((this->selected->id) & 0xFF));
		packet.Write(u8((this->selected->id >> 8) & 0xFF));

		packet.Pack(CommandType::GetWorldList, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Requesting World Info for Server %d", this->selected->id);

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}
		//worldInfoOut->emplace(worldInfo.worldId, worldInfo);
		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::GetWorldInfo_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0);
		resp.stream = new vec_stream(resp.data, 1);

		// Currently under the assumption that the first byte is some error code
		size_t offset = 1;
		u32 num_worlds = resp.stream->get<u32>();
		//num_worlds = 8;

		// First attempts for new games won't contain a world.
		if (num_worlds == 0) {
			ERROR_LOG(Log::Matching, "No Worlds Returned");
			// Retry if the server has automatic server creation
			if (tries < RETRY_COUNT) {
				tries++;
				return GetWorldInfo(ctxId, reqId, this->selected->id, this->commId);
			}
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_WORLD, 0);
		}

		static_assert(sizeof(PSPList<SceNpMatching2World>) == 0x40, "Size mismatch!");

		u32 alloc = sizeof(SceNpMatching2GetWorldInfoListResponse);
		auto response = PSPPointer<SceNpMatching2GetWorldInfoListResponse>::Create(np_memory.Alloc(alloc));
		response->worldNum = num_worlds;
		// Allocate space for all worlds
		u32 worldsSize = sizeof(PSPList<SceNpMatching2World>) * num_worlds;
		// We have a maximum size
		if (worldsSize > SCE_NP_MATCHING2_EVENT_DATA_MAX_SIZE_GetWorldInfoList)
			worldsSize = SCE_NP_MATCHING2_EVENT_DATA_MAX_SIZE_GetWorldInfoList;
		response->world_list = PSPPointer<PSPList<SceNpMatching2World>>::Create(np_memory.Alloc(worldsSize));
		// Transfer WorldID
		NOTICE_LOG(Log::Matching, "Received %d worlds", num_worlds);

		// Phantasy Star MUST start with World Index 1
		// Patapon3 tries to interract with Index 0, which just means an error state
		// Ace Combat similarly does this, and requires 1 server, 8 worlds
		// Both the World Index and World ID are used in CreateJoinRoom requests
		// RPCN requests only use the WorldID, so they must be converted prior to sending requests
		//auto world_id = resp.stream->get<SceNpMatching2WorldId>();
		for (u32 i = 0; i < num_worlds; ++i) {
			response->world_list[i].next = 0;
			if (i + 1 < num_worlds)
				response->world_list[i].next = response->world_list + (i+1);
			response->world_list[i]->worldId = resp.stream->get<SceNpMatching2WorldId>();
			response->world_list[i]->curNumOfRoom = 0;
			response->world_list[i]->curNumOfTotalRoomMember = 0;
			NOTICE_LOG(Log::Matching, " - World %d => WorldId: %d", i, response->world_list[i]->worldId);
			npServer->cache.AddWorld(response->world_list[i].data);
		}

		if (resp.stream->is_error()) {
			ERROR_LOG(Log::Matching, "World Info Malformed");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_WORLD, 0);
		}


		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_OKAY, response.ptr);
	}
	int RPCN::Matching::RequestSignalingInfo(std::string npid, u32 conn_id, bool isNetInfo) {
		Packet packet = Packet();
		packet.Write(npid);
		packet.Write((u8)0);

		auto reqId = generate_uid((isNetInfo? 1: 0), conn_id);
		packet.Pack(CommandType::RequestSignalingInfos, reqId);

		INFO_LOG(Log::Matching, "Requesting Signaling Info for %s", npid.c_str());

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			return SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE;
		}
		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::RequestSignalingInfo_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId conn_id, RPCNResponse resp) {

		switch ((ErrorType)resp.error)
		{
		case ErrorType::NoError:
			break;
		case ErrorType::NotFound:
		{
			ERROR_LOG(Log::Matching, "Signaling information was requested for a user that doesn't exist or is not online");
			// Still deliver a NetinfoResult so a pending GetPeerNetInfo doesn't hang on an
			// offline/absent peer; GetPeerNetInfoResult then surfaces the failure to the game.
			if (ctxId == 1) {
				if (auto si = sigServer->get_sig_infos(conn_id))
					notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_NetinfoResult, SCE_NP_MATCHING2_SIGNALING_ERROR_MATCHING2_PEER_NOT_FOUND);
			}
			return SCE_NP_MATCHING2_SIGNALING_ERROR_MATCHING2_PEER_NOT_FOUND;
		}
		default:
			ERROR_LOG(Log::Matching, "Unexpected error in RequestSignalingInfo_Reply: %d", resp.error);
			return SCE_NP_MATCHING2_SIGNALING_ERROR_PARSER_FAILED;
		}
		resp.stream = new vec_stream(resp.data, 1);

		const auto sigAddr = PB_DECODE(SignalingAddr, resp.stream->get_rawdata());
		if (resp.stream->is_error() || !sigAddr || !sigAddr->ip()) {
			ERROR_LOG(Log::Matching, "Malformed RequestSignalingInfo_Reply");
			return SCE_NP_MATCHING2_SIGNALING_ERROR_PARSER_FAILED;
		}

		u32 addr = RPCNHelpers::RegisterIp(sigAddr->ip());
		u16 port = sigAddr->port();

		INFO_LOG(Log::Matching, "RequestSignalingInfo reply: connection %u is at %s:%d", conn_id, ip2str(addr).c_str(), port);
		sigServer->connect(conn_id, addr, port);

		// ctxId here is the isNetInfo gate packed into the high uid slot by
		// RequestSignalingInfo (1 = request originated from sceNpMatching2SignalingGetPeerNetInfo).
		// Fire NetinfoResult so the game reads the info back via GetPeerNetInfoResult(conn_id).
		// room_id/member_id/conn_status come from the peer's si (keyed by conn_id).
		if (ctxId == 1) {
			if (auto si = sigServer->get_sig_infos(conn_id))
				notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_NetinfoResult, SCE_NP_MATCHING2_OKAY);
			else
				ERROR_LOG(Log::Matching, "NetinfoResult requested for unknown conn_id %u", conn_id);
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::SearchRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2SearchRoomRequest> req) {

		np2::Builder builder;
		np2::Vec<np2_structs_IntSearchFilter> final_intfilter_vec;
		if (req->intFilterNum && req->intFilter.IsValid())
		{
			std::vector<np2::Ref<np2_structs_IntSearchFilter>> davec{};
			for (u32 i = 0; i < req->intFilterNum; i++)
			{
				auto int_attr = CreateIntAttr(builder, req->intFilter[i].attr.id, req->intFilter[i].attr.num);
				auto bin = CreateIntSearchFilter(builder, req->intFilter[i].searchOperator, int_attr);
				davec.push_back(bin);
			}
			final_intfilter_vec = builder.CreateVector(davec);
		}
		np2::Vec<np2_structs_BinSearchFilter> final_binfilter_vec;
		if (req->binFilterNum && req->binFilter.IsValid())
		{
			std::vector<np2::Ref<np2_structs_BinSearchFilter>> davec;
			for (u32 i = 0; i < req->binFilterNum; i++)
			{
				auto bin_attr = CreateBinAttr(builder, req->binFilter[i].attr.id, builder.CreateVector(Memory::GetPointerUnchecked(req->binFilter[i].attr.ptr.ptr), req->binFilter[i].attr.size));
				auto bin = CreateBinSearchFilter(builder, req->binFilter[i].searchOperator, bin_attr);
				davec.push_back(bin);
			}
			final_binfilter_vec = builder.CreateVector(davec);
		}

		np2::Vec<np2_structs_uint16> attrid_vec;
		if (req->attrIdNum && req->attrId.IsValid())
		{
			std::vector<u16> attr_ids;
			for (u32 i = 0; i < req->attrIdNum; i++)
			{
				attr_ids.push_back(req->attrId[i]);
			}
			attrid_vec = builder.CreateVector(attr_ids);
		}
		np2::SearchRoomRequestBuilder s_req(builder);
		s_req.add_option(req->option);
		s_req.add_worldId(req->worldId);
		s_req.add_lobbyId(req->lobbyId);
		s_req.add_rangeFilter_startIndex(req->rangeFilter.startIndex);
		s_req.add_rangeFilter_max(req->rangeFilter.max);
		s_req.add_flagFilter(req->flagFilter);
		s_req.add_flagAttr(req->flagAttr);
		if (req->intFilterNum)
			s_req.add_intFilter(final_intfilter_vec);
		if (req->binFilterNum)
			s_req.add_binFilter(final_binfilter_vec);
		if (req->attrIdNum)
			s_req.add_attrId(attrid_vec);

		auto req_finished = s_req.Finish();
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		//auto reqId = generate_uid();
		packet.Pack(CommandType::SearchRoom, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Requesting Search Room for World Index #%d, Lobby #%d", req->worldId, req->lobbyId);

		// NPAgent::Send('001000AB00000001000000000000004E50575230313434365F30308C0000001C0000001800240020001C0000001800140010000C0008000000040018000000200000003800000000000004000000641400000001000000CCCCCCCC180000000B0000004C004D004E004F0050005100520053005400550056000000010000000C00000008000C000700080008000000000000040C00000008000C00060008000800000000004C003F000000')
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::SearchRoom_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom, SCE_NP_MATCHING2_SIGNALING_ERROR_PARSER_FAILED, 0);
		resp.stream = new vec_stream(resp.data, 1);
		//                                                     20       12       0        8        6        1    
		// NPAgent::Recv('01 1000 28000000 0100000000000000 00 14000000 0C000000 00000600 08000400 06000000 01000000')

		//auto stream = new vec_stream(resp.data);
		auto roomResp = PB_DECODE(SearchRoomResponse, resp.stream->get_rawdata());
		if (resp.stream->is_error() || !roomResp) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom, SCE_NP_MATCHING2_SIGNALING_ERROR_PARSER_FAILED, 0);
		}
		//roomResp = _resp;

		uint32_t room_count = roomResp->rooms() ? roomResp->rooms()->size() : 0;
		uint32_t start_index = roomResp->startIndex();
		uint32_t total_rooms = roomResp->total();

		INFO_LOG(Log::Matching, " - Start Index: %d", start_index);
		INFO_LOG(Log::Matching, " - Total:       %d", total_rooms);
		INFO_LOG(Log::Matching, " - Rooms:       %d", room_count);

		u32 respSize = sizeof(SceNpMatching2SearchRoomResponse);
		u32 respPtr = np_memory.Alloc(respSize);
		auto respData = PSPPointer<SceNpMatching2SearchRoomResponse>::Create(respPtr);

		RPCNHelpers::SearchRoomResponse_to_SceNpMatching2SearchRoomResponse(np_memory, roomResp, respData);
		print_SceNpMatching2SearchRoomResponse(respData);

		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom, SCE_NP_MATCHING2_OKAY, respData.ptr);
	}
	int RPCN::Matching::CreateJoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2CreateJoinRoomRequest> req) {

		np2::Builder builder;

		np2::Vec<np2_structs_IntAttr> final_searchintattrexternal_vec;
		if (req->roomSearchableIntAttrExternalNum && req->roomSearchableIntAttrExternal.IsValid())
		{
			std::vector<np2::Ref<np2_structs_IntAttr>> davec;
			for (u32 i = 0; i < req->roomSearchableIntAttrExternalNum; i++)
			{
				auto bin = CreateIntAttr(builder, req->roomSearchableIntAttrExternal[i].id, req->roomSearchableIntAttrExternal[i].num);
				davec.push_back(bin);
			}
			final_searchintattrexternal_vec = builder.CreateVector(davec);
		}

		// WWE SmackDown vs. RAW 2009 passes roomBinAttrExternal in roomSearchableBinAttrExternal so we parse based on attribute ids

		np2::Vec<np2_structs_BinAttr> final_binattrinternal_vec;
		np2::Vec<np2_structs_BinAttr> final_searchbinattrexternal_vec;
		np2::Vec<np2_structs_BinAttr> final_binattrexternal_vec;

		std::vector<np2::Ref<np2_structs_BinAttr>> davec_binattrinternal;
		std::vector<np2::Ref<np2_structs_BinAttr>> davec_searchable_binattrexternal;
		std::vector<np2::Ref<np2_structs_BinAttr>> davec_binattrexternal;

		auto put_binattr = [&](SceNpMatching2AttributeId id, np2::Ref<np2_structs_BinAttr> bin)
		{
			switch (id)
			{
			case SCE_NP_MATCHING2_ROOM_BIN_ATTR_INTERNAL_1_ID:
			case SCE_NP_MATCHING2_ROOM_BIN_ATTR_INTERNAL_2_ID:
				NOTICE_LOG(Log::Matching, "Added %d to BinAttrInternal", id);
				davec_binattrinternal.push_back(bin);
				break;
			case SCE_NP_MATCHING2_ROOM_BIN_ATTR_EXTERNAL_1_ID:
			case SCE_NP_MATCHING2_ROOM_BIN_ATTR_EXTERNAL_2_ID:
				NOTICE_LOG(Log::Matching, "Added %d to BinAttrExternal", id);
				davec_binattrexternal.push_back(bin);
				break;
			case SCE_NP_MATCHING2_ROOM_SEARCHABLE_BIN_ATTR_EXTERNAL_1_ID:
				NOTICE_LOG(Log::Matching, "Added %d to sBinAttrInternal", id);
				davec_searchable_binattrexternal.push_back(bin);
				break;
			default:
				ERROR_LOG(Log::Matching, "Unexpected bin attribute id in createjoin_room request: 0x%x", id);
				break;
			}
		};

		if (req->roomBinAttrInternalNum && req->roomBinAttrInternal.IsValid())
		{
			for (u32 i = 0; i < req->roomBinAttrInternalNum; i++)
			{
				auto binAttr = req->roomBinAttrInternal + i;
				auto bin = CreateBinAttr(builder, binAttr->id, builder.CreateVector(Memory::GetPointerUnchecked(binAttr->ptr.ptr), binAttr->size));
				put_binattr(binAttr->id, bin);
			}
		}

		if (req->roomSearchableBinAttrExternalNum && req->roomSearchableBinAttrExternal.IsValid())
		{
			for (u32 i = 0; i < req->roomSearchableBinAttrExternalNum; i++)
			{
				auto binAttr = req->roomSearchableBinAttrExternal + i;
				auto bin = CreateBinAttr(builder, binAttr->id, builder.CreateVector(Memory::GetPointerUnchecked(binAttr->ptr.ptr), binAttr->size));
				put_binattr(binAttr->id, bin);
			}
		}

		if (req->roomBinAttrExternalNum && req->roomBinAttrExternal.IsValid())
		{
			for (u32 i = 0; i < req->roomBinAttrExternalNum; i++)
			{
				auto binAttr = req->roomBinAttrExternal + i;
				auto bin = CreateBinAttr(builder, binAttr->id, builder.CreateVector(Memory::GetPointerUnchecked(binAttr->ptr.ptr), binAttr->size));
				put_binattr(binAttr->id, bin);
			}
		}

		if (!davec_binattrinternal.empty())
			final_binattrinternal_vec = builder.CreateVector(davec_binattrinternal);

		if (!davec_searchable_binattrexternal.empty())
			final_searchbinattrexternal_vec = builder.CreateVector(davec_searchable_binattrexternal);

		if (!davec_binattrexternal.empty())
			final_binattrexternal_vec = builder.CreateVector(davec_binattrexternal);

		np2::BytesRef final_roompassword;
		// The room keeps whatever password the game gives, private slots or not. A joiner that
		// sends a password is turned away unless it matches the room's, and a room with none
		// matches nothing: White Knight Chronicles sends eight zero bytes both to create and to
		// join, with no slot mask. (RPCN room_manager.rs get_a_slot.)
		// What sceNpMatching2GetRoomPasswordLocal gives back is the password of this request
		// and nothing else (np_matching2.prx 0x14a1c: request +0x38 to room +0x68/+0x6c).
		if (req->roomPassword.IsValid()) {
			final_roompassword = builder.CreateVector(req->roomPassword->data, 8);
			npServer->cache.SetPassword(*req->roomPassword);
		} else {
			npServer->cache.ClearPassword();
			if (req->passwordSlotMask.IsValid()) {
				const u8 default_pwd[SCE_NP_MATCHING2_SESSION_PASSWORD_SIZE]{ 0x50, 0x77, 0x4E, 0x61, 0x4E, 0x00, 0x00, 0x00 };
				final_roompassword = builder.CreateVector(default_pwd, 8);
			}
		}
		np2::Vec<np2_structs_GroupConfig> final_groupconfigs_vec;
		if (req->groupConfigNum && req->groupConfig.IsValid())
		{
			std::vector<np2::Ref<np2_structs_GroupConfig>> davec;
			for (u32 i = 0; i < req->groupConfigNum; i++)
			{
				auto bin = CreateGroupConfig(builder, req->groupConfig[i].slotNum, req->groupConfig[i].withLabel ? builder.CreateVector(req->groupConfig[i].label.data, 8) : 0, req->groupConfig[i].withPassword);
				davec.push_back(bin);
			}
			final_groupconfigs_vec = builder.CreateVector(davec);
		}
		np2::Vec<char*> final_allowedusers_vec;
		if (req->allowedUserNum && req->allowedUser.IsValid())
		{
			std::vector<np2::StrRef> davec;
			for (u32 i = 0; i < req->allowedUserNum; i++)
			{
				// Some games just give us garbage, make sure npid is valid before passing
				// Ex: Aquapazza (gives uninitialized buffer on the stack and allowedUserNum is hardcoded to 100)
				if (!np::is_valid_npid(req->allowedUser[i]))
				{
					ERROR_LOG(Log::Matching, "AllowedUser is not valid NPID: %s", req->allowedUser[i].handle.data);
					continue;
				}

				auto bin = builder.CreateString(req->allowedUser[i].handle.data);
				davec.push_back(bin);
			}
			final_allowedusers_vec = builder.CreateVector(davec);
		}
		np2::Vec<char*> final_blockedusers_vec;
		if (req->blockedUserNum && req->blockedUser.IsValid())
		{
			std::vector<np2::StrRef> davec;
			for (u32 i = 0; i < req->blockedUserNum; i++)
			{
				if (!np::is_valid_npid(req->blockedUser[i]))
				{
					ERROR_LOG(Log::Matching, "BlockedUser is not valid NPID: %s", req->allowedUser[i].handle.data);
					continue;
				}

				auto bin = builder.CreateString(req->blockedUser[i].handle.data);
				davec.push_back(bin);
			}
			final_blockedusers_vec = builder.CreateVector(davec);
		}
		np2::BytesRef final_grouplabel;
		if (req->joinRoomGroupLabel.IsValid())
			final_grouplabel = builder.CreateVector(req->joinRoomGroupLabel->data, 8);
		np2::Vec<np2_structs_BinAttr> final_memberbinattrinternal_vec;

		NOTICE_LOG(Log::Matching, "Compiling %d memberBinAttrs from structured request", req->roomMemberBinAttrInternalNum);
		if (req->roomMemberBinAttrInternalNum && req->roomMemberBinAttrInternal.IsValid())
		{
			std::vector<np2::Ref<np2_structs_BinAttr>> davec;
			for (u32 i = 0; i < req->roomMemberBinAttrInternalNum; i++)
			{
				auto binAttr = req->roomMemberBinAttrInternal + i;
				NOTICE_LOG(Log::Matching, " - ID: %d, Size: %d", binAttr->id, binAttr->size);
				auto bin = CreateBinAttr(builder, binAttr->id, builder.CreateVector(Memory::GetPointerUnchecked(binAttr->ptr.ptr), binAttr->size));
				davec.push_back(bin);
			}
			final_memberbinattrinternal_vec = builder.CreateVector(davec);
		}
		np2::Ref<np2_structs_OptParam> final_optparam;
		if (req->sigOptions.IsValid())
			final_optparam = CreateOptParam(builder, req->sigOptions->type, req->sigOptions->flag, req->sigOptions->hubMemberId);
		u64 final_passwordSlotMask = 0;
		if (req->passwordSlotMask.IsValid())
			final_passwordSlotMask = *req->passwordSlotMask;

		auto req_finished = CreateCreateJoinRoomRequest(builder, req->worldId, req->lobbyId, req->maxSlot, req->flagAttr, final_binattrinternal_vec, final_searchintattrexternal_vec,
			final_searchbinattrexternal_vec, final_binattrexternal_vec, final_roompassword, final_groupconfigs_vec, final_passwordSlotMask, final_allowedusers_vec, final_blockedusers_vec, final_grouplabel,
			final_memberbinattrinternal_vec, req->teamId, final_optparam);
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::CreateRoom, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Requesting Create Join for World #%d, Lobby #%d", req->worldId, req->lobbyId);

		// NPAgent::Send('001000AB00000001000000000000004E50575230313434365F30308C0000001C0000001800240020001C0000001800140010000C0008000000040018000000200000003800000000000004000000641400000001000000CCCCCCCC180000000B0000004C004D004E004F0050005100520053005400550056000000010000000C00000008000C000700080008000000000000040C00000008000C00060008000800000000004C003F000000')
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::CreateJoinRoom_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError) {
			switch ((ErrorType)resp.error) {
			case ErrorType::Malformed:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0); // "Malformed Request"
			case ErrorType::NotFound:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0); // "Send Failed"
			case ErrorType::RoomGroupMaxSlotMismatch:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_INVALID_GROUP_SLOT_NUM, 0); // "Group Max Slot Mismatch"
			case ErrorType::RoomPasswordMissing:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_INVALID_PASSWORD_SLOT_MASK, 0); // "Password Slot Mask Missing"
			case ErrorType::RoomGroupNoJoinLabel:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_DUPLICATE_GROUP_LABEL, 0); // "Group No Join Label"
				break;
			default:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, resp.error, 0); // "Unknown Error creating room"
			}
		}
		resp.stream = new vec_stream(resp.data, 1);

		auto _context = ctx.find(ctxId);
		if (_context == ctx.end())
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND, 0); // "Context not Found"
		// 01 0D00 84010000 0100000000000000 00 700100002000000000001A00280026002000000018000000140010000E000000080004001A000000240000000000008400001000780000000C00000008000000000000000100000000000001020000003800000004000000DAFFFFFF000010000C000000E9118EA058FCE20068FFFFFF00005800040000000000000000000A0014000C00060008000A000000000010000C000000E9118EA058FCE20098FFFFFF000057000400000000000000010000001800000014001C000800140006000000000005000C001000140000000002100058000000000000800C000000FC118EA058FCE200010000000C00000008001000080004000800000014000000FC118EA058FCE20008000C00060008000800000000005900040000000000000000000A001000040008000C000A00000030000000240000000400000015000000687474703A2F2F44756D6D7941766174617255726C00000003000000666F78001000000052504353335F5A53675363633444377800000000

		//auto stream = new vec_stream(resp.data);
		// The room comes wrapped, with the signaling options the server settled on beside it.
		auto createResp = PB_DECODE(CreateRoomResponse, resp.stream->get_rawdata());
		if (resp.stream->is_error() || !createResp || !createResp->internal()) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0);
		}
		const auto roomData = createResp->internal();
		
		u32 respSize = sizeof(SceNpMatching2CreateJoinRoomResponse);
		auto respData = PSPPointer<SceNpMatching2CreateJoinRoomResponse>::Create(np_memory.Alloc(respSize));

		u32 infoSize = sizeof(SceNpMatching2RoomDataInternal);
		respData->roomDataInternal = PSPPointer<SceNpMatching2RoomDataInternal>::Create(np_memory.Alloc(infoSize));
		SceNpId* npId = NpGetNpId();
		RPCNHelpers::RoomDataInternal_to_SceNpMatching2RoomDataInternal(np_memory, roomData, respData->roomDataInternal, npId, _context->second->include_onlinename, _context->second->include_avatarurl);
		print_SceNpMatching2CreateJoinRoomResponse(respData);

		// Cache Rooms
		//rooms.push_back(roomData);
		npServer->cache.AddRoom(ToHost(roomData));
		npServer->cache.SavePassword(respData->roomDataInternal->roomId);
		if (const auto optParam = createResp->opt_param()) {
			npServer->cache.SetSignalingOptions(respData->roomDataInternal->roomId, ToHost(optParam));
		}

		int ret = notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_OKAY, respData.ptr);
		// Force a join-room event
		//auto host = respData->roomDataInternal->memberList.me;
		//if (host) {
		//	u32 _size = sizeof(SceNpMatching2RoomMemberUpdateInfo);
		//	u32 ptr = np_memory.Alloc(_size);
		//	auto notif = PSPPointer<SceNpMatching2RoomMemberUpdateInfo>::Create(ptr);
		//	// Populate from the host's member data
		//	notif->roomMemberDataInternal = host;
		//	notif->eventCause = 0;
		//	notif->optData.length = 0;
		//	notifyRoomEventHandler(respData->roomDataInternal->roomId, host->memberId, SCE_NP_MATCHING2_ROOM_EVENT_MemberJoined, notif.ptr);
		//}

		// RPCS3 triggers this in sceNpSignalingActivateConnection
		//sigServer->init_sig(*npId, respData->roomDataInternal->roomId, respData->roomDataInternal->memberList.me->memberId);
		//sigServer->init_sig(*npId);
		//sigServer->set_self_sig_info(*npId);

		return ret;
	}
	int RPCN::Matching::JoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2JoinRoomRequest> req) {
		np2::Builder builder;

		np2::BytesRef final_roompassword;
		if (req->roomPassword.IsValid())
			final_roompassword = builder.CreateVector(req->roomPassword->data, 8);
		np2::BytesRef final_grouplabel;
		if (req->joinRoomGroupLabel.IsValid())
			final_grouplabel = builder.CreateVector(req->joinRoomGroupLabel->data, 8);
		np2::Vec<np2_structs_BinAttr> final_memberbinattrinternal_vec;
		if (req->roomMemberBinAttrInternalNum && req->roomMemberBinAttrInternal.IsValid())
		{
			std::vector<np2::Ref<np2_structs_BinAttr>> davec;
			for (u32 i = 0; i < req->roomMemberBinAttrInternalNum; i++)
			{
				auto bin = CreateBinAttr(builder, req->roomMemberBinAttrInternal[i].id, builder.CreateVector(Memory::GetPointerUnchecked(req->roomMemberBinAttrInternal[i].ptr.ptr), req->roomMemberBinAttrInternal[i].size));
				davec.push_back(bin);
			}
			final_memberbinattrinternal_vec = builder.CreateVector(davec);
		}
		np2::Ref<np2_structs_PresenceOptionData> final_optdata = CreatePresenceOptionData(builder, builder.CreateVector(req->optData.data, 16), req->optData.length);

		// Built field by field: np2::CreateJoinRoomRequest is also the view of the message
		// CreateJoinRoom sends, and MSVC resolves an unqualified call to the wrong one.
		np2::JoinRoomRequestBuilder req_builder(builder);
		req_builder.add_roomId(req->roomId);
		req_builder.add_roomPassword(final_roompassword);
		req_builder.add_joinRoomGroupLabel(final_grouplabel);
		req_builder.add_roomMemberBinAttrInternal(final_memberbinattrinternal_vec);
		req_builder.add_optData(final_optdata);
		req_builder.add_teamId(req->teamId);
		auto req_finished = req_builder.Finish();
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::JoinRoom, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Join Room #%d", req->roomId);

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}

		return SCE_NP_MATCHING2_OKAY;
		//return forge_request_with_com_id(builder, communication_id, CommandType::CreateRoomGUI, req_id);
	}
	int RPCN::Matching::JoinRoom_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		switch ((ErrorType)resp.error) {
		case ErrorType::NoError:
			break;
		case ErrorType::Malformed:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0); // "Malformed Request"
		case ErrorType::NotFound:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0); // "Bad Response"
		case ErrorType::RoomMissing:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_ERROR_ROOM_NOT_FOUND, 0); // "Room Missing"
		case ErrorType::RoomAlreadyJoined:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_ALREADY_JOINED, 0); // "Already Joined Room"
		case ErrorType::RoomFull:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_ROOM_FULL, 0); // "Room is Full"
		case ErrorType::RoomPasswordMismatch:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_PASSWORD_MISMATCH, 0); // "Incorrect Password"
		case ErrorType::RoomGroupFull:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_GROUP_FULL, 0); // "Group is Full"
		case ErrorType::RoomGroupJoinLabelNotFound:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_DUPLICATE_GROUP_LABEL, 0); // "Duplicate Group Label"
		default:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, -resp.error, 0); // "Unknown Error Joining Room"
		}
		resp.stream = new vec_stream(resp.data, 1);

		auto _context = ctx.find(ctxId);
		if (_context == ctx.end())
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND, 0); // "Context not Found"

		//auto stream = new vec_stream(_resp.data);
		auto joinRoomResp = PB_DECODE(JoinRoomResponse, resp.stream->get_rawdata());
		if (resp.stream->is_error() || !joinRoomResp) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SIGNALING_ERROR_PARSER_FAILED, 0);
		}
		u32 sizeof_room_resp = sizeof(SceNpMatching2JoinRoomResponse);
		u32 roomRespPtr = np_memory.Alloc(sizeof_room_resp);
		auto room_resp = PSPPointer<SceNpMatching2JoinRoomResponse>::Create(roomRespPtr);

		u32 sizeof_room_info = sizeof(SceNpMatching2RoomDataInternal);
		u32 roomInfoPtr = np_memory.Alloc(sizeof_room_info);
		room_resp->roomDataInternal = PSPPointer<SceNpMatching2RoomDataInternal>::Create(roomInfoPtr);

		SceNpId* npId = NpGetNpId();
		RPCNHelpers::RoomDataInternal_to_SceNpMatching2RoomDataInternal(np_memory, joinRoomResp->room_data(), room_resp->roomDataInternal, npId, _context->second->include_onlinename, _context->second->include_avatarurl);
		print_SceNpMatching2RoomDataInternal(room_resp->roomDataInternal);
		// Cache room_info
		npServer->cache.AddRoom(ToHost(joinRoomResp->room_data()));
		if (const auto optParam = joinRoomResp->opt_param()) {
			npServer->cache.SetSignalingOptions(joinRoomResp->room_data()->roomId(), ToHost(optParam));
		}

		// RPCS3 triggers this in sceNpSignalingActivateConnection
		//sigServer->init_sig(*npId, room_resp->roomDataInternal->roomId, room_resp->roomDataInternal->memberList.me->memberId);
		//sigServer->init_sig(*npId);
		//sigServer->set_self_sig_info(*npId);

		// Members the server sent no address for.
		std::vector<u32> unreachable;
		// We initiate signaling if necessary
		if (const auto signaling_data = joinRoomResp->signaling_data())
		{
			const SceNpMatching2RoomId room_id = joinRoomResp->room_data()->roomId();

			for (unsigned int i = 0; i < signaling_data->size(); i++)
			{
				const auto signaling_info = signaling_data->Get(i);
				//ensure(signaling_info->addr());

				const u32 addr_p2p = RPCNHelpers::RegisterIp(signaling_info->addr()->ip());
				u16 port_p2p = signaling_info->addr()->port();
				//if (port_p2p == SCE_SIGN_PORT)
					//port_p2p = SCE_INTERNAL_PORT;

				const SceNpMatching2RoomMemberId member_id = signaling_info->member_id();

				if (!npServer->cache.Exists(room_id, member_id)) {
					ERROR_LOG(Log::Matching, "JoinRoomResult told to connect to MISSING member(%d) of room(%llu): %s:%d", member_id, room_id, ip2str(addr_p2p).c_str(), port_p2p);
					continue;
				}

				auto p2p_npid = npServer->cache.GetNpId(room_id, member_id);
				NOTICE_LOG(Log::Matching, "JoinRoomResult told to connect to member(%d=%s) of room(%llu): %s:%d", member_id, reinterpret_cast<const char*>(p2p_npid.handle.data), room_id, ip2str(addr_p2p).c_str(), port_p2p);

				// Attempt Signaling
				const u32 conn_id = sigServer->init_sig(p2p_npid, room_id, member_id);
				if (addr_p2p == 0 || port_p2p == 0) {
					unreachable.push_back(conn_id);
					continue;
				}
				sigServer->connect(conn_id, addr_p2p, port_p2p);
			}
		}

		// The game hears that it joined first, then which connections failed.
		int result = notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_OKAY, room_resp.ptr);
		for (u32 conn_id : unreachable)
			sigServer->reject_sig(conn_id);
		return result;
	}
	// The room of each LeaveRoom request that is waiting for its answer.
	static std::mutex g_leavingLock;
	static std::unordered_map<SceNpMatching2RequestId, SceNpMatching2RoomId> g_leaving;

	int RPCN::Matching::LeaveRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2LeaveRoomRequest> req) {
		np2::Builder builder;
		np2::Ref<np2_structs_PresenceOptionData> final_optdata = CreatePresenceOptionData(builder, builder.CreateVector(req->optData.data, 16), req->optData.length);
		auto req_finished = CreateLeaveRoomRequest(builder, req->roomId, final_optdata);
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::LeaveRoom, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Leaving Room #%d", req->roomId);

		// The room's connections end when the server has answered, as on the firmware
		// (np_matching2.prx 0x1504c -> 0x37d0, then the reconcile). Ending them takes the
		// members out of the peer registry, which resets every stream to them (pspnet_inet
		// FUN_00027a9c). Done before the request went out, that reset reached a member in the
		// same instant as the FIN of the stream the game had just closed, and PSP2i takes a
		// reset for an error where a close is the party ending (TSocketStream::Receive 08d9b34c).
		{
			std::lock_guard<std::mutex> guard(g_leavingLock);
			g_leaving[reqId] = req->roomId;
		}

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			sigServer->DisconnectUsers(req->roomId);
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}
		
		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::LeaveRoom_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		// Whatever the server says, the room's connections are over for us.
		{
			SceNpMatching2RoomId leaving = 0;
			{
				std::lock_guard<std::mutex> guard(g_leavingLock);
				if (auto it = g_leaving.find(reqId); it != g_leaving.end()) {
					leaving = it->second;
					g_leaving.erase(it);
				}
			}
			if (leaving != 0)
				sigServer->DisconnectUsers(leaving);
		}
		switch ((ErrorType)resp.error) {
		case ErrorType::NoError:
			break;
		case ErrorType::Malformed:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0); // "Malformed Request"
		case ErrorType::Invalid:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0); // "Send Failed"
		case ErrorType::NotFound:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0); // "User cannot leave a room they are not in"
		case ErrorType::RoomMissing:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0); // "User cannot leave a room that doesn't exist"
		default:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_SIGNALING_ERROR_PARSER_FAILED, 0); // "Unknown Error Leaving Room"
		}
		resp.stream = new vec_stream(resp.data, 1);

		//memcpy(resp, &_resp.data, sizeof(u64));
		SceNpMatching2RoomId roomId = resp.stream->get<SceNpMatching2RoomId>();
		INFO_LOG(Log::Matching, "LeaveRoom reply: roomId %llu", (unsigned long long)roomId);
		if (resp.stream->is_error()) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_SIGNALING_ERROR_PARSER_FAILED, 0);
		}

		// The firmware drops the room as it reads the reply, before the game's callback
		// (np_matching2.prx 0x1504c -> 0x37d0). The Local calls then answer 0x80550caa for it.
		npServer->cache.RemoveRoom(roomId);

		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_OKAY, 0);
	}
	int RPCN::Matching::GetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataInternalRequest* req) {
		np2::Builder builder;

		np2::Vec<np2_structs_uint16> final_attr_ids_vec;
		if (req->attrIdNum && req->attrId.IsValid())
		{
			std::vector<u16> attr_ids;
			for (u32 i = 0; i < req->attrIdNum; i++)
			{
				attr_ids.push_back(req->attrId[i]);
			}
			final_attr_ids_vec = builder.CreateVector(attr_ids);
		}

		auto req_finished = CreateGetRoomDataInternalRequest(builder, req->roomId, final_attr_ids_vec);
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::GetRoomDataInternal, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Requesting Room Data Internal for Room #%d", req->roomId);

		// NPAgent::Send('001000AB00000001000000000000004E50575230313434365F30308C0000001C0000001800240020001C0000001800140010000C0008000000040018000000200000003800000000000004000000641400000001000000CCCCCCCC180000000B0000004C004D004E004F0050005100520053005400550056000000010000000C00000008000C000700080008000000000000040C00000008000C00060008000800000000004C003F000000')
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0); // "Unable to Send"
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::GetRoomDataInternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError) {
			int errorCode;
			switch ((ErrorType)resp.error) {
			case ErrorType::Malformed:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0); // "Malformed Request"
			case ErrorType::NotFound:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0); // "Send Failed"
			case ErrorType::RoomMissing:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0); // "Room doesn't Exist"
			default:
				return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, -resp.error, 0);
			}
		}
		resp.stream = new vec_stream(resp.data, 1);

		auto _context = ctx.find(ctxId);
		if (_context == ctx.end())
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND, 0); // "Context not Found"

		auto roomDataInternal = PB_DECODE(RoomDataInternal, resp.stream->get_rawdata());
		if (resp.stream->is_error() || !roomDataInternal)
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0);

		u32 alloc = sizeof(SceNpMatching2GetRoomDataInternalResponse);
		auto room_resp = PSPPointer<SceNpMatching2GetRoomDataInternalResponse>::Create(np_memory.Alloc(alloc));

		alloc = sizeof(SceNpMatching2RoomDataInternal);
		room_resp->roomDataInternal = PSPPointer<SceNpMatching2RoomDataInternal>::Create(np_memory.Alloc(alloc));
		RPCNHelpers::RoomDataInternal_to_SceNpMatching2RoomDataInternal(np_memory, roomDataInternal, room_resp->roomDataInternal, NpGetNpId(), _context->second->include_onlinename, _context->second->include_avatarurl);
		print_SceNpMatching2RoomDataInternal(room_resp->roomDataInternal);
		// Cache the new Room Info
		npServer->cache.AddRoom(ToHost(roomDataInternal));

		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, SCE_NP_MATCHING2_OKAY, room_resp.ptr);
	}
	int RPCN::Matching::SendRoomMessage(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpRoomMessageSend& send) {
		np2::Builder builder;

		// RPCN has one kind of room message and nothing to say what one is for, so chat and
		// signaling messages carry a marker: a last entry in dst below 16, which is never a
		// member id. The server passes dst on untouched and ignores an id that matches nobody
		// (RPCN 1.5.0 req_send_room_message). A build without this delivers such a message to
		// the game as an ordinary one, with one destination too many.
		std::vector<u16> dst = send.dst;
		if (send.kind != NpRoomMessageKind::Game)
			dst.push_back((u16)send.kind);

		auto req_finished = CreateSendRoomMessageRequest(builder, send.roomId, send.castType, builder.CreateVector(dst.data(), dst.size()), builder.CreateVector(send.msg.data(), send.msg.size()), send.option);
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::SendRoomMessage, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Sending Room #%llu a Message (kind %d, %d bytes)", (unsigned long long)send.roomId, (int)send.kind, (int)send.msg.size());

		// NPAgent::Send()
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			return __NpMatching2RoomMessageSent(ctxId, reqId, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE); // "Unable to Send"
		}
		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::SendRoomMessage_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		s32 error = SCE_NP_MATCHING2_OKAY;
		switch ((ErrorType)resp.error) {
		case ErrorType::NoError: break;
		case ErrorType::RoomMissing: error = SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM; break; // "Room doesn't exist"
		case ErrorType::Unauthorized: error = SCE_NP_MATCHING2_SERVER_ERROR_FORBIDDEN; break; // "Unauthorized"
		default: error = SCE_NP_MATCHING2_ERROR_ABORTED; break; // "Unknown Error"
		}
		return __NpMatching2RoomMessageSent(ctxId, reqId, error);
	}
	int RPCN::Matching::SetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataInternalRequest* req) {
		np2::Builder builder;
		np2::Vec<np2_structs_BinAttr> final_binattrinternal_vec;
		if (req->roomBinAttrInternalNum && req->roomBinAttrInternal.IsValid())
		{
			std::vector<np2::Ref<np2_structs_BinAttr>> davec;
			for (u32 i = 0; i < req->roomBinAttrInternalNum; i++)
			{
				auto binAttr = req->roomBinAttrInternal + i;
				auto bin = CreateBinAttr(builder, binAttr->id, builder.CreateVector(Memory::GetPointerUnchecked(binAttr->ptr.ptr), binAttr->size));
				davec.push_back(bin);
			}
			final_binattrinternal_vec = builder.CreateVector(davec);
		}
		np2::Vec<np2_structs_RoomGroupPasswordConfig> final_grouppasswordconfig_vec;
		if (req->passwordConfigNum && req->passwordConfig.IsValid())
		{
			std::vector<np2::Ref<np2_structs_RoomGroupPasswordConfig>> davec;
			for (u32 i = 0; i < req->passwordConfigNum; i++)
			{
				auto pwConfig = req->passwordConfig + i;
				auto rg = CreateRoomGroupPasswordConfig(builder, pwConfig->groupId, pwConfig->withPassword);
				davec.push_back(rg);
			}
			final_grouppasswordconfig_vec = builder.CreateVector(davec);
		}

		np2::Vec<uint64_t> final_passwordSlotMask;
		if (req->passwordSlotMask.IsValid())
		{
			const uint64_t value = *req->passwordSlotMask;
			final_passwordSlotMask = builder.CreateVector(&value, 1);
		}

		np2::Vec<np2_structs_uint16> final_ownerprivilege_vec;
		if (req->ownerPrivilegeRankNum && req->ownerPrivilegeRank.IsValid())
		{
			std::vector<u16> priv_ranks;
			for (u32 i = 0; i < req->ownerPrivilegeRankNum; i++)
			{
				priv_ranks.push_back(req->ownerPrivilegeRank[i]);
			}
			final_ownerprivilege_vec = builder.CreateVector(priv_ranks);
		}

		auto req_finished =
			CreateSetRoomDataInternalRequest(builder, req->roomId, req->flagFilter, req->flagAttr, final_binattrinternal_vec, final_grouppasswordconfig_vec, final_passwordSlotMask, final_ownerprivilege_vec);
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::SetRoomDataInternal, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Setting Room Data Internal for Room #%d", req->roomId);

		// NPAgent::Send('001000AB00000001000000000000004E50575230313434365F30308C0000001C0000001800240020001C0000001800140010000C0008000000040018000000200000003800000000000004000000641400000001000000CCCCCCCC180000000B0000004C004D004E004F0050005100520053005400550056000000010000000C00000008000C000700080008000000000000040C00000008000C00060008000800000000004C003F000000')
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::SetRoomDataInternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		switch ((ErrorType)resp.error) {
		case ErrorType::NoError:
			break;
		case ErrorType::RoomMissing:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0); // "Room doesn't exist"
		default:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0); // "Unknown Error: %08X", resp.error
		}
		
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, SCE_NP_MATCHING2_OKAY, 0);
	}
	int RPCN::Matching::SetRoomDataExternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataExternalRequest* req) {
		np2::Builder builder;
		np2::Vec<np2_structs_IntAttr> final_searchintattrexternal_vec;
		if (req->roomSearchableIntAttrExternalNum && req->roomSearchableIntAttrExternal.IsValid())
		{
			std::vector<np2::Ref<np2_structs_IntAttr>> davec;
			for (u32 i = 0; i < req->roomSearchableIntAttrExternalNum; i++)
			{
				auto intAttr = req->roomSearchableIntAttrExternal + i;
				auto bin = CreateIntAttr(builder, intAttr->id, intAttr->num);
				davec.push_back(bin);
			}
			final_searchintattrexternal_vec = builder.CreateVector(davec);
		}

		np2::Vec<np2_structs_BinAttr> final_searchbinattrexternal_vec;
		np2::Vec<np2_structs_BinAttr> final_binattrexternal_vec;

		std::vector<np2::Ref<np2_structs_BinAttr>> davec_searchable_binattrexternal;
		std::vector<np2::Ref<np2_structs_BinAttr>> davec_binattrexternal;

		auto put_binattr = [&](SceNpMatching2AttributeId id, np2::Ref<np2_structs_BinAttr> bin)
		{
			switch (id)
			{
			case SCE_NP_MATCHING2_ROOM_BIN_ATTR_EXTERNAL_1_ID:
			case SCE_NP_MATCHING2_ROOM_BIN_ATTR_EXTERNAL_2_ID:
				davec_binattrexternal.push_back(bin);
				break;
			case SCE_NP_MATCHING2_ROOM_SEARCHABLE_BIN_ATTR_EXTERNAL_1_ID:
				davec_searchable_binattrexternal.push_back(bin);
				break;
			default:
				ERROR_LOG(Log::Matching, "Unexpected bin attribute id in set_roomdata_external request: 0x%x", id);
				break;
			}
		};

		if (req->roomSearchableBinAttrExternalNum && req->roomSearchableBinAttrExternal.IsValid())
		{
			for (u32 i = 0; i < req->roomSearchableBinAttrExternalNum; i++)
			{
				auto binAttr = req->roomSearchableBinAttrExternal + i;
				auto bin = CreateBinAttr(builder, binAttr->id, builder.CreateVector(Memory::GetPointerUnchecked(binAttr->ptr.ptr), binAttr->size));
				put_binattr(binAttr->id, bin);
			}
		}

		if (req->roomBinAttrExternalNum && req->roomBinAttrExternal.IsValid())
		{
			for (u32 i = 0; i < req->roomBinAttrExternalNum; i++)
			{
				auto binAttr = req->roomBinAttrExternal + i;
				auto bin = CreateBinAttr(builder, binAttr->id, builder.CreateVector(Memory::GetPointerUnchecked(binAttr->ptr.ptr), binAttr->size));
				put_binattr(binAttr->id, bin);
			}
		}

		if (!davec_searchable_binattrexternal.empty())
			final_searchbinattrexternal_vec = builder.CreateVector(davec_searchable_binattrexternal);

		if (!davec_binattrexternal.empty())
			final_binattrexternal_vec = builder.CreateVector(davec_binattrexternal);

		auto req_finished = CreateSetRoomDataExternalRequest(builder, req->roomId, final_searchintattrexternal_vec, final_searchbinattrexternal_vec, final_binattrexternal_vec);
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::SetRoomDataExternal, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Setting Room Data External for Room #%d", req->roomId);
		const SceNpMatching2Event failedEvent = SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal;

		// NPAgent::Send('001000AB00000001000000000000004E50575230313434365F30308C0000001C0000001800240020001C0000001800140010000C0008000000040018000000200000003800000000000004000000641400000001000000CCCCCCCC180000000B0000004C004D004E004F0050005100520053005400550056000000010000000C00000008000C000700080008000000000000040C00000008000C00060008000800000000004C003F000000')
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			// The firmware answers every request on a connection that ended with the
			// connection's error, here that the server closed it (np_matching2.prx 0x1e8f4,
			// 0x20e3c), and the call itself has long returned 0.
			notifyRequestHandler(ctxId, reqId, failedEvent, 0x80550c0f, 0);
			return SCE_NP_MATCHING2_OKAY;
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::SetRoomDataExternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError) {
			int errorCode;
			switch ((ErrorType)resp.error) {
			case ErrorType::Malformed:
				errorCode = SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST;
				ERROR_LOG(Log::Matching, "Malformed Request");
				break;
			case ErrorType::NotFound:
				errorCode = SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE;
				ERROR_LOG(Log::Matching, "Send Failed");
				break;
			case ErrorType::RoomMissing:
				errorCode = SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM;
				ERROR_LOG(Log::Matching, "Room doesn't exist");
				break;
			default:
				errorCode = -resp.error;
				ERROR_LOG(Log::Matching, "Unknown Error: %08X", resp.error);
				break;
			}
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal, errorCode, 0);
		}
		resp.stream = new vec_stream(resp.data, 1);

		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal, SCE_NP_MATCHING2_OKAY, 0);
	}
	int RPCN::Matching::SetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomMemberDataInternalRequest* req) {
		np2::Builder builder;
		np2::Vec<np2_structs_BinAttr> final_binattrinternal_vec;
		if (req->roomMemberBinAttrInternalNum && req->roomMemberBinAttrInternal.IsValid())
		{
			std::vector<np2::Ref<np2_structs_BinAttr>> davec;
			for (u32 i = 0; i < req->roomMemberBinAttrInternalNum; i++)
			{
				auto bin = CreateBinAttr(builder, req->roomMemberBinAttrInternal[i].id, builder.CreateVector(Memory::GetPointerUnchecked(req->roomMemberBinAttrInternal[i].ptr.ptr), req->roomMemberBinAttrInternal[i].size));
				davec.push_back(bin);
			}
			final_binattrinternal_vec = builder.CreateVector(davec);
		}

		auto req_finished = CreateSetRoomMemberDataInternalRequest(builder, req->roomId, req->memberId, req->teamId, final_binattrinternal_vec);
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::SetRoomMemberDataInternal, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Setting Room Data Internal for Room #%llu", req->roomId);

		// NPAgent::Send('001000AB00000001000000000000004E50575230313434365F30308C0000001C0000001800240020001C0000001800140010000C0008000000040018000000200000003800000000000004000000641400000001000000CCCCCCCC180000000B0000004C004D004E004F0050005100520053005400550056000000010000000C00000008000C000700080008000000000000040C00000008000C00060008000800000000004C003F000000')
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0); //"Service Unavailable"
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::SetRoomMemberDataInternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {

		switch ((ErrorType)resp.error)
		{
		case ErrorType::NoError: break;
		case ErrorType::RoomMissing: return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0); // "No such room"
		case ErrorType::NotFound: return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_USER, 0); // "No such member"
		case ErrorType::Unauthorized: return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_FORBIDDEN, 0); // "Forbidden"
		default: 
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, -resp.error, 0); // "Unexpected Reply"
		}
		
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, SCE_NP_MATCHING2_OKAY, 0);
	}
	int RPCN::Matching::GetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomMemberDataInternalRequest* req) {
		np2::Builder builder;
		np2::Vec<np2_structs_uint16> final_attrid_vec;
		if (req->attrIdNum && req->attrId.IsValid())
		{
			std::vector<u16> attrid_vec;
			for (u32 i = 0; i < req->attrIdNum; i++)
			{
				attrid_vec.push_back(req->attrId[i]);
			}
			final_attrid_vec = builder.CreateVector(attrid_vec);
		}

		auto req_finished = CreateGetRoomMemberDataInternalRequest(builder, req->roomId, req->memberId, final_attrid_vec);
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::GetRoomMemberDataInternal, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Getting Room Data Internal for Room #%d", req->roomId);
		const SceNpMatching2Event failedEvent = SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal;

		// NPAgent::Send('001000AB00000001000000000000004E50575230313434365F30308C0000001C0000001800240020001C0000001800140010000C0008000000040018000000200000003800000000000004000000641400000001000000CCCCCCCC180000000B0000004C004D004E004F0050005100520053005400550056000000010000000C00000008000C000700080008000000000000040C00000008000C00060008000800000000004C003F000000')
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send, returning Empty");
			// The firmware answers every request on a connection that ended with the
			// connection's error, here that the server closed it (np_matching2.prx 0x1e8f4,
			// 0x20e3c), and the call itself has long returned 0.
			notifyRequestHandler(ctxId, reqId, failedEvent, 0x80550c0f, 0);
			return SCE_NP_MATCHING2_OKAY;
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::GetRoomMemberDataInternal_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		switch ((ErrorType)resp.error)
		{
		case ErrorType::NoError: break;
		case ErrorType::RoomMissing: return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0); // "No such room"
		case ErrorType::NotFound: return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_USER, 0);  // "No such member"
		case ErrorType::Unauthorized: return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_FORBIDDEN, 0);		 // "Forbidden"
		default:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, resp.error, 0); // "Unexpected Reply"
		}
		resp.stream = new vec_stream(resp.data, 1);

		auto _context = ctx.find(ctxId);
		if (_context == ctx.end())
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND, 0); // "Context not Found"

		const auto resp_data = PB_DECODE(RoomMemberDataInternal, resp.stream->get_rawdata());

		if (resp.stream->is_error() || !resp_data)
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0);

		u32 alloc = sizeof(SceNpMatching2GetRoomMemberDataInternalResponse);
		auto mdata_resp = PSPPointer<SceNpMatching2GetRoomMemberDataInternalResponse>::Create(np_memory.Alloc(alloc));
		u32 _alloc = sizeof(SceNpMatching2RoomMemberDataInternal);
		mdata_resp->roomMemberDataInternal = PSPPointer<SceNpMatching2RoomMemberDataInternal>::Create(np_memory.Alloc(_alloc));

		RPCNHelpers::RoomMemberDataInternal_to_SceNpMatching2RoomMemberDataInternal(np_memory, resp_data, PSPPointer<SceNpMatching2RoomDataInternal>(), mdata_resp->roomMemberDataInternal, _context->second->include_onlinename, _context->second->include_avatarurl);
		print_SceNpMatching2RoomMemberDataInternal(mdata_resp->roomMemberDataInternal);

		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, SCE_NP_MATCHING2_OKAY, mdata_resp.ptr);
	}
	int RPCN::Matching::SetUserInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetUserInfoRequest* req) {
		np2::Builder builder;
		np2::Vec<np2_structs_BinAttr> final_memberbinattr_vec;
		if (req->userBinAttrNum && req->userBinAttr.IsValid())
		{
			std::vector<np2::Ref<np2_structs_BinAttr>> davec;
			// Only the first is sent, as the firmware does (np_matching2.prx 0x13024 writes one
			// attribute, tag 0x5f). The server drops the connection over a second one
			// (rpcn cmd_session.rs req_set_userinfo).
			for (u32 i = 0; i < req->userBinAttrNum && i < 1; i++)
			{
				auto bin = CreateBinAttr(builder, req->userBinAttr[i].id, builder.CreateVector(Memory::GetPointerUnchecked(req->userBinAttr[i].ptr.ptr), req->userBinAttr[i].size));
				davec.push_back(bin);
			}
			final_memberbinattr_vec = builder.CreateVector(davec);
		}

		auto req_finished = CreateSetUserInfo(builder, req->serverId, final_memberbinattr_vec);
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::SetUserInfo, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Setting UserInfo for Server #%d", req->serverId);

		// NPAgent::Send('001000AB00000001000000000000004E50575230313434365F30308C0000001C0000001800240020001C0000001800140010000C0008000000040018000000200000003800000000000004000000641400000001000000CCCCCCCC180000000B0000004C004D004E004F0050005100520053005400550056000000010000000C00000008000C000700080008000000000000040C00000008000C00060008000800000000004C003F000000')
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetUserInfo, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::SetUserInfo_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError) {
			int errorCode;
			switch ((ErrorType)resp.error) {
			case ErrorType::Malformed:
				errorCode = SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST;
				ERROR_LOG(Log::Matching, "Malformed Request");
				break;
			case ErrorType::NotFound:
				errorCode = SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE;
				ERROR_LOG(Log::Matching, "Send Failed");
				break;
			default:
				errorCode = -resp.error;
				ERROR_LOG(Log::Matching, "Unknown Error: %08X", resp.error);
				break;
			}
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetUserInfo, errorCode, 0);
		}
		resp.stream = new vec_stream(resp.data, 1);

		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetUserInfo, SCE_NP_MATCHING2_OKAY, 0);
	}
	// NOT SUPPORTED BY RPCN. The firmware sends this to the matching server (np_matching2.prx
	// 0x59cc, wire command 0x1007) and hands the game what comes back: for each NP ID asked
	// about, the user, the user attribute SetUserInfo stored (0x5f) if asked for, and the rooms
	// they are in. RPCN has SetUserInfo and nothing to read it back with, and no request that
	// says which room a user is in (RequestSignalingInfos gives an address and no more).
	//
	// This is the shape the request takes when a server can answer it. Until then the reply
	// below is made up here: every user asked about, in no room.
	int RPCN::Matching::GetUserInfoList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpUserInfoListRequest& req) {
		INFO_LOG(Log::Matching, "Getting UserInfo of %d users on Server #%d (no such request on this server, answering for it)", (int)req.npIds.size(), req.serverId);

		// With a command to send, this is where the request is built and sent:
		//   serverId, the NP IDs, the attribute ids, option
		//   packet.Pack(CommandType::GetUserInfoList, generate_uid(ctxId, reqId));
		// and the reply dispatch calls GetUserInfoList_Reply with what the server said.
		NpUserInfoList list;
		for (const SceNpId& npId : req.npIds) {
			NpUserInfoEntry user;
			user.userInfo.npId = npId;
			list.users.push_back(user);
		}
		return GetUserInfoList_Reply(ctxId, reqId, list, SCE_NP_MATCHING2_OKAY);
	}
	// A server's answer, already in host form, goes to the game from here.
	int RPCN::Matching::GetUserInfoList_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpUserInfoList& list, int errorCode) {
		if (errorCode != SCE_NP_MATCHING2_OKAY) {
			ERROR_LOG(Log::Matching, "GetUserInfoList reply: error %08x", errorCode);
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList, errorCode, 0);
		}
		NpPrint(list);
		const auto context = ctx.find(ctxId);
		const bool name = context != ctx.end() && context->second->include_onlinename;
		const bool avatar = context != ctx.end() && context->second->include_avatarurl;
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList, SCE_NP_MATCHING2_OKAY, NpMatching2Cache::CopyUserInfoList(list, name, avatar));
	}
	int RPCN::Matching::GetRoomDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataExternalListRequest* req) {

		np2::Builder builder;
		std::vector<uint64_t> roomIds;
		for (u32 i = 0; i < req->roomIdNum && req->roomId.IsValid(); i++)
		{
			roomIds.push_back(req->roomId[i]);
		}
		std::vector<u16> attrIds;
		for (u32 i = 0; i < req->attrIdNum && req->attrId.IsValid(); i++)
		{
			attrIds.push_back(req->attrId[i]);
		}

		auto req_finished = CreateGetRoomDataExternalListRequest(builder, builder.CreateVector(roomIds), builder.CreateVector(attrIds));
		builder.Finish(req_finished);

		// Wrap and send the packet
		Packet packet;
		packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());

		packet.Pack(CommandType::GetRoomDataExternalList, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Getting RoomDataExternalList for Room #%016llx", *req->roomId);

		// NPAgent::Send('001000AB00000001000000000000004E50575230313434365F30308C0000001C0000001800240020001C0000001800140010000C0008000000040018000000200000003800000000000004000000641400000001000000CCCCCCCC180000000B0000004C004D004E004F0050005100520053005400550056000000010000000C00000008000C000700080008000000000000040C00000008000C00060008000800000000004C003F000000')
		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	int RPCN::Matching::GetRoomDataExternalList_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		INFO_LOG(Log::Matching, "RoomDataExternalList Response obtained");
		switch ((ErrorType)resp.error) {
		case ErrorType::NoError:
			break;
		case ErrorType::Malformed:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0); // "Malformed Request"
			break;
		case ErrorType::NotFound:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0); // "Send Failed"
			break;
		default:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, -resp.error, 0); // "Unknown Error: %08x", resp.error
			break;
		}

		auto _context = ctx.find(ctxId);
		if (_context == ctx.end())
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND, 0); // "Context not Found"

		auto roomDataExternal = PB_DECODE(GetRoomDataExternalListResponse, resp.stream->get_rawdata());
		if (resp.stream->is_error() || !roomDataExternal)
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0); // "Malformed Response"

		u32 alloc = sizeof(SceNpMatching2GetRoomDataExternalListResponse);
		auto getRoomDataExtListResponse = PSPPointer<SceNpMatching2GetRoomDataExternalListResponse>::Create(np_memory.Alloc(alloc));
		RPCNHelpers::GetRoomDataExternalListResponse_to_SceNpMatching2GetRoomDataExternalListResponse(np_memory, roomDataExternal, getRoomDataExtListResponse, _context->second->include_onlinename, _context->second->include_avatarurl);
		print_SceNpMatching2GetRoomDataExternalListResponse(getRoomDataExtListResponse);

		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, SCE_NP_MATCHING2_OKAY, getRoomDataExtListResponse.ptr);
	}
	// rpcn cmd_room.rs req_get_room_member_data_external_list (protocol 31 on): the communication
	// id and the room id as a bare u64, no message around it. The firmware sends the world and the
	// room number, and the ids of the user attributes its context was created to want
	// (np_matching2.prx 0x8774: tags 0x29, 0x3d, then 0xc and 0xd); RPCN always sends the name and
	// avatar, and what the game is shown of them is decided when the reply is written out.
	int RPCN::Matching::GetRoomMemberDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2RoomId roomId) {
		Packet packet = Packet();
		packet.Write(this->GetCommHeader());
		packet.Write((u64)roomId);

		packet.Pack(CommandType::GetRoomMemberDataExternalList, generate_uid(ctxId, reqId));

		INFO_LOG(Log::Matching, "Getting RoomMemberDataExternalList for Room #%016llx", (unsigned long long)roomId);

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::Matching, "Unable to Send");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}

		return SCE_NP_MATCHING2_OKAY;
	}
	// rpcn room_manager.rs get_room_member_data_external_list: RoomMissing, or everyone in the
	// room in no particular order (it walks a hash map), the owner marked by role.
	int RPCN::Matching::GetRoomMemberDataExternalList_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		switch ((ErrorType)resp.error) {
		case ErrorType::NoError:
			break;
		case ErrorType::RoomMissing:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0);
		case ErrorType::Unsupported:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		default:
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0);
		}

		const auto members = PB_DECODE(GetRoomMemberDataExternalListResponse, resp.stream->get_rawdata());
		if (resp.stream->is_error() || !members) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0);
		}

		NpRoomMemberDataExternalList list;
		for (u32 i = 0; i < members->members()->size(); i++) {
			const auto member = members->members()->Get(i);
			NpRoomMemberDataExternal h;
			h.userInfo = ToHost(member->userInfo());
			h.joinDate = member->joinDate();
			h.role = (u8)member->role();
			list.members.push_back(h);
		}
		NpPrint(list);

		const auto context = ctx.find(ctxId);
		const bool name = context != ctx.end() && context->second->include_onlinename;
		const bool avatar = context != ctx.end() && context->second->include_avatarurl;
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList, SCE_NP_MATCHING2_OKAY, NpMatching2Cache::CopyRoomMemberDataExternalList(list, name, avatar));
	}
}

// The sign-in connection.
namespace net {
	// FIXME: Populate with actual connection credentials for RPCN
	RPCN::Auth::Auth(std::string host, int port) {
		this->host_ = host;
		this->port_ = port;

		//std::string certificate = "";
		//InitializeSSL(certificate);
	}
	RPCN::Auth::~Auth() {
		Disconnect();
		if (attached_)
			attached_->SessionClosed();
	}

	// The only way this connection ends, for both agents. Nothing reconnects it: the next
	// Connect() comes from the sign-in dialog.
	void RPCN::Auth::Disconnect() {
		NOTICE_LOG(Log::sceNet, "NPAuthAgent::Disconnect()");
		loggedIn = false;
		cancelled = true;
		// Also when the loop already ended by itself, so its thread gets joined.
		stop_read_thread();
		// Not while another thread is in the middle of a write.
		std::lock_guard<std::mutex> guard(sendMtx_);
		if (tls.enabled) {
			EndSession(0.5);
			// First shut down network I/O so ssl_read unblocks
			ResetSSL();
		}
		if (connected) {
			if (!tls.enabled) {
				if ((intptr_t)sock_ != -1) {
					closesocket(sock_);
					sock_ = -1;
				}
			}
			connected = false;
		}
	}

	std::string RPCN::Auth::generate_npid()
	{
		std::string gen_npid = "RPCS3_";

		const char list_chars[] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X',
			'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z' };

		std::srand(static_cast<u32>(time(nullptr)));

		for (int i = 0; i < 10; i++)
		{
			gen_npid += list_chars[std::rand() % (sizeof(list_chars))];
		}

		return gen_npid;
	}

	u64 RPCN::Auth::generate_uid(SceNpMatching2ContextId ctxId = 0, SceNpMatching2RequestId reqId = 0)
	{
		if (ctxId != 0 || reqId != 0)
			return static_cast<u64>(ctxId) << 32 | static_cast<u64>(reqId);

		return NextUid();
	}

	u64 RPCN::Auth::NextUid() {
		static std::atomic<u64> next{1};
		return next++;
	}

	void RPCN::Auth::Attach(RPCN::Matching* agent) {
		std::lock_guard<std::mutex> lock(buffer_mutex);
		attached_ = agent;
	}

	// Waits out a reply that is being handed to the agent right now.
	void RPCN::Auth::Detach(RPCN::Matching* agent) {
		std::lock_guard<std::mutex> lock(buffer_mutex);
		if (attached_ == agent)
			attached_ = nullptr;
	}

	// Waits for the reply to a blocking request. Gives up when the connection goes down, so a
	// lost server can't hang the calling thread.
	bool RPCN::Auth::WaitReply(BlockingCB& slot, u64 uid) {
		std::unique_lock<std::mutex> lk(slot.m);
		while (!slot.cv.wait_for(lk, std::chrono::milliseconds(100), [&] { return slot.done; })) {
			if (connected)
				continue;
			lk.unlock();
			// The callback refers to slot, which is about to go away.
			std::lock_guard<std::mutex> lock(buffer_mutex);
			pending.erase(uid);
			return false;
		}
		return true;
	}

	bool RPCN::Auth::WaitServerInfo() {
		// The server sends it unprompted, right after the TLS handshake.
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
		{
			std::unique_lock<std::mutex> lk(buffer_mutex);
			while (connected && serverVersion_ == 0 && !abortConnect_ && std::chrono::steady_clock::now() < deadline)
				buffer_cv.wait_for(lk, std::chrono::milliseconds(100));
		}
		if (connected && serverVersion_ == RPCN::GetVersion())
			return true;
		if (!versionRefused_)
			ERROR_LOG(Log::sceNet, "RPCN server did not announce its protocol version");
		Disconnect();
		return false;
	}

	void RPCN::Auth::start_read_thread() {
		if (running) return;
		// A loop that ended by itself (the server closed the connection) still has to be joined.
		if (read_thread.joinable())
			read_thread.join();
		running = true;
		read_thread = std::thread(&RPCN::Auth::read_loop, this);
	}

	void RPCN::Auth::stop_read_thread() {
		running = false;
		// Reply callbacks run on the read thread and may disconnect. It can't join itself: the
		// loop sees `running` and ends, and the next start or stop from outside joins it.
		if (read_thread.joinable() && read_thread.get_id() != std::this_thread::get_id()) {
			read_thread.join();
		}
	}

	void RPCN::Auth::read_loop() {
		// Attached for anything a reply handler does that reaches Java on Android (file access).
		AndroidJNIThreadContext jniContext;
		while (running && !cancelled) {
			Packet packet;
			int ret = Recv(&packet, &cancelled); // Uses NPAuthAgent::Recv
			if (cancelled)
				return;
			if (ret <= 0) {
				// Also how the server ends things after creating an account.
				NOTICE_LOG(Log::sceNet, "RPCN auth connection lost (read returned %d, connected=%d)", ret, (int)connected);
				Disconnect();
				__NpMatching2ServerLost(ret == MBEDTLS_ERR_NET_CONN_RESET ? NP_SERVER_LOST_RESET : NP_SERVER_LOST_CLOSED);
				return;
			}

			//int i;
			std::string hexdata = "";
			//for (i = 0; i < packet.Length(); i++) {
			//	char const c = packet.Data()[i];
			//	hexdata += hex_chars[(c & 0xF0) >> 4];
			//	hexdata += hex_chars[(c & 0x0F) >> 0];
			//}
			//DEBUG_LOG(Log::sceNet, "NPAgent::Recv('%s')", hexdata.c_str());

			if (packet.Length() < RPCN_HEADER_SIZE) {
				ERROR_LOG(Log::sceNet, "RPCN Malformed Packet Length (%d)", packet.Length());
				Disconnect();
				return;
			}

			PacketHeader header;
			memcpy(&header, packet.Data(), sizeof(PacketHeader));
			// Get data and assign it to the request id related buffer
			RPCNResponse buf;
			buf.header = header;
			buf.data.insert(buf.data.end(), packet.Data() + RPCN_HEADER_SIZE, packet.Data() + packet.Length());
			buf.stream = new vec_stream(buf.data);

			SceNpMatching2ContextId ctxId = static_cast<u32>(header.uid >> 32);
			SceNpMatching2RequestId reqId = header.uid & 0xFFFFFFFF;
			u64 retval = 0;

			std::unique_lock<std::mutex> lock(buffer_mutex);
			if (attached_) {
				// Notifications, and replies to requests that are not ours, are the matching agent's.
				const PacketType type = (PacketType)header.request;
				const bool ours = pending.find(header.uid) != pending.end() || pendingTickets.find(header.uid) != pendingTickets.end() || pendingTss.find(header.uid) != pendingTss.end();
				if (type == PacketType::Notification || (type == PacketType::Reply && !ours)) {
					const bool ok = attached_->Dispatch(buf);
					lock.unlock();
					if (!ok) {
						Disconnect();
						return;
					}
					buffer_cv.notify_all();
					continue;
				}
			}
			switch ((PacketType)header.request) {
			case PacketType::Reply:
				if (packet.Length() < RPCN_HEADER_SIZE + 1) {
					ERROR_LOG(Log::sceNet, "RPCN Malformed Packet Length (%d)", packet.Length());
					cancelled = true;
					Disconnect();
					return;
				}
				buf.error = buf.stream->get<u8>();
				if ((ErrorType)buf.error != ErrorType::NoError) {
					if (buf.error > sizeof(PacketTypeNames))
						ERROR_LOG(Log::sceNet, "RPCN Read Error %d: %s", buf.error, hexdata.c_str());
					else
						ERROR_LOG(Log::sceNet, "RPCN Read Error 0x%02X: %s", buf.error, PacketTypeNames[buf.error]);
				}
				switch ((CommandType)header.command) {
				case CommandType::GetWorldList: GetWorldInfo_Reply(ctxId, reqId, buf); break;
				case CommandType::Login: retval = Login_Reply(ctxId, reqId, buf); break;
				case CommandType::Create: retval = CreateAccount_Reply(ctxId, reqId, buf); break;
				case CommandType::SendToken: retval = SendResetToken_Reply(ctxId, reqId, buf); break;
				case CommandType::ResetPassword: retval = ResetPassword_Reply(ctxId, reqId, buf); break;
				case CommandType::GetNetworkTime: retval = GetNetworkTime_Reply(ctxId, reqId, buf); break;
				case CommandType::RequestTicket: retval = RequestTicket_Reply(header.uid, buf); break;
				case CommandType::GetTss: retval = GetTss_Reply(header.uid, buf); break;
				default: break;
				}

				if (pending.find(header.uid) != pending.end()) {
					NOTICE_LOG(Log::sceNet, "Triggering Callback");
					if (pending[header.uid].callback != nullptr) {
						NpResponse resp{};
						resp.error = buf.error;
						resp.value = retval;
						pending[header.uid].callback(resp);
					}
					pending.erase(header.uid);
				}
				// The server treats this one as fatal too. The request's own callback has
				// already been told about the failure.
				if ((ErrorType)buf.error == ErrorType::Malformed) {
					ERROR_LOG(Log::sceNet, "RPCN rejected a request as malformed, disconnecting");
					Disconnect();
					return;
				}
				break;
			case PacketType::Notification:
				NOTICE_LOG(Log::sceNet, "RPCN Unknown Notification: %d", header.command);
				notifications[header.uid] = buf;
				break;
			case PacketType::ServerInfo:
			{
				const u32 version = buf.stream->get<u32>();
				if (buf.stream->is_error()) {
					ERROR_LOG(Log::sceNet, "RPCN ServerInfo packet is too short (%d)", packet.Length());
					Disconnect();
					buffer_cv.notify_all();
					return;
				}
				serverVersion_ = version;
				if (version != RPCN::GetVersion()) {
					// Command ids shifted in v28: on a newer server our SendToken is its Delete.
					ERROR_LOG(Log::sceNet, "RPCN server speaks protocol %u, this build speaks %u. Disconnecting.", version, RPCN::GetVersion());
					versionRefused_ = true;
					Disconnect();
					buffer_cv.notify_all();
					return;
				}
				INFO_LOG(Log::sceNet, "Server is communicating on version %u", version);
				break;
			}
			default:
				WARN_LOG(Log::sceNet, "RPCN Responded with UNHANDLED PacketType (%d)", header.request);
				break;
			}

			buffer_cv.notify_all();
		}
	}

	addrinfo* RPCN::Auth::SignalingServer() {
		char port_str[16];
		snprintf(port_str, sizeof(port_str), "%d", SCE_RPCN_PORT);
		std::string err;
		addrinfo* resolved = nullptr;
		if (!net::DNSResolve(host_.c_str(), port_str, &resolved, err, DNSType::IPV4)) {
			WARN_LOG(Log::IO, "Failed to resolve host '%s:%s': '%s' (IPV4)", host_.c_str(), port_str, err.c_str());
			return nullptr;
		}
		reinterpret_cast<sockaddr_in*>(resolved->ai_addr)->sin_port = htons(SCE_RPCN_PORT);
		return resolved;
	}

	// 1, our user id, our local address. RPCN only records it for a signed-in session.
	std::vector<u8> RPCN::Auth::SignalingPing() {
		auto n = GetI18NCategory(I18NCat::NETWORKING);
		// Asked twice a second, so the log hears of it once each way. The game is shown it as
		// signal strength (sceNetApctl).
		static bool heldBack = false;
		if (!IsLoggedIn()) {
			if (!heldBack)
				WARN_LOG(Log::Signaling, "Signaling keep-alive held back: not signed in");
			heldBack = true;
			return {};
		}
		if (heldBack)
			NOTICE_LOG(Log::Signaling, "Signaling keep-alive resumed");
		heldBack = false;
		const u32 localAddr = netInfo.localAddr.load();
		// NEVER send 0.0.0.0 as your localAddr
		if (localAddr == INADDR_ANY) {
			ERROR_LOG(Log::Signaling, "Signaling keep-alive held back: no local address (user id %lld)", (long long)user_id.load());
			g_OSD.Show(OSDType::MESSAGE_ERROR, std::string(n->T("SH: Keep-alive held back, no local address")), 0.0f, "sigkeepalive");
			return {};
		}
		std::vector<u8> ping(13);
		ping[0] = 1;
		const s64_le id = user_id.load();
		memcpy(&ping[1], &id, sizeof(id));
		memcpy(&ping[9], &localAddr, sizeof(localAddr));
		return ping;
	}

	// Address, then port in network order.
	bool RPCN::Auth::SignalingPong(const std::vector<u8>& msg, u32* addr, u16* port) {
		if (msg.size() != 6) {
			return false;
		}
		u16 netPort;
		memcpy(addr, &msg[0], sizeof(*addr));
		memcpy(&netPort, &msg[4], sizeof(netPort));
		*port = ntohs(netPort);
		return true;
	}

	// The ping with user id 0. RPCN answers any well-formed ping and records the address only
	// under a signed-in user's id (udp_server.rs), so this one moves nobody's.
	std::vector<u8> RPCN::Auth::SignalingProbe() {
		const u32 localAddr = netInfo.localAddr.load();
		if (localAddr == INADDR_ANY) {
			return {};
		}
		std::vector<u8> ping(13);
		ping[0] = 1;
		memcpy(&ping[9], &localAddr, sizeof(localAddr));
		return ping;
	}

	// RPCN is one server and one login: the matching agent shares this connection.
	std::unique_ptr<NPAgent> RPCN::Auth::CreateAgent() {
		auto agent = std::make_unique<RPCN::Matching>(this->host_, this->port_, this);
		Attach(agent.get());
		return agent;
	}
	
	bool RPCN::Auth::Connect(int maxTries, double timeout, bool* cancelConnect) {
		// Finish off any previous connection first, and clear the cancel flag Disconnect() sets,
		// or this agent could never be used again.
		Disconnect();
		cancelled = false;
		serverVersion_ = 0;
		versionRefused_ = false;

		std::string certPem = ""; // No cert, obtain through handshake
		auto cert_path = GetSysDirectory(DIRECTORY_CACHE) / (host_ + ".pem");
		if (File::Exists(cert_path)) {
			File::ReadTextFileToString(cert_path, &certPem);
		}
		InitializeSSL(certPem);
		mbedtls_ssl_conf_ciphersuites(&tls.sslConfig, forceCiphers);
		mbedtls_ssl_conf_max_version(&tls.sslConfig, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
		if (cancelConnect)
			WARN_LOG(Log::sceNet, "UNTESTED RPCN::Auth::Connect(%i, %f, %s)", maxTries, timeout, (*cancelConnect? "true":"false"));
		else
			WARN_LOG(Log::sceNet, "UNTESTED RPCN::Auth::Connect(%i, %f, %s)", maxTries, timeout, "NULL");

		if (port_ <= 0) {
			ERROR_LOG(Log::IO, "Connect - Bad port");
			return false;
		}
		if (connected) {
			ERROR_LOG(Log::IO, "Connect - Already Connected");
			ResetSSL();
			connected = false;
		}

		sockaddr_in client_addr;
		socklen_t client_addr_size;

		auto start_time = std::chrono::high_resolution_clock::now();
		auto end_time = std::chrono::high_resolution_clock::now();
		long long duration_ms = 0;
		for (int tries = maxTries; tries > 0; --tries) {
			mbedtls_ssl_setup(&tls.sslCtx, &tls.sslConfig);
			for (addrinfo* possible = resolved_; possible != nullptr; possible = possible->ai_next) {
				if (possible->ai_family != AF_INET && possible->ai_family != AF_INET6)
					continue;

				int ret;
				/*
				 * 1. Start the connection
				 */
				char ip_address[INET6_ADDRSTRLEN]{};
				const void* host_addr = possible->ai_family == AF_INET6
					? (const void*)&((sockaddr_in6*)possible->ai_addr)->sin6_addr
					: (const void*)&((sockaddr_in*)possible->ai_addr)->sin_addr;
				inet_ntop(possible->ai_family, host_addr, ip_address, sizeof(ip_address));
				char portStr[8]{};
				memcpy(portStr, std::to_string(port_).c_str(), std::to_string(port_).length());
				if ((ret = NetConnectFromConfig(&tls.netCtx, ip_address, portStr)) != 0) {
					char errbuf[128];
					mbedtls_strerror(ret, errbuf, sizeof(errbuf));
					ERROR_LOG(Log::sceNet, "Connect - mbedtls_net_connect(netCtx, %s, %s, PROTO_TCP) call failed with -0x%04x (%s))", ip_address, portStr, ret, errbuf);
					goto sslretry;
				}
				// Set NonBlocking
				fd_util::SetNonBlocking(tls.netCtx.fd, true);
				/*
				 * 2. Setup stuff
				 */
				if ((ret = mbedtls_ssl_setup(&tls.sslCtx, &tls.sslConfig)) != 0) {
					ERROR_LOG(Log::sceNet, "Connect - mbedtls_ssl_setup returned 0x%04x", ret);
					goto sslretry;
				}

				//if ((ret = mbedtls_ssl_set_hostname(&sslCtx, possible->ai_addr->sa_data)) != 0) {
				if ((ret = mbedtls_ssl_set_hostname(&tls.sslCtx, host_.c_str())) != 0) {
					char errbuf[128];
					mbedtls_strerror(ret, errbuf, sizeof(errbuf));
					ERROR_LOG(Log::sceNet, "Connect - mbedtls_ssl_set_hostname returned -0x%04x (%s)", (unsigned int)-ret, errbuf);
					goto sslretry;
				}

				mbedtls_ssl_set_bio(&tls.sslCtx, &tls.netCtx, mbedtls_net_send, mbedtls_net_recv, NULL);

				/*
				 * 4. Handshake
				 */
				NOTICE_LOG(Log::sceNet, "Connect - Performing the SSL/TLS handshake...");

				start_time = std::chrono::high_resolution_clock::now();
				while ((ret = mbedtls_ssl_handshake(&tls.sslCtx)) != 0) {
					if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
						char errbuf[128];
						mbedtls_strerror(ret, errbuf, sizeof(errbuf));
						ERROR_LOG(Log::sceNet, "SSLConnect - mbedtls_ssl_handshake ERROR -0x%x: %s", (unsigned int)-ret, errbuf);
						goto sslretry;
					}
					if (abortConnect_) {
						goto sslretry;
					}
					if (std::chrono::high_resolution_clock::now() - start_time > std::chrono::duration<double>(timeout)) {
						ERROR_LOG(Log::sceNet, "SSLConnect - Handshake timed out after %.0fs", timeout);
						goto sslretry;
					}
					// Sleep until the socket can make progress.
					fd_util::WaitUntilReady(tls.netCtx.fd, 0.05, ret == MBEDTLS_ERR_SSL_WANT_WRITE);
				}
				end_time = std::chrono::high_resolution_clock::now();
				duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time).count();
				if (duration_ms > 100)
					ERROR_LOG(Log::sceNet, "SSLConnect - Handshake took %dms", duration_ms);
				else if (duration_ms > 60)
					WARN_LOG(Log::sceNet, "SSLConnect - Handshake took %dms", duration_ms);
				else
					NOTICE_LOG(Log::sceNet, "SSLConnect - Handshake took %dms", duration_ms);

				/*
				 * 5. Verify the server certificate
				 */
				 // HTTPS Option 28 may relate to disabling this check
				NOTICE_LOG(Log::sceNet, "Connect - Verifying peer X.509 certificate...");

				/* In real life, we probably want to bail out when ret != 0 */
				u32 flags;
				if ((flags = mbedtls_ssl_get_verify_result(&tls.sslCtx)) != 0) {
					char vrfy_buf[512];

					mbedtls_x509_crt_verify_info(vrfy_buf, sizeof(vrfy_buf), "  ! ", flags);

					if (tries == maxTries) {
						WARN_LOG(Log::sceNet, "Connect - mbedtls_ssl_get_verify_result failed (expected on first-connect): %s", vrfy_buf);
					} else {
						ERROR_LOG(Log::sceNet, "Connect - mbedtls_ssl_get_verify_result failed: %s", vrfy_buf);
						goto sslretry;
					}
				}

				// 6. Certificate Generation / Caching (The new logic)
				if (!File::Exists(cert_path)) {
					const mbedtls_x509_crt* peer_cert = mbedtls_ssl_get_peer_cert(&tls.sslCtx);
					if (peer_cert != nullptr) {
						INFO_LOG(Log::sceNet, "Generating local PEM from server certificate...");
						
						// MbedTLS stores the raw DER format in peer_cert->raw
						// We need to Base64 encode it to create a PEM
						size_t b64_len = 0;
						mbedtls_base64_encode(nullptr, 0, &b64_len, peer_cert->raw.p, peer_cert->raw.len);
						
						std::vector<unsigned char> b64_buf(b64_len + 1);
						mbedtls_base64_encode(b64_buf.data(), b64_buf.size(), &b64_len, peer_cert->raw.p, peer_cert->raw.len);
						
						// Format into standard PEM with 64-character line breaks
						std::string generatedPem = "-----BEGIN CERTIFICATE-----\n";
						std::string b64_str((char*)b64_buf.data(), b64_len);
						
						for (size_t i = 0; i < b64_str.length(); i += 64) {
							generatedPem += b64_str.substr(i, 64) + "\n";
						}
						generatedPem += "-----END CERTIFICATE-----\n";
						
						// Save to disk so next time InitializeSSL(certPem) uses it securely
						File::WriteStringToFile(true, generatedPem, cert_path);
						INFO_LOG(Log::sceNet, "Saved server certificate to %s", cert_path.ToString().c_str());
					} else {
						ERROR_LOG(Log::sceNet, "Server did not provide a certificate during handshake.");
						goto sslretry;
					}
				}

				INFO_LOG(Log::sceNet, "Connect - Connection Successful. TLS: %s, Cipher: %s", mbedtls_ssl_get_version(&tls.sslCtx), mbedtls_ssl_get_ciphersuite(&tls.sslCtx));
				connected = true;
				// STUN_addr = std::move(possible);


				// Obtain our local IP address related to our connection to the RPCN server
				client_addr_size = sizeof(client_addr);
				if (getsockname(tls.netCtx.fd, reinterpret_cast<struct sockaddr*>(&client_addr), &client_addr_size) != 0)
				{
					ERROR_LOG(Log::sceNet, "Failed to get the client address from the socket!");
				}
				// Start reading data
				start_read_thread();

				// Nothing may be sent before the server's protocol is known to match. Another
				// address or another try would only reach the same server.
				return WaitServerInfo();
			sslretry:
				INFO_LOG(Log::sceNet, "Connect - Connection Failed, retrying");
				// Drop this attempt only. The TLS config has to survive for the next address, and
				// ResetSSL() must not run twice on one context.
				mbedtls_net_free(&tls.netCtx);
				mbedtls_ssl_free(&tls.sslCtx);
				mbedtls_ssl_init(&tls.sslCtx);
				if (abortConnect_) {
					tries = 1;
					break;
				}
				continue;
			}
			sleep_ms(1, "connect");
		}
		// Every address failed. Release the TLS state so the next Connect() starts clean.
		mbedtls_net_free(&tls.netCtx);
		mbedtls_ssl_free(&tls.sslCtx);
		mbedtls_ssl_init(&tls.sslCtx);
		mbedtls_ssl_config_free(&tls.sslConfig);
		tls.enabled = false;
		return false;
	}

	bool RPCN::Auth::Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
		Packet packet = Packet();
		packet.Write(npid);
		packet.Write((u8)0);
		packet.Write(password);
		packet.Write((u8)0);
		packet.Write(token);
		packet.Write((u8)0);

		auto reqId = generate_uid();
		packet.Pack(CommandType::Login, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot;
		if (isBlocking) {
			cb = NpCallback();
			cb->callback = [&slot](NpResponse resp) {
				std::lock_guard<std::mutex> lk(slot.m);
				slot.response = resp;
				slot.done = true;
				slot.cv.notify_one();
			};
			cb->timeout = 10*1000*1000;
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::sceNet, "Sending Login Request");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::sceNet, "Unable to Send, returning Empty");
			return false;
		}
		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return 0;
			return slot.response.value;
		}
		/*Packet response = Packet();
		int ret = Recv(&response);
		if (ret < 0) {
			ERROR_LOG(Log::sceNet, "Failed to read response -0x%04x", -ret);
			return false;
		}*/
		/*auto resp = take_pending_request(reqId);
		if (resp.error != (u8)ErrorType::NoError)
			return resp.error;
		resp.stream = new vec_stream(resp.data, 1);

		auto name = resp.stream->get_string(false);
		memcpy(&online_name.data, name.c_str(),
			std::min<size_t>(49, name.length()));
		auto avatar = resp.stream->get_string(false);
		memcpy(&avatar_url.data, avatar.c_str(),
			std::min<size_t>(127, avatar.length()));
		user_id.store(resp.stream->get<s64>());

		NpSetNpId(g_Config.sInfraNpId);*/

		return true;
	}
	bool RPCN::Auth::Login_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		resp.stream = new vec_stream(resp.data, 1);

		auto name = resp.stream->get_string(false);
		memcpy(&online_name.data, name.c_str(),
			std::min<size_t>(49, name.length()));
		auto avatar = resp.stream->get_string(false);
		memcpy(&avatar_url.data, avatar.c_str(),
			std::min<size_t>(127, avatar.length()));
		user_id.store(resp.stream->get<s64>());

		NpSetNpId(g_Config.sInfraNpId);
		loggedIn = true;

		// Set Network Time
		GetNetworkTime(NpCallback {
			[this](NpResponse resp) {
				__RtcSetCurrentNetworkTick(resp.value);
			}, 
			10*1000*1000
		});
		return true;
	}

	bool RPCN::Auth::CreateAccount(const char* npid, const char* password, const char* online_name, const char* avatar_url, const char* email, std::optional<NpCallback> cb) {
		Packet packet = Packet();
		packet.Write(npid);
		packet.Write((u8)0);
		packet.Write(password);
		packet.Write((u8)0);
		packet.Write(online_name);
		packet.Write((u8)0);
		packet.Write(avatar_url);
		packet.Write((u8)0);
		packet.Write(email);
		packet.Write((u8)0);

		auto reqId = generate_uid();
		packet.Pack(CommandType::Create, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot;
		if (isBlocking) {
			cb = NpCallback();
			cb->callback = [&slot](NpResponse resp) {
				std::lock_guard<std::mutex> lk(slot.m);
				slot.response = resp;
				slot.done = true;
				slot.cv.notify_one();
			};
			cb->timeout = 10*1000*1000;
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::sceNet, "Sending Registration Request");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::sceNet, "Unable to Send, returning Empty");
			return false;
		}

		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return 0;
			return slot.response.value;
		}
		/*auto resp = take_pending_request(reqId);
		if (resp.error != (u8)ErrorType::NoError)
			return resp.error;
		resp.stream = new vec_stream(resp.data, 1);*/

		return true;
	}
	bool RPCN::Auth::CreateAccount_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		resp.stream = new vec_stream(resp.data, 1);
		return true;
	}

	bool RPCN::Auth::ResendToken(const char* npid, const char* password, std::optional<NpCallback> cb) {
		Packet packet = Packet();
		packet.Write(npid);
		packet.Write((u8)0);
		packet.Write(password);
		packet.Write((u8)0);

		auto reqId = generate_uid();
		packet.Pack(CommandType::SendToken, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot;
		if (isBlocking) {
			cb = NpCallback();
			cb->callback = [&slot](NpResponse resp) {
				std::lock_guard<std::mutex> lk(slot.m);
				slot.response = resp;
				slot.done = true;
				slot.cv.notify_one();
			};
			cb->timeout = 10*1000*1000;
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::sceNet, "Sending Login Request");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::sceNet, "Unable to Send, returning Empty");
			return false;
		}

		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return 0;
			return slot.response.value;
		}
		/*auto resp = take_pending_request(reqId);
		if (resp.error != (u8)ErrorType::NoError)
			return resp.error;
		//resp.stream = new vec_stream(resp.data, 1);
		DEBUG_LOG(Log::sceNet, "Token has successfully been resent!");*/
		return true;
	}
	bool RPCN::Auth::ResendToken_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		//resp.stream = new vec_stream(resp.data, 1);
		DEBUG_LOG(Log::sceNet, "Token has successfully been resent!");
		return true;
	}

	bool RPCN::Auth::SendResetToken(const char* npid, const char* email, std::optional<NpCallback> cb) {
		Packet packet = Packet();
		packet.Write(npid);
		packet.Write((u8)0);
		packet.Write(email);
		packet.Write((u8)0);

		auto reqId = generate_uid();
		packet.Pack(CommandType::SendResetToken, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot;
		if (isBlocking) {
			cb = NpCallback();
			cb->callback = [&slot](NpResponse resp) {
				std::lock_guard<std::mutex> lk(slot.m);
				slot.response = resp;
				slot.done = true;
				slot.cv.notify_one();
			};
			cb->timeout = 10*1000*1000;
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::sceNet, "Sending Login Request");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::sceNet, "Unable to Send, returning Empty");
			return false;
		}

		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return 0;
			return slot.response.value;
		}
		/*auto resp = take_pending_request(reqId);
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		//resp.stream = new vec_stream(resp.data, 1);

		DEBUG_LOG(Log::sceNet, "Password reset token has successfully been sent!");*/
		return true;
	}
	bool RPCN::Auth::SendResetToken_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		// resp.stream = new vec_stream(resp.data, 1);

		DEBUG_LOG(Log::sceNet, "Password reset token has successfully been sent!");
		return true;
	}

	bool RPCN::Auth::ResetPassword(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
		Packet packet = Packet();
		packet.Write(npid);
		packet.Write((u8)0);
		packet.Write(token);
		packet.Write((u8)0);
		packet.Write(password);
		packet.Write((u8)0);

		auto reqId = generate_uid();
		packet.Pack(CommandType::ResetPassword, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot;
		if (isBlocking) {
			cb = NpCallback();
			cb->callback = [&slot](NpResponse resp) {
				std::lock_guard<std::mutex> lk(slot.m);
				slot.response = resp;
				slot.done = true;
				slot.cv.notify_one();
			};
			cb->timeout = 10*1000*1000;
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::sceNet, "Sending Login Request");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::sceNet, "Unable to Send, returning Empty");
			return false;
		}

		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return 0;
			return slot.response.value;
		}
		/*auto resp = take_pending_request(reqId);
		if (resp.error != (u8)ErrorType::NoError)
			return resp.error;
		//resp.stream = new vec_stream(resp.data, 1);
		DEBUG_LOG(Log::sceNet, "Password has successfully been reset!");*/
		return true;
	}
	bool RPCN::Auth::ResetPassword_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		//resp.stream = new vec_stream(resp.data, 1);
		DEBUG_LOG(Log::sceNet, "Password has successfully been reset!");
		return true;
	}

	// RPCN RequestTicket: service id (NUL-terminated), then the cookie as a u32 LE length + bytes.
	// The reply is the error byte followed by the ticket as a u32 LE length + bytes.
	bool RPCN::Auth::RequestTicket(const NpTicketRequest& request, NpTicketCallback cb) {
		if (!connected || !cb)
			return false;
		const std::string& serviceId = request.serviceId;
		const std::vector<u8>& cookie = request.cookie;
		if (RPCN_HEADER_SIZE + serviceId.size() + 1 + 4 + cookie.size() > MAX_PACKET_SIZE) {
			ERROR_LOG(Log::sceNet, "Ticket request too large (cookie is %d bytes)", (int)cookie.size());
			return false;
		}

		Packet packet = Packet();
		packet.Write(serviceId);
		packet.Write((u8)0);
		// Packet::Write(u32) is big-endian, this length is not.
		const u32 cookieSize = (u32)cookie.size();
		for (int i = 0; i < 4; i++) {
			packet.Write((u8)(cookieSize >> (8 * i)));
		}
		packet.Write(cookie);

		const u64 uid = generate_uid();
		packet.Pack(CommandType::RequestTicket, uid);
		{
			std::lock_guard<std::mutex> lock(buffer_mutex);
			pendingTickets[uid] = std::move(cb);
		}

		INFO_LOG(Log::sceNet, "Sending Ticket Request for '%s'", serviceId.c_str());

		if (!Send(&packet, 5.0, &cancelled)) {
			ERROR_LOG(Log::sceNet, "Unable to send the ticket request");
			std::lock_guard<std::mutex> lock(buffer_mutex);
			// If the reply somehow got in first, the callback already ran.
			return pendingTickets.erase(uid) == 0;
		}
		return true;
	}
	// Called from read_loop with buffer_mutex held.
	bool RPCN::Auth::RequestTicket_Reply(u64 uid, RPCNResponse resp) {
		auto it = pendingTickets.find(uid);
		if (it == pendingTickets.end()) {
			return false;
		}
		NpTicketCallback cb = std::move(it->second);
		pendingTickets.erase(it);

		int error = resp.error;
		std::vector<u8> ticket;
		if (error == (u8)ErrorType::NoError) {
			vec_stream stream(resp.data, 1);
			ticket = stream.get_rawdata();
			if (stream.is_error() || ticket.empty()) {
				ERROR_LOG(Log::sceNet, "Malformed reply to RequestTicket command");
				error = (u8)ErrorType::Malformed;
				ticket.clear();
			}
		}
		INFO_LOG(Log::sceNet, "Ticket reply: error %d, %d bytes", error, (int)ticket.size());
		cb(error, std::move(ticket));
		return error == (u8)ErrorType::NoError;
	}

	// RPCN GetTss (rpcn cmd_misc.rs, get_tss): the 12-character communication id, the slot as
	// an s32 and a timestamp as a u64, both little-endian. The server keeps the file as
	// tss_data/<communication id>-<slot>.tss, and with a timestamp of 0 sends it whatever its
	// age. The reply is the error byte, the file's time as a u64 LE, and the file as a u32 LE
	// length + bytes. NotFound (no such file) has no payload.
	bool RPCN::Auth::GetTss(const SceNpCommunicationId& commId, int slot, NpTssCallback cb) {
		// Before login the server answers any other command by closing the connection, and
		// it does the same for a negative slot.
		if (!connected || !loggedIn || !cb || slot < 0) {
			return false;
		}
		if (strnlen(commId.data, COMMUNICATION_ID_COMID_COMPONENT_SIZE) != COMMUNICATION_ID_COMID_COMPONENT_SIZE || commId.num > 99) {
			ERROR_LOG(Log::sceNet, "GetTss: not a communication id");
			return false;
		}
		char id[COMMUNICATION_ID_SIZE + 1];
		snprintf(id, sizeof(id), "%.9s_%02d", commId.data, commId.num);

		Packet packet = Packet();
		packet.Write(std::vector<u8>(id, id + COMMUNICATION_ID_SIZE));
		// Packet::Write(u32) and (u64) are big-endian, these are not.
		for (int i = 0; i < 4; i++) {
			packet.Write((u8)((u32)slot >> (8 * i)));
		}
		for (int i = 0; i < 8; i++) {
			packet.Write((u8)0);
		}

		const u64 uid = generate_uid();
		packet.Pack(CommandType::GetTss, uid);
		{
			std::lock_guard<std::mutex> lock(buffer_mutex);
			pendingTss[uid] = std::move(cb);
		}

		INFO_LOG(Log::sceNet, "Sending Title Small Storage request for '%s', slot %d", id, slot);

		if (!Send(&packet, 5.0, &cancelled)) {
			ERROR_LOG(Log::sceNet, "Unable to send the Title Small Storage request");
			std::lock_guard<std::mutex> lock(buffer_mutex);
			// If the reply somehow got in first, the callback already ran.
			return pendingTss.erase(uid) == 0;
		}
		return true;
	}
	// Called from read_loop with buffer_mutex held.
	bool RPCN::Auth::GetTss_Reply(u64 uid, RPCNResponse resp) {
		auto it = pendingTss.find(uid);
		if (it == pendingTss.end()) {
			return false;
		}
		NpTssCallback cb = std::move(it->second);
		pendingTss.erase(it);

		int error = resp.error;
		std::vector<u8> data;
		if (error == (u8)ErrorType::NoError) {
			vec_stream stream(resp.data, 1);
			stream.get<u64>();  // when the file last changed
			data = stream.get_rawdata();
			if (stream.is_error()) {
				ERROR_LOG(Log::sceNet, "Malformed reply to GetTss command");
				error = (u8)ErrorType::Malformed;
				data.clear();
			}
		}
		INFO_LOG(Log::sceNet, "Title Small Storage reply: error %d, %d bytes", error, (int)data.size());
		cb(error, std::move(data));
		return error == (u8)ErrorType::NoError;
	}

	u64 RPCN::Auth::GetNetworkTime(std::optional<NpCallback> cb) {
		Packet packet = Packet();

		auto reqId = generate_uid();
		packet.Pack(CommandType::GetNetworkTime, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot;
		if (isBlocking) {
			cb = NpCallback();
			cb->callback = [&slot](NpResponse resp) {
				std::lock_guard<std::mutex> lk(slot.m);
				slot.response = resp;
				slot.done = true;
				slot.cv.notify_one();
			};
			cb->timeout = 10*1000*1000;
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::sceNet, "Sending Get Network Time Request");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::sceNet, "Unable to Send, returning Empty");
			return -1;
		}

		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return 0;
			return slot.response.value;
		}
		/*auto resp = take_pending_request(reqId);
		if (resp.error != (u8)ErrorType::NoError)
			return -2;
		resp.stream = new vec_stream(resp.data, 1);

		u64 tick = resp.stream->get<u64>();

		if (resp.stream->is_error()) {
			ERROR_LOG(Log::sceNet, "Malformed reply to GetNetworkTime command");
			return -3;
		}
		return tick;*/
		return 0;
	}
	u64 RPCN::Auth::GetNetworkTime_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return 0;
		resp.stream = new vec_stream(resp.data, 1);

		u64 tick = resp.stream->get<u64>();

		if (resp.stream->is_error()) {
			ERROR_LOG(Log::sceNet, "Malformed reply to GetNetworkTime command");
			resp.error = (u8)ErrorType::Malformed;
			return 0;
		}
		return tick;
	}

	int RPCN::Auth::GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb) {
		memcpy(&this->commId, &npTitleId, sizeof(SceNpCommunicationId));

		Packet packet = Packet();
		packet.Write(this->GetCommHeader());

		auto reqId = generate_uid();
		packet.Pack(CommandType::GetServerList, reqId);
		bool isBlocking = true;
		if (cb)
			isBlocking = false;

		BlockingCB slot;
		if (isBlocking) {
			cb = NpCallback();
			cb->callback = [&slot](NpResponse resp) {
				std::lock_guard<std::mutex> lk(slot.m);
				slot.response = resp;
				slot.done = true;
				slot.cv.notify_one();
			};
			cb->timeout = 10*1000*1000;
		}
		pending[reqId] = std::move(*cb);

		INFO_LOG(Log::sceNet, "Sending Server List Request: %llu", reqId);

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::sceNet, "Unable to Send, returning Empty");
			return false;
		}

		if (isBlocking) {
			if (!WaitReply(slot, reqId))
				return 0;
			return slot.response.value;
		}
		/*auto resp = take_pending_request(reqId);
		if (resp.error != (u8)ErrorType::NoError)
			return resp.error;
		resp.stream = new vec_stream(resp.data, 1);

		u16 num_servs = resp.stream->get<u16>();

		INFO_LOG(Log::sceNet, "%d servers returned", num_servs);

		servers.clear();
		for (u16 i = 0; i < num_servs; i++)
		{
			NPServerInfo server{};
			server.nptype = NPAgentType::RPCN;
			server.id = resp.stream->get<SceNpMatching2ServerId>();
			server.host = this->host_;
			server.port = this->port_;
			server.status = SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE;

			servers.push_back(server);
			//serversPtr->emplace(server_id, net::CreateNPAgent(net::NPAgentType::RPCN, server_id, this->host_, this->port_, SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE));
		}
		if (resp.stream->is_error()) {
			servers.clear();
			ERROR_LOG(Log::sceNet, "Malformed reply to GetServerList command");
			return SCE_NP_MATCHING2_ERROR_CONNECTION_CLOSED_BY_SERVER;
		}*/
		//serversPtr->emplace(1, net::CreateNPAgent(net::NPAgentType::RPCN, 1, "rpcn.revurb.us", 31313, SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE));
		//serversPtr->emplace(2, net::CreateNPAgent(net::NPAgentType::RPCN, 2, "rpcn.revurb.us", 3657, SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE));
		return true;
	}

	// async
	int RPCN::Auth::GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) {
		memcpy(&this->commId, &npTitleId, sizeof(SceNpCommunicationId));

		Packet packet = Packet();
		packet.Write(this->GetCommHeader());
		packet.Write((u16)this->selected->id);

		packet.Pack(CommandType::GetWorldList, generate_uid(ctxId, reqId));

		INFO_LOG(Log::sceNet, "Requesting World Info");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::sceNet, "Unable to Send");
			ERROR_LOG(Log::sceNet, "%s: %08x", __FUNCTION__, (u32)(SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE));
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, 0);
		}
		//worldInfoOut->emplace(worldInfo.worldId, worldInfo);
		return SCE_NP_MATCHING2_OKAY;
	}

	int RPCN::Auth::GetWorldInfo_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError) {
			ERROR_LOG(Log::Matching, "%s: %08x", __FUNCTION__, (u32)(SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST));
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST, 0);
		}
		resp.stream = new vec_stream(resp.data, 1);

		// Currently under the assumption that the first byte is some error code
		size_t offset = 1;
		u32 num_worlds = resp.stream->get<u32>();
		//num_worlds = 8;

		// First attempts for new games won't contain a world.
		if (num_worlds == 0) {
			ERROR_LOG(Log::Matching, "No Worlds Returned");
			ERROR_LOG(Log::Matching, "%s: %08x", __FUNCTION__, (u32)(SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_WORLD));
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_WORLD, 0);
		}

		u32 alloc = sizeof(SceNpMatching2GetWorldInfoListResponse);
		auto response = PSPPointer<SceNpMatching2GetWorldInfoListResponse>::Create(np_memory.Alloc(alloc));
		response->worldNum = num_worlds;
		// Allocate space for all worlds
		u32 worldsSize = sizeof(PSPList<SceNpMatching2World>) * num_worlds;
		// We have a maximum size
		if (worldsSize > SCE_NP_MATCHING2_EVENT_DATA_MAX_SIZE_GetWorldInfoList)
			worldsSize = SCE_NP_MATCHING2_EVENT_DATA_MAX_SIZE_GetWorldInfoList;
		response->world_list = PSPPointer<PSPList<SceNpMatching2World>>::Create(np_memory.Alloc(worldsSize));
		// Transfer WorldID
		NOTICE_LOG(Log::Matching, "Received %d worlds", num_worlds);

		// Phantasy Star MUST start with World Index 1
		// Patapon3 tries to interract with Index 0, which just means an error state
		// Ace Combat similarly does this, and requires 1 server, 8 worlds
		// Both the World Index and World ID are used in CreateJoinRoom requests
		// RPCN requests only use the WorldID, so they must be converted prior to sending requests
		//auto world_id = resp.stream->get<SceNpMatching2WorldId>();
		for (u32 i = 0; i < num_worlds; ++i) {
			response->world_list[i].next = 0;
			if (i + 1 < num_worlds)
				response->world_list[i].next = response->world_list + (i + 1);
			response->world_list[i]->worldId = resp.stream->get<SceNpMatching2WorldId>();
			response->world_list[i]->curNumOfRoom = 0;
			response->world_list[i]->curNumOfTotalRoomMember = 0;
			NOTICE_LOG(Log::Matching, " - World %d => WorldId: %d", i, response->world_list[i]->worldId);
			npServer->cache.AddWorld(response->world_list[i].data);
		}

		if (resp.stream->is_error()) {
			ERROR_LOG(Log::Matching, "World Info Malformed");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_WORLD, 0);
		}


		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_OKAY, response.ptr);
	}

}

// Notifications from the server.
namespace net {
	// The wire structures, as the host-side ones sceNpSignaling takes.
	static NpBinAttr ToHost(np2::BinAttr w) {
		NpBinAttr h;
		if (w) {
			h.id = w->id();
			if (w->data()) {
				h.data.assign(w->data()->begin(), w->data()->end());
			}
		}
		return h;
	}

	static NpRoomGroup ToHost(np2::RoomGroup w) {
		NpRoomGroup h;
		h.groupId = w->groupId();
		h.withPassword = w->withPassword();
		h.withLabel = w->label() ? true : false;
		if (w->label()) {
			memcpy(h.label.data, w->label()->data(), std::min<size_t>(sizeof(h.label.data), w->label()->size()));
		}
		h.slotNum = w->slotNum();
		h.curGroupMemberNum = w->curGroupMemberNum();
		return h;
	}

	static NpUserInfo ToHost(np2::UserInfo w) {
		NpUserInfo h;
		if (!w) {
			return h;
		}
		if (w->npId()) {
			memcpy(h.npId.handle.data, w->npId()->c_str(), std::min<size_t>(16, w->npId()->size()));
		}
		if (w->onlineName()) {
			h.hasOnlineName = true;
			memcpy(h.onlineName.data, w->onlineName()->c_str(), std::min<size_t>(48, w->onlineName()->size()));
		}
		if (w->avatarUrl()) {
			h.hasAvatarUrl = true;
			memcpy(h.avatarUrl.data, w->avatarUrl()->c_str(), std::min<size_t>(127, w->avatarUrl()->size()));
		}
		return h;
	}

	static SceNpMatching2PresenceOptionData ToHost(np2::PresenceOptionData w) {
		SceNpMatching2PresenceOptionData h{};
		if (w && w->data()) {
			h.length = w->data()->size();
			memcpy(h.data, w->data()->data(), std::min<size_t>(sizeof(h.data), w->data()->size()));
		}
		return h;
	}

	static NpRoomMemberDataInternal ToHost(np2::RoomMemberDataInternal w) {
		NpRoomMemberDataInternal h;
		h.userInfo = ToHost(w->userInfo());
		h.joinDate = w->joinDate();
		h.memberId = w->memberId();
		h.teamId = w->teamId();
		if (w->roomGroup()) {
			h.hasRoomGroup = true;
			h.roomGroup = ToHost(w->roomGroup());
		}
		h.natType = w->natType();
		h.flagAttr = w->flagAttr();
		if (const auto attrs = w->roomMemberBinAttrInternal()) {
			for (u32 i = 0; i < attrs->size(); i++) {
				NpRoomMemberBinAttrInternal attr;
				attr.updateDate = attrs->Get(i)->updateDate();
				attr.data = ToHost(attrs->Get(i)->data());
				h.roomMemberBinAttrInternal.push_back(std::move(attr));
			}
		}
		return h;
	}

	static NpRoomDataInternal ToHost(np2::RoomDataInternal w) {
		NpRoomDataInternal h;
		h.serverId = w->serverId();
		h.worldId = w->worldId();
		h.lobbyId = w->lobbyId();
		h.roomId = w->roomId();
		h.passwordSlotMask = w->passwordSlotMask();
		h.maxSlot = w->maxSlot();
		if (const auto members = w->memberList()) {
			for (u32 i = 0; i < members->size(); i++) {
				h.members.push_back(ToHost(members->Get(i)));
			}
		}
		h.ownerId = w->ownerId();
		if (const auto groups = w->roomGroup()) {
			for (u32 i = 0; i < groups->size(); i++) {
				h.roomGroup.push_back(ToHost(groups->Get(i)));
			}
		}
		h.flagAttr = NpReportedRoomFlagAttr(w->flagAttr());
		if (const auto attrs = w->roomBinAttrInternal()) {
			for (u32 i = 0; i < attrs->size(); i++) {
				NpRoomBinAttrInternal attr;
				attr.updateDate = attrs->Get(i)->updateDate();
				attr.updateMemberId = attrs->Get(i)->updateMemberId();
				attr.data = ToHost(attrs->Get(i)->data());
				h.roomBinAttrInternal.push_back(std::move(attr));
			}
		}
		return h;
	}

	int RPCN::Matching::Notify(NotificationType type, RPCNResponse& resp) {
		switch (type) {
		case NotificationType::UserJoinedRoom:
		{
			WARN_LOG(Log::Signaling, "NOTI UserJoinedRoom");
			auto notification = PB_DECODE(NotificationUserJoinedRoom, resp.stream->get_rawdata());
			if (resp.stream->is_error() || !notification || !notification->update_info() || !notification->update_info()->roomMemberDataInternal()) {
				ERROR_LOG(Log::Signaling, "NOTI Malformed UserJoinedRoom notification");
				return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
			}
			if (resp.error != (u8)ErrorType::NoError) {
				ERROR_LOG(Log::Signaling, "NOTI UserJoinedRoom reported %s(%i)", PacketTypeNames[resp.error], resp.error);
				return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
			}
			NpRoomMemberUpdateInfo info;
			info.roomId = notification->room_id();
			info.roomMemberDataInternal = ToHost(notification->update_info()->roomMemberDataInternal());
			info.optData = ToHost(notification->update_info()->optData());
			const NpRoomMemberDataInternal& member = info.roomMemberDataInternal;

			// Ensures we do not call the callback if the room is not in the cache(ie we left the room already)
			if (!cache.Exists(info.roomId)) {
				return SCE_NP_MATCHING2_ERROR_ROOM_NOT_FOUND;
			}
			// Cache new Room Member
			cache.SetMember(info.roomId, member);
			NpPrint(info);

			// We initiate signaling if necessary
			if (const auto peer = notification->signaling()) {
				const u32 addr_p2p = RPCNHelpers::RegisterIp(peer->ip());
				u16 port_p2p = peer->port();
				auto n = GetI18NCategory(I18NCat::NETWORKING);
				if (port_p2p != SCE_SIGN_PORT)
					g_OSD.Show(OSDType::MESSAGE_WARNING, std::string(n->T("SH: Player Joining")) + std::string(" [") + std::string(member.userInfo.npId.ToString()) + std::string("]:") + std::to_string(SCE_SIGN_PORT) + std::string(" -> ") + std::to_string(port_p2p), 0.0f, "userjoinroom");
				else
					g_OSD.Show(OSDType::MESSAGE_SUCCESS, std::string(n->T("SH: Player Joining")) + std::string(" [") + std::string(member.userInfo.npId.ToString()) + std::string("]:") + std::to_string(port_p2p), 0.0f, "userjoinroom");

				// Attempt Signaling
				auto connId = sigServer->init_sig(member.userInfo.npId, info.roomId, member.memberId);
				if (addr_p2p == 0 || port_p2p == 0) {
					// The game hears about the member first, then that the connection failed.
					int result = __NpMatching2ReceiveNotification(NpNotificationType::UserJoinedRoom, &info);
					sigServer->reject_sig(connId);
					return result;
				}
				// Connect to Signaling Server
				sigServer->connect(connId, addr_p2p, port_p2p);
			}
			return __NpMatching2ReceiveNotification(NpNotificationType::UserJoinedRoom, &info);
		}
		case NotificationType::UserLeftRoom:
		{
			// NOT HANDLED BY RPCN: when the member who left owned the room, the others are
			// never told who owns it now. PSN sent a notification of its own for that
			// (np_matching2.prx 0x12648: server message 0x3212, room event 0x1105
			// RoomOwnerChanged, carrying the previous and the new owner), and a game with a
			// room created OWNER_AUTO_GRANT waits for it: Fat Princess keeps sending to the
			// old host for 20 seconds after it has gone and then leaves.
			// RPCN does pass the room on (room_manager.rs leave_room: the succession list,
			// else a random member, and that member's owner flag is set) and sends only this
			// UserLeftRoom. It needs a RoomOwnerChanged notification to the remaining members
			// with roomId, prevOwner, newOwner and the room password when there is one. A
			// client can only make up for it by asking for the room again, and with three or
			// more members every one of them has to ask to agree on the same owner.
			WARN_LOG(Log::Signaling, "NOTI UserLeftRoom");
			NpRoomMemberUpdateInfo info;
			info.roomId = resp.stream->get<u64>();
			const auto update_info = PB_DECODE(RoomMemberUpdateInfo, resp.stream->get_rawdata());
			if (resp.stream->is_error() || !update_info || !update_info->roomMemberDataInternal()) {
				ERROR_LOG(Log::Signaling, "NOTI UserLeftRoom Malformed UserLeftRoom notification");
				return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
			}
			info.roomMemberDataInternal = ToHost(update_info->roomMemberDataInternal());
			// Why the member left, as the server says it (np_matching2.prx 0x164bc). A member
			// that joined has no cause: the firmware never fills it in (0x15d3c).
			info.eventCause = (u8)update_info->eventCause();
			info.optData = ToHost(update_info->optData());
			const NpRoomMemberDataInternal& member = info.roomMemberDataInternal;

			NOTICE_LOG(Log::Signaling, "NOTI UserLeftRoom User %s(%d) left room(%d)", member.userInfo.npId.ToString().c_str(), member.memberId, info.roomId);
			NpPrint(info);

			// Ensures we do not call the callback if the room is not in the cache(ie we left the room already)
			if (!cache.Exists(info.roomId)) {
				return SCE_NP_MATCHING2_ERROR_ROOM_NOT_FOUND;
			}
			auto n = GetI18NCategory(I18NCat::NETWORKING);
			g_OSD.Show(OSDType::MESSAGE_ERROR, std::string(n->T("SH: Player Leaving")) + std::string(" [") + std::string(member.userInfo.npId.ToString()) + std::string("]"), 0.0f, "userleaveroom");

			// NOT HANDLED BY RPCN: a room whose owner leaves is kept and handed to another
			// member (the succession list, else one at random), whatever its flags, and the
			// others only hear this UserLeftRoom (room_manager.rs leave_room). PSN did that for
			// a room created OWNER_AUTO_GRANT. Any other room ended with its owner, and its
			// members heard RoomDestroyed. PSP2i makes its lobby rooms the first way and its
			// party rooms the second, and takes RoomDestroyed as the way back to where a member
			// came from (matching2_room_event_cbfunc 08cb3410); without it the member waits
			// for a timeout and lands in the game's error handling.
			NpRoomDataInternal left;
			const bool ownerLeft = (member.flagAttr & SCE_NP_MATCHING2_ROOMMEMBER_FLAG_ATTR_OWNER) != 0 || member.memberId == cache.GetOwnerId(info.roomId);
			if (ownerLeft && cache.GetRoom(info.roomId, &left) && (left.flagAttr & SCE_NP_MATCHING2_ROOM_FLAG_ATTR_OWNER_AUTO_GRANT) == 0) {
				NOTICE_LOG(Log::Signaling, "NOTI UserLeftRoom The owner left room(%llu), which was not to be passed on: the room is over", (unsigned long long)info.roomId);
				sigServer->DisconnectUsers(info.roomId);
				NpRoomUpdateInfo gone;
				gone.roomId = info.roomId;
				gone.eventCause = info.eventCause;
				gone.optData = info.optData;
				int result = __NpMatching2ReceiveNotification(NpNotificationType::RoomDestroyed, &gone);

				// The server still has us in the room, maybe as its new owner. The reply finds
				// no request waiting and takes the room out of the cache.
				np2::Builder builder;
				const u8 none[16]{};
				np2::Ref<np2_structs_PresenceOptionData> optdata = CreatePresenceOptionData(builder, builder.CreateVector(none, 16), 0);
				builder.Finish(CreateLeaveRoomRequest(builder, info.roomId, optdata));
				Packet packet;
				packet.AddCommId(builder.Serialize(), this->GetCommHeader().data());
				packet.Pack(CommandType::LeaveRoom, generate_uid(0, __NpMatching2SignalingRequestId()));
				if (!Send(&packet, 5.0, &cancelled)) {
					ERROR_LOG(Log::Matching, "Could not leave room %llu after its owner", (unsigned long long)info.roomId);
				}
				return result;
			}

			// Enqueue the room MemberLeft event BEFORE tearing down signaling.
			int result = __NpMatching2ReceiveNotification(NpNotificationType::UserLeftRoom, &info);

			auto conn_id = sigServer->get_conn_id_from_npid(member.userInfo.npId);
			if (conn_id) {
				auto si = sigServer->GetPeer(conn_id.value());
				if (si) {
					sigServer->update_si_status(si, SCE_NP_SIGNALING_CONN_STATUS_INACTIVE, SCE_NP_MATCHING2_SIGNALING_ERROR_TERMINATED_BY_PEER);
				}
				// P2P socket remains bound to VPort 0 - no unsubscribe needed
			}
			cache.RemoveMember(info.roomId, member.memberId);
			return result;
		}
		case NotificationType::RoomDestroyed:
		{
			WARN_LOG(Log::Signaling, "NOTI RoomDestroyed");
			NpRoomUpdateInfo info;
			info.roomId = resp.stream->get<u64>();
			const auto update_info = PB_DECODE(RoomUpdateInfo, resp.stream->get_rawdata());
			if (resp.stream->is_error() || !update_info) {
				ERROR_LOG(Log::Signaling, "NOTI Malformed RoomDestroyed notification");
				return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
			}
			// The server's cause, and no error code: that is only set when the firmware ends the
			// room itself (np_matching2.prx 0x16890).
			info.eventCause = (u8)update_info->eventCause();
			info.optData = ToHost(update_info->optData());

			NOTICE_LOG(Log::Signaling, "NOTI RoomDestroyed Received notification that room(%d) was destroyed", info.roomId);
			sigServer->DisconnectUsers(info.roomId);
			NpPrint(info);
			return __NpMatching2ReceiveNotification(NpNotificationType::RoomDestroyed, &info);
		}
		case NotificationType::UpdatedRoomDataInternal:
		{
			WARN_LOG(Log::Signaling, "NOTI UpdatedRoomDataInternal");
			NpRoomDataInternalUpdateInfo info;
			info.roomId = resp.stream->get<u64>();
			const auto update_info = PB_DECODE(RoomDataInternalUpdateInfo, resp.stream->get_rawdata());
			if (resp.stream->is_error() || !update_info || !update_info->newRoomDataInternal()) {
				ERROR_LOG(Log::Signaling, "NOTI Malformed UpdatedRoomDataInternal notification");
				return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
			}
			info.newRoomDataInternal = ToHost(update_info->newRoomDataInternal());
			info.prevFlagAttr = NpReportedRoomFlagAttr(update_info->prevFlagAttr());
			info.prevRoomPasswordSlotMask = update_info->prevRoomPasswordSlotMask();
			if (const auto ids = update_info->newRoomBinAttrInternal()) {
				for (u32 i = 0; i < ids->size(); i++) {
					info.newRoomBinAttrInternal.push_back((u16)ids->Get(i));
				}
			}

			cache.UpdateRoom(info.newRoomDataInternal);

			NOTICE_LOG(Log::Signaling, "NOTI Received notification that room(%d)'s data was updated", info.roomId);
			NpPrint(info);
			return __NpMatching2ReceiveNotification(NpNotificationType::UpdatedRoomDataInternal, &info);
		}
		case NotificationType::UpdatedRoomMemberDataInternal:
		{
			WARN_LOG(Log::Signaling, "NOTI UpdatedRoomMemberDataInternal");
			NpRoomMemberDataInternalUpdateInfo info;
			info.roomId = resp.stream->get<u64>();
			const auto update_info = PB_DECODE(RoomMemberDataInternalUpdateInfo, resp.stream->get_rawdata());
			if (resp.stream->is_error() || !update_info || !update_info->newRoomMemberDataInternal()) {
				ERROR_LOG(Log::Signaling, "NOTI Malformed UpdatedRoomMemberDataInternal notification");
				return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
			}
			info.newRoomMemberDataInternal = ToHost(update_info->newRoomMemberDataInternal());
			info.prevFlagAttr = update_info->prevFlagAttr();
			info.prevTeamId = update_info->prevTeamId();
			if (const auto ids = update_info->newRoomMemberBinAttrInternal()) {
				for (u32 i = 0; i < ids->size(); i++) {
					info.newRoomMemberBinAttrInternal.push_back((u16)ids->Get(i));
				}
			}
			const NpRoomMemberDataInternal& member = info.newRoomMemberDataInternal;

			if (!cache.Exists(info.roomId)) {
				return SCE_NP_MATCHING2_ERROR_ROOM_NOT_FOUND;
			}
			cache.SetMember(info.roomId, member);

			NOTICE_LOG(Log::Signaling, "NOTI User %s(%d) data was updated for room (%d)", member.userInfo.npId.ToString().c_str(), member.memberId, info.roomId);
			NpPrint(info);
			return __NpMatching2ReceiveNotification(NpNotificationType::UpdatedRoomMemberDataInternal, &info);
		}
		case NotificationType::RoomMessageReceived:
		{
			WARN_LOG(Log::Signaling, "NOTI RoomMessageReceived");
			resp.stream = new vec_stream(resp.data);
			NpRoomMessageInfo info;
			info.roomId = resp.stream->get<u64>();
			info.memberId = resp.stream->get<u16>();
			NOTICE_LOG(Log::Signaling, " - room: %d, member: %d)", info.roomId, info.memberId);
			const auto message_info = PB_DECODE(RoomMessageInfo, resp.stream->get_rawdata());
			if (resp.stream->is_error() || !message_info) {
				ERROR_LOG(Log::Signaling, " - Malformed RoomMessageReceived notification");
				return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
			}
			info.filtered = message_info->filtered();
			info.castType = message_info->castType();
			if (const auto dst = message_info->dst()) {
				for (u32 i = 0; i < dst->size(); i++) {
					info.dst.push_back((u16)dst->Get(i));
				}
			}
			if (message_info->srcMember()) {
				info.hasSrcMember = true;
				info.srcMember = ToHost(message_info->srcMember());
			}
			if (const auto msg = message_info->msg()) {
				info.msg.assign(msg->begin(), msg->end());
			}
			// The marker SendRoomMessage() puts on anything that isn't the game's own message.
			// A team cast's one entry is a team id, which can be that small.
			if (info.castType != SCE_NP_MATCHING2_CASTTYPE_MULTICAST_TEAM && !info.dst.empty()) {
				const u16 last = info.dst.back();
				if (last == (u16)NpRoomMessageKind::Chat || last == (u16)NpRoomMessageKind::Signaling) {
					info.kind = (NpRoomMessageKind)last;
					info.dst.pop_back();
				}
			}
			NpPrint(info);
			if (info.kind == NpRoomMessageKind::Signaling)
				return sceNpSignalingReceiveRelay(info);
			return __NpMatching2ReceiveNotification(info.kind == NpRoomMessageKind::Chat ? NpNotificationType::RoomChatMessageReceived : NpNotificationType::RoomMessageReceived, &info);
		}
		case NotificationType::SignalingHelper:
		{
			// RPCN's own: there is nothing in it for the game.
			WARN_LOG(Log::Signaling, "NOTI SignalingHelper");
			resp.stream = new vec_stream(resp.data);
			const auto matching_info = PB_DECODE(MatchingSignalingInfo, resp.stream->get_rawdata());
			if (resp.stream->is_error() || !matching_info || !matching_info->addr() || !matching_info->npid() || !matching_info->addr()->ip()) {
				ERROR_LOG(Log::Signaling, " - Malformed SignalingHelper notification");
				return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
			}
			SceNpId npid_p2p;
			memset(&npid_p2p, 0, sizeof(npid_p2p));
			memcpy(&npid_p2p, matching_info->npid()->c_str(), std::min<size_t>(16, matching_info->npid()->Length()));
			const u32 addr_p2p = RPCNHelpers::RegisterIp(matching_info->addr()->ip());
			u16 port_p2p = matching_info->addr()->port();
			NOTICE_LOG(Log::Signaling, " - IP at %s", ip2str(addr_p2p).c_str());
			sigServer->send_information_packets(addr_p2p, port_p2p, npid_p2p);
			return 0;
		}
		default:
			return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
		}
	}
}
