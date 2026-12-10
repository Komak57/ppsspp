#include "Core/Net/NPAgent.h"
#include <Core/HLE/HLE.h>
#include <Common/File/FileDescriptor.h>
#include "Common/File/FileUtil.h"
#include <TimeUtil.h>
#include <chrono>
#include <Core/CoreTiming.h>
#include "Core/HLE/sceRtc.h"
#include <Core/HLE/sceNp2.h>
// #include <Core/Net/SignalingHandler.h>
#include <Core/Net/SIGAgent.h>
#include <Core/HLE/sceNp.h>
#include <Core/Config.h>
#include <Core/System.h>


namespace net {
	// FIXME: Populate with actual connection credentials for RPCN
	RPCNAuthAgent::RPCNAuthAgent(std::string host, int port) {
		this->host_ = host;
		this->port_ = port;

		//std::string certificate = "";
		//InitializeSSL(certificate);
	}
	RPCNAuthAgent::~RPCNAuthAgent() {
		Disconnect();
		if (attached_)
			attached_->SessionClosed();
	}

	// The only way this connection ends, for both agents. Nothing reconnects it: the next
	// Connect() comes from the sign-in dialog.
	void RPCNAuthAgent::Disconnect() {
		NOTICE_LOG(Log::sceNet, "NPAuthAgent::Disconnect()");
		loggedIn = false;
		cancelled = true;
		// Also when the loop already ended by itself, so its thread gets joined.
		stop_read_thread();
		// Not while another thread is in the middle of a write.
		std::lock_guard<std::mutex> guard(sendMtx_);
		if (tls.enabled) {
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

	std::string RPCNAuthAgent::generate_npid()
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

	u64 RPCNAuthAgent::generate_uid(SceNpMatching2ContextId ctxId = 0, SceNpMatching2RequestId reqId = 0)
	{
		if (ctxId != 0 || reqId != 0)
			return static_cast<u64>(ctxId) << 32 | static_cast<u64>(reqId);

		return NextUid();
	}

	u64 RPCNAuthAgent::NextUid() {
		static std::atomic<u64> next{1};
		return next++;
	}

	void RPCNAuthAgent::Attach(RPCNAgent* agent) {
		std::lock_guard<std::mutex> lock(buffer_mutex);
		attached_ = agent;
	}

	// Waits out a reply that is being handed to the agent right now.
	void RPCNAuthAgent::Detach(RPCNAgent* agent) {
		std::lock_guard<std::mutex> lock(buffer_mutex);
		if (attached_ == agent)
			attached_ = nullptr;
	}

	// Waits for the reply to a blocking request. Gives up when the connection goes down, so a
	// lost server can't hang the calling thread.
	bool RPCNAuthAgent::WaitReply(BlockingCB& slot, u64 uid) {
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

	bool RPCNAuthAgent::WaitServerInfo() {
		// The server sends it unprompted, right after the TLS handshake.
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
		{
			std::unique_lock<std::mutex> lk(buffer_mutex);
			while (connected && serverVersion_ == 0 && std::chrono::steady_clock::now() < deadline)
				buffer_cv.wait_for(lk, std::chrono::milliseconds(100));
		}
		if (connected && serverVersion_ == RPCN_PROTOCOL_VERSION)
			return true;
		if (!versionRefused_)
			ERROR_LOG(Log::sceNet, "RPCN server did not announce its protocol version");
		Disconnect();
		return false;
	}

	void RPCNAuthAgent::start_read_thread() {
		if (running) return;
		// A loop that ended by itself (the server closed the connection) still has to be joined.
		if (read_thread.joinable())
			read_thread.join();
		running = true;
		read_thread = std::thread(&RPCNAuthAgent::read_loop, this);
	}

	void RPCNAuthAgent::stop_read_thread() {
		running = false;
		// Reply callbacks run on the read thread and may disconnect. It can't join itself: the
		// loop sees `running` and ends, and the next start or stop from outside joins it.
		if (read_thread.joinable() && read_thread.get_id() != std::this_thread::get_id()) {
			read_thread.join();
		}
	}

	void RPCNAuthAgent::read_loop() {
		while (running && !cancelled) {
			Packet packet;
			int ret = Recv(&packet, &cancelled); // Uses NPAuthAgent::Recv
			if (cancelled)
				return;
			if (ret <= 0) {
				// Also how the server ends things after creating an account.
				NOTICE_LOG(Log::sceNet, "RPCN auth connection lost");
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

			SceNpMatching2ContextId ctxId = static_cast<u32>(header.uid >> 32);
			SceNpMatching2RequestId reqId = header.uid & 0xFFFFFFFF;
			u64 retval = 0;

			std::unique_lock<std::mutex> lock(buffer_mutex);
			if (attached_) {
				// Notifications, and replies to requests that are not ours, are the matching agent's.
				const PacketType type = (PacketType)header.request;
				const bool ours = pending.find(header.uid) != pending.end() || pendingTickets.find(header.uid) != pendingTickets.end();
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
				if (version != RPCN_PROTOCOL_VERSION) {
					// Command ids shifted in v28: on a newer server our SendToken is its Delete.
					ERROR_LOG(Log::sceNet, "RPCN server speaks protocol %u, this build speaks %u. Disconnecting.", version, RPCN_PROTOCOL_VERSION);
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

	// RPCN is one server and one login: the matching agent shares this connection.
	std::unique_ptr<NPAgent> RPCNAuthAgent::CreateAgent() {
		auto agent = std::make_unique<RPCNAgent>(this->host_, this->port_, this);
		Attach(agent.get());
		return agent;
	}
	
	bool RPCNAuthAgent::Connect(int maxTries, double timeout, bool* cancelConnect) {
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
			WARN_LOG(Log::sceNet, "UNTESTED RPCNAuthAgent::Connect(%i, %f, %s)", maxTries, timeout, (*cancelConnect? "true":"false"));
		else
			WARN_LOG(Log::sceNet, "UNTESTED RPCNAuthAgent::Connect(%i, %f, %s)", maxTries, timeout, "NULL");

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
				if ((ret = mbedtls_net_connect(&tls.netCtx, ip_address, portStr, MBEDTLS_NET_PROTO_TCP)) != 0) {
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

	bool RPCNAuthAgent::Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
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
	bool RPCNAuthAgent::Login_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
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

	bool RPCNAuthAgent::CreateAccount(const char* npid, const char* password, const char* online_name, const char* avatar_url, const char* email, std::optional<NpCallback> cb) {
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
	bool RPCNAuthAgent::CreateAccount_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		resp.stream = new vec_stream(resp.data, 1);
		return true;
	}

	bool RPCNAuthAgent::ResendToken(const char* npid, const char* password, std::optional<NpCallback> cb) {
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
	bool RPCNAuthAgent::ResendToken_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		//resp.stream = new vec_stream(resp.data, 1);
		DEBUG_LOG(Log::sceNet, "Token has successfully been resent!");
		return true;
	}

	bool RPCNAuthAgent::SendResetToken(const char* npid, const char* email, std::optional<NpCallback> cb) {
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
	bool RPCNAuthAgent::SendResetToken_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		// resp.stream = new vec_stream(resp.data, 1);

		DEBUG_LOG(Log::sceNet, "Password reset token has successfully been sent!");
		return true;
	}

	bool RPCNAuthAgent::ResetPassword(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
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
	bool RPCNAuthAgent::ResetPassword_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return false;
		//resp.stream = new vec_stream(resp.data, 1);
		DEBUG_LOG(Log::sceNet, "Password has successfully been reset!");
		return true;
	}

	// RPCN RequestTicket: service id (NUL-terminated), then the cookie as a u32 LE length + bytes.
	// The reply is the error byte followed by the ticket as a u32 LE length + bytes.
	bool RPCNAuthAgent::RequestTicket(const NpTicketRequest& request, NpTicketCallback cb) {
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
	bool RPCNAuthAgent::RequestTicket_Reply(u64 uid, RPCNResponse resp) {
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

	u64 RPCNAuthAgent::GetNetworkTime(std::optional<NpCallback> cb) {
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
	u64 RPCNAuthAgent::GetNetworkTime_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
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

	int RPCNAuthAgent::GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb) {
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
	int RPCNAuthAgent::GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) {
		memcpy(&this->commId, &npTitleId, sizeof(SceNpCommunicationId));

		Packet packet = Packet();
		packet.Write(this->GetCommHeader());
		packet.Write((u16)this->selected->id);

		packet.Pack(CommandType::GetWorldList, generate_uid(ctxId, reqId));

		INFO_LOG(Log::sceNet, "Requesting World Info");

		bool flushed = Send(&packet, 5.0, &cancelled);
		if (!flushed) {
			ERROR_LOG(Log::sceNet, "Unable to Send");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, hleLogError(Log::sceNet, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE), 0);
		}
		//worldInfoOut->emplace(worldInfo.worldId, worldInfo);
		return SCE_NP_MATCHING2_OKAY;
	}

	int RPCNAuthAgent::GetWorldInfo_Reply(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, RPCNResponse resp) {
		if (resp.error != (u8)ErrorType::NoError)
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, hleLogError(Log::Matching, SCE_NP_MATCHING2_SERVER_ERROR_BAD_REQUEST), 0);
		resp.stream = new vec_stream(resp.data, 1);

		// Currently under the assumption that the first byte is some error code
		size_t offset = 1;
		u32 num_worlds = resp.stream->get<u32>();
		//num_worlds = 8;

		// First attempts for new games won't contain a world.
		if (num_worlds == 0) {
			ERROR_LOG(Log::Matching, "No Worlds Returned");
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, hleLogError(Log::Matching, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_WORLD), 0);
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
