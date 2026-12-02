#include "Core/Net/NPAgent.h"
#include <Core/HLE/HLE.h>
#include <Common/Net/URL.h>
#include "Common/Net/HTTPClient.h"
#include <Common/File/FileDescriptor.h>
#include <TimeUtil.h>
#include <Core/Net/Buffer.h>
#include <Core/HLE/sceNet.h>
#include <Core/HLE/sceRtc.h>
namespace net {
	// FIXME: Populate with actual connection credentials for PSN
	PSNAuthAgent::PSNAuthAgent(std::string host, int port) {
		this->host_ = host;
		this->port_ = port;

		//std::string certificate = "";
		//InitializeSSL(certificate);
	}
	PSNAuthAgent::~PSNAuthAgent() {
		Disconnect();
	}

	bool PSNAuthAgent::Login(const char* titleId, const char* token, const char* password, std::optional<NpCallback> cb) {
		return false;
	}

	// Tickets data are in big-endian based on captured packets
	static int writeTicketParam(u8* buffer, const u16_be type, const char* data = nullptr, const u16_be size = 0) {
		if (buffer == nullptr) return 0;

		u16_be sz = (data == nullptr)? static_cast<u16_be>(0): size;
		memcpy(buffer, &type, 2);
		memcpy(buffer + 2, &sz, 2);
		if (sz > 0 && data != nullptr) 
			memcpy(buffer + 4, data, sz);

		return sz + 4;
	}

	static int writeTicketStringParam(u8* buffer, const u16_be type, const char* data = nullptr, const u16_be size = 0) {
		if (buffer == nullptr) return 0;

		u16_be sz = (data == nullptr) ? static_cast<u16_be>(0) : size;
		memcpy(buffer, &type, 2);
		memcpy(buffer + 2, &sz, 2);
		if (sz > 0) {
			// Yes, we want to use strncpy. Do not change to truncate_cpy.
			if (data)
				strncpy((char *)buffer + 4, data, sz);
			else
				memset(buffer + 4, 0, sz);
		}
		return sz + 4;
	}

	static int writeTicketU32Param(u8* buffer, const u16_be type, const u32_be data) {
		if (buffer == nullptr) return 0;
	
		u16_be sz = 4;
		memcpy(buffer, &type, 2);
		memcpy(buffer + 2, &sz, 2);
		memcpy(buffer + 4, &data, 4);

		return sz + 4;
	}

	static int writeTicketU64Param(u8* buffer, const u16_be type, const u64_be data) {
		if (buffer == nullptr) return 0;

		u16_be sz = 8;
		memcpy(buffer, &type, 2);
		memcpy(buffer + 2, &sz, 2);
		memcpy(buffer + 4, &data, sz);

		return sz + 4;
	}

	// Dummy contents were taken from https://www.psdevwiki.com/ps3/X-I-5-Ticket
	std::vector<u8> PSNAuthAgent::BuildTicket(const NpTicketRequest& request) {
		std::vector<u8> out(512, 0);
		SceNpTicket ticket = {};
		ticket.header.version = TICKET_VER_2_1;
		ticket.header.size = 0xF0; // size excluding the header
		u8* buf = out.data() + sizeof(ticket);
		int ofs = 0;
		ofs += writeTicketParam(buf, PARAM_TYPE_STRING_ASCII, "\x4c\x47\x56\x3b\x81\x39\x4a\x22\xd8\x6b\xc1\x57\x71\x6e\xfd\xb8\xab\x63\xcc\x51", 20); // 20 random letters, token key or SceNpSignature?
		ofs += writeTicketU32Param(buf + ofs, PARAM_TYPE_INT, 0x0100); // a flags?
		const u64 now = request.issuedMs;
		ofs += writeTicketU64Param(buf + ofs, PARAM_TYPE_DATE, now);
		ofs += writeTicketU64Param(buf + ofs, PARAM_TYPE_DATE, now + 10 * 60 * 1000); // now + 10 minutes, expired time?
		ofs += writeTicketU64Param(buf + ofs, PARAM_TYPE_LONG, 0x592e71c546e86859); // seems to be consistent, 8-bytes password hash may be? or related to entitlement? or console id?
		ofs += writeTicketStringParam(buf + ofs, PARAM_TYPE_STRING, request.onlineId.c_str(), 32); // username (pre-cut to 16 chars)
		ofs += writeTicketParam(buf + ofs, PARAM_TYPE_STRING_ASCII, request.countryCode, 4); // SceNpCountryCode ? ie. "fr" + 00 02
		ofs += writeTicketStringParam(buf + ofs, PARAM_TYPE_STRING, request.regionCode, 4); // 2-char code? related to country/lang code? ie. "c9" + 00 00
		ofs += writeTicketParam(buf + ofs, PARAM_TYPE_STRING_ASCII, request.serviceId.c_str(), 24);
		ofs += writeTicketU32Param(buf + ofs, PARAM_TYPE_INT, request.status);
		ofs += writeTicketParam(buf + ofs, PARAM_TYPE_NULL);
		ofs += writeTicketParam(buf + ofs, PARAM_TYPE_NULL);
		ticket.section.type = SECTION_TYPE_BODY;
		ticket.section.size = ofs;
		memcpy(out.data(), &ticket, sizeof(SceNpTicket));
		SceNpTicketSection footer = { SECTION_TYPE_FOOTER, 32 }; // footer section? ie. 32-bytes on version 2.1 containing 4-chars ASCII + 20-chars ASCII
		memcpy(buf + ofs, &footer, sizeof(SceNpTicketSection));
		ofs += sizeof(footer);
		ofs += writeTicketParam(buf + ofs, PARAM_TYPE_STRING_ASCII, "\x34\xcd\x3c\xa9", 4);
		ofs += writeTicketParam(buf + ofs, PARAM_TYPE_STRING_ASCII, "\x3a\x4b\x42\x66\x92\xda\x6b\x7c\xb7\x4c\xe8\xd9\x4f\x2b\x77\x15\x91\xb8\xa4\xa9", 20); // 20 random letters, token key or SceNpSignature?

		out.resize(ticket.header.size + sizeof(ticket.header)); // 248 bytes
		return out;
	}

	bool PSNAuthAgent::RequestTicket(const NpTicketRequest& request, NpTicketCallback cb) {
		if (!cb)
			return false;
		cb(0, BuildTicket(request));
		return true;
	}

	void PSNAuthAgent::Disconnect() {
		NOTICE_LOG(Log::sceNet, "NPAuthAgent::Disconnect()");
		cancelled = true;
		if (connected) {
			if (tls.enabled) {
				// First shut down network I/O so ssl_read unblocks
				ResetSSL();
			}
			else {
				if ((intptr_t)sock_ != -1) {
					closesocket(sock_);
					sock_ = -1;
				}
			}
		}
		connected = false;
	}

	std::unique_ptr<NPAgent> PSNAuthAgent::CreateAgent() {
		return net::CreateNPAgent(NPAgentType::PSN, this->host_, this->port_);
	}

	bool PSNAuthAgent::Connect(int maxTries, double timeout, bool* cancelConnect) {
		WARN_LOG(Log::sceNet, "UNTESTED RPCNAuthAgent::Connect(%i, %d, 0x%08x)", maxTries, timeout, cancelConnect);
		std::string certPem = "-----BEGIN CERTIFICATE-----\n"
			"\n"
			"-----END CERTIFICATE-----\n";
		InitializeSSL(certPem);

		if (port_ <= 0) {
			ERROR_LOG(Log::IO, "Connect - Bad port");
			return false;
		}
		if (connected) {
			return true;
			/*mbedtls_ssl_session_reset(&tls.sslCtx);
			mbedtls_ssl_config_free(&tls.sslConfig);

			mbedtls_ssl_free(&tls.sslCtx);
			mbedtls_net_free(&tls.netCtx);
			tls.connected = false;*/
		}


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

				while ((ret = mbedtls_ssl_handshake(&tls.sslCtx)) != 0) {
					if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
						char errbuf[128];
						mbedtls_strerror(ret, errbuf, sizeof(errbuf));
						ERROR_LOG(Log::sceNet, "SSLConnect - mbedtls_ssl_handshake ERROR -0x%x: %s", (unsigned int)-ret, errbuf);
						goto sslretry;
					}
				}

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

				INFO_LOG(Log::sceNet, "Connect - Connection Successful");
				connected = true;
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

	int PSNAuthAgent::GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb) {
		Url url("http://static-resource.np.community.playstation.net/np/resource/psp-title/" + std::string(npTitleId.data) + "_00/matching/" + std::string(npTitleId.data) + "_00-matching.xml");
		http::Client client(&ProcessHostnameWithInfraDNS);
		bool cancelled = false;
		net::RequestProgress progress(&cancelled);
		if (!client.Resolve(url.Host().c_str(), url.Port())) {
			return hleLogError(Log::sceNet, SCE_NP_COMMUNITY_SERVER_ERROR_NO_SUCH_TITLE, "HTTP failed to resolve %s", url.Resource().c_str());
		}

		client.SetDataTimeout(20.0);
		if (client.Connect()) {
			char requestHeaders[4096];
			snprintf(requestHeaders, sizeof(requestHeaders),
				"User-Agent: PS3Community-agent/1.0.0 libhttp/1.0.0\r\n");

			DEBUG_LOG(Log::sceNet, "GET URI: %s", url.ToString().c_str());
			http::RequestParams req(url.Resource(), "*/*");
			int err = client.SendRequest("GET", req, requestHeaders, &progress);
			if (err < 0) {
				client.Disconnect();
				return hleLogError(Log::sceNet, SCE_NP_COMMUNITY_SERVER_ERROR_FORBIDDEN, "HTTP GET Error = %d", err);
			}

			core::Buffer readbuf;
			std::vector<std::string> responseHeaders;
			int code = readbuf.ReadHTML(client.sock(), nullptr);
			//int code = client.ReadResponse(&readbuf, &progress);
			if (code != 200) {
				client.Disconnect();
				return hleLogError(Log::sceNet, SCE_NP_COMMUNITY_SERVER_ERROR_INTERNAL_SERVER_ERROR, "HTTP Error Code = %d", code);
			}
			client.Disconnect();

			std::string entity;
			size_t readBytes = readbuf.size();
			readbuf.Take(readBytes, &entity);

			INFO_LOG(Log::sceNet, "Entity Data: %s", entity.c_str());

			// TODO: Use XML Parser to get the Tag and it's attributes instead of searching for keywords on the string
			std::string text;
			size_t ofs = entity.find("titleid=");
			if (ofs == std::string::npos)
				return hleLogError(Log::sceNet, SCE_NP_COMMUNITY_SERVER_ERROR_NO_SUCH_TITLE, "titleid not found");

			ofs += 9;
			size_t ofs2 = entity.find('"', ofs);
			text = entity.substr(ofs, ofs2 - ofs);
			INFO_LOG(Log::sceNet, "%s - Title ID: %s", __FUNCTION__, text.c_str());

			int i = 1;
			while (true) {
				NPServerInfo server{};
				server.nptype = NPAgentType::PSN;

				ofs = entity.find("<agent-fqdn", ++ofs2);
				if (ofs == std::string::npos) {
					if (i == 1)
						return hleLogError(Log::sceNet, SCE_NP_COMMUNITY_SERVER_ERROR_NO_SUCH_TITLE, "agent-fqdn not found");
					else
						break;
				}

				size_t frontPos = ++ofs;
				ofs = entity.find("id=", frontPos);
				if (ofs == std::string::npos)
					return hleLogError(Log::sceNet, SCE_NP_COMMUNITY_SERVER_ERROR_NO_SUCH_TITLE, "agent id not found");

				ofs += 4;
				ofs2 = entity.find('"', ofs);
				text = entity.substr(ofs, ofs2 - ofs);
				server.id = std::stoi(text.c_str());
				INFO_LOG(Log::sceNet, "%s - Agent-FQDN#%d ID: %s", __FUNCTION__, i, text.c_str());

				ofs = entity.find("port=", frontPos);
				if (ofs == std::string::npos)
					return hleLogError(Log::sceNet, SCE_NP_COMMUNITY_SERVER_ERROR_NO_SUCH_TITLE, "agent port not found");

				ofs += 6;
				ofs2 = entity.find('"', ofs);
				text = entity.substr(ofs, ofs2 - ofs);
				server.port = std::stoi(text.c_str());
				INFO_LOG(Log::sceNet, "%s - Agent-FQDN#%d Port: %s", __FUNCTION__, i, text.c_str());

				ofs = entity.find("status=", frontPos);
				if (ofs == std::string::npos)
					return hleLogError(Log::sceNet, SCE_NP_COMMUNITY_SERVER_ERROR_NO_SUCH_TITLE, "agent status not found");

				ofs += 8;
				ofs2 = entity.find('"', ofs);
				text = entity.substr(ofs, ofs2 - ofs);
				std::string alive = { 'a','l','i','v','e' };
				server.status = SCE_NP_MATCHING2_SERVER_STATUS_UNAVAILABLE;
				if (text == alive)
					server.status = SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE;
				INFO_LOG(Log::sceNet, "%s - Agent-FQDN#%d Status: %s", __FUNCTION__, i, text.c_str());

				ofs = entity.find('>', ++ofs2);
				if (ofs == std::string::npos)
					return hleLogError(Log::sceNet, SCE_NP_COMMUNITY_SERVER_ERROR_NO_SUCH_TITLE, "agent host not found");

				ofs2 = entity.find("</agent-fqdn", ++ofs);
				text = entity.substr(ofs, ofs2 - ofs);
				server.host = text;
				INFO_LOG(Log::sceNet, "%s - Agent-FQDN#%d Host: %s", __FUNCTION__, i, text.c_str());

				if (!npServer)
					npServer = net::CreateNPAgent(NPAgentType::PSN, server.host, server.port);
				npServer->servers.push_back(server);
				//serversPtr->emplace(server_id, net::CreateNPAgent(net::NPAgentType::PSN, server_id, server_host, server_port, server_status));
				i++;
			}
		}
		return 0;
	}
}
