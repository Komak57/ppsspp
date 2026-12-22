#include "Core/Net/NPAgent.h"
#include "Core/Net/NPAgents/RPCN.h"
#include "Core/Net/NPAgents/PSN.h"
#include "Core/Net/NPAgents/FakePSN.h"
#include "Common/Net/SocketCompat.h"
#include "Common/Net/URL.h"

#include <Core/HLE/HLE.h>

#include "Common/TimeUtil.h"
#include "Common/File/FileDescriptor.h"
#include "Common/SysError.h"
#include <Core/HLE/sceRtc.h>
#include "Core/HLE/sceNp2.h"

bool IsBigEndian() {
	uint16_t number = 0x1;
	uint8_t* bytePtr = reinterpret_cast<uint8_t*>(&number);
	return bytePtr[0] == 0 ? true : false;
}

uint16_t Swap16(uint16_t val) {
	return (val >> 8) | (val << 8);
}

uint32_t Swap32(uint32_t val) {
	return (val >> 24) |
		((val & 0x00FF0000) >> 8) |
		((val & 0x0000FF00) << 8) |
		(val << 24);
}

uint32_t Swap64(uint64_t val) {
	return ((val & 0x00000000000000FFULL) << 56) |
		((val & 0x000000000000FF00ULL) << 40) |
		((val & 0x0000000000FF0000ULL) << 24) |
		((val & 0x00000000FF000000ULL) << 8) |
		((val & 0x000000FF00000000ULL) >> 8) |
		((val & 0x0000FF0000000000ULL) >> 24) |
		((val & 0x00FF000000000000ULL) >> 40) |
		((val & 0xFF00000000000000ULL) >> 56);
}

Packet::Packet() {
	memset(data_bytes, 0, sizeof(data_bytes));
	this->dataPtr = data_bytes;
	this->data_length = 0;
}
Packet::~Packet() {

}
Packet::Packet(const Packet& other) {
	*this = other;
}
Packet& Packet::operator=(const Packet& other) {
	if (this != &other) {
		memcpy(data_bytes, other.data_bytes, sizeof(data_bytes));
		heap_ = other.heap_;
		data_length = other.data_length;
		dataPtr = heap_.empty() ? data_bytes : heap_.data();
	}
	return *this;
}
void Packet::Append(const char* data, int len) {
	if (len <= 0) {
		return;
	}
	const size_t capacity = heap_.empty() ? sizeof(data_bytes) : heap_.size();
	const size_t needed = (size_t)data_length + (size_t)len;
	if (needed > capacity) {
		std::vector<u8> grown(std::max(needed, capacity * 2));
		memcpy(grown.data(), dataPtr, data_length);
		heap_ = std::move(grown);
		dataPtr = heap_.data();
	}
	memcpy(dataPtr + data_length, data, len);
	data_length += len;
}
// NOTE: no local htonll here - it's a macro on macOS (__DARWIN_OSSwapInt64) and
// an inline function in winsock2.h on Windows; defining our own breaks both.
bool Packet::Pack(u16 command, u64 packet_id) {
	const int packet_size = this->data_length + RPCN_HEADER_SIZE;

	// Transfer data from dataPtr to allocate space for HEADER
	// Can also allocate the space in the first Write() function
	u8 packet[MAX_PACKET_SIZE];// = new u8[packet_size];
	memcpy(packet + RPCN_HEADER_SIZE, this->dataPtr, this->data_length);
	memset(this->dataPtr, 0, packet_size);
	memcpy(this->dataPtr, packet, packet_size);
	this->data_length = packet_size;

	// Write HEADER
	dataPtr[0] = static_cast<u8>(PacketType::Request);

	*reinterpret_cast<u16*>(&dataPtr[1]) = static_cast<u16>(command);
	*reinterpret_cast<u32*>(&dataPtr[3]) = static_cast<u32>(packet_size);
	*reinterpret_cast<u64*>(&dataPtr[7]) = packet_id;

	return true;
}

void Packet::Write(u8 data) {
	if (data_length + 1 > MAX_PACKET_SIZE) {
		ERROR_LOG(Log::IO, "Packet::Write - insufficient buffer size");
		return;
	}
	memcpy(dataPtr + data_length, &data, 1);
	data_length += 1;
}
void Packet::Write(u16 data) {
	if (data_length + 2 > MAX_PACKET_SIZE) {
		ERROR_LOG(Log::IO, "Packet::Write - insufficient buffer size");
		return;
	}
	if (!IsBigEndian()) data = Swap16(data);
	memcpy(dataPtr + data_length, &data, 2);
	data_length += 2;
}
void Packet::Write(u32 data) {
	if (data_length + 4 > MAX_PACKET_SIZE) {
		ERROR_LOG(Log::IO, "Packet::Write - insufficient buffer size");
		return;
	}
	if (!IsBigEndian()) data = Swap32(data);
	memcpy(dataPtr + data_length, &data, 4);
	data_length += 4;
}
void Packet::Write(u64 data) {
	if (data_length + 8 > MAX_PACKET_SIZE) {
		ERROR_LOG(Log::IO, "Packet::Write - insufficient buffer size");
		return;
	}
	if (!IsBigEndian()) data = Swap64(data);
	memcpy(dataPtr + data_length, &data, 8);
	data_length += 8;
}
void Packet::Write(std::string data) {
	if (data_length + data.length() > MAX_PACKET_SIZE) {
		ERROR_LOG(Log::IO, "Packet::Write - insufficient buffer size");
		return;
	}
	int i = 0;
	memcpy(dataPtr + data_length, data.c_str(), data.length());
	data_length += data.length();
}
void Packet::Write(const std::vector<u8>& data) {
	if (data_length + data.size() > MAX_PACKET_SIZE) {
		ERROR_LOG(Log::IO, "Packet::Write - insufficient buffer size");
		return;
	}
	memcpy(dataPtr + data_length, data.data(), data.size());
	data_length += data.size();
}
void Packet::AddCommId(const std::vector<u8>& payload, uint8_t* commId) {
	std::vector<u8> data(COMMUNICATION_ID_SIZE + sizeof(u32) + payload.size());
	memcpy(data.data(), commId, COMMUNICATION_ID_SIZE);
	*reinterpret_cast<u32*>(data.data() + COMMUNICATION_ID_SIZE) = static_cast<u32>(payload.size());
	if (!payload.empty()) {
		memcpy(data.data() + COMMUNICATION_ID_SIZE + sizeof(u32), payload.data(), payload.size());
	}
	this->Write(data);
}

namespace net {
	// Why a server connection's read ended: who closed it, how, and how long the line had been
	// quiet. A reset with a long quiet spell points at something on the path timing the flow out.
	static void LogReadEnd(int retval, int osError, double lastSend, double lastRecv) {
		const double now = time_now_d();
		const char *how;
		switch (retval) {
		case MBEDTLS_ERR_NET_CONN_RESET: how = "TCP connection reset (not a clean close by the server)"; break;
		case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY: how = "the server closed the TLS session (close_notify)"; break;
		default: how = "the TCP connection ended without a TLS close (EOF)"; break;
		}
		ERROR_LOG(Log::sceNet, "Server connection ended: %s. mbedtls -0x%04x, OS error %d (%s). Last sent %.1f s ago, last received %.1f s ago.",
			how, (unsigned int)-retval, osError, GetStringErrorMsg(osError).c_str(),
			lastSend > 0.0 ? now - lastSend : -1.0, lastRecv > 0.0 ? now - lastRecv : -1.0);
	}

	// Helper Functions
	bool NPAuthAgent::Resolve(DNSType type) {
		if (host_.empty() || port_ < 1 || port_ > 65535) {
			ERROR_LOG(Log::IO, "Resolve: Unable to resolve '%s':%d", host_.c_str(), port_);
			return false;
		}

		char port_str[16];
		snprintf(port_str, sizeof(port_str), "%d", port_);
		std::string err;
		if (!net::DNSResolve(host_.c_str(), port_str, &resolved_, err, type)) {
			switch (type) {
			case DNSType::IPV4:
				WARN_LOG(Log::IO, "Failed to resolve host '%s': '%s' (IPV4)", host_.c_str(), err.c_str());
				break;
			case DNSType::IPV6:
				WARN_LOG(Log::IO, "Failed to resolve host '%s': '%s' (IPV6)", host_.c_str(), err.c_str());
				break;
			case DNSType::ANY:
				WARN_LOG(Log::IO, "Failed to resolve host '%s': '%s' (ANY)", host_.c_str(), err.c_str());
				break;
			default:
				WARN_LOG(Log::IO, "Failed to resolve host '%s': '%s' (N/A)", host_.c_str(), err.c_str());
				break;
			}
			return false;
		}
		return true;
	}

	bool NPAgent::Resolve(DNSType type) {
		if (host_.empty() || port_ < 1 || port_ > 65535) {
			ERROR_LOG(Log::IO, "Resolve: Unable to resolve '%s':%d", host_.c_str(), port_);
			return false;
		}

		char port_str[16];
		snprintf(port_str, sizeof(port_str), "%d", port_);
		std::string err;
		if (!net::DNSResolve(host_.c_str(), port_str, &resolved_, err, type)) {
			switch (type) {
			case DNSType::IPV4:
				WARN_LOG(Log::IO, "Failed to resolve host '%s': '%s' (IPV4)", host_.c_str(), err.c_str());
				break;
			case DNSType::IPV6:
				WARN_LOG(Log::IO, "Failed to resolve host '%s': '%s' (IPV6)", host_.c_str(), err.c_str());
				break;
			case DNSType::ANY:
				WARN_LOG(Log::IO, "Failed to resolve host '%s': '%s' (ANY)", host_.c_str(), err.c_str());
				break;
			default:
				WARN_LOG(Log::IO, "Failed to resolve host '%s': '%s' (N/A)", host_.c_str(), err.c_str());
				break;
			}
			return false;
		}
		return true;
	}

	enum ReadState {
		Headers,
		Body,
		Complete
	};


#pragma region NPAgent_Defaults
	// NPAgent Defaults
	bool NPAgent::Connect(int maxTries, double timeout, bool* cancelConnect) {
		WARN_LOG(Log::sceNet, "UNIMPLEMENTED");
		connected = true;
		return true;
	}

	void NPAgent::Disconnect() {
		WARN_LOG(Log::sceNet, "UNIMPLEMENTED");
		connected = false;
	}

	int NPAgent::Select(fd_set* readfds, fd_set* writefds, fd_set* exceptfds, timeval* timeout) {
		if (!connected)
			return 0;
			
		if (readfds) {
			FD_ZERO(readfds);
			FD_SET(sock(), readfds);
		}
		if (writefds) {
			FD_ZERO(writefds);
			FD_SET(sock(), writefds);
		}
		if (exceptfds) {
			FD_ZERO(exceptfds);
			FD_SET(sock(), exceptfds);
		}
		int retval = 0;
		if (tls.enabled) {
			retval = select(tls.netCtx.fd + 1, readfds, writefds, exceptfds, timeout);
		} else {
			retval = select(sock() + 1, readfds, writefds, exceptfds, timeout);
		}
		return retval;
	}

	bool NPAgent::Send(Packet* packet, double timeout, bool* cancelled) {
		if (!connected) {
			ERROR_LOG(Log::IO, "Send Failed - Not connected");
			return false;
		}
		if (!SendRaw(packet, timeout, cancelled)) {
			ERROR_LOG(Log::IO, "Send Failed - Disconnecting");
			Disconnect();
			__NpMatching2ServerLost(NP_SERVER_LOST_RESET);
			return false;
		}
		return true;
	}

	bool NPAgent::SendRaw(Packet* packet, double timeout, bool* cancelled) {
		if (sock() <= 0) {
			ERROR_LOG(Log::IO, "Send Failed - Invalid Socket");
			return false;
		}

		int i;
		std::string hexdata = "";
		for (i = 0; i < packet->Length(); i++) {
			char const c = packet->Data()[i];
			hexdata += hex_chars[(c & 0xF0) >> 4];
			hexdata += hex_chars[(c & 0x0F) >> 0];
		}
		DEBUG_LOG(Log::sceNet, "NPAgent::Send('%s')", hexdata.c_str());
		static constexpr float CANCEL_INTERVAL = 0.25f;

		bool ready = false;
		double endTimeout = time_now_d() + timeout;
		//const char* data = reinterpret_cast<const char*>(packet->Data());
		for (size_t pos = 0, end = packet->Length(); pos < end; ) {
			if (time_now_d() > endTimeout) {
				ERROR_LOG(Log::IO, "Send timed out");
				return false;
			}
			int sent;
			if (tls.enabled) {
				sent = mbedtls_ssl_write(&tls.sslCtx, packet->Data() + pos, end - pos);
				// TODO: Do we need some retry logic here, instead of just giving up?
				if (sent <= 0) {
					switch (sent) {
					case MBEDTLS_ERR_NET_CONN_RESET:
					case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
						// Nothing was sent. Reported as sent, the request waited out its whole
						// timeout for an answer that could not come.
						ERROR_LOG(Log::sceNet, "SSL write failed: the server has closed the connection");
						return false;
					default:
						ERROR_LOG(Log::sceNet, "SSL write failed: -0x%04x", -sent);
						return false;
					}
				}
			}
			else {
				sent = send(sock(), (const char*)packet->Data() + pos, end - pos, 0);
				// Only await when we failed to receive data we're expecting
				if (sent < 0) {
#if !PPSSPP_PLATFORM(WINDOWS)
					int err = errno;
					if (err > 0 && err != EAGAIN && err != EWOULDBLOCK) {
						ERROR_LOG(Log::IO, "Send Failed - %d", err);
						return false;
					}
#else
					int err = WSAGetLastError();
					if (err > 0 && err != EAGAIN && err != EWOULDBLOCK) {
						ERROR_LOG(Log::IO, "Send Failed - %d", err);
						return false;
					}
#endif
					ready = false;
					while (!ready) {
						if (cancelled && *cancelled)
							return false;
						if (sock() <= 0) {
							ERROR_LOG(Log::IO, "Socket Failed - Socket lost");
							return false;
						}
						ready = fd_util::WaitUntilReady(sock_, CANCEL_INTERVAL, true);
						if (!ready && time_now_d() > endTimeout) {
							ERROR_LOG(Log::IO, "Send timed out");
							return false;
						}
					}
					continue;
				}
			}
			pos += sent;
		}
		packet->Clear();
		lastSendTime_ = time_now_d();
		return true;
	}

	int NPAgent::Recv(Packet* packet, bool* cancelled) {
		static constexpr float CANCEL_INTERVAL = 0.25f;
		char buf[4096];
		// Adjustable read size
		PacketHeader header;
		size_t toRead = sizeof(PacketHeader);
		int retval = 0;
		size_t received = 0;
		ReadState state = ReadState::Headers;
		int content_length = 0;
		int ready = 0;

		while (state != ReadState::Complete) {
			if (cancelled && *cancelled) {
				WARN_LOG(Log::sceNet, "NPAgent::Recv() Cancelled");
				return 0;
			}
			if (tls.enabled) {
				VERBOSE_LOG(Log::sceNet, "mbedtls_ssl_read reading %i bytes", toRead);
				retval = mbedtls_ssl_read(&tls.sslCtx, (unsigned char*)buf, std::min(toRead, sizeof(buf)));

				if (*cancelled) {
					WARN_LOG(Log::sceNet, "NPAgent::Recv() Cancelled");
					return 0;
				}
				//int ready = 0;
				if (retval < 0) {
					switch (retval) {
					case MBEDTLS_ERR_NET_CONN_RESET:
					case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
					case MBEDTLS_ERR_SSL_CONN_EOF:
						LogReadEnd(retval, socket_errno, lastSendTime_, lastRecvTime_);
						return (int)received > 0 ? (int)received : retval;
					case MBEDTLS_ERR_SSL_TIMEOUT:
						ERROR_LOG(Log::sceNet, "mbedtls_ssl_read returned TIMOUT");
						return retval;
					case MBEDTLS_ERR_SSL_WANT_WRITE:
						ERROR_LOG(Log::sceNet, "mbedtls_ssl_read returned WANT_WRITE");
						return retval;
					case MBEDTLS_ERR_SSL_WANT_READ:
						VERBOSE_LOG(Log::sceNet, "mbedtls_ssl_read returned WANT_READ");
						while (!ready && (cancelled && !*cancelled))
							ready = fd_util::WaitUntilReady(tls.netCtx.fd, CANCEL_INTERVAL, false);
						if (cancelled && *cancelled)
							return SCE_NP_MANAGER_ERROR_ABORTED;
						// Read some more!
						continue;
					default:
						char errbuf[128];
						mbedtls_strerror(retval, errbuf, sizeof(errbuf));
						ERROR_LOG(Log::HTTP, "Read Failed: -0x%04x -> %s", -retval, errbuf);
						return retval;
					}
				}

			}
			else {
				DEBUG_LOG(Log::sceNet, "socket reading %i bytes", toRead);
				retval = recv(sock(), buf, (int)std::min(toRead, sizeof(buf)), MSG_NOSIGNAL);

				if (retval < 0)
					break;
			}
			packet->Append(buf, retval);
			received += retval;
			lastRecvTime_ = time_now_d();

			if (state == ReadState::Headers) {
				// More data to read?
				if (received < sizeof(PacketHeader))
					continue;
				// Pull Header
				memcpy(&header, packet->Data(), sizeof(PacketHeader));

				if (header.size < sizeof(PacketHeader) || header.size > RPCN_MAX_PACKET_SIZE) {
					ERROR_LOG(Log::sceNet, "Server packet with an impossible size (%u)", (u32)header.size);
					return -1;
				}
				content_length = header.size;
				toRead = content_length - received;
				state = ReadState::Body;
			}
			if (state == ReadState::Body) {
				// Should always be true
				if (received == content_length)
					state = ReadState::Complete;
			}
		}
		return received;  // Return HTML Status Code or Error Code
	}


	bool NPAgent::Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}

	u64 NPAgent::GetNetworkTime(std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 1000000ULL * rtcBaseTime.tv_sec + rtcBaseTime.tv_usec + rtcMagicOffset;
	}

	int NPAgent::GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}

	int NPAgent::GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::SearchRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2SearchRoomRequest> req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::CreateJoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2CreateJoinRoomRequest> req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::JoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2JoinRoomRequest> req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::LeaveRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2LeaveRoomRequest> req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::GetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataInternalRequest* req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::SetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataInternalRequest* req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::GetRoomDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataExternalListRequest* req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::SetRoomDataExternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataExternalRequest* req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::SetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomMemberDataInternalRequest* req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::GetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomMemberDataInternalRequest* req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::SendRoomMessage(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpRoomMessageSend& send) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::SetUserInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetUserInfoRequest* req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::GetUserInfoList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpUserInfoListRequest& req) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::GetRoomMemberDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2RoomId roomId) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE;
	}
	int NPAgent::PingRoomOwner(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2RoomId room_id) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
	int NPAgent::RequestSignalingInfo(std::string npid, u32 conn_id, bool isNetInfo) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
#pragma endregion

#pragma region NPAuthAgent_Defaults
	// NPAuthAgent Defaults
	std::unique_ptr<NPAgent> NPAuthAgent::CreateAgent() {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return nullptr;
	}

	bool NPAuthAgent::Connect(int maxTries, double timeout, bool* cancelConnect) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		connected = true;
		return true;
	}

	void NPAuthAgent::Disconnect() {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		connected = false;
	}

	int NPAuthAgent::Select(fd_set* readfds, fd_set* writefds, fd_set* exceptfds, timeval* timeout) {
		if (!connected)
			return 0;

		if (readfds) {
			FD_ZERO(readfds);
			FD_SET(sock(), readfds);
		}
		if (writefds) {
			FD_ZERO(writefds);
			FD_SET(sock(), writefds);
		}
		if (exceptfds) {
			FD_ZERO(exceptfds);
			FD_SET(sock(), exceptfds);
		}
		int retval = 0;
		if (tls.enabled) {
			retval = select(tls.netCtx.fd + 1, readfds, writefds, exceptfds, timeout);
		} else {
			retval = select(sock() + 1, readfds, writefds, exceptfds, timeout);
		}
		return retval;
	}

	bool NPAuthAgent::Send(Packet* packet, double timeout, bool* cancelled) {
		if (!connected) {
			ERROR_LOG(Log::IO, "Send Failed - Not connected");
			return false;
		}
		bool sent;
		{
			// Released before Disconnect(), which waits for the read thread, which may be sending.
			std::lock_guard<std::mutex> guard(sendMtx_);
			sent = connected && SendRaw(packet, timeout, cancelled);
		}
		if (!sent) {
			ERROR_LOG(Log::IO, "Send Failed - Disconnecting");
			Disconnect();
			__NpMatching2ServerLost(NP_SERVER_LOST_RESET);
			return false;
		}
		return true;
	}

	bool NPAuthAgent::SendRaw(Packet* packet, double timeout, bool* cancelled) {
		if (sock() <= 0) {
			ERROR_LOG(Log::IO, "Send Failed - Invalid Socket");
			return false;
		}

		int i;
		std::string hexdata = "";
		for (i = 0; i < packet->Length(); i++) {
			char const c = packet->Data()[i];
			hexdata += hex_chars[(c & 0xF0) >> 4];
			hexdata += hex_chars[(c & 0x0F) >> 0];
		}
		DEBUG_LOG(Log::sceNet, "NPAgent::Send('%s')", hexdata.c_str());
		static constexpr float CANCEL_INTERVAL = 0.25f;

		bool ready = false;
		double endTimeout = time_now_d() + timeout;
		//const char* data = reinterpret_cast<const char*>(packet->Data());
		for (size_t pos = 0, end = packet->Length(); pos < end; ) {
			if (time_now_d() > endTimeout) {
				ERROR_LOG(Log::IO, "Send timed out");
				return false;
			}
			int sent;
			if (tls.enabled) {
				sent = mbedtls_ssl_write(&tls.sslCtx, packet->Data() + pos, end - pos);
				// TODO: Do we need some retry logic here, instead of just giving up?
				if (sent <= 0) {
					switch (sent) {
					case MBEDTLS_ERR_NET_CONN_RESET:
					case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
						// Nothing was sent. Reported as sent, the request waited out its whole
						// timeout for an answer that could not come.
						ERROR_LOG(Log::sceNet, "SSL write failed: the server has closed the connection");
						return false;
					default:
						ERROR_LOG(Log::sceNet, "SSL write failed: -0x%04x", -sent);
						return false;
					}
				}
			}
			else {
				sent = send(sock(), (const char*)packet->Data() + pos, end - pos, 0);
				// Only await when we failed to receive data we're expecting
				if (sent < 0) {
#if !PPSSPP_PLATFORM(WINDOWS)
					int err = errno;
					if (err > 0 && err != EAGAIN && err != EWOULDBLOCK) {
						ERROR_LOG(Log::IO, "Send Failed - %d", err);
						return false;
					}
#else
					int err = WSAGetLastError();
					if (err > 0 && err != EAGAIN && err != EWOULDBLOCK) {
						ERROR_LOG(Log::IO, "Send Failed - %d", err);
						return false;
					}
#endif
					ready = false;
					while (!ready) {
						if (cancelled && *cancelled)
							return false;
						if (sock() <= 0) {
							ERROR_LOG(Log::IO, "Socket Failed - Socket lost");
							return false;
						}
						ready = fd_util::WaitUntilReady(sock_, CANCEL_INTERVAL, true);
						if (!ready && time_now_d() > endTimeout) {
							ERROR_LOG(Log::IO, "Send timed out");
							return false;
						}
					}
					continue;
				}
			}
			pos += sent;
		}
		packet->Clear();
		lastSendTime_ = time_now_d();
		return true;
	}

	int NPAuthAgent::Recv(Packet* packet, bool* cancelled) {
		static constexpr float CANCEL_INTERVAL = 0.25f;
		char buf[4096];
		// Adjustable read size
		PacketHeader header;
		size_t toRead = sizeof(PacketHeader);
		int retval = 0;
		size_t received = 0;
		ReadState state = ReadState::Headers;
		int content_length = 0;
		int ready = 0;

		while (state != ReadState::Complete) {
			if (*cancelled) {
				WARN_LOG(Log::sceNet, "NPAgent::Recv() Cancelled");
				return 0;
			}
			if (tls.enabled) {
				DEBUG_LOG(Log::sceNet, "mbedtls_ssl_read reading %i bytes", toRead);
				retval = mbedtls_ssl_read(&tls.sslCtx, (unsigned char*)buf, std::min(toRead, sizeof(buf)));

				if (*cancelled) {
					WARN_LOG(Log::sceNet, "NPAgent::Recv() Cancelled");
					return 0;
				}
				//int ready = 0;
				if (retval < 0) {
					switch (retval) {
					case MBEDTLS_ERR_NET_CONN_RESET:
					case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
					case MBEDTLS_ERR_SSL_CONN_EOF:
						LogReadEnd(retval, socket_errno, lastSendTime_, lastRecvTime_);
						return (int)received > 0 ? (int)received : retval;
					case MBEDTLS_ERR_SSL_TIMEOUT:
						ERROR_LOG(Log::sceNet, "mbedtls_ssl_read returned TIMOUT");
						return retval;
					case MBEDTLS_ERR_SSL_WANT_WRITE:
						ERROR_LOG(Log::sceNet, "mbedtls_ssl_read returned WANT_WRITE");
						return retval;
					case MBEDTLS_ERR_SSL_WANT_READ:
						DEBUG_LOG(Log::sceNet, "mbedtls_ssl_read returned WANT_READ");
						while (!ready && (cancelled && !*cancelled))
							ready = fd_util::WaitUntilReady(tls.netCtx.fd, CANCEL_INTERVAL, false);
						if (cancelled && *cancelled)
							return SCE_NP_AUTH_ERROR_ABORTED;
						// Read some more!
						continue;
					default:
						char errbuf[128];
						mbedtls_strerror(retval, errbuf, sizeof(errbuf));
						ERROR_LOG(Log::HTTP, "Read Failed: -0x%04x -> %s", -retval, errbuf);
						return retval;
					}
				}

			}
			else {
				DEBUG_LOG(Log::sceNet, "socket reading %i bytes", toRead);
				retval = recv(sock(), buf, (int)std::min(toRead, sizeof(buf)), MSG_NOSIGNAL);

				if (retval < 0)
					break;
			}
			packet->Append(buf, retval);
			received += retval;
			lastRecvTime_ = time_now_d();

			if (state == ReadState::Headers) {
				// More data to read?
				if (received < sizeof(PacketHeader))
					continue;
				// Pull Header
				memcpy(&header, packet->Data(), sizeof(PacketHeader));

				if (header.size < sizeof(PacketHeader) || header.size > RPCN_MAX_PACKET_SIZE) {
					ERROR_LOG(Log::sceNet, "Server packet with an impossible size (%u)", (u32)header.size);
					return -1;
				}
				content_length = header.size;
				toRead = content_length - received;
				state = ReadState::Body;
			}
			if (state == ReadState::Body) {
				// Should always be true
				if (received == content_length)
					state = ReadState::Complete;
			}
		}
		return received;  // Return HTML Status Code or Error Code
	}

	bool NPAuthAgent::Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}

	bool NPAuthAgent::CreateAccount(const char* npid, const char* password, const char* online_name, const char* avatar_url, const char* email, std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}

	bool NPAuthAgent::ResendToken(const char* npid, const char* password, std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}

	bool NPAuthAgent::SendResetToken(const char* npid, const char* email, std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}

	bool NPAuthAgent::ResetPassword(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}

	u64 NPAuthAgent::GetNetworkTime(std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}

	int NPAuthAgent::GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}

	int NPAuthAgent::GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) {
		WARN_LOG(Log::Matching, "UNIMPLEMENTED");
		return 0;
	}
#pragma endregion
}

namespace net {
	std::unique_ptr<NPAuthAgent> CreateNPAuthAgent(NPAgentType type, std::string host, int port) {
		switch (type) {
		case NPAgentType::PSN: return std::make_unique<PSN::Auth>(host, port);
		case NPAgentType::RPCN: return std::make_unique<RPCN::Auth>(host, port);
		case NPAgentType::FAKE_PSN: return std::make_unique<FakePSN::Auth>();
		}
		return nullptr;
	}

	std::unique_ptr<NPAgent> CreateNPAgent(NPAgentType type, std::string host, int port) {
		switch (type) {
		case NPAgentType::PSN: return std::make_unique<PSN::Matching>(host, port);
		case NPAgentType::RPCN: return std::make_unique<RPCN::Matching>(host, port);
		case NPAgentType::FAKE_PSN: return std::make_unique<FakePSN::Matching>();
		}
		return nullptr;
	}
}
