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

#include "Core/Net/NPAgents/FakePSN.h"

#include "Core/Config.h"
#include "Core/MemMapHelpers.h"
#include "Core/HLE/HLE.h"
#include "Core/HLE/sceNet.h"
#include "Core/HLE/sceNp.h"
#include "Core/HLE/sceNp2.h"
#include "Core/HLE/sceRtc.h"

namespace net {
	// Zeroed PSP memory for `count` of T.
	template <typename T>
	static PSPPointer<T> Alloc(u32 count = 1) {
		const u32 bytes = sizeof(T) * count;
		u32 size = bytes;
		const u32 addr = np_memory.Alloc(size);
		if (Memory::IsValidRange(addr, bytes)) {
			Memory::Memset(addr, 0, bytes);
		}
		return PSPPointer<T>::Create(addr);
	}

	static NpBinAttr ReadBinAttr(const SceNpMatching2BinAttr& attr) {
		NpBinAttr h;
		h.id = attr.id;
		if (attr.size != 0 && Memory::IsValidRange(attr.ptr.ptr, attr.size)) {
			const u8* data = Memory::GetPointerUnchecked(attr.ptr.ptr);
			h.data.assign(data, data + attr.size);
		}
		return h;
	}

	// ---- Matching ----

	FakePSN::Matching::Matching() {
		connected = true;
		cache.clear();
	}

	bool FakePSN::Matching::Connect(int maxTries, double timeout, bool* cancelConnect) {
		connected = true;
		return true;
	}

	void FakePSN::Matching::Disconnect() {
		connected = false;
	}

	bool FakePSN::Matching::Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
		return true;
	}

	int FakePSN::Matching::GetServers(SceNpCommunicationId npTitleId, std::optional<NpCallback> cb) {
		selected = nullptr;
		servers.clear();
		for (int i = 1; i <= SERVER_COUNT; i++) {
			NPServerInfo server{};
			server.nptype = NPAgentType::FAKE_PSN;
			server.id = (SceNpMatching2ServerId)i;
			server.port = 0;
			server.status = SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE;
			servers.push_back(server);
		}
		return SCE_NP_MATCHING2_OKAY;
	}

	// World ids are the server id over the world's number, both from 1.
	int FakePSN::Matching::GetWorldInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, int server_id, SceNpCommunicationId npTitleId) {
		auto response = Alloc<SceNpMatching2GetWorldInfoListResponse>();
		response->worldNum = WORLDS_PER_SERVER;
		response->world_list = Alloc<PSPList<SceNpMatching2World>>(WORLDS_PER_SERVER);
		for (u32 i = 0; i < (u32)WORLDS_PER_SERVER; ++i) {
			response->world_list[i].next = 0;
			if (i + 1 < (u32)WORLDS_PER_SERVER) {
				response->world_list[i].next = response->world_list + (i + 1);
			}
			response->world_list[i]->worldId = ((u32)server_id << 16) | (i + 1);
			cache.AddWorld(response->world_list[i].data);
		}
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, SCE_NP_MATCHING2_OKAY, response.ptr);
	}

	// There is never anybody else's room to find.
	int FakePSN::Matching::SearchRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2SearchRoomRequest> req) {
		auto response = Alloc<SceNpMatching2SearchRoomResponse>();
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom, SCE_NP_MATCHING2_OKAY, response.ptr);
	}

	// The room the request describes, with the player as its owner and only member.
	int FakePSN::Matching::CreateJoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2CreateJoinRoomRequest> req) {
		const u64 now = __RtcGetCurrentTick();

		NpRoomDataInternal room;
		room.serverId = (u16)(req->worldId >> 16);
		room.worldId = req->worldId;
		room.lobbyId = req->lobbyId;
		room.roomId = nextRoomId_++;
		room.maxSlot = req->maxSlot;
		room.flagAttr = req->flagAttr;
		if (req->passwordSlotMask.IsValid()) {
			room.passwordSlotMask = *req->passwordSlotMask;
		}
		room.ownerId = FIRST_MEMBER_ID;
		if (req->roomBinAttrInternal.IsValid()) {
			for (u32 i = 0; i < req->roomBinAttrInternalNum; i++) {
				NpRoomBinAttrInternal attr;
				attr.updateDate = now;
				attr.updateMemberId = FIRST_MEMBER_ID;
				attr.data = ReadBinAttr(req->roomBinAttrInternal[i]);
				room.roomBinAttrInternal.push_back(std::move(attr));
			}
		}
		// A server hands back both internal attribute slots whether or not the request filled
		// them, empty if not. PSP2i creates its room with none and sets them straight after.
		for (u16 id : { (u16)SCE_NP_MATCHING2_ROOM_BIN_ATTR_INTERNAL_1_ID, (u16)SCE_NP_MATCHING2_ROOM_BIN_ATTR_INTERNAL_2_ID }) {
			bool have = false;
			for (const NpRoomBinAttrInternal& attr : room.roomBinAttrInternal) {
				have = have || attr.data.id == id;
			}
			if (!have) {
				NpRoomBinAttrInternal attr;
				attr.updateDate = now;
				attr.updateMemberId = FIRST_MEMBER_ID;
				attr.data.id = id;
				room.roomBinAttrInternal.push_back(std::move(attr));
			}
		}

		NpRoomMemberDataInternal me;
		me.userInfo.npId = *NpGetNpId();
		me.userInfo.hasOnlineName = true;
		me.userInfo.onlineName = online_name;
		me.joinDate = now;
		me.memberId = FIRST_MEMBER_ID;
		me.teamId = req->teamId;
		me.natType = (u8)netInfo.natType.load();
		me.flagAttr = SCE_NP_MATCHING2_ROOMMEMBER_FLAG_ATTR_OWNER;
		if (req->roomMemberBinAttrInternal.IsValid()) {
			for (u32 i = 0; i < req->roomMemberBinAttrInternalNum; i++) {
				NpRoomMemberBinAttrInternal attr;
				attr.updateDate = now;
				attr.data = ReadBinAttr(req->roomMemberBinAttrInternal[i]);
				me.roomMemberBinAttrInternal.push_back(std::move(attr));
			}
		}
		// The member's one attribute slot likewise.
		if (me.roomMemberBinAttrInternal.empty()) {
			NpRoomMemberBinAttrInternal attr;
			attr.updateDate = now;
			attr.data.id = SCE_NP_MATCHING2_ROOMMEMBER_BIN_ATTR_INTERNAL_1_ID;
			me.roomMemberBinAttrInternal.push_back(std::move(attr));
		}
		room.members.push_back(std::move(me));

		auto response = Alloc<SceNpMatching2CreateJoinRoomResponse>();
		response->roomDataInternal = PSPPointer<SceNpMatching2RoomDataInternal>::Create(__NpMatching2CopyRoomData(ctxId, room));
		if (!response->roomDataInternal.IsValid()) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND, 0);
		}
		cache.AddRoom(room);
		cache.SavePassword(room.roomId);
		rooms_[room.roomId] = std::move(room);
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, SCE_NP_MATCHING2_OKAY, response.ptr);
	}

	int FakePSN::Matching::JoinRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2JoinRoomRequest> req) {
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0);
	}

	int FakePSN::Matching::LeaveRoom(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, PSPPointer<SceNpMatching2LeaveRoomRequest> req) {
		if (rooms_.erase(req->roomId) == 0) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0);
		}
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, SCE_NP_MATCHING2_OKAY, 0);
	}

	int FakePSN::Matching::GetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataInternalRequest* req) {
		auto room = rooms_.find(req->roomId);
		if (room == rooms_.end()) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0);
		}
		auto response = Alloc<SceNpMatching2GetRoomDataInternalResponse>();
		response->roomDataInternal = PSPPointer<SceNpMatching2RoomDataInternal>::Create(__NpMatching2CopyRoomData(ctxId, room->second));
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, SCE_NP_MATCHING2_OKAY, response.ptr);
	}

	// Keeps the flags and attributes, so a later GetRoomDataInternal returns them. With nobody
	// else in the room there is no one to notify.
	int FakePSN::Matching::SetRoomDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataInternalRequest* req) {
		auto found = rooms_.find(req->roomId);
		if (found == rooms_.end()) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0);
		}
		NpRoomDataInternal& room = found->second;
		room.flagAttr = (room.flagAttr & ~req->flagFilter) | (req->flagAttr & req->flagFilter);
		if (req->roomBinAttrInternal.IsValid()) {
			for (u32 i = 0; i < req->roomBinAttrInternalNum; i++) {
				NpRoomBinAttrInternal attr;
				attr.updateDate = __RtcGetCurrentTick();
				attr.updateMemberId = FIRST_MEMBER_ID;
				attr.data = ReadBinAttr(req->roomBinAttrInternal[i]);
				bool replaced = false;
				for (NpRoomBinAttrInternal& old : room.roomBinAttrInternal) {
					if (old.data.id == attr.data.id) {
						old = attr;
						replaced = true;
						break;
					}
				}
				if (!replaced) {
					room.roomBinAttrInternal.push_back(std::move(attr));
				}
			}
		}
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, SCE_NP_MATCHING2_OKAY, 0);
	}

	// What a room shows to those outside it isn't kept: nobody is outside.
	int FakePSN::Matching::GetRoomDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomDataExternalListRequest* req) {
		auto response = Alloc<SceNpMatching2GetRoomDataExternalListResponse>();
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, SCE_NP_MATCHING2_OKAY, response.ptr);
	}

	int FakePSN::Matching::SetRoomDataExternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomDataExternalRequest* req) {
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal, SCE_NP_MATCHING2_OKAY, 0);
	}

	int FakePSN::Matching::SetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetRoomMemberDataInternalRequest* req) {
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, SCE_NP_MATCHING2_OKAY, 0);
	}

	// The only member there is.
	int FakePSN::Matching::GetRoomMemberDataInternal(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2GetRoomMemberDataInternalRequest* req) {
		auto room = rooms_.find(req->roomId);
		if (room == rooms_.end() || req->memberId != FIRST_MEMBER_ID) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0);
		}
		auto copy = PSPPointer<SceNpMatching2RoomDataInternal>::Create(__NpMatching2CopyRoomData(ctxId, room->second));
		if (!copy.IsValid()) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND, 0);
		}
		auto response = Alloc<SceNpMatching2GetRoomMemberDataInternalResponse>();
		response->roomMemberDataInternal = copy->memberList.me;
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, SCE_NP_MATCHING2_OKAY, response.ptr);
	}

	// A server delivers a broadcast to its sender as well, and PSP2i waits for its own to come
	// back: it sends these with no callback and carries on from the message event.
	int FakePSN::Matching::SendRoomMessage(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpRoomMessageSend& send) {
		if (rooms_.find(send.roomId) == rooms_.end()) {
			return __NpMatching2RoomMessageSent(ctxId, reqId, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM);
		}
		int result = __NpMatching2RoomMessageSent(ctxId, reqId, SCE_NP_MATCHING2_OKAY);

		NpRoomMessageInfo info;
		info.kind = send.kind;
		info.roomId = send.roomId;
		info.memberId = FIRST_MEMBER_ID;
		info.castType = send.castType;
		info.dst = send.dst;
		bool toMe = send.castType == SCE_NP_MATCHING2_CASTTYPE_BROADCAST;
		if (send.castType == SCE_NP_MATCHING2_CASTTYPE_UNICAST || send.castType == SCE_NP_MATCHING2_CASTTYPE_MULTICAST) {
			for (u16 target : send.dst)
				toMe = toMe || target == FIRST_MEMBER_ID;
		}
		// There is nobody to signal with.
		if (!toMe || send.kind == NpRoomMessageKind::Signaling) {
			return result;
		}
		info.hasSrcMember = true;
		info.srcMember.npId = *NpGetNpId();
		info.srcMember.hasOnlineName = true;
		info.srcMember.onlineName = online_name;
		info.msg = send.msg;
		__NpMatching2ReceiveNotification(send.kind == NpRoomMessageKind::Chat ? NpNotificationType::RoomChatMessageReceived : NpNotificationType::RoomMessageReceived, &info);
		return result;
	}

	int FakePSN::Matching::SetUserInfo(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2SetUserInfoRequest* req) {
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_SetUserInfo, SCE_NP_MATCHING2_OKAY, 0);
	}

	// Nobody else is here: a valid, empty list.
	int FakePSN::Matching::GetUserInfoList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpUserInfoListRequest& req) {
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList, SCE_NP_MATCHING2_OKAY, NpMatching2Cache::CopyUserInfoList(NpUserInfoList{}, false, false));
	}

	// Answered from the room as we keep it.
	int FakePSN::Matching::GetRoomMemberDataExternalList(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2RoomId roomId) {
		if (!cache.Exists(roomId)) {
			return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM, 0);
		}
		NpRoomMemberDataExternalList list;
		for (const NpRoomMemberDataInternal& member : cache.GetMembers(roomId)) {
			NpRoomMemberDataExternal external;
			external.userInfo = member.userInfo;
			external.joinDate = member.joinDate;
			external.role = (member.flagAttr & SCE_NP_MATCHING2_ROOMMEMBER_FLAG_ATTR_OWNER) ? SCE_NP_MATCHING2_ROLE_OWNER : SCE_NP_MATCHING2_ROLE_MEMBER;
			list.members.push_back(external);
		}
		const auto context = ctx.find(ctxId);
		const bool name = context != ctx.end() && context->second->include_onlinename;
		const bool avatar = context != ctx.end() && context->second->include_avatarurl;
		return notifyRequestHandler(ctxId, reqId, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList, SCE_NP_MATCHING2_OKAY, NpMatching2Cache::CopyRoomMemberDataExternalList(list, name, avatar));
	}

	int FakePSN::Matching::RequestSignalingInfo(std::string npid, u32 conn_id, bool isNetInfo) {
		return 0;
	}

	// ---- Auth ----

	FakePSN::Auth::Auth() {
	}

	std::unique_ptr<NPAgent> FakePSN::Auth::CreateAgent() {
		return std::make_unique<FakePSN::Matching>();
	}

	bool FakePSN::Auth::Connect(int maxTries, double timeout, bool* cancelConnect) {
		connected = true;
		return true;
	}

	void FakePSN::Auth::Disconnect() {
		connected = false;
		loggedIn_ = false;
	}

	// Anyone may sign in, as whoever the sign-in name says.
	bool FakePSN::Auth::Login(const char* npid, const char* token, const char* password, std::optional<NpCallback> cb) {
		memset(&online_name, 0, sizeof(online_name));
		memcpy(&online_name.data, npid, std::min<size_t>(sizeof(online_name.data) - 1, strlen(npid)));
		memset(&avatar_url, 0, sizeof(avatar_url));
		user_id.store(1);
		NpSetNpId(g_Config.sInfraNpId);
		loggedIn_ = true;
		// No server to ask: network time is the PSP's own clock, and the address the world
		// would see us at is the one we have.
		__RtcSetCurrentNetworkTick(__RtcGetCurrentTick());
		netInfo.publicAddr.store(netInfo.localAddr.load());
		netInfo.publicPort.store(SCE_SIGN_PORT);
		netInfo.natType.store(SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE2);
		if (cb && cb->callback) {
			NpResponse resp{};
			resp.error = (int)ErrorType::NoError;
			cb->callback(resp);
		}
		return true;
	}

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
	std::vector<u8> FakePSN::Auth::BuildTicket(const NpTicketRequest& request) {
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

	bool FakePSN::Auth::RequestTicket(const NpTicketRequest& request, NpTicketCallback cb) {
		if (!cb)
			return false;
		cb(0, BuildTicket(request));
		return true;
	}
}
