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

#include <algorithm>

#include "Core/HLE/NpMatching2Cache.h"
#include "Core/HLE/sceNet.h"
#include "Core/HLE/sceNpSignaling.h"
#include "Core/Debugger/Np2Printer.h"
#include "Common/StringUtils.h"

static void NpPrintOptData(const SceNpMatching2PresenceOptionData &opt) {
	const u32 length = std::min<u32>(opt.length, sizeof(opt.data));
	INFO_LOG(Log::Matching, "optData: %d bytes", (int)opt.length);
	if (length > 0)
		INFO_HEXLOG(Log::Matching, "Data:", reinterpret_cast<const u8 *>(opt.data), length, 386);
}

static std::string NpIdList(const std::vector<u16> &ids) {
	std::string list;
	for (u16 id : ids)
		list += StringFromFormat(" %d", id);
	return list;
}

void NpPrint(const NpBinAttr &attr) {
	INFO_LOG(Log::Matching, "Id: %d, Size: %d", attr.id, (int)attr.data.size());
	if (!attr.data.empty())
		INFO_HEXLOG(Log::Matching, "Data:", attr.data.data(), (int)attr.data.size(), 386);
}

void NpPrint(const NpUserInfo &user) {
	INFO_LOG(Log::Matching, "npId: %s", user.npId.ToString().c_str());
	INFO_LOG(Log::Matching, "onlineName: %s", user.hasOnlineName ? user.onlineName.data : "(none)");
	INFO_LOG(Log::Matching, "avatarUrl: %s", user.hasAvatarUrl ? user.avatarUrl.data : "(none)");
}

void NpPrint(const NpRoomGroup &group) {
	INFO_LOG(Log::Matching, "groupId: %d, withPassword: %d, withLabel: %d, slotNum: %u, curGroupMemberNum: %u", group.groupId, group.withPassword, group.withLabel, group.slotNum, group.curGroupMemberNum);
	if (group.withLabel)
		INFO_HEXLOG(Log::Matching, "label:", reinterpret_cast<const u8 *>(group.label.data), (int)sizeof(group.label.data), 386);
}

void NpPrint(const NpRoomMemberDataInternal &member) {
	INFO_LOG(Log::Matching, "NpRoomMemberDataInternal:");
	NpPrint(member.userInfo);
	INFO_LOG(Log::Matching, "joinDate: %llu", (unsigned long long)member.joinDate);
	INFO_LOG(Log::Matching, "memberId: %d", member.memberId);
	INFO_LOG(Log::Matching, "teamId: %d", member.teamId);
	INFO_LOG(Log::Matching, "natType: %d", member.natType);
	INFO_LOG(Log::Matching, "flagAttr: 0x%08x", member.flagAttr);
	INFO_LOG(Log::Matching, "roomGroup: %s", member.hasRoomGroup ? "" : "(none)");
	if (member.hasRoomGroup)
		NpPrint(member.roomGroup);
	INFO_LOG(Log::Matching, "roomMemberBinAttrInternalNum: %d", (int)member.roomMemberBinAttrInternal.size());
	for (const NpRoomMemberBinAttrInternal &attr : member.roomMemberBinAttrInternal) {
		INFO_LOG(Log::Matching, "updateDate: %llu", (unsigned long long)attr.updateDate);
		NpPrint(attr.data);
	}
}

void NpPrint(const NpRoomDataInternal &room) {
	INFO_LOG(Log::Matching, "NpRoomDataInternal:");
	INFO_LOG(Log::Matching, "serverId: %d", room.serverId);
	INFO_LOG(Log::Matching, "worldId: %u", room.worldId);
	INFO_LOG(Log::Matching, "lobbyId: %llu", (unsigned long long)room.lobbyId);
	INFO_LOG(Log::Matching, "roomId: %llu", (unsigned long long)room.roomId);
	INFO_LOG(Log::Matching, "passwordSlotMask: 0x%llx", (unsigned long long)room.passwordSlotMask);
	INFO_LOG(Log::Matching, "maxSlot: %u", room.maxSlot);
	INFO_LOG(Log::Matching, "flagAttr: 0x%08x", room.flagAttr);
	INFO_LOG(Log::Matching, "ownerId: %d", room.ownerId);
	INFO_LOG(Log::Matching, "roomGroupNum: %d", (int)room.roomGroup.size());
	for (const NpRoomGroup &group : room.roomGroup)
		NpPrint(group);
	INFO_LOG(Log::Matching, "membersNum: %d", (int)room.members.size());
	for (const NpRoomMemberDataInternal &member : room.members)
		NpPrint(member);
	INFO_LOG(Log::Matching, "roomBinAttrInternalNum: %d", (int)room.roomBinAttrInternal.size());
	for (const NpRoomBinAttrInternal &attr : room.roomBinAttrInternal) {
		INFO_LOG(Log::Matching, "updateDate: %llu, updateMemberId: %d", (unsigned long long)attr.updateDate, attr.updateMemberId);
		NpPrint(attr.data);
	}
}

void NpPrint(const NpRoomMemberUpdateInfo &info) {
	INFO_LOG(Log::Matching, "NpRoomMemberUpdateInfo:");
	INFO_LOG(Log::Matching, "roomId: %llu", (unsigned long long)info.roomId);
	INFO_LOG(Log::Matching, "eventCause: %d", info.eventCause);
	NpPrintOptData(info.optData);
	NpPrint(info.roomMemberDataInternal);
}

void NpPrint(const NpRoomUpdateInfo &info) {
	INFO_LOG(Log::Matching, "NpRoomUpdateInfo:");
	INFO_LOG(Log::Matching, "roomId: %llu", (unsigned long long)info.roomId);
	INFO_LOG(Log::Matching, "eventCause: %d", info.eventCause);
	INFO_LOG(Log::Matching, "errorCode: 0x%08x", (u32)info.errorCode);
	NpPrintOptData(info.optData);
}

void NpPrint(const NpRoomDataInternalUpdateInfo &info) {
	INFO_LOG(Log::Matching, "NpRoomDataInternalUpdateInfo:");
	INFO_LOG(Log::Matching, "roomId: %llu", (unsigned long long)info.roomId);
	INFO_LOG(Log::Matching, "prevFlagAttr: 0x%08x", info.prevFlagAttr);
	INFO_LOG(Log::Matching, "prevRoomPasswordSlotMask: 0x%llx", (unsigned long long)info.prevRoomPasswordSlotMask);
	INFO_LOG(Log::Matching, "newRoomBinAttrInternal: %d ids:%s", (int)info.newRoomBinAttrInternal.size(), NpIdList(info.newRoomBinAttrInternal).c_str());
	NpPrint(info.newRoomDataInternal);
}

void NpPrint(const NpRoomMemberDataInternalUpdateInfo &info) {
	INFO_LOG(Log::Matching, "NpRoomMemberDataInternalUpdateInfo:");
	INFO_LOG(Log::Matching, "roomId: %llu", (unsigned long long)info.roomId);
	INFO_LOG(Log::Matching, "prevFlagAttr: 0x%08x", info.prevFlagAttr);
	INFO_LOG(Log::Matching, "prevTeamId: %d", info.prevTeamId);
	INFO_LOG(Log::Matching, "newRoomMemberBinAttrInternal: %d ids:%s", (int)info.newRoomMemberBinAttrInternal.size(), NpIdList(info.newRoomMemberBinAttrInternal).c_str());
	NpPrint(info.newRoomMemberDataInternal);
}

void NpPrint(const NpRoomMessageInfo &info) {
	INFO_LOG(Log::Matching, "NpRoomMessageInfo:");
	INFO_LOG(Log::Matching, "kind: %d", (int)info.kind);
	INFO_LOG(Log::Matching, "roomId: %llu", (unsigned long long)info.roomId);
	INFO_LOG(Log::Matching, "memberId: %d", info.memberId);
	INFO_LOG(Log::Matching, "filtered: %d", info.filtered);
	INFO_LOG(Log::Matching, "castType: %d", info.castType);
	INFO_LOG(Log::Matching, "dst: %d entries:%s", (int)info.dst.size(), NpIdList(info.dst).c_str());
	INFO_LOG(Log::Matching, "srcMember: %s", info.hasSrcMember ? "" : "(none)");
	if (info.hasSrcMember)
		NpPrint(info.srcMember);
	INFO_LOG(Log::Matching, "msgLen: %d", (int)info.msg.size());
	if (!info.msg.empty())
		INFO_HEXLOG(Log::Matching, "msg:", info.msg.data(), (int)info.msg.size(), 386);
}

void NpPrint(const NpUserInfoList &list) {
	INFO_LOG(Log::Matching, "NpUserInfoList: %d users", (int)list.users.size());
	for (const NpUserInfoEntry &user : list.users) {
		INFO_LOG(Log::Matching, " - npId: %s, attributes: %d, rooms: %d", user.userInfo.npId.ToString().c_str(), (int)user.userBinAttr.size(), (int)user.joinedSessions.size());
		for (const NpJoinedSession &session : user.joinedSessions) {
			INFO_LOG(Log::Matching, "   - type %d, server %d, world %u, room %llu, joined %llu", session.sessionType, session.serverId, session.worldId, (unsigned long long)session.roomId, (unsigned long long)session.joinDate);
		}
	}
}

void NpPrint(const NpRoomMemberDataExternalList &list) {
	INFO_LOG(Log::Matching, "NpRoomMemberDataExternalList: %d members", (int)list.members.size());
	for (const NpRoomMemberDataExternal &member : list.members) {
		INFO_LOG(Log::Matching, " - npId: %s, onlineName: %s, joined %llu, role %d", member.userInfo.npId.ToString().c_str(),
			member.userInfo.hasOnlineName ? member.userInfo.onlineName.data : "(none)", (unsigned long long)member.joinDate, member.role);
	}
}

void NpPrint(const NpRoomMessageSend &send) {
	INFO_LOG(Log::Matching, "NpRoomMessageSend:");
	INFO_LOG(Log::Matching, "kind: %d", (int)send.kind);
	INFO_LOG(Log::Matching, "roomId: %llu", (unsigned long long)send.roomId);
	INFO_LOG(Log::Matching, "castType: %d", send.castType);
	INFO_LOG(Log::Matching, "dst: %d entries:%s", (int)send.dst.size(), NpIdList(send.dst).c_str());
	INFO_LOG(Log::Matching, "option: %d", send.option);
	INFO_LOG(Log::Matching, "msgLen: %d", (int)send.msg.size());
	if (!send.msg.empty())
		INFO_HEXLOG(Log::Matching, "msg:", send.msg.data(), (int)send.msg.size(), 386);
}

void NpMatching2Cache::clear() {
	std::lock_guard<std::mutex> lock(mtx_);
	worlds_.clear();
	rooms_.clear();
	bufpwd_ = SceNpMatching2SessionPassword();
	bufHasPwd_ = false;
}

// ---- Worlds ----

void NpMatching2Cache::AddWorld(const SceNpMatching2World &world) {
	std::lock_guard<std::mutex> lock(mtx_);
	worlds_[world.worldId] = world;
}

bool NpMatching2Cache::Exists(SceNpMatching2WorldId worldId) {
	std::lock_guard<std::mutex> lock(mtx_);
	return worlds_.find(worldId) != worlds_.end();
}

void NpMatching2Cache::RemoveWorld(SceNpMatching2WorldId worldId) {
	std::lock_guard<std::mutex> lock(mtx_);
	worlds_.erase(worldId);
}

// ---- Rooms ----

static void SortMembers(NpRoomDataInternal &room) {
	std::sort(room.members.begin(), room.members.end(), [](const NpRoomMemberDataInternal &a, const NpRoomMemberDataInternal &b) {
		return a.memberId < b.memberId;
	});
}

void NpMatching2Cache::AddRoom(const NpRoomDataInternal &room) {
	std::lock_guard<std::mutex> lock(mtx_);
	Room &entry = rooms_[room.roomId];
	entry.data = room;
	SortMembers(entry.data);
}

void NpMatching2Cache::UpdateRoom(const NpRoomDataInternal &room) {
	std::lock_guard<std::mutex> lock(mtx_);
	Room &entry = rooms_[room.roomId];
	std::vector<NpRoomMemberDataInternal> members = std::move(entry.data.members);
	entry.data = room;
	entry.data.members = std::move(members);
	for (const NpRoomMemberDataInternal &member : room.members) {
		if (NpRoomMemberDataInternal *have = FindMember(entry, member.memberId)) {
			*have = member;
		} else {
			entry.data.members.push_back(member);
		}
	}
	SortMembers(entry.data);
}

void NpMatching2Cache::RemoveRoom(SceNpMatching2RoomId roomId) {
	std::lock_guard<std::mutex> lock(mtx_);
	rooms_.erase(roomId);
}

std::vector<SceNpMatching2RoomId> NpMatching2Cache::RoomIds() {
	std::lock_guard<std::mutex> lock(mtx_);
	std::vector<SceNpMatching2RoomId> ids;
	for (const auto &[roomId, room] : rooms_) {
		ids.push_back(roomId);
	}
	return ids;
}

bool NpMatching2Cache::Exists(SceNpMatching2RoomId roomId) {
	std::lock_guard<std::mutex> lock(mtx_);
	return rooms_.find(roomId) != rooms_.end();
}

bool NpMatching2Cache::GetRoom(SceNpMatching2RoomId roomId, NpRoomDataInternal *room) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	if (it == rooms_.end()) {
		return false;
	}
	*room = it->second.data;
	return true;
}

SceNpMatching2RoomMemberId NpMatching2Cache::GetOwnerId(SceNpMatching2RoomId roomId) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	return it == rooms_.end() ? 0 : it->second.data.ownerId;
}

void NpMatching2Cache::SetSignalingOptions(SceNpMatching2RoomId roomId, const SceNpMatching2SignalingOptions &options) {
	std::lock_guard<std::mutex> lock(mtx_);
	Room &entry = rooms_[roomId];
	entry.data.roomId = roomId;
	entry.hasSignalingOptions = true;
	entry.signalingOptions = options;
}

bool NpMatching2Cache::GetSignalingOptions(SceNpMatching2RoomId roomId, SceNpMatching2SignalingOptions *options) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	if (it == rooms_.end() || !it->second.hasSignalingOptions) {
		return false;
	}
	*options = it->second.signalingOptions;
	return true;
}

// ---- Passwords ----

void NpMatching2Cache::SetPassword(SceNpMatching2SessionPassword password) {
	std::lock_guard<std::mutex> lock(mtx_);
	bufpwd_ = password;
	bufHasPwd_ = true;
}

void NpMatching2Cache::ClearPassword() {
	std::lock_guard<std::mutex> lock(mtx_);
	bufpwd_ = SceNpMatching2SessionPassword();
	bufHasPwd_ = false;
}

void NpMatching2Cache::SavePassword(SceNpMatching2RoomId roomId) {
	std::lock_guard<std::mutex> lock(mtx_);
	Room &entry = rooms_[roomId];
	entry.data.roomId = roomId;
	entry.hasPassword = bufHasPwd_;
	entry.password = bufpwd_;
	bufpwd_ = SceNpMatching2SessionPassword();
	bufHasPwd_ = false;
}

bool NpMatching2Cache::HasPassword(SceNpMatching2RoomId roomId) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	return it != rooms_.end() && it->second.hasPassword;
}

SceNpMatching2SessionPassword NpMatching2Cache::GetRoomPassword(SceNpMatching2RoomId roomId) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	if (it != rooms_.end() && it->second.hasPassword) {
		return it->second.password;
	}
	_dbg_assert_msg_(false, "GetRoomPassword called for a room with no password");
	return SceNpMatching2SessionPassword();
}

// ---- Members ----

NpRoomMemberDataInternal *NpMatching2Cache::FindMember(Room &room, SceNpMatching2RoomMemberId memberId) {
	for (NpRoomMemberDataInternal &member : room.data.members) {
		if (member.memberId == memberId) {
			return &member;
		}
	}
	return nullptr;
}

void NpMatching2Cache::SetMember(SceNpMatching2RoomId roomId, const NpRoomMemberDataInternal &member) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	if (it == rooms_.end()) {
		return;
	}
	if (NpRoomMemberDataInternal *have = FindMember(it->second, member.memberId)) {
		*have = member;
		return;
	}
	it->second.data.members.push_back(member);
	SortMembers(it->second.data);
}

void NpMatching2Cache::RemoveMember(SceNpMatching2RoomId roomId, SceNpMatching2RoomMemberId memberId) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	if (it == rooms_.end()) {
		return;
	}
	auto &members = it->second.data.members;
	members.erase(std::remove_if(members.begin(), members.end(), [memberId](const NpRoomMemberDataInternal &member) {
		return member.memberId == memberId;
	}), members.end());
}

bool NpMatching2Cache::Exists(SceNpMatching2RoomId roomId, SceNpMatching2RoomMemberId memberId) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	return it != rooms_.end() && FindMember(it->second, memberId) != nullptr;
}

bool NpMatching2Cache::GetMember(SceNpMatching2RoomId roomId, SceNpMatching2RoomMemberId memberId, NpRoomMemberDataInternal *member) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	if (it == rooms_.end()) {
		return false;
	}
	const NpRoomMemberDataInternal *have = FindMember(it->second, memberId);
	if (!have) {
		return false;
	}
	*member = *have;
	return true;
}

SceNpId NpMatching2Cache::GetNpId(SceNpMatching2RoomId roomId, SceNpMatching2RoomMemberId memberId) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	if (it != rooms_.end()) {
		if (const NpRoomMemberDataInternal *have = FindMember(it->second, memberId)) {
			return have->userInfo.npId;
		}
	}
	_dbg_assert_msg_(false, "GetNpId called for non-existent RoomMember");
	return SceNpId();
}

SceNpMatching2RoomMemberId NpMatching2Cache::GetMemberId(SceNpMatching2RoomId roomId, const SceNpId &npId) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	if (it == rooms_.end()) {
		return 0;
	}
	for (const NpRoomMemberDataInternal &member : it->second.data.members) {
		if (member.userInfo.npId.Equals(npId)) {
			return member.memberId;
		}
	}
	return 0;
}

std::vector<NpRoomMemberDataInternal> NpMatching2Cache::GetMembers(SceNpMatching2RoomId roomId) {
	std::lock_guard<std::mutex> lock(mtx_);
	auto it = rooms_.find(roomId);
	if (it == rooms_.end()) {
		return {};
	}
	return it->second.data.members;
}

// ---- Into PSP memory ----

u32 NpMatching2Cache::CopyMembers(SceNpMatching2RoomId roomId, const std::vector<u16> &attrIds, bool includeOnlineName, bool includeAvatarUrl, u32 *membersNum) {
	std::vector<NpRoomMemberDataInternal> members = GetMembers(roomId);
	*membersNum = (u32)members.size();
	if (members.empty()) {
		return 0;
	}
	auto list = NpAlloc<SceNpMatching2RoomMemberDataInternal>(*membersNum);
	for (u32 i = 0; i < *membersNum; i++) {
		auto &attrs = members[i].roomMemberBinAttrInternal;
		attrs.erase(std::remove_if(attrs.begin(), attrs.end(), [&attrIds](const NpRoomMemberBinAttrInternal &attr) {
			return std::find(attrIds.begin(), attrIds.end(), attr.data.id) == attrIds.end();
		}), attrs.end());

		auto member = list + i;
		if (i + 1 < *membersNum) {
			member->next = list + (i + 1);
		}
		CopyRoomMember(members[i], PSPPointer<SceNpMatching2RoomDataInternal>(), member, includeOnlineName, includeAvatarUrl);
	}
	return list.ptr;
}

void NpMatching2Cache::CopyBinAttr(const NpBinAttr &h, SceNpMatching2BinAttr *sce) {
	sce->id = h.id;
	sce->size = (u32)h.data.size();
	if (!h.data.empty()) {
		sce->ptr = NpAlloc<u8>((u32)h.data.size());
		for (size_t i = 0; i < h.data.size(); i++) {
			sce->ptr[i] = h.data[i];
		}
	}
}

void NpMatching2Cache::CopyRoomGroup(const NpRoomGroup &h, SceNpMatching2RoomGroup *sce) {
	sce->groupId = h.groupId;
	sce->withPassword = h.withPassword;
	sce->withLabel = h.withLabel ? 1 : 0;
	sce->label = h.label;
	sce->slotNum = h.slotNum;
	sce->curGroupMemberNum = h.curGroupMemberNum;
}

void NpMatching2Cache::CopyUserInfo(const NpUserInfo &h, SceNpUserInfo2 *sce, bool includeOnlineName, bool includeAvatarUrl) {
	sce->npId = h.npId;
	if (includeOnlineName && h.hasOnlineName) {
		sce->onlineName = NpAlloc<SceNpOnlineName>();
		*sce->onlineName = h.onlineName;
	}
	if (includeAvatarUrl && h.hasAvatarUrl) {
		sce->avatarUrl = NpAlloc<SceNpAvatarUrl>();
		*sce->avatarUrl = h.avatarUrl;
	}
}

// The list is always a valid structure, an empty one included: a game reads its count without
// looking at the pointer first (PixelJunk Monsters). The entries are as the firmware's parser
// leaves them (np_matching2.prx 0x1432c, 0x76f4): one array, each entry also pointing to the next.
u32 NpMatching2Cache::CopyUserInfoList(const NpUserInfoList &h, bool includeOnlineName, bool includeAvatarUrl) {
	auto sce = NpAlloc<SceNpMatching2GetUserInfoListResponse>();
	if (!sce.IsValid())
		return 0;
	sce->userInfoNum = (u32)h.users.size();
	if (h.users.empty())
		return sce.ptr;

	static_assert(sizeof(SceNpMatching2UserInfo) == 0x40, "SceNpMatching2UserInfo is 0x40 bytes");
	sce->userInfo = NpAlloc<SceNpMatching2UserInfo>(sce->userInfoNum);
	for (u32 i = 0; i < sce->userInfoNum; i++) {
		const NpUserInfoEntry &user = h.users[i];
		auto entry = sce->userInfo + i;
		if (i + 1 < sce->userInfoNum)
			entry->next = sce->userInfo + (i + 1);
		CopyUserInfo(user.userInfo, &entry->userInfo, includeOnlineName, includeAvatarUrl);
		if (!user.userBinAttr.empty()) {
			entry->userBinAttrNum = (u32)user.userBinAttr.size();
			entry->userBinAttr = NpAlloc<SceNpMatching2BinAttr>(entry->userBinAttrNum);
			for (u32 a = 0; a < entry->userBinAttrNum; a++) {
				CopyBinAttr(user.userBinAttr[a], entry->userBinAttr + a);
			}
		}
		if (!user.joinedSessions.empty()) {
			entry->joinedSessionInfoNum = (u32)user.joinedSessions.size();
			entry->joinedSessionInfo = NpAlloc<SceNpMatching2JoinedSessionInfo>(entry->joinedSessionInfoNum);
			for (u32 s = 0; s < entry->joinedSessionInfoNum; s++) {
				const NpJoinedSession &session = user.joinedSessions[s];
				auto out = entry->joinedSessionInfo + s;
				out->sessionType = session.sessionType;
				out->serverId = session.serverId;
				out->worldId = session.worldId;
				out->lobbyId = session.lobbyId;
				out->roomId = session.roomId;
				out->joinDate.tick = session.joinDate;
			}
		}
	}
	return sce.ptr;
}

// np_matching2.prx 0x93a8, 0x9fb4: the members are one array, each entry also pointing to the
// next, and a room with nobody listed has a null array and a count of 0. The firmware frees all
// of it when the callback returns (0x94d8); ours stays in np_memory like every other reply.
u32 NpMatching2Cache::CopyRoomMemberDataExternalList(const NpRoomMemberDataExternalList &h, bool includeOnlineName, bool includeAvatarUrl) {
	auto sce = NpAlloc<SceNpMatching2GetRoomMemberDataExternalListResponse>();
	if (!sce.IsValid()) {
		return 0;
	}
	if (h.members.empty()) {
		return sce.ptr;
	}
	static_assert(sizeof(SceNpMatching2RoomMemberDataExternal) == 0x40, "SceNpMatching2RoomMemberDataExternal is 0x40 bytes");
	const u32 num = (u32)h.members.size();
	auto members = NpAlloc<SceNpMatching2RoomMemberDataExternal>(num);
	if (!members.IsValid()) {
		return sce.ptr;
	}
	sce->roomMemberDataExternal = members;
	sce->roomMemberDataExternalNum = num;
	for (u32 i = 0; i < num; i++) {
		const NpRoomMemberDataExternal &member = h.members[i];
		auto entry = members + i;
		if (i + 1 < num) {
			entry->next = members + (i + 1);
		}
		CopyUserInfo(member.userInfo, &entry->userInfo, includeOnlineName, includeAvatarUrl);
		entry->joinDate.tick = member.joinDate;
		entry->role = member.role;
	}
	return sce.ptr;
}

void NpMatching2Cache::CopyRoomMember(const NpRoomMemberDataInternal &h, PSPPointer<SceNpMatching2RoomDataInternal> room, PSPPointer<SceNpMatching2RoomMemberDataInternal> sce, bool includeOnlineName, bool includeAvatarUrl) {
	CopyUserInfo(h.userInfo, &sce->userInfo, includeOnlineName, includeAvatarUrl);
	sce->joinDate.tick = h.joinDate;
	sce->memberId = h.memberId;
	sce->teamId = h.teamId;
	if (h.hasRoomGroup) {
		if (room.IsValid()) {
			sce->roomGroup = room->roomGroup + (h.roomGroup.groupId - 1);
		} else {
			sce->roomGroup = NpAlloc<SceNpMatching2RoomGroup>();
			CopyRoomGroup(h.roomGroup, sce->roomGroup);
		}
	}
	sce->natType = h.natType;
	sce->flagAttr = h.flagAttr;
	if (!h.roomMemberBinAttrInternal.empty()) {
		sce->roomMemberBinAttrInternalNum = (u32)h.roomMemberBinAttrInternal.size();
		sce->roomMemberBinAttrInternal = NpAlloc<SceNpMatching2RoomMemberBinAttrInternal>(sce->roomMemberBinAttrInternalNum);
		for (u32 i = 0; i < sce->roomMemberBinAttrInternalNum; i++) {
			auto attr = sce->roomMemberBinAttrInternal + i;
			attr->updateDate.tick = h.roomMemberBinAttrInternal[i].updateDate;
			CopyBinAttr(h.roomMemberBinAttrInternal[i].data, &attr->data);
		}
	}
}

void NpMatching2Cache::CopyRoomData(const NpRoomDataInternal &h, PSPPointer<SceNpMatching2RoomDataInternal> sce, const SceNpId *self, bool includeOnlineName, bool includeAvatarUrl) {
	sce->serverId = h.serverId;
	sce->worldId = h.worldId;
	sce->lobbyId = h.lobbyId;
	sce->roomId = h.roomId;
	sce->passwordSlotMask = h.passwordSlotMask;
	sce->maxSlot = h.maxSlot;

	if (!h.roomGroup.empty()) {
		sce->roomGroupNum = (u32)h.roomGroup.size();
		sce->roomGroup = NpAlloc<SceNpMatching2RoomGroup>(sce->roomGroupNum);
		for (u32 i = 0; i < sce->roomGroupNum; i++) {
			CopyRoomGroup(h.roomGroup[i], sce->roomGroup + i);
		}
	}

	const u32 membersNum = (u32)h.members.size();
	sce->memberList.membersNum = membersNum;
	sce->memberList.members = NpAlloc<SceNpMatching2RoomMemberDataInternal>(membersNum);
	for (u32 i = 0; i < membersNum; i++) {
		auto member = sce->memberList.members + i;
		if (i + 1 < membersNum) {
			member->next = sce->memberList.members + (i + 1);
		}
		CopyRoomMember(h.members[i], sce, member, includeOnlineName, includeAvatarUrl);
	}
	for (u32 i = 0; i < membersNum; i++) {
		auto member = sce->memberList.members + i;
		if (member->userInfo.npId.Equals(*self)) {
			sce->memberList.me = member;
			// The server can't know this about us better than we do.
			if (sigServer) {
				member->natType = netInfo.natType.load();
			}
			break;
		}
	}
	for (u32 i = 0; i < membersNum; i++) {
		auto member = sce->memberList.members + i;
		if (member->memberId == h.ownerId) {
			sce->memberList.owner = member;
			break;
		}
	}

	sce->flagAttr = h.flagAttr;

	if (!h.roomBinAttrInternal.empty()) {
		sce->roomBinAttrInternalNum = (u32)h.roomBinAttrInternal.size();
		sce->roomBinAttrInternal = NpAlloc<SceNpMatching2RoomBinAttrInternal>(sce->roomBinAttrInternalNum);
		for (u32 i = 0; i < sce->roomBinAttrInternalNum; i++) {
			auto attr = sce->roomBinAttrInternal + i;
			attr->updateDate.tick = h.roomBinAttrInternal[i].updateDate;
			attr->updateMemberId = h.roomBinAttrInternal[i].updateMemberId;
			CopyBinAttr(h.roomBinAttrInternal[i].data, &attr->data);
		}
	}
}

// ---- What notifications carry ----

u32 NpMatching2Cache::CopyRoomMemberUpdateInfo(const NpRoomMemberUpdateInfo &h, bool includeOnlineName, bool includeAvatarUrl) {
	auto sce = NpAlloc<SceNpMatching2RoomMemberUpdateInfo>();
	sce->eventCause = h.eventCause;
	sce->optData = h.optData;
	sce->roomMemberDataInternal = NpAlloc<SceNpMatching2RoomMemberDataInternal>();
	CopyRoomMember(h.roomMemberDataInternal, PSPPointer<SceNpMatching2RoomDataInternal>(), sce->roomMemberDataInternal, includeOnlineName, includeAvatarUrl);
	return sce.ptr;
}

u32 NpMatching2Cache::CopyRoomUpdateInfo(const NpRoomUpdateInfo &h) {
	auto sce = NpAlloc<SceNpMatching2RoomUpdateInfo>();
	sce->eventCause = h.eventCause;
	sce->errorCode = h.errorCode;
	sce->optData = h.optData;
	return sce.ptr;
}

u32 NpMatching2Cache::CopyRoomDataInternalUpdateInfo(const NpRoomDataInternalUpdateInfo &h, const SceNpId *self, bool includeOnlineName, bool includeAvatarUrl) {
	auto sce = NpAlloc<SceNpMatching2RoomDataInternalUpdateInfo>();
	auto room = NpAlloc<SceNpMatching2RoomDataInternal>();
	sce->newRoomDataInternal = room;
	CopyRoomData(h.newRoomDataInternal, room, self, includeOnlineName, includeAvatarUrl);
	print_SceNpMatching2RoomDataInternal(room);

	// The new values are the room's own fields. The old ones need somewhere to live.
	if (room->flagAttr != h.prevFlagAttr) {
		sce->newFlagAttr.ptr = room.ptr + offsetof(SceNpMatching2RoomDataInternal, flagAttr);
		sce->prevFlagAttr = NpAlloc<SceNpMatching2FlagAttr>();
		*sce->prevFlagAttr = h.prevFlagAttr;
	}
	if (room->passwordSlotMask != h.prevRoomPasswordSlotMask) {
		sce->newRoomPasswordSlotMask.ptr = room.ptr + offsetof(SceNpMatching2RoomDataInternal, passwordSlotMask);
		sce->prevRoomPasswordSlotMask = NpAlloc<SceNpMatching2RoomPasswordSlotMask>();
		*sce->prevRoomPasswordSlotMask = h.prevRoomPasswordSlotMask;
	}
	if (!h.newRoomBinAttrInternal.empty()) {
		sce->newRoomBinAttrInternalNum = (u32)h.newRoomBinAttrInternal.size();
		sce->newRoomBinAttrInternal = NpAlloc<PSPPointer<SceNpMatching2RoomBinAttrInternal>>(sce->newRoomBinAttrInternalNum);
		for (u32 i = 0; i < sce->newRoomBinAttrInternalNum; i++) {
			for (u32 j = 0; j < room->roomBinAttrInternalNum; j++) {
				if (room->roomBinAttrInternal[j].data.id == h.newRoomBinAttrInternal[i]) {
					sce->newRoomBinAttrInternal[i] = room->roomBinAttrInternal + j;
					break;
				}
			}
		}
	}
	return sce.ptr;
}

u32 NpMatching2Cache::CopyRoomMemberDataInternalUpdateInfo(const NpRoomMemberDataInternalUpdateInfo &h, bool includeOnlineName, bool includeAvatarUrl) {
	auto sce = NpAlloc<SceNpMatching2RoomMemberDataInternalUpdateInfo>();
	auto member = NpAlloc<SceNpMatching2RoomMemberDataInternal>();
	sce->newRoomMemberDataInternal = member;
	CopyRoomMember(h.newRoomMemberDataInternal, PSPPointer<SceNpMatching2RoomDataInternal>(), member, includeOnlineName, includeAvatarUrl);
	print_SceNpMatching2RoomMemberDataInternal(member);

	if (member->flagAttr != h.prevFlagAttr) {
		sce->newFlagAttr.ptr = member.ptr + offsetof(SceNpMatching2RoomMemberDataInternal, flagAttr);
		sce->prevFlagAttr = NpAlloc<SceNpMatching2FlagAttr>();
		*sce->prevFlagAttr = h.prevFlagAttr;
	}
	if (member->teamId != h.prevTeamId) {
		sce->newTeamId.ptr = member.ptr + offsetof(SceNpMatching2RoomMemberDataInternal, teamId);
	}
	if (!h.newRoomMemberBinAttrInternal.empty()) {
		sce->newRoomMemberBinAttrInternalNum = (u32)h.newRoomMemberBinAttrInternal.size();
		sce->newRoomMemberBinAttrInternal = NpAlloc<PSPPointer<SceNpMatching2RoomMemberBinAttrInternal>>(sce->newRoomMemberBinAttrInternalNum);
		for (u32 i = 0; i < sce->newRoomMemberBinAttrInternalNum; i++) {
			for (u32 j = 0; j < member->roomMemberBinAttrInternalNum; j++) {
				if (member->roomMemberBinAttrInternal[j].data.id == h.newRoomMemberBinAttrInternal[i]) {
					sce->newRoomMemberBinAttrInternal[i] = member->roomMemberBinAttrInternal + j;
					break;
				}
			}
		}
	}
	return sce.ptr;
}

u32 NpMatching2Cache::CopyRoomMessageInfo(const NpRoomMessageInfo &h, bool includeOnlineName, bool includeAvatarUrl) {
	auto sce = NpAlloc<SceNpMatching2RoomMessageInfo>();
	sce->filtered = h.filtered;
	sce->castType = h.castType;
	if (h.castType != SCE_NP_MATCHING2_CASTTYPE_BROADCAST) {
		sce->dst = NpAlloc<SceNpMatching2RoomMessageDestination>();
	}
	switch (h.castType) {
	case SCE_NP_MATCHING2_CASTTYPE_UNICAST:
		if (!h.dst.empty()) {
			sce->dst->unicastTarget = h.dst[0];
		}
		break;
	case SCE_NP_MATCHING2_CASTTYPE_MULTICAST:
		sce->dst->multicastTarget.memberIdNum = (u32)h.dst.size();
		sce->dst->multicastTarget.memberId = NpAlloc<u16>((u32)h.dst.size());
		for (size_t i = 0; i < h.dst.size(); i++) {
			sce->dst->multicastTarget.memberId[i] = h.dst[i];
		}
		break;
	case SCE_NP_MATCHING2_CASTTYPE_MULTICAST_TEAM:
		if (!h.dst.empty()) {
			sce->dst->multicastTargetTeamId = (SceNpMatching2TeamId)h.dst[0];
		}
		break;
	default:
		break;
	}
	if (h.hasSrcMember) {
		sce->srcMember = NpAlloc<SceNpUserInfo2>();
		CopyUserInfo(h.srcMember, sce->srcMember, includeOnlineName, includeAvatarUrl);
	}
	sce->msgLen = (u32)h.msg.size();
	if (!h.msg.empty()) {
		sce->msg = NpAlloc<u8>((u32)h.msg.size());
		for (size_t i = 0; i < h.msg.size(); i++) {
			sce->msg[i] = h.msg[i];
		}
	}
	return sce.ptr;
}
