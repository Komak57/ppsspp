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

#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "Core/HLE/NpTypes.h"
#include "Core/HLE/Np2Types.h"
#include "Core/MemMapHelpers.h"
#include "Core/Util/BlockAllocator.h"

extern BlockAllocator np_memory;

// Host-side forms of the PSP's matching structures: the same fields, with every pointer replaced
// by the value or list it points to. They belong to no server's protocol. A backend fills one
// in from whatever it received; the cache keeps them and writes them out for the game.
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

// GetUserInfoList: what the game asks about other users, and what a server says of each.
// On a PSP this is a request to the matching server like any other (np_matching2.prx 0x59cc,
// wire command 0x1007); the library answers none of it from what it knows itself.
struct NpUserInfoListRequest {
	u16 serverId = 0;
	std::vector<SceNpId> npIds;
	// The one user attribute (0x5f) or nothing.
	std::vector<u16> attrIds;
	s32 option = 0;
};

// A room a user is in.
struct NpJoinedSession {
	u8 sessionType = 0;
	u16 serverId = 0;
	u32 worldId = 0;
	u64 lobbyId = 0;
	u64 roomId = 0;
	u64 joinDate = 0;
};

struct NpUserInfoEntry {
	NpUserInfo userInfo;
	std::vector<NpBinAttr> userBinAttr;
	std::vector<NpJoinedSession> joinedSessions;
};

struct NpUserInfoList {
	std::vector<NpUserInfoEntry> users;
};

// GetRoomMemberDataExternalList: who is in a room, as anyone may ask (np_matching2.prx 0x5a80,
// wire command 0x1206). No member id and no attributes, only who, since when, and their role.
struct NpRoomMemberDataExternal {
	NpUserInfo userInfo;
	u64 joinDate = 0;
	// SCE_NP_MATCHING2_ROLE_MEMBER or SCE_NP_MATCHING2_ROLE_OWNER.
	u8 role = 0;
};

struct NpRoomMemberDataExternalList {
	std::vector<NpRoomMemberDataExternal> members;
};

// What each notification carries. The comment names the NpNotificationType (sceNp2.h)
// it goes with.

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

// Every field of a host structure, to the log at Info level. A backend calls these with what a
// server sent, before any of it is turned into what the game sees.
void NpPrint(const NpBinAttr &attr);
void NpPrint(const NpUserInfo &user);
void NpPrint(const NpRoomGroup &group);
void NpPrint(const NpRoomMemberDataInternal &member);
void NpPrint(const NpRoomDataInternal &room);
void NpPrint(const NpRoomMemberUpdateInfo &info);
void NpPrint(const NpRoomUpdateInfo &info);
void NpPrint(const NpRoomDataInternalUpdateInfo &info);
void NpPrint(const NpRoomMemberDataInternalUpdateInfo &info);
void NpPrint(const NpRoomMessageInfo &info);
void NpPrint(const NpRoomMessageSend &send);
void NpPrint(const NpUserInfoList &list);
void NpPrint(const NpRoomMemberDataExternalList &list);

// Zeroed PSP memory for `count` of T.
template <typename T>
PSPPointer<T> NpAlloc(u32 count = 1) {
	const u32 bytes = sizeof(T) * count;
	u32 size = bytes;
	const u32 addr = np_memory.Alloc(size);
	if (Memory::IsValidRange(addr, bytes)) {
		Memory::Memset(addr, 0, bytes);
	}
	return PSPPointer<T>::Create(addr);
}

// The rooms we are in and who is in them, as the server last described them. Replies and
// notifications arrive on a backend's thread and the game asks from its own, so everything
// here locks, and what comes out is a copy.
class NpMatching2Cache {
public:
	void clear();

	void AddWorld(const SceNpMatching2World &world);
	bool Exists(SceNpMatching2WorldId worldId);
	void RemoveWorld(SceNpMatching2WorldId worldId);

	// The room as a whole, replacing what was known of it and its members.
	void AddRoom(const NpRoomDataInternal &room);
	// A change to the room's own data. Members it lists are added or replaced; none are removed.
	void UpdateRoom(const NpRoomDataInternal &room);
	void RemoveRoom(SceNpMatching2RoomId roomId);
	bool Exists(SceNpMatching2RoomId roomId);
	std::vector<SceNpMatching2RoomId> RoomIds();
	bool GetRoom(SceNpMatching2RoomId roomId, NpRoomDataInternal *room);
	// 0 if the room is not known.
	SceNpMatching2RoomMemberId GetOwnerId(SceNpMatching2RoomId roomId);

	// The room's signaling options as the server gave them. Kept until the room is removed.
	void SetSignalingOptions(SceNpMatching2RoomId roomId, const SceNpMatching2SignalingOptions &options);
	// False if the room is not known or the server gave none for it.
	bool GetSignalingOptions(SceNpMatching2RoomId roomId, SceNpMatching2SignalingOptions *options);

	// The password of the CreateJoinRoom request on its way, or that it has none.
	void SetPassword(SceNpMatching2SessionPassword password);
	void ClearPassword();
	// Gives the room that request made its password.
	void SavePassword(SceNpMatching2RoomId roomId);
	bool HasPassword(SceNpMatching2RoomId roomId);
	SceNpMatching2SessionPassword GetRoomPassword(SceNpMatching2RoomId roomId);

	// A member who joined, or whose data changed.
	void SetMember(SceNpMatching2RoomId roomId, const NpRoomMemberDataInternal &member);
	void RemoveMember(SceNpMatching2RoomId roomId, SceNpMatching2RoomMemberId memberId);
	bool Exists(SceNpMatching2RoomId roomId, SceNpMatching2RoomMemberId memberId);
	bool GetMember(SceNpMatching2RoomId roomId, SceNpMatching2RoomMemberId memberId, NpRoomMemberDataInternal *member);
	SceNpId GetNpId(SceNpMatching2RoomId roomId, SceNpMatching2RoomMemberId memberId);
	// 0 if that player is not in the room.
	SceNpMatching2RoomMemberId GetMemberId(SceNpMatching2RoomId roomId, const SceNpId &npId);
	// Everyone in the room, lowest member id (the earliest to join) first.
	std::vector<NpRoomMemberDataInternal> GetMembers(SceNpMatching2RoomId roomId);

	// The room's members as a linked array in PSP memory, each with only the attributes whose
	// ids are in attrIds. Returns the array's address (0 for an empty room) and how many.
	u32 CopyMembers(SceNpMatching2RoomId roomId, const std::vector<u16> &attrIds, bool includeOnlineName, bool includeAvatarUrl, u32 *membersNum);

	// Host structures written into PSP memory. What they point to is allocated from np_memory.
	static void CopyBinAttr(const NpBinAttr &h, SceNpMatching2BinAttr *sce);
	static void CopyRoomGroup(const NpRoomGroup &h, SceNpMatching2RoomGroup *sce);
	static void CopyUserInfo(const NpUserInfo &h, SceNpUserInfo2 *sce, bool includeOnlineName, bool includeAvatarUrl);
	// The response to GetUserInfoList, as an address in the game's memory.
	static u32 CopyUserInfoList(const NpUserInfoList &h, bool includeOnlineName, bool includeAvatarUrl);
	// The response to GetRoomMemberDataExternalList, as an address in the game's memory.
	static u32 CopyRoomMemberDataExternalList(const NpRoomMemberDataExternalList &h, bool includeOnlineName, bool includeAvatarUrl);
	// `room` is the room this member is listed in, or invalid for a member on its own. In a room
	// the member's group points into the room's group array.
	static void CopyRoomMember(const NpRoomMemberDataInternal &h, PSPPointer<SceNpMatching2RoomDataInternal> room, PSPPointer<SceNpMatching2RoomMemberDataInternal> sce, bool includeOnlineName, bool includeAvatarUrl);
	// `self` picks out which member is "me".
	static void CopyRoomData(const NpRoomDataInternal &h, PSPPointer<SceNpMatching2RoomDataInternal> sce, const SceNpId *self, bool includeOnlineName, bool includeAvatarUrl);

	// What a notification carries, allocated and written whole. Each returns the address of the
	// PSP structure the game's callback is handed.
	static u32 CopyRoomMemberUpdateInfo(const NpRoomMemberUpdateInfo &h, bool includeOnlineName, bool includeAvatarUrl);
	static u32 CopyRoomUpdateInfo(const NpRoomUpdateInfo &h);
	static u32 CopyRoomDataInternalUpdateInfo(const NpRoomDataInternalUpdateInfo &h, const SceNpId *self, bool includeOnlineName, bool includeAvatarUrl);
	static u32 CopyRoomMemberDataInternalUpdateInfo(const NpRoomMemberDataInternalUpdateInfo &h, bool includeOnlineName, bool includeAvatarUrl);
	static u32 CopyRoomMessageInfo(const NpRoomMessageInfo &h, bool includeOnlineName, bool includeAvatarUrl);

private:
	struct Room {
		NpRoomDataInternal data;
		bool hasPassword = false;
		SceNpMatching2SessionPassword password{};
		bool hasSignalingOptions = false;
		SceNpMatching2SignalingOptions signalingOptions{};
	};

	NpRoomMemberDataInternal *FindMember(Room &room, SceNpMatching2RoomMemberId memberId);

	std::mutex mtx_;
	SceNpMatching2SessionPassword bufpwd_{};
	bool bufHasPwd_ = false;
	std::unordered_map<SceNpMatching2WorldId, SceNpMatching2World> worlds_;
	std::unordered_map<SceNpMatching2RoomId, Room> rooms_;
};
