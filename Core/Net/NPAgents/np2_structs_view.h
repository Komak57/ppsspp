// Written by Tools/np2_structs_gen.py from np2_structs.proto. Do not edit.
#pragma once

#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

#include <pb_decode.h>
#include <pb_encode.h>
#include "np2_structs.pb.h"

namespace np2 {
	struct Bytes {
		const pb_bytes_array_t* p = nullptr;
		explicit operator bool() const { return p != nullptr; }
		const Bytes* operator->() const { return this; }
		uint32_t size() const { return p ? p->size : 0; }
		uint8_t Get(uint32_t i) const { return p->bytes[i]; }
		const uint8_t* data() const { return p ? p->bytes : nullptr; }
		const uint8_t* Data() const { return data(); }
		const uint8_t* begin() const { return data(); }
		const uint8_t* end() const { return data() + size(); }
	};

	struct String {
		const char* p = nullptr;
		explicit operator bool() const { return p != nullptr; }
		const String* operator->() const { return this; }
		const char* c_str() const { return p ? p : ""; }
		size_t size() const { return p ? strlen(p) : 0; }
		size_t Length() const { return size(); }
		size_t length() const { return size(); }
	};

	// A list. Raw is what the decoded struct holds, View what Get() hands out.
	template <typename View, typename Raw>
	struct List {
		const Raw* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const List* operator->() const { return this; }
		uint32_t size() const { return n; }
		View Get(uint32_t i) const { return View{ &p[i] }; }
	};

	// A list of plain numbers.
	template <typename T>
	struct Numbers {
		const T* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const Numbers* operator->() const { return this; }
		uint32_t size() const { return n; }
		T Get(uint32_t i) const { return p[i]; }
		const T* begin() const { return p; }
		const T* end() const { return p + n; }
	};

	// A list of the uint8/uint16 wrapper messages, read as the numbers they hold.
	template <typename Raw>
	struct Wrapped {
		const Raw* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const Wrapped* operator->() const { return this; }
		uint32_t size() const { return n; }
		uint32_t Get(uint32_t i) const { return p[i].value; }
	};

	struct BytesList {
		pb_bytes_array_t* const* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const BytesList* operator->() const { return this; }
		uint32_t size() const { return n; }
		Bytes Get(uint32_t i) const { return Bytes{ p[i] }; }
	};

	struct StringList {
		char* const* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const StringList* operator->() const { return this; }
		uint32_t size() const { return n; }
		String Get(uint32_t i) const { return String{ p[i] }; }
	};

	struct SignalingAddr;
	struct MatchingSignalingInfo;
	struct Matching2SignalingInfo;
	struct BinAttr;
	struct IntAttr;
	struct RoomMemberBinAttrInternal;
	struct BinAttrInternal;
	struct OptParam;
	struct GroupConfig;
	struct UserInfo;
	struct RoomMemberDataInternal;
	struct RoomGroup;
	struct RoomDataInternal;
	struct RoomDataExternal;
	struct IntSearchFilter;
	struct BinSearchFilter;
	struct PresenceOptionData;
	struct RoomGroupPasswordConfig;
	struct SearchRoomRequest;
	struct SearchRoomResponse;
	struct CreateJoinRoomRequest;
	struct CreateRoomResponse;
	struct JoinRoomRequest;
	struct JoinRoomResponse;
	struct LeaveRoomRequest;
	struct GetRoomDataExternalListRequest;
	struct GetRoomDataExternalListResponse;
	struct SetRoomDataExternalRequest;
	struct SetRoomDataInternalRequest;
	struct GetRoomMemberDataInternalRequest;
	struct SetRoomMemberDataInternalRequest;
	struct SetUserInfo;
	struct GetRoomDataInternalRequest;
	struct RoomMemberUpdateInfo;
	struct NotificationUserJoinedRoom;
	struct RoomUpdateInfo;
	struct RoomDataInternalUpdateInfo;
	struct RoomMemberDataInternalUpdateInfo;
	struct GetPingInfoResponse;
	struct SendRoomMessageRequest;
	struct RoomMessageInfo;
	struct MessageDetails;
	struct SendMessageRequest;
	struct BoardInfo;
	struct RecordScoreRequest;
	struct GetScoreRangeRequest;
	struct ScoreNpIdPcId;
	struct GetScoreNpIdRequest;
	struct GetScoreFriendsRequest;
	struct ScoreRankData;
	struct ScoreInfo;
	struct GetScoreResponse;
	struct RecordScoreGameDataRequest;
	struct GetScoreGameDataRequest;
	struct TusUser;
	struct TusVariable;
	struct TusVarResponse;
	struct TusSetMultiSlotVariableRequest;
	struct TusGetMultiSlotVariableRequest;
	struct TusGetMultiUserVariableRequest;
	struct TusGetFriendsVariableRequest;
	struct TusAddAndGetVariableRequest;
	struct TusTryAndSetVariableRequest;
	struct TusDeleteMultiSlotVariableRequest;
	struct TusSetDataRequest;
	struct TusDataStatus;
	struct TusData;
	struct TusDataStatusResponse;
	struct TusGetDataRequest;
	struct TusGetMultiSlotDataStatusRequest;
	struct TusGetMultiUserDataStatusRequest;
	struct TusGetFriendsDataStatusRequest;
	struct TusDeleteMultiSlotDataRequest;
	struct SetPresenceRequest;
	struct MatchingSearchCondition;
	struct MatchingAttr;
	struct CreateRoomGUIRequest;
	struct GUIUserInfo;
	struct MatchingRoomStatus;
	struct GetRoomListGUIRequest;
	struct MatchingRoom;
	struct MatchingRoomList;
	struct MatchingGuiRoomId;
	struct SetRoomSearchFlagGUI;
	struct QuickMatchGUIRequest;
	struct SearchJoinRoomGUIRequest;
	struct MatchingSearchJoinRoomInfo;
	struct RoomMemberDataExternal;
	struct GetRoomMemberDataExternalListResponse;

	struct SignalingAddr {
		const np2_structs_SignalingAddr* m;
		bool present;
		SignalingAddr(const np2_structs_SignalingAddr* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SignalingAddr& Empty() { static const np2_structs_SignalingAddr empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SignalingAddr* operator->() const { return this; }
		Bytes ip() const { return { m->ip }; }
		uint32_t port() const { return m->has_port ? m->port.value : 0; }
	};

	struct MatchingSignalingInfo {
		const np2_structs_MatchingSignalingInfo* m;
		bool present;
		MatchingSignalingInfo(const np2_structs_MatchingSignalingInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_MatchingSignalingInfo& Empty() { static const np2_structs_MatchingSignalingInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const MatchingSignalingInfo* operator->() const { return this; }
		String npid() const { return { m->npid }; }
		inline SignalingAddr addr() const;
	};

	struct Matching2SignalingInfo {
		const np2_structs_Matching2SignalingInfo* m;
		bool present;
		Matching2SignalingInfo(const np2_structs_Matching2SignalingInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_Matching2SignalingInfo& Empty() { static const np2_structs_Matching2SignalingInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const Matching2SignalingInfo* operator->() const { return this; }
		uint32_t member_id() const { return m->has_member_id ? m->member_id.value : 0; }
		inline SignalingAddr addr() const;
	};

	struct BinAttr {
		const np2_structs_BinAttr* m;
		bool present;
		BinAttr(const np2_structs_BinAttr* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_BinAttr& Empty() { static const np2_structs_BinAttr empty{}; return empty; }
		explicit operator bool() const { return present; }
		const BinAttr* operator->() const { return this; }
		uint32_t id() const { return m->has_id ? m->id.value : 0; }
		Bytes data() const { return { m->data }; }
	};

	struct IntAttr {
		const np2_structs_IntAttr* m;
		bool present;
		IntAttr(const np2_structs_IntAttr* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_IntAttr& Empty() { static const np2_structs_IntAttr empty{}; return empty; }
		explicit operator bool() const { return present; }
		const IntAttr* operator->() const { return this; }
		uint32_t id() const { return m->has_id ? m->id.value : 0; }
		uint32_t num() const { return m->num; }
	};

	struct RoomMemberBinAttrInternal {
		const np2_structs_RoomMemberBinAttrInternal* m;
		bool present;
		RoomMemberBinAttrInternal(const np2_structs_RoomMemberBinAttrInternal* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomMemberBinAttrInternal& Empty() { static const np2_structs_RoomMemberBinAttrInternal empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomMemberBinAttrInternal* operator->() const { return this; }
		uint64_t updateDate() const { return m->updateDate; }
		inline BinAttr data() const;
	};

	struct BinAttrInternal {
		const np2_structs_BinAttrInternal* m;
		bool present;
		BinAttrInternal(const np2_structs_BinAttrInternal* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_BinAttrInternal& Empty() { static const np2_structs_BinAttrInternal empty{}; return empty; }
		explicit operator bool() const { return present; }
		const BinAttrInternal* operator->() const { return this; }
		uint64_t updateDate() const { return m->updateDate; }
		uint32_t updateMemberId() const { return m->has_updateMemberId ? m->updateMemberId.value : 0; }
		inline BinAttr data() const;
	};

	struct OptParam {
		const np2_structs_OptParam* m;
		bool present;
		OptParam(const np2_structs_OptParam* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_OptParam& Empty() { static const np2_structs_OptParam empty{}; return empty; }
		explicit operator bool() const { return present; }
		const OptParam* operator->() const { return this; }
		uint32_t type() const { return m->has_type ? m->type.value : 0; }
		uint32_t flag() const { return m->has_flag ? m->flag.value : 0; }
		uint32_t hubMemberId() const { return m->has_hubMemberId ? m->hubMemberId.value : 0; }
	};

	struct GroupConfig {
		const np2_structs_GroupConfig* m;
		bool present;
		GroupConfig(const np2_structs_GroupConfig* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GroupConfig& Empty() { static const np2_structs_GroupConfig empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GroupConfig* operator->() const { return this; }
		uint32_t slotNum() const { return m->slotNum; }
		Bytes label() const { return { m->label }; }
		bool withPassword() const { return m->withPassword; }
	};

	struct UserInfo {
		const np2_structs_UserInfo* m;
		bool present;
		UserInfo(const np2_structs_UserInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_UserInfo& Empty() { static const np2_structs_UserInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const UserInfo* operator->() const { return this; }
		String npId() const { return { m->npId }; }
		String onlineName() const { return { m->onlineName }; }
		String avatarUrl() const { return { m->avatarUrl }; }
	};

	struct RoomMemberDataInternal {
		const np2_structs_RoomMemberDataInternal* m;
		bool present;
		RoomMemberDataInternal(const np2_structs_RoomMemberDataInternal* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomMemberDataInternal& Empty() { static const np2_structs_RoomMemberDataInternal empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomMemberDataInternal* operator->() const { return this; }
		inline UserInfo userInfo() const;
		uint64_t joinDate() const { return m->joinDate; }
		uint32_t memberId() const { return m->memberId; }
		uint32_t teamId() const { return m->has_teamId ? m->teamId.value : 0; }
		inline RoomGroup roomGroup() const;
		uint32_t natType() const { return m->has_natType ? m->natType.value : 0; }
		uint32_t flagAttr() const { return m->flagAttr; }
		inline List<RoomMemberBinAttrInternal, np2_structs_RoomMemberBinAttrInternal> roomMemberBinAttrInternal() const;
	};

	struct RoomGroup {
		const np2_structs_RoomGroup* m;
		bool present;
		RoomGroup(const np2_structs_RoomGroup* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomGroup& Empty() { static const np2_structs_RoomGroup empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomGroup* operator->() const { return this; }
		uint32_t groupId() const { return m->has_groupId ? m->groupId.value : 0; }
		bool withPassword() const { return m->withPassword; }
		Bytes label() const { return { m->label }; }
		uint32_t slotNum() const { return m->slotNum; }
		uint32_t curGroupMemberNum() const { return m->curGroupMemberNum; }
	};

	struct RoomDataInternal {
		const np2_structs_RoomDataInternal* m;
		bool present;
		RoomDataInternal(const np2_structs_RoomDataInternal* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomDataInternal& Empty() { static const np2_structs_RoomDataInternal empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomDataInternal* operator->() const { return this; }
		uint32_t serverId() const { return m->has_serverId ? m->serverId.value : 0; }
		uint32_t worldId() const { return m->worldId; }
		uint64_t lobbyId() const { return m->lobbyId; }
		uint64_t roomId() const { return m->roomId; }
		uint64_t passwordSlotMask() const { return m->passwordSlotMask; }
		uint32_t maxSlot() const { return m->maxSlot; }
		inline List<RoomMemberDataInternal, np2_structs_RoomMemberDataInternal> memberList() const;
		uint32_t ownerId() const { return m->has_ownerId ? m->ownerId.value : 0; }
		inline List<RoomGroup, np2_structs_RoomGroup> roomGroup() const;
		uint32_t flagAttr() const { return m->flagAttr; }
		inline List<BinAttrInternal, np2_structs_BinAttrInternal> roomBinAttrInternal() const;
	};

	struct RoomDataExternal {
		const np2_structs_RoomDataExternal* m;
		bool present;
		RoomDataExternal(const np2_structs_RoomDataExternal* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomDataExternal& Empty() { static const np2_structs_RoomDataExternal empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomDataExternal* operator->() const { return this; }
		uint32_t serverId() const { return m->has_serverId ? m->serverId.value : 0; }
		uint32_t worldId() const { return m->worldId; }
		uint32_t publicSlotNum() const { return m->has_publicSlotNum ? m->publicSlotNum.value : 0; }
		uint32_t privateSlotNum() const { return m->has_privateSlotNum ? m->privateSlotNum.value : 0; }
		uint64_t lobbyId() const { return m->lobbyId; }
		uint64_t roomId() const { return m->roomId; }
		uint32_t openPublicSlotNum() const { return m->has_openPublicSlotNum ? m->openPublicSlotNum.value : 0; }
		uint32_t maxSlot() const { return m->has_maxSlot ? m->maxSlot.value : 0; }
		uint32_t openPrivateSlotNum() const { return m->has_openPrivateSlotNum ? m->openPrivateSlotNum.value : 0; }
		uint32_t curMemberNum() const { return m->has_curMemberNum ? m->curMemberNum.value : 0; }
		uint64_t passwordSlotMask() const { return m->passwordSlotMask; }
		inline UserInfo owner() const;
		inline List<RoomGroup, np2_structs_RoomGroup> roomGroup() const;
		uint32_t flagAttr() const { return m->flagAttr; }
		inline List<IntAttr, np2_structs_IntAttr> roomSearchableIntAttrExternal() const;
		inline List<BinAttr, np2_structs_BinAttr> roomSearchableBinAttrExternal() const;
		inline List<BinAttr, np2_structs_BinAttr> roomBinAttrExternal() const;
	};

	struct IntSearchFilter {
		const np2_structs_IntSearchFilter* m;
		bool present;
		IntSearchFilter(const np2_structs_IntSearchFilter* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_IntSearchFilter& Empty() { static const np2_structs_IntSearchFilter empty{}; return empty; }
		explicit operator bool() const { return present; }
		const IntSearchFilter* operator->() const { return this; }
		uint32_t searchOperator() const { return m->has_searchOperator ? m->searchOperator.value : 0; }
		inline IntAttr attr() const;
	};

	struct BinSearchFilter {
		const np2_structs_BinSearchFilter* m;
		bool present;
		BinSearchFilter(const np2_structs_BinSearchFilter* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_BinSearchFilter& Empty() { static const np2_structs_BinSearchFilter empty{}; return empty; }
		explicit operator bool() const { return present; }
		const BinSearchFilter* operator->() const { return this; }
		uint32_t searchOperator() const { return m->has_searchOperator ? m->searchOperator.value : 0; }
		inline BinAttr attr() const;
	};

	struct PresenceOptionData {
		const np2_structs_PresenceOptionData* m;
		bool present;
		PresenceOptionData(const np2_structs_PresenceOptionData* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_PresenceOptionData& Empty() { static const np2_structs_PresenceOptionData empty{}; return empty; }
		explicit operator bool() const { return present; }
		const PresenceOptionData* operator->() const { return this; }
		Bytes data() const { return { m->data }; }
		uint32_t len() const { return m->len; }
	};

	struct RoomGroupPasswordConfig {
		const np2_structs_RoomGroupPasswordConfig* m;
		bool present;
		RoomGroupPasswordConfig(const np2_structs_RoomGroupPasswordConfig* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomGroupPasswordConfig& Empty() { static const np2_structs_RoomGroupPasswordConfig empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomGroupPasswordConfig* operator->() const { return this; }
		uint32_t groupId() const { return m->has_groupId ? m->groupId.value : 0; }
		bool withPassword() const { return m->withPassword; }
	};

	struct SearchRoomRequest {
		const np2_structs_SearchRoomRequest* m;
		bool present;
		SearchRoomRequest(const np2_structs_SearchRoomRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SearchRoomRequest& Empty() { static const np2_structs_SearchRoomRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SearchRoomRequest* operator->() const { return this; }
		int32_t option() const { return m->option; }
		uint32_t worldId() const { return m->worldId; }
		uint64_t lobbyId() const { return m->lobbyId; }
		uint32_t rangeFilter_startIndex() const { return m->rangeFilter_startIndex; }
		uint32_t rangeFilter_max() const { return m->rangeFilter_max; }
		uint32_t flagFilter() const { return m->flagFilter; }
		uint32_t flagAttr() const { return m->flagAttr; }
		inline List<IntSearchFilter, np2_structs_IntSearchFilter> intFilter() const;
		inline List<BinSearchFilter, np2_structs_BinSearchFilter> binFilter() const;
		Wrapped<np2_structs_uint16> attrId() const { return { m->attrId, m->attrId_count }; }
	};

	struct SearchRoomResponse {
		const np2_structs_SearchRoomResponse* m;
		bool present;
		SearchRoomResponse(const np2_structs_SearchRoomResponse* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SearchRoomResponse& Empty() { static const np2_structs_SearchRoomResponse empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SearchRoomResponse* operator->() const { return this; }
		uint32_t startIndex() const { return m->startIndex; }
		uint32_t total() const { return m->total; }
		inline List<RoomDataExternal, np2_structs_RoomDataExternal> rooms() const;
	};

	struct CreateJoinRoomRequest {
		const np2_structs_CreateJoinRoomRequest* m;
		bool present;
		CreateJoinRoomRequest(const np2_structs_CreateJoinRoomRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_CreateJoinRoomRequest& Empty() { static const np2_structs_CreateJoinRoomRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const CreateJoinRoomRequest* operator->() const { return this; }
		uint32_t worldId() const { return m->worldId; }
		uint64_t lobbyId() const { return m->lobbyId; }
		uint32_t maxSlot() const { return m->maxSlot; }
		uint32_t flagAttr() const { return m->flagAttr; }
		inline List<BinAttr, np2_structs_BinAttr> roomBinAttrInternal() const;
		inline List<IntAttr, np2_structs_IntAttr> roomSearchableIntAttrExternal() const;
		inline List<BinAttr, np2_structs_BinAttr> roomSearchableBinAttrExternal() const;
		inline List<BinAttr, np2_structs_BinAttr> roomBinAttrExternal() const;
		Bytes roomPassword() const { return { m->roomPassword }; }
		inline List<GroupConfig, np2_structs_GroupConfig> groupConfig() const;
		uint64_t passwordSlotMask() const { return m->passwordSlotMask; }
		StringList allowedUser() const { return { m->allowedUser, m->allowedUser_count }; }
		StringList blockedUser() const { return { m->blockedUser, m->blockedUser_count }; }
		Bytes joinRoomGroupLabel() const { return { m->joinRoomGroupLabel }; }
		inline List<BinAttr, np2_structs_BinAttr> roomMemberBinAttrInternal() const;
		uint32_t teamId() const { return m->has_teamId ? m->teamId.value : 0; }
		inline OptParam sigOptParam() const;
	};

	struct CreateRoomResponse {
		const np2_structs_CreateRoomResponse* m;
		bool present;
		CreateRoomResponse(const np2_structs_CreateRoomResponse* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_CreateRoomResponse& Empty() { static const np2_structs_CreateRoomResponse empty{}; return empty; }
		explicit operator bool() const { return present; }
		const CreateRoomResponse* operator->() const { return this; }
		inline RoomDataInternal internal() const;
		inline OptParam opt_param() const;
	};

	struct JoinRoomRequest {
		const np2_structs_JoinRoomRequest* m;
		bool present;
		JoinRoomRequest(const np2_structs_JoinRoomRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_JoinRoomRequest& Empty() { static const np2_structs_JoinRoomRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const JoinRoomRequest* operator->() const { return this; }
		uint64_t roomId() const { return m->roomId; }
		Bytes roomPassword() const { return { m->roomPassword }; }
		Bytes joinRoomGroupLabel() const { return { m->joinRoomGroupLabel }; }
		inline List<BinAttr, np2_structs_BinAttr> roomMemberBinAttrInternal() const;
		inline PresenceOptionData optData() const;
		uint32_t teamId() const { return m->has_teamId ? m->teamId.value : 0; }
	};

	struct JoinRoomResponse {
		const np2_structs_JoinRoomResponse* m;
		bool present;
		JoinRoomResponse(const np2_structs_JoinRoomResponse* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_JoinRoomResponse& Empty() { static const np2_structs_JoinRoomResponse empty{}; return empty; }
		explicit operator bool() const { return present; }
		const JoinRoomResponse* operator->() const { return this; }
		inline RoomDataInternal room_data() const;
		inline List<Matching2SignalingInfo, np2_structs_Matching2SignalingInfo> signaling_data() const;
		inline OptParam opt_param() const;
	};

	struct LeaveRoomRequest {
		const np2_structs_LeaveRoomRequest* m;
		bool present;
		LeaveRoomRequest(const np2_structs_LeaveRoomRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_LeaveRoomRequest& Empty() { static const np2_structs_LeaveRoomRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const LeaveRoomRequest* operator->() const { return this; }
		uint64_t roomId() const { return m->roomId; }
		inline PresenceOptionData optData() const;
	};

	struct GetRoomDataExternalListRequest {
		const np2_structs_GetRoomDataExternalListRequest* m;
		bool present;
		GetRoomDataExternalListRequest(const np2_structs_GetRoomDataExternalListRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetRoomDataExternalListRequest& Empty() { static const np2_structs_GetRoomDataExternalListRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetRoomDataExternalListRequest* operator->() const { return this; }
		Numbers<uint64_t> roomIds() const { return { m->roomIds, m->roomIds_count }; }
		Wrapped<np2_structs_uint16> attrIds() const { return { m->attrIds, m->attrIds_count }; }
	};

	struct GetRoomDataExternalListResponse {
		const np2_structs_GetRoomDataExternalListResponse* m;
		bool present;
		GetRoomDataExternalListResponse(const np2_structs_GetRoomDataExternalListResponse* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetRoomDataExternalListResponse& Empty() { static const np2_structs_GetRoomDataExternalListResponse empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetRoomDataExternalListResponse* operator->() const { return this; }
		inline List<RoomDataExternal, np2_structs_RoomDataExternal> rooms() const;
	};

	struct SetRoomDataExternalRequest {
		const np2_structs_SetRoomDataExternalRequest* m;
		bool present;
		SetRoomDataExternalRequest(const np2_structs_SetRoomDataExternalRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SetRoomDataExternalRequest& Empty() { static const np2_structs_SetRoomDataExternalRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SetRoomDataExternalRequest* operator->() const { return this; }
		uint64_t roomId() const { return m->roomId; }
		inline List<IntAttr, np2_structs_IntAttr> roomSearchableIntAttrExternal() const;
		inline List<BinAttr, np2_structs_BinAttr> roomSearchableBinAttrExternal() const;
		inline List<BinAttr, np2_structs_BinAttr> roomBinAttrExternal() const;
	};

	struct SetRoomDataInternalRequest {
		const np2_structs_SetRoomDataInternalRequest* m;
		bool present;
		SetRoomDataInternalRequest(const np2_structs_SetRoomDataInternalRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SetRoomDataInternalRequest& Empty() { static const np2_structs_SetRoomDataInternalRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SetRoomDataInternalRequest* operator->() const { return this; }
		uint64_t roomId() const { return m->roomId; }
		uint32_t flagFilter() const { return m->flagFilter; }
		uint32_t flagAttr() const { return m->flagAttr; }
		inline List<BinAttr, np2_structs_BinAttr> roomBinAttrInternal() const;
		inline List<RoomGroupPasswordConfig, np2_structs_RoomGroupPasswordConfig> passwordConfig() const;
		Numbers<uint64_t> passwordSlotMask() const { return { m->passwordSlotMask, m->passwordSlotMask_count }; }
		Wrapped<np2_structs_uint16> ownerPrivilegeRank() const { return { m->ownerPrivilegeRank, m->ownerPrivilegeRank_count }; }
	};

	struct GetRoomMemberDataInternalRequest {
		const np2_structs_GetRoomMemberDataInternalRequest* m;
		bool present;
		GetRoomMemberDataInternalRequest(const np2_structs_GetRoomMemberDataInternalRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetRoomMemberDataInternalRequest& Empty() { static const np2_structs_GetRoomMemberDataInternalRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetRoomMemberDataInternalRequest* operator->() const { return this; }
		uint64_t roomId() const { return m->roomId; }
		uint32_t memberId() const { return m->has_memberId ? m->memberId.value : 0; }
		Wrapped<np2_structs_uint16> attrId() const { return { m->attrId, m->attrId_count }; }
	};

	struct SetRoomMemberDataInternalRequest {
		const np2_structs_SetRoomMemberDataInternalRequest* m;
		bool present;
		SetRoomMemberDataInternalRequest(const np2_structs_SetRoomMemberDataInternalRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SetRoomMemberDataInternalRequest& Empty() { static const np2_structs_SetRoomMemberDataInternalRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SetRoomMemberDataInternalRequest* operator->() const { return this; }
		uint64_t roomId() const { return m->roomId; }
		uint32_t memberId() const { return m->has_memberId ? m->memberId.value : 0; }
		uint32_t teamId() const { return m->has_teamId ? m->teamId.value : 0; }
		inline List<BinAttr, np2_structs_BinAttr> roomMemberBinAttrInternal() const;
	};

	struct SetUserInfo {
		const np2_structs_SetUserInfo* m;
		bool present;
		SetUserInfo(const np2_structs_SetUserInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SetUserInfo& Empty() { static const np2_structs_SetUserInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SetUserInfo* operator->() const { return this; }
		uint32_t serverId() const { return m->has_serverId ? m->serverId.value : 0; }
		inline List<BinAttr, np2_structs_BinAttr> userBinAttr() const;
	};

	struct GetRoomDataInternalRequest {
		const np2_structs_GetRoomDataInternalRequest* m;
		bool present;
		GetRoomDataInternalRequest(const np2_structs_GetRoomDataInternalRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetRoomDataInternalRequest& Empty() { static const np2_structs_GetRoomDataInternalRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetRoomDataInternalRequest* operator->() const { return this; }
		uint64_t roomId() const { return m->roomId; }
		Wrapped<np2_structs_uint16> attrId() const { return { m->attrId, m->attrId_count }; }
	};

	struct RoomMemberUpdateInfo {
		const np2_structs_RoomMemberUpdateInfo* m;
		bool present;
		RoomMemberUpdateInfo(const np2_structs_RoomMemberUpdateInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomMemberUpdateInfo& Empty() { static const np2_structs_RoomMemberUpdateInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomMemberUpdateInfo* operator->() const { return this; }
		inline RoomMemberDataInternal roomMemberDataInternal() const;
		uint32_t eventCause() const { return m->has_eventCause ? m->eventCause.value : 0; }
		inline PresenceOptionData optData() const;
	};

	struct NotificationUserJoinedRoom {
		const np2_structs_NotificationUserJoinedRoom* m;
		bool present;
		NotificationUserJoinedRoom(const np2_structs_NotificationUserJoinedRoom* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_NotificationUserJoinedRoom& Empty() { static const np2_structs_NotificationUserJoinedRoom empty{}; return empty; }
		explicit operator bool() const { return present; }
		const NotificationUserJoinedRoom* operator->() const { return this; }
		uint64_t room_id() const { return m->room_id; }
		inline RoomMemberUpdateInfo update_info() const;
		inline SignalingAddr signaling() const;
	};

	struct RoomUpdateInfo {
		const np2_structs_RoomUpdateInfo* m;
		bool present;
		RoomUpdateInfo(const np2_structs_RoomUpdateInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomUpdateInfo& Empty() { static const np2_structs_RoomUpdateInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomUpdateInfo* operator->() const { return this; }
		uint32_t eventCause() const { return m->has_eventCause ? m->eventCause.value : 0; }
		int32_t errorCode() const { return m->errorCode; }
		inline PresenceOptionData optData() const;
	};

	struct RoomDataInternalUpdateInfo {
		const np2_structs_RoomDataInternalUpdateInfo* m;
		bool present;
		RoomDataInternalUpdateInfo(const np2_structs_RoomDataInternalUpdateInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomDataInternalUpdateInfo& Empty() { static const np2_structs_RoomDataInternalUpdateInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomDataInternalUpdateInfo* operator->() const { return this; }
		inline RoomDataInternal newRoomDataInternal() const;
		uint32_t prevFlagAttr() const { return m->prevFlagAttr; }
		uint64_t prevRoomPasswordSlotMask() const { return m->prevRoomPasswordSlotMask; }
		Bytes newRoomGroup() const { return { m->newRoomGroup }; }
		Wrapped<np2_structs_uint16> newRoomBinAttrInternal() const { return { m->newRoomBinAttrInternal, m->newRoomBinAttrInternal_count }; }
	};

	struct RoomMemberDataInternalUpdateInfo {
		const np2_structs_RoomMemberDataInternalUpdateInfo* m;
		bool present;
		RoomMemberDataInternalUpdateInfo(const np2_structs_RoomMemberDataInternalUpdateInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomMemberDataInternalUpdateInfo& Empty() { static const np2_structs_RoomMemberDataInternalUpdateInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomMemberDataInternalUpdateInfo* operator->() const { return this; }
		inline RoomMemberDataInternal newRoomMemberDataInternal() const;
		uint32_t prevFlagAttr() const { return m->prevFlagAttr; }
		uint32_t prevTeamId() const { return m->has_prevTeamId ? m->prevTeamId.value : 0; }
		Wrapped<np2_structs_uint16> newRoomMemberBinAttrInternal() const { return { m->newRoomMemberBinAttrInternal, m->newRoomMemberBinAttrInternal_count }; }
	};

	struct GetPingInfoResponse {
		const np2_structs_GetPingInfoResponse* m;
		bool present;
		GetPingInfoResponse(const np2_structs_GetPingInfoResponse* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetPingInfoResponse& Empty() { static const np2_structs_GetPingInfoResponse empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetPingInfoResponse* operator->() const { return this; }
		uint32_t serverId() const { return m->has_serverId ? m->serverId.value : 0; }
		uint32_t worldId() const { return m->worldId; }
		uint64_t roomId() const { return m->roomId; }
		uint32_t rtt() const { return m->rtt; }
	};

	struct SendRoomMessageRequest {
		const np2_structs_SendRoomMessageRequest* m;
		bool present;
		SendRoomMessageRequest(const np2_structs_SendRoomMessageRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SendRoomMessageRequest& Empty() { static const np2_structs_SendRoomMessageRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SendRoomMessageRequest* operator->() const { return this; }
		uint64_t roomId() const { return m->roomId; }
		uint32_t castType() const { return m->has_castType ? m->castType.value : 0; }
		Wrapped<np2_structs_uint16> dst() const { return { m->dst, m->dst_count }; }
		Bytes msg() const { return { m->msg }; }
		uint32_t option() const { return m->has_option ? m->option.value : 0; }
	};

	struct RoomMessageInfo {
		const np2_structs_RoomMessageInfo* m;
		bool present;
		RoomMessageInfo(const np2_structs_RoomMessageInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomMessageInfo& Empty() { static const np2_structs_RoomMessageInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomMessageInfo* operator->() const { return this; }
		bool filtered() const { return m->filtered; }
		uint32_t castType() const { return m->has_castType ? m->castType.value : 0; }
		Wrapped<np2_structs_uint16> dst() const { return { m->dst, m->dst_count }; }
		inline UserInfo srcMember() const;
		Bytes msg() const { return { m->msg }; }
	};

	struct MessageDetails {
		const np2_structs_MessageDetails* m;
		bool present;
		MessageDetails(const np2_structs_MessageDetails* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_MessageDetails& Empty() { static const np2_structs_MessageDetails empty{}; return empty; }
		explicit operator bool() const { return present; }
		const MessageDetails* operator->() const { return this; }
		String communicationId() const { return { m->communicationId }; }
		uint64_t msgId() const { return m->msgId; }
		uint32_t mainType() const { return m->has_mainType ? m->mainType.value : 0; }
		uint32_t subType() const { return m->has_subType ? m->subType.value : 0; }
		uint32_t msgFeatures() const { return m->msgFeatures; }
		String subject() const { return { m->subject }; }
		String body() const { return { m->body }; }
		Bytes data() const { return { m->data }; }
	};

	struct SendMessageRequest {
		const np2_structs_SendMessageRequest* m;
		bool present;
		SendMessageRequest(const np2_structs_SendMessageRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SendMessageRequest& Empty() { static const np2_structs_SendMessageRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SendMessageRequest* operator->() const { return this; }
		Bytes message() const { return { m->message }; }
		StringList npids() const { return { m->npids, m->npids_count }; }
	};

	struct BoardInfo {
		const np2_structs_BoardInfo* m;
		bool present;
		BoardInfo(const np2_structs_BoardInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_BoardInfo& Empty() { static const np2_structs_BoardInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const BoardInfo* operator->() const { return this; }
		uint32_t rankLimit() const { return m->rankLimit; }
		uint32_t updateMode() const { return m->updateMode; }
		uint32_t sortMode() const { return m->sortMode; }
		uint32_t uploadNumLimit() const { return m->uploadNumLimit; }
		uint32_t uploadSizeLimit() const { return m->uploadSizeLimit; }
	};

	struct RecordScoreRequest {
		const np2_structs_RecordScoreRequest* m;
		bool present;
		RecordScoreRequest(const np2_structs_RecordScoreRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RecordScoreRequest& Empty() { static const np2_structs_RecordScoreRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RecordScoreRequest* operator->() const { return this; }
		uint32_t boardId() const { return m->boardId; }
		int32_t pcId() const { return m->pcId; }
		int64_t score() const { return m->score; }
		String comment() const { return { m->comment }; }
		Bytes data() const { return { m->data }; }
	};

	struct GetScoreRangeRequest {
		const np2_structs_GetScoreRangeRequest* m;
		bool present;
		GetScoreRangeRequest(const np2_structs_GetScoreRangeRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetScoreRangeRequest& Empty() { static const np2_structs_GetScoreRangeRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetScoreRangeRequest* operator->() const { return this; }
		uint32_t boardId() const { return m->boardId; }
		uint32_t startRank() const { return m->startRank; }
		uint32_t numRanks() const { return m->numRanks; }
		bool withComment() const { return m->withComment; }
		bool withGameInfo() const { return m->withGameInfo; }
	};

	struct ScoreNpIdPcId {
		const np2_structs_ScoreNpIdPcId* m;
		bool present;
		ScoreNpIdPcId(const np2_structs_ScoreNpIdPcId* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_ScoreNpIdPcId& Empty() { static const np2_structs_ScoreNpIdPcId empty{}; return empty; }
		explicit operator bool() const { return present; }
		const ScoreNpIdPcId* operator->() const { return this; }
		String npid() const { return { m->npid }; }
		int32_t pcId() const { return m->pcId; }
	};

	struct GetScoreNpIdRequest {
		const np2_structs_GetScoreNpIdRequest* m;
		bool present;
		GetScoreNpIdRequest(const np2_structs_GetScoreNpIdRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetScoreNpIdRequest& Empty() { static const np2_structs_GetScoreNpIdRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetScoreNpIdRequest* operator->() const { return this; }
		uint32_t boardId() const { return m->boardId; }
		inline List<ScoreNpIdPcId, np2_structs_ScoreNpIdPcId> npids() const;
		bool withComment() const { return m->withComment; }
		bool withGameInfo() const { return m->withGameInfo; }
	};

	struct GetScoreFriendsRequest {
		const np2_structs_GetScoreFriendsRequest* m;
		bool present;
		GetScoreFriendsRequest(const np2_structs_GetScoreFriendsRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetScoreFriendsRequest& Empty() { static const np2_structs_GetScoreFriendsRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetScoreFriendsRequest* operator->() const { return this; }
		uint32_t boardId() const { return m->boardId; }
		bool include_self() const { return m->include_self; }
		uint32_t max() const { return m->max; }
		bool withComment() const { return m->withComment; }
		bool withGameInfo() const { return m->withGameInfo; }
	};

	struct ScoreRankData {
		const np2_structs_ScoreRankData* m;
		bool present;
		ScoreRankData(const np2_structs_ScoreRankData* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_ScoreRankData& Empty() { static const np2_structs_ScoreRankData empty{}; return empty; }
		explicit operator bool() const { return present; }
		const ScoreRankData* operator->() const { return this; }
		String npId() const { return { m->npId }; }
		String onlineName() const { return { m->onlineName }; }
		int32_t pcId() const { return m->pcId; }
		uint32_t rank() const { return m->rank; }
		int64_t score() const { return m->score; }
		bool hasGameData() const { return m->hasGameData; }
		uint64_t recordDate() const { return m->recordDate; }
	};

	struct ScoreInfo {
		const np2_structs_ScoreInfo* m;
		bool present;
		ScoreInfo(const np2_structs_ScoreInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_ScoreInfo& Empty() { static const np2_structs_ScoreInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const ScoreInfo* operator->() const { return this; }
		Bytes data() const { return { m->data }; }
	};

	struct GetScoreResponse {
		const np2_structs_GetScoreResponse* m;
		bool present;
		GetScoreResponse(const np2_structs_GetScoreResponse* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetScoreResponse& Empty() { static const np2_structs_GetScoreResponse empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetScoreResponse* operator->() const { return this; }
		inline List<ScoreRankData, np2_structs_ScoreRankData> rankArray() const;
		StringList commentArray() const { return { m->commentArray, m->commentArray_count }; }
		inline List<ScoreInfo, np2_structs_ScoreInfo> infoArray() const;
		uint64_t lastSortDate() const { return m->lastSortDate; }
		uint32_t totalRecord() const { return m->totalRecord; }
	};

	struct RecordScoreGameDataRequest {
		const np2_structs_RecordScoreGameDataRequest* m;
		bool present;
		RecordScoreGameDataRequest(const np2_structs_RecordScoreGameDataRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RecordScoreGameDataRequest& Empty() { static const np2_structs_RecordScoreGameDataRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RecordScoreGameDataRequest* operator->() const { return this; }
		uint32_t boardId() const { return m->boardId; }
		int32_t pcId() const { return m->pcId; }
		int64_t score() const { return m->score; }
	};

	struct GetScoreGameDataRequest {
		const np2_structs_GetScoreGameDataRequest* m;
		bool present;
		GetScoreGameDataRequest(const np2_structs_GetScoreGameDataRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetScoreGameDataRequest& Empty() { static const np2_structs_GetScoreGameDataRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetScoreGameDataRequest* operator->() const { return this; }
		uint32_t boardId() const { return m->boardId; }
		String npId() const { return { m->npId }; }
		int32_t pcId() const { return m->pcId; }
	};

	struct TusUser {
		const np2_structs_TusUser* m;
		bool present;
		TusUser(const np2_structs_TusUser* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusUser& Empty() { static const np2_structs_TusUser empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusUser* operator->() const { return this; }
		bool vuser() const { return m->vuser; }
		String npid() const { return { m->npid }; }
	};

	struct TusVariable {
		const np2_structs_TusVariable* m;
		bool present;
		TusVariable(const np2_structs_TusVariable* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusVariable& Empty() { static const np2_structs_TusVariable empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusVariable* operator->() const { return this; }
		String ownerId() const { return { m->ownerId }; }
		bool hasData() const { return m->hasData; }
		uint64_t lastChangedDate() const { return m->lastChangedDate; }
		String lastChangedAuthorId() const { return { m->lastChangedAuthorId }; }
		int64_t variable() const { return m->variable; }
		int64_t oldVariable() const { return m->oldVariable; }
	};

	struct TusVarResponse {
		const np2_structs_TusVarResponse* m;
		bool present;
		TusVarResponse(const np2_structs_TusVarResponse* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusVarResponse& Empty() { static const np2_structs_TusVarResponse empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusVarResponse* operator->() const { return this; }
		inline List<TusVariable, np2_structs_TusVariable> vars() const;
	};

	struct TusSetMultiSlotVariableRequest {
		const np2_structs_TusSetMultiSlotVariableRequest* m;
		bool present;
		TusSetMultiSlotVariableRequest(const np2_structs_TusSetMultiSlotVariableRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusSetMultiSlotVariableRequest& Empty() { static const np2_structs_TusSetMultiSlotVariableRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusSetMultiSlotVariableRequest* operator->() const { return this; }
		inline TusUser user() const;
		Numbers<int32_t> slotIdArray() const { return { m->slotIdArray, m->slotIdArray_count }; }
		Numbers<int64_t> variableArray() const { return { m->variableArray, m->variableArray_count }; }
	};

	struct TusGetMultiSlotVariableRequest {
		const np2_structs_TusGetMultiSlotVariableRequest* m;
		bool present;
		TusGetMultiSlotVariableRequest(const np2_structs_TusGetMultiSlotVariableRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusGetMultiSlotVariableRequest& Empty() { static const np2_structs_TusGetMultiSlotVariableRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusGetMultiSlotVariableRequest* operator->() const { return this; }
		inline TusUser user() const;
		Numbers<int32_t> slotIdArray() const { return { m->slotIdArray, m->slotIdArray_count }; }
	};

	struct TusGetMultiUserVariableRequest {
		const np2_structs_TusGetMultiUserVariableRequest* m;
		bool present;
		TusGetMultiUserVariableRequest(const np2_structs_TusGetMultiUserVariableRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusGetMultiUserVariableRequest& Empty() { static const np2_structs_TusGetMultiUserVariableRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusGetMultiUserVariableRequest* operator->() const { return this; }
		inline List<TusUser, np2_structs_TusUser> users() const;
		int32_t slotId() const { return m->slotId; }
	};

	struct TusGetFriendsVariableRequest {
		const np2_structs_TusGetFriendsVariableRequest* m;
		bool present;
		TusGetFriendsVariableRequest(const np2_structs_TusGetFriendsVariableRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusGetFriendsVariableRequest& Empty() { static const np2_structs_TusGetFriendsVariableRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusGetFriendsVariableRequest* operator->() const { return this; }
		int32_t slotId() const { return m->slotId; }
		bool includeSelf() const { return m->includeSelf; }
		int32_t sortType() const { return m->sortType; }
		uint32_t arrayNum() const { return m->arrayNum; }
	};

	struct TusAddAndGetVariableRequest {
		const np2_structs_TusAddAndGetVariableRequest* m;
		bool present;
		TusAddAndGetVariableRequest(const np2_structs_TusAddAndGetVariableRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusAddAndGetVariableRequest& Empty() { static const np2_structs_TusAddAndGetVariableRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusAddAndGetVariableRequest* operator->() const { return this; }
		inline TusUser user() const;
		int32_t slotId() const { return m->slotId; }
		int64_t inVariable() const { return m->inVariable; }
		Numbers<uint64_t> isLastChangedDate() const { return { m->isLastChangedDate, m->isLastChangedDate_count }; }
		String isLastChangedAuthorId() const { return { m->isLastChangedAuthorId }; }
	};

	struct TusTryAndSetVariableRequest {
		const np2_structs_TusTryAndSetVariableRequest* m;
		bool present;
		TusTryAndSetVariableRequest(const np2_structs_TusTryAndSetVariableRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusTryAndSetVariableRequest& Empty() { static const np2_structs_TusTryAndSetVariableRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusTryAndSetVariableRequest* operator->() const { return this; }
		inline TusUser user() const;
		int32_t slotId() const { return m->slotId; }
		int32_t opeType() const { return m->opeType; }
		int64_t variable() const { return m->variable; }
		Numbers<uint64_t> isLastChangedDate() const { return { m->isLastChangedDate, m->isLastChangedDate_count }; }
		String isLastChangedAuthorId() const { return { m->isLastChangedAuthorId }; }
		Numbers<int64_t> compareValue() const { return { m->compareValue, m->compareValue_count }; }
	};

	struct TusDeleteMultiSlotVariableRequest {
		const np2_structs_TusDeleteMultiSlotVariableRequest* m;
		bool present;
		TusDeleteMultiSlotVariableRequest(const np2_structs_TusDeleteMultiSlotVariableRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusDeleteMultiSlotVariableRequest& Empty() { static const np2_structs_TusDeleteMultiSlotVariableRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusDeleteMultiSlotVariableRequest* operator->() const { return this; }
		inline TusUser user() const;
		Numbers<int32_t> slotIdArray() const { return { m->slotIdArray, m->slotIdArray_count }; }
	};

	struct TusSetDataRequest {
		const np2_structs_TusSetDataRequest* m;
		bool present;
		TusSetDataRequest(const np2_structs_TusSetDataRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusSetDataRequest& Empty() { static const np2_structs_TusSetDataRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusSetDataRequest* operator->() const { return this; }
		inline TusUser user() const;
		int32_t slotId() const { return m->slotId; }
		Bytes data() const { return { m->data }; }
		Bytes info() const { return { m->info }; }
		Numbers<uint64_t> isLastChangedDate() const { return { m->isLastChangedDate, m->isLastChangedDate_count }; }
		String isLastChangedAuthorId() const { return { m->isLastChangedAuthorId }; }
	};

	struct TusDataStatus {
		const np2_structs_TusDataStatus* m;
		bool present;
		TusDataStatus(const np2_structs_TusDataStatus* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusDataStatus& Empty() { static const np2_structs_TusDataStatus empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusDataStatus* operator->() const { return this; }
		String ownerId() const { return { m->ownerId }; }
		bool hasData() const { return m->hasData; }
		uint64_t lastChangedDate() const { return m->lastChangedDate; }
		String lastChangedAuthorId() const { return { m->lastChangedAuthorId }; }
		Bytes info() const { return { m->info }; }
	};

	struct TusData {
		const np2_structs_TusData* m;
		bool present;
		TusData(const np2_structs_TusData* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusData& Empty() { static const np2_structs_TusData empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusData* operator->() const { return this; }
		inline TusDataStatus status() const;
		Bytes data() const { return { m->data }; }
	};

	struct TusDataStatusResponse {
		const np2_structs_TusDataStatusResponse* m;
		bool present;
		TusDataStatusResponse(const np2_structs_TusDataStatusResponse* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusDataStatusResponse& Empty() { static const np2_structs_TusDataStatusResponse empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusDataStatusResponse* operator->() const { return this; }
		inline List<TusDataStatus, np2_structs_TusDataStatus> status() const;
	};

	struct TusGetDataRequest {
		const np2_structs_TusGetDataRequest* m;
		bool present;
		TusGetDataRequest(const np2_structs_TusGetDataRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusGetDataRequest& Empty() { static const np2_structs_TusGetDataRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusGetDataRequest* operator->() const { return this; }
		inline TusUser user() const;
		int32_t slotId() const { return m->slotId; }
	};

	struct TusGetMultiSlotDataStatusRequest {
		const np2_structs_TusGetMultiSlotDataStatusRequest* m;
		bool present;
		TusGetMultiSlotDataStatusRequest(const np2_structs_TusGetMultiSlotDataStatusRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusGetMultiSlotDataStatusRequest& Empty() { static const np2_structs_TusGetMultiSlotDataStatusRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusGetMultiSlotDataStatusRequest* operator->() const { return this; }
		inline TusUser user() const;
		Numbers<int32_t> slotIdArray() const { return { m->slotIdArray, m->slotIdArray_count }; }
	};

	struct TusGetMultiUserDataStatusRequest {
		const np2_structs_TusGetMultiUserDataStatusRequest* m;
		bool present;
		TusGetMultiUserDataStatusRequest(const np2_structs_TusGetMultiUserDataStatusRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusGetMultiUserDataStatusRequest& Empty() { static const np2_structs_TusGetMultiUserDataStatusRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusGetMultiUserDataStatusRequest* operator->() const { return this; }
		inline List<TusUser, np2_structs_TusUser> users() const;
		int32_t slotId() const { return m->slotId; }
	};

	struct TusGetFriendsDataStatusRequest {
		const np2_structs_TusGetFriendsDataStatusRequest* m;
		bool present;
		TusGetFriendsDataStatusRequest(const np2_structs_TusGetFriendsDataStatusRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusGetFriendsDataStatusRequest& Empty() { static const np2_structs_TusGetFriendsDataStatusRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusGetFriendsDataStatusRequest* operator->() const { return this; }
		int32_t slotId() const { return m->slotId; }
		bool includeSelf() const { return m->includeSelf; }
		int32_t sortType() const { return m->sortType; }
		uint32_t arrayNum() const { return m->arrayNum; }
	};

	struct TusDeleteMultiSlotDataRequest {
		const np2_structs_TusDeleteMultiSlotDataRequest* m;
		bool present;
		TusDeleteMultiSlotDataRequest(const np2_structs_TusDeleteMultiSlotDataRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_TusDeleteMultiSlotDataRequest& Empty() { static const np2_structs_TusDeleteMultiSlotDataRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const TusDeleteMultiSlotDataRequest* operator->() const { return this; }
		inline TusUser user() const;
		Numbers<int32_t> slotIdArray() const { return { m->slotIdArray, m->slotIdArray_count }; }
	};

	struct SetPresenceRequest {
		const np2_structs_SetPresenceRequest* m;
		bool present;
		SetPresenceRequest(const np2_structs_SetPresenceRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SetPresenceRequest& Empty() { static const np2_structs_SetPresenceRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SetPresenceRequest* operator->() const { return this; }
		String title() const { return { m->title }; }
		String status() const { return { m->status }; }
		String comment() const { return { m->comment }; }
		Bytes data() const { return { m->data }; }
	};

	struct MatchingSearchCondition {
		const np2_structs_MatchingSearchCondition* m;
		bool present;
		MatchingSearchCondition(const np2_structs_MatchingSearchCondition* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_MatchingSearchCondition& Empty() { static const np2_structs_MatchingSearchCondition empty{}; return empty; }
		explicit operator bool() const { return present; }
		const MatchingSearchCondition* operator->() const { return this; }
		uint32_t attr_type() const { return m->attr_type; }
		uint32_t attr_id() const { return m->attr_id; }
		uint32_t comp_op() const { return m->comp_op; }
		uint32_t comp_value() const { return m->comp_value; }
	};

	struct MatchingAttr {
		const np2_structs_MatchingAttr* m;
		bool present;
		MatchingAttr(const np2_structs_MatchingAttr* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_MatchingAttr& Empty() { static const np2_structs_MatchingAttr empty{}; return empty; }
		explicit operator bool() const { return present; }
		const MatchingAttr* operator->() const { return this; }
		uint32_t attr_type() const { return m->attr_type; }
		uint32_t attr_id() const { return m->attr_id; }
		uint32_t num() const { return m->num; }
		Bytes data() const { return { m->data }; }
	};

	struct CreateRoomGUIRequest {
		const np2_structs_CreateRoomGUIRequest* m;
		bool present;
		CreateRoomGUIRequest(const np2_structs_CreateRoomGUIRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_CreateRoomGUIRequest& Empty() { static const np2_structs_CreateRoomGUIRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const CreateRoomGUIRequest* operator->() const { return this; }
		uint32_t total_slots() const { return m->total_slots; }
		uint32_t private_slots() const { return m->private_slots; }
		bool privilege_grant() const { return m->privilege_grant; }
		bool stealth() const { return m->stealth; }
		inline List<MatchingAttr, np2_structs_MatchingAttr> game_attrs() const;
	};

	struct GUIUserInfo {
		const np2_structs_GUIUserInfo* m;
		bool present;
		GUIUserInfo(const np2_structs_GUIUserInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GUIUserInfo& Empty() { static const np2_structs_GUIUserInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GUIUserInfo* operator->() const { return this; }
		inline UserInfo info() const;
		bool owner() const { return m->owner; }
	};

	struct MatchingRoomStatus {
		const np2_structs_MatchingRoomStatus* m;
		bool present;
		MatchingRoomStatus(const np2_structs_MatchingRoomStatus* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_MatchingRoomStatus& Empty() { static const np2_structs_MatchingRoomStatus empty{}; return empty; }
		explicit operator bool() const { return present; }
		const MatchingRoomStatus* operator->() const { return this; }
		Bytes id() const { return { m->id }; }
		inline List<GUIUserInfo, np2_structs_GUIUserInfo> members() const;
		String kick_actor() const { return { m->kick_actor }; }
		Bytes opt() const { return { m->opt }; }
	};

	struct GetRoomListGUIRequest {
		const np2_structs_GetRoomListGUIRequest* m;
		bool present;
		GetRoomListGUIRequest(const np2_structs_GetRoomListGUIRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetRoomListGUIRequest& Empty() { static const np2_structs_GetRoomListGUIRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetRoomListGUIRequest* operator->() const { return this; }
		uint32_t range_start() const { return m->range_start; }
		uint32_t range_max() const { return m->range_max; }
		inline List<MatchingSearchCondition, np2_structs_MatchingSearchCondition> conds() const;
		inline List<MatchingAttr, np2_structs_MatchingAttr> attrs() const;
	};

	struct MatchingRoom {
		const np2_structs_MatchingRoom* m;
		bool present;
		MatchingRoom(const np2_structs_MatchingRoom* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_MatchingRoom& Empty() { static const np2_structs_MatchingRoom empty{}; return empty; }
		explicit operator bool() const { return present; }
		const MatchingRoom* operator->() const { return this; }
		Bytes id() const { return { m->id }; }
		inline List<MatchingAttr, np2_structs_MatchingAttr> attr() const;
	};

	struct MatchingRoomList {
		const np2_structs_MatchingRoomList* m;
		bool present;
		MatchingRoomList(const np2_structs_MatchingRoomList* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_MatchingRoomList& Empty() { static const np2_structs_MatchingRoomList empty{}; return empty; }
		explicit operator bool() const { return present; }
		const MatchingRoomList* operator->() const { return this; }
		uint32_t start() const { return m->start; }
		uint32_t total() const { return m->total; }
		inline List<MatchingRoom, np2_structs_MatchingRoom> rooms() const;
	};

	struct MatchingGuiRoomId {
		const np2_structs_MatchingGuiRoomId* m;
		bool present;
		MatchingGuiRoomId(const np2_structs_MatchingGuiRoomId* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_MatchingGuiRoomId& Empty() { static const np2_structs_MatchingGuiRoomId empty{}; return empty; }
		explicit operator bool() const { return present; }
		const MatchingGuiRoomId* operator->() const { return this; }
		Bytes id() const { return { m->id }; }
	};

	struct SetRoomSearchFlagGUI {
		const np2_structs_SetRoomSearchFlagGUI* m;
		bool present;
		SetRoomSearchFlagGUI(const np2_structs_SetRoomSearchFlagGUI* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SetRoomSearchFlagGUI& Empty() { static const np2_structs_SetRoomSearchFlagGUI empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SetRoomSearchFlagGUI* operator->() const { return this; }
		Bytes roomid() const { return { m->roomid }; }
		bool stealth() const { return m->stealth; }
	};

	struct QuickMatchGUIRequest {
		const np2_structs_QuickMatchGUIRequest* m;
		bool present;
		QuickMatchGUIRequest(const np2_structs_QuickMatchGUIRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_QuickMatchGUIRequest& Empty() { static const np2_structs_QuickMatchGUIRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const QuickMatchGUIRequest* operator->() const { return this; }
		inline List<MatchingSearchCondition, np2_structs_MatchingSearchCondition> conds() const;
		uint32_t available_num() const { return m->available_num; }
	};

	struct SearchJoinRoomGUIRequest {
		const np2_structs_SearchJoinRoomGUIRequest* m;
		bool present;
		SearchJoinRoomGUIRequest(const np2_structs_SearchJoinRoomGUIRequest* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_SearchJoinRoomGUIRequest& Empty() { static const np2_structs_SearchJoinRoomGUIRequest empty{}; return empty; }
		explicit operator bool() const { return present; }
		const SearchJoinRoomGUIRequest* operator->() const { return this; }
		inline List<MatchingSearchCondition, np2_structs_MatchingSearchCondition> conds() const;
		inline List<MatchingAttr, np2_structs_MatchingAttr> attrs() const;
	};

	struct MatchingSearchJoinRoomInfo {
		const np2_structs_MatchingSearchJoinRoomInfo* m;
		bool present;
		MatchingSearchJoinRoomInfo(const np2_structs_MatchingSearchJoinRoomInfo* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_MatchingSearchJoinRoomInfo& Empty() { static const np2_structs_MatchingSearchJoinRoomInfo empty{}; return empty; }
		explicit operator bool() const { return present; }
		const MatchingSearchJoinRoomInfo* operator->() const { return this; }
		inline MatchingRoomStatus room() const;
		inline List<MatchingAttr, np2_structs_MatchingAttr> attr() const;
	};

	struct RoomMemberDataExternal {
		const np2_structs_RoomMemberDataExternal* m;
		bool present;
		RoomMemberDataExternal(const np2_structs_RoomMemberDataExternal* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_RoomMemberDataExternal& Empty() { static const np2_structs_RoomMemberDataExternal empty{}; return empty; }
		explicit operator bool() const { return present; }
		const RoomMemberDataExternal* operator->() const { return this; }
		inline UserInfo userInfo() const;
		uint64_t joinDate() const { return m->joinDate; }
		uint32_t role() const { return m->has_role ? m->role.value : 0; }
	};

	struct GetRoomMemberDataExternalListResponse {
		const np2_structs_GetRoomMemberDataExternalListResponse* m;
		bool present;
		GetRoomMemberDataExternalListResponse(const np2_structs_GetRoomMemberDataExternalListResponse* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}
		static const np2_structs_GetRoomMemberDataExternalListResponse& Empty() { static const np2_structs_GetRoomMemberDataExternalListResponse empty{}; return empty; }
		explicit operator bool() const { return present; }
		const GetRoomMemberDataExternalListResponse* operator->() const { return this; }
		inline List<RoomMemberDataExternal, np2_structs_RoomMemberDataExternal> members() const;
	};

	inline SignalingAddr MatchingSignalingInfo::addr() const { return { m->has_addr ? &m->addr : nullptr }; }
	inline SignalingAddr Matching2SignalingInfo::addr() const { return { m->has_addr ? &m->addr : nullptr }; }
	inline BinAttr RoomMemberBinAttrInternal::data() const { return { m->has_data ? &m->data : nullptr }; }
	inline BinAttr BinAttrInternal::data() const { return { m->has_data ? &m->data : nullptr }; }
	inline UserInfo RoomMemberDataInternal::userInfo() const { return { m->has_userInfo ? &m->userInfo : nullptr }; }
	inline RoomGroup RoomMemberDataInternal::roomGroup() const { return { m->has_roomGroup ? &m->roomGroup : nullptr }; }
	inline List<RoomMemberBinAttrInternal, np2_structs_RoomMemberBinAttrInternal> RoomMemberDataInternal::roomMemberBinAttrInternal() const { return { m->roomMemberBinAttrInternal, m->roomMemberBinAttrInternal_count }; }
	inline List<RoomMemberDataInternal, np2_structs_RoomMemberDataInternal> RoomDataInternal::memberList() const { return { m->memberList, m->memberList_count }; }
	inline List<RoomGroup, np2_structs_RoomGroup> RoomDataInternal::roomGroup() const { return { m->roomGroup, m->roomGroup_count }; }
	inline List<BinAttrInternal, np2_structs_BinAttrInternal> RoomDataInternal::roomBinAttrInternal() const { return { m->roomBinAttrInternal, m->roomBinAttrInternal_count }; }
	inline UserInfo RoomDataExternal::owner() const { return { m->has_owner ? &m->owner : nullptr }; }
	inline List<RoomGroup, np2_structs_RoomGroup> RoomDataExternal::roomGroup() const { return { m->roomGroup, m->roomGroup_count }; }
	inline List<IntAttr, np2_structs_IntAttr> RoomDataExternal::roomSearchableIntAttrExternal() const { return { m->roomSearchableIntAttrExternal, m->roomSearchableIntAttrExternal_count }; }
	inline List<BinAttr, np2_structs_BinAttr> RoomDataExternal::roomSearchableBinAttrExternal() const { return { m->roomSearchableBinAttrExternal, m->roomSearchableBinAttrExternal_count }; }
	inline List<BinAttr, np2_structs_BinAttr> RoomDataExternal::roomBinAttrExternal() const { return { m->roomBinAttrExternal, m->roomBinAttrExternal_count }; }
	inline IntAttr IntSearchFilter::attr() const { return { m->has_attr ? &m->attr : nullptr }; }
	inline BinAttr BinSearchFilter::attr() const { return { m->has_attr ? &m->attr : nullptr }; }
	inline List<IntSearchFilter, np2_structs_IntSearchFilter> SearchRoomRequest::intFilter() const { return { m->intFilter, m->intFilter_count }; }
	inline List<BinSearchFilter, np2_structs_BinSearchFilter> SearchRoomRequest::binFilter() const { return { m->binFilter, m->binFilter_count }; }
	inline List<RoomDataExternal, np2_structs_RoomDataExternal> SearchRoomResponse::rooms() const { return { m->rooms, m->rooms_count }; }
	inline List<BinAttr, np2_structs_BinAttr> CreateJoinRoomRequest::roomBinAttrInternal() const { return { m->roomBinAttrInternal, m->roomBinAttrInternal_count }; }
	inline List<IntAttr, np2_structs_IntAttr> CreateJoinRoomRequest::roomSearchableIntAttrExternal() const { return { m->roomSearchableIntAttrExternal, m->roomSearchableIntAttrExternal_count }; }
	inline List<BinAttr, np2_structs_BinAttr> CreateJoinRoomRequest::roomSearchableBinAttrExternal() const { return { m->roomSearchableBinAttrExternal, m->roomSearchableBinAttrExternal_count }; }
	inline List<BinAttr, np2_structs_BinAttr> CreateJoinRoomRequest::roomBinAttrExternal() const { return { m->roomBinAttrExternal, m->roomBinAttrExternal_count }; }
	inline List<GroupConfig, np2_structs_GroupConfig> CreateJoinRoomRequest::groupConfig() const { return { m->groupConfig, m->groupConfig_count }; }
	inline List<BinAttr, np2_structs_BinAttr> CreateJoinRoomRequest::roomMemberBinAttrInternal() const { return { m->roomMemberBinAttrInternal, m->roomMemberBinAttrInternal_count }; }
	inline OptParam CreateJoinRoomRequest::sigOptParam() const { return { m->has_sigOptParam ? &m->sigOptParam : nullptr }; }
	inline RoomDataInternal CreateRoomResponse::internal() const { return { m->has_internal ? &m->internal : nullptr }; }
	inline OptParam CreateRoomResponse::opt_param() const { return { m->has_opt_param ? &m->opt_param : nullptr }; }
	inline List<BinAttr, np2_structs_BinAttr> JoinRoomRequest::roomMemberBinAttrInternal() const { return { m->roomMemberBinAttrInternal, m->roomMemberBinAttrInternal_count }; }
	inline PresenceOptionData JoinRoomRequest::optData() const { return { m->has_optData ? &m->optData : nullptr }; }
	inline RoomDataInternal JoinRoomResponse::room_data() const { return { m->has_room_data ? &m->room_data : nullptr }; }
	inline List<Matching2SignalingInfo, np2_structs_Matching2SignalingInfo> JoinRoomResponse::signaling_data() const { return { m->signaling_data, m->signaling_data_count }; }
	inline OptParam JoinRoomResponse::opt_param() const { return { m->has_opt_param ? &m->opt_param : nullptr }; }
	inline PresenceOptionData LeaveRoomRequest::optData() const { return { m->has_optData ? &m->optData : nullptr }; }
	inline List<RoomDataExternal, np2_structs_RoomDataExternal> GetRoomDataExternalListResponse::rooms() const { return { m->rooms, m->rooms_count }; }
	inline List<IntAttr, np2_structs_IntAttr> SetRoomDataExternalRequest::roomSearchableIntAttrExternal() const { return { m->roomSearchableIntAttrExternal, m->roomSearchableIntAttrExternal_count }; }
	inline List<BinAttr, np2_structs_BinAttr> SetRoomDataExternalRequest::roomSearchableBinAttrExternal() const { return { m->roomSearchableBinAttrExternal, m->roomSearchableBinAttrExternal_count }; }
	inline List<BinAttr, np2_structs_BinAttr> SetRoomDataExternalRequest::roomBinAttrExternal() const { return { m->roomBinAttrExternal, m->roomBinAttrExternal_count }; }
	inline List<BinAttr, np2_structs_BinAttr> SetRoomDataInternalRequest::roomBinAttrInternal() const { return { m->roomBinAttrInternal, m->roomBinAttrInternal_count }; }
	inline List<RoomGroupPasswordConfig, np2_structs_RoomGroupPasswordConfig> SetRoomDataInternalRequest::passwordConfig() const { return { m->passwordConfig, m->passwordConfig_count }; }
	inline List<BinAttr, np2_structs_BinAttr> SetRoomMemberDataInternalRequest::roomMemberBinAttrInternal() const { return { m->roomMemberBinAttrInternal, m->roomMemberBinAttrInternal_count }; }
	inline List<BinAttr, np2_structs_BinAttr> SetUserInfo::userBinAttr() const { return { m->userBinAttr, m->userBinAttr_count }; }
	inline RoomMemberDataInternal RoomMemberUpdateInfo::roomMemberDataInternal() const { return { m->has_roomMemberDataInternal ? &m->roomMemberDataInternal : nullptr }; }
	inline PresenceOptionData RoomMemberUpdateInfo::optData() const { return { m->has_optData ? &m->optData : nullptr }; }
	inline RoomMemberUpdateInfo NotificationUserJoinedRoom::update_info() const { return { m->has_update_info ? &m->update_info : nullptr }; }
	inline SignalingAddr NotificationUserJoinedRoom::signaling() const { return { m->has_signaling ? &m->signaling : nullptr }; }
	inline PresenceOptionData RoomUpdateInfo::optData() const { return { m->has_optData ? &m->optData : nullptr }; }
	inline RoomDataInternal RoomDataInternalUpdateInfo::newRoomDataInternal() const { return { m->has_newRoomDataInternal ? &m->newRoomDataInternal : nullptr }; }
	inline RoomMemberDataInternal RoomMemberDataInternalUpdateInfo::newRoomMemberDataInternal() const { return { m->has_newRoomMemberDataInternal ? &m->newRoomMemberDataInternal : nullptr }; }
	inline UserInfo RoomMessageInfo::srcMember() const { return { m->has_srcMember ? &m->srcMember : nullptr }; }
	inline List<ScoreNpIdPcId, np2_structs_ScoreNpIdPcId> GetScoreNpIdRequest::npids() const { return { m->npids, m->npids_count }; }
	inline List<ScoreRankData, np2_structs_ScoreRankData> GetScoreResponse::rankArray() const { return { m->rankArray, m->rankArray_count }; }
	inline List<ScoreInfo, np2_structs_ScoreInfo> GetScoreResponse::infoArray() const { return { m->infoArray, m->infoArray_count }; }
	inline List<TusVariable, np2_structs_TusVariable> TusVarResponse::vars() const { return { m->vars, m->vars_count }; }
	inline TusUser TusSetMultiSlotVariableRequest::user() const { return { m->has_user ? &m->user : nullptr }; }
	inline TusUser TusGetMultiSlotVariableRequest::user() const { return { m->has_user ? &m->user : nullptr }; }
	inline List<TusUser, np2_structs_TusUser> TusGetMultiUserVariableRequest::users() const { return { m->users, m->users_count }; }
	inline TusUser TusAddAndGetVariableRequest::user() const { return { m->has_user ? &m->user : nullptr }; }
	inline TusUser TusTryAndSetVariableRequest::user() const { return { m->has_user ? &m->user : nullptr }; }
	inline TusUser TusDeleteMultiSlotVariableRequest::user() const { return { m->has_user ? &m->user : nullptr }; }
	inline TusUser TusSetDataRequest::user() const { return { m->has_user ? &m->user : nullptr }; }
	inline TusDataStatus TusData::status() const { return { m->has_status ? &m->status : nullptr }; }
	inline List<TusDataStatus, np2_structs_TusDataStatus> TusDataStatusResponse::status() const { return { m->status, m->status_count }; }
	inline TusUser TusGetDataRequest::user() const { return { m->has_user ? &m->user : nullptr }; }
	inline TusUser TusGetMultiSlotDataStatusRequest::user() const { return { m->has_user ? &m->user : nullptr }; }
	inline List<TusUser, np2_structs_TusUser> TusGetMultiUserDataStatusRequest::users() const { return { m->users, m->users_count }; }
	inline TusUser TusDeleteMultiSlotDataRequest::user() const { return { m->has_user ? &m->user : nullptr }; }
	inline List<MatchingAttr, np2_structs_MatchingAttr> CreateRoomGUIRequest::game_attrs() const { return { m->game_attrs, m->game_attrs_count }; }
	inline UserInfo GUIUserInfo::info() const { return { m->has_info ? &m->info : nullptr }; }
	inline List<GUIUserInfo, np2_structs_GUIUserInfo> MatchingRoomStatus::members() const { return { m->members, m->members_count }; }
	inline List<MatchingSearchCondition, np2_structs_MatchingSearchCondition> GetRoomListGUIRequest::conds() const { return { m->conds, m->conds_count }; }
	inline List<MatchingAttr, np2_structs_MatchingAttr> GetRoomListGUIRequest::attrs() const { return { m->attrs, m->attrs_count }; }
	inline List<MatchingAttr, np2_structs_MatchingAttr> MatchingRoom::attr() const { return { m->attr, m->attr_count }; }
	inline List<MatchingRoom, np2_structs_MatchingRoom> MatchingRoomList::rooms() const { return { m->rooms, m->rooms_count }; }
	inline List<MatchingSearchCondition, np2_structs_MatchingSearchCondition> QuickMatchGUIRequest::conds() const { return { m->conds, m->conds_count }; }
	inline List<MatchingSearchCondition, np2_structs_MatchingSearchCondition> SearchJoinRoomGUIRequest::conds() const { return { m->conds, m->conds_count }; }
	inline List<MatchingAttr, np2_structs_MatchingAttr> SearchJoinRoomGUIRequest::attrs() const { return { m->attrs, m->attrs_count }; }
	inline MatchingRoomStatus MatchingSearchJoinRoomInfo::room() const { return { m->has_room ? &m->room : nullptr }; }
	inline List<MatchingAttr, np2_structs_MatchingAttr> MatchingSearchJoinRoomInfo::attr() const { return { m->attr, m->attr_count }; }
	inline UserInfo RoomMemberDataExternal::userInfo() const { return { m->has_userInfo ? &m->userInfo : nullptr }; }
	inline List<RoomMemberDataExternal, np2_structs_RoomMemberDataExternal> GetRoomMemberDataExternalListResponse::members() const { return { m->members, m->members_count }; }

	// A decoded message and the view of it. The memory decoding allocated goes with it.
	template <typename View, typename Raw>
	struct Message {
		std::shared_ptr<Raw> raw;
		explicit operator bool() const { return raw != nullptr; }
		View operator->() const { return View{ raw.get() }; }
		View get() const { return View{ raw.get() }; }
		operator View() const { return View{ raw.get() }; }
	};

	template <typename View, typename Raw>
	inline Message<View, Raw> Decode(const pb_msgdesc_t* fields, const uint8_t* data, size_t size) {
		Raw* raw = new Raw();
		pb_istream_t stream = pb_istream_from_buffer(data, size);
		if (!pb_decode(&stream, fields, raw)) {
			pb_release(fields, raw);
			delete raw;
			return {};
		}
		return { std::shared_ptr<Raw>(raw, [fields](Raw* r) { pb_release(fields, r); delete r; }) };
	}

	template <typename View, typename Raw, typename Blob>
	inline Message<View, Raw> Decode(const pb_msgdesc_t* fields, const Blob& blob) {
		return Decode<View, Raw>(fields, blob.data(), blob.size());
	}

	// ---- Building a message to send ----
	// The same calls the flatbuffers builder took: CreateX(builder, fields...) in the schema's
	// field order, builder.CreateVector(), builder.CreateString(), XBuilder with add_field().
	// What they return are pointers into memory the builder owns.
	template <typename T> struct Fields;

	template <typename T>
	struct Ref {
		T* p = nullptr;
		Ref() {}
		Ref(int) {}
		Ref(T* ptr) : p(ptr) {}
	};

	struct BytesRef {
		pb_bytes_array_t* p = nullptr;
		BytesRef() {}
		BytesRef(int) {}
		BytesRef(pb_bytes_array_t* ptr) : p(ptr) {}
	};

	struct StrRef {
		char* p = nullptr;
		StrRef() {}
		StrRef(int) {}
		StrRef(char* ptr) : p(ptr) {}
	};

	// A list of T, as the generated structs hold one.
	template <typename T>
	struct Vec {
		T* p = nullptr;
		pb_size_t n = 0;
		Vec() {}
		Vec(int) {}
		Vec(T* ptr, pb_size_t count) : p(ptr), n(count) {}
	};

	class Builder {
	public:
		Builder() {}
		explicit Builder(size_t) {}
		Builder(const Builder&) = delete;
		Builder& operator=(const Builder&) = delete;
		~Builder() {
			for (void* block : blocks_) {
				free(block);
			}
		}

		// Zeroed, and freed with the builder.
		template <typename T>
		T* New(size_t count = 1) {
			void* block = calloc(count ? count : 1, sizeof(T));
			blocks_.push_back(block);
			return static_cast<T*>(block);
		}

		BytesRef CreateVector(const uint8_t* data, size_t len) {
			pb_bytes_array_t* bytes = static_cast<pb_bytes_array_t*>(calloc(1, PB_BYTES_ARRAY_T_ALLOCSIZE(len)));
			blocks_.push_back(bytes);
			bytes->size = static_cast<pb_size_t>(len);
			if (len) {
				memcpy(bytes->bytes, data, len);
			}
			return { bytes };
		}
		Vec<np2_structs_uint16> CreateVector(const uint16_t* values, size_t count) {
			np2_structs_uint16* list = New<np2_structs_uint16>(count);
			for (size_t i = 0; i < count; i++) {
				list[i].value = values[i];
			}
			return { list, static_cast<pb_size_t>(count) };
		}
		Vec<np2_structs_uint16> CreateVector(const std::vector<uint16_t>& values) {
			return CreateVector(values.data(), values.size());
		}
		Vec<uint64_t> CreateVector(const uint64_t* values, size_t count) {
			uint64_t* list = New<uint64_t>(count);
			for (size_t i = 0; i < count; i++) {
				list[i] = values[i];
			}
			return { list, static_cast<pb_size_t>(count) };
		}
		Vec<uint64_t> CreateVector(const std::vector<uint64_t>& values) {
			return CreateVector(values.data(), values.size());
		}
		Vec<uint32_t> CreateVector(const std::vector<uint32_t>& values) {
			uint32_t* list = New<uint32_t>(values.size());
			for (size_t i = 0; i < values.size(); i++) {
				list[i] = values[i];
			}
			return { list, static_cast<pb_size_t>(values.size()) };
		}
		template <typename T>
		Vec<T> CreateVector(const std::vector<Ref<T>>& items) {
			T* list = New<T>(items.size());
			for (size_t i = 0; i < items.size(); i++) {
				list[i] = *items[i].p;
			}
			return { list, static_cast<pb_size_t>(items.size()) };
		}
		Vec<char*> CreateVector(const std::vector<StrRef>& items) {
			char** list = New<char*>(items.size());
			for (size_t i = 0; i < items.size(); i++) {
				list[i] = items[i].p;
			}
			return { list, static_cast<pb_size_t>(items.size()) };
		}
		StrRef CreateString(const char* text) {
			const size_t len = strlen(text);
			char* copy = New<char>(len + 1);
			memcpy(copy, text, len);
			return { copy };
		}

		// The message to send.
		template <typename T>
		void Finish(Ref<T> root) {
			fields_ = Fields<T>::get();
			root_ = root.p;
		}

		// The finished message as it goes on the wire. Empty if nothing was finished or it
		// could not be encoded.
		std::vector<uint8_t> Serialize() const {
			size_t size = 0;
			if (!root_ || !pb_get_encoded_size(&size, fields_, root_)) {
				return {};
			}
			std::vector<uint8_t> out(size);
			pb_ostream_t stream = pb_ostream_from_buffer(out.data(), out.size());
			if (!pb_encode(&stream, fields_, root_)) {
				return {};
			}
			return out;
		}

	private:
		std::vector<void*> blocks_;
		const pb_msgdesc_t* fields_ = nullptr;
		const void* root_ = nullptr;
	};

	template <> struct Fields<np2_structs_SignalingAddr> { static const pb_msgdesc_t* get() { return np2_structs_SignalingAddr_fields; } };
	inline Ref<np2_structs_SignalingAddr> CreateSignalingAddr(Builder& b, BytesRef ip = 0, uint32_t port = 0) {
		np2_structs_SignalingAddr* m = b.New<np2_structs_SignalingAddr>();
		m->ip = ip.p;
		m->has_port = true; m->port.value = port;
		return { m };
	}
	struct SignalingAddrBuilder {
		np2_structs_SignalingAddr* m;
		explicit SignalingAddrBuilder(Builder& b) : m(b.New<np2_structs_SignalingAddr>()) { m->has_port = true; }
		void add_ip(BytesRef ip) { m->ip = ip.p; }
		void add_port(uint32_t port) { m->has_port = true; m->port.value = port; }
		Ref<np2_structs_SignalingAddr> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_MatchingSignalingInfo> { static const pb_msgdesc_t* get() { return np2_structs_MatchingSignalingInfo_fields; } };
	inline Ref<np2_structs_MatchingSignalingInfo> CreateMatchingSignalingInfo(Builder& b, StrRef npid = 0, Ref<np2_structs_SignalingAddr> addr = 0) {
		np2_structs_MatchingSignalingInfo* m = b.New<np2_structs_MatchingSignalingInfo>();
		m->npid = npid.p;
		if (addr.p) { m->has_addr = true; m->addr = *addr.p; }
		return { m };
	}
	struct MatchingSignalingInfoBuilder {
		np2_structs_MatchingSignalingInfo* m;
		explicit MatchingSignalingInfoBuilder(Builder& b) : m(b.New<np2_structs_MatchingSignalingInfo>()) {  }
		void add_npid(StrRef npid) { m->npid = npid.p; }
		void add_addr(Ref<np2_structs_SignalingAddr> addr) { if (addr.p) { m->has_addr = true; m->addr = *addr.p; } }
		Ref<np2_structs_MatchingSignalingInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_Matching2SignalingInfo> { static const pb_msgdesc_t* get() { return np2_structs_Matching2SignalingInfo_fields; } };
	inline Ref<np2_structs_Matching2SignalingInfo> CreateMatching2SignalingInfo(Builder& b, uint32_t member_id = 0, Ref<np2_structs_SignalingAddr> addr = 0) {
		np2_structs_Matching2SignalingInfo* m = b.New<np2_structs_Matching2SignalingInfo>();
		m->has_member_id = true; m->member_id.value = member_id;
		if (addr.p) { m->has_addr = true; m->addr = *addr.p; }
		return { m };
	}
	struct Matching2SignalingInfoBuilder {
		np2_structs_Matching2SignalingInfo* m;
		explicit Matching2SignalingInfoBuilder(Builder& b) : m(b.New<np2_structs_Matching2SignalingInfo>()) { m->has_member_id = true; }
		void add_member_id(uint32_t member_id) { m->has_member_id = true; m->member_id.value = member_id; }
		void add_addr(Ref<np2_structs_SignalingAddr> addr) { if (addr.p) { m->has_addr = true; m->addr = *addr.p; } }
		Ref<np2_structs_Matching2SignalingInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_BinAttr> { static const pb_msgdesc_t* get() { return np2_structs_BinAttr_fields; } };
	inline Ref<np2_structs_BinAttr> CreateBinAttr(Builder& b, uint32_t id = 0, BytesRef data = 0) {
		np2_structs_BinAttr* m = b.New<np2_structs_BinAttr>();
		m->has_id = true; m->id.value = id;
		m->data = data.p;
		return { m };
	}
	struct BinAttrBuilder {
		np2_structs_BinAttr* m;
		explicit BinAttrBuilder(Builder& b) : m(b.New<np2_structs_BinAttr>()) { m->has_id = true; }
		void add_id(uint32_t id) { m->has_id = true; m->id.value = id; }
		void add_data(BytesRef data) { m->data = data.p; }
		Ref<np2_structs_BinAttr> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_IntAttr> { static const pb_msgdesc_t* get() { return np2_structs_IntAttr_fields; } };
	inline Ref<np2_structs_IntAttr> CreateIntAttr(Builder& b, uint32_t id = 0, uint32_t num = 0) {
		np2_structs_IntAttr* m = b.New<np2_structs_IntAttr>();
		m->has_id = true; m->id.value = id;
		m->num = num;
		return { m };
	}
	struct IntAttrBuilder {
		np2_structs_IntAttr* m;
		explicit IntAttrBuilder(Builder& b) : m(b.New<np2_structs_IntAttr>()) { m->has_id = true; }
		void add_id(uint32_t id) { m->has_id = true; m->id.value = id; }
		void add_num(uint32_t num) { m->num = num; }
		Ref<np2_structs_IntAttr> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomMemberBinAttrInternal> { static const pb_msgdesc_t* get() { return np2_structs_RoomMemberBinAttrInternal_fields; } };
	inline Ref<np2_structs_RoomMemberBinAttrInternal> CreateRoomMemberBinAttrInternal(Builder& b, uint64_t updateDate = 0, Ref<np2_structs_BinAttr> data = 0) {
		np2_structs_RoomMemberBinAttrInternal* m = b.New<np2_structs_RoomMemberBinAttrInternal>();
		m->updateDate = updateDate;
		if (data.p) { m->has_data = true; m->data = *data.p; }
		return { m };
	}
	struct RoomMemberBinAttrInternalBuilder {
		np2_structs_RoomMemberBinAttrInternal* m;
		explicit RoomMemberBinAttrInternalBuilder(Builder& b) : m(b.New<np2_structs_RoomMemberBinAttrInternal>()) {  }
		void add_updateDate(uint64_t updateDate) { m->updateDate = updateDate; }
		void add_data(Ref<np2_structs_BinAttr> data) { if (data.p) { m->has_data = true; m->data = *data.p; } }
		Ref<np2_structs_RoomMemberBinAttrInternal> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_BinAttrInternal> { static const pb_msgdesc_t* get() { return np2_structs_BinAttrInternal_fields; } };
	inline Ref<np2_structs_BinAttrInternal> CreateBinAttrInternal(Builder& b, uint64_t updateDate = 0, uint32_t updateMemberId = 0, Ref<np2_structs_BinAttr> data = 0) {
		np2_structs_BinAttrInternal* m = b.New<np2_structs_BinAttrInternal>();
		m->updateDate = updateDate;
		m->has_updateMemberId = true; m->updateMemberId.value = updateMemberId;
		if (data.p) { m->has_data = true; m->data = *data.p; }
		return { m };
	}
	struct BinAttrInternalBuilder {
		np2_structs_BinAttrInternal* m;
		explicit BinAttrInternalBuilder(Builder& b) : m(b.New<np2_structs_BinAttrInternal>()) { m->has_updateMemberId = true; }
		void add_updateDate(uint64_t updateDate) { m->updateDate = updateDate; }
		void add_updateMemberId(uint32_t updateMemberId) { m->has_updateMemberId = true; m->updateMemberId.value = updateMemberId; }
		void add_data(Ref<np2_structs_BinAttr> data) { if (data.p) { m->has_data = true; m->data = *data.p; } }
		Ref<np2_structs_BinAttrInternal> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_OptParam> { static const pb_msgdesc_t* get() { return np2_structs_OptParam_fields; } };
	inline Ref<np2_structs_OptParam> CreateOptParam(Builder& b, uint32_t type = 0, uint32_t flag = 0, uint32_t hubMemberId = 0) {
		np2_structs_OptParam* m = b.New<np2_structs_OptParam>();
		m->has_type = true; m->type.value = type;
		m->has_flag = true; m->flag.value = flag;
		m->has_hubMemberId = true; m->hubMemberId.value = hubMemberId;
		return { m };
	}
	struct OptParamBuilder {
		np2_structs_OptParam* m;
		explicit OptParamBuilder(Builder& b) : m(b.New<np2_structs_OptParam>()) { m->has_type = true; m->has_flag = true; m->has_hubMemberId = true; }
		void add_type(uint32_t type) { m->has_type = true; m->type.value = type; }
		void add_flag(uint32_t flag) { m->has_flag = true; m->flag.value = flag; }
		void add_hubMemberId(uint32_t hubMemberId) { m->has_hubMemberId = true; m->hubMemberId.value = hubMemberId; }
		Ref<np2_structs_OptParam> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GroupConfig> { static const pb_msgdesc_t* get() { return np2_structs_GroupConfig_fields; } };
	inline Ref<np2_structs_GroupConfig> CreateGroupConfig(Builder& b, uint32_t slotNum = 0, BytesRef label = 0, bool withPassword = 0) {
		np2_structs_GroupConfig* m = b.New<np2_structs_GroupConfig>();
		m->slotNum = slotNum;
		m->label = label.p;
		m->withPassword = withPassword;
		return { m };
	}
	struct GroupConfigBuilder {
		np2_structs_GroupConfig* m;
		explicit GroupConfigBuilder(Builder& b) : m(b.New<np2_structs_GroupConfig>()) {  }
		void add_slotNum(uint32_t slotNum) { m->slotNum = slotNum; }
		void add_label(BytesRef label) { m->label = label.p; }
		void add_withPassword(bool withPassword) { m->withPassword = withPassword; }
		Ref<np2_structs_GroupConfig> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_UserInfo> { static const pb_msgdesc_t* get() { return np2_structs_UserInfo_fields; } };
	inline Ref<np2_structs_UserInfo> CreateUserInfo(Builder& b, StrRef npId = 0, StrRef onlineName = 0, StrRef avatarUrl = 0) {
		np2_structs_UserInfo* m = b.New<np2_structs_UserInfo>();
		m->npId = npId.p;
		m->onlineName = onlineName.p;
		m->avatarUrl = avatarUrl.p;
		return { m };
	}
	struct UserInfoBuilder {
		np2_structs_UserInfo* m;
		explicit UserInfoBuilder(Builder& b) : m(b.New<np2_structs_UserInfo>()) {  }
		void add_npId(StrRef npId) { m->npId = npId.p; }
		void add_onlineName(StrRef onlineName) { m->onlineName = onlineName.p; }
		void add_avatarUrl(StrRef avatarUrl) { m->avatarUrl = avatarUrl.p; }
		Ref<np2_structs_UserInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomMemberDataInternal> { static const pb_msgdesc_t* get() { return np2_structs_RoomMemberDataInternal_fields; } };
	inline Ref<np2_structs_RoomMemberDataInternal> CreateRoomMemberDataInternal(Builder& b, Ref<np2_structs_UserInfo> userInfo = 0, uint64_t joinDate = 0, uint32_t memberId = 0, uint32_t teamId = 0, Ref<np2_structs_RoomGroup> roomGroup = 0, uint32_t natType = 0, uint32_t flagAttr = 0, Vec<np2_structs_RoomMemberBinAttrInternal> roomMemberBinAttrInternal = 0) {
		np2_structs_RoomMemberDataInternal* m = b.New<np2_structs_RoomMemberDataInternal>();
		if (userInfo.p) { m->has_userInfo = true; m->userInfo = *userInfo.p; }
		m->joinDate = joinDate;
		m->memberId = memberId;
		m->has_teamId = true; m->teamId.value = teamId;
		if (roomGroup.p) { m->has_roomGroup = true; m->roomGroup = *roomGroup.p; }
		m->has_natType = true; m->natType.value = natType;
		m->flagAttr = flagAttr;
		m->roomMemberBinAttrInternal = roomMemberBinAttrInternal.p; m->roomMemberBinAttrInternal_count = roomMemberBinAttrInternal.n;
		return { m };
	}
	struct RoomMemberDataInternalBuilder {
		np2_structs_RoomMemberDataInternal* m;
		explicit RoomMemberDataInternalBuilder(Builder& b) : m(b.New<np2_structs_RoomMemberDataInternal>()) { m->has_teamId = true; m->has_natType = true; }
		void add_userInfo(Ref<np2_structs_UserInfo> userInfo) { if (userInfo.p) { m->has_userInfo = true; m->userInfo = *userInfo.p; } }
		void add_joinDate(uint64_t joinDate) { m->joinDate = joinDate; }
		void add_memberId(uint32_t memberId) { m->memberId = memberId; }
		void add_teamId(uint32_t teamId) { m->has_teamId = true; m->teamId.value = teamId; }
		void add_roomGroup(Ref<np2_structs_RoomGroup> roomGroup) { if (roomGroup.p) { m->has_roomGroup = true; m->roomGroup = *roomGroup.p; } }
		void add_natType(uint32_t natType) { m->has_natType = true; m->natType.value = natType; }
		void add_flagAttr(uint32_t flagAttr) { m->flagAttr = flagAttr; }
		void add_roomMemberBinAttrInternal(Vec<np2_structs_RoomMemberBinAttrInternal> roomMemberBinAttrInternal) { m->roomMemberBinAttrInternal = roomMemberBinAttrInternal.p; m->roomMemberBinAttrInternal_count = roomMemberBinAttrInternal.n; }
		Ref<np2_structs_RoomMemberDataInternal> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomGroup> { static const pb_msgdesc_t* get() { return np2_structs_RoomGroup_fields; } };
	inline Ref<np2_structs_RoomGroup> CreateRoomGroup(Builder& b, uint32_t groupId = 0, bool withPassword = 0, BytesRef label = 0, uint32_t slotNum = 0, uint32_t curGroupMemberNum = 0) {
		np2_structs_RoomGroup* m = b.New<np2_structs_RoomGroup>();
		m->has_groupId = true; m->groupId.value = groupId;
		m->withPassword = withPassword;
		m->label = label.p;
		m->slotNum = slotNum;
		m->curGroupMemberNum = curGroupMemberNum;
		return { m };
	}
	struct RoomGroupBuilder {
		np2_structs_RoomGroup* m;
		explicit RoomGroupBuilder(Builder& b) : m(b.New<np2_structs_RoomGroup>()) { m->has_groupId = true; }
		void add_groupId(uint32_t groupId) { m->has_groupId = true; m->groupId.value = groupId; }
		void add_withPassword(bool withPassword) { m->withPassword = withPassword; }
		void add_label(BytesRef label) { m->label = label.p; }
		void add_slotNum(uint32_t slotNum) { m->slotNum = slotNum; }
		void add_curGroupMemberNum(uint32_t curGroupMemberNum) { m->curGroupMemberNum = curGroupMemberNum; }
		Ref<np2_structs_RoomGroup> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomDataInternal> { static const pb_msgdesc_t* get() { return np2_structs_RoomDataInternal_fields; } };
	inline Ref<np2_structs_RoomDataInternal> CreateRoomDataInternal(Builder& b, uint32_t serverId = 0, uint32_t worldId = 0, uint64_t lobbyId = 0, uint64_t roomId = 0, uint64_t passwordSlotMask = 0, uint32_t maxSlot = 0, Vec<np2_structs_RoomMemberDataInternal> memberList = 0, uint32_t ownerId = 0, Vec<np2_structs_RoomGroup> roomGroup = 0, uint32_t flagAttr = 0, Vec<np2_structs_BinAttrInternal> roomBinAttrInternal = 0) {
		np2_structs_RoomDataInternal* m = b.New<np2_structs_RoomDataInternal>();
		m->has_serverId = true; m->serverId.value = serverId;
		m->worldId = worldId;
		m->lobbyId = lobbyId;
		m->roomId = roomId;
		m->passwordSlotMask = passwordSlotMask;
		m->maxSlot = maxSlot;
		m->memberList = memberList.p; m->memberList_count = memberList.n;
		m->has_ownerId = true; m->ownerId.value = ownerId;
		m->roomGroup = roomGroup.p; m->roomGroup_count = roomGroup.n;
		m->flagAttr = flagAttr;
		m->roomBinAttrInternal = roomBinAttrInternal.p; m->roomBinAttrInternal_count = roomBinAttrInternal.n;
		return { m };
	}
	struct RoomDataInternalBuilder {
		np2_structs_RoomDataInternal* m;
		explicit RoomDataInternalBuilder(Builder& b) : m(b.New<np2_structs_RoomDataInternal>()) { m->has_serverId = true; m->has_ownerId = true; }
		void add_serverId(uint32_t serverId) { m->has_serverId = true; m->serverId.value = serverId; }
		void add_worldId(uint32_t worldId) { m->worldId = worldId; }
		void add_lobbyId(uint64_t lobbyId) { m->lobbyId = lobbyId; }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_passwordSlotMask(uint64_t passwordSlotMask) { m->passwordSlotMask = passwordSlotMask; }
		void add_maxSlot(uint32_t maxSlot) { m->maxSlot = maxSlot; }
		void add_memberList(Vec<np2_structs_RoomMemberDataInternal> memberList) { m->memberList = memberList.p; m->memberList_count = memberList.n; }
		void add_ownerId(uint32_t ownerId) { m->has_ownerId = true; m->ownerId.value = ownerId; }
		void add_roomGroup(Vec<np2_structs_RoomGroup> roomGroup) { m->roomGroup = roomGroup.p; m->roomGroup_count = roomGroup.n; }
		void add_flagAttr(uint32_t flagAttr) { m->flagAttr = flagAttr; }
		void add_roomBinAttrInternal(Vec<np2_structs_BinAttrInternal> roomBinAttrInternal) { m->roomBinAttrInternal = roomBinAttrInternal.p; m->roomBinAttrInternal_count = roomBinAttrInternal.n; }
		Ref<np2_structs_RoomDataInternal> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomDataExternal> { static const pb_msgdesc_t* get() { return np2_structs_RoomDataExternal_fields; } };
	inline Ref<np2_structs_RoomDataExternal> CreateRoomDataExternal(Builder& b, uint32_t serverId = 0, uint32_t worldId = 0, uint32_t publicSlotNum = 0, uint32_t privateSlotNum = 0, uint64_t lobbyId = 0, uint64_t roomId = 0, uint32_t openPublicSlotNum = 0, uint32_t maxSlot = 0, uint32_t openPrivateSlotNum = 0, uint32_t curMemberNum = 0, uint64_t passwordSlotMask = 0, Ref<np2_structs_UserInfo> owner = 0, Vec<np2_structs_RoomGroup> roomGroup = 0, uint32_t flagAttr = 0, Vec<np2_structs_IntAttr> roomSearchableIntAttrExternal = 0, Vec<np2_structs_BinAttr> roomSearchableBinAttrExternal = 0, Vec<np2_structs_BinAttr> roomBinAttrExternal = 0) {
		np2_structs_RoomDataExternal* m = b.New<np2_structs_RoomDataExternal>();
		m->has_serverId = true; m->serverId.value = serverId;
		m->worldId = worldId;
		m->has_publicSlotNum = true; m->publicSlotNum.value = publicSlotNum;
		m->has_privateSlotNum = true; m->privateSlotNum.value = privateSlotNum;
		m->lobbyId = lobbyId;
		m->roomId = roomId;
		m->has_openPublicSlotNum = true; m->openPublicSlotNum.value = openPublicSlotNum;
		m->has_maxSlot = true; m->maxSlot.value = maxSlot;
		m->has_openPrivateSlotNum = true; m->openPrivateSlotNum.value = openPrivateSlotNum;
		m->has_curMemberNum = true; m->curMemberNum.value = curMemberNum;
		m->passwordSlotMask = passwordSlotMask;
		if (owner.p) { m->has_owner = true; m->owner = *owner.p; }
		m->roomGroup = roomGroup.p; m->roomGroup_count = roomGroup.n;
		m->flagAttr = flagAttr;
		m->roomSearchableIntAttrExternal = roomSearchableIntAttrExternal.p; m->roomSearchableIntAttrExternal_count = roomSearchableIntAttrExternal.n;
		m->roomSearchableBinAttrExternal = roomSearchableBinAttrExternal.p; m->roomSearchableBinAttrExternal_count = roomSearchableBinAttrExternal.n;
		m->roomBinAttrExternal = roomBinAttrExternal.p; m->roomBinAttrExternal_count = roomBinAttrExternal.n;
		return { m };
	}
	struct RoomDataExternalBuilder {
		np2_structs_RoomDataExternal* m;
		explicit RoomDataExternalBuilder(Builder& b) : m(b.New<np2_structs_RoomDataExternal>()) { m->has_serverId = true; m->has_publicSlotNum = true; m->has_privateSlotNum = true; m->has_openPublicSlotNum = true; m->has_maxSlot = true; m->has_openPrivateSlotNum = true; m->has_curMemberNum = true; }
		void add_serverId(uint32_t serverId) { m->has_serverId = true; m->serverId.value = serverId; }
		void add_worldId(uint32_t worldId) { m->worldId = worldId; }
		void add_publicSlotNum(uint32_t publicSlotNum) { m->has_publicSlotNum = true; m->publicSlotNum.value = publicSlotNum; }
		void add_privateSlotNum(uint32_t privateSlotNum) { m->has_privateSlotNum = true; m->privateSlotNum.value = privateSlotNum; }
		void add_lobbyId(uint64_t lobbyId) { m->lobbyId = lobbyId; }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_openPublicSlotNum(uint32_t openPublicSlotNum) { m->has_openPublicSlotNum = true; m->openPublicSlotNum.value = openPublicSlotNum; }
		void add_maxSlot(uint32_t maxSlot) { m->has_maxSlot = true; m->maxSlot.value = maxSlot; }
		void add_openPrivateSlotNum(uint32_t openPrivateSlotNum) { m->has_openPrivateSlotNum = true; m->openPrivateSlotNum.value = openPrivateSlotNum; }
		void add_curMemberNum(uint32_t curMemberNum) { m->has_curMemberNum = true; m->curMemberNum.value = curMemberNum; }
		void add_passwordSlotMask(uint64_t passwordSlotMask) { m->passwordSlotMask = passwordSlotMask; }
		void add_owner(Ref<np2_structs_UserInfo> owner) { if (owner.p) { m->has_owner = true; m->owner = *owner.p; } }
		void add_roomGroup(Vec<np2_structs_RoomGroup> roomGroup) { m->roomGroup = roomGroup.p; m->roomGroup_count = roomGroup.n; }
		void add_flagAttr(uint32_t flagAttr) { m->flagAttr = flagAttr; }
		void add_roomSearchableIntAttrExternal(Vec<np2_structs_IntAttr> roomSearchableIntAttrExternal) { m->roomSearchableIntAttrExternal = roomSearchableIntAttrExternal.p; m->roomSearchableIntAttrExternal_count = roomSearchableIntAttrExternal.n; }
		void add_roomSearchableBinAttrExternal(Vec<np2_structs_BinAttr> roomSearchableBinAttrExternal) { m->roomSearchableBinAttrExternal = roomSearchableBinAttrExternal.p; m->roomSearchableBinAttrExternal_count = roomSearchableBinAttrExternal.n; }
		void add_roomBinAttrExternal(Vec<np2_structs_BinAttr> roomBinAttrExternal) { m->roomBinAttrExternal = roomBinAttrExternal.p; m->roomBinAttrExternal_count = roomBinAttrExternal.n; }
		Ref<np2_structs_RoomDataExternal> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_IntSearchFilter> { static const pb_msgdesc_t* get() { return np2_structs_IntSearchFilter_fields; } };
	inline Ref<np2_structs_IntSearchFilter> CreateIntSearchFilter(Builder& b, uint32_t searchOperator = 0, Ref<np2_structs_IntAttr> attr = 0) {
		np2_structs_IntSearchFilter* m = b.New<np2_structs_IntSearchFilter>();
		m->has_searchOperator = true; m->searchOperator.value = searchOperator;
		if (attr.p) { m->has_attr = true; m->attr = *attr.p; }
		return { m };
	}
	struct IntSearchFilterBuilder {
		np2_structs_IntSearchFilter* m;
		explicit IntSearchFilterBuilder(Builder& b) : m(b.New<np2_structs_IntSearchFilter>()) { m->has_searchOperator = true; }
		void add_searchOperator(uint32_t searchOperator) { m->has_searchOperator = true; m->searchOperator.value = searchOperator; }
		void add_attr(Ref<np2_structs_IntAttr> attr) { if (attr.p) { m->has_attr = true; m->attr = *attr.p; } }
		Ref<np2_structs_IntSearchFilter> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_BinSearchFilter> { static const pb_msgdesc_t* get() { return np2_structs_BinSearchFilter_fields; } };
	inline Ref<np2_structs_BinSearchFilter> CreateBinSearchFilter(Builder& b, uint32_t searchOperator = 0, Ref<np2_structs_BinAttr> attr = 0) {
		np2_structs_BinSearchFilter* m = b.New<np2_structs_BinSearchFilter>();
		m->has_searchOperator = true; m->searchOperator.value = searchOperator;
		if (attr.p) { m->has_attr = true; m->attr = *attr.p; }
		return { m };
	}
	struct BinSearchFilterBuilder {
		np2_structs_BinSearchFilter* m;
		explicit BinSearchFilterBuilder(Builder& b) : m(b.New<np2_structs_BinSearchFilter>()) { m->has_searchOperator = true; }
		void add_searchOperator(uint32_t searchOperator) { m->has_searchOperator = true; m->searchOperator.value = searchOperator; }
		void add_attr(Ref<np2_structs_BinAttr> attr) { if (attr.p) { m->has_attr = true; m->attr = *attr.p; } }
		Ref<np2_structs_BinSearchFilter> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_PresenceOptionData> { static const pb_msgdesc_t* get() { return np2_structs_PresenceOptionData_fields; } };
	inline Ref<np2_structs_PresenceOptionData> CreatePresenceOptionData(Builder& b, BytesRef data = 0, uint32_t len = 0) {
		np2_structs_PresenceOptionData* m = b.New<np2_structs_PresenceOptionData>();
		m->data = data.p;
		m->len = len;
		return { m };
	}
	struct PresenceOptionDataBuilder {
		np2_structs_PresenceOptionData* m;
		explicit PresenceOptionDataBuilder(Builder& b) : m(b.New<np2_structs_PresenceOptionData>()) {  }
		void add_data(BytesRef data) { m->data = data.p; }
		void add_len(uint32_t len) { m->len = len; }
		Ref<np2_structs_PresenceOptionData> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomGroupPasswordConfig> { static const pb_msgdesc_t* get() { return np2_structs_RoomGroupPasswordConfig_fields; } };
	inline Ref<np2_structs_RoomGroupPasswordConfig> CreateRoomGroupPasswordConfig(Builder& b, uint32_t groupId = 0, bool withPassword = 0) {
		np2_structs_RoomGroupPasswordConfig* m = b.New<np2_structs_RoomGroupPasswordConfig>();
		m->has_groupId = true; m->groupId.value = groupId;
		m->withPassword = withPassword;
		return { m };
	}
	struct RoomGroupPasswordConfigBuilder {
		np2_structs_RoomGroupPasswordConfig* m;
		explicit RoomGroupPasswordConfigBuilder(Builder& b) : m(b.New<np2_structs_RoomGroupPasswordConfig>()) { m->has_groupId = true; }
		void add_groupId(uint32_t groupId) { m->has_groupId = true; m->groupId.value = groupId; }
		void add_withPassword(bool withPassword) { m->withPassword = withPassword; }
		Ref<np2_structs_RoomGroupPasswordConfig> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SearchRoomRequest> { static const pb_msgdesc_t* get() { return np2_structs_SearchRoomRequest_fields; } };
	inline Ref<np2_structs_SearchRoomRequest> CreateSearchRoomRequest(Builder& b, int32_t option = 0, uint32_t worldId = 0, uint64_t lobbyId = 0, uint32_t rangeFilter_startIndex = 0, uint32_t rangeFilter_max = 0, uint32_t flagFilter = 0, uint32_t flagAttr = 0, Vec<np2_structs_IntSearchFilter> intFilter = 0, Vec<np2_structs_BinSearchFilter> binFilter = 0, Vec<np2_structs_uint16> attrId = 0) {
		np2_structs_SearchRoomRequest* m = b.New<np2_structs_SearchRoomRequest>();
		m->option = option;
		m->worldId = worldId;
		m->lobbyId = lobbyId;
		m->rangeFilter_startIndex = rangeFilter_startIndex;
		m->rangeFilter_max = rangeFilter_max;
		m->flagFilter = flagFilter;
		m->flagAttr = flagAttr;
		m->intFilter = intFilter.p; m->intFilter_count = intFilter.n;
		m->binFilter = binFilter.p; m->binFilter_count = binFilter.n;
		m->attrId = attrId.p; m->attrId_count = attrId.n;
		return { m };
	}
	struct SearchRoomRequestBuilder {
		np2_structs_SearchRoomRequest* m;
		explicit SearchRoomRequestBuilder(Builder& b) : m(b.New<np2_structs_SearchRoomRequest>()) {  }
		void add_option(int32_t option) { m->option = option; }
		void add_worldId(uint32_t worldId) { m->worldId = worldId; }
		void add_lobbyId(uint64_t lobbyId) { m->lobbyId = lobbyId; }
		void add_rangeFilter_startIndex(uint32_t rangeFilter_startIndex) { m->rangeFilter_startIndex = rangeFilter_startIndex; }
		void add_rangeFilter_max(uint32_t rangeFilter_max) { m->rangeFilter_max = rangeFilter_max; }
		void add_flagFilter(uint32_t flagFilter) { m->flagFilter = flagFilter; }
		void add_flagAttr(uint32_t flagAttr) { m->flagAttr = flagAttr; }
		void add_intFilter(Vec<np2_structs_IntSearchFilter> intFilter) { m->intFilter = intFilter.p; m->intFilter_count = intFilter.n; }
		void add_binFilter(Vec<np2_structs_BinSearchFilter> binFilter) { m->binFilter = binFilter.p; m->binFilter_count = binFilter.n; }
		void add_attrId(Vec<np2_structs_uint16> attrId) { m->attrId = attrId.p; m->attrId_count = attrId.n; }
		Ref<np2_structs_SearchRoomRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SearchRoomResponse> { static const pb_msgdesc_t* get() { return np2_structs_SearchRoomResponse_fields; } };
	inline Ref<np2_structs_SearchRoomResponse> CreateSearchRoomResponse(Builder& b, uint32_t startIndex = 0, uint32_t total = 0, Vec<np2_structs_RoomDataExternal> rooms = 0) {
		np2_structs_SearchRoomResponse* m = b.New<np2_structs_SearchRoomResponse>();
		m->startIndex = startIndex;
		m->total = total;
		m->rooms = rooms.p; m->rooms_count = rooms.n;
		return { m };
	}
	struct SearchRoomResponseBuilder {
		np2_structs_SearchRoomResponse* m;
		explicit SearchRoomResponseBuilder(Builder& b) : m(b.New<np2_structs_SearchRoomResponse>()) {  }
		void add_startIndex(uint32_t startIndex) { m->startIndex = startIndex; }
		void add_total(uint32_t total) { m->total = total; }
		void add_rooms(Vec<np2_structs_RoomDataExternal> rooms) { m->rooms = rooms.p; m->rooms_count = rooms.n; }
		Ref<np2_structs_SearchRoomResponse> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_CreateJoinRoomRequest> { static const pb_msgdesc_t* get() { return np2_structs_CreateJoinRoomRequest_fields; } };
	inline Ref<np2_structs_CreateJoinRoomRequest> CreateCreateJoinRoomRequest(Builder& b, uint32_t worldId = 0, uint64_t lobbyId = 0, uint32_t maxSlot = 0, uint32_t flagAttr = 0, Vec<np2_structs_BinAttr> roomBinAttrInternal = 0, Vec<np2_structs_IntAttr> roomSearchableIntAttrExternal = 0, Vec<np2_structs_BinAttr> roomSearchableBinAttrExternal = 0, Vec<np2_structs_BinAttr> roomBinAttrExternal = 0, BytesRef roomPassword = 0, Vec<np2_structs_GroupConfig> groupConfig = 0, uint64_t passwordSlotMask = 0, Vec<char*> allowedUser = 0, Vec<char*> blockedUser = 0, BytesRef joinRoomGroupLabel = 0, Vec<np2_structs_BinAttr> roomMemberBinAttrInternal = 0, uint32_t teamId = 0, Ref<np2_structs_OptParam> sigOptParam = 0) {
		np2_structs_CreateJoinRoomRequest* m = b.New<np2_structs_CreateJoinRoomRequest>();
		m->worldId = worldId;
		m->lobbyId = lobbyId;
		m->maxSlot = maxSlot;
		m->flagAttr = flagAttr;
		m->roomBinAttrInternal = roomBinAttrInternal.p; m->roomBinAttrInternal_count = roomBinAttrInternal.n;
		m->roomSearchableIntAttrExternal = roomSearchableIntAttrExternal.p; m->roomSearchableIntAttrExternal_count = roomSearchableIntAttrExternal.n;
		m->roomSearchableBinAttrExternal = roomSearchableBinAttrExternal.p; m->roomSearchableBinAttrExternal_count = roomSearchableBinAttrExternal.n;
		m->roomBinAttrExternal = roomBinAttrExternal.p; m->roomBinAttrExternal_count = roomBinAttrExternal.n;
		m->roomPassword = roomPassword.p;
		m->groupConfig = groupConfig.p; m->groupConfig_count = groupConfig.n;
		m->passwordSlotMask = passwordSlotMask;
		m->allowedUser = allowedUser.p; m->allowedUser_count = allowedUser.n;
		m->blockedUser = blockedUser.p; m->blockedUser_count = blockedUser.n;
		m->joinRoomGroupLabel = joinRoomGroupLabel.p;
		m->roomMemberBinAttrInternal = roomMemberBinAttrInternal.p; m->roomMemberBinAttrInternal_count = roomMemberBinAttrInternal.n;
		m->has_teamId = true; m->teamId.value = teamId;
		if (sigOptParam.p) { m->has_sigOptParam = true; m->sigOptParam = *sigOptParam.p; }
		return { m };
	}
	struct CreateJoinRoomRequestBuilder {
		np2_structs_CreateJoinRoomRequest* m;
		explicit CreateJoinRoomRequestBuilder(Builder& b) : m(b.New<np2_structs_CreateJoinRoomRequest>()) { m->has_teamId = true; }
		void add_worldId(uint32_t worldId) { m->worldId = worldId; }
		void add_lobbyId(uint64_t lobbyId) { m->lobbyId = lobbyId; }
		void add_maxSlot(uint32_t maxSlot) { m->maxSlot = maxSlot; }
		void add_flagAttr(uint32_t flagAttr) { m->flagAttr = flagAttr; }
		void add_roomBinAttrInternal(Vec<np2_structs_BinAttr> roomBinAttrInternal) { m->roomBinAttrInternal = roomBinAttrInternal.p; m->roomBinAttrInternal_count = roomBinAttrInternal.n; }
		void add_roomSearchableIntAttrExternal(Vec<np2_structs_IntAttr> roomSearchableIntAttrExternal) { m->roomSearchableIntAttrExternal = roomSearchableIntAttrExternal.p; m->roomSearchableIntAttrExternal_count = roomSearchableIntAttrExternal.n; }
		void add_roomSearchableBinAttrExternal(Vec<np2_structs_BinAttr> roomSearchableBinAttrExternal) { m->roomSearchableBinAttrExternal = roomSearchableBinAttrExternal.p; m->roomSearchableBinAttrExternal_count = roomSearchableBinAttrExternal.n; }
		void add_roomBinAttrExternal(Vec<np2_structs_BinAttr> roomBinAttrExternal) { m->roomBinAttrExternal = roomBinAttrExternal.p; m->roomBinAttrExternal_count = roomBinAttrExternal.n; }
		void add_roomPassword(BytesRef roomPassword) { m->roomPassword = roomPassword.p; }
		void add_groupConfig(Vec<np2_structs_GroupConfig> groupConfig) { m->groupConfig = groupConfig.p; m->groupConfig_count = groupConfig.n; }
		void add_passwordSlotMask(uint64_t passwordSlotMask) { m->passwordSlotMask = passwordSlotMask; }
		void add_allowedUser(Vec<char*> allowedUser) { m->allowedUser = allowedUser.p; m->allowedUser_count = allowedUser.n; }
		void add_blockedUser(Vec<char*> blockedUser) { m->blockedUser = blockedUser.p; m->blockedUser_count = blockedUser.n; }
		void add_joinRoomGroupLabel(BytesRef joinRoomGroupLabel) { m->joinRoomGroupLabel = joinRoomGroupLabel.p; }
		void add_roomMemberBinAttrInternal(Vec<np2_structs_BinAttr> roomMemberBinAttrInternal) { m->roomMemberBinAttrInternal = roomMemberBinAttrInternal.p; m->roomMemberBinAttrInternal_count = roomMemberBinAttrInternal.n; }
		void add_teamId(uint32_t teamId) { m->has_teamId = true; m->teamId.value = teamId; }
		void add_sigOptParam(Ref<np2_structs_OptParam> sigOptParam) { if (sigOptParam.p) { m->has_sigOptParam = true; m->sigOptParam = *sigOptParam.p; } }
		Ref<np2_structs_CreateJoinRoomRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_CreateRoomResponse> { static const pb_msgdesc_t* get() { return np2_structs_CreateRoomResponse_fields; } };
	inline Ref<np2_structs_CreateRoomResponse> CreateCreateRoomResponse(Builder& b, Ref<np2_structs_RoomDataInternal> internal = 0, Ref<np2_structs_OptParam> opt_param = 0) {
		np2_structs_CreateRoomResponse* m = b.New<np2_structs_CreateRoomResponse>();
		if (internal.p) { m->has_internal = true; m->internal = *internal.p; }
		if (opt_param.p) { m->has_opt_param = true; m->opt_param = *opt_param.p; }
		return { m };
	}
	struct CreateRoomResponseBuilder {
		np2_structs_CreateRoomResponse* m;
		explicit CreateRoomResponseBuilder(Builder& b) : m(b.New<np2_structs_CreateRoomResponse>()) {  }
		void add_internal(Ref<np2_structs_RoomDataInternal> internal) { if (internal.p) { m->has_internal = true; m->internal = *internal.p; } }
		void add_opt_param(Ref<np2_structs_OptParam> opt_param) { if (opt_param.p) { m->has_opt_param = true; m->opt_param = *opt_param.p; } }
		Ref<np2_structs_CreateRoomResponse> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_JoinRoomRequest> { static const pb_msgdesc_t* get() { return np2_structs_JoinRoomRequest_fields; } };
	inline Ref<np2_structs_JoinRoomRequest> CreateJoinRoomRequest(Builder& b, uint64_t roomId = 0, BytesRef roomPassword = 0, BytesRef joinRoomGroupLabel = 0, Vec<np2_structs_BinAttr> roomMemberBinAttrInternal = 0, Ref<np2_structs_PresenceOptionData> optData = 0, uint32_t teamId = 0) {
		np2_structs_JoinRoomRequest* m = b.New<np2_structs_JoinRoomRequest>();
		m->roomId = roomId;
		m->roomPassword = roomPassword.p;
		m->joinRoomGroupLabel = joinRoomGroupLabel.p;
		m->roomMemberBinAttrInternal = roomMemberBinAttrInternal.p; m->roomMemberBinAttrInternal_count = roomMemberBinAttrInternal.n;
		if (optData.p) { m->has_optData = true; m->optData = *optData.p; }
		m->has_teamId = true; m->teamId.value = teamId;
		return { m };
	}
	struct JoinRoomRequestBuilder {
		np2_structs_JoinRoomRequest* m;
		explicit JoinRoomRequestBuilder(Builder& b) : m(b.New<np2_structs_JoinRoomRequest>()) { m->has_teamId = true; }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_roomPassword(BytesRef roomPassword) { m->roomPassword = roomPassword.p; }
		void add_joinRoomGroupLabel(BytesRef joinRoomGroupLabel) { m->joinRoomGroupLabel = joinRoomGroupLabel.p; }
		void add_roomMemberBinAttrInternal(Vec<np2_structs_BinAttr> roomMemberBinAttrInternal) { m->roomMemberBinAttrInternal = roomMemberBinAttrInternal.p; m->roomMemberBinAttrInternal_count = roomMemberBinAttrInternal.n; }
		void add_optData(Ref<np2_structs_PresenceOptionData> optData) { if (optData.p) { m->has_optData = true; m->optData = *optData.p; } }
		void add_teamId(uint32_t teamId) { m->has_teamId = true; m->teamId.value = teamId; }
		Ref<np2_structs_JoinRoomRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_JoinRoomResponse> { static const pb_msgdesc_t* get() { return np2_structs_JoinRoomResponse_fields; } };
	inline Ref<np2_structs_JoinRoomResponse> CreateJoinRoomResponse(Builder& b, Ref<np2_structs_RoomDataInternal> room_data = 0, Vec<np2_structs_Matching2SignalingInfo> signaling_data = 0, Ref<np2_structs_OptParam> opt_param = 0) {
		np2_structs_JoinRoomResponse* m = b.New<np2_structs_JoinRoomResponse>();
		if (room_data.p) { m->has_room_data = true; m->room_data = *room_data.p; }
		m->signaling_data = signaling_data.p; m->signaling_data_count = signaling_data.n;
		if (opt_param.p) { m->has_opt_param = true; m->opt_param = *opt_param.p; }
		return { m };
	}
	struct JoinRoomResponseBuilder {
		np2_structs_JoinRoomResponse* m;
		explicit JoinRoomResponseBuilder(Builder& b) : m(b.New<np2_structs_JoinRoomResponse>()) {  }
		void add_room_data(Ref<np2_structs_RoomDataInternal> room_data) { if (room_data.p) { m->has_room_data = true; m->room_data = *room_data.p; } }
		void add_signaling_data(Vec<np2_structs_Matching2SignalingInfo> signaling_data) { m->signaling_data = signaling_data.p; m->signaling_data_count = signaling_data.n; }
		void add_opt_param(Ref<np2_structs_OptParam> opt_param) { if (opt_param.p) { m->has_opt_param = true; m->opt_param = *opt_param.p; } }
		Ref<np2_structs_JoinRoomResponse> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_LeaveRoomRequest> { static const pb_msgdesc_t* get() { return np2_structs_LeaveRoomRequest_fields; } };
	inline Ref<np2_structs_LeaveRoomRequest> CreateLeaveRoomRequest(Builder& b, uint64_t roomId = 0, Ref<np2_structs_PresenceOptionData> optData = 0) {
		np2_structs_LeaveRoomRequest* m = b.New<np2_structs_LeaveRoomRequest>();
		m->roomId = roomId;
		if (optData.p) { m->has_optData = true; m->optData = *optData.p; }
		return { m };
	}
	struct LeaveRoomRequestBuilder {
		np2_structs_LeaveRoomRequest* m;
		explicit LeaveRoomRequestBuilder(Builder& b) : m(b.New<np2_structs_LeaveRoomRequest>()) {  }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_optData(Ref<np2_structs_PresenceOptionData> optData) { if (optData.p) { m->has_optData = true; m->optData = *optData.p; } }
		Ref<np2_structs_LeaveRoomRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetRoomDataExternalListRequest> { static const pb_msgdesc_t* get() { return np2_structs_GetRoomDataExternalListRequest_fields; } };
	inline Ref<np2_structs_GetRoomDataExternalListRequest> CreateGetRoomDataExternalListRequest(Builder& b, Vec<uint64_t> roomIds = 0, Vec<np2_structs_uint16> attrIds = 0) {
		np2_structs_GetRoomDataExternalListRequest* m = b.New<np2_structs_GetRoomDataExternalListRequest>();
		m->roomIds = roomIds.p; m->roomIds_count = roomIds.n;
		m->attrIds = attrIds.p; m->attrIds_count = attrIds.n;
		return { m };
	}
	struct GetRoomDataExternalListRequestBuilder {
		np2_structs_GetRoomDataExternalListRequest* m;
		explicit GetRoomDataExternalListRequestBuilder(Builder& b) : m(b.New<np2_structs_GetRoomDataExternalListRequest>()) {  }
		void add_roomIds(Vec<uint64_t> roomIds) { m->roomIds = roomIds.p; m->roomIds_count = roomIds.n; }
		void add_attrIds(Vec<np2_structs_uint16> attrIds) { m->attrIds = attrIds.p; m->attrIds_count = attrIds.n; }
		Ref<np2_structs_GetRoomDataExternalListRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetRoomDataExternalListResponse> { static const pb_msgdesc_t* get() { return np2_structs_GetRoomDataExternalListResponse_fields; } };
	inline Ref<np2_structs_GetRoomDataExternalListResponse> CreateGetRoomDataExternalListResponse(Builder& b, Vec<np2_structs_RoomDataExternal> rooms = 0) {
		np2_structs_GetRoomDataExternalListResponse* m = b.New<np2_structs_GetRoomDataExternalListResponse>();
		m->rooms = rooms.p; m->rooms_count = rooms.n;
		return { m };
	}
	struct GetRoomDataExternalListResponseBuilder {
		np2_structs_GetRoomDataExternalListResponse* m;
		explicit GetRoomDataExternalListResponseBuilder(Builder& b) : m(b.New<np2_structs_GetRoomDataExternalListResponse>()) {  }
		void add_rooms(Vec<np2_structs_RoomDataExternal> rooms) { m->rooms = rooms.p; m->rooms_count = rooms.n; }
		Ref<np2_structs_GetRoomDataExternalListResponse> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SetRoomDataExternalRequest> { static const pb_msgdesc_t* get() { return np2_structs_SetRoomDataExternalRequest_fields; } };
	inline Ref<np2_structs_SetRoomDataExternalRequest> CreateSetRoomDataExternalRequest(Builder& b, uint64_t roomId = 0, Vec<np2_structs_IntAttr> roomSearchableIntAttrExternal = 0, Vec<np2_structs_BinAttr> roomSearchableBinAttrExternal = 0, Vec<np2_structs_BinAttr> roomBinAttrExternal = 0) {
		np2_structs_SetRoomDataExternalRequest* m = b.New<np2_structs_SetRoomDataExternalRequest>();
		m->roomId = roomId;
		m->roomSearchableIntAttrExternal = roomSearchableIntAttrExternal.p; m->roomSearchableIntAttrExternal_count = roomSearchableIntAttrExternal.n;
		m->roomSearchableBinAttrExternal = roomSearchableBinAttrExternal.p; m->roomSearchableBinAttrExternal_count = roomSearchableBinAttrExternal.n;
		m->roomBinAttrExternal = roomBinAttrExternal.p; m->roomBinAttrExternal_count = roomBinAttrExternal.n;
		return { m };
	}
	struct SetRoomDataExternalRequestBuilder {
		np2_structs_SetRoomDataExternalRequest* m;
		explicit SetRoomDataExternalRequestBuilder(Builder& b) : m(b.New<np2_structs_SetRoomDataExternalRequest>()) {  }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_roomSearchableIntAttrExternal(Vec<np2_structs_IntAttr> roomSearchableIntAttrExternal) { m->roomSearchableIntAttrExternal = roomSearchableIntAttrExternal.p; m->roomSearchableIntAttrExternal_count = roomSearchableIntAttrExternal.n; }
		void add_roomSearchableBinAttrExternal(Vec<np2_structs_BinAttr> roomSearchableBinAttrExternal) { m->roomSearchableBinAttrExternal = roomSearchableBinAttrExternal.p; m->roomSearchableBinAttrExternal_count = roomSearchableBinAttrExternal.n; }
		void add_roomBinAttrExternal(Vec<np2_structs_BinAttr> roomBinAttrExternal) { m->roomBinAttrExternal = roomBinAttrExternal.p; m->roomBinAttrExternal_count = roomBinAttrExternal.n; }
		Ref<np2_structs_SetRoomDataExternalRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SetRoomDataInternalRequest> { static const pb_msgdesc_t* get() { return np2_structs_SetRoomDataInternalRequest_fields; } };
	inline Ref<np2_structs_SetRoomDataInternalRequest> CreateSetRoomDataInternalRequest(Builder& b, uint64_t roomId = 0, uint32_t flagFilter = 0, uint32_t flagAttr = 0, Vec<np2_structs_BinAttr> roomBinAttrInternal = 0, Vec<np2_structs_RoomGroupPasswordConfig> passwordConfig = 0, Vec<uint64_t> passwordSlotMask = 0, Vec<np2_structs_uint16> ownerPrivilegeRank = 0) {
		np2_structs_SetRoomDataInternalRequest* m = b.New<np2_structs_SetRoomDataInternalRequest>();
		m->roomId = roomId;
		m->flagFilter = flagFilter;
		m->flagAttr = flagAttr;
		m->roomBinAttrInternal = roomBinAttrInternal.p; m->roomBinAttrInternal_count = roomBinAttrInternal.n;
		m->passwordConfig = passwordConfig.p; m->passwordConfig_count = passwordConfig.n;
		m->passwordSlotMask = passwordSlotMask.p; m->passwordSlotMask_count = passwordSlotMask.n;
		m->ownerPrivilegeRank = ownerPrivilegeRank.p; m->ownerPrivilegeRank_count = ownerPrivilegeRank.n;
		return { m };
	}
	struct SetRoomDataInternalRequestBuilder {
		np2_structs_SetRoomDataInternalRequest* m;
		explicit SetRoomDataInternalRequestBuilder(Builder& b) : m(b.New<np2_structs_SetRoomDataInternalRequest>()) {  }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_flagFilter(uint32_t flagFilter) { m->flagFilter = flagFilter; }
		void add_flagAttr(uint32_t flagAttr) { m->flagAttr = flagAttr; }
		void add_roomBinAttrInternal(Vec<np2_structs_BinAttr> roomBinAttrInternal) { m->roomBinAttrInternal = roomBinAttrInternal.p; m->roomBinAttrInternal_count = roomBinAttrInternal.n; }
		void add_passwordConfig(Vec<np2_structs_RoomGroupPasswordConfig> passwordConfig) { m->passwordConfig = passwordConfig.p; m->passwordConfig_count = passwordConfig.n; }
		void add_passwordSlotMask(Vec<uint64_t> passwordSlotMask) { m->passwordSlotMask = passwordSlotMask.p; m->passwordSlotMask_count = passwordSlotMask.n; }
		void add_ownerPrivilegeRank(Vec<np2_structs_uint16> ownerPrivilegeRank) { m->ownerPrivilegeRank = ownerPrivilegeRank.p; m->ownerPrivilegeRank_count = ownerPrivilegeRank.n; }
		Ref<np2_structs_SetRoomDataInternalRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetRoomMemberDataInternalRequest> { static const pb_msgdesc_t* get() { return np2_structs_GetRoomMemberDataInternalRequest_fields; } };
	inline Ref<np2_structs_GetRoomMemberDataInternalRequest> CreateGetRoomMemberDataInternalRequest(Builder& b, uint64_t roomId = 0, uint32_t memberId = 0, Vec<np2_structs_uint16> attrId = 0) {
		np2_structs_GetRoomMemberDataInternalRequest* m = b.New<np2_structs_GetRoomMemberDataInternalRequest>();
		m->roomId = roomId;
		m->has_memberId = true; m->memberId.value = memberId;
		m->attrId = attrId.p; m->attrId_count = attrId.n;
		return { m };
	}
	struct GetRoomMemberDataInternalRequestBuilder {
		np2_structs_GetRoomMemberDataInternalRequest* m;
		explicit GetRoomMemberDataInternalRequestBuilder(Builder& b) : m(b.New<np2_structs_GetRoomMemberDataInternalRequest>()) { m->has_memberId = true; }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_memberId(uint32_t memberId) { m->has_memberId = true; m->memberId.value = memberId; }
		void add_attrId(Vec<np2_structs_uint16> attrId) { m->attrId = attrId.p; m->attrId_count = attrId.n; }
		Ref<np2_structs_GetRoomMemberDataInternalRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SetRoomMemberDataInternalRequest> { static const pb_msgdesc_t* get() { return np2_structs_SetRoomMemberDataInternalRequest_fields; } };
	inline Ref<np2_structs_SetRoomMemberDataInternalRequest> CreateSetRoomMemberDataInternalRequest(Builder& b, uint64_t roomId = 0, uint32_t memberId = 0, uint32_t teamId = 0, Vec<np2_structs_BinAttr> roomMemberBinAttrInternal = 0) {
		np2_structs_SetRoomMemberDataInternalRequest* m = b.New<np2_structs_SetRoomMemberDataInternalRequest>();
		m->roomId = roomId;
		m->has_memberId = true; m->memberId.value = memberId;
		m->has_teamId = true; m->teamId.value = teamId;
		m->roomMemberBinAttrInternal = roomMemberBinAttrInternal.p; m->roomMemberBinAttrInternal_count = roomMemberBinAttrInternal.n;
		return { m };
	}
	struct SetRoomMemberDataInternalRequestBuilder {
		np2_structs_SetRoomMemberDataInternalRequest* m;
		explicit SetRoomMemberDataInternalRequestBuilder(Builder& b) : m(b.New<np2_structs_SetRoomMemberDataInternalRequest>()) { m->has_memberId = true; m->has_teamId = true; }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_memberId(uint32_t memberId) { m->has_memberId = true; m->memberId.value = memberId; }
		void add_teamId(uint32_t teamId) { m->has_teamId = true; m->teamId.value = teamId; }
		void add_roomMemberBinAttrInternal(Vec<np2_structs_BinAttr> roomMemberBinAttrInternal) { m->roomMemberBinAttrInternal = roomMemberBinAttrInternal.p; m->roomMemberBinAttrInternal_count = roomMemberBinAttrInternal.n; }
		Ref<np2_structs_SetRoomMemberDataInternalRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SetUserInfo> { static const pb_msgdesc_t* get() { return np2_structs_SetUserInfo_fields; } };
	inline Ref<np2_structs_SetUserInfo> CreateSetUserInfo(Builder& b, uint32_t serverId = 0, Vec<np2_structs_BinAttr> userBinAttr = 0) {
		np2_structs_SetUserInfo* m = b.New<np2_structs_SetUserInfo>();
		m->has_serverId = true; m->serverId.value = serverId;
		m->userBinAttr = userBinAttr.p; m->userBinAttr_count = userBinAttr.n;
		return { m };
	}
	struct SetUserInfoBuilder {
		np2_structs_SetUserInfo* m;
		explicit SetUserInfoBuilder(Builder& b) : m(b.New<np2_structs_SetUserInfo>()) { m->has_serverId = true; }
		void add_serverId(uint32_t serverId) { m->has_serverId = true; m->serverId.value = serverId; }
		void add_userBinAttr(Vec<np2_structs_BinAttr> userBinAttr) { m->userBinAttr = userBinAttr.p; m->userBinAttr_count = userBinAttr.n; }
		Ref<np2_structs_SetUserInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetRoomDataInternalRequest> { static const pb_msgdesc_t* get() { return np2_structs_GetRoomDataInternalRequest_fields; } };
	inline Ref<np2_structs_GetRoomDataInternalRequest> CreateGetRoomDataInternalRequest(Builder& b, uint64_t roomId = 0, Vec<np2_structs_uint16> attrId = 0) {
		np2_structs_GetRoomDataInternalRequest* m = b.New<np2_structs_GetRoomDataInternalRequest>();
		m->roomId = roomId;
		m->attrId = attrId.p; m->attrId_count = attrId.n;
		return { m };
	}
	struct GetRoomDataInternalRequestBuilder {
		np2_structs_GetRoomDataInternalRequest* m;
		explicit GetRoomDataInternalRequestBuilder(Builder& b) : m(b.New<np2_structs_GetRoomDataInternalRequest>()) {  }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_attrId(Vec<np2_structs_uint16> attrId) { m->attrId = attrId.p; m->attrId_count = attrId.n; }
		Ref<np2_structs_GetRoomDataInternalRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomMemberUpdateInfo> { static const pb_msgdesc_t* get() { return np2_structs_RoomMemberUpdateInfo_fields; } };
	inline Ref<np2_structs_RoomMemberUpdateInfo> CreateRoomMemberUpdateInfo(Builder& b, Ref<np2_structs_RoomMemberDataInternal> roomMemberDataInternal = 0, uint32_t eventCause = 0, Ref<np2_structs_PresenceOptionData> optData = 0) {
		np2_structs_RoomMemberUpdateInfo* m = b.New<np2_structs_RoomMemberUpdateInfo>();
		if (roomMemberDataInternal.p) { m->has_roomMemberDataInternal = true; m->roomMemberDataInternal = *roomMemberDataInternal.p; }
		m->has_eventCause = true; m->eventCause.value = eventCause;
		if (optData.p) { m->has_optData = true; m->optData = *optData.p; }
		return { m };
	}
	struct RoomMemberUpdateInfoBuilder {
		np2_structs_RoomMemberUpdateInfo* m;
		explicit RoomMemberUpdateInfoBuilder(Builder& b) : m(b.New<np2_structs_RoomMemberUpdateInfo>()) { m->has_eventCause = true; }
		void add_roomMemberDataInternal(Ref<np2_structs_RoomMemberDataInternal> roomMemberDataInternal) { if (roomMemberDataInternal.p) { m->has_roomMemberDataInternal = true; m->roomMemberDataInternal = *roomMemberDataInternal.p; } }
		void add_eventCause(uint32_t eventCause) { m->has_eventCause = true; m->eventCause.value = eventCause; }
		void add_optData(Ref<np2_structs_PresenceOptionData> optData) { if (optData.p) { m->has_optData = true; m->optData = *optData.p; } }
		Ref<np2_structs_RoomMemberUpdateInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_NotificationUserJoinedRoom> { static const pb_msgdesc_t* get() { return np2_structs_NotificationUserJoinedRoom_fields; } };
	inline Ref<np2_structs_NotificationUserJoinedRoom> CreateNotificationUserJoinedRoom(Builder& b, uint64_t room_id = 0, Ref<np2_structs_RoomMemberUpdateInfo> update_info = 0, Ref<np2_structs_SignalingAddr> signaling = 0) {
		np2_structs_NotificationUserJoinedRoom* m = b.New<np2_structs_NotificationUserJoinedRoom>();
		m->room_id = room_id;
		if (update_info.p) { m->has_update_info = true; m->update_info = *update_info.p; }
		if (signaling.p) { m->has_signaling = true; m->signaling = *signaling.p; }
		return { m };
	}
	struct NotificationUserJoinedRoomBuilder {
		np2_structs_NotificationUserJoinedRoom* m;
		explicit NotificationUserJoinedRoomBuilder(Builder& b) : m(b.New<np2_structs_NotificationUserJoinedRoom>()) {  }
		void add_room_id(uint64_t room_id) { m->room_id = room_id; }
		void add_update_info(Ref<np2_structs_RoomMemberUpdateInfo> update_info) { if (update_info.p) { m->has_update_info = true; m->update_info = *update_info.p; } }
		void add_signaling(Ref<np2_structs_SignalingAddr> signaling) { if (signaling.p) { m->has_signaling = true; m->signaling = *signaling.p; } }
		Ref<np2_structs_NotificationUserJoinedRoom> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomUpdateInfo> { static const pb_msgdesc_t* get() { return np2_structs_RoomUpdateInfo_fields; } };
	inline Ref<np2_structs_RoomUpdateInfo> CreateRoomUpdateInfo(Builder& b, uint32_t eventCause = 0, int32_t errorCode = 0, Ref<np2_structs_PresenceOptionData> optData = 0) {
		np2_structs_RoomUpdateInfo* m = b.New<np2_structs_RoomUpdateInfo>();
		m->has_eventCause = true; m->eventCause.value = eventCause;
		m->errorCode = errorCode;
		if (optData.p) { m->has_optData = true; m->optData = *optData.p; }
		return { m };
	}
	struct RoomUpdateInfoBuilder {
		np2_structs_RoomUpdateInfo* m;
		explicit RoomUpdateInfoBuilder(Builder& b) : m(b.New<np2_structs_RoomUpdateInfo>()) { m->has_eventCause = true; }
		void add_eventCause(uint32_t eventCause) { m->has_eventCause = true; m->eventCause.value = eventCause; }
		void add_errorCode(int32_t errorCode) { m->errorCode = errorCode; }
		void add_optData(Ref<np2_structs_PresenceOptionData> optData) { if (optData.p) { m->has_optData = true; m->optData = *optData.p; } }
		Ref<np2_structs_RoomUpdateInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomDataInternalUpdateInfo> { static const pb_msgdesc_t* get() { return np2_structs_RoomDataInternalUpdateInfo_fields; } };
	inline Ref<np2_structs_RoomDataInternalUpdateInfo> CreateRoomDataInternalUpdateInfo(Builder& b, Ref<np2_structs_RoomDataInternal> newRoomDataInternal = 0, uint32_t prevFlagAttr = 0, uint64_t prevRoomPasswordSlotMask = 0, BytesRef newRoomGroup = 0, Vec<np2_structs_uint16> newRoomBinAttrInternal = 0) {
		np2_structs_RoomDataInternalUpdateInfo* m = b.New<np2_structs_RoomDataInternalUpdateInfo>();
		if (newRoomDataInternal.p) { m->has_newRoomDataInternal = true; m->newRoomDataInternal = *newRoomDataInternal.p; }
		m->prevFlagAttr = prevFlagAttr;
		m->prevRoomPasswordSlotMask = prevRoomPasswordSlotMask;
		m->newRoomGroup = newRoomGroup.p;
		m->newRoomBinAttrInternal = newRoomBinAttrInternal.p; m->newRoomBinAttrInternal_count = newRoomBinAttrInternal.n;
		return { m };
	}
	struct RoomDataInternalUpdateInfoBuilder {
		np2_structs_RoomDataInternalUpdateInfo* m;
		explicit RoomDataInternalUpdateInfoBuilder(Builder& b) : m(b.New<np2_structs_RoomDataInternalUpdateInfo>()) {  }
		void add_newRoomDataInternal(Ref<np2_structs_RoomDataInternal> newRoomDataInternal) { if (newRoomDataInternal.p) { m->has_newRoomDataInternal = true; m->newRoomDataInternal = *newRoomDataInternal.p; } }
		void add_prevFlagAttr(uint32_t prevFlagAttr) { m->prevFlagAttr = prevFlagAttr; }
		void add_prevRoomPasswordSlotMask(uint64_t prevRoomPasswordSlotMask) { m->prevRoomPasswordSlotMask = prevRoomPasswordSlotMask; }
		void add_newRoomGroup(BytesRef newRoomGroup) { m->newRoomGroup = newRoomGroup.p; }
		void add_newRoomBinAttrInternal(Vec<np2_structs_uint16> newRoomBinAttrInternal) { m->newRoomBinAttrInternal = newRoomBinAttrInternal.p; m->newRoomBinAttrInternal_count = newRoomBinAttrInternal.n; }
		Ref<np2_structs_RoomDataInternalUpdateInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomMemberDataInternalUpdateInfo> { static const pb_msgdesc_t* get() { return np2_structs_RoomMemberDataInternalUpdateInfo_fields; } };
	inline Ref<np2_structs_RoomMemberDataInternalUpdateInfo> CreateRoomMemberDataInternalUpdateInfo(Builder& b, Ref<np2_structs_RoomMemberDataInternal> newRoomMemberDataInternal = 0, uint32_t prevFlagAttr = 0, uint32_t prevTeamId = 0, Vec<np2_structs_uint16> newRoomMemberBinAttrInternal = 0) {
		np2_structs_RoomMemberDataInternalUpdateInfo* m = b.New<np2_structs_RoomMemberDataInternalUpdateInfo>();
		if (newRoomMemberDataInternal.p) { m->has_newRoomMemberDataInternal = true; m->newRoomMemberDataInternal = *newRoomMemberDataInternal.p; }
		m->prevFlagAttr = prevFlagAttr;
		m->has_prevTeamId = true; m->prevTeamId.value = prevTeamId;
		m->newRoomMemberBinAttrInternal = newRoomMemberBinAttrInternal.p; m->newRoomMemberBinAttrInternal_count = newRoomMemberBinAttrInternal.n;
		return { m };
	}
	struct RoomMemberDataInternalUpdateInfoBuilder {
		np2_structs_RoomMemberDataInternalUpdateInfo* m;
		explicit RoomMemberDataInternalUpdateInfoBuilder(Builder& b) : m(b.New<np2_structs_RoomMemberDataInternalUpdateInfo>()) { m->has_prevTeamId = true; }
		void add_newRoomMemberDataInternal(Ref<np2_structs_RoomMemberDataInternal> newRoomMemberDataInternal) { if (newRoomMemberDataInternal.p) { m->has_newRoomMemberDataInternal = true; m->newRoomMemberDataInternal = *newRoomMemberDataInternal.p; } }
		void add_prevFlagAttr(uint32_t prevFlagAttr) { m->prevFlagAttr = prevFlagAttr; }
		void add_prevTeamId(uint32_t prevTeamId) { m->has_prevTeamId = true; m->prevTeamId.value = prevTeamId; }
		void add_newRoomMemberBinAttrInternal(Vec<np2_structs_uint16> newRoomMemberBinAttrInternal) { m->newRoomMemberBinAttrInternal = newRoomMemberBinAttrInternal.p; m->newRoomMemberBinAttrInternal_count = newRoomMemberBinAttrInternal.n; }
		Ref<np2_structs_RoomMemberDataInternalUpdateInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetPingInfoResponse> { static const pb_msgdesc_t* get() { return np2_structs_GetPingInfoResponse_fields; } };
	inline Ref<np2_structs_GetPingInfoResponse> CreateGetPingInfoResponse(Builder& b, uint32_t serverId = 0, uint32_t worldId = 0, uint64_t roomId = 0, uint32_t rtt = 0) {
		np2_structs_GetPingInfoResponse* m = b.New<np2_structs_GetPingInfoResponse>();
		m->has_serverId = true; m->serverId.value = serverId;
		m->worldId = worldId;
		m->roomId = roomId;
		m->rtt = rtt;
		return { m };
	}
	struct GetPingInfoResponseBuilder {
		np2_structs_GetPingInfoResponse* m;
		explicit GetPingInfoResponseBuilder(Builder& b) : m(b.New<np2_structs_GetPingInfoResponse>()) { m->has_serverId = true; }
		void add_serverId(uint32_t serverId) { m->has_serverId = true; m->serverId.value = serverId; }
		void add_worldId(uint32_t worldId) { m->worldId = worldId; }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_rtt(uint32_t rtt) { m->rtt = rtt; }
		Ref<np2_structs_GetPingInfoResponse> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SendRoomMessageRequest> { static const pb_msgdesc_t* get() { return np2_structs_SendRoomMessageRequest_fields; } };
	inline Ref<np2_structs_SendRoomMessageRequest> CreateSendRoomMessageRequest(Builder& b, uint64_t roomId = 0, uint32_t castType = 0, Vec<np2_structs_uint16> dst = 0, BytesRef msg = 0, uint32_t option = 0) {
		np2_structs_SendRoomMessageRequest* m = b.New<np2_structs_SendRoomMessageRequest>();
		m->roomId = roomId;
		m->has_castType = true; m->castType.value = castType;
		m->dst = dst.p; m->dst_count = dst.n;
		m->msg = msg.p;
		m->has_option = true; m->option.value = option;
		return { m };
	}
	struct SendRoomMessageRequestBuilder {
		np2_structs_SendRoomMessageRequest* m;
		explicit SendRoomMessageRequestBuilder(Builder& b) : m(b.New<np2_structs_SendRoomMessageRequest>()) { m->has_castType = true; m->has_option = true; }
		void add_roomId(uint64_t roomId) { m->roomId = roomId; }
		void add_castType(uint32_t castType) { m->has_castType = true; m->castType.value = castType; }
		void add_dst(Vec<np2_structs_uint16> dst) { m->dst = dst.p; m->dst_count = dst.n; }
		void add_msg(BytesRef msg) { m->msg = msg.p; }
		void add_option(uint32_t option) { m->has_option = true; m->option.value = option; }
		Ref<np2_structs_SendRoomMessageRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomMessageInfo> { static const pb_msgdesc_t* get() { return np2_structs_RoomMessageInfo_fields; } };
	inline Ref<np2_structs_RoomMessageInfo> CreateRoomMessageInfo(Builder& b, bool filtered = 0, uint32_t castType = 0, Vec<np2_structs_uint16> dst = 0, Ref<np2_structs_UserInfo> srcMember = 0, BytesRef msg = 0) {
		np2_structs_RoomMessageInfo* m = b.New<np2_structs_RoomMessageInfo>();
		m->filtered = filtered;
		m->has_castType = true; m->castType.value = castType;
		m->dst = dst.p; m->dst_count = dst.n;
		if (srcMember.p) { m->has_srcMember = true; m->srcMember = *srcMember.p; }
		m->msg = msg.p;
		return { m };
	}
	struct RoomMessageInfoBuilder {
		np2_structs_RoomMessageInfo* m;
		explicit RoomMessageInfoBuilder(Builder& b) : m(b.New<np2_structs_RoomMessageInfo>()) { m->has_castType = true; }
		void add_filtered(bool filtered) { m->filtered = filtered; }
		void add_castType(uint32_t castType) { m->has_castType = true; m->castType.value = castType; }
		void add_dst(Vec<np2_structs_uint16> dst) { m->dst = dst.p; m->dst_count = dst.n; }
		void add_srcMember(Ref<np2_structs_UserInfo> srcMember) { if (srcMember.p) { m->has_srcMember = true; m->srcMember = *srcMember.p; } }
		void add_msg(BytesRef msg) { m->msg = msg.p; }
		Ref<np2_structs_RoomMessageInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_MessageDetails> { static const pb_msgdesc_t* get() { return np2_structs_MessageDetails_fields; } };
	inline Ref<np2_structs_MessageDetails> CreateMessageDetails(Builder& b, StrRef communicationId = 0, uint64_t msgId = 0, uint32_t mainType = 0, uint32_t subType = 0, uint32_t msgFeatures = 0, StrRef subject = 0, StrRef body = 0, BytesRef data = 0) {
		np2_structs_MessageDetails* m = b.New<np2_structs_MessageDetails>();
		m->communicationId = communicationId.p;
		m->msgId = msgId;
		m->has_mainType = true; m->mainType.value = mainType;
		m->has_subType = true; m->subType.value = subType;
		m->msgFeatures = msgFeatures;
		m->subject = subject.p;
		m->body = body.p;
		m->data = data.p;
		return { m };
	}
	struct MessageDetailsBuilder {
		np2_structs_MessageDetails* m;
		explicit MessageDetailsBuilder(Builder& b) : m(b.New<np2_structs_MessageDetails>()) { m->has_mainType = true; m->has_subType = true; }
		void add_communicationId(StrRef communicationId) { m->communicationId = communicationId.p; }
		void add_msgId(uint64_t msgId) { m->msgId = msgId; }
		void add_mainType(uint32_t mainType) { m->has_mainType = true; m->mainType.value = mainType; }
		void add_subType(uint32_t subType) { m->has_subType = true; m->subType.value = subType; }
		void add_msgFeatures(uint32_t msgFeatures) { m->msgFeatures = msgFeatures; }
		void add_subject(StrRef subject) { m->subject = subject.p; }
		void add_body(StrRef body) { m->body = body.p; }
		void add_data(BytesRef data) { m->data = data.p; }
		Ref<np2_structs_MessageDetails> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SendMessageRequest> { static const pb_msgdesc_t* get() { return np2_structs_SendMessageRequest_fields; } };
	inline Ref<np2_structs_SendMessageRequest> CreateSendMessageRequest(Builder& b, BytesRef message = 0, Vec<char*> npids = 0) {
		np2_structs_SendMessageRequest* m = b.New<np2_structs_SendMessageRequest>();
		m->message = message.p;
		m->npids = npids.p; m->npids_count = npids.n;
		return { m };
	}
	struct SendMessageRequestBuilder {
		np2_structs_SendMessageRequest* m;
		explicit SendMessageRequestBuilder(Builder& b) : m(b.New<np2_structs_SendMessageRequest>()) {  }
		void add_message(BytesRef message) { m->message = message.p; }
		void add_npids(Vec<char*> npids) { m->npids = npids.p; m->npids_count = npids.n; }
		Ref<np2_structs_SendMessageRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_BoardInfo> { static const pb_msgdesc_t* get() { return np2_structs_BoardInfo_fields; } };
	inline Ref<np2_structs_BoardInfo> CreateBoardInfo(Builder& b, uint32_t rankLimit = 0, uint32_t updateMode = 0, uint32_t sortMode = 0, uint32_t uploadNumLimit = 0, uint32_t uploadSizeLimit = 0) {
		np2_structs_BoardInfo* m = b.New<np2_structs_BoardInfo>();
		m->rankLimit = rankLimit;
		m->updateMode = updateMode;
		m->sortMode = sortMode;
		m->uploadNumLimit = uploadNumLimit;
		m->uploadSizeLimit = uploadSizeLimit;
		return { m };
	}
	struct BoardInfoBuilder {
		np2_structs_BoardInfo* m;
		explicit BoardInfoBuilder(Builder& b) : m(b.New<np2_structs_BoardInfo>()) {  }
		void add_rankLimit(uint32_t rankLimit) { m->rankLimit = rankLimit; }
		void add_updateMode(uint32_t updateMode) { m->updateMode = updateMode; }
		void add_sortMode(uint32_t sortMode) { m->sortMode = sortMode; }
		void add_uploadNumLimit(uint32_t uploadNumLimit) { m->uploadNumLimit = uploadNumLimit; }
		void add_uploadSizeLimit(uint32_t uploadSizeLimit) { m->uploadSizeLimit = uploadSizeLimit; }
		Ref<np2_structs_BoardInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RecordScoreRequest> { static const pb_msgdesc_t* get() { return np2_structs_RecordScoreRequest_fields; } };
	inline Ref<np2_structs_RecordScoreRequest> CreateRecordScoreRequest(Builder& b, uint32_t boardId = 0, int32_t pcId = 0, int64_t score = 0, StrRef comment = 0, BytesRef data = 0) {
		np2_structs_RecordScoreRequest* m = b.New<np2_structs_RecordScoreRequest>();
		m->boardId = boardId;
		m->pcId = pcId;
		m->score = score;
		m->comment = comment.p;
		m->data = data.p;
		return { m };
	}
	struct RecordScoreRequestBuilder {
		np2_structs_RecordScoreRequest* m;
		explicit RecordScoreRequestBuilder(Builder& b) : m(b.New<np2_structs_RecordScoreRequest>()) {  }
		void add_boardId(uint32_t boardId) { m->boardId = boardId; }
		void add_pcId(int32_t pcId) { m->pcId = pcId; }
		void add_score(int64_t score) { m->score = score; }
		void add_comment(StrRef comment) { m->comment = comment.p; }
		void add_data(BytesRef data) { m->data = data.p; }
		Ref<np2_structs_RecordScoreRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetScoreRangeRequest> { static const pb_msgdesc_t* get() { return np2_structs_GetScoreRangeRequest_fields; } };
	inline Ref<np2_structs_GetScoreRangeRequest> CreateGetScoreRangeRequest(Builder& b, uint32_t boardId = 0, uint32_t startRank = 0, uint32_t numRanks = 0, bool withComment = 0, bool withGameInfo = 0) {
		np2_structs_GetScoreRangeRequest* m = b.New<np2_structs_GetScoreRangeRequest>();
		m->boardId = boardId;
		m->startRank = startRank;
		m->numRanks = numRanks;
		m->withComment = withComment;
		m->withGameInfo = withGameInfo;
		return { m };
	}
	struct GetScoreRangeRequestBuilder {
		np2_structs_GetScoreRangeRequest* m;
		explicit GetScoreRangeRequestBuilder(Builder& b) : m(b.New<np2_structs_GetScoreRangeRequest>()) {  }
		void add_boardId(uint32_t boardId) { m->boardId = boardId; }
		void add_startRank(uint32_t startRank) { m->startRank = startRank; }
		void add_numRanks(uint32_t numRanks) { m->numRanks = numRanks; }
		void add_withComment(bool withComment) { m->withComment = withComment; }
		void add_withGameInfo(bool withGameInfo) { m->withGameInfo = withGameInfo; }
		Ref<np2_structs_GetScoreRangeRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_ScoreNpIdPcId> { static const pb_msgdesc_t* get() { return np2_structs_ScoreNpIdPcId_fields; } };
	inline Ref<np2_structs_ScoreNpIdPcId> CreateScoreNpIdPcId(Builder& b, StrRef npid = 0, int32_t pcId = 0) {
		np2_structs_ScoreNpIdPcId* m = b.New<np2_structs_ScoreNpIdPcId>();
		m->npid = npid.p;
		m->pcId = pcId;
		return { m };
	}
	struct ScoreNpIdPcIdBuilder {
		np2_structs_ScoreNpIdPcId* m;
		explicit ScoreNpIdPcIdBuilder(Builder& b) : m(b.New<np2_structs_ScoreNpIdPcId>()) {  }
		void add_npid(StrRef npid) { m->npid = npid.p; }
		void add_pcId(int32_t pcId) { m->pcId = pcId; }
		Ref<np2_structs_ScoreNpIdPcId> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetScoreNpIdRequest> { static const pb_msgdesc_t* get() { return np2_structs_GetScoreNpIdRequest_fields; } };
	inline Ref<np2_structs_GetScoreNpIdRequest> CreateGetScoreNpIdRequest(Builder& b, uint32_t boardId = 0, Vec<np2_structs_ScoreNpIdPcId> npids = 0, bool withComment = 0, bool withGameInfo = 0) {
		np2_structs_GetScoreNpIdRequest* m = b.New<np2_structs_GetScoreNpIdRequest>();
		m->boardId = boardId;
		m->npids = npids.p; m->npids_count = npids.n;
		m->withComment = withComment;
		m->withGameInfo = withGameInfo;
		return { m };
	}
	struct GetScoreNpIdRequestBuilder {
		np2_structs_GetScoreNpIdRequest* m;
		explicit GetScoreNpIdRequestBuilder(Builder& b) : m(b.New<np2_structs_GetScoreNpIdRequest>()) {  }
		void add_boardId(uint32_t boardId) { m->boardId = boardId; }
		void add_npids(Vec<np2_structs_ScoreNpIdPcId> npids) { m->npids = npids.p; m->npids_count = npids.n; }
		void add_withComment(bool withComment) { m->withComment = withComment; }
		void add_withGameInfo(bool withGameInfo) { m->withGameInfo = withGameInfo; }
		Ref<np2_structs_GetScoreNpIdRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetScoreFriendsRequest> { static const pb_msgdesc_t* get() { return np2_structs_GetScoreFriendsRequest_fields; } };
	inline Ref<np2_structs_GetScoreFriendsRequest> CreateGetScoreFriendsRequest(Builder& b, uint32_t boardId = 0, bool include_self = 0, uint32_t max = 0, bool withComment = 0, bool withGameInfo = 0) {
		np2_structs_GetScoreFriendsRequest* m = b.New<np2_structs_GetScoreFriendsRequest>();
		m->boardId = boardId;
		m->include_self = include_self;
		m->max = max;
		m->withComment = withComment;
		m->withGameInfo = withGameInfo;
		return { m };
	}
	struct GetScoreFriendsRequestBuilder {
		np2_structs_GetScoreFriendsRequest* m;
		explicit GetScoreFriendsRequestBuilder(Builder& b) : m(b.New<np2_structs_GetScoreFriendsRequest>()) {  }
		void add_boardId(uint32_t boardId) { m->boardId = boardId; }
		void add_include_self(bool include_self) { m->include_self = include_self; }
		void add_max(uint32_t max) { m->max = max; }
		void add_withComment(bool withComment) { m->withComment = withComment; }
		void add_withGameInfo(bool withGameInfo) { m->withGameInfo = withGameInfo; }
		Ref<np2_structs_GetScoreFriendsRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_ScoreRankData> { static const pb_msgdesc_t* get() { return np2_structs_ScoreRankData_fields; } };
	inline Ref<np2_structs_ScoreRankData> CreateScoreRankData(Builder& b, StrRef npId = 0, StrRef onlineName = 0, int32_t pcId = 0, uint32_t rank = 0, int64_t score = 0, bool hasGameData = 0, uint64_t recordDate = 0) {
		np2_structs_ScoreRankData* m = b.New<np2_structs_ScoreRankData>();
		m->npId = npId.p;
		m->onlineName = onlineName.p;
		m->pcId = pcId;
		m->rank = rank;
		m->score = score;
		m->hasGameData = hasGameData;
		m->recordDate = recordDate;
		return { m };
	}
	struct ScoreRankDataBuilder {
		np2_structs_ScoreRankData* m;
		explicit ScoreRankDataBuilder(Builder& b) : m(b.New<np2_structs_ScoreRankData>()) {  }
		void add_npId(StrRef npId) { m->npId = npId.p; }
		void add_onlineName(StrRef onlineName) { m->onlineName = onlineName.p; }
		void add_pcId(int32_t pcId) { m->pcId = pcId; }
		void add_rank(uint32_t rank) { m->rank = rank; }
		void add_score(int64_t score) { m->score = score; }
		void add_hasGameData(bool hasGameData) { m->hasGameData = hasGameData; }
		void add_recordDate(uint64_t recordDate) { m->recordDate = recordDate; }
		Ref<np2_structs_ScoreRankData> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_ScoreInfo> { static const pb_msgdesc_t* get() { return np2_structs_ScoreInfo_fields; } };
	inline Ref<np2_structs_ScoreInfo> CreateScoreInfo(Builder& b, BytesRef data = 0) {
		np2_structs_ScoreInfo* m = b.New<np2_structs_ScoreInfo>();
		m->data = data.p;
		return { m };
	}
	struct ScoreInfoBuilder {
		np2_structs_ScoreInfo* m;
		explicit ScoreInfoBuilder(Builder& b) : m(b.New<np2_structs_ScoreInfo>()) {  }
		void add_data(BytesRef data) { m->data = data.p; }
		Ref<np2_structs_ScoreInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetScoreResponse> { static const pb_msgdesc_t* get() { return np2_structs_GetScoreResponse_fields; } };
	inline Ref<np2_structs_GetScoreResponse> CreateGetScoreResponse(Builder& b, Vec<np2_structs_ScoreRankData> rankArray = 0, Vec<char*> commentArray = 0, Vec<np2_structs_ScoreInfo> infoArray = 0, uint64_t lastSortDate = 0, uint32_t totalRecord = 0) {
		np2_structs_GetScoreResponse* m = b.New<np2_structs_GetScoreResponse>();
		m->rankArray = rankArray.p; m->rankArray_count = rankArray.n;
		m->commentArray = commentArray.p; m->commentArray_count = commentArray.n;
		m->infoArray = infoArray.p; m->infoArray_count = infoArray.n;
		m->lastSortDate = lastSortDate;
		m->totalRecord = totalRecord;
		return { m };
	}
	struct GetScoreResponseBuilder {
		np2_structs_GetScoreResponse* m;
		explicit GetScoreResponseBuilder(Builder& b) : m(b.New<np2_structs_GetScoreResponse>()) {  }
		void add_rankArray(Vec<np2_structs_ScoreRankData> rankArray) { m->rankArray = rankArray.p; m->rankArray_count = rankArray.n; }
		void add_commentArray(Vec<char*> commentArray) { m->commentArray = commentArray.p; m->commentArray_count = commentArray.n; }
		void add_infoArray(Vec<np2_structs_ScoreInfo> infoArray) { m->infoArray = infoArray.p; m->infoArray_count = infoArray.n; }
		void add_lastSortDate(uint64_t lastSortDate) { m->lastSortDate = lastSortDate; }
		void add_totalRecord(uint32_t totalRecord) { m->totalRecord = totalRecord; }
		Ref<np2_structs_GetScoreResponse> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RecordScoreGameDataRequest> { static const pb_msgdesc_t* get() { return np2_structs_RecordScoreGameDataRequest_fields; } };
	inline Ref<np2_structs_RecordScoreGameDataRequest> CreateRecordScoreGameDataRequest(Builder& b, uint32_t boardId = 0, int32_t pcId = 0, int64_t score = 0) {
		np2_structs_RecordScoreGameDataRequest* m = b.New<np2_structs_RecordScoreGameDataRequest>();
		m->boardId = boardId;
		m->pcId = pcId;
		m->score = score;
		return { m };
	}
	struct RecordScoreGameDataRequestBuilder {
		np2_structs_RecordScoreGameDataRequest* m;
		explicit RecordScoreGameDataRequestBuilder(Builder& b) : m(b.New<np2_structs_RecordScoreGameDataRequest>()) {  }
		void add_boardId(uint32_t boardId) { m->boardId = boardId; }
		void add_pcId(int32_t pcId) { m->pcId = pcId; }
		void add_score(int64_t score) { m->score = score; }
		Ref<np2_structs_RecordScoreGameDataRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetScoreGameDataRequest> { static const pb_msgdesc_t* get() { return np2_structs_GetScoreGameDataRequest_fields; } };
	inline Ref<np2_structs_GetScoreGameDataRequest> CreateGetScoreGameDataRequest(Builder& b, uint32_t boardId = 0, StrRef npId = 0, int32_t pcId = 0) {
		np2_structs_GetScoreGameDataRequest* m = b.New<np2_structs_GetScoreGameDataRequest>();
		m->boardId = boardId;
		m->npId = npId.p;
		m->pcId = pcId;
		return { m };
	}
	struct GetScoreGameDataRequestBuilder {
		np2_structs_GetScoreGameDataRequest* m;
		explicit GetScoreGameDataRequestBuilder(Builder& b) : m(b.New<np2_structs_GetScoreGameDataRequest>()) {  }
		void add_boardId(uint32_t boardId) { m->boardId = boardId; }
		void add_npId(StrRef npId) { m->npId = npId.p; }
		void add_pcId(int32_t pcId) { m->pcId = pcId; }
		Ref<np2_structs_GetScoreGameDataRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusUser> { static const pb_msgdesc_t* get() { return np2_structs_TusUser_fields; } };
	inline Ref<np2_structs_TusUser> CreateTusUser(Builder& b, bool vuser = 0, StrRef npid = 0) {
		np2_structs_TusUser* m = b.New<np2_structs_TusUser>();
		m->vuser = vuser;
		m->npid = npid.p;
		return { m };
	}
	struct TusUserBuilder {
		np2_structs_TusUser* m;
		explicit TusUserBuilder(Builder& b) : m(b.New<np2_structs_TusUser>()) {  }
		void add_vuser(bool vuser) { m->vuser = vuser; }
		void add_npid(StrRef npid) { m->npid = npid.p; }
		Ref<np2_structs_TusUser> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusVariable> { static const pb_msgdesc_t* get() { return np2_structs_TusVariable_fields; } };
	inline Ref<np2_structs_TusVariable> CreateTusVariable(Builder& b, StrRef ownerId = 0, bool hasData = 0, uint64_t lastChangedDate = 0, StrRef lastChangedAuthorId = 0, int64_t variable = 0, int64_t oldVariable = 0) {
		np2_structs_TusVariable* m = b.New<np2_structs_TusVariable>();
		m->ownerId = ownerId.p;
		m->hasData = hasData;
		m->lastChangedDate = lastChangedDate;
		m->lastChangedAuthorId = lastChangedAuthorId.p;
		m->variable = variable;
		m->oldVariable = oldVariable;
		return { m };
	}
	struct TusVariableBuilder {
		np2_structs_TusVariable* m;
		explicit TusVariableBuilder(Builder& b) : m(b.New<np2_structs_TusVariable>()) {  }
		void add_ownerId(StrRef ownerId) { m->ownerId = ownerId.p; }
		void add_hasData(bool hasData) { m->hasData = hasData; }
		void add_lastChangedDate(uint64_t lastChangedDate) { m->lastChangedDate = lastChangedDate; }
		void add_lastChangedAuthorId(StrRef lastChangedAuthorId) { m->lastChangedAuthorId = lastChangedAuthorId.p; }
		void add_variable(int64_t variable) { m->variable = variable; }
		void add_oldVariable(int64_t oldVariable) { m->oldVariable = oldVariable; }
		Ref<np2_structs_TusVariable> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusVarResponse> { static const pb_msgdesc_t* get() { return np2_structs_TusVarResponse_fields; } };
	inline Ref<np2_structs_TusVarResponse> CreateTusVarResponse(Builder& b, Vec<np2_structs_TusVariable> vars = 0) {
		np2_structs_TusVarResponse* m = b.New<np2_structs_TusVarResponse>();
		m->vars = vars.p; m->vars_count = vars.n;
		return { m };
	}
	struct TusVarResponseBuilder {
		np2_structs_TusVarResponse* m;
		explicit TusVarResponseBuilder(Builder& b) : m(b.New<np2_structs_TusVarResponse>()) {  }
		void add_vars(Vec<np2_structs_TusVariable> vars) { m->vars = vars.p; m->vars_count = vars.n; }
		Ref<np2_structs_TusVarResponse> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusSetMultiSlotVariableRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusSetMultiSlotVariableRequest_fields; } };
	inline Ref<np2_structs_TusSetMultiSlotVariableRequest> CreateTusSetMultiSlotVariableRequest(Builder& b, Ref<np2_structs_TusUser> user = 0, Vec<int32_t> slotIdArray = 0, Vec<int64_t> variableArray = 0) {
		np2_structs_TusSetMultiSlotVariableRequest* m = b.New<np2_structs_TusSetMultiSlotVariableRequest>();
		if (user.p) { m->has_user = true; m->user = *user.p; }
		m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n;
		m->variableArray = variableArray.p; m->variableArray_count = variableArray.n;
		return { m };
	}
	struct TusSetMultiSlotVariableRequestBuilder {
		np2_structs_TusSetMultiSlotVariableRequest* m;
		explicit TusSetMultiSlotVariableRequestBuilder(Builder& b) : m(b.New<np2_structs_TusSetMultiSlotVariableRequest>()) {  }
		void add_user(Ref<np2_structs_TusUser> user) { if (user.p) { m->has_user = true; m->user = *user.p; } }
		void add_slotIdArray(Vec<int32_t> slotIdArray) { m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n; }
		void add_variableArray(Vec<int64_t> variableArray) { m->variableArray = variableArray.p; m->variableArray_count = variableArray.n; }
		Ref<np2_structs_TusSetMultiSlotVariableRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusGetMultiSlotVariableRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusGetMultiSlotVariableRequest_fields; } };
	inline Ref<np2_structs_TusGetMultiSlotVariableRequest> CreateTusGetMultiSlotVariableRequest(Builder& b, Ref<np2_structs_TusUser> user = 0, Vec<int32_t> slotIdArray = 0) {
		np2_structs_TusGetMultiSlotVariableRequest* m = b.New<np2_structs_TusGetMultiSlotVariableRequest>();
		if (user.p) { m->has_user = true; m->user = *user.p; }
		m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n;
		return { m };
	}
	struct TusGetMultiSlotVariableRequestBuilder {
		np2_structs_TusGetMultiSlotVariableRequest* m;
		explicit TusGetMultiSlotVariableRequestBuilder(Builder& b) : m(b.New<np2_structs_TusGetMultiSlotVariableRequest>()) {  }
		void add_user(Ref<np2_structs_TusUser> user) { if (user.p) { m->has_user = true; m->user = *user.p; } }
		void add_slotIdArray(Vec<int32_t> slotIdArray) { m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n; }
		Ref<np2_structs_TusGetMultiSlotVariableRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusGetMultiUserVariableRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusGetMultiUserVariableRequest_fields; } };
	inline Ref<np2_structs_TusGetMultiUserVariableRequest> CreateTusGetMultiUserVariableRequest(Builder& b, Vec<np2_structs_TusUser> users = 0, int32_t slotId = 0) {
		np2_structs_TusGetMultiUserVariableRequest* m = b.New<np2_structs_TusGetMultiUserVariableRequest>();
		m->users = users.p; m->users_count = users.n;
		m->slotId = slotId;
		return { m };
	}
	struct TusGetMultiUserVariableRequestBuilder {
		np2_structs_TusGetMultiUserVariableRequest* m;
		explicit TusGetMultiUserVariableRequestBuilder(Builder& b) : m(b.New<np2_structs_TusGetMultiUserVariableRequest>()) {  }
		void add_users(Vec<np2_structs_TusUser> users) { m->users = users.p; m->users_count = users.n; }
		void add_slotId(int32_t slotId) { m->slotId = slotId; }
		Ref<np2_structs_TusGetMultiUserVariableRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusGetFriendsVariableRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusGetFriendsVariableRequest_fields; } };
	inline Ref<np2_structs_TusGetFriendsVariableRequest> CreateTusGetFriendsVariableRequest(Builder& b, int32_t slotId = 0, bool includeSelf = 0, int32_t sortType = 0, uint32_t arrayNum = 0) {
		np2_structs_TusGetFriendsVariableRequest* m = b.New<np2_structs_TusGetFriendsVariableRequest>();
		m->slotId = slotId;
		m->includeSelf = includeSelf;
		m->sortType = sortType;
		m->arrayNum = arrayNum;
		return { m };
	}
	struct TusGetFriendsVariableRequestBuilder {
		np2_structs_TusGetFriendsVariableRequest* m;
		explicit TusGetFriendsVariableRequestBuilder(Builder& b) : m(b.New<np2_structs_TusGetFriendsVariableRequest>()) {  }
		void add_slotId(int32_t slotId) { m->slotId = slotId; }
		void add_includeSelf(bool includeSelf) { m->includeSelf = includeSelf; }
		void add_sortType(int32_t sortType) { m->sortType = sortType; }
		void add_arrayNum(uint32_t arrayNum) { m->arrayNum = arrayNum; }
		Ref<np2_structs_TusGetFriendsVariableRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusAddAndGetVariableRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusAddAndGetVariableRequest_fields; } };
	inline Ref<np2_structs_TusAddAndGetVariableRequest> CreateTusAddAndGetVariableRequest(Builder& b, Ref<np2_structs_TusUser> user = 0, int32_t slotId = 0, int64_t inVariable = 0, Vec<uint64_t> isLastChangedDate = 0, StrRef isLastChangedAuthorId = 0) {
		np2_structs_TusAddAndGetVariableRequest* m = b.New<np2_structs_TusAddAndGetVariableRequest>();
		if (user.p) { m->has_user = true; m->user = *user.p; }
		m->slotId = slotId;
		m->inVariable = inVariable;
		m->isLastChangedDate = isLastChangedDate.p; m->isLastChangedDate_count = isLastChangedDate.n;
		m->isLastChangedAuthorId = isLastChangedAuthorId.p;
		return { m };
	}
	struct TusAddAndGetVariableRequestBuilder {
		np2_structs_TusAddAndGetVariableRequest* m;
		explicit TusAddAndGetVariableRequestBuilder(Builder& b) : m(b.New<np2_structs_TusAddAndGetVariableRequest>()) {  }
		void add_user(Ref<np2_structs_TusUser> user) { if (user.p) { m->has_user = true; m->user = *user.p; } }
		void add_slotId(int32_t slotId) { m->slotId = slotId; }
		void add_inVariable(int64_t inVariable) { m->inVariable = inVariable; }
		void add_isLastChangedDate(Vec<uint64_t> isLastChangedDate) { m->isLastChangedDate = isLastChangedDate.p; m->isLastChangedDate_count = isLastChangedDate.n; }
		void add_isLastChangedAuthorId(StrRef isLastChangedAuthorId) { m->isLastChangedAuthorId = isLastChangedAuthorId.p; }
		Ref<np2_structs_TusAddAndGetVariableRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusTryAndSetVariableRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusTryAndSetVariableRequest_fields; } };
	inline Ref<np2_structs_TusTryAndSetVariableRequest> CreateTusTryAndSetVariableRequest(Builder& b, Ref<np2_structs_TusUser> user = 0, int32_t slotId = 0, int32_t opeType = 0, int64_t variable = 0, Vec<uint64_t> isLastChangedDate = 0, StrRef isLastChangedAuthorId = 0, Vec<int64_t> compareValue = 0) {
		np2_structs_TusTryAndSetVariableRequest* m = b.New<np2_structs_TusTryAndSetVariableRequest>();
		if (user.p) { m->has_user = true; m->user = *user.p; }
		m->slotId = slotId;
		m->opeType = opeType;
		m->variable = variable;
		m->isLastChangedDate = isLastChangedDate.p; m->isLastChangedDate_count = isLastChangedDate.n;
		m->isLastChangedAuthorId = isLastChangedAuthorId.p;
		m->compareValue = compareValue.p; m->compareValue_count = compareValue.n;
		return { m };
	}
	struct TusTryAndSetVariableRequestBuilder {
		np2_structs_TusTryAndSetVariableRequest* m;
		explicit TusTryAndSetVariableRequestBuilder(Builder& b) : m(b.New<np2_structs_TusTryAndSetVariableRequest>()) {  }
		void add_user(Ref<np2_structs_TusUser> user) { if (user.p) { m->has_user = true; m->user = *user.p; } }
		void add_slotId(int32_t slotId) { m->slotId = slotId; }
		void add_opeType(int32_t opeType) { m->opeType = opeType; }
		void add_variable(int64_t variable) { m->variable = variable; }
		void add_isLastChangedDate(Vec<uint64_t> isLastChangedDate) { m->isLastChangedDate = isLastChangedDate.p; m->isLastChangedDate_count = isLastChangedDate.n; }
		void add_isLastChangedAuthorId(StrRef isLastChangedAuthorId) { m->isLastChangedAuthorId = isLastChangedAuthorId.p; }
		void add_compareValue(Vec<int64_t> compareValue) { m->compareValue = compareValue.p; m->compareValue_count = compareValue.n; }
		Ref<np2_structs_TusTryAndSetVariableRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusDeleteMultiSlotVariableRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusDeleteMultiSlotVariableRequest_fields; } };
	inline Ref<np2_structs_TusDeleteMultiSlotVariableRequest> CreateTusDeleteMultiSlotVariableRequest(Builder& b, Ref<np2_structs_TusUser> user = 0, Vec<int32_t> slotIdArray = 0) {
		np2_structs_TusDeleteMultiSlotVariableRequest* m = b.New<np2_structs_TusDeleteMultiSlotVariableRequest>();
		if (user.p) { m->has_user = true; m->user = *user.p; }
		m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n;
		return { m };
	}
	struct TusDeleteMultiSlotVariableRequestBuilder {
		np2_structs_TusDeleteMultiSlotVariableRequest* m;
		explicit TusDeleteMultiSlotVariableRequestBuilder(Builder& b) : m(b.New<np2_structs_TusDeleteMultiSlotVariableRequest>()) {  }
		void add_user(Ref<np2_structs_TusUser> user) { if (user.p) { m->has_user = true; m->user = *user.p; } }
		void add_slotIdArray(Vec<int32_t> slotIdArray) { m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n; }
		Ref<np2_structs_TusDeleteMultiSlotVariableRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusSetDataRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusSetDataRequest_fields; } };
	inline Ref<np2_structs_TusSetDataRequest> CreateTusSetDataRequest(Builder& b, Ref<np2_structs_TusUser> user = 0, int32_t slotId = 0, BytesRef data = 0, BytesRef info = 0, Vec<uint64_t> isLastChangedDate = 0, StrRef isLastChangedAuthorId = 0) {
		np2_structs_TusSetDataRequest* m = b.New<np2_structs_TusSetDataRequest>();
		if (user.p) { m->has_user = true; m->user = *user.p; }
		m->slotId = slotId;
		m->data = data.p;
		m->info = info.p;
		m->isLastChangedDate = isLastChangedDate.p; m->isLastChangedDate_count = isLastChangedDate.n;
		m->isLastChangedAuthorId = isLastChangedAuthorId.p;
		return { m };
	}
	struct TusSetDataRequestBuilder {
		np2_structs_TusSetDataRequest* m;
		explicit TusSetDataRequestBuilder(Builder& b) : m(b.New<np2_structs_TusSetDataRequest>()) {  }
		void add_user(Ref<np2_structs_TusUser> user) { if (user.p) { m->has_user = true; m->user = *user.p; } }
		void add_slotId(int32_t slotId) { m->slotId = slotId; }
		void add_data(BytesRef data) { m->data = data.p; }
		void add_info(BytesRef info) { m->info = info.p; }
		void add_isLastChangedDate(Vec<uint64_t> isLastChangedDate) { m->isLastChangedDate = isLastChangedDate.p; m->isLastChangedDate_count = isLastChangedDate.n; }
		void add_isLastChangedAuthorId(StrRef isLastChangedAuthorId) { m->isLastChangedAuthorId = isLastChangedAuthorId.p; }
		Ref<np2_structs_TusSetDataRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusDataStatus> { static const pb_msgdesc_t* get() { return np2_structs_TusDataStatus_fields; } };
	inline Ref<np2_structs_TusDataStatus> CreateTusDataStatus(Builder& b, StrRef ownerId = 0, bool hasData = 0, uint64_t lastChangedDate = 0, StrRef lastChangedAuthorId = 0, BytesRef info = 0) {
		np2_structs_TusDataStatus* m = b.New<np2_structs_TusDataStatus>();
		m->ownerId = ownerId.p;
		m->hasData = hasData;
		m->lastChangedDate = lastChangedDate;
		m->lastChangedAuthorId = lastChangedAuthorId.p;
		m->info = info.p;
		return { m };
	}
	struct TusDataStatusBuilder {
		np2_structs_TusDataStatus* m;
		explicit TusDataStatusBuilder(Builder& b) : m(b.New<np2_structs_TusDataStatus>()) {  }
		void add_ownerId(StrRef ownerId) { m->ownerId = ownerId.p; }
		void add_hasData(bool hasData) { m->hasData = hasData; }
		void add_lastChangedDate(uint64_t lastChangedDate) { m->lastChangedDate = lastChangedDate; }
		void add_lastChangedAuthorId(StrRef lastChangedAuthorId) { m->lastChangedAuthorId = lastChangedAuthorId.p; }
		void add_info(BytesRef info) { m->info = info.p; }
		Ref<np2_structs_TusDataStatus> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusData> { static const pb_msgdesc_t* get() { return np2_structs_TusData_fields; } };
	inline Ref<np2_structs_TusData> CreateTusData(Builder& b, Ref<np2_structs_TusDataStatus> status = 0, BytesRef data = 0) {
		np2_structs_TusData* m = b.New<np2_structs_TusData>();
		if (status.p) { m->has_status = true; m->status = *status.p; }
		m->data = data.p;
		return { m };
	}
	struct TusDataBuilder {
		np2_structs_TusData* m;
		explicit TusDataBuilder(Builder& b) : m(b.New<np2_structs_TusData>()) {  }
		void add_status(Ref<np2_structs_TusDataStatus> status) { if (status.p) { m->has_status = true; m->status = *status.p; } }
		void add_data(BytesRef data) { m->data = data.p; }
		Ref<np2_structs_TusData> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusDataStatusResponse> { static const pb_msgdesc_t* get() { return np2_structs_TusDataStatusResponse_fields; } };
	inline Ref<np2_structs_TusDataStatusResponse> CreateTusDataStatusResponse(Builder& b, Vec<np2_structs_TusDataStatus> status = 0) {
		np2_structs_TusDataStatusResponse* m = b.New<np2_structs_TusDataStatusResponse>();
		m->status = status.p; m->status_count = status.n;
		return { m };
	}
	struct TusDataStatusResponseBuilder {
		np2_structs_TusDataStatusResponse* m;
		explicit TusDataStatusResponseBuilder(Builder& b) : m(b.New<np2_structs_TusDataStatusResponse>()) {  }
		void add_status(Vec<np2_structs_TusDataStatus> status) { m->status = status.p; m->status_count = status.n; }
		Ref<np2_structs_TusDataStatusResponse> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusGetDataRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusGetDataRequest_fields; } };
	inline Ref<np2_structs_TusGetDataRequest> CreateTusGetDataRequest(Builder& b, Ref<np2_structs_TusUser> user = 0, int32_t slotId = 0) {
		np2_structs_TusGetDataRequest* m = b.New<np2_structs_TusGetDataRequest>();
		if (user.p) { m->has_user = true; m->user = *user.p; }
		m->slotId = slotId;
		return { m };
	}
	struct TusGetDataRequestBuilder {
		np2_structs_TusGetDataRequest* m;
		explicit TusGetDataRequestBuilder(Builder& b) : m(b.New<np2_structs_TusGetDataRequest>()) {  }
		void add_user(Ref<np2_structs_TusUser> user) { if (user.p) { m->has_user = true; m->user = *user.p; } }
		void add_slotId(int32_t slotId) { m->slotId = slotId; }
		Ref<np2_structs_TusGetDataRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusGetMultiSlotDataStatusRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusGetMultiSlotDataStatusRequest_fields; } };
	inline Ref<np2_structs_TusGetMultiSlotDataStatusRequest> CreateTusGetMultiSlotDataStatusRequest(Builder& b, Ref<np2_structs_TusUser> user = 0, Vec<int32_t> slotIdArray = 0) {
		np2_structs_TusGetMultiSlotDataStatusRequest* m = b.New<np2_structs_TusGetMultiSlotDataStatusRequest>();
		if (user.p) { m->has_user = true; m->user = *user.p; }
		m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n;
		return { m };
	}
	struct TusGetMultiSlotDataStatusRequestBuilder {
		np2_structs_TusGetMultiSlotDataStatusRequest* m;
		explicit TusGetMultiSlotDataStatusRequestBuilder(Builder& b) : m(b.New<np2_structs_TusGetMultiSlotDataStatusRequest>()) {  }
		void add_user(Ref<np2_structs_TusUser> user) { if (user.p) { m->has_user = true; m->user = *user.p; } }
		void add_slotIdArray(Vec<int32_t> slotIdArray) { m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n; }
		Ref<np2_structs_TusGetMultiSlotDataStatusRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusGetMultiUserDataStatusRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusGetMultiUserDataStatusRequest_fields; } };
	inline Ref<np2_structs_TusGetMultiUserDataStatusRequest> CreateTusGetMultiUserDataStatusRequest(Builder& b, Vec<np2_structs_TusUser> users = 0, int32_t slotId = 0) {
		np2_structs_TusGetMultiUserDataStatusRequest* m = b.New<np2_structs_TusGetMultiUserDataStatusRequest>();
		m->users = users.p; m->users_count = users.n;
		m->slotId = slotId;
		return { m };
	}
	struct TusGetMultiUserDataStatusRequestBuilder {
		np2_structs_TusGetMultiUserDataStatusRequest* m;
		explicit TusGetMultiUserDataStatusRequestBuilder(Builder& b) : m(b.New<np2_structs_TusGetMultiUserDataStatusRequest>()) {  }
		void add_users(Vec<np2_structs_TusUser> users) { m->users = users.p; m->users_count = users.n; }
		void add_slotId(int32_t slotId) { m->slotId = slotId; }
		Ref<np2_structs_TusGetMultiUserDataStatusRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusGetFriendsDataStatusRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusGetFriendsDataStatusRequest_fields; } };
	inline Ref<np2_structs_TusGetFriendsDataStatusRequest> CreateTusGetFriendsDataStatusRequest(Builder& b, int32_t slotId = 0, bool includeSelf = 0, int32_t sortType = 0, uint32_t arrayNum = 0) {
		np2_structs_TusGetFriendsDataStatusRequest* m = b.New<np2_structs_TusGetFriendsDataStatusRequest>();
		m->slotId = slotId;
		m->includeSelf = includeSelf;
		m->sortType = sortType;
		m->arrayNum = arrayNum;
		return { m };
	}
	struct TusGetFriendsDataStatusRequestBuilder {
		np2_structs_TusGetFriendsDataStatusRequest* m;
		explicit TusGetFriendsDataStatusRequestBuilder(Builder& b) : m(b.New<np2_structs_TusGetFriendsDataStatusRequest>()) {  }
		void add_slotId(int32_t slotId) { m->slotId = slotId; }
		void add_includeSelf(bool includeSelf) { m->includeSelf = includeSelf; }
		void add_sortType(int32_t sortType) { m->sortType = sortType; }
		void add_arrayNum(uint32_t arrayNum) { m->arrayNum = arrayNum; }
		Ref<np2_structs_TusGetFriendsDataStatusRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_TusDeleteMultiSlotDataRequest> { static const pb_msgdesc_t* get() { return np2_structs_TusDeleteMultiSlotDataRequest_fields; } };
	inline Ref<np2_structs_TusDeleteMultiSlotDataRequest> CreateTusDeleteMultiSlotDataRequest(Builder& b, Ref<np2_structs_TusUser> user = 0, Vec<int32_t> slotIdArray = 0) {
		np2_structs_TusDeleteMultiSlotDataRequest* m = b.New<np2_structs_TusDeleteMultiSlotDataRequest>();
		if (user.p) { m->has_user = true; m->user = *user.p; }
		m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n;
		return { m };
	}
	struct TusDeleteMultiSlotDataRequestBuilder {
		np2_structs_TusDeleteMultiSlotDataRequest* m;
		explicit TusDeleteMultiSlotDataRequestBuilder(Builder& b) : m(b.New<np2_structs_TusDeleteMultiSlotDataRequest>()) {  }
		void add_user(Ref<np2_structs_TusUser> user) { if (user.p) { m->has_user = true; m->user = *user.p; } }
		void add_slotIdArray(Vec<int32_t> slotIdArray) { m->slotIdArray = slotIdArray.p; m->slotIdArray_count = slotIdArray.n; }
		Ref<np2_structs_TusDeleteMultiSlotDataRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SetPresenceRequest> { static const pb_msgdesc_t* get() { return np2_structs_SetPresenceRequest_fields; } };
	inline Ref<np2_structs_SetPresenceRequest> CreateSetPresenceRequest(Builder& b, StrRef title = 0, StrRef status = 0, StrRef comment = 0, BytesRef data = 0) {
		np2_structs_SetPresenceRequest* m = b.New<np2_structs_SetPresenceRequest>();
		m->title = title.p;
		m->status = status.p;
		m->comment = comment.p;
		m->data = data.p;
		return { m };
	}
	struct SetPresenceRequestBuilder {
		np2_structs_SetPresenceRequest* m;
		explicit SetPresenceRequestBuilder(Builder& b) : m(b.New<np2_structs_SetPresenceRequest>()) {  }
		void add_title(StrRef title) { m->title = title.p; }
		void add_status(StrRef status) { m->status = status.p; }
		void add_comment(StrRef comment) { m->comment = comment.p; }
		void add_data(BytesRef data) { m->data = data.p; }
		Ref<np2_structs_SetPresenceRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_MatchingSearchCondition> { static const pb_msgdesc_t* get() { return np2_structs_MatchingSearchCondition_fields; } };
	inline Ref<np2_structs_MatchingSearchCondition> CreateMatchingSearchCondition(Builder& b, uint32_t attr_type = 0, uint32_t attr_id = 0, uint32_t comp_op = 0, uint32_t comp_value = 0) {
		np2_structs_MatchingSearchCondition* m = b.New<np2_structs_MatchingSearchCondition>();
		m->attr_type = attr_type;
		m->attr_id = attr_id;
		m->comp_op = comp_op;
		m->comp_value = comp_value;
		return { m };
	}
	struct MatchingSearchConditionBuilder {
		np2_structs_MatchingSearchCondition* m;
		explicit MatchingSearchConditionBuilder(Builder& b) : m(b.New<np2_structs_MatchingSearchCondition>()) {  }
		void add_attr_type(uint32_t attr_type) { m->attr_type = attr_type; }
		void add_attr_id(uint32_t attr_id) { m->attr_id = attr_id; }
		void add_comp_op(uint32_t comp_op) { m->comp_op = comp_op; }
		void add_comp_value(uint32_t comp_value) { m->comp_value = comp_value; }
		Ref<np2_structs_MatchingSearchCondition> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_MatchingAttr> { static const pb_msgdesc_t* get() { return np2_structs_MatchingAttr_fields; } };
	inline Ref<np2_structs_MatchingAttr> CreateMatchingAttr(Builder& b, uint32_t attr_type = 0, uint32_t attr_id = 0, uint32_t num = 0, BytesRef data = 0) {
		np2_structs_MatchingAttr* m = b.New<np2_structs_MatchingAttr>();
		m->attr_type = attr_type;
		m->attr_id = attr_id;
		m->num = num;
		m->data = data.p;
		return { m };
	}
	struct MatchingAttrBuilder {
		np2_structs_MatchingAttr* m;
		explicit MatchingAttrBuilder(Builder& b) : m(b.New<np2_structs_MatchingAttr>()) {  }
		void add_attr_type(uint32_t attr_type) { m->attr_type = attr_type; }
		void add_attr_id(uint32_t attr_id) { m->attr_id = attr_id; }
		void add_num(uint32_t num) { m->num = num; }
		void add_data(BytesRef data) { m->data = data.p; }
		Ref<np2_structs_MatchingAttr> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_CreateRoomGUIRequest> { static const pb_msgdesc_t* get() { return np2_structs_CreateRoomGUIRequest_fields; } };
	inline Ref<np2_structs_CreateRoomGUIRequest> CreateCreateRoomGUIRequest(Builder& b, uint32_t total_slots = 0, uint32_t private_slots = 0, bool privilege_grant = 0, bool stealth = 0, Vec<np2_structs_MatchingAttr> game_attrs = 0) {
		np2_structs_CreateRoomGUIRequest* m = b.New<np2_structs_CreateRoomGUIRequest>();
		m->total_slots = total_slots;
		m->private_slots = private_slots;
		m->privilege_grant = privilege_grant;
		m->stealth = stealth;
		m->game_attrs = game_attrs.p; m->game_attrs_count = game_attrs.n;
		return { m };
	}
	struct CreateRoomGUIRequestBuilder {
		np2_structs_CreateRoomGUIRequest* m;
		explicit CreateRoomGUIRequestBuilder(Builder& b) : m(b.New<np2_structs_CreateRoomGUIRequest>()) {  }
		void add_total_slots(uint32_t total_slots) { m->total_slots = total_slots; }
		void add_private_slots(uint32_t private_slots) { m->private_slots = private_slots; }
		void add_privilege_grant(bool privilege_grant) { m->privilege_grant = privilege_grant; }
		void add_stealth(bool stealth) { m->stealth = stealth; }
		void add_game_attrs(Vec<np2_structs_MatchingAttr> game_attrs) { m->game_attrs = game_attrs.p; m->game_attrs_count = game_attrs.n; }
		Ref<np2_structs_CreateRoomGUIRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GUIUserInfo> { static const pb_msgdesc_t* get() { return np2_structs_GUIUserInfo_fields; } };
	inline Ref<np2_structs_GUIUserInfo> CreateGUIUserInfo(Builder& b, Ref<np2_structs_UserInfo> info = 0, bool owner = 0) {
		np2_structs_GUIUserInfo* m = b.New<np2_structs_GUIUserInfo>();
		if (info.p) { m->has_info = true; m->info = *info.p; }
		m->owner = owner;
		return { m };
	}
	struct GUIUserInfoBuilder {
		np2_structs_GUIUserInfo* m;
		explicit GUIUserInfoBuilder(Builder& b) : m(b.New<np2_structs_GUIUserInfo>()) {  }
		void add_info(Ref<np2_structs_UserInfo> info) { if (info.p) { m->has_info = true; m->info = *info.p; } }
		void add_owner(bool owner) { m->owner = owner; }
		Ref<np2_structs_GUIUserInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_MatchingRoomStatus> { static const pb_msgdesc_t* get() { return np2_structs_MatchingRoomStatus_fields; } };
	inline Ref<np2_structs_MatchingRoomStatus> CreateMatchingRoomStatus(Builder& b, BytesRef id = 0, Vec<np2_structs_GUIUserInfo> members = 0, StrRef kick_actor = 0, BytesRef opt = 0) {
		np2_structs_MatchingRoomStatus* m = b.New<np2_structs_MatchingRoomStatus>();
		m->id = id.p;
		m->members = members.p; m->members_count = members.n;
		m->kick_actor = kick_actor.p;
		m->opt = opt.p;
		return { m };
	}
	struct MatchingRoomStatusBuilder {
		np2_structs_MatchingRoomStatus* m;
		explicit MatchingRoomStatusBuilder(Builder& b) : m(b.New<np2_structs_MatchingRoomStatus>()) {  }
		void add_id(BytesRef id) { m->id = id.p; }
		void add_members(Vec<np2_structs_GUIUserInfo> members) { m->members = members.p; m->members_count = members.n; }
		void add_kick_actor(StrRef kick_actor) { m->kick_actor = kick_actor.p; }
		void add_opt(BytesRef opt) { m->opt = opt.p; }
		Ref<np2_structs_MatchingRoomStatus> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetRoomListGUIRequest> { static const pb_msgdesc_t* get() { return np2_structs_GetRoomListGUIRequest_fields; } };
	inline Ref<np2_structs_GetRoomListGUIRequest> CreateGetRoomListGUIRequest(Builder& b, uint32_t range_start = 0, uint32_t range_max = 0, Vec<np2_structs_MatchingSearchCondition> conds = 0, Vec<np2_structs_MatchingAttr> attrs = 0) {
		np2_structs_GetRoomListGUIRequest* m = b.New<np2_structs_GetRoomListGUIRequest>();
		m->range_start = range_start;
		m->range_max = range_max;
		m->conds = conds.p; m->conds_count = conds.n;
		m->attrs = attrs.p; m->attrs_count = attrs.n;
		return { m };
	}
	struct GetRoomListGUIRequestBuilder {
		np2_structs_GetRoomListGUIRequest* m;
		explicit GetRoomListGUIRequestBuilder(Builder& b) : m(b.New<np2_structs_GetRoomListGUIRequest>()) {  }
		void add_range_start(uint32_t range_start) { m->range_start = range_start; }
		void add_range_max(uint32_t range_max) { m->range_max = range_max; }
		void add_conds(Vec<np2_structs_MatchingSearchCondition> conds) { m->conds = conds.p; m->conds_count = conds.n; }
		void add_attrs(Vec<np2_structs_MatchingAttr> attrs) { m->attrs = attrs.p; m->attrs_count = attrs.n; }
		Ref<np2_structs_GetRoomListGUIRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_MatchingRoom> { static const pb_msgdesc_t* get() { return np2_structs_MatchingRoom_fields; } };
	inline Ref<np2_structs_MatchingRoom> CreateMatchingRoom(Builder& b, BytesRef id = 0, Vec<np2_structs_MatchingAttr> attr = 0) {
		np2_structs_MatchingRoom* m = b.New<np2_structs_MatchingRoom>();
		m->id = id.p;
		m->attr = attr.p; m->attr_count = attr.n;
		return { m };
	}
	struct MatchingRoomBuilder {
		np2_structs_MatchingRoom* m;
		explicit MatchingRoomBuilder(Builder& b) : m(b.New<np2_structs_MatchingRoom>()) {  }
		void add_id(BytesRef id) { m->id = id.p; }
		void add_attr(Vec<np2_structs_MatchingAttr> attr) { m->attr = attr.p; m->attr_count = attr.n; }
		Ref<np2_structs_MatchingRoom> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_MatchingRoomList> { static const pb_msgdesc_t* get() { return np2_structs_MatchingRoomList_fields; } };
	inline Ref<np2_structs_MatchingRoomList> CreateMatchingRoomList(Builder& b, uint32_t start = 0, uint32_t total = 0, Vec<np2_structs_MatchingRoom> rooms = 0) {
		np2_structs_MatchingRoomList* m = b.New<np2_structs_MatchingRoomList>();
		m->start = start;
		m->total = total;
		m->rooms = rooms.p; m->rooms_count = rooms.n;
		return { m };
	}
	struct MatchingRoomListBuilder {
		np2_structs_MatchingRoomList* m;
		explicit MatchingRoomListBuilder(Builder& b) : m(b.New<np2_structs_MatchingRoomList>()) {  }
		void add_start(uint32_t start) { m->start = start; }
		void add_total(uint32_t total) { m->total = total; }
		void add_rooms(Vec<np2_structs_MatchingRoom> rooms) { m->rooms = rooms.p; m->rooms_count = rooms.n; }
		Ref<np2_structs_MatchingRoomList> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_MatchingGuiRoomId> { static const pb_msgdesc_t* get() { return np2_structs_MatchingGuiRoomId_fields; } };
	inline Ref<np2_structs_MatchingGuiRoomId> CreateMatchingGuiRoomId(Builder& b, BytesRef id = 0) {
		np2_structs_MatchingGuiRoomId* m = b.New<np2_structs_MatchingGuiRoomId>();
		m->id = id.p;
		return { m };
	}
	struct MatchingGuiRoomIdBuilder {
		np2_structs_MatchingGuiRoomId* m;
		explicit MatchingGuiRoomIdBuilder(Builder& b) : m(b.New<np2_structs_MatchingGuiRoomId>()) {  }
		void add_id(BytesRef id) { m->id = id.p; }
		Ref<np2_structs_MatchingGuiRoomId> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SetRoomSearchFlagGUI> { static const pb_msgdesc_t* get() { return np2_structs_SetRoomSearchFlagGUI_fields; } };
	inline Ref<np2_structs_SetRoomSearchFlagGUI> CreateSetRoomSearchFlagGUI(Builder& b, BytesRef roomid = 0, bool stealth = 0) {
		np2_structs_SetRoomSearchFlagGUI* m = b.New<np2_structs_SetRoomSearchFlagGUI>();
		m->roomid = roomid.p;
		m->stealth = stealth;
		return { m };
	}
	struct SetRoomSearchFlagGUIBuilder {
		np2_structs_SetRoomSearchFlagGUI* m;
		explicit SetRoomSearchFlagGUIBuilder(Builder& b) : m(b.New<np2_structs_SetRoomSearchFlagGUI>()) {  }
		void add_roomid(BytesRef roomid) { m->roomid = roomid.p; }
		void add_stealth(bool stealth) { m->stealth = stealth; }
		Ref<np2_structs_SetRoomSearchFlagGUI> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_QuickMatchGUIRequest> { static const pb_msgdesc_t* get() { return np2_structs_QuickMatchGUIRequest_fields; } };
	inline Ref<np2_structs_QuickMatchGUIRequest> CreateQuickMatchGUIRequest(Builder& b, Vec<np2_structs_MatchingSearchCondition> conds = 0, uint32_t available_num = 0) {
		np2_structs_QuickMatchGUIRequest* m = b.New<np2_structs_QuickMatchGUIRequest>();
		m->conds = conds.p; m->conds_count = conds.n;
		m->available_num = available_num;
		return { m };
	}
	struct QuickMatchGUIRequestBuilder {
		np2_structs_QuickMatchGUIRequest* m;
		explicit QuickMatchGUIRequestBuilder(Builder& b) : m(b.New<np2_structs_QuickMatchGUIRequest>()) {  }
		void add_conds(Vec<np2_structs_MatchingSearchCondition> conds) { m->conds = conds.p; m->conds_count = conds.n; }
		void add_available_num(uint32_t available_num) { m->available_num = available_num; }
		Ref<np2_structs_QuickMatchGUIRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_SearchJoinRoomGUIRequest> { static const pb_msgdesc_t* get() { return np2_structs_SearchJoinRoomGUIRequest_fields; } };
	inline Ref<np2_structs_SearchJoinRoomGUIRequest> CreateSearchJoinRoomGUIRequest(Builder& b, Vec<np2_structs_MatchingSearchCondition> conds = 0, Vec<np2_structs_MatchingAttr> attrs = 0) {
		np2_structs_SearchJoinRoomGUIRequest* m = b.New<np2_structs_SearchJoinRoomGUIRequest>();
		m->conds = conds.p; m->conds_count = conds.n;
		m->attrs = attrs.p; m->attrs_count = attrs.n;
		return { m };
	}
	struct SearchJoinRoomGUIRequestBuilder {
		np2_structs_SearchJoinRoomGUIRequest* m;
		explicit SearchJoinRoomGUIRequestBuilder(Builder& b) : m(b.New<np2_structs_SearchJoinRoomGUIRequest>()) {  }
		void add_conds(Vec<np2_structs_MatchingSearchCondition> conds) { m->conds = conds.p; m->conds_count = conds.n; }
		void add_attrs(Vec<np2_structs_MatchingAttr> attrs) { m->attrs = attrs.p; m->attrs_count = attrs.n; }
		Ref<np2_structs_SearchJoinRoomGUIRequest> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_MatchingSearchJoinRoomInfo> { static const pb_msgdesc_t* get() { return np2_structs_MatchingSearchJoinRoomInfo_fields; } };
	inline Ref<np2_structs_MatchingSearchJoinRoomInfo> CreateMatchingSearchJoinRoomInfo(Builder& b, Ref<np2_structs_MatchingRoomStatus> room = 0, Vec<np2_structs_MatchingAttr> attr = 0) {
		np2_structs_MatchingSearchJoinRoomInfo* m = b.New<np2_structs_MatchingSearchJoinRoomInfo>();
		if (room.p) { m->has_room = true; m->room = *room.p; }
		m->attr = attr.p; m->attr_count = attr.n;
		return { m };
	}
	struct MatchingSearchJoinRoomInfoBuilder {
		np2_structs_MatchingSearchJoinRoomInfo* m;
		explicit MatchingSearchJoinRoomInfoBuilder(Builder& b) : m(b.New<np2_structs_MatchingSearchJoinRoomInfo>()) {  }
		void add_room(Ref<np2_structs_MatchingRoomStatus> room) { if (room.p) { m->has_room = true; m->room = *room.p; } }
		void add_attr(Vec<np2_structs_MatchingAttr> attr) { m->attr = attr.p; m->attr_count = attr.n; }
		Ref<np2_structs_MatchingSearchJoinRoomInfo> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_RoomMemberDataExternal> { static const pb_msgdesc_t* get() { return np2_structs_RoomMemberDataExternal_fields; } };
	inline Ref<np2_structs_RoomMemberDataExternal> CreateRoomMemberDataExternal(Builder& b, Ref<np2_structs_UserInfo> userInfo = 0, uint64_t joinDate = 0, uint32_t role = 0) {
		np2_structs_RoomMemberDataExternal* m = b.New<np2_structs_RoomMemberDataExternal>();
		if (userInfo.p) { m->has_userInfo = true; m->userInfo = *userInfo.p; }
		m->joinDate = joinDate;
		m->has_role = true; m->role.value = role;
		return { m };
	}
	struct RoomMemberDataExternalBuilder {
		np2_structs_RoomMemberDataExternal* m;
		explicit RoomMemberDataExternalBuilder(Builder& b) : m(b.New<np2_structs_RoomMemberDataExternal>()) { m->has_role = true; }
		void add_userInfo(Ref<np2_structs_UserInfo> userInfo) { if (userInfo.p) { m->has_userInfo = true; m->userInfo = *userInfo.p; } }
		void add_joinDate(uint64_t joinDate) { m->joinDate = joinDate; }
		void add_role(uint32_t role) { m->has_role = true; m->role.value = role; }
		Ref<np2_structs_RoomMemberDataExternal> Finish() { return { m }; }
	};

	template <> struct Fields<np2_structs_GetRoomMemberDataExternalListResponse> { static const pb_msgdesc_t* get() { return np2_structs_GetRoomMemberDataExternalListResponse_fields; } };
	inline Ref<np2_structs_GetRoomMemberDataExternalListResponse> CreateGetRoomMemberDataExternalListResponse(Builder& b, Vec<np2_structs_RoomMemberDataExternal> members = 0) {
		np2_structs_GetRoomMemberDataExternalListResponse* m = b.New<np2_structs_GetRoomMemberDataExternalListResponse>();
		m->members = members.p; m->members_count = members.n;
		return { m };
	}
	struct GetRoomMemberDataExternalListResponseBuilder {
		np2_structs_GetRoomMemberDataExternalListResponse* m;
		explicit GetRoomMemberDataExternalListResponseBuilder(Builder& b) : m(b.New<np2_structs_GetRoomMemberDataExternalListResponse>()) {  }
		void add_members(Vec<np2_structs_RoomMemberDataExternal> members) { m->members = members.p; m->members_count = members.n; }
		Ref<np2_structs_GetRoomMemberDataExternalListResponse> Finish() { return { m }; }
	};

}

// np2::Decode for the message named: PB_DECODE(RoomDataInternal, bytes), bytes being a std::vector<u8>.
// ("struct": the view of CreateJoinRoomRequest shares its name with the function that builds a JoinRoomRequest.)
#define PB_DECODE(name, blob) np2::Decode<struct np2::name, np2_structs_##name>(np2_structs_##name##_fields, blob)
