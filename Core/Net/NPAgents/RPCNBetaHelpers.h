#pragma once

#include "Core/HLE/Np2Types.h"
#include "Core/np2_structs_generated.h"
#include "Core/Util/BlockAllocator.h"

//u32 RegisterIpv6(const std::array<u8, 16>& ipv6_addr);
// Conversions from RPCN's wire structures to the PSP's.
class RPCNBetaHelpers {
public:
	static u32 RegisterIp(const flatbuffers::Vector<u8>* vec);

	static void BinAttr_to_SceNpMatching2BinAttr(BlockAllocator& edata, const BinAttr* bin_attr, PSPPointer<SceNpMatching2BinAttr> binattr_info);
	static void BinAttrs_to_SceNpMatching2BinAttrs(BlockAllocator& edata, const flatbuffers::Vector<flatbuffers::Offset<BinAttr>>* fb_attr, PSPPointer<SceNpMatching2BinAttr> binattr_info);
	static void RoomMemberBinAttrInternal_to_SceNpMatching2RoomMemberBinAttrInternal(BlockAllocator& edata, const RoomMemberBinAttrInternal* fb_attr, PSPPointer<SceNpMatching2RoomMemberBinAttrInternal> binattr_info);
	static void RoomBinAttrInternal_to_SceNpMatching2RoomBinAttrInternal(BlockAllocator& edata, const BinAttrInternal* fb_attr, PSPPointer<SceNpMatching2RoomBinAttrInternal> binattr_info);
	static void RoomGroup_to_SceNpMatching2RoomGroup(const RoomGroup* fb_group, PSPPointer<SceNpMatching2RoomGroup> sce_group);
	static void RoomGroups_to_SceNpMatching2RoomGroups(const flatbuffers::Vector<flatbuffers::Offset<RoomGroup>>* fb_groups, PSPPointer<SceNpMatching2RoomGroup> sce_groups);
	static void UserInfo_to_SceNpUserInfo(const UserInfo* user, SceNpUserInfo* user_info);
	static void UserInfo_to_SceNpUserInfo2(BlockAllocator& edata, const UserInfo* user, PSPPointer<SceNpUserInfo2> owner, bool include_onlinename, bool include_avatarurl);
	static void UserInfo_to_SceNpUserInfo2(BlockAllocator& edata, const UserInfo* user, PSPPointer<SceNpMatching2RoomMemberDataInternal> sce_member_data, bool include_onlinename, bool include_avatarurl);
	static void RoomDataExternal_to_SceNpMatching2RoomDataExternal(BlockAllocator& edata, const RoomDataExternal* room, PSPPointer<SceNpMatching2RoomDataExternal> room_info, bool include_onlinename, bool include_avatarurl);
	static void SearchRoomResponse_to_SceNpMatching2SearchRoomResponse(BlockAllocator& edata, const SearchRoomResponse* resp, PSPPointer<SceNpMatching2SearchRoomResponse> search_resp);
	static void GetRoomDataExternalListResponse_to_SceNpMatching2GetRoomDataExternalListResponse(BlockAllocator& edata, const GetRoomDataExternalListResponse* resp, PSPPointer<SceNpMatching2GetRoomDataExternalListResponse> get_resp, bool include_onlinename, bool include_avatarurl);
	static u16 RoomDataInternal_to_SceNpMatching2RoomDataInternal(BlockAllocator& edata, const RoomDataInternal* resp, PSPPointer<SceNpMatching2RoomDataInternal> room_resp, const SceNpId* npid, bool include_onlinename, bool include_avatarurl);
	static void RoomMemberDataInternal_to_SceNpMatching2RoomMemberDataInternal(BlockAllocator& edata, const RoomMemberDataInternal* member_data, const PSPPointer<SceNpMatching2RoomDataInternal> room_info, PSPPointer<SceNpMatching2RoomMemberDataInternal> sce_member_data, bool include_onlinename, bool include_avatarurl);
	static void RoomMemberUpdateInfo_to_SceNpMatching2RoomMemberUpdateInfo(BlockAllocator& edata, const RoomMemberUpdateInfo* resp, SceNpMatching2RoomMemberUpdateInfo* room_info, bool include_onlinename, bool include_avatarurl);
	static void RoomUpdateInfo_to_SceNpMatching2RoomUpdateInfo(const RoomUpdateInfo* update_info, SceNpMatching2RoomUpdateInfo* sce_update_info);
	static void GetPingInfoResponse_to_SceNpMatching2SignalingGetPingInfoResponse(const GetPingInfoResponse* resp, SceNpMatching2SignalingGetPingInfoResponse* sce_resp);
	static void RoomMessageInfo_to_SceNpMatching2RoomMessageInfo(BlockAllocator& edata, const RoomMessageInfo* mi, SceNpMatching2RoomMessageInfo* sce_mi, bool include_onlinename, bool include_avatarurl);
	static void RoomDataInternalUpdateInfo_to_SceNpMatching2RoomDataInternalUpdateInfo(BlockAllocator& edata, const RoomDataInternalUpdateInfo* update_info, SceNpMatching2RoomDataInternalUpdateInfo* sce_update_info, const SceNpId* npid, bool include_onlinename, bool include_avatarurl);
	static void RoomMemberDataInternalUpdateInfo_to_SceNpMatching2RoomMemberDataInternalUpdateInfo(BlockAllocator& edata, const RoomMemberDataInternalUpdateInfo* update_info, SceNpMatching2RoomMemberDataInternalUpdateInfo* sce_update_info, bool include_onlinename, bool include_avatarurl);
	//void MatchingRoomStatus_to_SceNpMatchingRoomStatus(BlockAllocator& edata, const MatchingRoomStatus* resp, SceNpMatchingRoomStatus* room_status);
	//void MatchingRoomStatus_to_SceNpMatchingJoinedRoomInfo(BlockAllocator& edata, const MatchingRoomStatus* resp, SceNpMatchingJoinedRoomInfo* room_info);
	//void MatchingRoom_to_SceNpMatchingRoom(BlockAllocator& edata, const MatchingRoom* resp, SceNpMatchingRoom* room);
	//void MatchingRoomList_to_SceNpMatchingRoomList(BlockAllocator& edata, const MatchingRoomList* resp, SceNpMatchingRoomList* room_list);
	//void MatchingSearchJoinRoomInfo_to_SceNpMatchingSearchJoinRoomInfo(BlockAllocator& edata, const MatchingSearchJoinRoomInfo* resp, SceNpMatchingSearchJoinRoomInfo* room_info);
};
