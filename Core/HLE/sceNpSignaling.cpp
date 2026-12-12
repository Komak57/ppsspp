
#include "Core/HLE/sceNpSignaling.h"
#include "Core/MemMap.h"
#include "Core/MemMapHelpers.h"
#include "Core/HLE/HLE.h"
#include "Core/HLE/FunctionWrappers.h"
#include "Core/Util/BlockAllocator.h"
#include "Core/HLE/sceKernelMsgPipe.h"
#include "Core/HLE/sceKernelThread.h"
#include "Core/HLE/sceNet.h"
#include "Core/HLE/sceNp2.h"
#include <Core/Util/PortManager.h>
#include <Core/Config.h>
#include "Core/Net/NPAgent.h"
#include <Core/HLE/sceKernelMemory.h>
#include <Core/HLE/ErrorCodes.h>
#include <Core/HLE/sceNp.h>
#include <Core/HLE/proAdhoc.h>
#include <Core/Debugger/Np2Printer.h>
#include <Core/HLE/SocketManager.h>
#include <Core/HLE/sceNetInet.h>  // RegisterSessionPeer/UnregisterSessionPeer (peer routing table)
#include <Core/HLE/sceNetApctl.h>
#include <Core/HLE/NetInetConstants.h>
#include <Core/HLE/sceKernelEventFlag.h>
#include "Common/System/OSD.h"
#include "Common/Data/Text/I18n.h"
#include "Common/StringUtils.h"

bool signalingInit = false;
u32 sigPoolAddr = 0;
BlockAllocator signaling_memory;
SceNpAuthMemoryStat signalingMemStat = {};

u32 signalingThreadAddr;
u32_le signalingThreadCode[3];
int signalingThreadId;
u32 signalingEchoThreadAddr;
u32_le signalingEchoThreadCode[3];
int signalingEchoThreadId;

PSPPointer<u8> optionalAddr;
std::unique_ptr<net::SIGAgent> sigServer = nullptr;

/* We register the HLE Loop functions when initializing the emulator here.
*    This is safe enough, as the functions are small, clean, and do not auto-start
*    But, these should be registered when the module is loaded instead.
*/
void __NpSignalingInit() {
	signalingThreadAddr = __CreateHLELoop(signalingThreadCode, "sceNpSignaling", "SceNpSignalingMain", "signalingThreadAddrHack");
	signalingEchoThreadAddr = __CreateHLELoop(signalingEchoThreadCode, "sceNpSignaling", "SceNpSignalingEcho", "signalingEchoThreadAddrHack");
}

void __NpSignalingShutdown() {
	sceNpSignalingStop();
	sceNpSignalingTerm();
}

// Peer Information Generator, PSN starts this after receiving a message from EchoThread, and should only run on-demand (currently a loop)
int SceNpSignalingMainThread() // u32 param_1, u32 param_2 {+0x20 = MsgPipe_UID}
{
	// WARN_LOG(Log::Signaling, "UNIMPL %s()", __FUNCTION__);
	int ret = sigServer->MainThreadTick(&signaling_memory);

	// hleCall(ThreadManForUser, int, sceKernelDelayThread, 25000);
	return 0;
}

// P2P Listener / Distributor
int SceNpSignalingEchoThread()
{
	// WARN_LOG(Log::Signaling, "UNIMPL %s()", __FUNCTION__);
	int ret = sigServer->EchoThreadTick(&signaling_memory);
	// NATKeepAlive moved to SceNetUpnpThread (its firmware home) - the persistent
	// NAT/UPnP state machine, not the signaling Echo thread. Packet input is now the
	// netintr thread's job; this thread only runs the signaling echo/RTT tick.
	// hleCall(ThreadManForUser, int, sceKernelDelayThread, 25000);
	return 0;
}

int __StartSignalingThread(int threadStackSize, u32 priority) {
	WARN_LOG(Log::Signaling, "UNIMPL %s(0x%04x, 0x%02x)", __FUNCTION__, threadStackSize, priority);
	int ret = 0;

	// signalingMemStat->npFreeMemSize = threadStackSize;
	// signalingMemStat->priority = priority;

	// ret = sceKernelCreateMbx("SceNpSignaling",0,0);
	// if (ret < 0)
	// 	return ret;

	// int sock = sceNetInetSocket(2, 6, 0);
	// if (sock < 0)
	// 	return sceNetInetGetPspError();

	//ret = sceNetInet_lib_0xAEE60F84(sock, 0x200050c8, 0);
	// sceNetInetClose(sock);
	// if (ret <= 0)
	// 	return ret;

	// u32 n = 8;
	// optionalAddr = PSPPointer<u8>::Create(signaling_memory.Alloc(n));
	//memset(optionalAddr, 0, 8);

	// ret = __KernelCreateThread("SceNpSignalingMain", __KernelGetCurThreadModuleId(), signalingThreadAddr, priority, 0x1000, PSP_THREAD_ATTR_USER, 0, true);
	ret = hleCall(ThreadManForUser, int, sceKernelCreateThread, "SceNpSignalingMain", signalingThreadAddr, priority, threadStackSize, 0, 0);
	// ret = sceKernelCreateThread("SceNpSignalingMain", signalingThreadAddr, priority, threadStackSize, 0, 0); // would normally be the entire threadStackSize, but only because PSN allocates the entire peer system in here?
	if (ret < 0)
		return ret;
	signalingThreadId = ret;

	ret = hleCall(ThreadManForUser, int, sceKernelStartThread, signalingThreadId, 0, 0);
	// ret = sceKernelStartThread(signalingThreadId, 0, 0); // ret = hleCall(ThreadManForUser, int, sceKernelStartThread, signalingThreadId, 0, 0);
	if (ret < 0) {
		hleCall(ThreadManForUser, int, sceKernelTerminateThread, signalingThreadId);
		hleCall(ThreadManForUser, int, sceKernelDeleteThread, signalingThreadId);
		hleCall(ThreadManForUser, int, sceNetFreeThreadinfo, signalingThreadId);
		signalingThreadId = 0;
	}
	return ret;
}

// Handles the STUN / NAT systems
int __StartSignalingEchoThread(int threadStackSize, u32 priority) {
	WARN_LOG(Log::Signaling, "UNIMPL %s(0x%02x)", __FUNCTION__, priority);

	// int ret = __KernelCreateThread("SceNpSignalingEcho", __KernelGetCurThreadModuleId(), signalingEchoThreadAddr, priority, 0x1000, PSP_THREAD_ATTR_USER, 0, true);
	// u32* option = [8, 0, 0, 0]
	// int ret = sceKernelCreateThread("SceNpSignalingEcho", signalingEchoThreadAddr, priority, threadStackSize, 0, 0);
	int ret = hleCall(ThreadManForUser, int, sceKernelCreateThread, "SceNpSignalingEcho", signalingEchoThreadAddr, priority, threadStackSize, 0, 0);

	if (-1 < ret) {
		signalingEchoThreadId = ret;
		// Create the Virtual Socket for p2p handshakes
		// WARN_LOG(Log::Signaling, "Creating new socket for vport %d", SCE_INTERNAL_PORT);
		// SCE_INTERNAL_SOCK = sigServer->CreateSignalingSocket(SCE_SIGN_PORT, PSP_NET_INET_AF_INET, PSP_NET_INET_SOCK_CONN_DGRAM, PSP_NET_INET_IPPROTO_UNSPEC);

		// ret = sceKernelStartThread(signalingEchoThreadId, 0, 0); // ret = hleCall(ThreadManForUser, int, sceKernelStartThread, signalingEchoThreadId, 0, 0);
		ret = hleCall(ThreadManForUser, int, sceKernelStartThread, signalingEchoThreadId, 0, 0);
		if (ret < 0) {
			hleCall(ThreadManForUser, int, sceKernelTerminateThread, signalingEchoThreadId);
			hleCall(ThreadManForUser, int, sceKernelDeleteThread, signalingEchoThreadId);
			hleCall(ThreadManForUser, int, sceNetFreeThreadinfo, signalingEchoThreadId);
			signalingEchoThreadId = 0;
		}
		else {
			//sceNet_lib_0xA8B6205A(this, 200000, FUN_08828fec, 0); // Send type_0x1a
		}
	}

	return ret;
}

static inline u32 AllocUser(u32 size, bool fromTop, const char* name) {
	u32 addr = userMemory.Alloc(size, fromTop, name);
	if (addr == -1)
		return 0;
	return addr;
}

// Note: Not actually a system call
int sceNpSignalingInit(int threadStackSize, u32 theadPriority) {
	WARN_LOG(Log::Signaling, "UNIMPL %s(0x%04x, 0x%04x, 0x%04x)", __FUNCTION__, threadStackSize, theadPriority);

	u32 ret = SCE_NP_MATCHING2_SIGNALING_ERROR_ALREADY_INITIALIZED;
	if ((!signalingInit) && ((ret = __StartSignalingThread(threadStackSize, theadPriority)) >= 0) && ((ret = __StartSignalingEchoThread(threadStackSize, theadPriority)) >= 0)) {
		signalingInit = true;
	}
	if (!signalingInit || ret < 0) {
		ERROR_LOG(Log::sceNet, "Unable to initialize");
		return ret;
	}
	return ret;
}

int sceNpSignalingStop() {
	WARN_LOG(Log::Signaling, "UNIMPL %s()", __FUNCTION__);
	int ret = SCE_NP_MATCHING2_SIGNALING_ERROR_NOT_INITIALIZED;

	if (signalingInit) {
		// FIXME: sceKernelExitThread throws exceptions when it tries to kill these on PPSSPP exit; use __KernelStopThread() instead?
		/*if (((ret = sceKernelExitThread(signalingThreadId)) >= 0) && ((ret = sceKernelExitThread(signalingEchoThreadId)) >= 0)) {
			// TODO: retire packets
		}*/
		__KernelStopThread(signalingThreadId, SCE_KERNEL_ERROR_THREAD_TERMINATED, "thread terminated");
		__KernelStopThread(signalingEchoThreadId, SCE_KERNEL_ERROR_THREAD_TERMINATED, "thread terminated");
		// TODO: retire packets
	}
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "Error stopping Signaling Threads");
		return ret;
	}
	WARN_LOG(Log::sceNet, "%s: %08x", __FUNCTION__, (u32)(ret));
	return ret;
}

int sceNpSignalingTerm() {
	WARN_LOG(Log::Signaling, "UNIMPL %s()", __FUNCTION__);
	int ret = SCE_NP_MATCHING2_SIGNALING_ERROR_NOT_INITIALIZED;

	if (signalingInit) {
		if ((ret = hleCall(ThreadManForUser, int, sceKernelTerminateThread, signalingThreadId), -1 < ret) && (ret = hleCall(ThreadManForUser, int, sceKernelTerminateThread, signalingEchoThreadId), -1 < ret)) {
			if ((ret = hleCall(ThreadManForUser, int, sceKernelDeleteThread, signalingThreadId), -1 < ret) && (ret = hleCall(ThreadManForUser, int, sceKernelDeleteThread, signalingEchoThreadId), -1 < ret)) {
				if ((ret = hleCall(ThreadManForUser, int, sceNetFreeThreadinfo, signalingThreadId), -1 < ret) && (ret = hleCall(ThreadManForUser, int, sceNetFreeThreadinfo, signalingEchoThreadId), -1 < ret)) {
					signalingThreadId = 0;
					signalingEchoThreadId = 0;
				}
			}
		}
	}
	signalingInit = false;
	if (ret < 0) {
		ERROR_LOG(Log::sceNet, "Error terminating Signagling Threads");
		return ret;
	}
	WARN_LOG(Log::sceNet, "%s: %08x", __FUNCTION__, (u32)(ret));
	return ret;
}

bool sceNpSignalingIsPeerAddress(np_in_addr_t peer_addr) {
	if (!sigServer)
		return false;
	if (!sigServer->IsInitialized())
		return false;
	return sigServer->isSignalingPeer(peer_addr);
}

bool sceNpSignalingPolicyConnects(const SceNpMatching2SignalingOptions &options, SceNpMatching2RoomMemberId myMemberId, SceNpMatching2RoomMemberId ownerMemberId, SceNpMatching2RoomMemberId memberId) {
	// A member id of 0 is an empty slot, and we don't connect to ourselves.
	if (memberId == 0 || memberId == myMemberId) {
		return false;
	}
	switch (options.type) {
	case SCE_NP_MATCHING2_SIGNALING_TYPE_MESH:
		return true;
	case SCE_NP_MATCHING2_SIGNALING_TYPE_STAR:
	{
		const SceNpMatching2RoomMemberId hub = options.hubMemberId != 0 ? (SceNpMatching2RoomMemberId)options.hubMemberId : ownerMemberId;
		return memberId == hub || myMemberId == hub;
	}
	default:
		return false;
	}
}

// Dummy functions the PS3 used, that can be replicated, but are NOT system calls used by the game.

int sceNpSignalingActivateConnection(u32 ctxId, PSPPointer<SceNpId> npId, PSPPointer<u32> conn_id)
{
	ERROR_LOG(Log::sceNp2, "UNIMPL %s(%d, %08x, %08x) at %08x", __FUNCTION__, ctxId, npId.ptr, conn_id.ptr, currentMIPS->pc);
	return 0;
}

int sceNpSignalingDeactivateConnection(u32 ctxId, u32 conn_id)
{
	ERROR_LOG(Log::sceNp2, "UNIMPL %s(%d, %d) at %08x", __FUNCTION__, ctxId, conn_id, currentMIPS->pc);
	return 0;
}

int sceNpSignalingTerminateConnection(u32 ctxId, u32 conn_id)
{
	ERROR_LOG(Log::sceNp2, "UNIMPL %s(%d, %d) at %08x", __FUNCTION__, ctxId, conn_id, currentMIPS->pc);
	return 0;
}

int sceNpSignalingGetConnectionFromNpId(u32 ctxId, SceNpId npId, u32 conn_id)
{
	ERROR_LOG(Log::sceNp2, "UNIMPL %s(%d, %s, %d) at %08x", __FUNCTION__, ctxId, npId.handle.data, conn_id, currentMIPS->pc);
	return 0;
}

int sceNpSignalingGetConnectionFromPeerAddress(u32 ctxId, np_in_addr_t peer_addr, np_in_port_t peer_port, PSPPointer<u32> conn_id)
{
	ERROR_LOG(Log::sceNp2, "UNIMPL %s(%d, %s, %d, %08x) at %08x", __FUNCTION__, ctxId, ip2str(peer_addr).c_str(), peer_port, conn_id.ptr, currentMIPS->pc);
	return 0;
}

// ---- Notifications ----

// Zeroed PSP memory for `count` of T.
template <typename T>
static PSPPointer<T> NpAlloc(u32 count = 1) {
	const u32 bytes = sizeof(T) * count;
	u32 size = bytes;
	const u32 addr = np_memory.Alloc(size);
	if (Memory::IsValidRange(addr, bytes)) {
		Memory::Memset(addr, 0, bytes);
	}
	return PSPPointer<T>::Create(addr);
}

static void CopyBinAttr(const NpBinAttr &h, SceNpMatching2BinAttr *sce) {
	sce->id = h.id;
	sce->size = (u32)h.data.size();
	if (!h.data.empty()) {
		sce->ptr = NpAlloc<u8>((u32)h.data.size());
		for (size_t i = 0; i < h.data.size(); i++) {
			sce->ptr[i] = h.data[i];
		}
	}
}

static void CopyRoomGroup(const NpRoomGroup &h, SceNpMatching2RoomGroup *sce) {
	sce->groupId = h.groupId;
	sce->withPassword = h.withPassword;
	sce->withLabel = h.withLabel ? 1 : 0;
	sce->label = h.label;
	sce->slotNum = h.slotNum;
	sce->curGroupMemberNum = h.curGroupMemberNum;
}

static void CopyUserInfo(const NpUserInfo &h, SceNpUserInfo2 *sce, bool includeOnlineName, bool includeAvatarUrl) {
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

// `room` is the room this member is listed in, or invalid for a member on its own. In a room
// the member's group points into the room's group array.
static void CopyRoomMember(const NpRoomMemberDataInternal &h, PSPPointer<SceNpMatching2RoomDataInternal> room, PSPPointer<SceNpMatching2RoomMemberDataInternal> sce, bool includeOnlineName, bool includeAvatarUrl) {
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

static void CopyRoomData(const NpRoomDataInternal &h, PSPPointer<SceNpMatching2RoomDataInternal> sce, const SceNpId *self, bool includeOnlineName, bool includeAvatarUrl) {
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

// One per NpNotificationType. Each casts the typeless object to the struct its type carries,
// copies it into PSP memory, and reports the room and member the event is about.
typedef u32 (*NpNotificationCopy)(const void *object, bool includeOnlineName, bool includeAvatarUrl, u64 *roomId, u16 *memberId);

static u32 CopyRoomMemberUpdateInfo(const void *object, bool includeOnlineName, bool includeAvatarUrl, u64 *roomId, u16 *memberId) {
	const NpRoomMemberUpdateInfo &h = *(const NpRoomMemberUpdateInfo *)object;
	auto sce = NpAlloc<SceNpMatching2RoomMemberUpdateInfo>();
	sce->eventCause = h.eventCause;
	sce->optData = h.optData;
	sce->roomMemberDataInternal = NpAlloc<SceNpMatching2RoomMemberDataInternal>();
	CopyRoomMember(h.roomMemberDataInternal, PSPPointer<SceNpMatching2RoomDataInternal>(), sce->roomMemberDataInternal, includeOnlineName, includeAvatarUrl);
	*roomId = h.roomId;
	*memberId = h.roomMemberDataInternal.memberId;
	return sce.ptr;
}

static u32 CopyRoomUpdateInfo(const void *object, bool includeOnlineName, bool includeAvatarUrl, u64 *roomId, u16 *memberId) {
	const NpRoomUpdateInfo &h = *(const NpRoomUpdateInfo *)object;
	auto sce = NpAlloc<SceNpMatching2RoomUpdateInfo>();
	sce->eventCause = h.eventCause;
	sce->errorCode = h.errorCode;
	sce->optData = h.optData;
	*roomId = h.roomId;
	*memberId = 0;
	return sce.ptr;
}

static u32 CopyRoomDataInternalUpdateInfo(const void *object, bool includeOnlineName, bool includeAvatarUrl, u64 *roomId, u16 *memberId) {
	const NpRoomDataInternalUpdateInfo &h = *(const NpRoomDataInternalUpdateInfo *)object;
	auto sce = NpAlloc<SceNpMatching2RoomDataInternalUpdateInfo>();
	auto room = NpAlloc<SceNpMatching2RoomDataInternal>();
	sce->newRoomDataInternal = room;
	CopyRoomData(h.newRoomDataInternal, room, NpGetNpId(), includeOnlineName, includeAvatarUrl);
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
		sce->newRoomBinAttrInternal = NpAlloc<SceNpMatching2RoomBinAttrInternal>(sce->newRoomBinAttrInternalNum);
		for (u32 i = 0; i < sce->newRoomBinAttrInternalNum; i++) {
			for (u32 j = 0; j < room->roomBinAttrInternalNum; j++) {
				if (room->roomBinAttrInternal[j].data.id == h.newRoomBinAttrInternal[i]) {
					sce->newRoomBinAttrInternal[i] = room->roomBinAttrInternal[j];
					break;
				}
			}
		}
	}
	*roomId = h.roomId;
	*memberId = h.newRoomDataInternal.ownerId;
	return sce.ptr;
}

static u32 CopyRoomMemberDataInternalUpdateInfo(const void *object, bool includeOnlineName, bool includeAvatarUrl, u64 *roomId, u16 *memberId) {
	const NpRoomMemberDataInternalUpdateInfo &h = *(const NpRoomMemberDataInternalUpdateInfo *)object;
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
		sce->newRoomMemberBinAttrInternal = NpAlloc<SceNpMatching2RoomMemberBinAttrInternal>(sce->newRoomMemberBinAttrInternalNum);
		for (u32 i = 0; i < sce->newRoomMemberBinAttrInternalNum; i++) {
			for (u32 j = 0; j < member->roomMemberBinAttrInternalNum; j++) {
				if (member->roomMemberBinAttrInternal[j].data.id == h.newRoomMemberBinAttrInternal[i]) {
					sce->newRoomMemberBinAttrInternal[i] = member->roomMemberBinAttrInternal[j];
					break;
				}
			}
		}
	}
	*roomId = h.roomId;
	*memberId = h.newRoomMemberDataInternal.memberId;
	return sce.ptr;
}

static u32 CopyRoomMessageInfo(const void *object, bool includeOnlineName, bool includeAvatarUrl, u64 *roomId, u16 *memberId) {
	const NpRoomMessageInfo &h = *(const NpRoomMessageInfo *)object;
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
	*roomId = h.roomId;
	*memberId = h.memberId;
	return sce.ptr;
}

struct NpNotificationEntry {
	// Which of the game's callbacks hears about it, and as which event.
	SceNpMatching2EventType eventType;
	u32 event;
	NpNotificationCopy copy;
};

// In NpNotificationType order.
static const NpNotificationEntry npNotifications[] = {
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_MemberJoined, CopyRoomMemberUpdateInfo },
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_MemberLeft, CopyRoomMemberUpdateInfo },
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_RoomDestroyed, CopyRoomUpdateInfo },
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_UpdatedRoomDataInternal, CopyRoomDataInternalUpdateInfo },
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_UpdatedRoomMemberDataInternal, CopyRoomMemberDataInternalUpdateInfo },
	{ SCE_NP_MATCHING2_ROOM_MSG_EVENT, SCE_NP_MATCHING2_ROOM_MSG_EVENT_Message, CopyRoomMessageInfo },
	{ SCE_NP_MATCHING2_ROOM_MSG_EVENT, SCE_NP_MATCHING2_ROOM_MSG_EVENT_ChatMessage, CopyRoomMessageInfo },
};

int sceNpSignalingReceiveNotification(NpNotificationType type, const void *object) {
	if ((size_t)type >= ARRAY_SIZE(npNotifications) || !object) {
		ERROR_LOG(Log::Signaling, "NOTI unknown notification type %d", (int)type);
		return SCE_NP_SIGNALING_ERROR_PARSER_FAILED;
	}
	const NpNotificationEntry &entry = npNotifications[(size_t)type];

	// The context the game registered for this kind of event says what it wants to be told.
	auto def = defaultOptParams.find(entry.eventType);
	if (def == defaultOptParams.end()) {
		ERROR_LOG(Log::Signaling, "Default ROOM_EVENT handler not Found");
		return SCE_NP_SIGNALING_ERROR_CTX_NOT_FOUND;
	}
	auto context = ctx.find(def->second.ctx_id);
	if (context == ctx.end()) {
		ERROR_LOG(Log::Signaling, "Context not Found");
		return SCE_NP_SIGNALING_ERROR_CTX_NOT_FOUND;
	}

	u64 roomId = 0;
	u16 memberId = 0;
	const u32 ptr = entry.copy(object, context->second->include_onlinename, context->second->include_avatarurl, &roomId, &memberId);

	if (entry.eventType == SCE_NP_MATCHING2_ROOM_MSG_EVENT) {
		return notifyRoomMessageHandler(roomId, memberId, (RPCNMatching2RequestEvent)entry.event, ptr);
	}
	return notifyRoomEventHandler(roomId, memberId, (SceNpMatching2Event)entry.event, ptr);
}

int sceNpSignalingReceiveRelay(const NpRoomMessageInfo &info) {
	if (!sigServer || !sigServer->IsInitialized()) {
		WARN_LOG(Log::Signaling, "Relayed signaling message from member %d of room %llu dropped: signaling is not up", info.memberId, (unsigned long long)info.roomId);
		return 0;
	}
	sigServer->ReceiveRelay(info);
	return 0;
}

u32 sceNpSignalingCopyRoomData(SceNpMatching2ContextId ctxId, const NpRoomDataInternal &room) {
	auto context = ctx.find(ctxId);
	if (context == ctx.end()) {
		return 0;
	}
	auto sce = NpAlloc<SceNpMatching2RoomDataInternal>();
	CopyRoomData(room, sce, NpGetNpId(), context->second->include_onlinename, context->second->include_avatarurl);
	return sce.ptr;
}

InetSocket* CreateSignalingSocket(u16 port, u16 vport, int domain, int type, int protocol) {
	int index;
	int hostErrno = 0;

	// Create the master socket
	InetSocket* inetSocket = g_socketManager.CreateSystemSocket(&index, &hostErrno, SocketState::UsedNetInet, domain, type, protocol);
	if (!inetSocket) {
		ERROR_LOG(Log::Signaling, "Unable to create new socket: %08X", hostErrno);
		return nullptr;
	}

	// Bind socket for listening
	inetSocket->src.host.sin_family = AF_INET;
	if (netInfo.localAddr == INADDR_ANY)
		WARN_LOG(Log::sceNet, "null-ip detected");
	inetSocket->src.host.sin_addr.s_addr = netInfo.localAddr.load();
	inetSocket->src.virt.port = htons(port); // P2P Socket
	inetSocket->src.virt.vport = htons(vport); // Reachable Socket

	// Bypass the Registration
	int ret = ::bind(inetSocket->sock, (sockaddr*)&inetSocket->src.host, sizeof(sockaddr_in));
	if (ret < 0) {
		ERROR_LOG(Log::Signaling, "Unable to bind new socket for listening");
		return nullptr;
	}

	inetSocket->state = SocketState::UsedNetInet;

	// Ignore SIGPIPE when supported (ie. BSD/MacOS)
	// setSockNoSIGPIPE(inetSocket->sock, 1);
	// TODO: We should always use non-blocking mode and simulate blocking mode
	changeBlockingMode(inetSocket->sock, 1);
	// Enable Port Re-use, required for multiple-instance
	// setSockReuseAddrPort(inetSocket->sock);
	// Disable Connection Reset error on UDP to avoid strange behavior
	// setUDPConnReset(inetSocket->sock, false);

	if (type == PSP_NET_INET_SOCK_DCCP) {
		if (g_Config.bEnableUPnP)
			bool ok = g_PortManager.Add("UDP", port, port, "Infra Signaling Socket");
	}
	return inetSocket;
}

const HLEFunction sceNpSignaling[] = {
	// Fake function for PPSSPP's use.
	{0X756E6F2C, &WrapI_V<SceNpSignalingMainThread>,					"SceNpSignalingMain",					'i', ""		  },
	{0X756E6F30, &WrapI_V<SceNpSignalingEchoThread>,					"SceNpSignalingEcho",					'i', ""		  },
};

void Register_sceNpSignaling()
{
	RegisterHLEModule("sceNpSignaling", ARRAY_SIZE(sceNpSignaling), sceNpSignaling);
}

// ---- The signaling agent ----

/* How two players get a connection, as firmware 6.60's np_matching2.prx does it.

   Each side sends the other an OFFER through the matching server: its connection id, a random
   key and every address it might be reached on (its own, and the one the server sees). Once a
   side has sent its offer and has the peer's, it PINGs each of the peer's addresses over UDP
   and the PONGs say which ones work. It picks the best, tells the peer its CHOICE through the
   server, and when both choices are in the connection is Established. Each side then sends
   ACTIVATE, and hearing the peer's is MutualActivated. There is no caller and no answerer:
   both sides do all of it.

   The messages and packets are the firmware's byte for byte. What carries them is ours: the
   relayed ones ride a room message marked as signaling (see the RPCN backends), and the UDP
   ones go out on the P2P socket's vport 0, sub-channel 1.

   COMPATIBILITY: builds up to 0.8 spoke RPCS3's signaling (CONNECT / CONNECT_ACK / CONFIRM,
   starting with "SIGN") on that same sub-channel. The two cannot talk. Each side drops what
   the other sends, so a mixed pair never connects and gives up when the setup budget runs out.

   Not done here: the bandwidth probe (UDP type 3), a second socket per connection for NATs
   that change port per destination, and GetPeerNetInfo over the relay (commands 5 and 6).
*/

// Used for things like 10s
using namespace std::chrono_literals;

namespace net {
    // np_matching2.prx: FUN_00022920 / FUN_000230ac (budget), FUN_00022f14 (probe window),
    // FUN_0002b690 (probe and ping intervals), FUN_0002bcd4 (grace, liveness).
    static constexpr u64 SETUP_BUDGET_US = 30'000'000;
    static constexpr u64 PROBE_WINDOW_US = 10'000'000;
    static constexpr u64 PROBE_INTERVAL_US = 500'000;
    static constexpr u64 BETTER_CANDIDATE_GRACE_US = 1'000'000;
    static constexpr u64 PING_INTERVAL_US = 10'000'000;
    static constexpr u64 LIVENESS_US = 60'000'000;

    InetSocket* UPNP_SUBSET_SOCK = nullptr;
    InetSocket* P2P_SUBSET_SOCK = nullptr;

    // What follows vport 0 in the P2P socket's header. 0 is the server's own keep-alive and its
    // answer; 1 is signaling between players.
    enum VPORT_0_SUBSET : u8
    {
        SUBSET_SERVER = 0,
        SUBSET_SIGNALING = 1,
    };

    // conn+8 in the firmware's connection record.
    enum : u32 {
        SIG_STATE_DEAD = 0,
        SIG_STATE_NEW = 1,
        SIG_STATE_OFFER_SENT = 5,     // waiting for the peer to acknowledge it
        SIG_STATE_OFFER_ACKED = 6,    // waiting for the peer's offer
        SIG_STATE_PROBING = 7,
        SIG_STATE_CHOICE_SENT = 8,    // waiting for the peer to acknowledge it
        SIG_STATE_CHOICE_ACKED = 9,   // waiting for the peer's choice
        SIG_STATE_ESTABLISHED = 10,
    };

    // conn+0x120.
    enum : u32 {
        SIG_FLAG_PEER_OFFER = 0x02,
        SIG_FLAG_PEER_CHOICE = 0x04,
        SIG_FLAG_SENT_ACTIVATE = 0x40,
        SIG_FLAG_PEER_ACTIVATED = 0x80,
    };

    // Tag 1 of a relayed message.
    enum : u32 {
        SIG_CMD_OFFER = 1,
        SIG_CMD_CHOICE = 2,
        SIG_CMD_CLOSE = 3,
        SIG_CMD_ACK = 4,
        SIG_CMD_NETINFO_REQUEST = 5,
        SIG_CMD_NETINFO_REPLY = 6,
        SIG_CMD_ACTIVATE = 7,
        SIG_CMD_DEACTIVATE = 8,
    };

    enum : u16 {
        SIG_TAG_CMD = 1,
        SIG_TAG_SRC_ID = 2,
        SIG_TAG_DST_ID = 3,
        SIG_TAG_KEY = 4,
        SIG_TAG_CANDIDATE = 5,
        SIG_TAG_CAND_TYPE = 6,
        SIG_TAG_CAND_ADDR = 7,
        SIG_TAG_CAND_PORT = 8,
        SIG_TAG_CAND_MAPPED_ADDR = 9,
        SIG_TAG_CAND_MAPPED_PORT = 10,
        SIG_TAG_TXID = 0x11,
        SIG_TAG_RESULT = 0x12,
        SIG_TAG_NAT_TYPE = 0x14,
    };

    // Candidate types. The lower one wins when more than one answers.
    enum : u32 {
        SIG_CAND_LOCAL = 1,
        SIG_CAND_LEARNED = 2,   // a ping came from it
        SIG_CAND_MAPPED = 3,    // what a server sees us as (STUN on a PSP)
        SIG_CAND_UPNP = 4,
    };

    enum : u8 {
        SIG_PACKET_PING = 1,
        SIG_PACKET_PONG = 2,
        SIG_PACKET_BANDWIDTH = 3,
    };
    static constexpr size_t SIG_PACKET_SIZE = 0x58;

    static u64 NowUs() {
        return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    // ---- Relayed messages: {tag u16 BE, length u16 BE, value}, in any order ----
    // Builder np_matching2.prx FUN_00029214, parser FUN_0002ac48.

    struct NpSigRelay {
        u32 cmd = 0;
        u32 txid = 0;
        u16 srcId = 0;
        u16 dstId = 0;
        bool hasKey = false;
        u8 key[16]{};
        u16 natType = 0;
        std::vector<NpSigCandidate> candidates;
        u32 result = 0;
    };

    static void PutTag(std::vector<u8> &out, u16 tag, const u8 *value, size_t length) {
        out.push_back((u8)(tag >> 8));
        out.push_back((u8)tag);
        out.push_back((u8)(length >> 8));
        out.push_back((u8)length);
        out.insert(out.end(), value, value + length);
    }

    static void PutTagBE32(std::vector<u8> &out, u16 tag, u32 value) {
        const u8 bytes[4] = { (u8)(value >> 24), (u8)(value >> 16), (u8)(value >> 8), (u8)value };
        PutTag(out, tag, bytes, 4);
    }

    static void PutTagBE16(std::vector<u8> &out, u16 tag, u16 value) {
        const u8 bytes[2] = { (u8)(value >> 8), (u8)value };
        PutTag(out, tag, bytes, 2);
    }

    // The firmware keeps a port in network order and swaps it on the way out with everything
    // else, so a port is the one field that is little-endian on the wire.
    static void PutTagPort(std::vector<u8> &out, u16 tag, u16 port) {
        const u8 bytes[2] = { (u8)port, (u8)(port >> 8) };
        PutTag(out, tag, bytes, 2);
    }

    static std::vector<u8> BuildRelay(const NpSigRelay &msg) {
        std::vector<u8> out;
        PutTagBE32(out, SIG_TAG_CMD, msg.cmd);
        PutTagBE32(out, SIG_TAG_TXID, msg.txid);
        if (msg.cmd == SIG_CMD_ACK) {
            PutTagBE32(out, SIG_TAG_RESULT, msg.result);
            return out;
        }
        PutTagBE16(out, SIG_TAG_SRC_ID, msg.srcId);
        PutTagBE16(out, SIG_TAG_DST_ID, msg.dstId);
        if (msg.cmd != SIG_CMD_OFFER && msg.cmd != SIG_CMD_CHOICE) {
            return out;
        }
        PutTag(out, SIG_TAG_KEY, msg.key, 16);
        if (msg.cmd == SIG_CMD_OFFER) {
            PutTagBE16(out, SIG_TAG_NAT_TYPE, msg.natType);
        }
        for (const NpSigCandidate &cand : msg.candidates) {
            std::vector<u8> inner;
            PutTagBE32(inner, SIG_TAG_CAND_TYPE, cand.type);
            PutTag(inner, SIG_TAG_CAND_ADDR, (const u8 *)&cand.addr, 4);
            PutTagPort(inner, SIG_TAG_CAND_PORT, cand.port);
            if (msg.cmd == SIG_CMD_CHOICE) {
                PutTag(inner, SIG_TAG_CAND_MAPPED_ADDR, (const u8 *)&cand.mappedAddr, 4);
                PutTagPort(inner, SIG_TAG_CAND_MAPPED_PORT, cand.mappedPort);
            }
            PutTag(out, SIG_TAG_CANDIDATE, inner.data(), inner.size());
        }
        return out;
    }

    // The value of the first `tag` at or after *offset, which is moved past it. Null if there
    // is none or the list is cut short.
    static const u8 *FindTag(const u8 *data, size_t size, u16 tag, size_t *length, size_t *offset) {
        size_t pos = *offset;
        while (pos + 4 <= size) {
            const u16 t = (u16)((data[pos] << 8) | data[pos + 1]);
            const size_t len = (size_t)((data[pos + 2] << 8) | data[pos + 3]);
            if (pos + 4 + len > size) {
                return nullptr;
            }
            if (t == tag) {
                *length = len;
                *offset = pos + 4 + len;
                return data + pos + 4;
            }
            pos += 4 + len;
        }
        return nullptr;
    }

    static bool GetTagBE32(const u8 *data, size_t size, u16 tag, u32 *value) {
        size_t length = 0, offset = 0;
        const u8 *v = FindTag(data, size, tag, &length, &offset);
        if (!v || length != 4) {
            return false;
        }
        *value = ((u32)v[0] << 24) | ((u32)v[1] << 16) | ((u32)v[2] << 8) | v[3];
        return true;
    }

    static bool GetTagBE16(const u8 *data, size_t size, u16 tag, u16 *value) {
        size_t length = 0, offset = 0;
        const u8 *v = FindTag(data, size, tag, &length, &offset);
        if (!v || length != 2) {
            return false;
        }
        *value = (u16)((v[0] << 8) | v[1]);
        return true;
    }

    static bool GetTagPort(const u8 *data, size_t size, u16 tag, u16 *port) {
        size_t length = 0, offset = 0;
        const u8 *v = FindTag(data, size, tag, &length, &offset);
        if (!v || length != 2) {
            return false;
        }
        *port = (u16)(v[0] | (v[1] << 8));
        return true;
    }

    static bool GetTagBytes(const u8 *data, size_t size, u16 tag, u8 *value, size_t wanted) {
        size_t length = 0, offset = 0;
        const u8 *v = FindTag(data, size, tag, &length, &offset);
        if (!v || length != wanted) {
            return false;
        }
        memcpy(value, v, wanted);
        return true;
    }

    static bool ParseRelay(const std::vector<u8> &in, NpSigRelay *msg) {
        const u8 *data = in.data();
        const size_t size = in.size();
        if (!GetTagBE32(data, size, SIG_TAG_CMD, &msg->cmd)) {
            return false;
        }
        switch (msg->cmd) {
        case SIG_CMD_ACK:
            return GetTagBE32(data, size, SIG_TAG_TXID, &msg->txid) && GetTagBE32(data, size, SIG_TAG_RESULT, &msg->result);
        case SIG_CMD_OFFER:
        case SIG_CMD_CHOICE:
        case SIG_CMD_CLOSE:
        case SIG_CMD_ACTIVATE:
        case SIG_CMD_DEACTIVATE:
            break;
        default:
            // Net info requests and replies carry other tags. Left to the caller.
            return true;
        }
        if (!GetTagBE32(data, size, SIG_TAG_TXID, &msg->txid) || !GetTagBE16(data, size, SIG_TAG_SRC_ID, &msg->srcId) || !GetTagBE16(data, size, SIG_TAG_DST_ID, &msg->dstId)) {
            return false;
        }
        if (msg->cmd != SIG_CMD_OFFER && msg->cmd != SIG_CMD_CHOICE) {
            return true;
        }
        if (!GetTagBytes(data, size, SIG_TAG_KEY, msg->key, 16)) {
            return false;
        }
        msg->hasKey = true;
        if (msg->cmd == SIG_CMD_OFFER && !GetTagBE16(data, size, SIG_TAG_NAT_TYPE, &msg->natType)) {
            msg->natType = 0;
        }
        size_t offset = 0;
        for (;;) {
            size_t length = 0;
            const u8 *inner = FindTag(data, size, SIG_TAG_CANDIDATE, &length, &offset);
            if (!inner) {
                break;
            }
            NpSigCandidate cand;
            if (!GetTagBE32(inner, length, SIG_TAG_CAND_TYPE, &cand.type) || !GetTagBytes(inner, length, SIG_TAG_CAND_ADDR, (u8 *)&cand.addr, 4) || !GetTagPort(inner, length, SIG_TAG_CAND_PORT, &cand.port)) {
                return false;
            }
            if (msg->cmd == SIG_CMD_CHOICE && (!GetTagBytes(inner, length, SIG_TAG_CAND_MAPPED_ADDR, (u8 *)&cand.mappedAddr, 4) || !GetTagPort(inner, length, SIG_TAG_CAND_MAPPED_PORT, &cand.mappedPort))) {
                return false;
            }
            msg->candidates.push_back(cand);
        }
        // An offer or a choice with no address in it is no use to anyone.
        return !msg->candidates.empty();
    }

    // ---- UDP packets: 0x58 bytes ----
    // Builder np_matching2.prx FUN_0002c0fc, parser FUN_0002caf8.

    struct NpSigPacket {
        u8 type = 0;
        SceNpId from{};
        SceNpId to{};
        u16 srcId = 0;
        u16 dstId = 0;
        u64 timestamp = 0;
        // Pong only: where the ping came from, network order address and host order port.
        u32 seenAddr = 0;
        u16 seenPort = 0;
    };

    static void PutNpId(u8 *out, const SceNpId &id) {
        memcpy(out, id.handle.data, 16);
        memcpy(out + 0x10, id.opt, 8);
        memcpy(out + 0x18, id.reserved, 8);
    }

    static void GetNpId(const u8 *in, SceNpId *id) {
        memset(id, 0, sizeof(*id));
        memcpy(id->handle.data, in, 16);
        memcpy(id->opt, in + 0x10, 8);
        memcpy(id->reserved, in + 0x18, 8);
    }

    static std::vector<u8> BuildPacket(const NpSigPacket &pkt) {
        std::vector<u8> out(SIG_PACKET_SIZE, 0);
        u8 *p = out.data();
        p[0] = pkt.type;
        PutNpId(p + 0x04, pkt.from);
        PutNpId(p + 0x24, pkt.to);
        p[0x44] = (u8)(pkt.srcId >> 8);
        p[0x45] = (u8)pkt.srcId;
        p[0x46] = (u8)(pkt.dstId >> 8);
        p[0x47] = (u8)pkt.dstId;
        const u32 hi = (u32)(pkt.timestamp >> 32);
        const u32 lo = (u32)pkt.timestamp;
        p[0x48] = (u8)(hi >> 24); p[0x49] = (u8)(hi >> 16); p[0x4a] = (u8)(hi >> 8); p[0x4b] = (u8)hi;
        p[0x4c] = (u8)(lo >> 24); p[0x4d] = (u8)(lo >> 16); p[0x4e] = (u8)(lo >> 8); p[0x4f] = (u8)lo;
        if (pkt.type == SIG_PACKET_PONG) {
            // The address is masked with the two connection ids, receiver's first.
            memcpy(p + 0x50, &pkt.seenAddr, 4);
            p[0x50] ^= p[0x46]; p[0x51] ^= p[0x47]; p[0x52] ^= p[0x44]; p[0x53] ^= p[0x45];
            p[0x54] = (u8)(pkt.seenPort >> 8) ^ p[0x44];
            p[0x55] = (u8)pkt.seenPort ^ p[0x45];
        }
        return out;
    }

    static bool ParsePacket(const u8 *p, size_t size, NpSigPacket *pkt) {
        if (size < SIG_PACKET_SIZE || p[0] < SIG_PACKET_PING || p[0] > SIG_PACKET_BANDWIDTH) {
            return false;
        }
        pkt->type = p[0];
        GetNpId(p + 0x04, &pkt->from);
        GetNpId(p + 0x24, &pkt->to);
        pkt->srcId = (u16)((p[0x44] << 8) | p[0x45]);
        pkt->dstId = (u16)((p[0x46] << 8) | p[0x47]);
        const u32 hi = ((u32)p[0x48] << 24) | ((u32)p[0x49] << 16) | ((u32)p[0x4a] << 8) | p[0x4b];
        const u32 lo = ((u32)p[0x4c] << 24) | ((u32)p[0x4d] << 16) | ((u32)p[0x4e] << 8) | p[0x4f];
        pkt->timestamp = ((u64)hi << 32) | lo;
        if (pkt->type == SIG_PACKET_PONG) {
            u8 addr[4] = { (u8)(p[0x50] ^ p[0x46]), (u8)(p[0x51] ^ p[0x47]), (u8)(p[0x52] ^ p[0x44]), (u8)(p[0x53] ^ p[0x45]) };
            memcpy(&pkt->seenAddr, addr, 4);
            pkt->seenPort = (u16)(((p[0x54] ^ p[0x44]) << 8) | (u8)(p[0x55] ^ p[0x45]));
        }
        return true;
    }

    // Which of two players has the say when their choices differ. The firmware asks sceNp
    // (sceNp_2D8E93D2, not read yet); both ends only have to agree, and here they do.
    static int CompareNpId(const SceNpId &a, const SceNpId &b) {
        const int handle = strncmp(a.handle.data, b.handle.data, 16);
        if (handle != 0) {
            return handle;
        }
        return memcmp(a.opt, b.opt, 8);
    }

    static bool SameNpId(const SceNpId &a, const SceNpId &b) {
        return strncmp(a.handle.data, b.handle.data, 16) == 0;
    }

    // ---- The agent ----

    SIGAgent::~SIGAgent() {
        if (P2P_SUBSET_SOCK)
            P2P_SUBSET_SOCK->shutdown(SHUT_RDWR);
        if (UPNP_SUBSET_SOCK)
            UPNP_SUBSET_SOCK->shutdown(SHUT_RDWR);
        if (sigWakeEvent >= 0) {
            const HLEModule *mod = GetHLEModuleByName("ThreadManForUser");
            if (mod) {
                hleCall(ThreadManForUser, int, sceKernelDeleteEventFlag, sigWakeEvent);
            }
            sigWakeEvent = -1;
        }
        sig_peers.clear();
    }

    SIGAgent::SIGAgent() {
        auto p2p_sock = g_socketManager.GetP2PSocket();
        INFO_LOG(Log::Signaling, "Signaling: local addr from netconfig: %s", ip2str(netInfo.localAddr.load()).c_str());
        UPNP_SUBSET_SOCK = CreateSignalingSocket(0, SUBSET_SERVER, PSP_NET_INET_AF_INET, PSP_NET_INET_SOCK_CONN_DGRAM, PSP_NET_INET_IPPROTO_UNSPEC);
        P2P_SUBSET_SOCK = CreateSignalingSocket(0, SUBSET_SIGNALING, PSP_NET_INET_AF_INET, PSP_NET_INET_SOCK_CONN_DGRAM, PSP_NET_INET_IPPROTO_UNSPEC);

        if (p2p_sock == INVALID_SOCKET || !UPNP_SUBSET_SOCK || !P2P_SUBSET_SOCK) {
            ERROR_LOG(Log::Signaling, "Could not initialize Signaling Sockets.");
            _dbg_assert_msg_(false, "Could not initialize Signaling Sockets.");
            return;
        }

        // The key a PSP hands its kernel for decrypting what peers send it (ioctl 0x802450c9).
        // It goes out in every offer; nothing is encrypted with it here.
        for (int i = 0; i < 16; i++) {
            local_key_[i] = (u8)(rand() & 0xFF);
        }
        next_txid_ = (u32)(rand() & 0xFFFF);
        next_wire_id_ = (u16)(rand() & 0xFFFF);

        // The server we signed in to says where its keep-alive goes.
        STUN_addr = npAuthServer ? npAuthServer->SignalingServer() : nullptr;

        initialized = true;
    }

    bool SIGAgent::IsRunning() {
        return running;
    }

    bool SIGAgent::IsInitialized() {
        return initialized;
    }

    // Process all all of the server's messages, and then process NAT messages
    int SIGAgent::NATKeepAlive() {
	    // WARN_LOG(Log::Signaling, "UNTESTED %s()", __FUNCTION__);
        timeval tv{};
        tv.tv_sec = 1;      // timeout 1s
        tv.tv_usec = 0;
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(UPNP_SUBSET_SOCK->sock, &readfds);
        // int ready = UPNP_SUBSET_SOCK->select(&readfds, nullptr, nullptr, &tv);
        // if (!ready)
        //     return 0;

        while(true) {
            u8 buf[1500];
            SceNetInetSockaddr src{};
            socklen_t slen = sizeof(src);
            if (!UPNP_SUBSET_SOCK->has_pending_data())
                break;
            int n = UPNP_SUBSET_SOCK->Recv_Unrealiable(reinterpret_cast<char*>(buf), sizeof(buf), 0,
                &src, &slen);
            if (n < 0) {
                int errorCode = 0;
#if PPSSPP_PLATFORM(WINDOWS)
                errorCode = WSAGetLastError();
                if (errorCode == WSAEWOULDBLOCK) {
                    // Ran out of messages, move on and process them
                    break;
                }
#else
                errorCode = errno;
                if (errorCode == EAGAIN || errorCode == EWOULDBLOCK) {
                    // Ran out of messages, move on and process them
                    break;
                }
#endif
                ERROR_LOG(Log::sceNet, "Error recvfrom on IPv4 P2P socket: returned %d, error code %d", n, errorCode);
                // hleCall(ThreadManForUser, int, sceKernelDelayThread, 100000);
                continue;
            }

            // UPDATE: vport was moved to SocketManager, and stripped in recvfrom
            //const u16 vport_le = *reinterpret_cast<const u16_le*>(&buf[0]);
            // const u8 subset = buf[0];
            // const auto data_size = n - VPORT_0_HEADER_SIZE;
            std::vector<u8> data;
            std::copy(std::begin(buf), std::begin(buf) + n, std::back_inserter(data));

            SockAddrIN4 saddr{};
            memcpy(saddr.addr.sa_data, src.sa_data, sizeof(src.sa_data));
            auto header = "recv_loop::UPnP " + ip2str(saddr.in.sin_addr) + ":" + std::to_string(SCE_INTERNAL_PORT) + "{1}";
            DEBUG_HEXLOG(Log::Signaling, header.c_str(), reinterpret_cast<const char*>(buf), n, 386);
            // push_back to rpcn_msgs
            {
                std::lock_guard lock(rpcn_mtx_);
                rpcn_msgs.push_back(std::move(data));
            }
            rpcn_msg_cv.notify_all();
            // if (SceNetUpnpThreadID)
                // __KernelResumeThreadFromWait(SceNetUpnpThreadID, 0);
        }
        // Process all NAT messages
        auto wait_us = ProcessNATResponses().count();
        // hleCall(ThreadManForUser, int, sceKernelDelayThread, wait_us);
        return 0;
    }

    std::chrono::microseconds SIGAgent::ProcessNATResponses() {
	    // WARN_LOG(Log::Signaling, "UNTESTED %s()", __FUNCTION__);
        if (cancelled) {
            WARN_LOG(Log::Signaling, "Signaling cancelled");
            return std::chrono::duration_cast<std::chrono::microseconds>(5s);
        }
        const auto now = std::chrono::steady_clock::now();
        const auto rpcn_msgs = get_rpcn_msgs();

        for (const auto& msg : rpcn_msgs)
        {
            if (cancelled) {
                WARN_LOG(Log::Signaling, "Signaling cancelled");
                return std::chrono::duration_cast<std::chrono::microseconds>(5s);
            }
            // Address in network order, port in host order.
            u32 new_addr_sig = 0;
            u16 new_port_sig = 0;
            if (npAuthServer && npAuthServer->SignalingPong(msg, &new_addr_sig, &new_port_sig))
            {
                DEBUG_LOG(Log::Signaling, "Server keep-alive answered");
                const u32 old_addr_sig = netInfo.publicAddr.load();
                const u16 old_port_sig = netInfo.publicPort.load();
                netInfo.latency.store(std::chrono::duration_cast<std::chrono::microseconds>(now - last_ping_time_ipv4).count() / 2);

                if (new_addr_sig != old_addr_sig)
                {
                    {
                        std::lock_guard<std::mutex> lock(sig_mutex);
                        netInfo.publicAddr.store(new_addr_sig);
                        auto local_ip = netInfo.localAddr.load();

                        if (new_addr_sig == local_ip) // Direct Connection
                            netInfo.natType.store(SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE1);
                        else if (new_port_sig == SCE_SIGN_PORT) // Direct Port
                            netInfo.natType.store(SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE2);
                        // The server has no way of telling a type 2 from a type 3
                        else
                            netInfo.natType.store(SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE3);

                        // Upgrade a Type 3 to a Type 2 when we can test the router's NAT type support
                        // if (nat_type.load() < SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE2)
                        //    nat_type.store(SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE2);

                    }

                    auto n = GetI18NCategory(I18NCat::NETWORKING);
                    g_OSD.Show(OSDType::MESSAGE_SUCCESS, std::string(n->T("SH: Connected")) + std::string(" [") + ip2str(new_addr_sig) + std::string("]:") + std::to_string(new_port_sig), 0.0f, "userjoinroom");

                    NOTICE_LOG(Log::Signaling, "New P2P IP: %s", ip2str(new_addr_sig).c_str());
                    if (old_addr_sig == 0)
                    {
                        // wake thread
                        sigv.notify_one();
                    }
                }

                if (new_port_sig != old_port_sig)
                {
                    {
                        std::lock_guard<std::mutex> lock(sig_mutex);
                        netInfo.publicPort.store(new_port_sig);
                    }
                    NOTICE_LOG(Log::Signaling, "New P2P PORT: %d", new_port_sig);
                    if (old_port_sig == 0)
                    {
                        // wake thread
                        sigv.notify_one();
                    }
                }

                last_pong_time_ipv4 = std::chrono::steady_clock::now();
            }
            else
            {
                VERBOSE_HEXLOG(Log::Signaling, "Received a faulty UDP message from the server!", msg.data(), msg.size(), 256);
            }
        }

        const std::chrono::nanoseconds time_since_last_ipv4_ping = std::chrono::duration_cast<std::chrono::nanoseconds>(now - last_ping_time_ipv4);
        const std::chrono::nanoseconds time_since_last_ipv4_pong = std::chrono::duration_cast<std::chrono::nanoseconds>(now - last_pong_time_ipv4);
        // Send a packet every 5 seconds and then every 500 ms until reply is received
        if (time_since_last_ipv4_pong >= 5s && time_since_last_ipv4_ping > 500ms)
        {
            // Counts as an attempt either way, so a ping held back below is retried in 500ms.
            last_ping_time_ipv4 = std::chrono::steady_clock::now();

            // The server decides what goes in it, and whether one can go out at all. The first
            // is sent as soon as this agent exists, right after login.
            const std::vector<u8> ping = npAuthServer ? npAuthServer->SignalingPing() : std::vector<u8>();
            if (!ping.empty() && STUN_addr) {
                struct sockaddr_in* addr = reinterpret_cast<struct sockaddr_in*>(STUN_addr->ai_addr);

                INFO_LOG(Log::Signaling, "PING -> server");
                if (!send_upnp_packet(ping, addr))
                    ERROR_LOG(Log::Signaling, "Failed to send IPv4 PING to the server");
                last_ping_time_ipv4 = std::chrono::steady_clock::now();
            }
            //return std::chrono::duration_cast<std::chrono::microseconds>(500ms);
        }

        /*if (np::is_ipv6_supported() && time_since_last_ipv6_pong >= 5s && time_since_last_ipv6_ping > 500ms)
        {
            const auto ping = forge_ping_packet();

            if (!send_packet_from_p2p_port_ipv6(ping, addr_rpcn_udp_ipv6))
                rpcn_log.error("Failed to send IPv6 ping to RPCN!");

            last_ping_time_ipv6 = now;
            continue;
        }*/
        auto min_duration_for = [&](const auto last_ping_time, const auto last_pong_time) -> std::chrono::nanoseconds
            {
                const auto current_time = std::chrono::steady_clock::now();
                auto time_since_ping = std::chrono::duration_cast<std::chrono::nanoseconds>(current_time - last_ping_time);
                auto time_since_pong = std::chrono::duration_cast<std::chrono::nanoseconds>(current_time - last_pong_time);

                if (time_since_pong >= std::chrono::duration_cast<std::chrono::nanoseconds>(5.5s))
                {
                    if (time_since_ping > std::chrono::duration_cast<std::chrono::nanoseconds>(500ms))
                        return 0ns;

                    return (std::chrono::duration_cast<std::chrono::nanoseconds>(500ms) - time_since_ping);
                }
                else
                {
                    if (time_since_ping > std::chrono::duration_cast<std::chrono::nanoseconds>(5.5s))
                        return 0ns;
                    return (std::chrono::duration_cast<std::chrono::nanoseconds>(5.5s) - time_since_pong);
                }
            };

        auto duration = min_duration_for(last_ping_time_ipv4, last_pong_time_ipv4);
        if (duration < 0ns)
            duration = 0ns;
        return std::chrono::duration_cast<std::chrono::microseconds>(duration);
        //wait_for_rpcn(&running, &cancelled, duration);
        /*if (np::is_ipv6_supported())
        {
            const auto duration_ipv6 = min_duration_for(last_ping_time_ipv6, last_pong_time_ipv6);
            duration = std::min(duration, duration_ipv6);
        }*/

        // Expected to fail unless rpcn is terminated
        // The check is there to nuke a msvc warning
        /*if (!sem_rpcn.try_acquire_for(duration))
        {
        }*/
    }

    bool SIGAgent::send_upnp_packet(const std::vector<u8>& data, sockaddr_in* dest) {
        INFO_LOG(Log::Signaling, "send_upnp_packet(size: %d, ip: %s, port: %d)", data.size(), ip2str(dest->sin_addr).c_str(), ntohs(dest->sin_port));
        
        if (!sendto(data, *dest)) {
            ERROR_LOG(Log::Signaling, "Failed to send signaling packet on IPv4 socket %s:%d", ip2str(dest->sin_addr).c_str(), ntohs(dest->sin_port));
            return false;
        }
        return true;
    }

    // Send data on the raw P2P socket, not the CONN_DGRAM sockets
    bool SIGAgent::sendto(const std::vector<u8>& data, sockaddr_in dest) {

        INFO_LOG(Log::Signaling, "Sending packet(%d bytes) to %s:%d", data.size(), ip2str(dest.sin_addr).c_str(), ntohs(dest.sin_port));

        std::string datahex;
        DEBUG_HEXLOG(Log::Signaling, "SIGAgent::sendto", reinterpret_cast<const char*>(data.data()), data.size(), 386);
        SOCKET p2p_sock = g_socketManager.GetP2PSocket();
        if (p2p_sock == INVALID_SOCKET) {
            ERROR_LOG(Log::sceNet, "Socket not found");
            return false;
        }
        // Never send from or to nowhere. A zero destination is the server saying it doesn't know
        // that peer's address; a zero local address or port means our own side isn't up.
        if (dest.sin_addr.s_addr == 0 || dest.sin_port == 0) {
            ERROR_LOG(Log::Signaling, "Not sending: destination %s:%d is not set", ip2str(dest.sin_addr).c_str(), ntohs(dest.sin_port));
            return false;
        }
        sockaddr_in local{};
        socklen_t local_len = sizeof(local);
        if (netInfo.localAddr.load() == 0 || getsockname(p2p_sock, reinterpret_cast<sockaddr*>(&local), &local_len) != 0 || local.sin_port == 0) {
            ERROR_LOG(Log::Signaling, "Not sending: no local address or port (%s:%d)", ip2str(netInfo.localAddr.load()).c_str(), ntohs(local.sin_port));
            return false;
        }
        int ret = ::sendto(p2p_sock, reinterpret_cast<const char*>(data.data()), data.size(), 0, reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
        if (ret < 0)
        {
            int errorCode = 0;
    #if PPSSPP_PLATFORM(WINDOWS)
            errorCode = WSAGetLastError();
    #else
            errorCode = errno;
    #endif
            ERROR_LOG(Log::sceNet, "SendTo Failed: %d", errorCode);
            return false;
        }
        DEBUG_LOG(Log::sceNet, "Sent %i bytes", ret);
        return true;
    }

    // ---- Called by the matching side, on whatever thread it is on ----

    void SIGAgent::set_self_sig_info(SceNpId& npid) {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        self_npid_ = npid;
    }

    // Makes sure there is a connection record for a room member. Nothing is sent until
    // connect().
    u32 SIGAgent::init_sig(const SceNpId& npid, SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId member_id) {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        const std::string key = npid.ToString();
        u32 conn_id;
        if (auto it = npid_to_conn_id.find(key); it != npid_to_conn_id.end()) {
            conn_id = it->second;
        } else {
            conn_id = cur_conn_id++;
            npid_to_conn_id.emplace(key, conn_id);
            auto si = std::make_shared<SceSignalingPeer>();
            si->conn_id = conn_id;
            si->npid = npid;
            sig_peers.emplace(conn_id, std::move(si));
        }
        auto& si = sig_peers.at(conn_id);
        si->room_id = room_id;
        si->member_id = member_id;
        si->rejected = false;
        if (si->state == SIG_STATE_DEAD) {
            si->state = SIG_STATE_NEW;
            si->conn_status = SCE_NP_SIGNALING_CONN_STATUS_PENDING;
        }
        return conn_id;
    }

    std::optional<u32> SIGAgent::get_conn_id_from_npid(const SceNpId& npid) {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        if (auto it = npid_to_conn_id.find(npid.ToString()); it != npid_to_conn_id.end())
            return it->second;
        return std::nullopt;
    }

    std::optional<SceSignalingPeer> SIGAgent::get_sig_infos(u32 conn_id) {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        if (auto it = sig_peers.find(conn_id); it != sig_peers.end())
            return *it->second;
        return std::nullopt;
    }

    std::shared_ptr<SceSignalingPeer> SIGAgent::GetPeer(u32 conn_id) {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        auto it = sig_peers.find(conn_id);
        return it == sig_peers.end() ? nullptr : it->second;
    }

    bool SIGAgent::isSignalingPeer(u32 addr) {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        for (auto const& [id, peer] : sig_peers) {
            if (peer && peer->addr == addr && peer->conn_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE)
                return true;
        }
        return false;
    }

    void SIGAgent::Post(Command &&command) {
        std::lock_guard<std::mutex> lock(inbox_mtx_);
        inbox_.push_back(std::move(command));
    }

    // Starts the handshake with a member. The address is the one the server knows the member
    // by: the firmware never has that, and it is only kept for a net info request.
    void SIGAgent::connect(u32 conn_id, u32 addr, u16 port) {
        {
            std::lock_guard<std::recursive_mutex> lock(mtx_);
            auto it = sig_peers.find(conn_id);
            if (it == sig_peers.end())
                return;
            if (it->second->addr == 0 || it->second->port == 0) {
                it->second->addr = addr;
                it->second->port = port;
            }
        }
        Command command;
        command.type = Command::Start;
        command.conn_id = conn_id;
        Post(std::move(command));
    }

    // The server has no address for this member, so it can't be told where we are either.
    void SIGAgent::reject_sig(u32 conn_id) {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        if (auto it = sig_peers.find(conn_id); it != sig_peers.end())
            Die(it->second, SCE_NP_MATCHING2_SIGNALING_ERROR_TIMEOUT);
    }

    // Only the way down is anyone else's to ask for. It happens here and now, so that a
    // connection ended for one room is over before the same player is met in the next.
    void SIGAgent::update_si_status(std::shared_ptr<SceSignalingPeer>& si, s32 new_status, s32 error_code) {
        if (!si || new_status != SCE_NP_SIGNALING_CONN_STATUS_INACTIVE)
            return;
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        Die(si, error_code);
    }

    void SIGAgent::DisconnectUsers(SceNpMatching2RoomId room_id) {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        for (auto& [conn_id, si] : sig_peers) {
            if (si->room_id == room_id)
                Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TERMINATED_BY_MYSELF);
        }
    }

    // RPCN's nudge to send something a peer's way so its NAT lets us in. Both sides ping every
    // address they were offered, which does the same job.
    void SIGAgent::send_information_packets(u32 addr, u16 port, const SceNpId& npid) {
    }

    void SIGAgent::ReceiveRelay(const NpRoomMessageInfo &info) {
        Command command;
        command.type = Command::Relay;
        command.relay = info;
        Post(std::move(command));
    }

    // ---- Everything below runs on the signaling threads ----

    u32 SIGAgent::NextTxid() {
        next_txid_ = next_txid_ == 0xFFFF ? 1 : next_txid_ + 1;
        return 0x42000000 | next_txid_;
    }

    void SIGAgent::SendRelayTo(SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId member_id, const std::vector<u8> &msg) {
        NpRoomMessageSend send;
        send.kind = NpRoomMessageKind::Signaling;
        send.roomId = room_id;
        send.castType = SCE_NP_MATCHING2_CASTTYPE_UNICAST;
        send.dst.push_back(member_id);
        send.msg = msg;
        const int ret = __NpMatching2SendRoomMessage(0, __NpMatching2SignalingRequestId(), send);
        if (ret < 0)
            ERROR_LOG(Log::Signaling, "Could not relay a signaling message to member %d of room %llu: %08x", member_id, (unsigned long long)room_id, ret);
    }

    // Offer, choice, close, activate and deactivate share a head. The rest is filled in by the
    // caller.
    void SIGAgent::SendRelay(std::shared_ptr<SceSignalingPeer>& si, NpSigRelay &msg) {
        msg.txid = NextTxid();
        msg.srcId = si->wire_id;
        msg.dstId = si->peer_wire_id;
        memcpy(msg.key, local_key_, 16);
        si->pending_txid = msg.txid;
        DEBUG_LOG(Log::Signaling, "Relay %d -> %s (txid %08x, ids %04x/%04x)", msg.cmd, si->npid.ToString().c_str(), msg.txid, msg.srcId, msg.dstId);
        SendRelayTo(si->room_id, si->member_id, BuildRelay(msg));
    }

    void SIGAgent::SendPacket(const std::vector<u8> &payload, u32 addr, u16 port) {
        if (addr == 0 || port == 0)
            return;
        std::vector<u8> packet(VPORT_HEADER_SIZE + payload.size());
        VPORT_HEADER header{};
        header.dest = 0;
        header.flags = SUBSET_SIGNALING;
        memcpy(packet.data(), &header, VPORT_HEADER_SIZE);
        memcpy(packet.data() + VPORT_HEADER_SIZE, payload.data(), payload.size());

        sockaddr_in dest{};
        dest.sin_family = AF_INET;
        dest.sin_addr.s_addr = addr;
        dest.sin_port = htons(port);
        if (!sendto(packet, dest))
            ERROR_LOG(Log::Signaling, "Failed to send a signaling packet to %s:%d", ip2str(addr).c_str(), port);
    }

    void SIGAgent::SendPing(std::shared_ptr<SceSignalingPeer>& si, u32 addr, u16 port) {
        NpSigPacket pkt;
        pkt.type = SIG_PACKET_PING;
        pkt.from = self_npid_;
        pkt.to = si->npid;
        pkt.srcId = si->wire_id;
        pkt.dstId = si->peer_wire_id;
        pkt.timestamp = NowUs();
        SendPacket(BuildPacket(pkt), addr, port);
    }

    // The addresses we can be reached on (FUN_00023ac4). A PSP learns its outside address from
    // Sony's STUN server; ours is what the matching server's keep-alive answer says.
    std::vector<NpSigCandidate> SIGAgent::LocalCandidates() {
        std::vector<NpSigCandidate> list;
        auto add = [&](u32 type, u32 addr, u16 port) {
            if (addr == 0 || port == 0)
                return;
            for (const NpSigCandidate &have : list) {
                if (have.addr == addr && have.port == port)
                    return;
            }
            NpSigCandidate cand;
            cand.type = type;
            cand.addr = addr;
            cand.port = port;
            list.push_back(cand);
        };

        u16 localPort = SCE_SIGN_PORT;
        sockaddr_in local{};
        socklen_t localLen = sizeof(local);
        const SOCKET p2p_sock = g_socketManager.GetP2PSocket();
        if (p2p_sock != INVALID_SOCKET && getsockname(p2p_sock, reinterpret_cast<sockaddr*>(&local), &localLen) == 0 && local.sin_port != 0)
            localPort = ntohs(local.sin_port);

        add(SIG_CAND_LOCAL, netInfo.localAddr.load(), localPort);
        add(SIG_CAND_MAPPED, netInfo.publicAddr.load(), netInfo.publicPort.load());
        if (netInfo.upnpStatus.load() == SCE_NP_SIGNALING_NETINFO_UPNP_STATUS_VALID)
            add(SIG_CAND_UPNP, netInfo.publicAddr.load(), localPort);
        return list;
    }

    // State 1 -> 5 (FUN_00023ef4, FUN_00023ac4).
    void SIGAgent::Begin(std::shared_ptr<SceSignalingPeer>& si) {
        if (si->state != SIG_STATE_NEW)
            return;
        si->budget_deadline = NowUs() + SETUP_BUDGET_US;
        // A new id for every attempt, as the firmware's new record would have, so a peer can
        // tell we started over. Never 0: that means "not known yet".
        next_wire_id_ = next_wire_id_ == 0xFFFF ? 1 : next_wire_id_ + 1;
        si->wire_id = next_wire_id_;

        NpSigRelay msg;
        msg.cmd = SIG_CMD_OFFER;
        msg.natType = (u16)netInfo.natType.load();
        msg.candidates = LocalCandidates();
        if (msg.candidates.empty()) {
            ERROR_LOG(Log::Signaling, "No address of our own to offer %s", si->npid.ToString().c_str());
            Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TIMEOUT);
            return;
        }
        INFO_LOG(Log::Signaling, "OFFER -> %s (%d addresses)", si->npid.ToString().c_str(), (int)msg.candidates.size());
        si->state = SIG_STATE_OFFER_SENT;
        SendRelay(si, msg);
    }

    // Both offers are in: state 7.
    void SIGAgent::EnterProbing(std::shared_ptr<SceSignalingPeer>& si) {
        const u64 now = NowUs();
        si->state = SIG_STATE_PROBING;
        si->deadline = now + PROBE_WINDOW_US;
        si->next_tick = now;
    }

    // Our pick of the peer's addresses (FUN_0002c2e8).
    void SIGAgent::Select(std::shared_ptr<SceSignalingPeer>& si, const NpSigCandidate &cand) {
        const u64 now = NowUs();
        NpSigRelay msg;
        msg.cmd = SIG_CMD_CHOICE;
        msg.candidates.push_back(cand);
        INFO_LOG(Log::Signaling, "CHOICE -> %s: %s:%d (type %d), they see us as %s:%d", si->npid.ToString().c_str(), ip2str(cand.addr).c_str(), cand.port, cand.type, ip2str(cand.mappedAddr).c_str(), cand.mappedPort);

        // One side's choice stands for both. The other takes its addresses from the peer's.
        if (CompareNpId(self_npid_, si->npid) >= 0) {
            si->addr = cand.addr;
            si->port = cand.port;
            si->mapped_addr = cand.mappedAddr;
            si->mapped_port = cand.mappedPort;
        }
        si->rtt = cand.rtt;
        si->deadline = now + LIVENESS_US;
        si->next_tick = now + PING_INTERVAL_US;
        si->state = SIG_STATE_CHOICE_SENT;
        SendRelay(si, msg);
    }

    // Both choices are in: state 10 (FUN_00023944).
    void SIGAgent::Establish(std::shared_ptr<SceSignalingPeer>& si) {
        si->state = SIG_STATE_ESTABLISHED;
        si->budget_deadline = 0;
        si->conn_status = SCE_NP_SIGNALING_CONN_STATUS_ACTIVE;
        si->established_room_id = si->room_id;
        si->established_member_id = si->member_id;

        // Where a PSP registers the peer with its kernel (ioctl 0x802450cb), we tell
        // sceNetInet's session table. Outside a room there is no member id, and the real
        // address stands in for the alias.
        si->alias = SessionPeerAlias(si->member_id);
        if (!si->alias)
            si->alias = si->addr;
        RegisterSessionPeer(si->alias, si->addr, htons(si->port));

        NOTICE_LOG(Log::Signaling, "Established with %s at %s:%d", si->npid.ToString().c_str(), ip2str(si->addr).c_str(), si->port);
        notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_Established, SCE_NP_MATCHING2_OKAY);

        if (!(si->flags & SIG_FLAG_SENT_ACTIVATE)) {
            NpSigRelay msg;
            msg.cmd = SIG_CMD_ACTIVATE;
            SendRelay(si, msg);
            si->flags |= SIG_FLAG_SENT_ACTIVATE;
        }
        if (si->flags & SIG_FLAG_PEER_ACTIVATED) {
            si->op_activated = true;
            notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_MutualActivated, SCE_NP_MATCHING2_OKAY);
        }
    }

    // The end of a connection, whatever state it was in (FUN_000278f8).
    void SIGAgent::Die(std::shared_ptr<SceSignalingPeer>& si, s32 error_code) {
        if (si->state == SIG_STATE_DEAD && si->conn_status == SCE_NP_SIGNALING_CONN_STATUS_INACTIVE)
            return;
        if (si->state > SIG_STATE_NEW && si->state >= SIG_STATE_OFFER_SENT) {
            NpSigRelay msg;
            msg.cmd = SIG_CMD_CLOSE;
            SendRelay(si, msg);
        }
        if (si->conn_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE) {
            UnregisterSessionPeer(si->alias);
        }
        const bool told = si->conn_status != SCE_NP_SIGNALING_CONN_STATUS_INACTIVE;
        NOTICE_LOG(Log::Signaling, "Connection to %s is over (state %d): %08x", si->npid.ToString().c_str(), si->state, error_code);

        si->state = SIG_STATE_DEAD;
        si->conn_status = SCE_NP_SIGNALING_CONN_STATUS_INACTIVE;
        si->alias = 0;
        si->established_room_id = 0;
        si->established_member_id = 0;
        si->op_activated = false;
        si->flags = 0;
        si->wire_id = 0;
        si->peer_wire_id = 0;
        si->pending_txid = 0;
        si->candidates.clear();
        si->budget_deadline = 0;
        si->deadline = 0;
        si->next_tick = 0;
        si->addr = 0;
        si->port = 0;

        if (told)
            notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_Dead, error_code);
    }

    // The peer's answer to something we relayed (FUN_00022f14).
    void SIGAgent::HandleAck(const NpSigRelay &msg) {
        for (auto& [conn_id, si] : sig_peers) {
            if (si->pending_txid == 0 || si->pending_txid != msg.txid)
                continue;
            si->pending_txid = 0;
            if (msg.result != 0) {
                // A 6.60 peer never sends one: it acknowledges with 0 even what it turns down.
                if (si->state == SIG_STATE_OFFER_SENT || si->state == SIG_STATE_CHOICE_SENT)
                    Die(si, (s32)(0x8002ac00 | msg.result));
                return;
            }
            if (si->state == SIG_STATE_OFFER_SENT) {
                if (si->flags & SIG_FLAG_PEER_OFFER)
                    EnterProbing(si);
                else
                    si->state = SIG_STATE_OFFER_ACKED;
            } else if (si->state == SIG_STATE_CHOICE_SENT) {
                if (si->flags & SIG_FLAG_PEER_CHOICE)
                    Establish(si);
                else
                    si->state = SIG_STATE_CHOICE_ACKED;
            }
            return;
        }
    }

    // Anything relayed to us by a room member (SignalingChannel_Handler 0x28d64, FUN_00029bd0).
    void SIGAgent::HandleRelay(const NpRoomMessageInfo &info) {
        NpSigRelay msg;
        if (!ParseRelay(info.msg, &msg)) {
            ERROR_LOG(Log::Signaling, "Malformed signaling message from member %d of room %llu (%d bytes)", info.memberId, (unsigned long long)info.roomId, (int)info.msg.size());
            return;
        }
        if (msg.cmd == SIG_CMD_ACK) {
            HandleAck(msg);
            return;
        }
        if (msg.cmd == SIG_CMD_NETINFO_REQUEST || msg.cmd == SIG_CMD_NETINFO_REPLY) {
            WARN_LOG(Log::Signaling, "Net info over the relay (command %d) is not handled", msg.cmd);
            return;
        }
        if (!npServer || !npServer->cache.Exists(info.roomId, info.memberId)) {
            ERROR_LOG(Log::Signaling, "Signaling message %d from member %d, who is not in room %llu", msg.cmd, info.memberId, (unsigned long long)info.roomId);
            return;
        }
        const SceNpId npid = npServer->cache.GetNpId(info.roomId, info.memberId);

        // Every one of these is acknowledged, with 0 whether or not it is taken (the firmware
        // works out an error and then sends 0).
        NpSigRelay ack;
        ack.cmd = SIG_CMD_ACK;
        ack.txid = msg.txid;
        SendRelayTo(info.roomId, info.memberId, BuildRelay(ack));

        std::shared_ptr<SceSignalingPeer> si;
        if (auto it = npid_to_conn_id.find(npid.ToString()); it != npid_to_conn_id.end())
            si = sig_peers.at(it->second);

        if (msg.cmd == SIG_CMD_OFFER) {
            if (msg.dstId == 0) {
                // The peer doesn't know our id: its first word to us. An id of its own that
                // isn't the one we have means it started over, and so do we.
                if (si && si->state != SIG_STATE_DEAD && si->peer_wire_id != 0 && si->peer_wire_id != msg.srcId) {
                    Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TERMINATED_BY_PEER);
                }
                const u32 conn_id = init_sig(npid, info.roomId, info.memberId);
                si = sig_peers.at(conn_id);
            } else if (!si || si->wire_id != msg.dstId || (si->peer_wire_id != 0 && si->peer_wire_id != msg.srcId)) {
                WARN_LOG(Log::Signaling, "OFFER from %s for a connection we don't have (%04x/%04x)", npid.ToString().c_str(), msg.srcId, msg.dstId);
                return;
            }
            INFO_LOG(Log::Signaling, "OFFER <- %s (%d addresses)", npid.ToString().c_str(), (int)msg.candidates.size());
            // FUN_000230ac.
            si->peer_wire_id = msg.srcId;
            memcpy(si->peer_key, msg.key, 16);
            if (msg.natType != 0)
                si->nat_type = (u8)msg.natType;
            si->candidates = msg.candidates;
            si->flags |= SIG_FLAG_PEER_OFFER;
            if (si->state == SIG_STATE_NEW)
                Begin(si);
            else if (si->state == SIG_STATE_OFFER_ACKED)
                EnterProbing(si);
            return;
        }

        if (!si || si->state == SIG_STATE_DEAD || si->peer_wire_id != msg.srcId || si->wire_id != msg.dstId) {
            WARN_LOG(Log::Signaling, "Signaling message %d from %s for a connection we don't have (%04x/%04x)", msg.cmd, npid.ToString().c_str(), msg.srcId, msg.dstId);
            return;
        }
        switch (msg.cmd) {
        case SIG_CMD_CHOICE:
        {
            // FUN_000232ac. Its "peer" address is us and its "mapped" one is itself.
            const NpSigCandidate &cand = msg.candidates[0];
            INFO_LOG(Log::Signaling, "CHOICE <- %s: us at %s:%d, them at %s:%d", npid.ToString().c_str(), ip2str(cand.addr).c_str(), cand.port, ip2str(cand.mappedAddr).c_str(), cand.mappedPort);
            if (CompareNpId(self_npid_, si->npid) < 0) {
                si->mapped_addr = cand.addr;
                si->mapped_port = cand.port;
                si->addr = cand.mappedAddr;
                si->port = cand.mappedPort;
            }
            si->flags |= SIG_FLAG_PEER_CHOICE;
            if (si->state == SIG_STATE_CHOICE_ACKED)
                Establish(si);
            break;
        }
        case SIG_CMD_CLOSE:
            INFO_LOG(Log::Signaling, "CLOSE <- %s", npid.ToString().c_str());
            Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TERMINATED_BY_PEER);
            break;
        case SIG_CMD_ACTIVATE:
            // FUN_0002359c.
            INFO_LOG(Log::Signaling, "ACTIVATE <- %s", npid.ToString().c_str());
            si->flags |= SIG_FLAG_PEER_ACTIVATED;
            if (si->state == SIG_STATE_ESTABLISHED && !si->op_activated) {
                si->op_activated = true;
                notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_MutualActivated, SCE_NP_MATCHING2_OKAY);
            }
            break;
        case SIG_CMD_DEACTIVATE:
            INFO_LOG(Log::Signaling, "DEACTIVATE <- %s", npid.ToString().c_str());
            si->flags &= ~SIG_FLAG_PEER_ACTIVATED;
            if (si->state == SIG_STATE_ESTABLISHED && si->op_activated) {
                si->op_activated = false;
                notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_PeerDeactivated, SCE_NP_MATCHING2_OKAY);
            }
            break;
        default:
            break;
        }
    }

    // A ping or a pong off the wire (FUN_0002c888, FUN_0002baa0, FUN_0002bcd4).
    void SIGAgent::HandlePacket(const UdpPacket &udp) {
        NpSigPacket pkt;
        if (!ParsePacket(udp.data.data(), udp.data.size(), &pkt)) {
            // Most likely a build from before this protocol. See COMPATIBILITY above.
            VERBOSE_LOG(Log::Signaling, "Dropping %d bytes from %s:%d that are not a signaling packet", (int)udp.data.size(), ip2str(udp.addr).c_str(), udp.port);
            return;
        }
        if (!SameNpId(pkt.to, self_npid_))
            return;
        auto it = npid_to_conn_id.find(pkt.from.ToString());
        if (it == npid_to_conn_id.end())
            return;
        auto& si = sig_peers.at(it->second);
        if (pkt.srcId != si->peer_wire_id || pkt.dstId != si->wire_id)
            return;
        if (si->state < SIG_STATE_PROBING || si->state > SIG_STATE_ESTABLISHED)
            return;
        const u64 now = NowUs();
        si->time_last_msg_recvd = std::chrono::steady_clock::now();

        if (pkt.type == SIG_PACKET_PING) {
            if (si->state == SIG_STATE_PROBING) {
                bool known = false;
                for (const NpSigCandidate &cand : si->candidates)
                    known = known || (cand.addr == udp.addr && cand.port == udp.port);
                if (!known) {
                    NpSigCandidate cand;
                    cand.type = SIG_CAND_LEARNED;
                    cand.addr = udp.addr;
                    cand.port = udp.port;
                    si->candidates.push_back(cand);
                    INFO_LOG(Log::Signaling, "PING from %s on an address it didn't offer: %s:%d", si->npid.ToString().c_str(), ip2str(udp.addr).c_str(), udp.port);
                }
            }
            NpSigPacket pong;
            pong.type = SIG_PACKET_PONG;
            pong.from = self_npid_;
            pong.to = si->npid;
            pong.srcId = si->wire_id;
            pong.dstId = si->peer_wire_id;
            pong.timestamp = pkt.timestamp;
            pong.seenAddr = udp.addr;
            pong.seenPort = udp.port;
            SendPacket(BuildPacket(pong), udp.addr, udp.port);
            return;
        }
        if (pkt.type != SIG_PACKET_PONG)
            return;

        const u32 rtt = (u32)(now - pkt.timestamp);
        if (si->state != SIG_STATE_PROBING) {
            if (udp.addr == si->addr && udp.port == si->port) {
                si->last_rtts[si->rtt_counters % 6] = rtt;
                si->rtt_counters++;
                si->rtt = rtt;
                si->deadline = now + LIVENESS_US;
            }
            return;
        }
        for (size_t i = 0; i < si->candidates.size(); i++) {
            NpSigCandidate &cand = si->candidates[i];
            if (cand.addr != udp.addr || cand.port != udp.port)
                continue;
            cand.replies++;
            if (cand.replied)
                return;
            cand.replied = true;
            cand.mappedAddr = pkt.seenAddr;
            cand.mappedPort = pkt.seenPort;
            cand.rtt = rtt;
            // Nothing of a worse type is worth waiting on. If a better one might still answer,
            // it gets a second to.
            bool better = false;
            for (NpSigCandidate &other : si->candidates) {
                if (other.type > cand.type)
                    other.disabled = true;
                else if (other.type < cand.type)
                    better = true;
            }
            if (better) {
                si->deadline = std::min(si->deadline, now + BETTER_CANDIDATE_GRACE_US);
            } else {
                const NpSigCandidate chosen = cand;
                Select(si, chosen);
            }
            return;
        }
    }

    // What a connection has coming by the clock (FUN_0002b690, FUN_000236fc).
    void SIGAgent::RunTimers() {
        const u64 now = NowUs();
        for (auto& [conn_id, si] : sig_peers) {
            if (si->state == SIG_STATE_DEAD || si->state == SIG_STATE_NEW)
                continue;
            if (si->state < SIG_STATE_ESTABLISHED && si->budget_deadline != 0 && now >= si->budget_deadline) {
                ERROR_LOG(Log::Signaling, "No connection to %s within the setup budget (state %d)", si->npid.ToString().c_str(), si->state);
                Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TIMEOUT);
                continue;
            }
            if (si->state < SIG_STATE_PROBING || now < si->next_tick)
                continue;

            if (si->state == SIG_STATE_PROBING) {
                if (now >= si->deadline) {
                    const NpSigCandidate *best = nullptr;
                    for (const NpSigCandidate &cand : si->candidates) {
                        if (cand.replied && (!best || cand.type < best->type))
                            best = &cand;
                    }
                    if (!best) {
                        ERROR_LOG(Log::Signaling, "None of %s's %d addresses answered", si->npid.ToString().c_str(), (int)si->candidates.size());
                        Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_PEER_UNREACHABLE);
                    } else {
                        const NpSigCandidate chosen = *best;
                        Select(si, chosen);
                    }
                    continue;
                }
                for (NpSigCandidate &cand : si->candidates) {
                    if (cand.disabled)
                        continue;
                    cand.probes++;
                    SendPing(si, cand.addr, cand.port);
                }
                si->next_tick = now + PROBE_INTERVAL_US;
                continue;
            }

            // States 8 to 10: the keep-alive.
            if (now >= si->deadline) {
                ERROR_LOG(Log::Signaling, "Nothing from %s for a minute", si->npid.ToString().c_str());
                Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TIMEOUT);
                continue;
            }
            SendPing(si, si->addr, si->port);
            si->next_tick = now + PING_INTERVAL_US;
        }
    }

    bool SIGAgent::WorkPending() {
        {
            std::lock_guard<std::mutex> lock(inbox_mtx_);
            if (!inbox_.empty() || !udp_.empty())
                return true;
        }
        const u64 now = NowUs();
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        for (auto const& [conn_id, si] : sig_peers) {
            if (si->state == SIG_STATE_DEAD || si->state == SIG_STATE_NEW)
                continue;
            if (si->state < SIG_STATE_ESTABLISHED && si->budget_deadline != 0 && now >= si->budget_deadline)
                return true;
            if (si->state >= SIG_STATE_PROBING && now >= si->next_tick)
                return true;
        }
        return false;
    }

    // The firmware's SceNpSignalingMain: every change to a connection happens here.
    int SIGAgent::MainThreadTick(BlockAllocator* signaling_memory) {
        // Only this thread waits on it; the Echo thread signals it. Bit 0 = "work pending".
        if (sigWakeEvent < 0)
            sigWakeEvent = hleCall(ThreadManForUser, int, sceKernelCreateEventFlag, "SceNpSignalingWake", 0, 0, 0);

        std::vector<Command> commands;
        std::vector<UdpPacket> packets;
        {
            std::lock_guard<std::mutex> lock(inbox_mtx_);
            commands.swap(inbox_);
            packets.swap(udp_);
        }
        {
            std::lock_guard<std::recursive_mutex> lock(mtx_);
            for (Command &command : commands) {
                switch (command.type) {
                case Command::Start:
                    if (auto it = sig_peers.find(command.conn_id); it != sig_peers.end())
                        Begin(it->second);
                    break;
                case Command::Relay:
                    HandleRelay(command.relay);
                    break;
                }
            }
            for (const UdpPacket &packet : packets)
                HandlePacket(packet);
            RunTimers();
        }

        if (sigWakeEvent >= 0)
            hleCall(ThreadManForUser, int, sceKernelWaitEventFlag, sigWakeEvent, 1u,
                    (u32)(PSP_EVENT_WAITOR | PSP_EVENT_WAITCLEAR), 0u, 0u);
        else
            hleCall(ThreadManForUser, int, sceKernelDelayThread, 2000);
        return 0;
    }

    // The firmware's SceNpSignalingEcho: the UDP side, and what wakes the main thread.
    int SIGAgent::EchoThreadTick(BlockAllocator* signaling_memory) {
        while (P2P_SUBSET_SOCK && P2P_SUBSET_SOCK->has_pending_data()) {
            u8 buf[1500];
            SceNetInetSockaddr src{};
            socklen_t slen = sizeof(src);
            int n = P2P_SUBSET_SOCK->Recv_Unrealiable(reinterpret_cast<char*>(buf), sizeof(buf), 0, &src, &slen);
            if (n <= 0)
                break;
            SockAddrIN4 saddr{};
            memcpy(saddr.addr.sa_data, src.sa_data, sizeof(src.sa_data));
            DEBUG_HEXLOG(Log::Signaling, ("recv_loop::SIGN " + ip2str(saddr.in.sin_addr)).c_str(), reinterpret_cast<const char*>(buf), n, 386);

            UdpPacket packet;
            packet.addr = saddr.in.sin_addr.s_addr;
            packet.port = ntohs(saddr.in.sin_port);
            packet.data.assign(buf, buf + n);
            std::lock_guard<std::mutex> lock(inbox_mtx_);
            udp_.push_back(std::move(packet));
        }

        if (sigWakeEvent >= 0 && WorkPending())
            hleCall(ThreadManForUser, int, sceKernelSetEventFlag, sigWakeEvent, 1);

        // Fast while any connection is still being set up, lazy once they all are.
        bool handshaking = false;
        {
            std::lock_guard<std::recursive_mutex> lock(mtx_);
            for (auto const& [conn_id, si] : sig_peers)
                handshaking = handshaking || (si->state != SIG_STATE_DEAD && si->state != SIG_STATE_ESTABLISHED);
        }
        hleCall(ThreadManForUser, int, sceKernelDelayThread, handshaking ? 1000 : 100000);
        return 0;
    }
}
