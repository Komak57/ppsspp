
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
#include <Core/Net/NPAgents/RPCNHelpers.h>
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
	// TODO: the firmware's handshake (np_matching2.prx SignalingChannel_Handler 0x28d64).
	WARN_LOG(Log::Signaling, "Relayed signaling message from member %d of room %llu (%d bytes) dropped: not handled yet", info.memberId, (unsigned long long)info.roomId, (int)info.msg.size());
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

/* DOCUMENTATION:
    RPCN only supports NAT Type 3 communications to support Symmetric NAT routers.
     This means ALL traffic must be routed through the DCCP socket until such a time
     as RPCN can provide a secondary socket to confirm NAT Type 2.
    UPnP can bypass this, and create a NAT Type 2 for a single entity on a local network,
     but other players on said network will be unable to request the ports, and be
     limited to NAT Type 3.
    Because there is no way to test the router's NAT methods, all traffic will need to
     behave as if it were NAT Type 2.

 - PSP_NET_INET_SOCK_DCCP is being used as the "MASTER" P2P socket for all inbound and outbound traffic
 - UPNP_SUBSET_SOCK is a virtual UDP socket for handling the STUN responses
 - P2P_SUBSET_SOCK is a virtual UDP socket for handling P2P connections
*/

// Used for things like 10s
using namespace std::chrono_literals;

namespace net {
    // Timings from firmware 6.60 np_matching2.prx. FUN_0002b690 probes a peer every 500ms while
    // connecting and pings it every 10s once established; FUN_00023944 and FUN_00022ac8 arm a
    // 60s dead timer at Established and re-arm it on every packet received.
    static constexpr auto REPEAT_CONNECT_DELAY = std::chrono::milliseconds(500);
    static constexpr auto REPEAT_PING_DELAY = std::chrono::seconds(10);
    static constexpr auto PEER_SILENCE_TIMEOUT = std::chrono::seconds(60);
    // Not from the firmware: a peer heard from this recently is reconnected to without a new
    // handshake.
    static constexpr auto QUICK_RECONNECT_WINDOW = std::chrono::seconds(15);
    static constexpr auto REPEAT_FINISHED_DELAY = std::chrono::milliseconds(500);
    static constexpr auto REPEAT_INFO_DELAY = std::chrono::milliseconds(200);

    InetSocket* UPNP_SUBSET_SOCK = nullptr;
    InetSocket* P2P_SUBSET_SOCK = nullptr;

    SignalingPacket sig_packet{};

    enum VPORT_0_SUBSET : u8
    {
        SUBSET_RPCN = 0,
        SUBSET_SIGNALING = 1,
    };

    RPCNSigAgent::~RPCNSigAgent() {
        P2P_SUBSET_SOCK->shutdown(SHUT_RDWR);
        UPNP_SUBSET_SOCK->shutdown(SHUT_RDWR);
        // g_socketManager.Close(UPNP_SUBSET_SOCK);
        if (sigWakeEvent >= 0) {
            const HLEModule *mod = GetHLEModuleByName("ThreadManForUser");
            if (mod) {
                hleCall(ThreadManForUser, int, sceKernelDeleteEventFlag, sigWakeEvent);
            }
            sigWakeEvent = -1;
        }
        qpackets.clear();
        sig_peers.clear();
    }
    
    RPCNSigAgent::RPCNSigAgent() {
        auto p2p_sock = g_socketManager.GetP2PSocket();
        INFO_LOG(Log::Signaling, "RPCNSigAgent: local addr from netconfig: %s", ip2str(netInfo.localAddr.load()).c_str());
        // Create the Virtual Socket for p2p handshakes
        // Signaling sockets now bound to vport 0 - no explicit subscription needed
        // psp_sock will deliver packets based on vport matching
        WARN_LOG(Log::Signaling, "RPCN: Creating signaling socket for UPnP on vport %d", SCE_INTERNAL_PORT);
        UPNP_SUBSET_SOCK = CreateSignalingSocket(0, 0, PSP_NET_INET_AF_INET, PSP_NET_INET_SOCK_CONN_DGRAM, PSP_NET_INET_IPPROTO_UNSPEC);
        WARN_LOG(Log::Signaling, "RPCN: Creating signaling socket for P2P on vport %d", SCE_INTERNAL_PORT);
        P2P_SUBSET_SOCK = CreateSignalingSocket(0, 1, PSP_NET_INET_AF_INET, PSP_NET_INET_SOCK_CONN_DGRAM, PSP_NET_INET_IPPROTO_UNSPEC);
        
        if (p2p_sock == INVALID_SOCKET || !UPNP_SUBSET_SOCK || !P2P_SUBSET_SOCK) {
            ERROR_LOG(Log::Signaling, "Could not initialize Signaling Sockets.");
            _dbg_assert_msg_(false, "Could not initialize Signaling Sockets.");
            return;
        }

        // The server we signed in to says where its keep-alive goes.
        STUN_addr = npAuthServer ? npAuthServer->SignalingServer() : nullptr;

        initialized = true;
    }
    
    // Process all all of RPCN's messages, and then process NAT messages
    int RPCNSigAgent::NATKeepAlive() {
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

    int RPCNSigAgent::MainThreadTick(BlockAllocator* signaling_memory) {
        // Lazily create the wake event flag on this (kernel) thread. Only the Main thread waits
        // on it; the Echo thread signals it. Bit 0 = "work pending".
        if (sigWakeEvent < 0)
            sigWakeEvent = hleCall(ThreadManForUser, int, sceKernelCreateEventFlag, "SceNpSignalingWake", 0, 0, 0);

	    HandleP2PPacket();

        const auto now = std::chrono::steady_clock::now();

        for (auto it = qpackets.begin(); it != qpackets.end();)
        {
            auto& [timestamp, sig] = *it;

            // Next queued packet still waiting
            if (timestamp > now)
                break;

            SceNpSignalingCommand cmd = (SceNpSignalingCommand)sig.packet.command;

            if (sig.sig_info->time_last_msg_recvd < now - PEER_SILENCE_TIMEOUT && cmd != SceNpSignalingCommand::Info)
            {
                // Nothing from the peer for that long, consider the connection dead
                ERROR_LOG(Log::Signaling, "Timeout disconnection");
                update_si_status(sig.sig_info, SCE_NP_SIGNALING_CONN_STATUS_INACTIVE, SCE_NP_SIGNALING_ERROR_TIMEOUT);
                retire_all_packets(sig.sig_info); // Retire every queued packet for this peer, not just Ping
                break; // qpackets has been emptied of all packets for this user so we're requeuing
            }

            // Update the timestamp if necessary
            switch (sig.packet.command)
            {
            case SceNpSignalingCommand::Connect:
            case SceNpSignalingCommand::Ping:
                sig.packet.timestamp_sender = get_micro_timestamp(now);
                break;
            case SceNpSignalingCommand::ConnectAck:
                sig.packet.timestamp_receiver = get_micro_timestamp(now);
                break;
            default:
                break;
            }

            // Resend the packet
            INFO_LOG(Log::Signaling, "Re-Send %s -> %s", SceNpSignalingCommand_string(sig.packet.command), ip2str(sig.sig_info->addr).c_str());
            send_signaling_packet(sig.packet, sig.sig_info->addr, sig.sig_info->port);

            // Reschedule another packet
            auto& si = sig.sig_info;

            std::chrono::milliseconds delay(500);
            switch (cmd)
            {
            case SceNpSignalingCommand::Ping:
            case SceNpSignalingCommand::Pong:
                delay = REPEAT_PING_DELAY;
                break;
            case SceNpSignalingCommand::Connect:
            case SceNpSignalingCommand::ConnectAck:
            case SceNpSignalingCommand::Confirm:
                delay = REPEAT_CONNECT_DELAY;
                break;
            case SceNpSignalingCommand::Finished:
            case SceNpSignalingCommand::FinishedAck:
                delay = REPEAT_FINISHED_DELAY;
                break;
            case SceNpSignalingCommand::Info:
                // Don't reschedule
                if (si->info_counter == 0)
                {
                    it = qpackets.erase(it);
                    continue;
                }

                delay = REPEAT_INFO_DELAY;
                si->info_counter--;
                break;
            }

            it++;

            reschedule_packet(si, cmd, now + delay);
        }

        // Mirror the OFW SceNpSignalingMain_thread lifecycle: block until the Echo thread
        // signals a packet arrived (sceKernelSetEventFlag) or a queued retransmit came due,
        // instead of riding out a fixed sleep. WAITOR|WAITCLEAR consumes the wake bit; timeout
        // 0 => wait indefinitely (the Echo thread's fast poll is what bounds retransmit latency).
        if (sigWakeEvent >= 0)
            hleCall(ThreadManForUser, int, sceKernelWaitEventFlag, sigWakeEvent, 1u,
                    (u32)(PSP_EVENT_WAITOR | PSP_EVENT_WAITCLEAR), 0u, 0u);
        else
            hleCall(ThreadManForUser, int, sceKernelDelayThread, 2000);

	    // // WARN_LOG(Log::Signaling, "UNTESTED %s()", __FUNCTION__);
        // // TODO: Check for ping/pong/timeout?
        // int msg_count = sign_msgs.size();
        // if (msg_count == 0)
        //     hleCall(ThreadManForUser, int, sceKernelDelayThread, 1000000);
        // return msg_count;
        return 0;
    }

    int RPCNSigAgent::EchoThreadTick(BlockAllocator* signaling_memory) {
	    // WARN_LOG(Log::Signaling, "UNTESTED %s()", __FUNCTION__);
        timeval tv{};
        tv.tv_sec = 1;      // timeout 1s
        tv.tv_usec = 0;
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(P2P_SUBSET_SOCK->sock, &readfds);
        // int ready = P2P_SUBSET_SOCK->select(&readfds, nullptr, nullptr, &tv);
        // if (!ready)
        //     return 0;

        while(true) {
            u8 buf[1500];
            SceNetInetSockaddr src{};
            socklen_t slen = sizeof(src);
            if (!P2P_SUBSET_SOCK->has_pending_data())
                break;
            int n = P2P_SUBSET_SOCK->Recv_Unrealiable(reinterpret_cast<char*>(buf), sizeof(buf), 0,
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
            // A datagram can carry several signaling packets back to back. Each must start
            // with SIGNALING_SIGNATURE and be exactly one SignalingPacket long; anything else
            // is skipped until the next signature.
            const size_t pkt_size = sizeof(SignalingPacket);
            const u8* p = buf;
            const u8* const end = buf + n;
            int accepted = 0;
            size_t discarded = 0;

            SockAddrIN4 saddr{};
            memcpy(saddr.addr.sa_data, src.sa_data, sizeof(src.sa_data));
            auto header = "recv_loop::SIGN " + ip2str(saddr.in.sin_addr) + ":" + std::to_string(SCE_INTERNAL_PORT) + "{1}";
            DEBUG_HEXLOG(Log::Signaling, header.c_str(), reinterpret_cast<const char*>(buf), n, 386);

            while ((size_t)(end - p) >= pkt_size) {
                u32_be sig;
                memcpy(&sig, p, sizeof(sig));
                if (sig != SIGNALING_SIGNATURE) {
                    p++;
                    discarded++;
                    continue;
                }

                SignalingMessage msg;
                msg.src_addr = saddr.in.sin_addr.s_addr;
                msg.src_port = ntohs(saddr.in.sin_port);
                msg.data.assign(p, p + pkt_size);
                {
                    std::lock_guard lock(sign_mtx_);
                    sign_msgs.push_back(std::move(msg));
                }
                accepted++;
                p += pkt_size;
            }
            // Whatever is left is too short to be a packet.
            discarded += end - p;
            if (discarded > 0)
                WARN_LOG(Log::Signaling, "SIGSERV: discarded %d of %d bytes (%d packets kept)", (int)discarded, n, accepted);
            sign_msg_cv.notify_all();
            // Wake the Main thread immediately (replaces the fragile resume-from-delay hack).
            if (sigWakeEvent >= 0)
                hleCall(ThreadManForUser, int, sceKernelSetEventFlag, sigWakeEvent, 1);
        }

        // Also wake Main when a queued retransmit is due (it otherwise blocks until a packet
        // arrives). Safe without a lock: HLE threads run cooperatively - neither this nor the
        // Main thread is preempted between here and the next sceKernel* yield.
        if (sigWakeEvent >= 0 && !qpackets.empty() && qpackets.begin()->first <= std::chrono::steady_clock::now())
            hleCall(ThreadManForUser, int, sceKernelSetEventFlag, sigWakeEvent, 1);

        // Poll fast while any peer is still handshaking so CONNECT/ACK/CONFIRM are picked up
        // within ~1ms (LAN RTT is ~200us); relax to a lazy cadence once every peer is established.
        bool handshaking = false;
        for (auto& kv : sig_peers)
            if (kv.second->conn_status == SCE_NP_SIGNALING_CONN_STATUS_PENDING) { handshaking = true; break; }

        hleCall(ThreadManForUser, int, sceKernelDelayThread, handshaking ? 1000 : 100000);
        return 0;
    }
    
    int RPCNSigAgent::HandleP2PPacket() {
	    // WARN_LOG(Log::Signaling, "UNTESTED %s()", __FUNCTION__);
        auto msgs = get_sign_msgs();

        for (const auto& msg : msgs)
        {
            if (msg.data.size() != sizeof(SignalingPacket)) {
                VERBOSE_LOG(Log::Signaling, "SIGSERV: Malformed Packet");
                continue;
            }

            auto op_addr = msg.src_addr;
            auto op_port = msg.src_port;
            const auto* sp = reinterpret_cast<const SignalingPacket*>(msg.data.data());

            //if (!validate_signaling_packet(sp))
                //continue;

            if (auto conn_id = get_conn_id_from_npid(sp->npid); conn_id != std::nullopt)
                INFO_LOG(Log::Signaling, "SIGSERV %s Packet Received from %s:%d(%s:%d)", SceNpSignalingCommand_string(sp->command), ip2str(op_addr).c_str(), op_port, sp->npid.ToString().c_str(), conn_id.value());
            else
                ERROR_LOG(Log::Signaling, "SIGSERV %s Packet Received from %s:%d(%s:UNK)", SceNpSignalingCommand_string(sp->command), ip2str(op_addr).c_str(), op_port, sp->npid.ToString().c_str());

            auto& sent_packet = sig_packet;
            auto si = get_signaling_ptr(sp);
            if (si == nullptr)
                ERROR_LOG(Log::Signaling, "SIGSERV SigPtr for member '%s' not found.", sp->npid.ToString().c_str());

            if (sp->command == SceNpSignalingCommand::Connect || sp->command == SceNpSignalingCommand::Info) {
                const u32 conn_id = get_always_conn_id(sp->npid);
                si = sig_peers.at(conn_id);
            }
            if (sp->command == SceNpSignalingCommand::Finished) {
                // User is unknown to us or the connection is inactive
                // Ignore packet unless it's a finished packet in case the finished_ack wasn't received by opponent
                handle_finished(sp, si, sent_packet, op_addr, op_port);
                return 0;
            }
            const auto now = std::chrono::steady_clock::now();
            if (si)
                si->time_last_msg_recvd = now;

            switch (sp->command) {
            case SceNpSignalingCommand::Ping:        handle_ping(sp, sent_packet, op_addr, op_port); break;
            case SceNpSignalingCommand::Pong:        handle_pong(sp, si); break;
            case SceNpSignalingCommand::Connect:     handle_connect(sp, si, sent_packet, op_addr, op_port); break;
            case SceNpSignalingCommand::ConnectAck:  handle_connect_ack(sp, si, sent_packet, op_addr, op_port); break;
            case SceNpSignalingCommand::Confirm:     handle_confirm(sp, si, sent_packet, op_addr, op_port); break;
            case SceNpSignalingCommand::Finished:    handle_finished(sp, si, sent_packet, op_addr, op_port); break;
            case SceNpSignalingCommand::FinishedAck: handle_finished_ack(sp, si); break;
            default: ERROR_LOG(Log::Signaling, "Invalid signaling command received");  break;
            }
        }
        return 0;
    }

    template <typename T, typename U>
    constexpr void write_to_ptr(U&& array, int pos, const T& value)
    {
        static_assert(sizeof(T) % sizeof(array[0]) == 0);
        std::memcpy(static_cast<void*>(&array[pos]), &value, sizeof(value));
    }

    std::chrono::microseconds RPCNSigAgent::ProcessNATResponses() {
	    // WARN_LOG(Log::Signaling, "UNTESTED %s()", __FUNCTION__);
        if (cancelled) {
            WARN_LOG(Log::Signaling, "RPCN Cancelling");
            return std::chrono::duration_cast<std::chrono::microseconds>(5s);
        }
        const auto now = std::chrono::steady_clock::now();
        const auto rpcn_msgs = get_rpcn_msgs();

        for (const auto& msg : rpcn_msgs)
        {
            if (cancelled) {
                WARN_LOG(Log::Signaling, "RPCN Cancelling");
                return std::chrono::duration_cast<std::chrono::microseconds>(5s);
            }
            // Address in network order, port in host order.
            u32 new_addr_sig = 0;
            u16 new_port_sig = 0;
            if (npAuthServer && npAuthServer->SignalingPong(msg, &new_addr_sig, &new_port_sig))
            {
                DEBUG_LOG(Log::Signaling, "RPCN Signal Pong Received");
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
                        // RPCN has no way of detecting a type 2 vs type 3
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
                VERBOSE_HEXLOG(Log::Signaling, "Received faulty RPCN UDP message!", msg.data(), msg.size(), 256);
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

                INFO_LOG(Log::Signaling, "PING -> RPCN");
                if (!send_upnp_packet(ping, addr))
                    ERROR_LOG(Log::Signaling, "Failed to send IPv4 PING to RPCN");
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


    void RPCNSigAgent::ProcessP2PMessages(SignalingMessage msg) {
	    WARN_LOG(Log::Signaling, "UNTESTED %s()", __FUNCTION__);

		if (msg.data.size() != sizeof(SignalingPacket)) {
			ERROR_LOG(Log::Signaling, "SIGSERV: Malformed Packet");
			return;
		}
        auto op_addr = msg.src_addr;
        auto op_port = msg.src_port;
		const auto* sp = reinterpret_cast<const SignalingPacket*>(msg.data.data());

        // Would otherwise get a connection of its own that no room member matches.
        if (sp->npid.handle.data[0] == 0) {
            ERROR_LOG(Log::Signaling, "SIGSERV: dropping %s from %s:%d with no NP ID", SceNpSignalingCommand_string(sp->command), ip2str(op_addr).c_str(), op_port);
            return;
        }

        if (auto conn_id = get_conn_id_from_npid(sp->npid); conn_id != std::nullopt)
            INFO_LOG(Log::Signaling, "SIGSERV %s Packet Received from %s:%d(%s:%d)", SceNpSignalingCommand_string(sp->command), ip2str(op_addr).c_str(), op_port, sp->npid.ToString().c_str(), conn_id.value());
        else
            ERROR_LOG(Log::Signaling, "SIGSERV %s Packet Received from %s:%d(%s:UNK)", SceNpSignalingCommand_string(sp->command), ip2str(op_addr).c_str(), op_port, sp->npid.ToString().c_str());

        auto& sent_packet = sig_packet;
        auto si = get_signaling_ptr(sp);
        if (si == nullptr)
            ERROR_LOG(Log::Signaling, "SIGSERV SigPtr for member '%s' not found.", sp->npid.ToString().c_str());

        if (sp->command == SceNpSignalingCommand::Connect || sp->command == SceNpSignalingCommand::Info) {
            const u32 conn_id = get_always_conn_id(sp->npid);
            si = sig_peers.at(conn_id);
        }
        if (si && si->rejected && sp->command != SceNpSignalingCommand::Finished && sp->command != SceNpSignalingCommand::FinishedAck) {
            ERROR_LOG(Log::Signaling, "FINISHED -> %s (rejected, no address from the server)", sp->npid.ToString().c_str());
            sent_packet.command = SceNpSignalingCommand::Finished;
            send_signaling_packet(sent_packet, op_addr, op_port);
            return;
        }
        if (sp->command == SceNpSignalingCommand::Finished) {
            // User is unknown to us or the connection is inactive
            // Ignore packet unless it's a finished packet in case the finished_ack wasn't received by opponent
            handle_finished(sp, si, sent_packet, op_addr, op_port);
            return;
        }
        const auto now = std::chrono::steady_clock::now();
        if (si)
            si->time_last_msg_recvd = now;

        switch (sp->command) {
        case SceNpSignalingCommand::Ping:        handle_ping(sp, sent_packet, op_addr, op_port); break;
        case SceNpSignalingCommand::Pong:        handle_pong(sp, si); break;
        case SceNpSignalingCommand::Connect:     handle_connect(sp, si, sent_packet, op_addr, op_port); break;
        case SceNpSignalingCommand::ConnectAck:  handle_connect_ack(sp, si, sent_packet, op_addr, op_port); break;
        case SceNpSignalingCommand::Confirm:     handle_confirm(sp, si, sent_packet, op_addr, op_port); break;
        case SceNpSignalingCommand::Finished:    handle_finished(sp, si, sent_packet, op_addr, op_port); break;
        case SceNpSignalingCommand::FinishedAck: handle_finished_ack(sp, si); break;
        default: ERROR_LOG(Log::Signaling, "Invalid signaling command received");  break;
        }
    }


    void RPCNSigAgent::handle_ping(const SignalingPacket* sp, SignalingPacket& sent_packet, u32 op_addr, u16 op_port) {
        INFO_LOG(Log::Signaling, "PING <- %s", sp->npid.ToString().c_str());
        /*reply = true;
        schedule_repeat = false;
        sent_packet.command = signal_pong;
        sent_packet.timestamp_sender = sp->timestamp_sender;*/

        sent_packet.command = SceNpSignalingCommand::Pong;
        sent_packet.timestamp_sender = sp->timestamp_sender;
        // Reply
        INFO_LOG(Log::Signaling, "PONG -> %s", sp->npid.ToString().c_str());
        send_signaling_packet(sent_packet, op_addr, op_port);
        // Don't Schedule Repeat
    }

    void RPCNSigAgent::handle_pong(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si) {
        INFO_LOG(Log::Signaling, "PONG <- %s", sp->npid.ToString().c_str());
        /*update_rtt(sp->timestamp_sender);
        reply = false;
        schedule_repeat = false;
        reschedule_packet(si, signal_ping, now + 10s);*/
        const auto update_rtt = [&](u64 rtt_timestamp)
        {
            u64 timestamp_now = get_micro_timestamp(std::chrono::steady_clock::now());
            u64 rtt = timestamp_now - rtt_timestamp;
            si->last_rtts[(si->rtt_counters % 6)] = rtt;
            si->rtt_counters++;

            size_t num_rtts = std::min(static_cast<std::size_t>(6), si->rtt_counters);
            u64 sum = 0;
            for (size_t index = 0; index < num_rtts; index++)
            {
                sum += si->last_rtts[index];
            }

            si->rtt = (u32)(sum / num_rtts);
        };

        update_rtt(sp->timestamp_sender);
        reschedule_packet(si, SceNpSignalingCommand::Ping, std::chrono::steady_clock::now() + REPEAT_PING_DELAY);
        // Don't Reply
        // Don't Schedule Repeat
    }

    void RPCNSigAgent::handle_connect(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si, SignalingPacket& sent_packet, u32 op_addr, u16 op_port) {
        INFO_LOG(Log::Signaling, "CONNECT <- %s", sp->npid.ToString().c_str());
        /*reply = true;
        schedule_repeat = true;
        sent_packet.command = signal_connect_ack;
        sent_packet.timestamp_sender = sp->timestamp_sender;
        sent_packet.timestamp_receiver = get_micro_timestamp(now);
        update_si_addr(si, op_addr, op_port);*/
        sent_packet.command = SceNpSignalingCommand::ConnectAck;
        sent_packet.timestamp_sender = sp->timestamp_sender;
        sent_packet.timestamp_receiver = get_micro_timestamp(std::chrono::steady_clock::now());
        update_si_addr(si, op_addr, op_port);
        // Reply
        INFO_LOG(Log::Signaling, "CONNECT_ACK -> %s", sp->npid.ToString().c_str());
        send_signaling_packet(sent_packet, op_addr, op_port);
        // Schedule Repeat
        queue_signaling_packet(sent_packet, si, std::chrono::steady_clock::now() + REPEAT_CONNECT_DELAY);
        // if (signalingThreadId > 0)
            // __KernelResumeThreadFromWait(signalingThreadId, 0);
    }

    void RPCNSigAgent::handle_connect_ack(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si, SignalingPacket& sent_packet, u32 op_addr, u16 op_port) {
        INFO_LOG(Log::Signaling, "CONNECT_ACK <- %s", sp->npid.ToString().c_str());
        /*update_rtt(sp->timestamp_sender);
        reply = true;
        schedule_repeat = false;
        setup_ping();
        sent_packet.command = signal_confirm;
        sent_packet.timestamp_receiver = sp->timestamp_receiver;
        retire_packet(si, signal_connect);
        update_si_addr(si, op_addr, op_port);
        update_si_mapped_addr(si, sp->sent_addr, sp->sent_port);
        update_si_status(si, SCE_NP_SIGNALING_CONN_STATUS_ACTIVE, CELL_OK);*/
        const auto setup_ping = [&]()
        {
            for (auto it = qpackets.begin(); it != qpackets.end(); it++)
            {
                if (it->second.packet.command == SceNpSignalingCommand::Ping && it->second.sig_info == si)
                {
                    return;
                }
            }

            sent_packet.command = SceNpSignalingCommand::Ping;
            sent_packet.timestamp_sender = get_micro_timestamp(std::chrono::steady_clock::now());
            INFO_LOG(Log::Signaling, "PING -> %s", sp->npid.ToString().c_str());
            send_signaling_packet(sent_packet, si->addr, si->port);
            queue_signaling_packet(sent_packet, si, std::chrono::steady_clock::now() + REPEAT_PING_DELAY);
            // if (signalingThreadId > 0)
                // __KernelResumeThreadFromWait(signalingThreadId, 0);
        };
        setup_ping();
        sent_packet.command = SceNpSignalingCommand::Confirm;
        sent_packet.timestamp_receiver = sp->timestamp_receiver;
        retire_packet(si, SceNpSignalingCommand::Connect);
        update_si_addr(si, op_addr, op_port);
        update_si_mapped_addr(si, sp->sent_addr, sp->sent_port);
        update_si_status(si, SCE_NP_SIGNALING_CONN_STATUS_ACTIVE, SCE_NP_MATCHING2_OKAY);
        // Reply
        INFO_LOG(Log::Signaling, "CONFIRM -> %s", sp->npid.ToString().c_str());
        send_signaling_packet(sent_packet, op_addr, op_port);
        // Don't Schedule Repeat
    }

    void RPCNSigAgent::handle_confirm(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si, SignalingPacket& sent_packet, u32 op_addr, u16 op_port) {
        INFO_LOG(Log::Signaling, "CONFIRM <- %s", sp->npid.ToString().c_str());
        /*update_rtt(sp->timestamp_receiver);
        reply = false;
        schedule_repeat = false;
        setup_ping();
        retire_packet(si, signal_connect_ack);
        update_si_addr(si, op_addr, op_port);
        update_si_mapped_addr(si, sp->sent_addr, sp->sent_port);
        update_ext_si_status(si, true);*/
        const auto setup_ping = [&]()
        {
            for (auto it = qpackets.begin(); it != qpackets.end(); it++)
            {
                if (it->second.packet.command == SceNpSignalingCommand::Ping && it->second.sig_info == si)
                {
                    return;
                }
            }

            sent_packet.command = SceNpSignalingCommand::Ping;
            sent_packet.timestamp_sender = get_micro_timestamp(std::chrono::steady_clock::now());
            INFO_LOG(Log::Signaling, "PING -> %s", sp->npid.ToString().c_str());
            send_signaling_packet(sent_packet, si->addr, si->port);
            queue_signaling_packet(sent_packet, si, std::chrono::steady_clock::now() + REPEAT_PING_DELAY);
            // if (signalingThreadId > 0)
                // __KernelResumeThreadFromWait(signalingThreadId, 0);
        };
        setup_ping();
        retire_packet(si, SceNpSignalingCommand::ConnectAck);
        update_si_addr(si, op_addr, op_port);
        update_si_mapped_addr(si, sp->sent_addr, sp->sent_port);
        update_ext_si_status(si, true);
        // Don't Reply
        // Don't Schedule Repeat
    }

    void RPCNSigAgent::handle_finished(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si, SignalingPacket& sent_packet, u32 op_addr, u16 op_port) {
        INFO_LOG(Log::Signaling, "FINISHED <- %s", sp->npid.ToString().c_str());
        /*reply = true;
        schedule_repeat = false;
        sent_packet.command = signal_finished_ack;
        update_ext_si_status(si, false);
        update_si_status(si, SCE_NP_SIGNALING_CONN_STATUS_INACTIVE, SCE_NP_SIGNALING_ERROR_TERMINATED_BY_PEER);*/
        sent_packet.command = SceNpSignalingCommand::FinishedAck;
        update_ext_si_status(si, false);
        update_si_status(si, SCE_NP_SIGNALING_CONN_STATUS_INACTIVE, SCE_NP_SIGNALING_ERROR_TERMINATED_BY_PEER);
        // RPCS3 handles this in sceNpSignalingDeactivateConnection
        stop_sig(si->conn_id, false);
        // Reply
        INFO_LOG(Log::Signaling, "FINISHED_ACK -> %s", sp->npid.ToString().c_str());
        send_signaling_packet(sent_packet, op_addr, op_port);
        // Don't Schedule Repeat
    }

    void RPCNSigAgent::handle_finished_ack(const SignalingPacket* sp, std::shared_ptr<SceSignalingPeer> si) {
        INFO_LOG(Log::Signaling, "FINISHED_ACK <- %s", sp->npid.ToString().c_str());
        /*reply = false;
        schedule_repeat = false;
        update_si_status(si, SCE_NP_SIGNALING_CONN_STATUS_INACTIVE, SCE_NP_SIGNALING_ERROR_TERMINATED_BY_MYSELF);
        retire_packet(si, signal_finished);*/
        update_si_status(si, SCE_NP_SIGNALING_CONN_STATUS_INACTIVE, SCE_NP_SIGNALING_ERROR_TERMINATED_BY_MYSELF);
        retire_packet(si, SceNpSignalingCommand::Finished);
        // Don't Reply
        // Don't Schedule Repeat
    }

    u64 RPCNSigAgent::get_micro_timestamp(const std::chrono::steady_clock::time_point& time_point)
    {
        return std::chrono::duration_cast<std::chrono::microseconds>(time_point.time_since_epoch()).count();
    }

    // This function assumes addr is in network order
    // and port is in host order
    void RPCNSigAgent::connect(u32 conn_id, u32 addr, u16 port) {
        NOTICE_LOG(Log::Signaling, "Signaling Connecting to %s:%d", ip2str(addr).c_str(), port);
        std::scoped_lock lk(mtx_);
        // Send Connect?
        auto& sent_packet = sig_packet;
        sent_packet.command = SceNpSignalingCommand::Connect;
        sent_packet.timestamp_sender = get_micro_timestamp(std::chrono::steady_clock::now());

        std::shared_ptr<SceSignalingPeer> si = sig_peers.at(conn_id);
        const auto now = std::chrono::steady_clock::now();
        si->time_last_msg_recvd = now;

        // Only update if those haven't been set before(possible we received a signal_info before)
        if (si->addr == 0 || si->port == 0)
        {
            si->addr = addr;
            si->port = port;
        }

        // P2P socket already bound to VPort 0 - no explicit subscription needed
        INFO_LOG(Log::Signaling, "CONNECT -> %s", si->npid.ToString().c_str());
        send_signaling_packet(sent_packet, si->addr, si->port);
        queue_signaling_packet(sent_packet, si, now + REPEAT_CONNECT_DELAY);
        // if (signalingThreadId > 0)
            // __KernelResumeThreadFromWait(signalingThreadId, 0);
    }

    // What the game is told when the server sent no address for a peer. The same code as the
    // silence timeout, which is how this ended before, a minute later.
    static constexpr s32 NO_ADDRESS_ERROR = SCE_NP_SIGNALING_ERROR_TIMEOUT;

    // The handshake can't start without an address. Reports the connection dead now, and from
    // then on answers anything that peer sends with FINISHED so its side gives up as well.
    void RPCNSigAgent::reject_sig(u32 conn_id) {
        std::lock_guard lock(mtx_);
        auto it = sig_peers.find(conn_id);
        if (it == sig_peers.end())
            return;
        std::shared_ptr<SceSignalingPeer> si = it->second;
        ERROR_LOG(Log::Signaling, "No address for %s (member %d): rejecting the connection", si->npid.ToString().c_str(), si->member_id);
        si->rejected = true;
        update_si_status(si, SCE_NP_SIGNALING_CONN_STATUS_INACTIVE, NO_ADDRESS_ERROR);
    }

    bool RPCNSigAgent::create_connection() {
        ERROR_LOG(Log::Signaling, "UNINPLEMENTED");
        return false;
    }
    bool RPCNSigAgent::destroy_connection() {
        ERROR_LOG(Log::Signaling, "UNINPLEMENTED");
        return false;
    }
    void RPCNSigAgent::stop(const char* reason) {
        ERROR_LOG(Log::Signaling, "UNINPLEMENTED");
    }

    void RPCNSigAgent::queue_signaling_packet(SignalingPacket& sp, std::shared_ptr<SceSignalingPeer> si, std::chrono::steady_clock::time_point wakeup_time) {
        INFO_LOG(Log::Signaling, "queue_signaling_packet(command: %d, dest: %s:%d (%s), wake: %d)", sp.command, ip2str(si->addr).c_str(), si->port, si->npid.ToString().c_str(), wakeup_time.time_since_epoch());
        queued_packet qp;
        qp.sig_info = std::move(si);
        qp.packet = sp;
        qpackets.emplace(wakeup_time, std::move(qp));
    }


    bool RPCNSigAgent::send_upnp_packet(const std::vector<u8>& data, sockaddr_in* dest) {
        INFO_LOG(Log::Signaling, "send_upnp_packet(size: %d, ip: %s, port: %d)", data.size(), ip2str(dest->sin_addr).c_str(), ntohs(dest->sin_port));
        
        if (!sendto(data, *dest)) {
            ERROR_LOG(Log::Signaling, "Failed to send signaling packet on IPv4 socket %s:%d", ip2str(dest->sin_addr).c_str(), ntohs(dest->sin_port));
            return false;
        }
        return true;
    }

    // Assumes addr is in Network order
    // Assumes port is in Host order
    void RPCNSigAgent::send_signaling_packet(SignalingPacket& sp, u32 addr, u16 port) {
        INFO_LOG(Log::Signaling, "send_signaling_packet(command: %d, ip: %s, port: %d)", sp.command, ip2str(addr).c_str(), port);
        std::vector<u8> packet(sizeof(SignalingPacket) + VPORT_HEADER_SIZE);
        VPORT_HEADER header{};
        header.dest = 0;
        header.flags = SUBSET_SIGNALING;
        std::memcpy(packet.data(), &header, VPORT_HEADER_SIZE);
        // reinterpret_cast<u16_le&>(packet[0]) = 0; // VPort 0 (LE)
        // packet[2] = SUBSET_SIGNALING;
        //sockaddr_in local_ip;
        //getLocalIp(&local_ip);
        sp.sent_addr = addr;
        sp.sent_port = port;
        std::memcpy(packet.data() + VPORT_HEADER_SIZE, &sp, sizeof(SignalingPacket));

        sockaddr_in dest;
        memset(&dest, 0, sizeof(sockaddr_in));
        dest.sin_family = AF_INET;
        dest.sin_addr.s_addr = addr;
        dest.sin_port = htons(port);

        if (!sendto(packet, dest)) {
            ERROR_LOG(Log::Signaling, "Failed to send signaling packet on IPv4 socket %s:%d", ip2str(addr).c_str(), port);
        }
    }

    void RPCNSigAgent::send_information_packets(u32 addr, u16 port, const SceNpId& npid)
    {
        std::lock_guard lock(mtx_);

        const u32 conn_id = get_always_conn_id(npid);
        std::shared_ptr<SceSignalingPeer> si = sig_peers.at(conn_id);
        si->addr = addr;
        si->port = port;
        si->info_counter = 10;

        auto& sent_packet = sig_packet;
        sent_packet.command = SceNpSignalingCommand::Info;

        INFO_LOG(Log::Signaling, "INFO -> %s", si->npid.ToString().c_str());
        send_signaling_packet(sent_packet, si->addr, si->port);
        queue_signaling_packet(sent_packet, si, std::chrono::steady_clock::now() + REPEAT_INFO_DELAY);
        // if (signalingThreadId > 0)
            // __KernelResumeThreadFromWait(signalingThreadId, 0);
    }

    void RPCNSigAgent::reschedule_packet(std::shared_ptr<SceSignalingPeer>& si, SceNpSignalingCommand cmd, std::chrono::steady_clock::time_point new_timepoint) {
        for (auto it = qpackets.begin(); it != qpackets.end(); it++)
        {
            if (it->second.packet.command == cmd && it->second.sig_info == si)
            {
                auto new_queue = qpackets.extract(it);
                new_queue.key() = new_timepoint;
                qpackets.insert(std::move(new_queue));
                return;
            }
        }
    }
    
    void RPCNSigAgent::retire_packet(std::shared_ptr<SceSignalingPeer>& si, SceNpSignalingCommand cmd) {
        for (auto it = qpackets.begin(); it != qpackets.end(); it++)
        {
            if (it->second.packet.command == cmd && it->second.sig_info == si)
            {
                qpackets.erase(it);
                return;
            }
        }
    }

    void RPCNSigAgent::retire_all_packets(std::shared_ptr<SceSignalingPeer>& si)
    {
        for (auto it = qpackets.begin(); it != qpackets.end();)
        {
            if (it->second.sig_info == si)
                it = qpackets.erase(it);
            else
                it++;
        }
    }

    // // This function assumes addr and port are in network order
    // bool RPCNSigAgent::send_packet_ipv4(const std::vector<u8>& data, sockaddr_in dest) {

    //     INFO_LOG(Log::Signaling, "Sending packet(%d bytes) to %s:%d", data.size(), ip2str(dest.sin_addr).c_str(), ntohs(dest.sin_port));

    //     std::string datahex;
    //     VERBOSE_HEXLOG(Log::Signaling, "RPCNSigAgent::send_SignalingPacket", reinterpret_cast<const char*>(data.data()), data.size(), 386);
    //     if (!UPNP_SUBSET_SOCK) {
    //         ERROR_LOG(Log::sceNet, "Socket not found");
    //         return false;
    //     }
    //     int ret = UPNP_SUBSET_SOCK->sendto(reinterpret_cast<const char*>(data.data()), data.size(), 0, reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
    //     if (ret < 0)
    //     {
    //         int errorCode = 0;
    // #if PPSSPP_PLATFORM(WINDOWS)
    //         errorCode = WSAGetLastError();
    // #else
    //         errorCode = errno;
    // #endif
    //         ERROR_LOG(Log::sceNet, "SendTo Failed: %d", errorCode);
    //         return false;
    //     }
    //     DEBUG_LOG(Log::sceNet, "Sent %i bytes", ret);
    //     return true;
    // }

    // Send data on the raw DCCP socket, not the CONN_DGRAM sockets
    bool RPCNSigAgent::sendto(const std::vector<u8>& data, sockaddr_in dest) {

        INFO_LOG(Log::Signaling, "Sending packet(%d bytes) to %s:%d", data.size(), ip2str(dest.sin_addr).c_str(), ntohs(dest.sin_port));

        std::string datahex;
        DEBUG_HEXLOG(Log::Signaling, "RPCNSigAgent::sendto", reinterpret_cast<const char*>(data.data()), data.size(), 386);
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

    u32 RPCNSigAgent::init_sig(const SceNpId& npid)
    {
        std::lock_guard lock(mtx_);

        const u32 conn_id = get_always_conn_id(npid);

        if (sig_peers[conn_id]->conn_status == SCE_NP_SIGNALING_CONN_STATUS_INACTIVE)
        {
        INFO_LOG(Log::Signaling, "SIGSERV: Creating new sig1 connection and requesting infos from RPCN");
            sig_peers[conn_id]->conn_status = SCE_NP_SIGNALING_CONN_STATUS_PENDING;

        // Request peer infos from RPCN
        if (npServer->RequestSignalingInfo(npid.ToString(), conn_id) < 0)
            ERROR_LOG(Log::Signaling, "SIGSERV: RPCN Request Failed");
        }

        return conn_id;
    }

    // Creates P2P Signaling connection
    u32 RPCNSigAgent::init_sig(const SceNpId& npid, SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId member_id)
    {
        std::lock_guard lock(mtx_);
        u32 conn_id = get_always_conn_id(npid);
        auto& si = sig_peers.at(conn_id);
        si->room_id = room_id;
        si->member_id = member_id;
        si->rejected = false;

        // If connection exists from prior state notify
        if (si->conn_status != SCE_NP_SIGNALING_CONN_STATUS_ACTIVE) {
            si->conn_status = SCE_NP_SIGNALING_CONN_STATUS_PENDING;
            si->nat_type = SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE3;
        }

        // Do NOT fire Established here: at this point the connection is only PENDING.
        // Firing 0x5102 before mutual establishment makes the game believe the peer is
        // reachable, poll GetConnectionStatus (still pending), and then receive a second
        // Established once the CONFIRM actually lands. Established must only be signalled
        // on the mutual-activated transition, which update_si_status / update_ext_si_status
        // handle when the P2P handshake completes.

        return conn_id;
    }

    u32 RPCNSigAgent::get_always_conn_id(const SceNpId& npid)
    {
        std::string npid_str = npid.ToString();

        if (npid_to_conn_id.find(npid_str) != npid_to_conn_id.end())
            return npid_to_conn_id.at(npid_str);

        u32 conn_id = 0;
        if (npid.Equals(*NpGetNpId())) {
            WARN_LOG(Log::Signaling, "Creating ConnID for Self for '%s'", npid_str.c_str());
        }
        else {
            WARN_LOG(Log::Signaling, "ConnID for member '%s' not found. Creating.", npid_str.c_str());
            conn_id = cur_conn_id++;
        }

        npid_to_conn_id.emplace(std::move(npid_str), conn_id);
        sig_peers.emplace(conn_id, std::make_shared<SceSignalingPeer>());
        auto& si = sig_peers.at(conn_id);
        si->conn_id = conn_id;
        si->npid = npid;

        return conn_id;
    }

    std::optional<u32> RPCNSigAgent::get_conn_id_from_npid(const SceNpId& npid)
    {
        std::lock_guard lock(mtx_);

        std::string npid_str = npid.ToString();

        if (npid_to_conn_id.find(npid_str) != npid_to_conn_id.end())
            return npid_to_conn_id.at(npid_str);

        return std::nullopt;
    }

    std::optional<SceSignalingPeer> RPCNSigAgent::get_sig_infos(u32 conn_id)
    {
        std::lock_guard lock(mtx_);
        if (sig_peers.find(conn_id) != sig_peers.end())
            return *sig_peers.at(conn_id);

        return std::nullopt;
    }

    void RPCNSigAgent::set_self_sig_info(SceNpId& npid)
    {
        std::lock_guard lock(mtx_);
        sig_packet.npid = npid;
    }

    std::shared_ptr<SceSignalingPeer> RPCNSigAgent::get_signaling_ptr(const SignalingPacket* sp)
    {
        std::string npid = sp->npid.ToString();

        if (npid_to_conn_id.find(npid) == npid_to_conn_id.end())
            return nullptr;

        u32 conn_id = npid_to_conn_id.at(npid);

        if (sig_peers.find(conn_id) == sig_peers.end())
        {
            ERROR_LOG(Log::Signaling, "SIGSERV: ID Discrepancy");
            return nullptr;
        }

        return sig_peers.at(conn_id);
    }

    void RPCNSigAgent::update_si_addr(std::shared_ptr<SceSignalingPeer>& si, u32 new_addr, u16 new_port)
    {
        if (!si)
            return;

        const bool port_moved = si->addr == new_addr && si->port != 0 && si->port != new_port;
        if (si->addr != new_addr || si->port != new_port)
        {
            in_addr addr_old, addr_new;
            addr_old.s_addr = si->addr;
            addr_new.s_addr = new_addr;

            NOTICE_LOG(Log::Signaling, "Updated Address from %s:%d to %s:%d", ip2str(addr_old).c_str(), si->port, ip2str(addr_new).c_str(), new_port);

            si->addr = new_addr;
            si->port = new_port;
            // Same peer, same alias: only where its datagrams go changes.
            if (si->alias) {
                if (si->alias == addr_old.s_addr) {
                    // No member id, so the address itself was the alias.
                    UnregisterSessionPeer(si->alias);
                    si->alias = new_addr;
                }
                RegisterSessionPeer(si->alias, new_addr, htons(new_port));
            }

            if (port_moved)
                si->nat_type = SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE3;
        } else if (si->nat_type > SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE2)
        {
            // Heard from them on the address RPCN reported: the mapping is stable.
            si->nat_type = SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE2;
        }
    }

    void RPCNSigAgent::update_si_mapped_addr(std::shared_ptr<SceSignalingPeer>& si, u32 new_addr, u16 new_port)
    {
        if (!si)
            return;

        // If the address given to us by op is a translation IP, just replace it with our public ip(v4)
        /*if (np::is_ipv6_supported() && np::ip_address_translator::is_ipv6(new_addr))
        {
            auto& nph = g_fxo->get<named_thread<np::np_handler>>();
            new_addr = nph.get_public_ip_addr();
        }*/

        if (si->mapped_addr != new_addr || si->mapped_port != new_port)
        {
            in_addr addr_old, addr_new;
            addr_old.s_addr = si->mapped_addr;
            addr_new.s_addr = new_addr;

            NOTICE_LOG(Log::Signaling, "Updated Mapped Address from %s:%d to %s:%d", ip2str(addr_old).c_str(), si->mapped_port, ip2str(addr_new).c_str(), new_port);

            si->mapped_addr = new_addr;
            si->mapped_port = new_port;

            const u32 pub_addr = netInfo.publicAddr.load();
            const u16 pub_port = netInfo.publicPort.load();
            if (pub_addr != 0 && new_addr == pub_addr && new_port != pub_port)
                netInfo.natType.store(SCE_NP_SIGNALING_NETINFO_NAT_STATUS_TYPE3);
        }
    }

    void RPCNSigAgent::update_si_status(std::shared_ptr<SceSignalingPeer>& si, s32 new_status, s32 error_code)
    {
        if (!si)
            return;

        if (si->conn_status == SCE_NP_SIGNALING_CONN_STATUS_PENDING && new_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE)
        {
            si->conn_status = SCE_NP_SIGNALING_CONN_STATUS_ACTIVE;
            si->established_room_id = si->room_id;
            si->established_member_id = si->member_id;

            // Register the peer DOWN into sceNetInet's session table so its socket
            // layer routes traffic to this address as P2P - without sceNetInet ever
            // knowing the signaling layer exists. Outside a room there is no member id, and the
            // real address stands in for the alias.
            si->alias = SessionPeerAlias(si->member_id);
            if (!si->alias)
                si->alias = si->addr;
            RegisterSessionPeer(si->alias, si->addr, htons(si->port));

            notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_Established, error_code);

            if (si->op_activated)
                si->sig_status = SCE_NP_SIGNALING_EVENT_EXT_MUTUAL_ACTIVATED;

            // auto last_sig_status = si->sig_status;
            // if (si->op_activated)
            //     si->sig_status = SCE_NP_SIGNALING_EVENT_EXT_MUTUAL_ACTIVATED;
            // else if (si->sig_status < SCE_NP_SIGNALING_EVENT_ESTABLISHED)
            //     si->sig_status = SCE_NP_SIGNALING_EVENT_ESTABLISHED;

            // if (last_sig_status != SCE_NP_SIGNALING_EVENT_EXT_MUTUAL_ACTIVATED && si->sig_status == SCE_NP_SIGNALING_EVENT_EXT_MUTUAL_ACTIVATED) {
            //     notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_Established, error_code);
            // }
        }
        else if ((si->conn_status == SCE_NP_SIGNALING_CONN_STATUS_PENDING || si->conn_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE) && new_status == SCE_NP_SIGNALING_CONN_STATUS_INACTIVE)
        {
            si->conn_status = SCE_NP_SIGNALING_CONN_STATUS_INACTIVE;
            si->established_room_id = 0;
            si->established_member_id = 0;
            // Peer no longer active: drop it from sceNetInet's session table.
            UnregisterSessionPeer(si->alias);
            si->alias = 0;
            // si->sig_status = SCE_NP_SIGNALING_EVENT_DEAD;
            // Quietly, with no PeerDeactivated: a flag left set here stops the next connection
            // to this peer from reporting MutualActivated.
            si->op_activated = false;

            notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_Dead, error_code);
            retire_all_packets(si);
        }
    }

    void RPCNSigAgent::update_ext_si_status(std::shared_ptr<SceSignalingPeer>& si, bool op_activated)
    {
        if (!si)
            return;


        if (op_activated && !si->op_activated)
        {
            si->op_activated = true;

            // auto last_sig_status = si->sig_status;
            if (si->conn_status != SCE_NP_SIGNALING_CONN_STATUS_ACTIVE)
                notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_PeerActivated, SCE_NP_MATCHING2_OKAY);
            else
                notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_MutualActivated, SCE_NP_MATCHING2_OKAY);
            //     si->sig_status = SCE_NP_SIGNALING_EVENT_EXT_MUTUAL_ACTIVATED;

            // if (last_sig_status != SCE_NP_SIGNALING_EVENT_EXT_MUTUAL_ACTIVATED && si->sig_status == SCE_NP_SIGNALING_EVENT_EXT_MUTUAL_ACTIVATED) {
            //     notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_Established, SCE_NP_MATCHING2_OKAY);
            // }
        }
        else if (!op_activated && si->op_activated)
        {
            si->op_activated = false;
            // si->sig_status = SCE_NP_SIGNALING_EVENT_EXT_PEER_DEACTIVATED;

            notifySignalingHandler(si->room_id, si->member_id, si->conn_status, SCE_NP_MATCHING2_SIGNALING_EVENT_PeerDeactivated, SCE_NP_MATCHING2_OKAY);
            // retire_all_packets(si);
        }
    }

    void RPCNSigAgent::DisconnectUsers(SceNpMatching2RoomId room_id)
    {
        std::lock_guard lock(mtx_);

        for (auto& [conn_id, si] : sig_peers)
        {
            if (si->room_id == room_id)
            {
                stop_sig_nl(conn_id, false);
            }
        }
    }

    void RPCNSigAgent::stop_sig_nl(u32 conn_id, bool forceful)
    {
        if (sig_peers.find(conn_id) == sig_peers.end())
            return;

        std::shared_ptr<SceSignalingPeer> si = sig_peers.at(conn_id);

        // P2P socket remains bound to VPort 0 - no unsubscribe needed
        retire_all_packets(si);

        // If forceful we don't go through any transition and don't call any CB
        if (forceful)
        {
            si->conn_status = SCE_NP_SIGNALING_CONN_STATUS_INACTIVE;
            si->op_activated = false;
        }

        // Do not queue packets for an already dead connection
        if (si->conn_status == SCE_NP_SIGNALING_CONN_STATUS_INACTIVE)
            return;

        auto& sent_packet = sig_packet;
        sent_packet.command = SceNpSignalingCommand::Finished;

        INFO_LOG(Log::Signaling, "FINISHED -> %s", si->npid.ToString().c_str());
        send_signaling_packet(sent_packet, si->addr, si->port);
        queue_signaling_packet(sent_packet, std::move(si), std::chrono::steady_clock::now() + REPEAT_FINISHED_DELAY);
        // if (signalingThreadId > 0)
            // __KernelResumeThreadFromWait(signalingThreadId, 0);
    }

    void RPCNSigAgent::stop_sig(u32 conn_id, bool forceful)
    {
        std::lock_guard lock(mtx_);
        stop_sig_nl(conn_id, forceful);
    }
}

// The agent's defaults.
namespace net {
	int SIGAgent::NATKeepAlive() {
		return 0;
	}

    int SIGAgent::MainThreadTick(BlockAllocator* signaling_memory) {
        return 0;
    }
    int SIGAgent::EchoThreadTick(BlockAllocator* signaling_memory) {
        return 0;
    }
	int SIGAgent::HandleP2PPacket() {
		return 0;
	}

    std::chrono::microseconds SIGAgent::ProcessNATResponses() {
		return std::chrono::duration_cast<std::chrono::microseconds>(5s);
	}

    bool SIGAgent::IsRunning() { return running; }
	bool SIGAgent::IsInitialized() { return initialized; }
	// Signaling Helpers

	u32 SIGAgent::init_sig(const SceNpId& npid) {
		return 0;
	}

	u32 SIGAgent::init_sig(const SceNpId& npid, SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId member_id) {
		return 0;
	}

	u32 SIGAgent::get_always_conn_id(const SceNpId& npid) {
		return 0;
	}

	std::optional<u32> SIGAgent::get_conn_id_from_npid(const SceNpId& npid) {
		return std::nullopt;
	}

	std::optional<SceSignalingPeer> SIGAgent::get_sig_infos(u32 conn_id) {
		return std::nullopt;
	}

	void SIGAgent::set_self_sig_info(SceNpId& npid) {
	}

	std::shared_ptr<SceSignalingPeer> SIGAgent::get_signaling_ptr(const SignalingPacket* sp) {
		return nullptr;
	}

	void SIGAgent::update_si_addr(std::shared_ptr<SceSignalingPeer>& si, u32 new_addr, u16 new_port) {
	}

	void SIGAgent::update_si_mapped_addr(std::shared_ptr<SceSignalingPeer>& si, u32 new_addr, u16 new_port) {
	}

	void SIGAgent::update_si_status(std::shared_ptr<SceSignalingPeer>& si, s32 new_status, s32 error_code) {
	}

	void SIGAgent::update_ext_si_status(std::shared_ptr<SceSignalingPeer>& si, bool op_activated) {
	}

	// Connection Helpers

	void SIGAgent::connect(u32 conn_id, u32 addr, u16 port) {
	}

	void SIGAgent::reject_sig(u32 conn_id) {
	}

	bool SIGAgent::create_connection() {
		return false;
	}

	bool SIGAgent::destroy_connection() {
		return false;
	}

	void SIGAgent::stop(const char* reason) {
	}

	void SIGAgent::DisconnectUsers(SceNpMatching2RoomId room_id) {
	}

	// Notification Functions

}
