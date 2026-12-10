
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
#include <Core/Net/SIGAgent.h>
#include <Core/HLE/sceKernelMemory.h>
#include <Core/HLE/ErrorCodes.h>
#include <Core/HLE/sceNp.h>
#include <Core/HLE/proAdhoc.h>
#include <Core/Debugger/Np2Printer.h>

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
	return hleLogWarning(Log::sceNet, ret);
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
	return hleLogWarning(Log::sceNet, ret);
}

bool sceNpSignalingIsPeerAddress(np_in_addr_t peer_addr) {
	if (!sigServer)
		return false;
	if (!sigServer->IsInitialized())
		return false;
	return sigServer->isSignalingPeer(peer_addr);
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
