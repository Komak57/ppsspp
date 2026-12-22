// Copyright (c) 2022- PPSSPP Project.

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

// Definitions:
// Internal - Data scoped to members in the session
// External - Data accessible by all
// Local - Cached Data

#include <mutex>
#include <deque>
#include <StringUtils.h>
#include <future>
#include "Core/Config.h"
#include "Core/MemMapHelpers.h"
#include "Core/CoreTiming.h"
#include "Core/HLE/HLE.h"
#include "Core/HLE/ErrorCodes.h"
#include "Core/HLE/FunctionWrappers.h"
#include "Core/HLE/sceNp.h"
#include "Core/HLE/sceNp2.h"
#include "Core/HLE/sceNetResolver.h"
#include <Core/Net/NPAgent.h>
// #include "Core/Net/SignalingHandler.h"
#include "Core/HLE/sceKernelMemory.h"
#include "Core/HLE/sceKernelEventFlag.h"
#include "Core/Net/NPAgents/RPCNHelpers.h"
#include "Core/HLE/proAdhoc.h" // For Local IP
#include <Core/Util/PortManager.h>
#include <Core/Debugger/Np2Printer.h>
#include <Core/HLE/sceNpSignaling.h>
#include "Core/Net/NPAgent.h"
#include "Core/HLE/sceNpSignaling.h"
#include "Common/System/OSD.h"
#include "Common/Data/Text/I18n.h"
//#include "NpMatchingContext.h"
//#include "Np2SignalingHandler.h"

bool npMatching2Inited = false;
std::recursive_mutex npMatching2EvtMtx;
SceNpAuthMemoryStat npMatching2MemStat = {};
u32 npPoolAddr = 0;
BlockAllocator np_memory;

std::map<SceNpMatching2ContextId, std::unique_ptr<NpMatching2Context>> ctx;
std::deque<NpMatching2Args> npMatching2Events;
std::map<SceNpMatching2RequestId, NpMatching2Handler> npMatching2Handlers;
std::map<SceNpMatching2EventType, NpMatching2Handler> defaultOptParams;
std::atomic<u16> match2_event_cnt = 1;
// The firmware's request counter (np_matching2.prx DAT_0002e928): one byte shared by every
// context and request type, starting at 1 when the module loads and going 1..254, then 1 again.
// Guarded by npMatching2EvtMtx.
static u8 npMatching2RequestSeq = 1;
// The appReqId of the default request options, for requests of our own that take it from there.
static std::atomic<u16> npMatching2DefaultAppReqId{0};
//std::recursive_mutex npMatching2SigMtx;
//NpMatching2Handler npSignalingCallback;
//std::unordered_map<u32, NpMatching2Handler> npSignalingHandlers;
//std::map<int, NpMatching2Context> npMatching2Contexts;
//u16 tServer;
SceNpMatching2ContextId last_ctx;

//std::map<u16, std::unique_ptr<net::NPAgent>> servers;
std::unique_ptr<net::NPAgent> npServer = nullptr;

// P2P Signaling
PSPPointer<u32> timeout;
int npMatching2ThreadState = NP_SIGNIN_STATUS_NONE;
static int npMatching2ThreadStateEvent = -1;
static int actionAfternpMatching2ThreadMipsCall;

u32 npMatching2ThreadHackAddr = 0;
u32_le npMatching2ThreadCode[3];
SceUID npMatching2ThreadID = 0;
SceUID npMatching2EventID = 0;
u32 npMatching2Result = 0;
SceUID vplUid = 0;

/*
* This function is added as a placeholder for FakePSN Savestates to
*   handle P2P communications, fake or otherwise
*/
static void __npMatching2ThreadState(u64 userdata, int cyclesLate) {
	SceUID threadID = userdata >> 32;
	int uid = (int)(userdata & 0xFFFFFFFF);
	int event = uid - 1;

	s64 result = 0;
	u32 error = 0;

	SceUID waitID = __KernelGetWaitID(threadID, WAITTYPE_NET, error);
	if (waitID == 0 || error != 0) {
		WARN_LOG(Log::sceNp2, "sceNp2 State WaitID(%i) on Thread(%i) already woken up? (error: %08x)", uid, threadID, error);
		return;
	}

	u32 waitVal = __KernelGetWaitValue(threadID, error);
	if (error == 0) {
		npMatching2ThreadState = waitVal;
	}

	__KernelResumeThreadFromWait(threadID, result);
	WARN_LOG(Log::sceNp2, "Returning (WaitID: %d, error: %08x) Result (%08x) of sceNp2 - Event: %d, State: %d", waitID, error, (int)result, event, npMatching2ThreadState);
}

int ScheduleP2PState(int event, int newState, int usec, const char* reason) {
	int uid = event + 1;

	u64 param = ((u64)__KernelGetCurThread()) << 32 | uid;
	CoreTiming::ScheduleEvent(usToCycles(usec), npMatching2ThreadStateEvent, param);
	__KernelWaitCurThread(WAITTYPE_NET, uid, newState, 0, false, reason);

	return 0;
}

/* We register the HLE Loop functions when initializing the emulator here.
*    This is safe enough, as the functions are small, clean, and do not auto-start
*    But, these should be registered when the module is loaded instead.
*/ 
// A game that is reset or closed never stops or destroys its contexts, and the next one to
// boot must not find them: sceNpMatching2CreateContext refuses a second context for the same
// communication id (0x80550c06).
static void __Np2ResetContext() {
	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
	ctx.clear();
	defaultOptParams.clear();
	npMatching2DefaultAppReqId = 0;
	npMatching2Handlers.clear();
	npMatching2Events.clear();
}

void __Np2Init() {
	npMatching2Inited = false;
	__Np2ResetContext();
	npMatching2RequestSeq = 1;

	npMatching2ThreadState = NP_SIGNIN_STATUS_NONE;
	npMatching2ThreadStateEvent = CoreTiming::RegisterEvent("__npMatching2ThreadState", __npMatching2ThreadState);

	npMatching2ThreadHackAddr = __CreateHLELoop(npMatching2ThreadCode, "sceNpMatching2", "SceNpMatching2", "npMatching2ThreadHack");
}

void __Np2Shutdown() {
	npMatching2Inited = false;

	// Not only while connected: the agent disconnects itself on an error.
	if (npServer) {
		sceNpSignalingStop();
		sceNpSignalingTerm();
		npServer->Disconnect();
	}

	// Stop fake PSP Thread
	if (npMatching2ThreadID > 0) {
		__KernelStopThread(npMatching2ThreadID, SCE_KERNEL_ERROR_THREAD_TERMINATED, "P2P Thread stopped");
	}
	__Np2ResetContext();
}


// Rooms whose RoomDestroyed the game has been handed. The firmware ends the room after that
// callback returns (np_matching2.prx 0x16890), so it is still there for the Local calls made
// from inside it, and gone by the next event.
static std::vector<SceNpMatching2RoomId> npRoomsDestroyed;

int InvokeAsyncCallbacks() {
	if (!npRoomsDestroyed.empty()) {
		if (npServer) {
			for (SceNpMatching2RoomId roomId : npRoomsDestroyed) {
				npServer->cache.RemoveRoom(roomId);
			}
		}
		npRoomsDestroyed.clear();
	}

	if (npMatching2Events.empty()) {
		return SCE_NP_MATCHING2_ERROR_REQUEST_NOT_FOUND;
	}

	// Consume latest event
	auto& event = npMatching2Events.front();
	npMatching2Events.pop_front();

	if (!Memory::IsValidAddress(event.handler.cb.ptr)) {
		WARN_LOG(Log::sceNp2, "InvokeAsyncCallbacks - Nothing to Callback to for %s", EventToString(event.event_type).c_str());
		return 0;
	}
	switch (event.handler.event_type) {
		// combine the callback parameters with the request based on the event type
	case SCE_NP_MATCHING2_REQUEST_EVENT:
		NOTICE_LOG(Log::sceNp2, "SceNpMatching2RequestCallback - %s_%08x(ctxId: %d, reqId: %d, event: %d, error: %08x, dataPtr: %08x, cbArgPtr: %08x)", EventToString(event.event_type).c_str(), event.handler.cb.ptr,
			event.args[0], event.args[1], event.args[2], event.args[3], event.args[4], event.args[5]);
		break;
	case SCE_NP_MATCHING2_ROOM_EVENT:
		NOTICE_LOG(Log::sceNp2, "SceNpMatching2RoomEventCallback - %s_%08x(ctxId: %d, roomId: %llu, requestEvent: %08x, dataPtr: %08x, argPtr: %08x)", EventToString(event.event_type).c_str(), event.handler.cb.ptr,
			event.args[0], ((u64)event.args[2] | ((u64)event.args[3] << 32)), event.args[4], event.args[5], event.args[6]);
		if (event.args[4] == SCE_NP_MATCHING2_ROOM_EVENT_RoomDestroyed) {
			npRoomsDestroyed.push_back((u64)event.args[2] | ((u64)event.args[3] << 32));
		}
		break;
	case SCE_NP_MATCHING2_ROOM_MSG_EVENT:
		NOTICE_LOG(Log::sceNp2, "SceNpMatching2RoomMessageCallback - %s_%08x(ctxId: %d, roomId: %llu, param_4: %d, memberId: %d, event: %08x, dataPtr: %08x, argPtr: %08x)", EventToString(event.event_type).c_str(), event.handler.cb.ptr,
			event.args[0], ((u64)event.args[2] | ((u64)event.args[3] << 32)), event.args[1], event.args[4], event.args[5], event.args[6], event.args[7]);
		break;
	case SCE_NP_MATCHING2_LOBBY_EVENT:
		ERROR_LOG(Log::sceNp2, "UNIMPLEMENTED SceNpMatching2LobbyEventCallback - %s_%08x(ctxId: %d)", EventToString(event.event_type).c_str(), event.handler.cb.ptr, event.args[0]);
		return SCE_NP_MATCHING2_ERROR_INVALID_REQUEST_PARAMETER;
	case SCE_NP_MATCHING2_LOBBY_MSG_EVENT:
		ERROR_LOG(Log::sceNp2, "UNIMPLEMENTED SceNpMatching2LobbyMessageCallback - %s_%08x(ctxId: %d)", EventToString(event.event_type).c_str(), event.handler.cb.ptr, event.args[0]);
		return SCE_NP_MATCHING2_ERROR_INVALID_REQUEST_PARAMETER;
	case SCE_NP_MATCHING2_SIGNALING_EVENT:
		NOTICE_LOG(Log::sceNp2, "SceNpMatching2SignalingCallback - %s_%08x(ctxId: %d, ctxPtr: %08x, roomId: %llu, memberId: %d, event: %08x, error_code: %08x, cbArgsPtr: %08x)", EventToString(event.event_type).c_str(), event.handler.cb.ptr,
			event.args[0], event.args[1], ((u64)event.args[2] | ((u64)event.args[3] << 32)), event.args[4], event.args[5], event.args[6], event.args[7]);
		break;
	default:
		ERROR_LOG(Log::sceNp2, "UNHANDLED Callback Type %d - FUN_%08x(ctxId: %d)", event.event_type, event.handler.cb.ptr, event.args[0]);
		_dbg_assert_(false);
		return SCE_NP_MATCHING2_ERROR_INVALID_REQUEST_PARAMETER;
	}
	//DEBUG_LOG(Log::sceNp2, "NpMatching2Callback [HandlerID=%i][EventID=%04x][State=%04x][ArgsPtr=%08x]", it->first, event, stat, event.handler.argument);
	if (Memory::IsValidAddress(event.handler.cb.ptr)) {
		hleEnqueueCall(event.handler.cb.ptr, event.argc, event.args);
		return 0;
	}
	return SCE_NP_MATCHING2_ERROR_INVALID_REQUEST_PARAMETER;
}

static void NpMatching2SweepTimeouts();

void __NpMatching2WakeThread() {
    if (npMatching2EventID > 0)
        __KernelSetEventFlag(npMatching2EventID, 1); 
}
/* Process Matching server Responses
 * @return void
 * @note Currently processing the P2P responses designated for Signaling
 */
void SceNpMatching2Thread()
{
	hleSkipDeadbeef();
	if (!npMatching2Inited)
		return;

	NpMatching2SweepTimeouts();

	// Deliver before waiting. A wait that blocks only puts the thread to sleep once this
	// function returns, so a callback queued after it would sit on a sleeping thread until
	// the wait ended (never, with no timeout).
	{
		std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
		if (!npMatching2Events.empty()) {
			InvokeAsyncCallbacks();
			hleNoLogVoid();
			return;
		}
	}

	if (npMatching2Handlers.size() > 0 || defaultOptParams.size() > 0)
		*timeout = 100000;  // Are we able to act on any responses?
	else if(npMatching2ThreadState == NP_SIGNIN_STATUS_CANCELED)
		*timeout = 1000000; // Are we aborting?
	else
		*timeout = 0;       // infinite wait until any event wakes us
	// if (fds_pending)
	//     *timeout = 100000;
	// else if (any_context_stopping || npMatching2ThreadState == NP_SIGNIN_STATUS_STOPPING)
	//     *timeout = 1000000;
	// else
	//     *timeout = 0; // infinite wait

	PSPPointer<u32> result_bits = PSPPointer<u32>::Create(npMatching2Result);
	int ret = hleCall(ThreadManForUser, int, sceKernelWaitEventFlag, npMatching2EventID, 0xffffffff, PspEventFlagWaitTypes::PSP_EVENT_WAITANY, result_bits.ptr, ((*timeout == 0)? 0 : timeout.ptr) /* Infinite, or Timeout */);
	// int ret = sceKernelWaitEventFlag(npMatching2EventID, 0xffffffff, PspEventFlagWaitTypes::PSP_EVENT_WAITANY, result_bits.ptr, ((*timeout == 0)? 0 : timeout.ptr) /* Infinite, or Timeout */);
	if ((ret != SCE_KERNEL_ERROR_WAIT_TIMEOUT & ret >> 0x1f) != 0)
		return;

	// Check socket read/write
	// sceNetInetSelect()
	// npServer->PollResponses();

	// Set the next timeout to 100ms
	// if (max_fd > 0)
	//      fds_pending = (read_fds[0] != 0 || write_fds[0] != 0);

	// Whatever woke us is delivered by the next pass, at the top.

	// std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);

	// for each active context
		// for each connected member 0 - 14
		// 0x5b SendRoomRequestData
		// 0x5c ReadRoomRequestData

		// is context stopping? set timeout to 1s
		// if (any_context_stopping && npMatching2ThreadState == NP_SIGNIN_STATUS_STOPPING)
		//     __Np2Shutdown();
		//     stop SceNpMatching2Thread

	hleNoLogVoid();
}

// The type byte each request carries in its id: what each call passes to CreateRequestHandler
// (np_matching2.prx 0x6a78), which hands it on to 0x19aec. The firmware's own requests use 2
// (0x1e1e8), 0xb (0x16fac) and 0x18 (0x69a8).
static u8 NpMatching2RequestType(SceNpMatching2Event event) {
	switch (event) {
	case SCE_NP_MATCHING2_REQUEST_EVENT_GetServerInfo: return 0x01; // 0x4694
	case SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList: return 0x03; // 0x587c
	case SCE_NP_MATCHING2_REQUEST_EVENT_SetUserInfo: return 0x04; // 0x5918
	case SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList: return 0x05; // 0x59cc
	case SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList: return 0x06; // 0x5a80
	case SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal: return 0x07; // 0x5b88
	case SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList: return 0x08; // 0x5dd8
	case SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom: return 0x09; // 0x5ed8
	case SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom: return 0x0a; // 0x5fac
	case SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom: return 0x0c; // 0x6080
	case SCE_NP_MATCHING2_REQUEST_EVENT_GrantRoomOwner: return 0x0d; // 0x47ec
	case SCE_NP_MATCHING2_REQUEST_EVENT_KickoutRoomMember: return 0x0e; // 0x4960
	case SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom: return 0x0f; // 0x6140
	case SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomChatMessage: return 0x10; // 0x6258
	case SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomMessage: return 0x11; // 0x630c
	case SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal: return 0x12; // 0x63cc
	case SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal: return 0x13; // 0x6480
	case SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal: return 0x14; // 0x6588
	case SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal: return 0x15; // 0x663c
	case SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternalList: return 0x16; // 0x674c
	case SCE_NP_MATCHING2_REQUEST_EVENT_SetSignalingOptParam: return 0x17; // 0x5c3c
	default:
		WARN_LOG(Log::sceNp2, "No firmware request type known for event 0x%04x", event);
		return 0;
	}
}

// np_matching2.prx 0x19aec: (appReqId << 16) | (type << 8) | seq. The appReqId is the request's
// own (PixelJunk Monsters works out which request a reply is for from it and nothing else).
static SceNpMatching2RequestId NpMatching2MakeRequestId(u16 appReqId, u8 type) {
	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
	const u8 seq = npMatching2RequestSeq;
	npMatching2RequestSeq = seq + 1 == 0xFF ? 1 : seq + 1;
	return ((u32)appReqId << 16) | ((u32)type << 8) | seq;
}

/* Generate a Request Id for various callbacks
 * @param app_req value derrived from AppRequestID
 * @return u32 System RequestID
 * @note An id repeats once the firmware's one-byte sequence wraps (254 requests later), as on hardware
 * @note Request ID of 0 is handled as an aborted request
 * @note app_req should be overwritten whenever supplied
 */
SceNpMatching2RequestId GenerateRequestId(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId app_req, u16 appReqId, SceNpMatching2Event event) {
	auto context = ctx.find(ctxId);
	// Matching context
	if (context != ctx.end()) {
		SceNpMatching2RequestId reqId = NpMatching2MakeRequestId(appReqId, NpMatching2RequestType(event));
		std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
		if (npMatching2Handlers.find(reqId) != npMatching2Handlers.end())
			WARN_LOG(Log::sceNp2, "Request id %08x is reused while its earlier request is still waiting", reqId);
		return reqId;
	}
	// No matching context
	SceNpMatching2RequestId request_id = app_req + 1;
	while (request_id == 0 || npMatching2Handlers.find(request_id) != npMatching2Handlers.end())
		request_id++;
	return request_id;
}

/* Temporary Context Grabber
*  - Functions that need this should probably use the relavant System Call
*/ 
std::optional<std::map<SceNpMatching2ContextId, std::unique_ptr<NpMatching2Context>>::iterator> GetDefaultContext(SceNpMatching2EventType event_type) {
	auto def = defaultOptParams.find(event_type);
	if (def == defaultOptParams.end()) {
		ERROR_LOG(Log::sceNp2, "Default event handler not Found");
		return std::nullopt;
	}
	auto _context = ctx.find(def->second.ctx_id);
	if (_context == ctx.end()) {
		ERROR_LOG(Log::sceNp2, "Matching Context not Found for Event");
		return std::nullopt;
	}
	return _context;
}

// How long a request waits for its answer (np_matching2.prx 0x19aec): what its own options
// say, else what the default options say, else 30 seconds.
static const u32 NP_MATCHING2_REQUEST_TIMEOUT_US = 30000000;
static u64 NpMatching2RequestDeadline(u32 ownTimeoutUs) {
	u32 timeoutUs = ownTimeoutUs;
	if (timeoutUs == 0) {
		if (auto def = defaultOptParams.find(SCE_NP_MATCHING2_REQUEST_EVENT); def != defaultOptParams.end())
			timeoutUs = def->second.timeout_us;
	}
	if (timeoutUs == 0)
		timeoutUs = NP_MATCHING2_REQUEST_TIMEOUT_US;
	return CoreTiming::GetGlobalTimeUs() + timeoutUs;
}

// The worker's pass over what is waiting (0x1e444): a request past its time is answered with
// its own event, 0x80550c14 and no data, and is gone.
static void NpMatching2SweepTimeouts() {
	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
	const u64 now = CoreTiming::GetGlobalTimeUs();
	std::vector<SceNpMatching2RequestId> late;
	for (const auto &[reqId, handler] : npMatching2Handlers) {
		if (handler.event_type == SCE_NP_MATCHING2_REQUEST_EVENT && handler.deadline_us != 0 && now >= handler.deadline_us)
			late.push_back(reqId);
	}
	for (SceNpMatching2RequestId reqId : late) {
		auto it = npMatching2Handlers.find(reqId);
		if (it == npMatching2Handlers.end())
			continue;
		WARN_LOG(Log::sceNp2, "Request %08x (event 0x%04x) was not answered in time", reqId, it->second.event);
		notifyRequestHandler(it->second.ctx_id, reqId, it->second.event, 0x80550c14, 0);
	}
}

/* Generate a request_id based callback handler for async processing returns
 * @param optParam Contains Callback / Args to be supplied to matching notifications
 * @param assignedReqIdPtr Default Request_Id used when registration errors
 * @param event_type PS3Matching2RequestEvent Event
 * @return u32 System Generated RequestID
 * @note This WILL advance the request_id if it doesn't fail
 */
SceNpMatching2RequestId RegisterNpMatching2Handler(SceNpMatching2ContextId ctxId, PSPPointer<SceNpMatching2RequestOptParam> optParamPtr, u32 assignedReqId, SceNpMatching2EventType event_type, SceNpMatching2Event event) {
	// np_matching2.prx 0x19aec and 0x1f370: a request with options of its own takes its tag from
	// them, whatever it is, and its callback too unless that is null. One without takes both
	// from the context default. Nothing checks the tag.
	if (!optParamPtr.IsValid()) {
		NOTICE_LOG(Log::sceNp2, "%s(ctx: %d, no options, event_type: %d) at %08x", __FUNCTION__, ctxId, event_type, currentMIPS->pc);
		return RegisterNpMatching2DefaultHandler(ctxId, assignedReqId, event_type, -1, event);
	}
	const SceNpMatching2RequestOptParam optParam = *optParamPtr;
	NOTICE_LOG(Log::sceNp2, "%s(ctx: %d, cb: %08x, cb_args: %08x, appReqId: %04x, event_type: %d) at %08x", __FUNCTION__, ctxId, optParam.cbFunc.ptr, optParam.cbFuncArg.ptr, optParam.appReqId, event_type, currentMIPS->pc);

	// If empty callback, check for a default callback of the same type
	if (!Memory::IsValidAddress(optParam.cbFunc.ptr)) {
		return RegisterNpMatching2DefaultHandler(ctxId, assignedReqId, event_type, optParam.appReqId, event, optParam.timeout);
	}

	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
	SceNpMatching2RequestId req_id = GenerateRequestId(ctxId, assignedReqId, optParam.appReqId, event);

	//if (!Memory::IsValidAddress(optParam.cbFunc.ptr)) {
	//	req_id = 0; // PSP2i crashes if this isn't set to abort
	//}
	NpMatching2Handler handler{};

	handler.ctx_id = ctxId; // double handle
	handler.cb.ptr = optParam.cbFunc.ptr;
	handler.cb_arg.ptr = optParam.cbFuncArg.ptr;
	handler.event_type = event_type;
	handler.event = event;
	handler.deadline_us = NpMatching2RequestDeadline(optParam.timeout);

	// 0 defines an Aborted Request
	npMatching2Handlers[req_id] = handler;
	NOTICE_LOG(Log::sceNp2, "%s(count: %d) - Added Callback FUN_%08x(%d, %d, %08x) for %s", __FUNCTION__, npMatching2Handlers.size(), handler.cb.ptr, ctxId, req_id, handler.cb_arg.ptr, EventToString(event_type).c_str());

	return req_id;
}

/* Generate a default request_id based callback handler for async processing returns
 * @param ctxId Replaced with the defaultOptParam's context id
 * @param assignedReqId Default ID to return if the request fails
 * @param event_type PS3Matching2RequestEvent Event
 * @return u32 System RequestID
 * @note This WILL advance the request_id if it doesn't fail
 */
SceNpMatching2RequestId RegisterNpMatching2DefaultHandler(SceNpMatching2ContextId& ctxId, SceNpMatching2RequestId assignedReqId, SceNpMatching2EventType event_type, int appReqId, SceNpMatching2Event event, u32 ownTimeoutUs) {
	// Check if defaultOptParams contains this eventType
	auto it = defaultOptParams.find(event_type);
	if (it == defaultOptParams.end()) {
		WARN_LOG(Log::sceNp2, "%s - No Default Callback for %s(%d, %d)", __FUNCTION__, EventToString(event_type).c_str(), ctxId, assignedReqId);
		return assignedReqId;
	}
	if (!Memory::IsValidAddress(it->second.cb.ptr)) {
		WARN_LOG(Log::sceNp2, "%s - Invalid Default Callback for %s(%d, %d)", __FUNCTION__, EventToString(event_type).c_str(), ctxId, assignedReqId);
		return assignedReqId;
	}
	WARN_LOG(Log::sceNp2, "%s - Using Default Opt Params", __FUNCTION__);

	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);

	//if (!Memory::IsValidAddress(optParam.cbFunc.ptr)) {
	//	req_id = 0; // PSP2i crashes if this isn't set to abort
	//}
	NpMatching2Handler handler = it->second;
	handler.event = event;
	handler.deadline_us = NpMatching2RequestDeadline(ownTimeoutUs);
	ctxId = it->second.ctx_id;
	// Match ctxId to the default handler's context. A request with no options of its own
	// (appReqId < 0) gets the default tag.
	SceNpMatching2RequestId req_id = GenerateRequestId(ctxId, assignedReqId, appReqId >= 0 ? (u16)appReqId : handler.app_req_id, event);

	// 0 defines an Aborted Request
	npMatching2Handlers[req_id] = handler;
	NOTICE_LOG(Log::sceNp2, "%s(count: %d) - Added Callback FUN_%08x(%d, %d, %08x) for %s", __FUNCTION__, npMatching2Handlers.size(), handler.cb, ctxId, req_id, handler.cb_arg, EventToString(event_type).c_str());

	return req_id;
}

// What GetContext (np_matching2.prx 0x31fc) says of a context id that is not in use.
static int NpMatching2ContextError(int ctxId) {
	return (ctxId < 1 || ctxId > CONTEXT_MAX_ID) ? 0x80550c05 : 0x80550c07;
}

// What the firmware asks of a room id (np_matching2.prx 0x2a74, 0x2970, 0x2ed0 and the other
// validators): a PSN room id has a server in bits 48-63, a world in bits 32-47 and a room number
// in bits 0-15, and none may be zero (0x80550cc2 otherwise). RPCN's room ids are a counter from
// 1 with no server or world in them, so only the room number is asked for here.
static bool NpMatching2RoomIdValid(SceNpMatching2RoomId roomId) {
	return roomId != 0;
}

// Every request of a context that is still waiting is answered with an error: its own event,
// no data. The callbacks still run afterwards.
static void NpMatching2FailPending(int ctxId, s32 errorCode) {
	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
	std::vector<std::pair<SceNpMatching2RequestId, SceNpMatching2Event>> waiting;
	for (const auto &[reqId, handler] : npMatching2Handlers) {
		if (handler.ctx_id == ctxId && handler.event_type == SCE_NP_MATCHING2_REQUEST_EVENT)
			waiting.emplace_back(reqId, handler.event);
	}
	for (const auto &[reqId, event] : waiting) {
		notifyRequestHandler(ctxId, reqId, event, errorCode, 0);
	}
}

void __NpMatching2ServerLost(s32 errorCode) {
	if (!npMatching2Inited || !npServer) {
		return;
	}
	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
	WARN_LOG(Log::sceNp2, "The matching server is gone (%08x): failing what waits on it and ending the rooms", errorCode);

	std::vector<std::pair<SceNpMatching2RequestId, NpMatching2Handler>> waiting;
	for (const auto &[reqId, handler] : npMatching2Handlers) {
		if (handler.event_type == SCE_NP_MATCHING2_REQUEST_EVENT)
			waiting.emplace_back(reqId, handler);
	}
	for (const auto &[reqId, handler] : waiting) {
		notifyRequestHandler(handler.ctx_id, reqId, handler.event, errorCode, 0);
	}

	for (SceNpMatching2RoomId roomId : npServer->cache.RoomIds()) {
		if (sigServer) {
			sigServer->DisconnectUsers(roomId);
		}
		NpRoomUpdateInfo gone;
		gone.roomId = roomId;
		gone.eventCause = 7;
		gone.errorCode = errorCode;
		__NpMatching2ReceiveNotification(NpNotificationType::RoomDestroyed, &gone);
	}
}

/* Thread-safe Event Processor for System Requests. Relevant arguments will be replaced.
 * @param ctxId Relevant Context to notify
 * @param reqId Matching Request ID
 * @param event u16 value to notify the system what event occurred
 * @param errorCode u32 value indicating what errors occurred
 * @param dataPtr u32 pointer to the data struct we pass back to the system
 * @note If there are any problems writing to np_memory, it may be prudent to run a thread-sanitized environment instead
 * @note errorCode 0 or SCE_NP_MATCHING2_OKAY is a clean request
 */
int notifyRequestHandler(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, SceNpMatching2Event event, s32 errorCode, u32 dataPtr) {
	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);

	// A reply for a request that is no longer there (answered, aborted, or its context stopped)
	// reaches no callback, the default one included (np_matching2.prx FUN_0001211c).
	auto pending = npMatching2Handlers.find(reqId);
	if (pending == npMatching2Handlers.end()) {
		NOTICE_LOG(Log::sceNp2, "notifyRequestHandler - no request %08x (ctxId: %d, event: 0x%04x, error: 0x%08x)", reqId, ctxId, event, errorCode);
		return 0;
	}
	const NpMatching2Handler taken = pending->second;
	npMatching2Handlers.erase(pending);
	const NpMatching2Handler *handler = &taken;

	u32 args[6];
	args[0] = ctxId;	// ContextID
	args[1] = reqId;	// RequestId || 0 indicates aborted request
	args[2] = event;	// Event
	args[3] = errorCode;// ErrorCode || 0 is OK
	args[4] = dataPtr;	// Response struct
	args[5] = 0;		// Request Arguments

	// A LeaveRoom is always reported as done, whatever became of it (np_matching2.prx 0x1f448:
	// request type 0xc has its error and data cleared before the callback).
	if (event == SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom) {
		if (errorCode != 0) {
			WARN_LOG(Log::sceNp2, "LeaveRoom %08x ended with %08x, reported to the game as done", reqId, errorCode);
		}
		args[3] = 0;
		args[4] = 0;
	}

	args[0] = handler->ctx_id;
	args[5] = handler->cb_arg.ptr;
	npMatching2Events.push_back(NpMatching2Args(*handler, reqId, 6, args, SCE_NP_MATCHING2_REQUEST_EVENT));

	NOTICE_LOG(Log::sceNp2, "notifyRequestHandler - %s_%08x(ctxId: %d, reqId: %d, event: 0x%08x, error: 0x%08x, dataPtr: 0x%08x, cbArgPtr: 0x%08x)", EventToString(SCE_NP_MATCHING2_REQUEST_EVENT).c_str(), handler->cb.ptr,
		args[0], args[1], args[2], args[3], args[4], args[5]);
	
	__NpMatching2WakeThread();
	return 0;
}

/* Thread-safe Event Processor for Room Messages. Incomplete, but functional.
 * @param roomId What room the notification triggered for
 * @param memberId The relevant source, or target of the event
 * @param event u16 value to notify the system what event occurred
 * @param dataPtr u32 pointer to the data struct we pass back to the system
 * @note If there are any problems writing to np_memory, it may be prudent to run a thread-sanitized environment instead
 */
int notifyRoomMessageHandler(SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId memberId, RPCNMatching2RequestEvent requestEvent, u32 dataPtr) {
	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);

	NpMatching2Handler* handler = nullptr;

	// Check for default handler
	if (auto def = defaultOptParams.find(SCE_NP_MATCHING2_ROOM_MSG_EVENT); def != defaultOptParams.end())
		handler = &def->second;

	u32 args[8];
	args[0] = 0;		// ContextID
	// A 64-bit argument starts on an even register, so a1 is padding and the room id is a2:a3.
	// Ace Combat: Joint Assault compares a2:a3 with its own room id and drops the event otherwise.
	args[1] = 0;
	args[2] = (u32)(room_id & 0xFFFFFFFF);	// room_id.lower
	args[3] = (u32)(room_id >> 32);			// room_id.upper
	args[4] = memberId;	// MemberID
	args[5] = requestEvent;// Event [SCE_NP_MATCHING2_ROOM_MSG_EVENT_ChatMessage / SCE_NP_MATCHING2_ROOM_MSG_EVENT_Message]
	args[6] = dataPtr;	// Message
	args[7] = 0;		// Request Arguments

	// Consume if the event handler has no callback
	if (handler == nullptr) {
		NOTICE_LOG(Log::sceNp2, "notifyRoomMessageHandler - Destroying %s_EMPTY(ctxId: %d, roomId: %llu, param_4: %d, memberId: %d, requestEvent: %d, dataPtr: %08x, cbArgPtr: %08x)", EventToString(SCE_NP_MATCHING2_ROOM_MSG_EVENT).c_str(),
			args[0], ((u64)args[2] | ((u64)args[3] << 32)), args[1], args[4], args[5], args[6], args[7]);
		return 0;
	}
	args[0] = handler->ctx_id;
	args[7] = handler->cb_arg.ptr;

	npMatching2Events.push_back(NpMatching2Args(*handler, 8, args, SCE_NP_MATCHING2_ROOM_MSG_EVENT));

	NOTICE_LOG(Log::sceNp2, "notifyRoomMessageHandler - %s_%08x(ctxId: %d, roomId: %llu, param_4: %d, memberId: %d, requestEvent: %d, dataPtr: %08x, cbArgPtr: %08x)", EventToString(SCE_NP_MATCHING2_ROOM_MSG_EVENT).c_str(), handler->cb.ptr,
		args[0], ((u64)args[2] | ((u64)args[3] << 32)), args[1], args[4], args[5], args[6], args[7]);
	
	// __NpMatching2WakeThread();
	return 0;
}

/* Thread-safe Event Processor for Room Events. Incomplete, but functional.
 * @param roomId What room the notification triggered for
 * @param memberId The relevant source, or target of the event
 * @param event u16 value to notify the system what event occurred
 * @param dataPtr u32 pointer to the data struct we pass back to the system
 * @note If there are any problems writing to np_memory, it may be prudent to run a thread-sanitized environment instead
 * @note This function seems to return a ConnectionID. This is optional, and replaces the requirement of room/member
 */
int notifyRoomEventHandler(SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId memberId, SceNpMatching2Event event, u32 dataPtr) {
	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);

	NpMatching2Handler* handler = nullptr;

	// Check for default handler
	if (auto def = defaultOptParams.find(SCE_NP_MATCHING2_ROOM_EVENT); def != defaultOptParams.end())
		handler = &def->second;

	u32 args[7];
	args[0] = 0;	// ContextID
	// The callback is (ctxId, roomId, event, data, arg). A 64-bit argument starts on an even
	// register, so a1 is padding and the room id is a2:a3; there is no member id. Ace Combat:
	// Joint Assault (0897dc60) compares a2:a3 with its own room id and drops the event
	// otherwise, and PSP2i (handleMemberJoined 08cb4028) builds a kick request's room id from them.
	args[1] = 0;
	args[2] = (u32)(room_id & 0xFFFFFFFF);	// room_id.lower
	args[3] = (u32)(room_id >> 32);			// room_id.upper
	args[4] = event;	// Event
	args[5] = dataPtr;	// ErrorCode
	args[6] = 0;		// Request Arguments

	// Consume if the event handler has no callback
	if (handler == nullptr) {
		NOTICE_LOG(Log::sceNp2, "notifyRoomEventHandler - Destroying %s_EMPTY(ctxId: %d, roomId: %llu, memberId: %d, event: %d, dataPtr: %08x, cbArgPtr: %08x)", EventToString(SCE_NP_MATCHING2_ROOM_EVENT).c_str(),
			args[0], ((u64)args[2] | ((u64)args[3] << 32)), memberId, args[4], args[5], 0);
		return 0;
	}

	args[0] = handler->ctx_id;
	args[6] = handler->cb_arg.ptr;

	npMatching2Events.push_back(NpMatching2Args(*handler, 7, args, SCE_NP_MATCHING2_ROOM_EVENT));

	NOTICE_LOG(Log::sceNp2, "notifyRoomEventHandler - %s_%08x(ctxId: %d, roomId: %llu, memberId: %d, event: %d, dataPtr: %08x, cbArgPtr: %08x)", EventToString(SCE_NP_MATCHING2_ROOM_EVENT).c_str(), handler->cb.ptr,
		args[0], ((u64)args[2] | ((u64)args[3] << 32)), memberId, args[4], args[5], args[6]);

	// __NpMatching2WakeThread();
	return 0;
}

/* Thread-safe Event Processor for Room Events. Incomplete, but functional.
 * @param roomId What room the notification triggered for
 * @param conn_id A key matching a room/member combination, usually ignored or set to 0 
 * @param memberId The relevant source, or target of the event
 * @param event u16 value to notify the system what event occurred
 * @param errorCode u32 value indicating what system error occurred
 * @note If there are any problems writing to np_memory, it may be prudent to run a thread-sanitized environment instead
 * @note This function seems to return a ConnectionID. This is optional, and replaces the requirement of room/member
 */
int notifySignalingHandler(SceNpMatching2RoomId room_id, SceNpMatching2RoomMemberId memberId, u32 conn_state, SceNpMatching2Event event, s32 errorCode) {
	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);

	NpMatching2Handler* handler = nullptr;

	// Check for default handler
	if (auto def = defaultOptParams.find(SCE_NP_MATCHING2_SIGNALING_EVENT); def != defaultOptParams.end())
		handler = &def->second;

	// Verified against np_matching2.prx (InvokeAsyncCallbacks @ 0x1f5d4): the firmware
	// invokes the signaling callback as
	//   cb(ctxId, ctxPtr, roomId.lo, roomId.hi, peerMemberId, event, errorCode, cbArg)
	// i.e. a1 is the internal context POINTER (not roomId, and there is no conn_state
	// argument - that was a misread). roomId is the 64-bit id split across a2/a3.
	// The old layout was shifted one slot low, so games read roomId.upper (0) as
	// roomId.lower and printed roomID=0.
	u32 args[8];
	args[0] = 0;			// ContextID
	args[1] = 0;			// a1: internal context pointer - games read their own ctx from cbArg, so 0 is safe
	args[2] = (u32)(room_id & 0xFFFFFFFF);	// room_id.lower
	args[3] = (u32)(room_id >> 32);			// room_id.upper
	args[4] = memberId;		// stack: peerMemberId (u16)
	args[5] = event;		// stack: event (u16)
	args[6] = errorCode;	// stack: errorCode
	args[7] = 0;			// stack: cbArg (set to handler->cb_arg.ptr below)

	// Consume if the event handler has no callback
	if (handler == nullptr) {
		NOTICE_LOG(Log::sceNp2, "notifySignalingHandler - Destroying %s_EMPTY(ctxId: %d, roomId: %llu, memberId: %d, event: 0x%04x, errorCode: 0x%08x, cbArgPtr: 0x%08x)", EventToString(SCE_NP_MATCHING2_SIGNALING_EVENT).c_str(),
			args[0], ((u64)args[2] | ((u64)args[3] << 32)), args[4], args[5], args[6], args[7]);
		return 0;
	}

	args[0] = handler->ctx_id;
	args[7] = handler->cb_arg.ptr;

	NOTICE_LOG(Log::sceNp2, "notifySignalingHandler - %s_%08x(ctxId: %d, ctxPtr: %08x, roomId: %llu, memberId: %d, event: 0x%04x, errorCode: 0x%08x, cbArgPtr: 0x%08x)", EventToString(SCE_NP_MATCHING2_SIGNALING_EVENT).c_str(), handler->cb.ptr,
		args[0], args[1], ((u64)args[2] | ((u64)args[3] << 32)), args[4], args[5], args[6], args[7]);

	npMatching2Events.push_back(NpMatching2Args(*handler, 8, args, SCE_NP_MATCHING2_SIGNALING_EVENT));

	// if (Memory::IsValidAddress(handler->cb.ptr))
		// hleEnqueueCall(handler->cb.ptr, 8, args);

	__NpMatching2WakeThread();
	return 0;
}

// What the firmware asks of a member id (np_matching2.prx 0x2b80, 0x27b4): a slot from 1 to 64
// in the upper bits and a non-zero low nibble, 0x80550ca9 otherwise. RPCN gives the first
// member of a slot a low nibble of 0 (room_manager.rs occupy_slot: 0x10 for the creator), so
// only 0 is turned away.
static bool NpMatching2MemberIdValid(u32 memberId) {
	return (memberId & 0xffff) != 0;
}

// The two things CreateRequestHandler (np_matching2.prx 0x6a78) wants before a request exists:
// the context (GetContext 0x31fc), and that it has been started.
static int NpMatching2RequestContext(int ctxId) {
	auto context = ctx.find(ctxId);
	if (context == ctx.end()) {
		return NpMatching2ContextError(ctxId);
	}
	if (!context->second->started.load() || !npServer) {
		return 0x80550c09;
	}
	return 0;
}

// ---- The validators (np_matching2.prx 0x2058-0x2ed0) ----
// Each public entry runs its own before anything else is looked at, and what it returns is the
// call's return value: no request is made, no id is assigned and no callback runs.
// 0x80550c04 is a bad argument, 0x80550cc2 a bad room id, 0x80550cc5 an attribute id the field
// does not take, 0x80550ccc an attribute that is too large.

static bool NpRequestReadable(u32 req, u32 size) {
	return req != 0 && Memory::IsValidRange(req, size);
}

// An array of SceNpMatching2BinAttr (0xc bytes: id, pointer at +4, size at +8).
static int NpValidateBinAttrs(u32 ptr, u32 num, u16 idMin, u16 idMax, u32 maxSize) {
	if (ptr == 0) {
		return 0;
	}
	for (u32 i = 0; i < num; i++) {
		const u32 at = ptr + i * 0xc;
		if (!Memory::IsValidRange(at, 0xc)) {
			return 0x80550c04;
		}
		const u16 id = Memory::ReadUnchecked_U16(at);
		if (id < idMin || id > idMax) {
			return 0x80550cc5;
		}
		if (maxSize != 0 && Memory::ReadUnchecked_U32(at + 8) > maxSize) {
			return 0x80550ccc;
		}
	}
	return 0;
}

// The one member attribute a joiner may bring (0x2058, 0x23f0): its size is looked at before its id.
static int NpValidateMemberBinAttr(u32 ptr, u32 num) {
	if (num >= 2) {
		return 0x80550c04;
	}
	if (ptr == 0) {
		return 0;
	}
	if (!Memory::IsValidRange(ptr, 0xc)) {
		return 0x80550c04;
	}
	if (Memory::ReadUnchecked_U32(ptr + 8) > 0x40) {
		return 0x80550ccc;
	}
	if (Memory::ReadUnchecked_U16(ptr) != SCE_NP_MATCHING2_ROOMMEMBER_BIN_ATTR_INTERNAL_1_ID) {
		return 0x80550cc5;
	}
	return 0;
}

// 0x23b8.
static int NpValidateSearchRoom(u32 req) {
	if (!NpRequestReadable(req, sizeof(SceNpMatching2SearchRoomRequest))) {
		return 0x80550c04;
	}
	if (Memory::ReadUnchecked_U32(req + 4) == 0) {
		return 0x80550cc8;
	}
	// rangeFilter.max: 20 rooms at most.
	if (Memory::ReadUnchecked_U32(req + 0x14) > 20) {
		return 0x80550cc9;
	}
	return 0;
}

// 0x2058.
static int NpValidateCreateJoinRoom(u32 req) {
	if (!NpRequestReadable(req, sizeof(SceNpMatching2CreateJoinRoomRequest))) {
		return 0x80550c04;
	}
	if (Memory::ReadUnchecked_U32(req + 0x10) - 1 >= 0x40) {
		return 0x80550cc7;
	}
	if (Memory::ReadUnchecked_U32(req) == 0) {
		return 0x80550c04;
	}
	u32 num = Memory::ReadUnchecked_U32(req + 0x1c);
	if (num >= 3) {
		return 0x80550c04;
	}
	if (int err = NpValidateBinAttrs(Memory::ReadUnchecked_U32(req + 0x18), num, 0x57, 0x58, 0x100)) {
		return err;
	}
	num = Memory::ReadUnchecked_U32(req + 0x24);
	if (num >= 9) {
		return 0x80550c04;
	}
	// SceNpMatching2IntAttr is 8 bytes, the id first.
	if (const u32 ints = Memory::ReadUnchecked_U32(req + 0x20); ints != 0) {
		for (u32 i = 0; i < num; i++) {
			if (!Memory::IsValidRange(ints + i * 8, 8)) {
				return 0x80550c04;
			}
			const u16 id = Memory::ReadUnchecked_U16(ints + i * 8);
			if (id < 0x4c || id > 0x53) {
				return 0x80550cc5;
			}
		}
	}
	num = Memory::ReadUnchecked_U32(req + 0x2c);
	if (num >= 2) {
		return 0x80550c04;
	}
	if (int err = NpValidateBinAttrs(Memory::ReadUnchecked_U32(req + 0x28), num, 0x54, 0x54, 0x40)) {
		return err;
	}
	num = Memory::ReadUnchecked_U32(req + 0x34);
	if (num >= 3) {
		return 0x80550c04;
	}
	if (int err = NpValidateBinAttrs(Memory::ReadUnchecked_U32(req + 0x30), num, 0x55, 0x56, 0x100)) {
		return err;
	}
	if (int err = NpValidateMemberBinAttr(Memory::ReadUnchecked_U32(req + 0x5c), Memory::ReadUnchecked_U32(req + 0x60))) {
		return err;
	}
	// allowedUser and blockedUser: 100 each.
	if (Memory::ReadUnchecked_U32(req + 0x4c) > 100 || Memory::ReadUnchecked_U32(req + 0x54) > 100) {
		return 0x80550c04;
	}
	return 0;
}

// 0x23f0.
static int NpValidateJoinRoom(u32 req) {
	if (!NpRequestReadable(req, sizeof(SceNpMatching2JoinRoomRequest))) {
		return 0x80550c04;
	}
	if (!NpMatching2RoomIdValid(Memory::ReadUnchecked_U64(req))) {
		return 0x80550cc2;
	}
	return NpValidateMemberBinAttr(Memory::ReadUnchecked_U32(req + 0x10), Memory::ReadUnchecked_U32(req + 0x14));
}

// The requests that are checked for a room id and no more: LeaveRoom 0x24a4, GetRoomDataInternal
// 0x250c, SetRoomDataExternal 0x274c, SetSignalingOptParam 0x262c.
static int NpValidateRoomRequest(u32 req, u32 size) {
	if (!NpRequestReadable(req, size)) {
		return 0x80550c04;
	}
	if (!NpMatching2RoomIdValid(Memory::ReadUnchecked_U64(req))) {
		return 0x80550cc2;
	}
	return 0;
}

// 0x2694: 20 room ids at most.
static int NpValidateGetRoomDataExternalList(u32 req) {
	if (!NpRequestReadable(req, sizeof(SceNpMatching2GetRoomDataExternalListRequest))) {
		return 0x80550c04;
	}
	const u32 ids = Memory::ReadUnchecked_U32(req);
	const u32 num = Memory::ReadUnchecked_U32(req + 4);
	if (ids == 0 || num == 0) {
		return 0x80550cc2;
	}
	if (num > 20) {
		return 0x80550c04;
	}
	for (u32 i = 0; i < num; i++) {
		if (!Memory::IsValidRange(ids + i * 8, 8) || !NpMatching2RoomIdValid(Memory::ReadUnchecked_U64(ids + i * 8))) {
			return 0x80550cc2;
		}
	}
	return 0;
}

// 0x2574: the room's two internal attributes and no others. Their sizes are left to the server.
static int NpValidateSetRoomDataInternal(u32 req) {
	if (int err = NpValidateRoomRequest(req, sizeof(SceNpMatching2SetRoomDataInternalRequest))) {
		return err;
	}
	const s32 num = (s32)Memory::ReadUnchecked_U32(req + 0x14);
	return NpValidateBinAttrs(Memory::ReadUnchecked_U32(req + 0x10), num > 0 ? (u32)num : 0, 0x57, 0x58, 0);
}

// 0x2844: there has to be a team or an attribute to set, and the attribute is the member's one.
static int NpValidateSetRoomMemberDataInternal(u32 req) {
	if (int err = NpValidateRoomRequest(req, sizeof(SceNpMatching2SetRoomMemberDataInternalRequest))) {
		return err;
	}
	const u32 attrs = Memory::ReadUnchecked_U32(req + 0x18);
	if (Memory::ReadUnchecked_U8(req + 0xa) == 0 && (attrs == 0 || Memory::ReadUnchecked_U32(req + 0x1c) == 0)) {
		return 0x80550c04;
	}
	if (attrs != 0 && (!Memory::IsValidRange(attrs, 0xc) || Memory::ReadUnchecked_U16(attrs) != SCE_NP_MATCHING2_ROOMMEMBER_BIN_ATTR_INTERNAL_1_ID)) {
		return 0x80550cc5;
	}
	return 0;
}

// 0x27b4.
static int NpValidateGetRoomMemberDataInternal(u32 req) {
	if (int err = NpValidateRoomRequest(req, sizeof(SceNpMatching2GetRoomMemberDataInternalRequest))) {
		return err;
	}
	if (!NpMatching2MemberIdValid(Memory::ReadUnchecked_U16(req + 8))) {
		return 0x80550ca9;
	}
	return 0;
}

// 0x28f4: the word at +0x10 is 0 or 1 (0x80550cc6, the code a bad sort method gets), and it is
// looked at before the room id.
static int NpValidateGetRoomMemberDataInternalList(u32 req) {
	if (!NpRequestReadable(req, sizeof(SceNpMatching2GetRoomMemberDataInternalListRequest))) {
		return 0x80550c04;
	}
	if (Memory::ReadUnchecked_U32(req + 0x10) >= 2) {
		return 0x80550cc6;
	}
	if (!NpMatching2RoomIdValid(Memory::ReadUnchecked_U64(req))) {
		return 0x80550cc2;
	}
	return 0;
}

// GrantRoomOwner 0x2b80 and KickoutRoomMember 0x2adc: the room, the member at +8, and for a kick
// the block flag at +0xa (0 or 1).
static int NpValidateMemberTarget(u32 req, bool kick) {
	if (int err = NpValidateRoomRequest(req, 0x20)) {
		return err;
	}
	if (!NpMatching2MemberIdValid(Memory::ReadUnchecked_U16(req + 8))) {
		return 0x80550ca9;
	}
	if (kick && Memory::ReadUnchecked_U8(req + 0xa) >= 2) {
		return 0x80550cc4;
	}
	return 0;
}

// What both do next (0x47ec, 0x4960): the context, the room among those the context is in
// (0x1bbf0), and that the member is not the caller.
static int NpMatching2MemberTargetCheck(int ctxId, u32 req) {
	if (int err = NpMatching2RequestContext(ctxId)) {
		return err;
	}
	const SceNpMatching2RoomId roomId = Memory::ReadUnchecked_U64(req);
	if (!npServer->cache.Exists(roomId)) {
		return 0x80550caa;
	}
	if (Memory::ReadUnchecked_U16(req + 8) == npServer->cache.GetMemberId(roomId, *NpGetNpId())) {
		return 0x80550cca;
	}
	return 0;
}

static inline u32 AllocUser(u32 size, bool fromTop, const char* name) {
	u32 addr = userMemory.Alloc(size, fromTop, name);
	if (addr == -1)
		return 0;
	return addr;
}

static inline void FreeUser(u32& addr) {
	if (addr != 0)
		userMemory.Free(addr);
	addr = 0;
}

int _sceNetMemset(int poolSize) {

	if (poolSize == 0) {
		return hleLogError(Log::sceNp2, SCE_KERNEL_ERROR_ILLEGAL_MEMSIZE, "invalid pool size");
	}

	npPoolAddr = AllocUser(poolSize, false, "np2pool");
	if (npPoolAddr == 0)
		return hleLogError(Log::sceNp2, SCE_KERNEL_ERROR_NO_MEMORY, "unable to allocate pool");
	
	np_memory.Init(npPoolAddr, poolSize, false);

	npMatching2MemStat.npMemSize = poolSize - 0x20;
	npMatching2MemStat.npMaxMemSize = 0x4050; // Dummy maximum foot print
	npMatching2MemStat.npFreeMemSize = npMatching2MemStat.npMemSize;

	return 0;
}

int StartNpMatching2Thread(int threadStackSize, int threadPriority) {
	if (threadPriority < 0x08 || threadPriority > 0x77)
		return hleLogError(Log::sceNp2, SCE_KERNEL_ERROR_ILLEGAL_PRIORITY, "invalid init thread priority");

	// Create Event Flag
	npMatching2EventID = hleCall(ThreadManForUser, int, sceKernelCreateEventFlag,"SceNpMatching2", 0, 0, 0);
	u32 s = sizeof(u32); npMatching2Result = np_memory.Alloc(s);

	int ret = __KernelCreateThread("SceNpMatching2", __KernelGetCurThreadModuleId(), npMatching2ThreadHackAddr, threadPriority, threadStackSize, PSP_THREAD_ATTR_USER, 0, true);
	if (ret < 0) {
		_assert_msg_(npMatching2ThreadID > 0, "Invalid npMatching2ThreadID: %s (%08X)", KernelErrorToString(npMatching2ThreadID), npMatching2ThreadID);
		return hleLogError(Log::sceNp2, ret, "Could not start Matching2 Thread");
	}
	npMatching2ThreadID = ret;

	ret = __KernelStartThread(npMatching2ThreadID, 0, 0);
	if (ret < 0)
		return hleLogError(Log::sceNet, ret, "Could not start Matching2 Thread");

	if (!npAuthServer)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, "Not signed in.");

	// On RPCN this agent shares the connection the sign-in dialog logged in on. A second login
	// would make the server forget our UDP address, and nothing reconnects a lost session:
	// the player has to sign in again.
	npServer = npAuthServer->CreateAgent();

	if (npAuthServer->GetAuthType() == net::NPAgentType::RPCN && !npServer->IsConnected())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, "RPCN session is not signed in.");

	return SCE_NP_MATCHING2_OKAY;
}

int NP2Init(int poolSize, int threadStackSize, int threadPriority) {
	int ret = _sceNetMemset(poolSize);
	if (ret < 0)
		return hleLogError(Log::sceNp2, ret, "Unable to Allocate Pool");

	// ret = sceKernelQueryMemoryInfo();
	// vplUid = sceKernelCreateVpl("SceNet", npMatching2MemStat.npMemSize, 0x0, poolSize, 0x0);
	hleCall(SysMemUserForUser, int, sceKernelGetCompiledSdkVersion); // return value ignored here?
	// Initializes some memory                                     
    // UNK_088322d0 = 1;
    // UNK_088322b4 = 2;
    // UNK_088322b8 = 8;
    // UNK_088322c8 = 2;
    // UNK_088322bc = 1;
    // UNK_088322c0 = 2;
    // UNK_088322c4 = 1;
    // UNK_088322cc = 1;
	// Checks and initializes some sceSsl configurations; loading certs?
	u32 alloc = sizeof(u32);
	timeout = PSPPointer<u32>::Create(np_memory.Alloc(alloc));

	__Np2ResetContext();

	return StartNpMatching2Thread(threadStackSize, threadPriority);
}
/* Initialization
 * @note This is triggered when any game requires the functions from NpMatching2
 * @note Triggers EndContext for cleanup with any error return
 * @note PSP sets 131072, 40, 16384, 40
 */
static int sceNpMatching2Init(int poolSize, int matchingPriority, int threadStackSize, int signalingPriority)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %d, %d, %d) at %08x", __FUNCTION__, poolSize, matchingPriority, threadStackSize, signalingPriority, currentMIPS->pc);

	int ret = 0x80550ccb; // default return
	int threadStack = -1;

	if (0x37ff < threadStackSize) {
		threadStack = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
		ret = SCE_NP_ERROR_INVALID_THREAD;
		if (0xfdf >= threadStack)
			return hleLogError(Log::sceNp2, ret, "Invalid Thread Stack?");

		ret = SCE_NP_MATCHING2_ERROR_ALREADY_INITIALIZED;
		if (npMatching2Inited)
			return hleLogError(Log::sceNp2, ret, "Already initialized");
		
		// RPCS3 has only 1 connection perpetually active
		//  As such, it has additional functions in sceNp that
		//  trigger signaling to start, and P2P connect requests
		
		if ((ret = NP2Init(poolSize, threadStackSize, matchingPriority)) < 0)
			return hleLogError(Log::sceNp2, ret, "Unable to Initialize Matching2");

		if (!sigServer || (ret = sceNpSignalingInit(0x2000, signalingPriority)) < 0)
			return hleLogError(Log::sceNet, ret, "Could not initialize UPnP Signaling system");

		npMatching2Inited = true; ret = 0;
		return SCE_NP_MATCHING2_OKAY;
	}
	//EndContext_08807d3c()
	return hleLogError(Log::sceNp2, ret, "Invalid Affinity?");
}

/* Initialization
 * @note This is triggered when any game no longer requires this module or it's functions
 */
static int sceNpMatching2Term()
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s() at %08x", __FUNCTION__, currentMIPS->pc);

	// np_matching2.prx 0x8b8.
	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v) {
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");
	}

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// Not only while connected: the agent disconnects itself on an error.
	if (npServer) {
		// sigServer->stop("NpMatching2 Terminating");
		sceNpSignalingStop();
		sceNpSignalingTerm();
		npServer->Disconnect();

		// sigServer->initialized = false;
	}

	// The firmware's worker does not exit while a context is left, and each of its passes
	// answers what is still waiting (np_matching2.prx 0x1dc20, 0x1e444), so a request's callback
	// has run by the time Term returns. Ours are queued for a thread that is about to be
	// stopped, so they run here instead, on the caller, once this call returns.
	// PSP2i depends on it: it leaves, stops, destroys and terminates in one go when it unloads
	// NP, and only its LeaveRoom callback clears the flag that says it is leaving (leaveRoomCb
	// 08cb4c88). Without the callback every room it joined afterwards was "not room" to it, the
	// owner's address was never stored, and joining a party connected it to itself.
	{
		std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
		std::vector<SceNpMatching2ContextId> ids;
		for (const auto &[id, context] : ctx)
			ids.push_back(id);
		for (SceNpMatching2ContextId id : ids)
			NpMatching2FailPending(id, 0x80550c18);

		int delivered = 0;
		for (const auto &event : npMatching2Events) {
			if (event.handler.event_type != SCE_NP_MATCHING2_REQUEST_EVENT || !Memory::IsValidAddress(event.handler.cb.ptr))
				continue;
			NOTICE_LOG(Log::sceNp2, "SceNpMatching2RequestCallback before Term - %08x(ctxId: %d, reqId: %08x, event: 0x%04x, error: %08x)", event.handler.cb.ptr, event.args[0], event.args[1], event.args[2], event.args[3]);
			hleEnqueueCall(event.handler.cb.ptr, event.argc, event.args);
			delivered++;
		}
		if (delivered != 0)
			INFO_LOG(Log::sceNp2, "%d request callbacks run before Term returns", delivered);
	}

	// if (npMatching2ThreadID != 0)
		// __KernelStopThread(npMatching2ThreadID, SCE_KERNEL_ERROR_THREAD_TERMINATED, "P2P Thread stopped");
	if (npMatching2ThreadID > 0) {
		__KernelStopThread(npMatching2ThreadID, SCE_KERNEL_ERROR_THREAD_TERMINATED, "P2P Thread stopped");
		__KernelDeleteThread(npMatching2ThreadID, SCE_KERNEL_ERROR_THREAD_TERMINATED, "P2P Thread deleted");
		npMatching2ThreadID = 0;
	}
	npMatching2Inited = false;
	// Every context goes with the library (NpMatching2Term destroys each).
	ctx.clear();
	defaultOptParams.clear();
	npMatching2Handlers.clear();
	npMatching2Events.clear();

	FreeUser(npPoolAddr);

	return SCE_NP_MATCHING2_OKAY;
}

/* Create Context
 * @param communicationIdPtr Pointer to a SceNpCommunicationId containing the PSN Title and Number
 * @param passPhrasePtr Some crypto key used for communicating with the NP Matching Servers?
 * @param ctxIdPtr A pointer containing the Unique Context ID generated by this request
 * @param optionFlags Flags indicating if the OnlineName or Avatar are used by the game
 * @note Some hints suggest this usually only supports 1-7 contexts at a time, but most games only request 1 context
 */
static int sceNpMatching2CreateContext(u32 communicationIdPtr, u32 passPhrasePtr, u32 ctxIdPtr, s32 optionFlags)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%08x[%s], %08x[%08x], %08x[%hu], %08x) at %08x", __FUNCTION__, communicationIdPtr, safe_string(Memory::GetCharPointer(communicationIdPtr)), passPhrasePtr, Memory::ReadUnchecked_U32(passPhrasePtr), ctxIdPtr, Memory::ReadUnchecked_U16(ctxIdPtr), optionFlags, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfaf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	if (!Memory::IsValidAddress(communicationIdPtr) || !Memory::IsValidAddress(passPhrasePtr) || !Memory::IsValidRange(ctxIdPtr, 2))
		return hleLogError(Log::sceNp2, 0x80550c04, "null argument");

	// np_matching2.prx 0x3020: seven contexts at most, and one per communication id.
	SceNpCommunicationId* titleid = (SceNpCommunicationId*)Memory::GetCharPointer(communicationIdPtr);
	if (ctx.size() >= CONTEXT_MAX_ID)
		return hleLogError(Log::sceNp2, 0x80550c05, "too many contexts");
	for (const auto &[id, existing] : ctx) {
		if (memcmp(&existing->communicationId, titleid, sizeof(SceNpCommunicationId)) == 0)
			return hleLogError(Log::sceNp2, 0x80550c06, "context %d has this communication id", id);
	}
	memcpy(&npTitleId, titleid, sizeof(SceNpCommunicationId));

	SceNpCommunicationPassphrase* passph = (SceNpCommunicationPassphrase*)Memory::GetCharPointer(passPhrasePtr);

	// It seems ctxId need to be in the range of 1 to 7 to be valid ?
	SceNpMatching2ContextId ctxId = last_ctx+1;
	if (ctxId > CONTEXT_MAX_ID)
		ctxId = 1;
	for (ctxId = 1; ctxId <= CONTEXT_MAX_ID; ctxId++) {
		if (ctx.find(ctxId) != ctx.end())
			continue;
		ctx.emplace(ctxId, std::make_unique<NpMatching2Context>(*titleid, *passph, optionFlags));

		INFO_LOG(Log::sceNp2, "%s - Context ID: %d", __FUNCTION__, ctxId);
		INFO_LOG(Log::sceNp2, "%s - Title ID: %s", __FUNCTION__, npTitleId.data);
		INFO_LOG(Log::sceNp2, "%s - Title NUM: %d", __FUNCTION__, npTitleId.num);
		//INFO_LOG(Log::sceNp2, "%s - Online ID: %s", __FUNCTION__, npid->handle.data);
		INFO_LOG(Log::sceNp2, "%s - User ID: %d", __FUNCTION__, user_id.load());
		INFO_LOG(Log::sceNp2, "%s - Login ID: %s", __FUNCTION__, g_Config.sInfraNpId.c_str());
		INFO_LOG(Log::sceNp2, "%s - Use Online ID: %s", __FUNCTION__, (ctx[ctxId]->include_onlinename ? "YES" : "NO"));
		INFO_LOG(Log::sceNp2, "%s - Online ID: %s", __FUNCTION__, online_name.data);
		INFO_LOG(Log::sceNp2, "%s - Use Avatar: %s", __FUNCTION__, (ctx[ctxId]->include_avatarurl ? "YES" : "NO"));
		INFO_LOG(Log::sceNp2, "%s - Avatar URL: %s", __FUNCTION__, avatar_url.data);
		std::string datahex;
		/*DataToHexString(npid->opt, sizeof(npid->opt), &datahex);
		INFO_LOG(Log::sceNp2, "%s - Options?: %s", __FUNCTION__, datahex.c_str());
		datahex.clear();*/
		DataToHexString(10, 0, passph->data, sizeof(passph->data), &datahex);
		INFO_LOG(Log::sceNp2, "%s - Passphrase: \n%s", __FUNCTION__, datahex.c_str());

		Memory::WriteUnchecked_U16(ctxId, ctxIdPtr);
		last_ctx = ctxId;
		// TODO: Allocate & zeroed a memory of 68 bytes where npId (36 bytes) is copied to offset 8, offset 44 = 0x00026808, offset 48 = 0
		return SCE_NP_MATCHING2_OKAY;
	}

	return hleLogError(Log::sceNp2, 0x80550c08, "Max Contexts Reached");
}

/* Start Context
 * @param ctxId Related Context to start
 * @note Some hints suggest the PSP caches the server list here
 */
static int sceNpMatching2ContextStart(int ctxId)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d) at %08x", __FUNCTION__, ctxId, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	auto ctx_it = ctx.find(ctxId);
	if (ctx_it == ctx.end())
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");

	if (ctx_it->second->started.load())
		return hleLogError(Log::sceNp2, 0x80550c08, "already started");

	// No NAT type is needed here (np_matching2.prx 0xca8 looks at none). A connection waits for
	// it in signaling, where the firmware does.
		// TODO: use sceNpGetUserProfile and check server availability using sceNpService_76867C01

	// PSN Calls this from a static URL, RPCN needs to be logged in
	if (!npAuthServer && !npServer)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE);

	int ret = SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE;
	if (npAuthServer->GetAuthType() != net::NPAgentType::RPCN || npServer->IsConnected()) {
		ret = npServer->GetServers(npTitleId);
	}

	//hleEatMicro(1000000);
	// Returning 0x805508A6 (error code inherited from sceNpService_76867C01 which check server availability) if can't check server availability (ie. Fat Princess (US) through http://static-resource.np.community.playstation.net/np/resource/psp-title/NPWR00670_00/matching/NPWR00670_00-matching.xml using User-Agent: "PS3Community-agent/1.0.0 libhttp/1.0.0")
	if (ret < 0)
		return hleLogError(Log::sceNp2, ret, "Unable to retrieve Server list");
	// The context counts as started only once its server list is in (0x5620 sets the flag after
	// 0x1cb50 succeeds), so a start that failed can be tried again.
	ctx_it->second->started.store(1, std::memory_order_release);
	return ret;
}

/* Stop Context
 * @param ctxId Related Context to stop
 */
static int sceNpMatching2ContextStop(int ctxId)
{
	WARN_LOG(Log::sceNp2, "%s(%d) at %08x", __FUNCTION__, ctxId, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// np_matching2.prx 0xd1c. The signaling side looks the context up first (0x25ee0).
	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SIGNALING_ERROR_CTX_NOT_FOUND, "no such context");

	if (!_context->second->started.load())
		return hleLogError(Log::sceNp2, 0x80550c09, "not started");

	//TODO: Stop any in-progress HTTPClient communication used on sceNpMatching2ContextStart
	_context->second->started.store(false);

	// What was still waiting is answered as cancelled (0x1f230, 0x1e444: 0x80550c18 for a
	// request already on its way to the server). The default callbacks stay as they were.
	NpMatching2FailPending(ctxId, 0x80550c18);

	return hleLogDebug(Log::sceNp2, SCE_NP_MATCHING2_OKAY);
}

/* Destroy Context
 * @param ctxId Related Context to destroy
 * @note The context is still technically valid until this is called
 */
static int sceNpMatching2DestroyContext(int ctxId)
{
	WARN_LOG(Log::sceNp2, "%s(%d) at %08x", __FUNCTION__, ctxId, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// np_matching2.prx 0xa5c, 0x4230. A context that is still started is stopped on the way.
	auto it = ctx.find(ctxId);
	if (it == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SIGNALING_ERROR_CTX_NOT_FOUND, "no such context");

	if (it->second->started.exchange(0)) {
		NpMatching2FailPending(ctxId, 0x80550c18);
	}

	{
		std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
		for (auto def = defaultOptParams.begin(); def != defaultOptParams.end(); ) {
			if (def->second.ctx_id == ctxId)
				def = defaultOptParams.erase(def);
			else
				++def;
		}
	}
	ctx.erase(it);

	return hleLogInfo(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "context destroyed");
}

static int sceNpMatching2GetMemoryStat(u32 memStatPtr)
{
	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// np_matching2.prx 0x6b4: the pool's size, the most of it ever in use, and what is free now.
	auto memStat = PSPPointer<SceNpAuthMemoryStat>::Create(memStatPtr);
	if (!memStat.IsValid())
		return hleLogError(Log::sceNp2, 0x80550101, "no output");

	*memStat = npMatching2MemStat;
	memStat.NotifyWrite("NpMatching2GetMemoryStat");

	return hleLogWarning(Log::sceNp2, SCE_NP_MATCHING2_OKAY);
}

/* Register Signaling Callback
 * @param ctxId Related Context that signaling should run on
 * @param cbFuncPtr a u32 pointer to the address the game uses to handle the response
 * @param cbArgsPtr a u32 pointer to the global struct the game uses in memory
 * @note This should register and start the SignalingHandler
 */
static int sceNpMatching2RegisterSignalingCallback(int ctxId, u32 cbFuncPtr, u32 cbArgsPtr)
{
	ERROR_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x) at %08x", __FUNCTION__, ctxId, cbFuncPtr, cbArgsPtr, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// np_matching2.prx 0x6854: nothing is registered without the context, and 0 comes back all
	// the same. PixelJunk Monsters calls this with context 0.
	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogWarning(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "no such context, nothing registered");

	// A null callback is stored like any other, which leaves the context with none.
	if (cbFuncPtr == 0) {
		std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
		defaultOptParams.erase(SCE_NP_MATCHING2_SIGNALING_EVENT);
		return hleLogInfo(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "signaling callback removed");
	}
	if (!Memory::IsValidAddress(cbFuncPtr))
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_ARGUMENT, "%s - Invalid Callback %08x", __FUNCTION__, cbFuncPtr);

	NpMatching2Handler optParam{};
	optParam.ctx_id = ctxId;
	optParam.cb.ptr = cbFuncPtr;
	optParam.cb_arg.ptr = cbArgsPtr;
	optParam.event_type = SCE_NP_MATCHING2_SIGNALING_EVENT;
	defaultOptParams[SCE_NP_MATCHING2_SIGNALING_EVENT] = optParam;

	// We should probably move most of the signaling calls to SignalingHandler
	// And, you know, rename it to sceNpMatching2Signaling

	return SCE_NP_MATCHING2_OKAY; // error returns 0x80550004
}

/* Allocates the list of server Id's to memory
 * @param serverIdsPtr Pointer to where the servers should be written
 * @param maxServerIds maximum number of servers the client can receive
 * @return Number of servers we allocated
 * @note PSP has been observed writing these in decremental order
 */
static int sceNpMatching2GetServerIdListLocal(int ctxId, u32 serverIdsPtr, u32 maxServerIds)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %d) at %08x", __FUNCTION__, ctxId, serverIdsPtr, maxServerIds, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// np_matching2.prx 0x456c: the context, then whether it is started. The ids that fit are
	// copied (none for a null pointer or no room), and the return value is how many servers the
	// context has, copied or not.
	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");

	if (!_context->second->started.load() || !npServer)
		return hleLogError(Log::sceNp2, 0x80550c09, "context not started");

	const u32 total = static_cast<u32>(npServer->servers.size());
	NOTICE_LOG(Log::sceNp2, " - Server Count: %d", total);
	if (serverIdsPtr != 0) {
		for (u32 i = 0; i < total && i < maxServerIds; i++) {
			if (!Memory::IsValidRange(serverIdsPtr + i * 2, 2)) {
				break;
			}
			NOTICE_LOG(Log::sceNp2, " - Server[%d] ID: %d", i, npServer->servers[i].id);
			Memory::WriteUnchecked_U16(npServer->servers[i].id, serverIdsPtr + i * 2);
		}
	}
	return hleLogInfo(Log::sceNp2, (int)total);
}

/* Produces information about a target server
 * @param serverIdPtr Pointer to the target Server ID
 * @param optParamPtr Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to the index of a unique callback
 * @return 0; System Errors are entirely ignored
 * @note Server will respond with relevant information and trigger the related callback
 * @note PSP2i calls this once witha reqId 0, and then once for each server allocated in sceNpMatching2GetServerIdListLocal
 */
static int sceNpMatching2GetServerInfo(int ctxId, u32 serverIdPtr, u32 optParamPtr, u32 assignedReqIdPtr) {
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x[%d], %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, serverIdPtr, Memory::ReadUnchecked_U16(serverIdPtr), optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0xe64, 0x22c0, 0x4694: all of this is refused before a request exists, so
	// no callback runs. The server has to be one of the context's (0x1d1d8).
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (!NpRequestReadable(serverIdPtr, 2)) {
		return hleLogError(Log::sceNp2, 0x80550c04, "no request");
	}
	if (Memory::ReadUnchecked_U16(serverIdPtr) == 0) {
		return hleLogError(Log::sceNp2, 0x80550cbf, "invalid server id");
	}
	if (int err = NpMatching2RequestContext(ctxId)) {
		return hleLogError(Log::sceNp2, err, "no such context, or not started");
	}
	{
		const u16 wanted = Memory::ReadUnchecked_U16(serverIdPtr);
		bool known = false;
		for (const auto &server : npServer->servers) {
			known = known || server.id == wanted;
		}
		if (!known) {
			return hleLogError(Log::sceNp2, 0x80550c0a, "server %d is not one of the context's", wanted);
		}
	}
	// The firmware takes a null pointer for the id (0x19aec). Ours needs somewhere to put it.
	if (!Memory::IsValidAddress(assignedReqIdPtr))
		return hleLogError(Log::sceNp2, 0x80550c04, "no request id pointer");

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_GetServerInfo);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetServerInfo, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	if (!Memory::IsValidAddress(serverIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetServerInfo, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_SERVER_ID), 0);
	// Server ID is a 16-bit variable according to JPCSP
	// PSP2i says this is a 16-bit request struct where only the 16-bit server id is allocated
	auto serverReq = PSPPointer<SceNpMatching2GetServerInfoRequest>::Create(serverIdPtr);
	if (serverReq.IsValid())
		print_SceNpMatching2GetServerInfoRequest(serverReq);
	//SceNpMatching2ServerId serverId = Memory::Read_U16(serverIdPtr);

	// Check server status
	//servers[serverId]->Resolve();

	SceNpMatching2ServerInfo serverInfo = npServer->GetServerInfo(serverReq);

	u32 respSize = sizeof(SceNpMatching2GetServerInfoResponse);
	auto serv_info = PSPPointer<SceNpMatching2GetServerInfoResponse>::Create(np_memory.Alloc(respSize));

	serv_info->server.id = serverInfo.id;
	serv_info->server.status = serverInfo.status;

	NOTICE_LOG(Log::sceNp2, " - Server Id: %d", serverInfo.id);
	switch (serverInfo.status) {
	case SCE_NP_MATCHING2_SERVER_STATUS_AVAILABLE: NOTICE_LOG(Log::sceNp2, " - Server Status: Available"); break;
	case SCE_NP_MATCHING2_SERVER_STATUS_UNAVAILABLE: ERROR_LOG(Log::sceNp2, " - Server Status: Unavailable"); break;
	case SCE_NP_MATCHING2_SERVER_STATUS_BUSY: ERROR_LOG(Log::sceNp2, " - Server Status: Busy"); break;
	case SCE_NP_MATCHING2_SERVER_STATUS_MAINTENANCE: ERROR_LOG(Log::sceNp2, " - Server Status: Maintenance"); break;
	}

	int ret = notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetServerInfo, SCE_NP_MATCHING2_OKAY, serv_info.ptr);
	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, serverIdPtr);
	return ret;
}

/* Allocates a list of SceNpMatching2World for information about the lobbies, parties, and existing player counts
 * @param serverIdPtr Pointer to the target Server ID
 * @param optParamPtr Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to the index of a unique callback
 * @return 0; System Errors are entirely ignored
 * @note Server will respond with relevant information and trigger the related callback
 * @note This function occurs immediately after a server has been selected
 */
static int sceNpMatching2GetWorldInfoList(int ctxId, u32 serverIdPtr, u32 optParamPtr, u32 assignedReqIdPtr) {
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x[%d], %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, serverIdPtr, Memory::ReadUnchecked_U16(serverIdPtr), optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0xf04, 0x22e4, 0x587c, 0x6a78: refused before a request exists, so no
	// callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (!NpRequestReadable(serverIdPtr, 2)) {
		return hleLogError(Log::sceNp2, 0x80550c04, "no request");
	}
	if (Memory::ReadUnchecked_U16(serverIdPtr) == 0) {
		return hleLogError(Log::sceNp2, 0x80550cbf, "invalid server id");
	}
	if (int err = NpMatching2RequestContext(ctxId)) {
		return hleLogError(Log::sceNp2, err, "no such context, or not started");
	}
	if (!Memory::IsValidAddress(assignedReqIdPtr))
		return hleLogError(Log::sceNp2, 0x80550c04, "no request id pointer");

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	if (!Memory::IsValidAddress(serverIdPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	// Server ID is a 16-bit variable according to JPCSP
	SceNpMatching2ServerId serverId = Memory::ReadUnchecked_U16(serverIdPtr);
	if (serverId == 0 || !npServer->SelectServer(serverId))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetWorldInfoList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_SERVER_ID), 0);

	INFO_LOG(Log::sceNp2, " - Selected Server ID %d", serverId);
	auto err = npServer->GetWorldInfo(ctxId, request_id, serverId, npTitleId);
	return err;
}

/* Searches for all Lobbies/Parties
 * @param reqParamPtr SceNpMatching2SearchRoomRequest Request Information
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to the index of a unique callback
 * @return 0; System Errors are entirely ignored
 * @note If the room is in an incomplete state, the client may be unable to select it for auto matching
 */
static int sceNpMatching2SearchRoom(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x176c, 0x23b8: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateSearchRoom(reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND);

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	if (!Memory::IsValidAddress(reqParamPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	const PSPPointer<SceNpMatching2SearchRoomRequest> req = PSPPointer<SceNpMatching2SearchRoomRequest>::Create(reqParamPtr);
	print_SceNpMatching2SearchRoomRequest(req);

	if (!npServer->cache.Exists(req->worldId)) {
		ERROR_LOG(Log::sceNp2, " - Invalid World ID");
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SearchRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM), 0);
	}

	int ret = npServer->SearchRoom(ctxId, request_id, req);
	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return SCE_NP_MATCHING2_OKAY;
}

/* Hosts a Lobby/Party
 * @param reqParamPtr SceNpMatching2CreateJoinRoomRequest Request Information
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param roomEventCbPtr Pointer to Callback Address for future Room Events (optional)
 * @param roomMessageCbPtr Pointer to Callback Address for future Room Messages (optional) 
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; System Errors are entirely ignored
 * @note This will officially start self-signaling
 */
static int sceNpMatching2CreateJoinRoom(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 roomEventCbPtr, u32 roomMessageCbPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, roomEventCbPtr, roomMessageCbPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x140c, 0x2058: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateCreateJoinRoom(reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end() || !npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED, "Not Initialized");

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!Memory::IsValidAddress(reqParamPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	// The room's own callbacks. One left null falls back to the context default
	// (np_matching2.prx 0x20f34: room +0x498, else context +0xcc), so it must not replace it.
	if (Memory::IsValidAddress(roomEventCbPtr) && Memory::ReadUnchecked_U32(roomEventCbPtr) != 0) {
		hleCall(sceNpMatching2, int, sceNpMatching2SetDefaultRoomEventOptParam, ctxId, roomEventCbPtr);
	}

	if (Memory::IsValidAddress(roomMessageCbPtr) && Memory::ReadUnchecked_U32(roomMessageCbPtr) != 0) {
		hleCall(sceNpMatching2, int, sceNpMatching2SetDefaultRoomMessageOptParam, ctxId, roomMessageCbPtr);
	}

	auto req = PSPPointer<SceNpMatching2CreateJoinRoomRequest>::Create(reqParamPtr);
	print_SceNpMatching2CreateJoinRoomRequest(req);

	// When a game requests world_id 0, it implies an error occurred in the game's logic
	auto world_exists = npServer->cache.Exists(req->worldId);
	if (!world_exists) {
		ERROR_LOG(Log::sceNp2, " - Invalid worldId");
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_CreateJoinRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ROOM_ID), 0);
	}

	// Password Slot Masks
	// 00 00 00 00 00 00 00 00 -> No Password
	// 00 00 00 00 00 00 00 c0 -> Password Locked
	// 00 00 00 00 00 00 00 80 -> Default Password? (Fat Princess)
	
	// Phantasy Star will set a c0 mask with a password, or nullptr for none
	// Dynasty Warriors uses the 00 Mask with a password for private games
	// Fat Princess uses 80 without a password with no option to set a password

	int ret = npServer->CreateJoinRoom(ctxId, request_id, req);

	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return SCE_NP_MATCHING2_OKAY;
}

/* Joins an existing Lobby/Party
 * @param reqParamPtr SceNpMatching2JoinRoomRequest containing relavant information required for the join process
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; System Errors are entirely ignored
 * @note This will officially start self-signaling
 */
static int sceNpMatching2JoinRoom(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 roomEventCbPtr, u32 roomMessageCbPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, roomEventCbPtr, roomMessageCbPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x14cc, 0x23f0: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateJoinRoom(reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND), 0);

	if (!Memory::IsValidAddress(reqParamPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_JoinRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	// The room's own callbacks. One left null falls back to the context default
	// (np_matching2.prx 0x20f34: room +0x498, else context +0xcc), so it must not replace it.
	if (Memory::IsValidAddress(roomEventCbPtr) && Memory::ReadUnchecked_U32(roomEventCbPtr) != 0) {
		hleCall(sceNpMatching2, int, sceNpMatching2SetDefaultRoomEventOptParam, ctxId, roomEventCbPtr);
	}

	if (Memory::IsValidAddress(roomMessageCbPtr) && Memory::ReadUnchecked_U32(roomMessageCbPtr) != 0) {
		hleCall(sceNpMatching2, int, sceNpMatching2SetDefaultRoomMessageOptParam, ctxId, roomMessageCbPtr);
	}

	auto req = PSPPointer<SceNpMatching2JoinRoomRequest>::Create(reqParamPtr);
	print_SceNpMatching2JoinRoomRequest(req);

	// FIXME: Get roomData from PSN
	int ret = npServer->JoinRoom(ctxId, request_id, req);

	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return SCE_NP_MATCHING2_OKAY;
}

/* Incomplete - Leaves the current Lobby/Party
 * @param reqParamPtr ?
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; System Errors are entirely ignored
 * @note Performs the operations in an async lambda function
 * PSP2i fails to create a party at 08ca57d8 when DAT_08ed59d4 is set to 2
 */
static int sceNpMatching2LeaveRoom(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x158c, 0x24a4: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateRoomRequest(reqParamPtr, sizeof(SceNpMatching2LeaveRoomRequest))) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND), 0);

	if (!Memory::IsValidAddress(reqParamPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_LeaveRoom, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	auto req = PSPPointer<SceNpMatching2LeaveRoomRequest>::Create(reqParamPtr);
	if (req.IsValid())
		print_SceNpMatching2LeaveRoomRequest(req);
	int ret = npServer->LeaveRoom(ctxId, request_id, req);

	// hleEatCycles(30000);
	// After returning, Fat Princess will loop for 64 times (increasing the address by 288 bytes on each loop) or until found a zero status byte (0x08BD4860 + 0x10), looking for empty/available entry to set?
	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return SCE_NP_MATCHING2_OKAY;
}

/* Incomplete - Requests attributes of a specific Lobby/Party
 * @param reqParamPtr SceNpMatching2GetRoomDataInternalRequest Request Information
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; System Errors are entirely ignored
 * @note Performs the operations in an async lambda function
 */
static int sceNpMatching2GetRoomDataInternal(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x1a94, 0x250c: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateRoomRequest(reqParamPtr, sizeof(SceNpMatching2GetRoomDataInternalRequest))) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND), 0);

	if (!Memory::IsValidAddress(reqParamPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);


	auto req = PSPPointer<SceNpMatching2GetRoomDataInternalRequest>::Create(reqParamPtr);
	if (req.IsValid())
		print_SceNpMatching2GetRoomDataInternalRequest(req);
	//Memory::Memcpy(&req, reqParamPtr, sizeof(req));

	INFO_LOG(Log::sceNp2, "SceNpMatching2GetRoomDataInternalRequest(%08X)", req.ptr);
	INFO_LOG(Log::sceNp2, " - roomId:     %d", req->roomId);
	INFO_LOG(Log::sceNp2, " - attrIdNum:  %d", req->attrIdNum);

	int ret = npServer->GetRoomDataInternal(ctxId, request_id, req);

	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return SCE_NP_MATCHING2_OKAY;
}

// Placeholder until args are found
// FIXME: Return RoomDataInternal from Cache
// Whether an attribute id is one of those asked for. None asked for selects none.
static bool NpAttrIdWanted(u32 attrIdPtr, u32 attrIdNum, u16 id) {
	for (u32 i = 0; i < attrIdNum; i++) {
		if (Memory::IsValidRange(attrIdPtr + i * 2, 2) && Memory::ReadUnchecked_U16(attrIdPtr + i * 2) == id)
			return true;
	}
	return false;
}

// The room as the library last heard of it, with no request to the server (np_matching2.prx
// 0x4adc). The members are left out. Groups and the attributes asked for go in the caller's
// buffer, and the return value is the number of bytes of it they need, written or not.
// The ninth argument is on the stack.
static int sceNpMatching2GetRoomDataInternalLocal(int ctxId, u32 unused, u32 room_id_lower, u32 room_id_upper, u32 attrIdPtr, u32 attrIdNum, u32 roomPtr, u32 bufPtr, u32 unusedReg) {
	const SceNpMatching2RoomId room_id = (u64)room_id_lower | ((u64)room_id_upper << 32);
	const u32 bufLen = Memory::ReadUnchecked_U32(currentMIPS->r[MIPS_REG_SP]);
	INFO_LOG(Log::sceNp2, "%s(%d, %016llx, %08x, %d, %08x, %08x, %d) at %08x", __FUNCTION__, ctxId, (unsigned long long)room_id, attrIdPtr, attrIdNum, roomPtr, bufPtr, bufLen, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfcf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");

	if (!_context->second->started.load() || !npServer)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND, "context not started");

	NpRoomDataInternal room;
	if (!npServer->cache.GetRoom(room_id, &room))
		return hleLogError(Log::sceNp2, 0x80550caa, "room not found");

	const u32 pad = (4 - (bufPtr & 3)) & 3;
	const u32 groupBytes = (u32)room.roomGroup.size() * sizeof(SceNpMatching2RoomGroup);
	u32 attrNum = 0, dataBytes = 0;
	for (const auto &attr : room.roomBinAttrInternal) {
		if (NpAttrIdWanted(attrIdPtr, attrIdNum, attr.data.id)) {
			attrNum++;
			dataBytes += (u32)attr.data.data.size();
		}
	}
	const u32 need = pad + groupBytes + attrNum * sizeof(SceNpMatching2RoomBinAttrInternal) + dataBytes;
	if (roomPtr == 0 || need > bufLen)
		return hleLogInfo(Log::sceNp2, (int)need, "size only");
	if (!Memory::IsValidRange(roomPtr, sizeof(SceNpMatching2RoomDataInternal)) || !Memory::IsValidRange(bufPtr, need))
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT);

	Memory::Memset(roomPtr, 0, sizeof(SceNpMatching2RoomDataInternal));
	Memory::Memset(bufPtr, 0, need);
	auto sce = PSPPointer<SceNpMatching2RoomDataInternal>::Create(roomPtr);
	sce->serverId = room.serverId;
	sce->worldId = room.worldId;
	sce->lobbyId = room.lobbyId;
	sce->roomId = room.roomId;
	sce->passwordSlotMask = room.passwordSlotMask;
	sce->maxSlot = room.maxSlot;
	sce->memberList.membersNum = (u32)room.members.size();
	sce->flagAttr = room.flagAttr;

	u32 at = bufPtr + pad;
	if (!room.roomGroup.empty()) {
		sce->roomGroup = PSPPointer<SceNpMatching2RoomGroup>::Create(at);
		sce->roomGroupNum = (u32)room.roomGroup.size();
		for (u32 i = 0; i < sce->roomGroupNum; i++) {
			NpMatching2Cache::CopyRoomGroup(room.roomGroup[i], sce->roomGroup + i);
		}
		at += groupBytes;
	}
	if (attrNum != 0) {
		sce->roomBinAttrInternal = PSPPointer<SceNpMatching2RoomBinAttrInternal>::Create(at);
		sce->roomBinAttrInternalNum = attrNum;
		u32 dataAt = at + attrNum * sizeof(SceNpMatching2RoomBinAttrInternal);
		u32 i = 0;
		for (const auto &attr : room.roomBinAttrInternal) {
			if (!NpAttrIdWanted(attrIdPtr, attrIdNum, attr.data.id))
				continue;
			auto out = sce->roomBinAttrInternal + i++;
			out->updateDate.tick = attr.updateDate;
			out->updateMemberId = attr.updateMemberId;
			out->data.id = attr.data.id;
			out->data.size = (u32)attr.data.data.size();
			out->data.ptr = PSPPointer<u8>::Create(dataAt);
			if (!attr.data.data.empty())
				Memory::MemcpyUnchecked(dataAt, attr.data.data.data(), (u32)attr.data.data.size());
			dataAt += (u32)attr.data.data.size();
		}
	}
	return hleLogInfo(Log::sceNp2, (int)need);
}

/* Similar to sceNpMatching2SetRoomDataInternal, but stores the information externally
 * @param reqParamPtr SceNpMatching2SetRoomDataExternalRequest containing External room information?
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; System Errors are entirely ignored
 * @note Performs the operations in an async lambda function
 */
static int sceNpMatching2SetRoomDataExternal(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr) {
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x1184, 0x274c: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateRoomRequest(reqParamPtr, sizeof(SceNpMatching2SetRoomDataExternalRequest))) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND), 0);

	if (!Memory::IsValidAddress(reqParamPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataExternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	auto req = PSPPointer<SceNpMatching2SetRoomDataExternalRequest>::Create(reqParamPtr);
	print_SceNpMatching2SetRoomDataExternalRequest(req);

	int ret = npServer->SetRoomDataExternal(ctxId, request_id, req);

	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	// After returning, Fat Princess will loop for 64 times (increasing the address by 288 bytes on each loop) or until found a zero status byte (0x08BD4860 + 0x10), looking for empty/available entry to set?
	return SCE_NP_MATCHING2_OKAY;
}

/* Sets the party-scope settings for a Lobby/Party
 * @param reqParamPtr SceNpMatching2SetRoomDataInternalRequest Request Information
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; System Errors are entirely ignored
 * @note Calling this function will normally reset the attributes of a room
 */
static int sceNpMatching2SetRoomDataInternal(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	ERROR_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x19f4, 0x2574: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateSetRoomDataInternal(reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND);

	if (!Memory::IsValidAddress(reqParamPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	auto req = PSPPointer<SceNpMatching2SetRoomDataInternalRequest>::Create(reqParamPtr);
	print_SceNpMatching2SetRoomDataInternalRequest(req);

	//return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomDataInternal, SCE_NP_MATCHING2_OKAY, 0);
	int ret = npServer->SetRoomDataInternal(ctxId, request_id, req);

	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return SCE_NP_MATCHING2_OKAY;
}

// What each room message waiting on its server's answer was, so the right request event is
// raised for it. Guarded by npMatching2EvtMtx.
static std::map<SceNpMatching2RequestId, NpRoomMessageKind> npRoomMessageKinds;

// Signaling sends its relayed messages through SendRoomMessage with no options (np_matching2.prx
// 0x2890c and 0x29bd0 via 0x1954), so their id is built like a game's: the default appReqId,
// type 0x11, the shared sequence. Nothing in the id marks them as the firmware's own; that is
// kept in the request object (0x19aec +0x4, origin 2), and here by NpRoomMessageKind::Signaling.
SceNpMatching2RequestId __NpMatching2SignalingRequestId() {
	return NpMatching2MakeRequestId(npMatching2DefaultAppReqId, NpMatching2RequestType(SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomMessage));
}

int __NpMatching2SendRoomMessage(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, const NpRoomMessageSend &send) {
	if (!npMatching2Inited)
		return SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED;
	if (!npServer)
		return SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND;
	if (!npServer->cache.Exists(send.roomId))
		return SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM;

	if (reqId != 0) {
		std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
		npRoomMessageKinds[reqId] = send.kind;
	}
	NpPrint(send);
	npServer->SendRoomMessage(ctxId, reqId, send);
	return SCE_NP_MATCHING2_OKAY;
}

// ---- Room notifications ----

struct NpNotificationEntry {
	// Which of the game's callbacks hears about it, and as which event.
	SceNpMatching2EventType eventType;
	u32 event;
};

// In NpNotificationType order.
static const NpNotificationEntry npNotifications[] = {
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_MemberJoined },
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_MemberLeft },
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_RoomDestroyed },
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_UpdatedRoomDataInternal },
	{ SCE_NP_MATCHING2_ROOM_EVENT, SCE_NP_MATCHING2_ROOM_EVENT_UpdatedRoomMemberDataInternal },
	{ SCE_NP_MATCHING2_ROOM_MSG_EVENT, SCE_NP_MATCHING2_ROOM_MSG_EVENT_Message },
	{ SCE_NP_MATCHING2_ROOM_MSG_EVENT, SCE_NP_MATCHING2_ROOM_MSG_EVENT_ChatMessage },
};

int __NpMatching2ReceiveNotification(NpNotificationType type, const void *object) {
	if ((size_t)type >= ARRAY_SIZE(npNotifications) || !object) {
		ERROR_LOG(Log::sceNp2, "NOTI unknown notification type %d", (int)type);
		return SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT;
	}
	const NpNotificationEntry &entry = npNotifications[(size_t)type];

	// The context the game registered for this kind of event says what it wants to be told.
	auto def = defaultOptParams.find(entry.eventType);
	if (def == defaultOptParams.end()) {
		ERROR_LOG(Log::sceNp2, "Default ROOM_EVENT handler not Found");
		return SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND;
	}
	auto context = ctx.find(def->second.ctx_id);
	if (context == ctx.end()) {
		ERROR_LOG(Log::sceNp2, "Context not Found");
		return SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND;
	}
	const bool includeOnlineName = context->second->include_onlinename;
	const bool includeAvatarUrl = context->second->include_avatarurl;

	// The room and member the event is about.
	u64 roomId = 0;
	u16 memberId = 0;
	u32 ptr = 0;
	switch (type) {
	case NpNotificationType::UserJoinedRoom:
	case NpNotificationType::UserLeftRoom:
	{
		const NpRoomMemberUpdateInfo &info = *(const NpRoomMemberUpdateInfo *)object;
		ptr = NpMatching2Cache::CopyRoomMemberUpdateInfo(info, includeOnlineName, includeAvatarUrl);
		roomId = info.roomId;
		memberId = info.roomMemberDataInternal.memberId;
		break;
	}
	case NpNotificationType::RoomDestroyed:
	{
		const NpRoomUpdateInfo &info = *(const NpRoomUpdateInfo *)object;
		ptr = NpMatching2Cache::CopyRoomUpdateInfo(info);
		roomId = info.roomId;
		break;
	}
	case NpNotificationType::UpdatedRoomDataInternal:
	{
		const NpRoomDataInternalUpdateInfo &info = *(const NpRoomDataInternalUpdateInfo *)object;
		ptr = NpMatching2Cache::CopyRoomDataInternalUpdateInfo(info, NpGetNpId(), includeOnlineName, includeAvatarUrl);
		roomId = info.roomId;
		memberId = info.newRoomDataInternal.ownerId;
		break;
	}
	case NpNotificationType::UpdatedRoomMemberDataInternal:
	{
		const NpRoomMemberDataInternalUpdateInfo &info = *(const NpRoomMemberDataInternalUpdateInfo *)object;
		ptr = NpMatching2Cache::CopyRoomMemberDataInternalUpdateInfo(info, includeOnlineName, includeAvatarUrl);
		roomId = info.roomId;
		memberId = info.newRoomMemberDataInternal.memberId;
		break;
	}
	case NpNotificationType::RoomMessageReceived:
	case NpNotificationType::RoomChatMessageReceived:
	{
		const NpRoomMessageInfo &info = *(const NpRoomMessageInfo *)object;
		ptr = NpMatching2Cache::CopyRoomMessageInfo(info, includeOnlineName, includeAvatarUrl);
		roomId = info.roomId;
		memberId = info.memberId;
		break;
	}
	default:
		break;
	}

	if (entry.eventType == SCE_NP_MATCHING2_ROOM_MSG_EVENT) {
		return notifyRoomMessageHandler(roomId, memberId, (RPCNMatching2RequestEvent)entry.event, ptr);
	}
	return notifyRoomEventHandler(roomId, memberId, (SceNpMatching2Event)entry.event, ptr);
}

u32 __NpMatching2CopyRoomData(SceNpMatching2ContextId ctxId, const NpRoomDataInternal &room) {
	auto context = ctx.find(ctxId);
	if (context == ctx.end()) {
		return 0;
	}
	auto sce = NpAlloc<SceNpMatching2RoomDataInternal>();
	NpMatching2Cache::CopyRoomData(room, sce, NpGetNpId(), context->second->include_onlinename, context->second->include_avatarurl);
	return sce.ptr;
}

int __NpMatching2RoomMessageSent(SceNpMatching2ContextId ctxId, SceNpMatching2RequestId reqId, s32 errorCode) {
	NpRoomMessageKind kind = NpRoomMessageKind::Game;
	{
		std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);
		if (auto it = npRoomMessageKinds.find(reqId); it != npRoomMessageKinds.end()) {
			kind = it->second;
			npRoomMessageKinds.erase(it);
		}
	}
	// The firmware keeps its own requests from the game the same way (_NotifyCallback_ 0x1f370).
	if (kind == NpRoomMessageKind::Signaling) {
		if (errorCode != 0)
			ERROR_LOG(Log::Signaling, "Relayed signaling message %08x failed: %08x", reqId, errorCode);
		return 0;
	}
	const SceNpMatching2Event event = kind == NpRoomMessageKind::Chat ? SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomChatMessage : SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomMessage;
	return notifyRequestHandler(ctxId, reqId, event, errorCode, 0);
}

// The request both message calls take, out of guest memory.
static bool ReadRoomMessageRequest(u32 reqParamPtr, NpRoomMessageKind kind, NpRoomMessageSend *send) {
	auto req = PSPPointer<SceNpMatching2SendRoomMessageRequest>::Create(reqParamPtr);
	if (!req.IsValid())
		return false;
	send->kind = kind;
	send->roomId = req->roomId;
	send->castType = req->castType;
	send->option = (u8)req->option;
	switch (req->castType) {
	case SCE_NP_MATCHING2_CASTTYPE_BROADCAST:
		break;
	case SCE_NP_MATCHING2_CASTTYPE_UNICAST:
		send->dst.push_back(req->dst.unicastTarget);
		break;
	case SCE_NP_MATCHING2_CASTTYPE_MULTICAST:
		if (!Memory::IsValidRange(req->dst.multicastTarget.memberId.ptr, req->dst.multicastTarget.memberIdNum * sizeof(u16)))
			return false;
		for (u32 i = 0; i < req->dst.multicastTarget.memberIdNum; i++)
			send->dst.push_back(req->dst.multicastTarget.memberId[i]);
		break;
	case SCE_NP_MATCHING2_CASTTYPE_MULTICAST_TEAM:
		send->dst.push_back(req->dst.multicastTargetTeamId);
		break;
	default:
		return false;
	}
	if (req->msgLen != 0) {
		if (!Memory::IsValidRange(req->msg.ptr, req->msgLen))
			return false;
		const u8 *msg = Memory::GetPointerUnchecked(req->msg.ptr);
		send->msg.assign(msg, msg + req->msgLen);
	}
	return true;
}

/* Sends a Chat Message to relevant players
 * @param reqParamPtr SceNpMatching2SendRoomChatMessageRequest
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; System Errors are entirely ignored
 * @note Performs the operations in an async lambda function
 */
static int sceNpMatching2SendRoomChatMessage(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	ERROR_LOG(Log::sceNp2, "UNIMPL %s(%d, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomChatMessage);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomChatMessage, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomChatMessage, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND), 0);

	if (!Memory::IsValidAddress(reqParamPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomChatMessage, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomChatMessage, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	// Chat is a request of its own on PSN. Here it rides the room message, marked as chat.
	NpRoomMessageSend send;
	if (!ReadRoomMessageRequest(reqParamPtr, NpRoomMessageKind::Chat, &send))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomChatMessage, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);
	NOTICE_LOG(Log::Matching, " - room %llu, cast %d to %d, option %02x, %d bytes: %s", (unsigned long long)send.roomId, send.castType,
		send.dst.empty() ? 0 : send.dst[0], send.option, (int)send.msg.size(), std::string(send.msg.begin(), send.msg.end()).c_str());

	int ret = __NpMatching2SendRoomMessage(ctxId, request_id, send);
	if (ret < 0)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomChatMessage, hleLogError(Log::sceNp2, ret), 0);
	return hleLogDebug(Log::sceNp2, SCE_NP_MATCHING2_OKAY);
}

/* Sets the Default Callback function for System Requests to be used when the functions optParam isn't provided
 * @param optParamPtr Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @return 0; or System Error
 * @note Few games use this, and normally rely on the optParamPtr argument for said functions instead
 */
static int sceNpMatching2SetDefaultRequestOptParam(int ctxId, u32 optParamPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x) at %08x", __FUNCTION__, ctxId, optParamPtr, currentMIPS->pc);

	// np_matching2.prx 0xb40, 0x5494.
	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	if (!Memory::IsValidRange(optParamPtr, sizeof(SceNpMatching2RequestOptParam)))
		return hleLogError(Log::sceNp2, 0x80550c04, "no options");

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");

	auto requestOptParams = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	NpMatching2Handler optParam{};
	optParam.ctx_id = ctxId;
	optParam.cb = requestOptParams->cbFunc.ptr;
	optParam.cb_arg = requestOptParams->cbFuncArg.ptr;
	optParam.event_type = SCE_NP_MATCHING2_REQUEST_EVENT;
	optParam.app_req_id = requestOptParams->appReqId;
	optParam.timeout_us = requestOptParams->timeout;
	defaultOptParams[SCE_NP_MATCHING2_REQUEST_EVENT] = optParam;
	npMatching2DefaultAppReqId = optParam.app_req_id;

	return SCE_NP_MATCHING2_OKAY;
}

/* Appears to set user-specific attributes, but is rarely used
 * @param reqParamPtr SceNpMatching2SetUserInfoRequest containing the new attributes
 * @param optParamPtr Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to the index of a unique callback
 * @return 0; System Errors are entirely ignored
 */
static int sceNpMatching2SetUserInfo(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfbf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0xfa4, 0x2308, 0x6a78: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (!NpRequestReadable(reqParamPtr, sizeof(SceNpMatching2SetUserInfoRequest))) {
		return hleLogError(Log::sceNp2, 0x80550c04, "no request");
	}
	if (Memory::ReadUnchecked_U16(reqParamPtr) == 0) {
		return hleLogError(Log::sceNp2, 0x80550cbf, "invalid server id");
	}
	if (int err = NpMatching2RequestContext(ctxId)) {
		return hleLogError(Log::sceNp2, err, "no such context, or not started");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_SetUserInfo);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetUserInfo, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND);

	if (!Memory::IsValidAddress(reqParamPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetUserInfo, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetUserInfo, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	auto req = PSPPointer<SceNpMatching2SetUserInfoRequest>::Create(reqParamPtr);
	if (req.IsValid())
		print_SceNpMatching2SetUserInfoRequest(req);

	int ret = npServer->SetUserInfo(ctxId, request_id, req);

	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return SCE_NP_MATCHING2_OKAY;
}

/* Incomplete - Appears to get user-specific attributes, but is rarely used
 * @param reqParamPtr SceNpMatching2GetUserInfoListRequest containing relevant information of a player?
 * @param optParamPtr Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to the index of a unique callback
 * @return 0; System Errors are entirely ignored
 */
static int sceNpMatching2GetUserInfoList(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "%s(%d, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfaf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x1044, 0x232c, 0x6a78: refused before a request exists, so no callback
	// runs. A user has the one attribute (0x5f).
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (!NpRequestReadable(reqParamPtr, sizeof(SceNpMatching2GetUserInfoListRequest))) {
		return hleLogError(Log::sceNp2, 0x80550c04, "no request");
	}
	if (Memory::ReadUnchecked_U16(reqParamPtr) == 0) {
		return hleLogError(Log::sceNp2, 0x80550cbf, "invalid server id");
	}
	if (Memory::ReadUnchecked_U32(reqParamPtr + 4) == 0 || Memory::ReadUnchecked_U32(reqParamPtr + 8) == 0) {
		return hleLogError(Log::sceNp2, 0x80550c04, "no NP ids");
	}
	if (const u32 attrIds = Memory::ReadUnchecked_U32(reqParamPtr + 0xc); attrIds != 0) {
		const s32 attrIdNum = (s32)Memory::ReadUnchecked_U32(reqParamPtr + 0x10);
		for (s32 i = 0; i < attrIdNum; i++) {
			if (!Memory::IsValidRange(attrIds + i * 2, 2) || Memory::ReadUnchecked_U16(attrIds + i * 2) != 0x5f) {
				return hleLogError(Log::sceNp2, 0x80550cc5, "invalid attribute id");
			}
		}
	}
	if (int err = NpMatching2RequestContext(ctxId)) {
		return hleLogError(Log::sceNp2, err, "no such context, or not started");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND);

	if (!Memory::IsValidAddress(reqParamPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	auto req = PSPPointer<SceNpMatching2GetUserInfoListRequest>::Create(reqParamPtr);
	print_SceNpMatching2GetUserInfoListRequest(req);

	// np_matching2.prx 0x232c.
	if (req->serverId == 0)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList, hleLogError(Log::sceNp2, 0x80550cbf, "invalid server id"), 0);
	if (!req->npId.IsValid() || req->npIdNum == 0)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList, hleLogError(Log::sceNp2, 0x80550c04, "no NP ids"), 0);

	NpUserInfoListRequest host;
	host.serverId = req->serverId;
	host.option = req->option;
	for (u32 i = 0; i < req->npIdNum; i++) {
		host.npIds.push_back(req->npId[i]);
	}
	if (req->attrId.IsValid()) {
		for (u32 i = 0; i < req->attrIdNum; i++) {
			// A user has the one attribute.
			if (req->attrId[i] != 0x5f)
				return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetUserInfoList, hleLogError(Log::sceNp2, 0x80550cc5, "invalid attribute id"), 0);
			host.attrIds.push_back(req->attrId[i]);
		}
	}

	int ret = npServer->GetUserInfoList(ctxId, request_id, host);
	return hleLogDebug(Log::sceNp2, ret);
}

/* Cancels a request that has not been answered yet
 * @param reqId The request, in the first argument. The firmware reads nothing else
 *   (np_matching2.prx 0xd8c, 0x435c); PSP2i happens to pass the same value twice.
 * @return 0, or 0x80550c17 when no such request is waiting
 * @note The request's callback runs once more, with its own event, 0x80550c18 and no data
 *   (0x1e444), and whatever the server answers afterwards reaches nobody.
 */
static int sceNpMatching2AbortRequest(u32 reqId, u32 unused)
{
	WARN_LOG(Log::sceNp2, "%s(%08x) at %08x", __FUNCTION__, reqId, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED, "NpMatching2 Not Initialized");

	std::lock_guard<std::recursive_mutex> npMatching2Guard(npMatching2EvtMtx);

	// The firmware's lookup gives 0x80550c17 for a request that is no longer waiting, and that
	// is what this used to return. PSP2i cannot live with it: it keeps the id of its last
	// request after the answer has come (searchRoomCb never clears it), aborts it whenever a
	// menu closes (abortRequest 08cb1664), and turns a failure into an Infra error on screen
	// (08ca8504). So an answered request is aborted successfully, with nothing to call back.
	auto it = npMatching2Handlers.find(reqId);
	if (it == npMatching2Handlers.end() || it->second.event_type != SCE_NP_MATCHING2_REQUEST_EVENT)
		return hleLogDebug(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "request %08x already answered", reqId);

	notifyRequestHandler(it->second.ctx_id, reqId, it->second.event, 0x80550c18, 0);

	return hleLogDebug(Log::sceNp2, SCE_NP_MATCHING2_OKAY);
}

/* Changes a room's signaling options (connection type, flags, hub member)
 * @param reqParamPtr SceNpMatching2SetSignalingOptParamRequest: the room id and the options
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Receives the request id
 * @return 0; or System Error, in which case nothing is assigned and no callback runs
 * @note np_matching2.prx 0x12c4, 0x262c, 0x5c3c: request type 0x17, sent as message 0x3204 (the
 *       one SetRoomDataInternal uses) with the options in tag 0x6d. The answer carries no data,
 *       and on it the library keeps the options with the room (0x17358), where
 *       GetSignalingOptParamLocal reads them. The other members hear of it as event 0x1108; the
 *       caller does not.
 * @note RPCN has no such request (a room's options are fixed when it is created), so nothing is
 *       sent: the options are kept here and the request is answered as done.
 */
static int sceNpMatching2SetSignalingOptParam(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "%s(%d, %08x, %08x, %08x) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v) {
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");
	}

	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}

	if (int err = NpValidateRoomRequest(reqParamPtr, sizeof(SceNpMatching2SetSignalingOptParamRequest))) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}
	if (int err = NpMatching2RequestContext(ctxId)) {
		return hleLogError(Log::sceNp2, err, "no such context, or not started");
	}
	const auto req = PSPPointer<SceNpMatching2SetSignalingOptParamRequest>::Create(reqParamPtr);
	const SceNpMatching2RoomId roomId = req->roomId;
	if (!npServer->cache.Exists(roomId)) {
		return hleLogError(Log::sceNp2, 0x80550caa, "room not found");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::IsValidAddress(assignedReqIdPtr) ? Memory::ReadUnchecked_U32(assignedReqIdPtr) : 0;
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_SetSignalingOptParam);
	if (Memory::IsValidAddress(assignedReqIdPtr)) {
		Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);
	}

	const SceNpMatching2SignalingOptions options = req->sigOptParam;
	npServer->cache.SetSignalingOptions(roomId, options);
	WARN_LOG(Log::sceNp2, "SetSignalingOptParam: room %016llx, type %d, flag %02x, hub %d. The server has no such request: kept here, the other members are not told",
		(unsigned long long)roomId, options.type, options.flag, (int)options.hubMemberId);
	notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetSignalingOptParam, SCE_NP_MATCHING2_OKAY, 0);
	return hleLogWarning(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "answered locally");
}

// The signaling options (connection type, flags, hub member) of a room we are in, with no
// request to the server (np_matching2.prx 0x1364, 0x5cf0). The room id is in a2:a3 and the
// output pointer in t0. The room holds them as a length (+0x5c) and bytes (+0x60), of which
// at most 8 are copied out: nothing at all for a room that has none.
static int sceNpMatching2GetSignalingOptParamLocal(int ctxId, u32 unused, u32 room_id_lower, u32 room_id_upper, u32 optParamPtr)
{
	const SceNpMatching2RoomId room_id = (u64)room_id_lower | ((u64)room_id_upper << 32);
	INFO_LOG(Log::sceNp2, "%s(%d, %016llx, %08x) at %08x", __FUNCTION__, ctxId, (unsigned long long)room_id, optParamPtr, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// 0x2ed0.
	if (!NpMatching2RoomIdValid(room_id))
		return hleLogError(Log::sceNp2, 0x80550cc2, "not a room id");
	if (optParamPtr == 0)
		return hleLogError(Log::sceNp2, 0x80550c04, "no output");

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");

	// 0x1bbf0: 0x80550caa for a room this context is not in.
	if (!npServer || !npServer->cache.Exists(room_id))
		return hleLogError(Log::sceNp2, 0x80550caa, "room not found");

	SceNpMatching2SignalingOptions options{};
	if (!npServer->cache.GetSignalingOptions(room_id, &options))
		return hleLogDebug(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "room has no signaling options");

	auto optPtr = PSPPointer<SceNpMatching2SignalingOptions>::Create(optParamPtr);
	if (!optPtr.IsValid())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT);
	*optPtr = options;
	optPtr.NotifyWrite("NpMatching2GetSignalingOptParamLocal");

	return hleLogDebug(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "type %d, flag %02x, hub %d", options.type, options.flag, (int)options.hubMemberId);
}

/* Sets or Changes the registered Room Event Callback information
 * @param optParamPtr Pointer to SceNpMatching2RoomEventOptParam containing Callback information
 * @return 0; or System Error
 * @note This channel handles Create/Join/Leave events
 */
static int sceNpMatching2SetDefaultRoomEventOptParam(int ctxId, u32 optParamPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x) at %08x", __FUNCTION__, ctxId, optParamPtr, currentMIPS->pc);

	// np_matching2.prx 0xbb8, 0x5518. The stack is not checked when a room request sets its own
	// callbacks through here (CreateJoinRoom, JoinRoom), as the firmware does not either.
	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	if (!Memory::IsValidRange(optParamPtr, sizeof(SceNpMatching2RoomEventOptParam)))
		return hleLogError(Log::sceNp2, 0x80550c04, "no options");

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");

	auto roomEvtOptParams = PSPPointer<SceNpMatching2RoomEventOptParam>::Create(optParamPtr);
	NpMatching2Handler optParam{};
	optParam.ctx_id = ctxId;
	optParam.cb = roomEvtOptParams->cbFunc.ptr;
	optParam.cb_arg = roomEvtOptParams->cbFuncArg.ptr;
	optParam.event_type = SCE_NP_MATCHING2_ROOM_EVENT;
	defaultOptParams[SCE_NP_MATCHING2_ROOM_EVENT] = optParam;

	return SCE_NP_MATCHING2_OKAY;
}

/* Sets or Changes the registered Room Message Event Callback information
 * @param optParamPtr Pointer to SceNpMatching2RoomMessageOptParam containing Callback information
 * @return 0; or System Error
 * @note This channel handles optional extra details about the room conditions and flags
 */
static int sceNpMatching2SetDefaultRoomMessageOptParam(int ctxId, u32 optParamPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x) at %08x", __FUNCTION__, ctxId, optParamPtr, currentMIPS->pc);

	// np_matching2.prx 0xc30, 0x559c. The stack is not checked when a room request sets its own
	// callbacks through here (CreateJoinRoom, JoinRoom), as the firmware does not either.
	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	if (!Memory::IsValidRange(optParamPtr, sizeof(SceNpMatching2RoomMessageOptParam)))
		return hleLogError(Log::sceNp2, 0x80550c04, "no options");

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");

	auto roomEvtOptParams = PSPPointer<SceNpMatching2RoomMessageOptParam>::Create(optParamPtr);
	NpMatching2Handler optParam{};
	optParam.ctx_id = ctxId;
	optParam.cb = roomEvtOptParams->cbFunc.ptr;
	optParam.cb_arg = roomEvtOptParams->cbFuncArg.ptr;
	optParam.event_type = SCE_NP_MATCHING2_ROOM_MSG_EVENT;
	defaultOptParams[SCE_NP_MATCHING2_ROOM_MSG_EVENT] = optParam;

	return SCE_NP_MATCHING2_OKAY;
}

/* Gets the local IP, Port, NAT Type, and other flags
 * @param netInfoPtr Pointer to SceNpMatching2SignalingNetInfo to be provided requested information
 * @return 0; or System Error
 * @note This channel handles optional extra details about the room conditions and flags
 */
static int sceNpMatching2SignalingGetLocalNetInfo(u32 netInfoPtr)
{
	ERROR_LOG(Log::sceNp2, "UNTESTED %s(%08x) at %08x", __FUNCTION__, netInfoPtr, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// ThreadStart
	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED, "Not Initialized");

	if (!Memory::IsValidAddress(netInfoPtr))
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT, "Invalid Argument");

	auto pspNetInfo = PSPPointer<SceNpMatching2SignalingNetInfo>::Create(netInfoPtr);

	if (pspNetInfo->size != 0x18) {
		if (pspNetInfo->size != 0x1c)
			return hleLogError(Log::sceNp2, 0x80550e15, "Invalid Size");
		pspNetInfo->port = netInfo.publicPort.load();;
	}
	pspNetInfo->natStatus = netInfo.natType.load();// sigServer->nat_type.load();
	pspNetInfo->mappedAddr = netInfo.publicAddr.load();// sigServer->GetSigAddr();		// Public IP
	pspNetInfo->UPnPStatus = netInfo.upnpStatus.load();// (g_PortManager.GetInitState() == UPNP_INITSTATE_DONE ? SCE_NP_SIGNALING_NETINFO_UPNP_STATUS_VALID : SCE_NP_SIGNALING_NETINFO_UPNP_STATUS_INVALID);
	pspNetInfo->portStatus = netInfo.npportStatus.load();
	// The firmware fills this from the access point's address (0x25888: sceNetApctlGetInfo 8).
	if (netInfo.localAddr == INADDR_ANY)
		WARN_LOG(Log::sceNet, "null-ip detected");
	pspNetInfo->localAddr = netInfo.localAddr.load();

	INFO_LOG(Log::sceNp2, "NetInfo.size =       %i", pspNetInfo->size);
	INFO_LOG(Log::sceNp2, "NetInfo.localAddr =  %s", ip2str(pspNetInfo->localAddr).c_str());
	INFO_LOG(Log::sceNp2, "NetInfo.mappedAddr = %s", ip2str(pspNetInfo->mappedAddr).c_str());
	INFO_LOG(Log::sceNp2, "NetInfo.natStatus =  %i", pspNetInfo->natStatus);
	INFO_LOG(Log::sceNp2, "NetInfo.UPnPStatus = %i", pspNetInfo->UPnPStatus);
	INFO_LOG(Log::sceNp2, "NetInfo.portStatus = %i", pspNetInfo->portStatus);
	INFO_LOG(Log::sceNp2, "NetInfo.port =       %u", pspNetInfo->port);

	return SCE_NP_MATCHING2_OKAY;
}

/* Incomplete - Begins a request for the target Peer's IP, Port, NAT Type, and other flags
 * @param conn_id Ignored?
 * @param roomId The keyed room_id to search for player
 * @param peer_id The target players ID to provide in the system request 
 * @param unknown1 Pointer to some attribute or mask?
 * @return 0; or System Error
 * @note This might request the information from the target player, rather than providing what it knows
 */
static int sceNpMatching2SignalingGetPeerNetInfo(int ctxId, u32 conn_id, u32 room_id_lower, u32 room_id_upper, u32 peer_id, u32 assignedReqIdPtr)
{
	SceNpMatching2RoomId room_id = (u64)room_id_lower | ((u64)room_id_upper << 32);
	ERROR_LOG(Log::sceNp2, "UNTESTED %s(%i, %d, %llu, %d, %08x[%d]) at %08x", __FUNCTION__, ctxId, conn_id, room_id, peer_id, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);
	
	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");
	// ThreadStart
	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED, "NpMatching2 Not Initialized");

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND, "Invalid Context");

	SceNpMatching2RoomMemberId memberId = peer_id & 0xffff;

	if (!Memory::IsValidAddress(assignedReqIdPtr))
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT, "assignedReqIdPtr NullPtr");

	// The peer must be a known room member so we can resolve their NpId. The firmware
	// offloads this to the server; RPCN's RequestSignalingInfo needs the NpId locally.
	if (!npServer->cache.Exists(room_id, memberId))
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_ROOM_MEMBER_NOT_FOUND, "Member Not Found");

	auto npid = npServer->cache.GetNpId(room_id, memberId);

	// Resolve (creating if needed) the internal signaling conn_id for this peer and set its
	// room_id/member_id. This conn_id is the handle handed back to the game as its request
	// id, and the key used to look the peer up again in GetPeerNetInfoResult.
	// NOTE: conn_id is NOT the memberId - sig_peers is keyed by an internal counter, and
	// connect()/get_sig_infos() call sig_peers.at(conn_id), which would throw for a memberId.
	u32 connId = sigServer->init_sig(npid, room_id, memberId);

	// Kick off the async net-info request. isNetInfo=true routes the reply through the
	// NetinfoResult signaling event, prompting the game to call GetPeerNetInfoResult.
	npServer->RequestSignalingInfo(npid.ToString(), connId, true);

	Memory::WriteUnchecked_U32(connId, assignedReqIdPtr);
	return SCE_NP_MATCHING2_OKAY;
}

/* Incomplete - Might handle the response from the PeerNetInfo request?
 * @param signalingReqIdPtr ?
 * @param netInfoPtr Pointer to SceNpMatching2SignalingNetInfo to be provided requested information
 * @return 0; or System Error
 */
static int sceNpMatching2SignalingGetPeerNetInfoResult(int ctxId, u32 signalingReqId, u32 netInfoPtr)
{
	DEBUG_LOG(Log::sceNp2, "%s(%d, %08x, %08x) at %08x", __FUNCTION__, ctxId, signalingReqId, netInfoPtr, currentMIPS->pc);

	// ThreadStart
	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// np_matching2.prx 0x24b1c: the context (0x80550e05), then the result waiting under this
	// request id, which is the id itself and no pointer to it (0x27c9c compares it as passed).
	auto _context = ctx.find(ctxId);
	if (_context == ctx.end() || !sigServer)
		return hleLogError(Log::sceNp2, 0x80550e05, "no such context");

	if (!Memory::IsValidAddress(netInfoPtr))
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT, "netInfoPtr NullPtr");

	auto netInfo = PSPPointer<SceNpMatching2SignalingNetInfo>::Create(netInfoPtr);

	// The request id handed back by GetPeerNetInfo is the peer's internal conn_id.
	u32 conn_id = signalingReqId;

	// 0x27c9c: no result under that id is 0x80550e13.
	auto si = sigServer->get_sig_infos(conn_id);
	if (!si)
		return hleLogError(Log::sceNp2, 0x80550e13, "no result for request %08x", signalingReqId);

	// Firmware writes the port only when the caller-provided struct size is 0x1c (0x18 omits it)
	if (netInfo->size != 0x18) {
		if (netInfo->size != 0x1c)
			return hleLogError(Log::sceNp2, 0x80550e15, "Invalid Size");
		netInfo->port = htons(si->mapped_port);
	}

	netInfo->localAddr = si->addr;	// Peer's NAT-bypass address
	netInfo->mappedAddr = si->mapped_addr;	// Public address the peer sends from
	netInfo->natStatus = si->nat_type;
	netInfo->UPnPStatus = (g_PortManager.GetInitState() == UPNP_INITSTATE_DONE ? SCE_NP_SIGNALING_NETINFO_UPNP_STATUS_VALID : SCE_NP_SIGNALING_NETINFO_UPNP_STATUS_INVALID);
	netInfo->portStatus = (sigServer && sigServer->IsInitialized()) ? SCE_NP_SIGNALING_NETINFO_NPPORT_STATUS_OPEN : SCE_NP_SIGNALING_NETINFO_NPPORT_STATUS_CLOSED;

	DEBUG_LOG(Log::sceNp2, "%s(ctx=%d, reqId/connId=%u) -> mappedAddr=%08x port=%d nat=%d", __FUNCTION__, ctxId, conn_id, si->mapped_addr, si->mapped_port, si->nat_type);
	return SCE_NP_MATCHING2_OKAY;
}

/* Drops a GetPeerNetInfo request, or its result if that has come
 * @param signalingReqId The id GetPeerNetInfo gave, by value
 * @return 0; 0x80550e07 if there is no such request or result
 * @note np_matching2.prx 0x226d0, 0x24a34. The firmware forgets the request and nothing more: a
 *       peer's answer that arrives afterwards is still kept and still raises NetinfoResult
 *       (0x28d64), so there is nothing here to stop either.
 */
static int sceNpMatching2SignalingCancelPeerNetInfo(int ctxId, u32 signalingReqId)
{
	INFO_LOG(Log::sceNp2, "%s(%d, %08x) at %08x", __FUNCTION__, ctxId, signalingReqId, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v) {
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");
	}

	if (!npMatching2Inited || !sigServer) {
		return hleLogError(Log::sceNp2, 0x80550e01, "signaling not initialized");
	}

	if (ctx.find(ctxId) == ctx.end()) {
		return hleLogError(Log::sceNp2, 0x80550e05, "no such context");
	}

	// The id is the connection GetPeerNetInfo asked about.
	if (!sigServer->get_sig_infos(signalingReqId)) {
		return hleLogError(Log::sceNp2, 0x80550e07, "no request %08x", signalingReqId);
	}
	return hleLogInfo(Log::sceNp2, SCE_NP_MATCHING2_OKAY);
}

/* Provides known Connection Status, IP, and Port
 * @param self Optionally replaces MemberId; Completely ignored by this function in the current firmware
 * @param roomId Keyed Room where the member is a part of
 * @param memberId Source member to check connection; PSP reports World_ID here
 * @param peerMemberId Target member to retrieve information about
 * @param connInfoPtr Peer CONNECT_STATUS
 * @param ipAddrPtr Peer IP Address
 * @param portPtr Peer Port
 * @return 0; or System Error
 * @note connId == peerMemberId while connecting, and 0 when connected
 * @note Fat Princess assigns a local connId? here when requesting information, and then proceeds to call GetConnectionInfo
 */
static int sceNpMatching2SignalingGetConnectionStatus(int ctxId, u32 self, u32 room_id_lower, u32 room_id_upper, u32 peerMemberId, u32 connInfoPtr, u32 ipAddrPtr, u32 portPtr) {
	SceNpMatching2RoomId room_id = (u64)room_id_lower | ((u64)room_id_upper << 32);
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %d, %d, %d, %d, 0x%08X, 0x%08X, 0x%08X) at %08x", __FUNCTION__, ctxId, self, room_id_lower, room_id_upper, peerMemberId, connInfoPtr, ipAddrPtr, portPtr, currentMIPS->pc);

	if (!sigServer)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SIGNALING_ERROR_NOT_INITIALIZED);

	// np_matching2.prx 0x25c18: the context as signaling knows it (0x80550e05), then the member
	// among the rooms it follows. A room or a member it does not have is 0x80550e19 either way.
	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, 0x80550e05, "no such context");

	if (connInfoPtr == 0 || !Memory::IsValidAddress(connInfoPtr))
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT, "connInfoPtr is an invalid pointer");

	if (ipAddrPtr == 0 || !Memory::IsValidAddress(ipAddrPtr))
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT, "ipAddrPtr is an invalid pointer");

	if (portPtr == 0 || !Memory::IsValidAddress(portPtr))
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT, "portPtr is an invalid pointer");

	//auto connStatus = PSPPointer<SceNpMatching2ServerStatus>::Create(connInfoPtr);
	//connStatus = SCE_NP_SIGNALING_CONN_STATUS_INACTIVE;
	Memory::WriteUnchecked_U32(SCE_NP_SIGNALING_CONN_STATUS_INACTIVE, connInfoPtr);

	std::optional<u32> conn_id = std::nullopt;
	// if (connId != 0) {
	// 	auto si = sigServer->get_sig_infos(connId);
	// 	if (si != std::nullopt)
	// 		conn_id = connId;
	// 	else
	// 		WARN_LOG(Log::sceNp2, "Invalid Connection ID. Trying Member ID instead.");
	// }
	// if (!conn_id) {
	if (!npServer || !npServer->cache.Exists(room_id))
		return hleLogError(Log::sceNp2, 0x80550e19, "Room not found");

	peerMemberId &= 0xFFFF;
	if (!npServer->cache.Exists(room_id, peerMemberId))
		return hleLogError(Log::sceNp2, 0x80550e19, "Member not found");

	conn_id = sigServer->get_conn_id_from_npid(npServer->cache.GetNpId(room_id, peerMemberId));
	// }
	// A member with no connection is no error: the status stays 0 and the call succeeds (0x24d70
	// always returns 0).
	if (!conn_id) {
		return hleLogInfo(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "no connection to member %d", peerMemberId);
	}

	auto si = sigServer->get_sig_infos(conn_id.value());
	if (!si) {
		return hleLogInfo(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "no connection to member %d", peerMemberId);
	}

	// Write Connection Status
	Memory::WriteUnchecked_U32(SCE_NP_SIGNALING_CONN_STATUS_PENDING, connInfoPtr);

	switch (si->conn_status) {
	case SCE_NP_SIGNALING_CONN_STATUS_INACTIVE:
		NOTICE_LOG(Log::sceNp2, " - INACTIVE"); break;
	case SCE_NP_SIGNALING_CONN_STATUS_PENDING:
		NOTICE_LOG(Log::sceNp2, " - PENDING"); break;
	case SCE_NP_SIGNALING_CONN_STATUS_ACTIVE:
		NOTICE_LOG(Log::sceNp2, " - ACTIVE");
		Memory::WriteUnchecked_U32(SCE_NP_SIGNALING_CONN_STATUS_ACTIVE, connInfoPtr);
		// The peer's real endpoint. The game hands both back when it sends or connects, and
		// together they are how the socket layer knows the peer.
		Memory::WriteUnchecked_U32(si->addr, ipAddrPtr);
		NOTICE_LOG(Log::sceNp2, " - IP Addr: %s", ip2str(si->addr).c_str());
		Memory::WriteUnchecked_U16(htons(si->port), portPtr);
		NOTICE_LOG(Log::sceNp2, " - Port: %d", si->port);
		break;
	}

	return hleLogInfo(Log::sceNp2, SCE_NP_MATCHING2_OKAY);
}

/* Provides more detailed information, and specific between 2 members
 * @param connId Ignored; Optionally uses MemberId
 * @param roomId Keyed Room where the member is a part of
 * @param memberId Source member to check connection, or 0 for self
 * @param peerMemberId Target member to retrieve information about
 * @param code Enum Type of information requested
 * @param connInfoPtr SceNpSignalingConnectionInfo containing response information
 * @return 0; or System Error
 * @note Fat Princess assigns a connId of 0 when connStatus == 2
 * @note Most games appear to adhere to this rule of thumb, and rely on roomId/memberId for assigning connection details
 * @note This returns a UNION, not a struct, meaning only specific parts of the struct will be returned
 */
static int sceNpMatching2SignalingGetConnectionInfo(int ctxId, u32 connId, u32 room_id_lower, u32 room_id_upper, u32 peerMemberId, u32 code, u32 connInfoPtr) {
	// The room id is in a2:a3 (0x22518).
	SceNpMatching2RoomId room_id = (u64)room_id_lower | ((u64)room_id_upper << 32);
	peerMemberId &= 0xFFFF;
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %d, %d, %d, %d, %08x) at %08x", __FUNCTION__, ctxId, connId, room_id, peerMemberId, code, connInfoPtr, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND);

	if (connInfoPtr == 0 || !Memory::IsValidAddress(connInfoPtr))
		return SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT;
	// Fat Princess marks this as 0x24
	auto connInfo = PSPPointer<SceNpSignalingConnectionInfo>::Create(connInfoPtr);

	// 0x25d84: a member signaling does not have is 0x80550e19, one it has no connection to
	// 0x80550e0e.
	if (!npServer || !npServer->cache.Exists(room_id, peerMemberId))
		return hleLogError(Log::sceNp2, 0x80550e19, "Member Not Found");

	// 0x24eb4: a code it does not know is refused whatever the connection's state.
	if (code < SCE_NP_SIGNALING_CONN_INFO_RTT || code > SCE_NP_SIGNALING_CONN_INFO_PACKET_LOSS)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SIGNALING_ERROR_INVALID_ARGUMENT, "Unrecognized Code %d", code);

	// FIXME: Do a memberId check instead?
	if (strncmp(NpGetNpId()->handle.data, npServer->cache.GetNpId(room_id, peerMemberId).handle.data, 16) == 0) {
		return hleLogError(Log::sceNp2, SCE_NP_SIGNALING_ERROR_OWN_NP_ID, "Member is Self");
	}

	// u32 conn_id;
	// int ret = sceNpSignalingGetConnectionFromNpId(ctxId, npServer->cache.GetNpId(room_id, peerMemberId), conn_id);
	auto conn_id = sigServer->get_conn_id_from_npid(npServer->cache.GetNpId(room_id, peerMemberId));
	if (!conn_id)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SIGNALING_ERROR_CONN_NOT_FOUND, "Not Connected");

	auto si = sigServer->get_sig_infos(conn_id.value());
	if (!si) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SIGNALING_ERROR_CONN_NOT_FOUND, "Sig Info Not Found");
	}

	// The peer's NP ID is the one thing told of a connection that is not up yet.
	if (si->conn_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE || code == SCE_NP_SIGNALING_CONN_INFO_PEER_NPID) {
		// This is a union. Only the value modified will be passed to the game
		switch (code) {
		default:
			return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SIGNALING_ERROR_INVALID_ARGUMENT, "Unrecognized Code %d", code);
		case SCE_NP_SIGNALING_CONN_INFO_RTT:
		connInfo->rtt = si->rtt;
			NOTICE_LOG(Log::sceNp2, " - SCE_NP_SIGNALING_CONN_INFO_RTT:");
			NOTICE_LOG(Log::sceNp2, " - RTT: %d microseconds", connInfo->rtt);
			break;
		case SCE_NP_SIGNALING_CONN_INFO_BANDWIDTH:
		connInfo->bandwidth = 100'000'000; // 100 MBPS HACK
			NOTICE_LOG(Log::sceNp2, " - SCE_NP_SIGNALING_CONN_INFO_BANDWIDTH:");
			NOTICE_LOG(Log::sceNp2, " - Bandwidth: %d", connInfo->bandwidth);
			break;
		case SCE_NP_SIGNALING_CONN_INFO_PEER_NPID:
		connInfo->npId = si->npid;
			NOTICE_LOG(Log::sceNp2, " - SCE_NP_SIGNALING_CONN_INFO_PEER_NPID:");
			NOTICE_LOG(Log::sceNp2, " - NpId: %s", connInfo->npId.handle.data);
			break;
		case SCE_NP_SIGNALING_CONN_INFO_PEER_ADDRESS:
			connInfo->address.port = htons(si->port);
			connInfo->address.addr.np_s_addr = si->addr;
		NOTICE_LOG(Log::sceNp2, " - SCE_NP_SIGNALING_CONN_INFO_PEER_ADDRESS:");
			NOTICE_LOG(Log::sceNp2, " - IP Addr: %s", ip2str(connInfo->address.addr.np_s_addr).c_str());
			NOTICE_LOG(Log::sceNp2, " - Port: %d", ntohs(connInfo->address.port));
			break;
		case SCE_NP_SIGNALING_CONN_INFO_MAPPED_ADDRESS:
			connInfo->address.port = htons(si->mapped_port);
			connInfo->address.addr.np_s_addr = si->mapped_addr;
		NOTICE_LOG(Log::sceNp2, " - SCE_NP_SIGNALING_CONN_INFO_MAPPED_ADDRESS:");
			NOTICE_LOG(Log::sceNp2, " - IP Addr: %s", ip2str(connInfo->address.addr.np_s_addr).c_str());
			NOTICE_LOG(Log::sceNp2, " - Port: %d", connInfo->address.port);
			break;
		case SCE_NP_SIGNALING_CONN_INFO_PACKET_LOSS:
			connInfo->packet_loss = 0; // HACK
			NOTICE_LOG(Log::sceNp2, " - SCE_NP_SIGNALING_CONN_INFO_PACKET_LOSS:");
			NOTICE_LOG(Log::sceNp2, " - Packet Loss: %d", connInfo->packet_loss);
			break;
		}
		return SCE_NP_MATCHING2_OKAY;
	}
	return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SIGNALING_ERROR_CONN_IN_PROGRESS, "Connection In Progress");
}

/* Requests RoomData from an external source
 * @param reqParamPtr 
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; or System Error
 */
static int sceNpMatching2GetRoomDataExternalList(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%08x]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x1224, 0x2694: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateGetRoomDataExternalList(reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND), 0);

	if (!Memory::IsValidAddress(reqParamPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomDataExternalList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	auto req = PSPPointer<SceNpMatching2GetRoomDataExternalListRequest>::Create(reqParamPtr);
	print_SceNpMatching2GetRoomDataExternalListRequest(req);

	int ret = npServer->GetRoomDataExternalList(ctxId, request_id, req);

	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return SCE_NP_MATCHING2_OKAY;
}

/* The password of a room we own, from what the library keeps (no request to the server)
 * @param roomId u64 by value, so it sits in the third and fourth argument registers
 * @param withPasswordPtr u32: 1 if the room has a password, 0 if not
 * @param roomPasswordPtr SceNpMatching2SessionPassword, written only when it has one
 * @return 0 with or without a password; or System Error
 * @note np_matching2.prx 0x1fa8, 0x5250. Neither pointer is checked there, and the stack is not.
 */
static int sceNpMatching2GetRoomPasswordLocal(int ctxId, u32 unused, u32 room_id_lower, u32 room_id_upper, u32 withPasswordPtr, u32 roomPasswordPtr)
{
	const SceNpMatching2RoomId room_id = (u64)room_id_lower | ((u64)room_id_upper << 32);
	INFO_LOG(Log::sceNp2, "%s(%d, %016llx, %08x, %08x) at %08x", __FUNCTION__, ctxId, (unsigned long long)room_id, withPasswordPtr, roomPasswordPtr, currentMIPS->pc);

	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}

	if (int err = NpMatching2RequestContext(ctxId)) {
		return hleLogError(Log::sceNp2, err, "no such context, or not started");
	}

	// 0x1bbf0.
	if (!npServer->cache.Exists(room_id)) {
		return hleLogError(Log::sceNp2, 0x80550caa, "room not found");
	}

	// Only the owner is told (room +0x2c, the caller, against +0x30, the owner).
	const SceNpMatching2RoomMemberId me = npServer->cache.GetMemberId(room_id, *NpGetNpId());
	if (me == 0 || me != npServer->cache.GetOwnerId(room_id)) {
		return hleLogError(Log::sceNp2, 0x80550c16, "not the room's owner");
	}

	if (!Memory::IsValidRange(withPasswordPtr, 4)) {
		return hleLogError(Log::sceNp2, 0x80550c04, "no output");
	}

	if (!npServer->cache.HasPassword(room_id)) {
		Memory::WriteUnchecked_U32(0, withPasswordPtr);
		return hleLogInfo(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "no password");
	}

	Memory::WriteUnchecked_U32(1, withPasswordPtr);
	if (Memory::IsValidRange(roomPasswordPtr, sizeof(SceNpMatching2SessionPassword))) {
		const SceNpMatching2SessionPassword password = npServer->cache.GetRoomPassword(room_id);
		Memory::MemcpyUnchecked(roomPasswordPtr, &password, sizeof(SceNpMatching2SessionPassword));
	}
	return hleLogInfo(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "has a password");
}

/* Sends a Room Message to relevant players
 * @param reqParamPtr PSPPointer<SceNpMatching2SendRoomMessageRequest> Request Information
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to the index of a unique callback
 * @return 0; System Errors are entirely ignored
 * @note Sends the message to the NPAgent, and receives a reply via Notification
 * @note PSP2i doesn't provide a callback, and waits for the related notification to send a ROOM_MSG_EVENT
 * @note PSP2i sends character level/equipment over this channel, but not player position
 */
static int sceNpMatching2SendRoomMessage(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%d]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	// The id is assigned whether or not the request brings a callback of its own (np_matching2.prx
	// 0x19aec): without one the answer goes to the context's default callback. Zeroing it here
	// sent the message as request 0, so the reply matched nothing and the game was told 20
	// seconds later that a delivered message had timed out (Shin Sangoku Musou: Multi Raid 2).
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomMessage);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomMessage, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND);

	if (!Memory::IsValidAddress(reqParamPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomMessage, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomMessage, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	NpRoomMessageSend send;
	if (!ReadRoomMessageRequest(reqParamPtr, NpRoomMessageKind::Game, &send))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomMessage, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	INFO_LOG(Log::Matching, " - roomId:     %llu", (unsigned long long)send.roomId);
	INFO_LOG(Log::Matching, " - castType:   %d", send.castType);
	INFO_LOG(Log::Matching, " - msgLen:     %d", (int)send.msg.size());

	int ret = __NpMatching2SendRoomMessage(ctxId, request_id, send);
	if (ret < 0)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SendRoomMessage, hleLogError(Log::sceNp2, ret, ret == (int)SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM ? "Room doesn't exist" : "not sent"), 0);
	return SCE_NP_MATCHING2_OKAY;
}

/* Hands the room over to another member
 * @param reqParamPtr SceNpMatching2GrantRoomOwnerRequest
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Receives the request id
 * @return 0; or System Error, in which case nothing is assigned and no callback runs
 * @note np_matching2.prx 0x162c, 0x2b80, 0x47ec. The firmware sends message 0x3210 (the member, and optData) and the
 *       answer carries no data. RPCN has no such request, so nothing is sent: the call is checked
 *       as the firmware checks it and then answered as done, and the room stays as it was.
 */
static int sceNpMatching2GrantRoomOwner(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "%s(%d, %08x, %08x, %08x) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v) {
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");
	}

	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}

	if (int err = NpValidateMemberTarget(reqParamPtr, false)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}
	if (int err = NpMatching2MemberTargetCheck(ctxId, reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}
	print_SceNpMatching2GrantRoomOwnerRequest(PSPPointer<SceNpMatching2GrantRoomOwnerRequest>::Create(reqParamPtr));

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::IsValidAddress(assignedReqIdPtr) ? Memory::ReadUnchecked_U32(assignedReqIdPtr) : 0;
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_GrantRoomOwner);
	if (Memory::IsValidAddress(assignedReqIdPtr)) {
		Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);
	}

	WARN_LOG(Log::sceNp2, "GrantRoomOwner: room %016llx, member %d. The server has no such request, nothing was sent", (unsigned long long)Memory::ReadUnchecked_U64(reqParamPtr), Memory::ReadUnchecked_U16(reqParamPtr + 8));
	notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GrantRoomOwner, SCE_NP_MATCHING2_OKAY, 0);
	return hleLogWarning(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "answered locally");
}

/* The ids of everyone in a room, from what we know of it locally
 * @param roomId u64, so it sits in the third and fourth argument registers
 * @param sortMethod 0 or 1. The firmware hands the list over in the order it keeps it either way
 * @param memberIdPtr u16 array to fill
 * @param memberIdNum How many ids fit in it
 * @return How many members the room has (which can be more than fit); or System Error
 * @note np_matching2.prx 0x1dd4, ValidateRoomMemberIdListParam 0x2970, NpMatching2GetMemberIdListLocal 0x4e30
 */
static int sceNpMatching2GetRoomMemberIdListLocal(int ctxId, u32 unused, u32 room_id_lower, u32 room_id_upper, u32 sortMethod, u32 memberIdPtr, u32 memberIdNum)
{
	SceNpMatching2RoomId room_id = (u64)room_id_lower | ((u64)room_id_upper << 32);
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %016llx, %d, %08x, %d) at %08x", __FUNCTION__, ctxId, (unsigned long long)room_id, sortMethod, memberIdPtr, memberIdNum, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// The firmware also wants each part of a PSN room id to be non-zero. RPCN counts its rooms
	// from 1, so only an empty id is turned away.
	if (room_id == 0)
		return hleLogError(Log::sceNp2, 0x80550cc2, "invalid room id");

	if (sortMethod >= 2)
		return hleLogError(Log::sceNp2, 0x80550cc6, "invalid sort method");

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");

	if (!_context->second->started.load() || !npServer)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND, "context not started");

	if (!npServer->cache.Exists(room_id))
		return hleLogError(Log::sceNp2, 0x80550caa, "room not found");

	const auto members = npServer->cache.GetMembers(room_id);
	for (u32 i = 0; i < members.size() && i < memberIdNum; i++) {
		if (Memory::IsValidRange(memberIdPtr + i * 2, 2))
			Memory::WriteUnchecked_U16(members[i].memberId, memberIdPtr + i * 2);
	}
	return hleLogInfo(Log::sceNp2, (int)members.size());
}

/* Changes or Sets Room Member updates
 * @param reqParamPtr SceNpMatching2SetRoomMemberDataInternalRequest
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; or System Error
 */
static int sceNpMatching2SetRoomMemberDataInternal(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%08x]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v) {
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");
	}

	// np_matching2.prx 0x1b34, 0x2844: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateSetRoomMemberDataInternal(reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND);

	if (!Memory::IsValidAddress(reqParamPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_SetRoomMemberDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	auto req = PSPPointer<SceNpMatching2SetRoomMemberDataInternalRequest>::Create(reqParamPtr);
	print_SceNpMatching2SetRoomMemberDataInternalRequest(req);

	npServer->SetRoomMemberDataInternal(ctxId, request_id, req);

	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return hleLogWarning(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "UNTESTED");
}

/* Incomplete - Gets extra cached information about all room members
 * @param roomId ?
 * @param memberId ?
 * @param attrId ?
 * @param attrIdNum ?
 * @param memberPtr ?
 * @param bufPtr ?
 * @param bufLen ?
 * @return 0; or System Error
 */
static int sceNpMatching2GetRoomMemberDataInternalLocal(int ctxId, u32 unused, u32 room_id_lower, u32 room_id_upper, u32 memberId, u32 attrIdPtr, u32 attrIdNum, u32 memberPtr, u32 unusedReg)
{
	// np_matching2.prx 0x1ea0, 0x29d0, 0x4f58. The room id is in a2:a3 and the last two
	// arguments are on the stack.
	const SceNpMatching2RoomId room_id = (u64)room_id_lower | ((u64)room_id_upper << 32);
	const u32 bufPtr = Memory::ReadUnchecked_U32(currentMIPS->r[MIPS_REG_SP]);
	const u32 bufLen = Memory::ReadUnchecked_U32(currentMIPS->r[MIPS_REG_SP] + 4);
	memberId &= 0xFFFF;
	INFO_LOG(Log::sceNp2, "%s(%d, %016llx, %d, %08x, %d, %08x, %08x, %d) at %08x", __FUNCTION__, ctxId, (unsigned long long)room_id, memberId, attrIdPtr, attrIdNum, memberPtr, bufPtr, bufLen, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfcf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	if (!npMatching2Inited)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);

	// The firmware also wants each part of a PSN room id to be non-zero. RPCN counts its rooms
	// from 1, so only an empty id is turned away.
	if (room_id == 0)
		return hleLogError(Log::sceNp2, 0x80550cc2, "invalid room id");
	if (memberId == 0)
		return hleLogError(Log::sceNp2, 0x80550ca9, "invalid member id");
	// A member has the one attribute.
	if (attrIdPtr != 0) {
		for (u32 i = 0; i < attrIdNum; i++) {
			if (!Memory::IsValidRange(attrIdPtr + i * 2, 2) || Memory::ReadUnchecked_U16(attrIdPtr + i * 2) != SCE_NP_MATCHING2_ROOMMEMBER_BIN_ATTR_INTERNAL_1_ID)
				return hleLogError(Log::sceNp2, 0x80550cc5, "invalid attribute id");
		}
	}

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");

	if (!_context->second->started.load() || !npServer)
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND, "context not started");

	if (!npServer->cache.Exists(room_id))
		return hleLogError(Log::sceNp2, 0x80550caa, "room not found");

	NpRoomMemberDataInternal member;
	if (!npServer->cache.GetMember(room_id, (SceNpMatching2RoomMemberId)memberId, &member))
		return hleLogError(Log::sceNp2, 0x80550caa, "member not found");

	const u32 pad = (4 - (bufPtr & 3)) & 3;
	u32 attrNum = 0, dataBytes = 0;
	for (const auto &attr : member.roomMemberBinAttrInternal) {
		if (NpAttrIdWanted(attrIdPtr, attrIdNum, attr.data.id)) {
			attrNum++;
			dataBytes += (u32)attr.data.data.size();
		}
	}
	const u32 need = pad + attrNum * sizeof(SceNpMatching2RoomMemberBinAttrInternal) + dataBytes;
	if (memberPtr == 0 || need > bufLen)
		return hleLogInfo(Log::sceNp2, (int)need, "size only");
	if (!Memory::IsValidRange(memberPtr, sizeof(SceNpMatching2RoomMemberDataInternal)) || (need != 0 && !Memory::IsValidRange(bufPtr, need)))
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT);

	// The firmware's copy keeps its own pointers to the online name, avatar and group. Ours
	// has nowhere lasting to point them, so they are left null.
	Memory::Memset(memberPtr, 0, sizeof(SceNpMatching2RoomMemberDataInternal));
	auto sce = PSPPointer<SceNpMatching2RoomMemberDataInternal>::Create(memberPtr);
	sce->userInfo.npId = member.userInfo.npId;
	sce->joinDate.tick = member.joinDate;
	sce->memberId = member.memberId;
	sce->teamId = member.teamId;
	sce->natType = member.natType;
	sce->flagAttr = member.flagAttr;
	if (attrNum != 0) {
		Memory::Memset(bufPtr, 0, need);
		const u32 at = bufPtr + pad;
		sce->roomMemberBinAttrInternal = PSPPointer<SceNpMatching2RoomMemberBinAttrInternal>::Create(at);
		sce->roomMemberBinAttrInternalNum = attrNum;
		u32 dataAt = at + attrNum * sizeof(SceNpMatching2RoomMemberBinAttrInternal);
		u32 i = 0;
		for (const auto &attr : member.roomMemberBinAttrInternal) {
			if (!NpAttrIdWanted(attrIdPtr, attrIdNum, attr.data.id))
				continue;
			auto out = sce->roomMemberBinAttrInternal + i++;
			out->updateDate.tick = attr.updateDate;
			out->data.id = attr.data.id;
			out->data.size = (u32)attr.data.data.size();
			out->data.ptr = PSPPointer<u8>::Create(dataAt);
			if (!attr.data.data.empty())
				Memory::MemcpyUnchecked(dataAt, attr.data.data.data(), (u32)attr.data.data.size());
			dataAt += (u32)attr.data.data.size();
		}
	}
	return hleLogInfo(Log::sceNp2, (int)need);
}

/* Gets a members data from an Internal source
 * @param reqParamPtr SceNpMatching2GetRoomMemberDataInternalRequest
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; or System Error
 */
static int sceNpMatching2GetRoomMemberDataInternal(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%08x]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v) {
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");
	}

	// np_matching2.prx 0x1bd4, 0x27b4: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateGetRoomMemberDataInternal(reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND);

	if (!Memory::IsValidAddress(reqParamPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternal, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	auto req = PSPPointer<SceNpMatching2GetRoomMemberDataInternalRequest>::Create(reqParamPtr);
	print_SceNpMatching2GetRoomMemberDataInternalRequest(req);

	npServer->GetRoomMemberDataInternal(ctxId, request_id, req);

	//SceUID thread = __KernelGetCurThread();
	// hleCall(ThreadManForUser, int, sceKernelFreeVpl, vplUid, reqParamPtr);
	return hleLogWarning(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "UNTESTED");
}

/* Requests the internal data of everyone in a room
 * @param reqParamPtr SceNpMatching2GetRoomMemberDataInternalListRequest
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Pointer to a pre-specified request id to be overwritten
 * @return 0; or System Error
 * @note The firmware asks the server (np_matching2.prx 0x1c74, 0x674c). No server we speak to
 *       has the request, so the answer is what we have kept of the room.
 * @note Used by White Knight Chronicles [UCES-01511] [UCJS-10115]
 */
static int sceNpMatching2GetRoomMemberDataInternalList(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "UNTESTED %s(%d, %08x, %08x, %08x[%08x]) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, Memory::ReadUnchecked_U32(assignedReqIdPtr), currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	// np_matching2.prx 0x1c74, 0x28f4: refused before a request exists, so no callback runs.
	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}
	if (int err = NpValidateGetRoomMemberDataInternalList(reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}

	
	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::ReadUnchecked_U32(assignedReqIdPtr);
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternalList);
	Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);

	if (!npMatching2Inited)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternalList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED), 0);

	auto _context = ctx.find(ctxId);
	if (_context == ctx.end())
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_CONTEXT_NOT_FOUND);

	if (!Memory::IsValidAddress(reqParamPtr) || !Memory::IsValidAddress(assignedReqIdPtr))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternalList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_INVALID_ARGUMENT), 0);

	if (!npServer)
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternalList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_SERVER_NOT_FOUND), 0);

	
	auto req = PSPPointer<SceNpMatching2GetRoomMemberDataInternalListRequest>::Create(reqParamPtr);
	if (req.IsValid())
		print_SceNpMatching2GetRoomMemberDataInternalListRequest(req);
	const SceNpMatching2RoomId roomId = req->roomId;

	if (!npServer->cache.Exists(roomId))
		return notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternalList, hleLogError(Log::sceNp2, SCE_NP_MATCHING2_SERVER_ERROR_NO_SUCH_ROOM), 0);

	// Only the attributes asked for go back, as a server would have it.
	std::vector<u16> attrIds;
	if (req->attrIdNum != 0 && Memory::IsValidRange(req->attrId.ptr, req->attrIdNum * sizeof(SceNpMatching2AttributeId))) {
		for (u32 i = 0; i < req->attrIdNum; i++)
			attrIds.push_back(req->attrId[i]);
	}

	auto response = NpAlloc<SceNpMatching2GetRoomMemberDataInternalListResponse>();
	u32 memberNum = 0;
	response->members = npServer->cache.CopyMembers(roomId, attrIds, _context->second->include_onlinename, _context->second->include_avatarurl, &memberNum);
	response->membersNum = memberNum;

	INFO_LOG(Log::sceNp2, " - %d members of room %016llx", memberNum, (unsigned long long)roomId);
	notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataInternalList, SCE_NP_MATCHING2_OKAY, response.ptr);
	return hleLogWarning(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "UNTESTED");
}

/* Requests who is in a room, for anyone to ask (a member or not)
 * @param reqParamPtr SceNpMatching2GetRoomMemberDataExternalListRequest: the room id, 8 bytes
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Receives the request id
 * @return 0; or System Error, in which case nothing is assigned and no callback runs
 * @note np_matching2.prx 0x10e4, 0x2a74, 0x5a80, CreateRequestHandler 0x6a78. The answer is
 *       event 0x0005 with a SceNpMatching2GetRoomMemberDataExternalListResponse (0x16cb4).
 * @note No known game calls this.
 */
static int sceNpMatching2GetRoomMemberDataExternalList(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	INFO_LOG(Log::sceNp2, "%s(%d, %08x, %08x, %08x) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v) {
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");
	}

	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}

	// 0x2a74.
	if (reqParamPtr == 0 || !Memory::IsValidRange(reqParamPtr, sizeof(SceNpMatching2GetRoomMemberDataExternalListRequest))) {
		return hleLogError(Log::sceNp2, 0x80550c04, "no request");
	}
	const SceNpMatching2RoomId roomId = Memory::ReadUnchecked_U64(reqParamPtr);
	if (!NpMatching2RoomIdValid(roomId)) {
		return hleLogError(Log::sceNp2, 0x80550cc2, "invalid room id");
	}

	// 0x5a80, 0x6a78: the context, then whether it has been started.
	auto context = ctx.find(ctxId);
	if (context == ctx.end()) {
		return hleLogError(Log::sceNp2, NpMatching2ContextError(ctxId), "no such context");
	}
	if (!context->second->started.load() || !npServer) {
		return hleLogError(Log::sceNp2, 0x80550c09, "context not started");
	}

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::IsValidAddress(assignedReqIdPtr) ? Memory::ReadUnchecked_U32(assignedReqIdPtr) : 0;
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList);
	// The firmware takes a null pointer for the id (0x19aec).
	if (Memory::IsValidAddress(assignedReqIdPtr)) {
		Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);
	}

	int ret = npServer->GetRoomMemberDataExternalList(ctxId, request_id, roomId);
	if (ret < 0) {
		notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_GetRoomMemberDataExternalList, ret, 0);
	}
	return hleLogDebug(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "request %08x, room %016llx", request_id, (unsigned long long)roomId);
}

/* Removes a member from the room
 * @param reqParamPtr SceNpMatching2KickoutRoomMemberRequest
 * @param optParam Pointer to SceNpMatching2RequestOptParam containing Callback information
 * @param assignedReqIdPtr Receives the request id
 * @return 0; or System Error, in which case nothing is assigned and no callback runs
 * @note np_matching2.prx 0x16cc, 0x2adc, 0x4960. The firmware sends message 0x3211 (the member, the block flag, optData) and the
 *       answer carries no data. RPCN has no such request, so nothing is sent: the call is checked
 *       as the firmware checks it and then answered as done, and the room stays as it was.
 */
static int sceNpMatching2KickoutRoomMember(int ctxId, u32 reqParamPtr, u32 optParamPtr, u32 assignedReqIdPtr)
{
	WARN_LOG(Log::sceNp2, "%s(%d, %08x, %08x, %08x) at %08x", __FUNCTION__, ctxId, reqParamPtr, optParamPtr, assignedReqIdPtr, currentMIPS->pc);

	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfdf >= v) {
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");
	}

	if (!npMatching2Inited) {
		return hleLogError(Log::sceNp2, SCE_NP_MATCHING2_ERROR_NOT_INITIALIZED);
	}

	if (int err = NpValidateMemberTarget(reqParamPtr, true)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}
	if (int err = NpMatching2MemberTargetCheck(ctxId, reqParamPtr)) {
		return hleLogError(Log::sceNp2, err, "request refused");
	}
	print_SceNpMatching2KickoutRoomMemberRequest(PSPPointer<SceNpMatching2KickoutRoomMemberRequest>::Create(reqParamPtr));

	auto optParam = PSPPointer<SceNpMatching2RequestOptParam>::Create(optParamPtr);
	SceNpMatching2RequestId assignedReqId = Memory::IsValidAddress(assignedReqIdPtr) ? Memory::ReadUnchecked_U32(assignedReqIdPtr) : 0;
	SceNpMatching2RequestId request_id = RegisterNpMatching2Handler(ctxId, optParam, assignedReqId, SCE_NP_MATCHING2_REQUEST_EVENT, SCE_NP_MATCHING2_REQUEST_EVENT_KickoutRoomMember);
	if (Memory::IsValidAddress(assignedReqIdPtr)) {
		Memory::WriteUnchecked_U32(request_id, assignedReqIdPtr);
	}

	WARN_LOG(Log::sceNp2, "KickoutRoomMember: room %016llx, member %d. The server has no such request, nothing was sent", (unsigned long long)Memory::ReadUnchecked_U64(reqParamPtr), Memory::ReadUnchecked_U16(reqParamPtr + 8));
	notifyRequestHandler(ctxId, request_id, SCE_NP_MATCHING2_REQUEST_EVENT_KickoutRoomMember, SCE_NP_MATCHING2_OKAY, 0);
	return hleLogWarning(Log::sceNp2, SCE_NP_MATCHING2_OKAY, "answered locally");
}






const HLEFunction sceNpMatching2[] = {
	{0xF47342FC, &WrapI_IUU<sceNpMatching2GetServerIdListLocal>,			"sceNpMatching2GetServerIdListLocal",			'i', "ixx"    },
	{0x4EE3A8EC, &WrapI_IUUU<sceNpMatching2GetServerInfo>,					"sceNpMatching2GetServerInfo",					'i', "ixxx"   },
	{0xA53E7C69, &WrapI_IUUU<sceNpMatching2GetWorldInfoList>,				"sceNpMatching2GetWorldInfoList",				'i', "ixxx"   },
	{0x631682CC, &WrapI_IU<sceNpMatching2SetDefaultRequestOptParam>,		"sceNpMatching2SetDefaultRequestOptParam",		'i', "ix"     },
	{0x22F38DAF, &WrapI_U<sceNpMatching2GetMemoryStat>,						"sceNpMatching2GetMemoryStat",					'i', "x"      },
	{0x7D1D5F5E, &WrapI_IUUU<sceNpMatching2SetUserInfo>,					"sceNpMatching2SetUserInfo",					'i', "ixxx"   },
	{0xC8FC5D41, &WrapI_IUUU<sceNpMatching2GetUserInfoList>,				"sceNpMatching2GetUserInfoList",				'i', "ixxx"   },
	{0xFADBA9DB, &WrapI_UU<sceNpMatching2AbortRequest>,						"sceNpMatching2AbortRequest",					'i', "ix"     },

	{0xA3C298D1, &WrapI_IUU<sceNpMatching2RegisterSignalingCallback>,		"sceNpMatching2RegisterSignalingCallback",		'i', "ixx"    },
	{0x9A67F5D0, &WrapI_IUUU<sceNpMatching2SetSignalingOptParam>,				"sceNpMatching2SetSignalingOptParam",		'i', "ixxx"   },
	{0xC7E72EC5, &WrapI_IUUUU<sceNpMatching2GetSignalingOptParamLocal>,		"sceNpMatching2GetSignalingOptParamLocal",		'i', "ixxxx"  },
	{0xFF32EA05, &WrapI_U<sceNpMatching2SignalingGetLocalNetInfo>,			"sceNpMatching2SignalingGetLocalNetInfo",		'i', "x"      },
	{0x8CD109E7, &WrapI_IUUUUU<sceNpMatching2SignalingGetPeerNetInfo>,		"sceNpMatching2SignalingGetPeerNetInfo",		'i', "ixxxxx"   },
	{0xDFEDB642, &WrapI_IUU<sceNpMatching2SignalingGetPeerNetInfoResult>,	"sceNpMatching2SignalingGetPeerNetInfoResult",	'i', "ixx"    },
	{0x9462C05A, &WrapI_IU<sceNpMatching2SignalingCancelPeerNetInfo>,		"sceNpMatching2SignalingCancelPeerNetInfo",		'i', "ix"     },
	{0x3892E9A6, &WrapI_IUUUUUU<sceNpMatching2SignalingGetConnectionInfo>,	"sceNpMatching2SignalingGetConnectionInfo",		'i', "ixxxxxx"},
	{0x6D6D0C75, &WrapI_IUUUUUUU<sceNpMatching2SignalingGetConnectionStatus>,	"sceNpMatching2SignalingGetConnectionStatus",	'i', "ixxxxxxx" },

	{0x2E61F6E1, &WrapI_IIII<sceNpMatching2Init>,							"sceNpMatching2Init",							'i', "iiii"   },
	{0x8BF37D8C, &WrapI_V<sceNpMatching2Term>,								"sceNpMatching2Term",							'i', ""       },
	{0x5030CC53, &WrapI_UUUS<sceNpMatching2CreateContext>,					"sceNpMatching2CreateContext",					'i', "xxxx"   },
	{0x3DE70241, &WrapI_I<sceNpMatching2DestroyContext>,					"sceNpMatching2DestroyContext",					'i', "i"      },
	{0x190FF903, &WrapI_I<sceNpMatching2ContextStart>,						"sceNpMatching2ContextStart",					'i', "i"      },
	{0x2B3892FC, &WrapI_I<sceNpMatching2ContextStop>,						"sceNpMatching2ContextStop",					'i', "i"      },

	{0x1421514B, &WrapI_IU<sceNpMatching2SetDefaultRoomEventOptParam>,		"sceNpMatching2SetDefaultRoomEventOptParam",	'i', "ix"    },
	{0xD13491AB, &WrapI_IU<sceNpMatching2SetDefaultRoomMessageOptParam>,	"sceNpMatching2SetDefaultRoomMessageOptParam",	'i', "ix"    },
	{0xE6C93DBD, &WrapI_IUUU<sceNpMatching2SetRoomDataInternal>,			"sceNpMatching2SetRoomDataInternal",			'i', "ixxx"   },
	{0xE313E586, &WrapI_IUUU<sceNpMatching2GetRoomDataInternal>,			"sceNpMatching2GetRoomDataInternal",			'i', "ixxx"   },
	{0xEF683F4F, &WrapI_IUUUUUUUU<sceNpMatching2GetRoomDataInternalLocal>,	"sceNpMatching2GetRoomDataInternalLocal",		'i', "ixxxxxxx"   },
	{0xD7D4AEB2, &WrapI_IUUU<sceNpMatching2SetRoomDataExternal>,			"sceNpMatching2SetRoomDataExternal",			'i', "ixxx"   },
	{0x12C5A111, &WrapI_IUUU<sceNpMatching2GetRoomDataExternalList>,		"sceNpMatching2GetRoomDataExternalList",		'i', "ixxx"   },
	{0xF739BE92, &WrapI_IUUUUU<sceNpMatching2GetRoomPasswordLocal>,			"sceNpMatching2GetRoomPasswordLocal",			'i', "ixxxxx" },

	{0xAAD0946A, &WrapI_IUUUUU<sceNpMatching2CreateJoinRoom>,				"sceNpMatching2CreateJoinRoom",					'i', "ixxxxx" },
	{0x7BBFC427, &WrapI_IUUUUU<sceNpMatching2JoinRoom>,						"sceNpMatching2JoinRoom",						'i', "ixxxxx" },
	{0xC870535A, &WrapI_IUUU<sceNpMatching2LeaveRoom>,						"sceNpMatching2LeaveRoom",						'i', "ixxx"   },
	{0x81C13E6D, &WrapI_IUUU<sceNpMatching2SearchRoom>,						"sceNpMatching2SearchRoom",						'i', "ixxx"   },
	{0xF940D9AD, &WrapI_IUUU<sceNpMatching2SendRoomMessage>,				"sceNpMatching2SendRoomMessage",				'i', "ixxx"   },
	{0x55F7837F, &WrapI_IUUU<sceNpMatching2SendRoomChatMessage>,			"sceNpMatching2SendRoomChatMessage",			'i', "ixxx"   },
	{0x495E97BD, &WrapI_IUUU<sceNpMatching2GrantRoomOwner>,					"sceNpMatching2GrantRoomOwner",					'i', "ixxx"   },

	{0x80F61558, &WrapI_IUUUUUU<sceNpMatching2GetRoomMemberIdListLocal>,		"sceNpMatching2GetRoomMemberIdListLocal",		'i', "ixxxxxx"  },
	{0x7DAA8A90, &WrapI_IUUU<sceNpMatching2SetRoomMemberDataInternal>,		"sceNpMatching2SetRoomMemberDataInternal",		'i', "ixxx"   },
	{0xF22C7ADC, &WrapI_IUUUUUUUU<sceNpMatching2GetRoomMemberDataInternalLocal>,	"sceNpMatching2GetRoomMemberDataInternalLocal",	'i', "ixxxxxxx"   },
	{0xA5775DBF, &WrapI_IUUU<sceNpMatching2GetRoomMemberDataInternal>,		"sceNpMatching2GetRoomMemberDataInternal",		'i', "ixxx"   },
	{0x5C7DB6A4, &WrapI_IUUU<sceNpMatching2GetRoomMemberDataInternalList>,	"sceNpMatching2GetRoomMemberDataInternalList",	'i', "ixxx"   },
	{0xFBF494C0, &WrapI_IUUU<sceNpMatching2GetRoomMemberDataExternalList>,	"sceNpMatching2GetRoomMemberDataExternalList",	'i', "ixxx"   },
	{0x97529ECC, &WrapI_IUUU<sceNpMatching2KickoutRoomMember>,				"sceNpMatching2KickoutRoomMember",				'i', "ixxx"   },
	// Fake function for PPSSPP's use.
	{0X756E6F28, &WrapV_V<SceNpMatching2Thread>,							"SceNpMatching2",					'v', ""		  },
};

void Register_sceNpMatching2()
{
	RegisterHLEModule("sceNpMatching2", ARRAY_SIZE(sceNpMatching2), sceNpMatching2);
}
