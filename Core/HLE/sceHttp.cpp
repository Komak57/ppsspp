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

#include <sstream>
#include <iterator>
#include <numeric>
#include <mutex>
#include <algorithm>
#include <cctype> // for std::tolower

#include "Core/HLE/sceHttp.h"
#include "Core/Net/HTTPConnection.h"
#include "Core/Core.h"
#include "Common/Serialize/Serializer.h"
#include "Common/Serialize/SerializeFuncs.h"
#include "Core/CoreTiming.h"
#include "Core/MemMap.h"
#include "Core/HLE/HLE.h"
#include "Core/HLE/KernelWaitHelpers.h"
#include "Core/HLE/FunctionWrappers.h"
#include "Core/HLE/sceKernelMemory.h"
#include "Core/HLE/sceNet.h"
#include "Core/Debugger/MemBlockInfo.h"
#include "Common/StringUtils.h"
#include "Common/LogReporting.h"
#include "Common/Net/URL.h"
#include "Core/HLE/sceNetInet.h"
#include <Common/File/FileDescriptor.h>

std::map<u32, std::shared_ptr<HTTPTemplate>> httpObjects;
static std::mutex httpLock;

bool httpInited = false;
bool httpsInited = false;
bool httpCacheInited = false;

// Minimal struct to track PSP threads blocked on HTTP
struct WaitHTTPInfo {
	WaitHTTPInfo(SceUID tid) : threadID(tid) {}

	SceUID threadID;    // The PSP thread that is blocked
};

// Vector to store all blocked HTTP threads
std::vector<WaitHTTPInfo> httpWaitingThreads;

u32 NextObjectID() {
	if (httpObjects.empty())
		return 0;
	return httpObjects.rbegin()->first + 1;
}

HTTPTemplate bufferTemplate;
//static SSL_CTX* pspSslCtx = nullptr;

// ============================================================================
// SendRequest completion: the host worker thread only writes PODs on the
// request (hostDone/hostResult/byte counters); this emu-thread tick observes
// completion and schedules the resume with the hardware-measured call cost as
// a delay. Resuming from the host thread (the old model) made the resume
// instant wall-clock dependent - the source of the debug/release race.
// ============================================================================
static const int HTTP_SEND_TICK_US = 200;  // same grid as the netInet resume poll
static int httpSendTickEvent = -1;
static int httpResumeEvent = -1;
static std::vector<int> g_httpPendingSends;  // requestIDs in flight; emu thread only

static void __HttpResumeFinish(u64 userdata, int cyclesLate) {
	SceUID tid = (SceUID)(u32)userdata;
	int result = (int)(u32)(userdata >> 32);
	if (HLEKernel::VerifyWait(tid, WAITTYPE_ASYNCIO, tid))
		__KernelResumeThreadFromWait(tid, result);
}

static void __HttpSendTick(u64 userdata, int cyclesLate) {
	// Deliver any ready sceNetInet command-stream recvs FIRST. sceHttp (host
	// worker) and sceNetInet (emu-thread op grid) resume PSP threads through
	// independent mechanisms with no shared order; on hardware the single
	// cooperative scheduler serialized all of it. A command recv that became
	// ready in this same window must reach the game before the HTTP response,
	// or the ComStream frame parser desyncs. Draining netInet ops here gives
	// commands that ordering, collapsing the two domains toward one order.
	__NetInetDrainOps();

	bool anyPending = false;
	for (size_t i = 0; i < g_httpPendingSends.size(); ) {
		int id = g_httpPendingSends[i];
		HTTPRequest *req = nullptr;
		{
			std::lock_guard<std::mutex> guard(httpLock);
			auto it = httpObjects.find(id);
			if (it != httpObjects.end() && strcmp(it->second->className(), name_HTTPRequest) == 0)
				req = static_cast<HTTPRequest *>(it->second.get());
		}
		if (!req) {
			// Request deleted while in flight (sceHttpDeleteRequest releases the
			// parked thread itself) - just drop the entry.
			g_httpPendingSends.erase(g_httpPendingSends.begin() + i);
			continue;
		}
		if (!req->hostDone) {
			anyPending = true;
			i++;
			continue;
		}
		g_httpPendingSends.erase(g_httpPendingSends.begin() + i);
		SceUID tid = req->ThreadID;
		if (!HLEKernel::VerifyWait(tid, WAITTYPE_ASYNCIO, tid))
			continue;  // thread was released some other way (terminate/delete)
		int result = req->hostResult;
		// Resume the PSP infra thread AFTER a per-request emulated delivery
		// cost, scheduled in g_httpPendingSends (ISSUE) order. This mirrors the
		// firmware's synchronous sceHttpSendRequest (libhttp.prx 00001e28 ->
		// FUN_00002334 -> FUN_00000cb0), which blocks the calling thread for
		// roughly a send+header-delivery duration before it returns. costUs is
		// byte-proportional (send bytes/40 + header bytes/70), exactly the
		// formula the firmware's recv/transfer pacing implies, so a small
		// LoginRequest (0x1e01) reply lands a short while after its send while
		// the larger ScreenShot (0x1e19) delivery takes proportionally longer.
		//
		// The delta is applied IN ISSUE ORDER (we walk g_httpPendingSends front
		// to back and each resume is scheduled from the same emu-time instant),
		// which is what the previous "independent per-request scheduling"
		// regression got wrong: a smaller response could resume before a larger
		// one that was issued earlier, reordering the responses the game's
		// ComStream framer expects in sequence. Scheduling in issue order keeps
		// the 0x1e01 reply ahead of the 0x1e19 body deterministically, so the
		// infra thread's recv sub-phase never sees the image in the small
		// command's buffer.
		int costUs = NETINET_SEND_BASE_US
		           + req->bytesSentOut.load() / NETINET_SEND_PER_DIV
		           + req->headerBytesIn.load() / NETINET_RECV_PER_DIV;
		CoreTiming::ScheduleEvent(usToCycles(costUs), httpResumeEvent,
		                          (u64)(u32)tid | ((u64)(u32)result << 32));
		anyPending = true;
	}
	if (anyPending)
		CoreTiming::ScheduleEvent(usToCycles(HTTP_SEND_TICK_US), httpSendTickEvent, 0);
}

void __HttpInit() {
	httpSendTickEvent = CoreTiming::RegisterEvent("HttpSendTick", __HttpSendTick);
	httpResumeEvent = CoreTiming::RegisterEvent("HttpSendResume", __HttpResumeFinish);
	g_httpPendingSends.clear();
}

void __HttpDoState(PointerWrap &p) {
	auto s = p.Section("sceHttp", 1);
	if (!s) {
		// State predates this section. CoreTiming's load has still wiped our
		// event callbacks, so re-attach them or every later sceHttpSendRequest
		// parks forever on a dead tick ("unregistered event" savestate error).
		CoreTiming::RestoreRegisterEvent(httpSendTickEvent, "HttpSendTick", __HttpSendTick);
		CoreTiming::RestoreRegisterEvent(httpResumeEvent, "HttpSendResume", __HttpResumeFinish);
		g_httpPendingSends.clear();
		return;
	}
	Do(p, httpSendTickEvent);
	CoreTiming::RestoreRegisterEvent(httpSendTickEvent, "HttpSendTick", __HttpSendTick);
	Do(p, httpResumeEvent);
	CoreTiming::RestoreRegisterEvent(httpResumeEvent, "HttpSendResume", __HttpResumeFinish);
	if (p.mode == p.MODE_READ) {
		// In-flight host transfers don't survive savestates (net convention):
		// the worker threads and completion flags belong to the old timeline.
		g_httpPendingSends.clear();
	}
}

void __HttpShutdown() {
	std::lock_guard<std::mutex> guard(httpLock);
	httpInited = false;
	httpsInited = false;
	httpCacheInited = false;
	g_httpPendingSends.clear();

	for (const auto& it : httpObjects) {
		if (strcmp(it.second->className(), name_HTTPRequest) == 0)
			(static_cast<HTTPRequest*>(it.second.get()))->abortRequest();
	}
	httpObjects.clear();
}

// id: ID of the template or connection
int sceHttpSetResolveRetry(int connectionID, int retryCount) {
	WARN_LOG(Log::HTTP, "UNTESTED sceHttpSetResolveRetry(%d, %d)", connectionID, retryCount);
	if (connectionID <= 0 || connectionID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(connectionID)->second;
	if (strcmp(http_object->className(), name_HTTPTemplate) != 0 && strcmp(http_object->className(), name_HTTPConnection) != 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s or %s", connectionID, http_object->className(), name_HTTPTemplate, name_HTTPConnection);

	http_object->setResolveRetry(retryCount);
	return 0;
}

static int sceHttpInit(int poolSize) {
	WARN_LOG(Log::HTTP, "UNTESTED sceHttpInit(%i) at %08x", poolSize, currentMIPS->pc);
	if (httpInited)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_ALREADY_INITED, "http already inited");

	std::lock_guard<std::mutex> guard(httpLock);
	httpObjects.clear();
	// Reserve at least 1 element to prevent ::begin() from returning null when no element has been added yet
	//httpObjects.reserve(1);
	// sceHttpsInit fails if we don't have something in httpObjects
	u32 id = NextObjectID();
	httpObjects[id] = std::make_shared<HTTPTemplate>();
	httpInited = true;
	return id; // should we return the template id?
}

static int sceHttpEnd() {
	WARN_LOG(Log::HTTP, "UNTESTED sceHttpEnd()");
	std::lock_guard<std::mutex> guard(httpLock);
	httpObjects.clear();
	httpInited = false;
	return 0;
}

static int sceHttpInitCache(int size) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpInitCache(%d)", size);
	httpCacheInited = true;
	return 0;
}

static int sceHttpEndCache() {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpEndCache()");
	httpCacheInited = false;
	return 0;
}

static int sceHttpEnableCache(int templateID) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpEnableCache(%d)", templateID);
	return 0;
}

// FIXME: Can be TemplateID or ConnectionID ? Megaman PoweredUp seems to use both id on sceHttpDisableCache
static int sceHttpDisableCache(int templateID) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpDisableCache(%d)", templateID);
	return 0;
}

static u32 sceHttpGetProxy(u32 id, u32 activateFlagPtr, u32 modePtr, u32 proxyHostPtr, u32 len, u32 proxyPort) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpGetProxy(%d, %x, %x, %x, %d, %x)", id, activateFlagPtr, modePtr, proxyHostPtr, len, proxyPort);
	return 0;
}

static int sceHttpGetStatusCode(int requestID, u32 statusCodePtr) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpGetStatusCode(%d, %x)", requestID, statusCodePtr);
	if (requestID <= 0 || requestID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	if (!Memory::IsValidRange(statusCodePtr, 4))
		return hleLogError(Log::HTTP, -1, "invalid arg"); //SCE_HTTP_ERROR_INVALID_VALUE;

	const auto& req = (HTTPRequest*)httpObjects.find(requestID)->second.get();
	// FIXME: According to JPCSP, try to connect the request first
	//req->connect();
	int status = req->getStatusCode();
	
	DEBUG_LOG(Log::HTTP, "StatusCode = %d (in) => %d (out)", Memory::ReadUnchecked_U32(statusCodePtr), status);
	Memory::WriteUnchecked_U32(status, statusCodePtr);
	NotifyMemInfo(MemBlockFlags::WRITE, statusCodePtr, 4, "HttpGetStatusCode");
	return 0;
}

// Games will repeatedly called sceHttpReadData until it returns (the size read into the data buffer) 0
// FIXME: sceHttpReadData seems to be blocking current thread, since hleDelayResult can make Download progressbar to moves progressively instead of instantly jump to 100%
static int sceHttpReadData(int requestID, u32 dataPtr, u32 dataSize) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpReadData(%d, %x, %d)", requestID, dataPtr, dataSize);
	if (requestID <= 0 || requestID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	if (!Memory::IsValidRange(dataPtr, dataSize)) 
		return hleLogError(Log::HTTP, -1, "invalid arg"); // SCE_HTTP_ERROR_INVALID_VALUE

	const auto& req = (HTTPRequest*)httpObjects.find(requestID)->second.get();
	// FIXME: According to JPCSP, try to connect the request first
	//req->connect();

	//DEBUG_LOG(Log::HTTP, "Entity remaining: size = %d / %d", req->getResponseRemainingContentLength(), req->getResponseContentLength());
	//if (req->getResponseContentLength()) == 0)
	//	return hleLogError(SCENET, SCE_HTTP_ERROR_NO_CONTENT_LENGTH, "no content length");
	int retval = req->readData(dataPtr, dataSize);
	if (retval < 0) {
		hleEatMicro(NETINET_FAIL_US);
		return hleLogError(Log::sceNet, retval, "Invalid Data Response");
	}

	// Debug Print
	if (retval > 0) {
		u8* data = (u8*)Memory::GetPointerUnchecked(dataPtr);
		char* strdata = new char[retval];
		memcpy(strdata, data, retval);
		DEBUG_HEXLOG(Log::HTTP, "Data Dump:", strdata, retval, 386);
		/*std::string datahex;
		DataToHexString(10, 0, data, retval, &datahex);
		DEBUG_LOG(Log::HTTP, "Data Dump (%d bytes):\n%s", retval, datahex.c_str());*/
		// Pace each body chunk with the firmware recv cost AND yield while doing
		// so. hleEatMicro only advances the clock - it never reschedules, so the
		// thread runs every chunk back-to-back and finishes the whole transfer
		// without letting other PSP threads (e.g. the matching2 RoomMessage
		// handler) run in between. On hardware each recv blocks and yields, so
		// those threads interleave and finish first. hleDelayResult parks this
		// thread for the chunk's cost and lets the scheduler run them, restoring
		// the hardware ordering. Deterministic (emulated-time, not host-time).
		// Cost is byte-proportional (base + bytes/70): a large ScreenShot body
		// therefore takes proportionally longer to deliver than a small Login
		// reply, exactly as the emulated link rate would make it. This is the
		// lever that keeps the 0x1e01 (small) reply's recv phase from overlapping
		// the 0x1e19 (image) delivery.
		return hleDelayResult(hleLogDebug(Log::HTTP, retval), "http recv pacing",
		                      NETINET_RECV_BASE_US + retval / NETINET_RECV_PER_DIV);
	}

	// retval == 0 is clean EOF; no body delivered, so no recv pacing / yield.
	return hleLogDebug(Log::HTTP, retval);
}

static int sceHttpSendRequest(int requestID, u32 dataPtr, u32 dataSize) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpSendRequest(%d, %x, %d)", requestID, dataPtr, dataSize);
	if (!httpInited)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_BEFORE_INIT, "http not initialized yet");

	if (requestID <= 0 || requestID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	if (dataSize > 0 && !Memory::IsValidRange(dataPtr, dataSize))
		return hleLogError(Log::HTTP, -1, "invalid arg"); // SCE_HTTP_ERROR_INVALID_VALUE

	const auto& req = (HTTPRequest*)httpObjects.find(requestID)->second.get();

	// Firmware rejects a request that's already in flight (conn in-use guard).
	if (std::find(g_httpPendingSends.begin(), g_httpPendingSends.end(), requestID) != g_httpPendingSends.end())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_BUSY, "request already in flight");

	req->ThreadID = __KernelGetCurThread();
	// A previous completed transaction may still own the worker thread object;
	// assigning over a joinable std::thread would call std::terminate.
	if (req->handthread.joinable())
		req->handthread.join();
	req->hostDone = false;
	req->hostResult = 0;

	// Run the actual sendRequest on the host asynchronously. The worker writes
	// only POD state; __HttpSendTick (emu thread) observes hostDone and resumes.
	req->handthread = std::thread([req, dataPtr, dataSize]() {
		req->connecting = true;
		int result = req->sendRequest(dataPtr, dataSize);
		req->connecting = false;
		req->hostResult = result;
		req->hostDone = true;  // last write - published to the tick
	});

	g_httpPendingSends.push_back(requestID);
	if (g_httpPendingSends.size() == 1)
		CoreTiming::ScheduleEvent(usToCycles(HTTP_SEND_TICK_US), httpSendTickEvent, 0);

	// Park until the tick observes completion. The game sees the resume value
	// (scheduled with the measured call cost); this return value is discarded.
	__KernelWaitCurThread(WAITTYPE_ASYNCIO, req->ThreadID, 0, 0, false, "sceHttpSendRequest");
	return hleNoLog(0);
}

static int sceHttpDeleteRequest(int requestID) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpDeleteRequest(%d)", requestID);
	std::lock_guard<std::mutex> guard(httpLock);
	if (requestID <= 0 || requestID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(requestID)->second;
	if (strcmp(http_object->className(), name_HTTPRequest) != 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s", requestID, http_object->className(), name_HTTPRequest);

	const auto& req = (HTTPRequest*)http_object.get();
	// If a SendRequest is still in flight on this request, release its parked
	// thread so it doesn't wait forever on an object that's going away.
	auto pending = std::find(g_httpPendingSends.begin(), g_httpPendingSends.end(), requestID);
	if (pending != g_httpPendingSends.end()) {
		g_httpPendingSends.erase(pending);
		if (HLEKernel::VerifyWait(req->ThreadID, WAITTYPE_ASYNCIO, req->ThreadID))
			__KernelResumeThreadFromWait(req->ThreadID, SCE_HTTP_ERROR_ABORTED);
	}
	if (req->handthread.joinable()) {
		req->handthread.join();
	}
	//httpObjects.erase(httpObjects.begin() + requestID - 1);
	httpObjects.erase(requestID);
	return 0;
}

// id: ID of the template, connection or request 
static int sceHttpDeleteHeader(int id, const char *name) {
	WARN_LOG(Log::HTTP, "UNTESTED sceHttpDeleteHeader(%d, %s)", id, safe_string(name));
	if (id <= 0 || id >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& req = (HTTPRequest*)httpObjects.find(id)->second.get();
	return req->removeRequestHeader(name);
}

static int sceHttpDeleteConnection(int connectionID) {
	WARN_LOG(Log::HTTP, "UNTESTED sceHttpDisableCache(%d)", connectionID);
	std::lock_guard<std::mutex> guard(httpLock);
	if (connectionID <= 0 || connectionID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(connectionID)->second;
	if (strcmp(http_object->className(), name_HTTPConnection) != 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s", connectionID, http_object->className(), name_HTTPConnection);

	const auto& conn = (HTTPConnection*)httpObjects.find(connectionID)->second.get();
	
	conn->Disconnect();
	conn->DestroySession(connectionID);
	//httpObjects.erase(httpObjects.begin() + connectionID - 1);
	httpObjects.erase(connectionID);
	return 0;
}

// id: ID of the template, connection or request
static int sceHttpSetConnectTimeOut(int templateID, u32 timeout) {
	WARN_LOG(Log::HTTP, "UNTESTED sceHttpSetConnectTimeout(%d, %d)", templateID, timeout);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& conn = httpObjects.find(templateID)->second.get();
	conn->setConnectTimeout(timeout);
	return 0;
}

// id: ID of the template, connection or request
static int sceHttpSetSendTimeOut(int templateID, u32 timeout) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpSetSendTimeout(%d, %d)", templateID, timeout);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& conn = httpObjects.find(templateID)->second.get();
	conn->setSendTimeout(timeout);
	return 0;
}

static u32 sceHttpSetProxy(u32 templateID, u32 activateFlagPtr, u32 mode, u32 newProxyHostPtr, u32 newProxyPort) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpSetProxy(%d, %x, %x, %x, %d)", templateID, activateFlagPtr, mode, newProxyHostPtr, newProxyPort);
	std::lock_guard<std::mutex> guard(httpLock);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& conn = httpObjects.find(templateID)->second.get();
	conn->setProxy();

	return 0;
}

// id: ID of the template or connection
static int sceHttpEnableCookie(int templateID) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpEnableCookie(%d)", templateID);
	std::lock_guard<std::mutex> guard(httpLock);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& conn = httpObjects.find(templateID)->second.get();
	conn->enableCookie();

	return 0;
}

// id: ID of the template or connection
static int sceHttpEnableKeepAlive(int templateID) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpEnableKeepAlive(%d)", templateID);
	std::lock_guard<std::mutex> guard(httpLock);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& conn = httpObjects.find(templateID)->second.get();
	conn->enableKeepAlive();

	return 0;
}

// id: ID of the template or connection
static int sceHttpDisableCookie(int templateID) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpDisableCookie(%d)", templateID);
	std::lock_guard<std::mutex> guard(httpLock);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& conn = httpObjects.find(templateID)->second.get();
	conn->enableCookie();

	return 0;
}

// id: ID of the template or connection
static int sceHttpDisableKeepAlive(int templateID) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpDisableKeepAlive(%d)", templateID);
	std::lock_guard<std::mutex> guard(httpLock);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& conn = httpObjects.find(templateID)->second.get();
	conn->enableKeepAlive();

	return 0;
}

static int sceHttpsInit(int ctxId, int certPtr, int unknown3, int unknown4) {
	WARN_LOG(Log::HTTP, "UNTESTED sceHttpsInit(%d, %x, %d, %d)", ctxId, certPtr, unknown3, unknown4);
	if (httpsInited) {
		return 0;  // Already initialized
	}

	// Patapon3 doesn't provide a certPtr
    // Portable Ops doesn't provide a certPtr
	if (certPtr == 0)
		WARN_LOG(Log::sceNet, "sceHttpsInit: No cert provided");

	if (certPtr != 0) {

		u32 memPtr = Memory::ReadUnchecked_U32(certPtr);
		if (!Memory::IsValidRange(memPtr, 1)) {
			ERROR_LOG(Log::sceNet, "sceHttpsInit: certPtr points to invalid address: %08x", certPtr);
			return -1;
		}

		u32 certAddr = Memory::ReadUnchecked_U32(memPtr);
		if (!Memory::IsValidRange(certAddr, 1)) {
			ERROR_LOG(Log::sceNet, "sceHttpsInit: certAddrPtr points to invalid address: %08x", memPtr);
			return -1;
		}

		// Read 8192 bytes of data until we reach a zero terminal
		std::string certPEM = "";
		for (size_t i = 0; i < 8192; ++i) {
			if (!Memory::IsValidAddress(certAddr + i)) {
				ERROR_LOG(Log::sceNet, "sceHttpsInit: Invalid memory at PEM offset %08x", certAddr + i);
				return -1;
			}

			u8 ch = Memory::ReadUnchecked_U8(certAddr + i);
			if (ch == 0)
				break;

			certPEM.push_back(ch);
		}
		INFO_LOG(Log::sceNet, "%s - CERTIFICATE:", __FUNCTION__);
		size_t i = 0;
		while (i < certPEM.size()) {
			size_t newline = certPEM.find('\n', i);
			size_t end = std::min(i + 64, newline != std::string::npos ? newline + 1 : certPEM.size());
			INFO_LOG(Log::sceNet, "%s - %s", __FUNCTION__, certPEM.substr(i, end - i).c_str());
			i = end;
		}

		bufferTemplate.setCert(certPEM);
	}
	bufferTemplate.tls.enabled = true;
	httpsInited = true;
	return 0;
}

static int sceHttpsInitWithPath(int unknown1, int unknown2, int unknown3) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpsInitWithPath(%d, %d, %d)", unknown1, unknown2, unknown3);
	httpsInited = true;
	return 0;
}

static int sceHttpsEnd() {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpsEnd()");
	httpsInited = false;
	return 0;
}

static int sceHttpsEnableOption(int optionId) {
	// sceHttpsEnableOption accepts the ssl flags, not an id
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpsEnableOption(%d)", optionId);
	switch (optionId) {
	default:
		WARN_LOG(Log::HTTP, "%s - UNKNOWN %d Enabled", __FUNCTION__, optionId);
		break;
	}
	bufferTemplate.enableOption(optionId);
	return 0;
}

static int sceHttpsDisableOption(int optionId) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpsDisableOption(%d)", optionId);
	switch (optionId) {
	default:
		WARN_LOG(Log::HTTP, "%s - UNKNOWN %d Disabled", __FUNCTION__, optionId);
		break;
	}
	bufferTemplate.disableOption(optionId);
	return 0;
}

// Parameter "method" should be one of PSPHttpMethod's listed entries
static int sceHttpCreateRequest(int connectionID, int method, const char *path, u64 contentLength) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpCreateRequest(%d, %d, %s, %llu)", connectionID, method, safe_string(path), contentLength);
	std::lock_guard<std::mutex> guard(httpLock);
	if (connectionID <= 0 || connectionID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(connectionID)->second;
	if (strcmp(http_object->className(),name_HTTPConnection) != 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s", connectionID, http_object->className(), name_HTTPConnection);

	if (method < PSPHttpMethod::PSP_HTTP_METHOD_GET || method > PSPHttpMethod::PSP_HTTP_METHOD_HEAD)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_UNKNOWN_METHOD, "unknown method");

	int objId = NextObjectID();
	auto req = std::make_shared<HTTPRequest>(connectionID, method, path ? path : "", contentLength);
	if (req->getErrorCode() < 0)
		return hleLogError(Log::HTTP, req->getErrorCode());
	httpObjects[objId] = req;
	return hleLogDebug(Log::HTTP, objId);
}

// FIXME: port type is probably u16 (but passed in a single register anyway, so type doesn't matter)
static int sceHttpCreateConnection(int templateID, const char *hostString, const char *scheme, u32 port, int enableKeepalive) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpCreateConnection(%d, %s, %s, %d, %d)", templateID, safe_string(hostString), safe_string(scheme), port, enableKeepalive);
	std::lock_guard<std::mutex> guard(httpLock);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(templateID)->second;
	if (strcmp(http_object->className(), name_HTTPTemplate) != 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s", templateID, http_object->className(), name_HTTPTemplate);

	// TODO: Look up hostString in DNS here.
	int objId = NextObjectID();
	auto conn = std::make_shared<HTTPConnection>(templateID, hostString ? hostString : "", scheme ? scheme : "", port, enableKeepalive);
	if (int err = conn->GetLastError() < 0)
		return hleLogError(Log::HTTP, err, "Could not create connection");
	//conn->InitializeSSL();
	//conn->Connect();
	httpObjects[objId] = conn;
	conn->InitSession(objId);
	return hleLogDebug(Log::HTTP, objId);
}

static int sceHttpGetNetworkErrno(int request, u32 errNumPtr) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpGetNetworkErrno(%d, %x)", request, errNumPtr);
	if (Memory::IsValidRange(errNumPtr, 4)) {
		INFO_LOG(Log::HTTP, "Input errNum = %d", Memory::ReadUnchecked_U32(errNumPtr));
		Memory::WriteUnchecked_U32(0, errNumPtr); // dummy error code 0 (no error?)
		NotifyMemInfo(MemBlockFlags::WRITE, errNumPtr, 4, "HttpGetNetworkErrno");
	}
	return 0;
}

// id: ID of the template, connection or request
static int sceHttpAddExtraHeader(int id, const char *name, const char *value, int unknown) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpAddExtraHeader(%d, %s, %s, %d)", id, safe_string(name), safe_string(value), unknown);
	if (id <= 0 || id >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& req = httpObjects.find(id)->second.get();
	return req->addRequestHeader(name, value, unknown);
}

static int sceHttpAbortRequest(int requestID) {
	WARN_LOG(Log::HTTP, "UNTESTED sceHttpAbortRequest(%d)", requestID);
	if (requestID <= 0 || requestID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto& req = (HTTPRequest*)httpObjects.find(requestID)->second.get();
	return req->abortRequest();
}

static int sceHttpDeleteTemplate(int templateID) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpDeleteTemplate(%d)", templateID);
	std::lock_guard<std::mutex> guard(httpLock);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(templateID)->second;
	if (strcmp(http_object->className(), name_HTTPTemplate) != 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s", templateID, http_object->className(), name_HTTPTemplate);

	httpObjects.erase(templateID);
	return 0;
}

static int sceHttpSetMallocFunction(u32 mallocFuncPtr, u32 freeFuncPtr, u32 reallocFuncPtr) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpSetMallocFunction(%x, %x, %x)", mallocFuncPtr, freeFuncPtr, reallocFuncPtr);
	return 0;
}

// id: ID of the template or connection
static int sceHttpSetResolveTimeOut(int id, u32 timeout) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpSetResolveTimeOut(%d, %d)", id, timeout);
	if (id <= 0 || id >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(id)->second;
	if ((strcmp(http_object->className(), name_HTTPTemplate) != 0) && (strcmp(http_object->className(), name_HTTPConnection) != 0))
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s or %s", id, http_object->className(), name_HTTPTemplate, name_HTTPConnection);

	http_object->setResolveTimeout(timeout);
	return 0;
}

//typedef int(* SceHttpsCallback) (unsigned int verifyEsrr, void *const sslCert[], int certNum, void *userArg)
static int sceHttpsSetSslCallback(int id, u32 callbackFuncPtr, u32 userArgPtr) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpsSetSslCallback(%d, %x, %x)", id, callbackFuncPtr, userArgPtr);
	return 0;
}

//typedef int(*SceHttpRedirectCallback) (int request, int statusCode, int* method, const char* location, void* userArg);
static int sceHttpSetRedirectCallback(int requestID, u32 callbackFuncPtr, u32 userArgPtr) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpSetRedirectCallback(%d, %x, %x)", requestID, callbackFuncPtr, userArgPtr);
	return 0;
}

//typedef int(*SceHttpAuthInfoCallback) (int request, SceHttpAuthType authType, const char* realm, char* username, char* password, int needEntity, unsigned char** entityBody, unsigned int* entitySize, int* save, void* userArg);
static int sceHttpSetAuthInfoCallback(int id, u32 callbackFuncPtr, u32 userArgPtr) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpSetAuthInfoCallback(%d, %x, %x)", id, callbackFuncPtr, userArgPtr);
	return 0;
}

static int sceHttpSetAuthInfoCB(int id, u32 callbackFuncPtr) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpSetAuthInfoCB(%d, %x)", id, callbackFuncPtr);
	return 0;
}

// id: ID of the template or connection
static int sceHttpEnableRedirect(int id) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpEnableRedirect(%d)", id);
	return 0;
}

static int sceHttpEnableAuth(int templateID) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpEnableAuth(%d)", templateID);
	return 0;
}

// id: ID of the template or connection
static int sceHttpDisableRedirect(int id) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpDisableRedirect(%d)", id);
	return 0;
}

static int sceHttpDisableAuth(int templateID) {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpDisableAuth(%d)", templateID);
	return 0;
}

static int sceHttpSaveSystemCookie() {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpSaveSystemCookie()");
	return 0;
}

static int sceHttpsLoadDefaultCert(int unknown1, int unknown2) {
	WARN_LOG(Log::HTTP, "UNTESTED sceHttpLoadDefaultCert(%d, %d)", unknown1, unknown2);
	bufferTemplate.useDefaultCerts = 1;
	return 0;
}

static int sceHttpLoadSystemCookie() {
	ERROR_LOG(Log::HTTP, "UNIMPL sceHttpLoadSystemCookie()");
	return 0;
}

// PSP Browser seems to set userAgent to 0 and later set the User-Agent header using sceHttpAddExtraHeader
static int sceHttpCreateTemplate(const char *userAgent, int httpVer, int autoProxyConf) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpCreateTemplate(%s, %d, %d) at %08x", safe_string(userAgent), httpVer, autoProxyConf, currentMIPS->pc);
	// Reporting to find more games to be tested
	WARN_LOG_REPORT_ONCE(sceHttpCreateTemplate, Log::HTTP, "UNTESTED sceHttpCreateTemplate(%s, %d, %d)", safe_string(userAgent), httpVer, autoProxyConf);
	std::lock_guard<std::mutex> guard(httpLock);
	auto tmplate = std::make_shared<HTTPTemplate>(userAgent ? userAgent : "", httpVer, autoProxyConf);
	// Copy buffer data to new template
	// FIXME: Find a more appropriate way to buffer HTTPS Options
	tmplate->CopyFrom(bufferTemplate);
	u32 id = NextObjectID();
	httpObjects[id] = tmplate;

	return hleLogDebug(Log::HTTP, id);
}

// Parameter "method" should be one of PSPHttpMethod's listed entries
static int sceHttpCreateRequestWithURL(int connectionID, int method, const char *url, u64 contentLength) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpCreateRequestWithURL(%d, %d, %s, %llx)", connectionID, method, safe_string(url), contentLength);
	std::lock_guard<std::mutex> guard(httpLock);
	if (connectionID <= 0 || connectionID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(connectionID)->second;
	if (strcmp(http_object->className(), name_HTTPConnection) != 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s", connectionID, http_object->className(), name_HTTPConnection);

	if (method < PSPHttpMethod::PSP_HTTP_METHOD_GET || method > PSPHttpMethod::PSP_HTTP_METHOD_HEAD)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_UNKNOWN_METHOD, "unknown method");

	Url baseURL(url ? url : "");
	if (!baseURL.Valid())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_URL, "invalid url");

	u32 id = NextObjectID();
	httpObjects[id] = std::make_shared<HTTPRequest>(connectionID, method, url ? url : "", contentLength);
	return hleLogDebug(Log::HTTP, id);
}

static int sceHttpCreateConnectionWithURL(int templateID, const char *url, int enableKeepalive) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpCreateConnectionWithURL(%d, %s, %d)", templateID, safe_string(url), enableKeepalive);
	std::lock_guard<std::mutex> guard(httpLock);
	if (templateID <= 0 || templateID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(templateID)->second;
	if (strcmp(http_object->className(), name_HTTPTemplate) != 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s", templateID, http_object->className(), name_HTTPTemplate);

	Url baseURL(url ? url: "");
	if (!baseURL.Valid())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_URL, "invalid url");

	u32 id = NextObjectID();
	httpObjects[id] = std::make_shared<HTTPConnection>(templateID, baseURL.Host().c_str(), baseURL.Protocol().c_str(), baseURL.Port(), enableKeepalive);
	return hleLogDebug(Log::HTTP, id);
}

// id: ID of the template or connection
static int sceHttpSetRecvTimeOut(int id, u32 timeout) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpSetRecvTimeOut(%d, %d)", id, timeout);
	if (id <= 0 || id >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	const auto http_object = httpObjects.find(id)->second;
	if (strcmp(http_object->className(), name_HTTPTemplate) != 0 && strcmp(http_object->className(), name_HTTPConnection) != 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "httpObjects[%d]%s is not a %s or %s", id, http_object->className(), name_HTTPTemplate, name_HTTPConnection);

	http_object->setRecvTimeout(timeout);
	return 0;
}

// FIXME: Headers should includes the "HTTP/MajorVer.MinorVer StatusCode Comment" line? so PSP Browser can parse it using sceParseHttpStatusLine
// Note: Megaman PoweredUp seems to have an invalid address stored at the headerAddrPtr location, may be the game expecting us (network library) to give them a valid header address?
static int sceHttpGetAllHeader(int requestID, u32 headerAddrPtr, u32 headerSizePtr) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpGetAllHeader(%d, %x, %x)", requestID, headerAddrPtr, headerSizePtr);
	if (requestID <= 0 || requestID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	if (!Memory::IsValidRange(headerAddrPtr, 4))
		return hleLogError(Log::HTTP, -1, "invalid arg"); //SCE_HTTP_ERROR_INVALID_VALUE;

	if (!Memory::IsValidRange(headerSizePtr, 4)) 
		return hleLogError(Log::HTTP, -1, "invalid arg"); //SCE_HTTP_ERROR_INVALID_VALUE;

	const auto& req = (HTTPRequest*)httpObjects.find(requestID)->second.get();
	// FIXME: According to JPCSP, try to connect the request first
	//req->connect();
	int retval = req->getAllResponseHeaders(headerAddrPtr, headerSizePtr);
	return hleLogDebug(Log::HTTP, retval);
}

// FIXME: contentLength is SceULong64 but this contentLengthPtr argument should be a 32bit pointer instead of 64bit, right?
static int sceHttpGetContentLength(int requestID, u32 contentLengthPtr) {
	DEBUG_LOG(Log::HTTP, "UNTESTED sceHttpGetContentLength(%d, %x)", requestID, contentLengthPtr);
	if (requestID <= 0 || requestID >= NextObjectID())
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_INVALID_ID, "invalid id");

	if (!Memory::IsValidRange(contentLengthPtr, 8))
		return hleLogError(Log::HTTP, -1, "invalid arg"); //SCE_HTTP_ERROR_INVALID_VALUE;

	const auto& req = (HTTPRequest*)httpObjects.find(requestID)->second.get();
	// FIXME: According to JPCSP, try to connect the request first
	//req->connect();
	int len = req->getResponseContentLength();
	if (len < 0)
		return hleLogError(Log::HTTP, SCE_HTTP_ERROR_NO_CONTENT_LENGTH, "no content length");

	DEBUG_LOG(Log::HTTP, "ContentLength = %lld (in) => %lld (out)", Memory::ReadUnchecked_U64(contentLengthPtr), (u64)len);
	Memory::WriteUnchecked_U64((u64)len, contentLengthPtr);
	NotifyMemInfo(MemBlockFlags::WRITE, contentLengthPtr, 8, "HttpGetContentLength");
	return hleLogDebug(Log::HTTP, 0, ": ContentLength => %d", len);
}

/*
0x62411801 sceSircsInit
0x19155a2f sceSircsEnd
0x71eef62d sceSircsSend
*/
const HLEFunction sceHttp[] = {
	{0XAB1ABE07, &WrapI_I<sceHttpInit>,                      "sceHttpInit",                    'i', "i"     },
	{0XD1C8945E, &WrapI_V<sceHttpEnd>,                       "sceHttpEnd",                     'i', ""      },
	{0XA6800C34, &WrapI_I<sceHttpInitCache>,                 "sceHttpInitCache",               'i', "i"     },
	{0X78B54C09, &WrapI_V<sceHttpEndCache>,                  "sceHttpEndCache",                'i', ""      },
	{0X59E6D16F, &WrapI_I<sceHttpEnableCache>,               "sceHttpEnableCache",             'i', "i"     },
	{0XCCBD167A, &WrapI_I<sceHttpDisableCache>,              "sceHttpDisableCache",            'i', "i"     },
	{0XD70D4847, &WrapU_UUUUUU<sceHttpGetProxy>,             "sceHttpGetProxy",                'x', "xxxxxx"},
	{0X4CC7D78F, &WrapI_IU<sceHttpGetStatusCode>,            "sceHttpGetStatusCode",           'i', "ix"    },
	{0XEDEEB999, &WrapI_IUU<sceHttpReadData>,                "sceHttpReadData",                'i', "ixx"   },
	{0XBB70706F, &WrapI_IUU<sceHttpSendRequest>,             "sceHttpSendRequest",             'i', "ixx"   },
	{0XA5512E01, &WrapI_I<sceHttpDeleteRequest>,             "sceHttpDeleteRequest",           'i', "i"     },
	{0X15540184, &WrapI_IC<sceHttpDeleteHeader>,             "sceHttpDeleteHeader",            'i', "is"    },
	{0X5152773B, &WrapI_I<sceHttpDeleteConnection>,          "sceHttpDeleteConnection",        'i', "i"     },
	{0X8ACD1F73, &WrapI_IU<sceHttpSetConnectTimeOut>,        "sceHttpSetConnectTimeOut",       'i', "ix"    },
	{0X9988172D, &WrapI_IU<sceHttpSetSendTimeOut>,           "sceHttpSetSendTimeOut",          'i', "ix"    },
	{0XF0F46C62, &WrapU_UUUUU<sceHttpSetProxy>,              "sceHttpSetProxy",                'x', "xxxxx" },
	{0X0DAFA58F, &WrapI_I<sceHttpEnableCookie>,              "sceHttpEnableCookie",            'i', "i"     },
	{0X78A0D3EC, &WrapI_I<sceHttpEnableKeepAlive>,           "sceHttpEnableKeepAlive",         'i', "i"     },
	{0X0B12ABFB, &WrapI_I<sceHttpDisableCookie>,             "sceHttpDisableCookie",           'i', "i"     },
	{0XC7EF2559, &WrapI_I<sceHttpDisableKeepAlive>,          "sceHttpDisableKeepAlive",        'i', "i"     },
	{0XE4D21302, &WrapI_IIII<sceHttpsInit>,                  "sceHttpsInit",                   'i', "iiii"  },
	{0XF9D8EB63, &WrapI_V<sceHttpsEnd>,                      "sceHttpsEnd",                    'i', ""      },
	{0X47347B50, &WrapI_IICU64<sceHttpCreateRequest>,        "sceHttpCreateRequest",           'i', "iisX"  },
	{0X8EEFD953, &WrapI_ICCUI<sceHttpCreateConnection>,      "sceHttpCreateConnection",        'i', "issxi" },
	{0XD081EC8F, &WrapI_IU<sceHttpGetNetworkErrno>,          "sceHttpGetNetworkErrno",         'i', "ix"    },
	{0X3EABA285, &WrapI_ICCI<sceHttpAddExtraHeader>,         "sceHttpAddExtraHeader",          'i', "issi"  },
	{0XC10B6BD9, &WrapI_I<sceHttpAbortRequest>,              "sceHttpAbortRequest",            'i', "i"     },
	{0XFCF8C055, &WrapI_I<sceHttpDeleteTemplate>,            "sceHttpDeleteTemplate",          'i', "i"     },
	{0XF49934F6, &WrapI_UUU<sceHttpSetMallocFunction>,       "sceHttpSetMallocFunction",       'i', "xxx"   },
	{0X03D9526F, &WrapI_II<sceHttpSetResolveRetry>,          "sceHttpSetResolveRetry",         'i', "ii"    },
	{0X47940436, &WrapI_IU<sceHttpSetResolveTimeOut>,        "sceHttpSetResolveTimeOut",       'i', "ix"    },
	{0X2A6C3296, &WrapI_IU<sceHttpSetAuthInfoCB>,            "sceHttpSetAuthInfoCB",           'i', "ix"    },
	{0X0809C831, &WrapI_I<sceHttpEnableRedirect>,            "sceHttpEnableRedirect",          'i', "i"     },
	{0X9FC5F10D, &WrapI_I<sceHttpEnableAuth>,                "sceHttpEnableAuth",              'i', "i"     },
	{0X1A0EBB69, &WrapI_I<sceHttpDisableRedirect>,           "sceHttpDisableRedirect",         'i', "i"     },
	{0XAE948FEE, &WrapI_I<sceHttpDisableAuth>,               "sceHttpDisableAuth",             'i', "i"     },
	{0X76D1363B, &WrapI_V<sceHttpSaveSystemCookie>,          "sceHttpSaveSystemCookie",        'i', ""      },
	{0X87797BDD, &WrapI_II<sceHttpsLoadDefaultCert>,         "sceHttpsLoadDefaultCert",        'i', "ii"    },
	{0XF1657B22, &WrapI_V<sceHttpLoadSystemCookie>,          "sceHttpLoadSystemCookie",        'i', ""      },
	{0X9B1F1F36, &WrapI_CII<sceHttpCreateTemplate>,          "sceHttpCreateTemplate",          'i', "sii"   },
	{0XB509B09E, &WrapI_IICU64<sceHttpCreateRequestWithURL>, "sceHttpCreateRequestWithURL",    'i', "iisX"  },
	{0XCDF8ECB9, &WrapI_ICI<sceHttpCreateConnectionWithURL>, "sceHttpCreateConnectionWithURL", 'i', "isi"   },
	{0X1F0FC3E3, &WrapI_IU<sceHttpSetRecvTimeOut>,           "sceHttpSetRecvTimeOut",          'i', "ix"    },
	{0XDB266CCF, &WrapI_IUU<sceHttpGetAllHeader>,            "sceHttpGetAllHeader",            'i', "ixx"   },
	{0X0282A3BD, &WrapI_IU<sceHttpGetContentLength>,         "sceHttpGetContentLength",        'i', "ix"    },
	{0X7774BF4C, nullptr,                                    "sceHttpAddCookie",               '?', ""      },
	{0X68AB0F86, &WrapI_III<sceHttpsInitWithPath>,           "sceHttpsInitWithPath",           'i', "iii"   },
	{0XB3FAF831, &WrapI_I<sceHttpsDisableOption>,            "sceHttpsDisableOption",          'i', "i"     },
	{0X2255551E, nullptr,                                    "sceHttpGetNetworkPspError",      '?', ""      },
	{0XAB1540D5, nullptr,                                    "sceHttpsGetSslError",            '?', ""      },
	{0XA4496DE5, &WrapI_IUU<sceHttpSetRedirectCallback>,     "sceHttpSetRedirectCallback",     'i', "ixx"   },
	{0X267618F4, &WrapI_IUU<sceHttpSetAuthInfoCallback>,     "sceHttpSetAuthInfoCallback",     'i', "ixx"   },
	{0X569A1481, &WrapI_IUU<sceHttpsSetSslCallback>,         "sceHttpsSetSslCallback",         'i', "ixx"   },
	{0XBAC31BF1, &WrapI_I<sceHttpsEnableOption>,             "sceHttpsEnableOption",           'i', "i"     },
	{0xCC920C12, nullptr,                                    "sceHttpEnableNagle",             '?', ""      },
	{0xD29163DA, nullptr,                                    "sceHttpDisableNagle",            '?', ""      }
};

void Register_sceHttp() {
	RegisterHLEModule("sceHttp",ARRAY_SIZE(sceHttp),sceHttp);
}
