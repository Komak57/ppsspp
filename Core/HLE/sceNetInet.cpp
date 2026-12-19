#include <algorithm>
#include <functional>
#include "Common/StringUtils.h"
#include "Common/TimeUtil.h"
#include "Common/Net/SocketCompat.h"
#include "Common/Data/Text/Parsers.h"
#include "Common/Serialize/Serializer.h"
#include "Common/Serialize/SerializeFuncs.h"
#include "Common/Serialize/SerializeMap.h"

#include "Core/HLE/SocketManager.h"
#include "Core/HLE/InetPeerRegistry.h"
#include "Core/HLE/HLE.h"
#include "Core/HLE/ErrorCodes.h"
#include "Core/HLE/FunctionWrappers.h"
#include "Core/HLE/KernelWaitHelpers.h"
#include "Core/HLE/sceNet.h"
#include "Core/HLE/sceNetAdhoc.h"
#include "Core/HLE/sceNetInet.h"
#include "Core/HLE/NetInetConstants.h"
#include "Core/CoreTiming.h"
#include "Core/MIPS/MIPS.h"
#include "Core/Config.h"
#include "Core/System.h"
#include "Core/ELF/ParamSFO.h"
#include "Core/MemMapHelpers.h"
#include "Core/Util/PortManager.h"
#include "Core/Instance.h"
#ifdef __MINGW32__
#include <mswsock.h>
#endif

// This is the PSP networking errno.
// It has a separate value per-thread, hence the map.

static std::map<int, int> g_inetLastErrno;


/* Sets PSPError for the related PSP Thread ID
 * @param error PSP Inet Error Code
 * @param threadID Optional target thread
 * @note When using a lambda thread with KernalWaitCurThread, KernelGetCurThread can report unrelated thread id's
 */
int _sce_pspnet_set_thread_errno(int error, int thread_id = -1) {
	int threadID = thread_id;
	if (thread_id == -1)
		threadID = __KernelGetCurThread();
	g_inetLastErrno[threadID] = error;
	return error;
}

enum class NetOpClass { Send, Recv, Other };

static int __NetInetCostUs(NetOpClass cls, int retval) {
    if (retval <= 0)
        return NETINET_FAIL_US;            // error or "received nothing" (0 = EOF)
    switch (cls) {
    case NetOpClass::Send: return NETINET_SEND_BASE_US + retval / NETINET_SEND_PER_DIV;
    case NetOpClass::Recv: return NETINET_RECV_BASE_US + retval / NETINET_RECV_PER_DIV;
    default:               return NETINET_FAIL_US;   // unmeasured ops
    }
}

struct NetInetOp {
	SceUID threadID = -1;
	int socket = -1;           // the socket the op is on, or -1 for a wait across several (poll, select)
	std::function<int()> run;  // one non-blocking attempt; sets the socket error; returns the retval
	// When a call that is still waiting gives up with EWOULDBLOCK, in emulated time: the
	// socket's SO_RCVTIMEO / SO_SNDTIMEO, which sbwait sleeps on. -1 for never.
	s64 deadlineUs = -1;
	bool active = false;
};
static std::vector<NetInetOp> g_netOps; // emu-thread only, serviced in FIFO (issue) order
static int netInetOpEvent = -1;

// ---- Per-PSP-thread net op profiler (diagnostic) --------------------------
// Flip g_netProfile to true and rebuild to log, once per host second, how many
// inet syscalls each PSP thread issued and the host time they cost. A thread
// busy-polling recv/select stands out as an outsized call count. Zero cost when
// false: every accounting site is gated on the flag, so the body is elided.
static const bool g_netProfile = false;
struct NetThreadStat { double hostUs = 0.0; u64 calls = 0; };
static std::unordered_map<SceUID, NetThreadStat> g_netThreadStats;
static double g_netProfileLastDump = 0.0;

static void __NetProfileAccount(SceUID tid, double hostUs) {
	NetThreadStat &s = g_netThreadStats[tid];
	s.hostUs += hostUs;
	s.calls++;
	const double now = time_now_d();
	if (g_netProfileLastDump == 0.0) {
		g_netProfileLastDump = now;
		return;
	}
	if (now - g_netProfileLastDump < 1.0)
		return;
	u64 totalCalls = 0;
	double totalUs = 0.0;
	for (auto &kv : g_netThreadStats) { totalCalls += kv.second.calls; totalUs += kv.second.hostUs; }
	NOTICE_LOG(Log::sceNet, "[netprof] %.2f ms host / %llu inet calls in the last second:", totalUs / 1000.0, (unsigned long long)totalCalls);
	for (auto &kv : g_netThreadStats) {
		NOTICE_LOG(Log::sceNet, "[netprof]   %-18s (0x%08x): %8llu calls  %7.2f ms",
			__KernelGetThreadName(kv.first), kv.first, (unsigned long long)kv.second.calls, kv.second.hostUs / 1000.0);
	}
	g_netThreadStats.clear();
	g_netProfileLastDump = now;
}

// A host result maps to one of these PSP errnos while the op is still pending.
static inline bool __NetInetWouldBlock(int pspErrno) {
	return pspErrno == ERROR_INET_EAGAIN || pspErrno == ERROR_INET_EWOULDBLOCK ||
	       pspErrno == ERROR_INET_EINPROGRESS || pspErrno == ERROR_INET_EALREADY;
}

// One completion pass over the blocking recv/send/connect ops. Returns true if
// any op is still pending (caller should keep the retry grid armed). Exposed so
// sceHttp can flush ready command-stream recv completions *before* delivering an
// HTTP response in the same emulated-time window - a command must never be
// delivered after a response it is meant to precede (ComStream frame ordering).
bool __NetInetDrainOps() {
	bool anyActive = false;
	// FIFO: a socket's op completes in the order it was issued, so simultaneous
	// completions resume their PSP threads in single-core issue order.
	for (size_t i = 0; i < g_netOps.size(); i++) {
		NetInetOp &op = g_netOps[i];
		if (!op.active)
			continue;
		if (!HLEKernel::VerifyWait(op.threadID, WAITTYPE_NET, op.threadID)) {
			// Thread was released some other way (abort/close/delete) - drop it.
			op.active = false;
			continue;
		}
		const double t0 = g_netProfile ? time_now_d() : 0.0;
		int retval = op.run();
		if (g_netProfile) __NetProfileAccount(op.threadID, (time_now_d() - t0) * 1.0e6);
		const bool expired = op.deadlineUs >= 0 && (s64)CoreTiming::GetGlobalTimeUs() >= op.deadlineUs;
		int pspErrno = (retval < 0 && retval != NETINET_OP_PENDING) ? InetSocketErrorPSP() : 0;
		if (retval == NETINET_OP_PENDING || (retval < 0 && __NetInetWouldBlock(pspErrno))) {
			if (!expired) {
				anyActive = true; // not ready yet, or progressed but not done - retry next tick
				continue;
			}
			// The sleep timed out. A call with bytes already moved reports them itself, before
			// this (see __NetInetExpired).
			retval = -1;
			pspErrno = ERROR_INET_EWOULDBLOCK;
		}
		op.active = false;
		SceUID tid = op.threadID;
		InetSocket *owner = nullptr;
		if (g_socketManager.GetInetSocket(op.socket, &owner))
			owner->threadID.store(-1);
		if (pspErrno != 0)
			_sce_pspnet_set_thread_errno(pspErrno, tid);
		__KernelResumeThreadFromWait(tid, retval);
	}
	return anyActive;
}

static void __NetInetOpTick(u64 userdata, int cyclesLate) {
	if (__NetInetDrainOps())
		CoreTiming::ScheduleEvent(usToCycles(NETINET_RESUME_POLL_US), netInetOpEvent, 0);
}

// Run a non-blocking op inline on the emu thread (HW-faithful: no park, no
// thread switch), paced like adhoc. Returns the host retval; sets PSP errno.
static int __NetInetRunInline(NetOpClass cls, const std::function<int()> &run) {
	u64 start = CoreTiming::GetGlobalTimeUs();
	const double t0 = g_netProfile ? time_now_d() : 0.0;
	int retval = run();
	if (g_netProfile) __NetProfileAccount(__KernelGetCurThread(), (time_now_d() - t0) * 1.0e6);
	if (retval < 0) {
		int pe = InetSocketErrorPSP();
		_sce_pspnet_set_thread_errno(pe);
	}
	int diff = CoreTiming::GetGlobalTimeUs() - start;
	
	hleEatMicro(__NetInetCostUs(cls, retval) - diff);
	return retval;
}

// Park the calling PSP thread and queue a blocking op for the retry tick. The
// returned value is ignored by the HLE layer; the real result reaches the
// thread via __KernelResumeThreadFromWait when the op completes.
static int __NetInetParkOp(InetSocket *inetSock, int socket, std::function<int()> run, const char *reason, s64 deadlineUs = -1) {
	SceUID tid = __KernelGetCurThread();
	if (inetSock)
		inetSock->threadID = tid;
	NetInetOp *op = nullptr;
	for (auto &candidate : g_netOps) {
		if (!candidate.active) { op = &candidate; break; }
	}
	if (!op) {
		g_netOps.emplace_back();
		op = &g_netOps.back();
	}
	op->threadID = tid;
	op->socket = socket;
	op->run = std::move(run);
	op->deadlineUs = deadlineUs;
	op->active = true;
	__KernelWaitCurThread(WAITTYPE_NET, tid, 0, 0, false, reason);
	if (!CoreTiming::IsScheduled(netInetOpEvent))
		CoreTiming::ScheduleEvent(usToCycles(NETINET_RESUME_POLL_US), netInetOpEvent, 0);
	return -1;
}

// The deadline of a call that sleeps on a socket buffer: now plus the buffer's timeout, which
// sosetopt keeps in 10 ms ticks. No timeout is no deadline.
static s64 __NetInetDeadline(u32 timeoutTicks) {
	return timeoutTicks != 0 ? (s64)CoreTiming::GetGlobalTimeUs() + (s64)timeoutTicks * 10000 : -1;
}

static bool __NetInetExpired(s64 deadlineUs) {
	return deadlineUs >= 0 && (s64)CoreTiming::GetGlobalTimeUs() >= deadlineUs;
}

// Cancel any queued blocking op on this socket. If resumeThread, wake the
// parked PSP thread with EINTR; otherwise just drop it (the caller already
// resumed/aborted the thread itself).
static void __NetInetCancelOp(int socket, bool resumeThread) {
	for (auto &op : g_netOps) {
		if (!op.active || op.socket != socket)
			continue;
		op.active = false;
		if (resumeThread && HLEKernel::VerifyWait(op.threadID, WAITTYPE_NET, op.threadID)) {
			_sce_pspnet_set_thread_errno(ERROR_INET_EINTR, op.threadID);
			__KernelResumeThreadFromWait(op.threadID, -1);
		}
	}
}

// Called from __NetInetShutdown (emu thread): release any thread still parked on a net op.
static void __NetInetOpShutdown() {
	for (auto &op : g_netOps) {
		if (op.active && HLEKernel::VerifyWait(op.threadID, WAITTYPE_NET, op.threadID)) {
			_sce_pspnet_set_thread_errno(ERROR_INET_EINTR, op.threadID);
			__KernelResumeThreadFromWait(op.threadID, -1);
		}
		op.active = false;
	}
	g_netOps.clear();
}

// ============================================================================
// Waiting for readiness. sceNetInetPoll and sceNetInetSelect are the same wait:
// look at a set of sockets without blocking, and if nothing is ready and the
// caller gave time to wait, park the PSP thread as an op like any blocking
// recv/send/connect. The op's attempt is the same look again, so the one retry
// tick serves them all, on the emu thread where kernel and socket state are safe
// to touch. Sockets with no host fd (types 2, 6 and 10) report readiness from their
// own buffers; host fds are checked with a zero-timeout select, so the host never blocks.
// ============================================================================

// What a parked look reports: the count once anything is ready, 0 at the deadline (no errno,
// as the firmware swallows its internal EWOULDBLOCK), and otherwise "look again".
// deadlineUs < 0 is no deadline.
static int __NetInetReadyOrPending(int count, s64 deadlineUs) {
	if (count != 0)
		return count;
	if (deadlineUs >= 0 && (s64)CoreTiming::GetGlobalTimeUs() >= deadlineUs)
		return 0;
	return NETINET_OP_PENDING;
}

// Evaluate one poll set: fills revents, returns the number of fds with events.
// Same rules as sceNetInetSelect: a socket with no host fd reports readiness from its own
// buffers.
static int __NetInetPollScan(SceNetInetPollfd *fdarray, u32 nfds) {
	auto virtRead = [](InetSocket *s) {
		bool r = false;
		s->select(&r, nullptr, nullptr);
		return r;
	};
	auto virtWrite = [](InetSocket *s) {
		bool w = false;
		s->select(nullptr, &w, nullptr);
		return w;
	};
	auto virtExcept = [](InetSocket *s) {
		bool e = false;
		s->select(nullptr, nullptr, &e);
		return e;
	};

	fd_set readfds{}, writefds{}, exceptfds{};
	FD_ZERO(&readfds);
	FD_ZERO(&writefds);
	FD_ZERO(&exceptfds);
	int maxHostFd = 0;
	int realfds = 0;
	InetSocket *inetSock = nullptr;

	for (u32 i = 0; i < nfds; i++) {
		fdarray[i].revents = 0;
		if (fdarray[i].fd < 0)
			continue;
		if (!g_socketManager.GetInetSocket(fdarray[i].fd, &inetSock) || inetSock->sock == 0) {
			// A socket closed mid-poll must wake its waiters so their error paths run.
			fdarray[i].revents = INET_POLLNVAL;
			continue;
		}
		if (inetSock->abortPending.load()) {
			fdarray[i].revents = INET_POLLERR | INET_POLLHUP;
			continue;
		}
		// A socket on the port table has no host fd: its own buffers are all there is to ask.
		if (!inetSock->HasHostSocket()) {
			continue;
		}
		// Skip host checks on virtual sockets
		if ((fdarray[i].events & (INET_POLLRDNORM | INET_POLLIN)) && !virtRead(inetSock)) {
			FD_SET(inetSock->sock, &readfds);
			realfds++;
		}
		if ((fdarray[i].events & (INET_POLLWRNORM | INET_POLLOUT)) && !virtWrite(inetSock)) {
			FD_SET(inetSock->sock, &writefds);
			realfds++;
		}
		FD_SET(inetSock->sock, &exceptfds);
		if (inetSock->sock > maxHostFd)
			maxHostFd = inetSock->sock;
	}

	int selReady = 0;
	if (realfds > 0) { // Windows returns EINVAL when you select with no FDs
		timeval zero = {0, 0};
		selReady = select(maxHostFd + 1, &readfds, &writefds, &exceptfds, &zero);
		if (selReady < 0)
			selReady = 0;
	}

	int count = 0;
	for (u32 i = 0; i < nfds; i++) {
		if (fdarray[i].fd < 0)
			continue;
		if (!fdarray[i].revents) { // not already marked NVAL/ERR above
			if (!g_socketManager.GetInetSocket(fdarray[i].fd, &inetSock) || inetSock->sock == 0)
				continue;
			const bool hostReady = selReady > 0 && inetSock->HasHostSocket();
			if ((fdarray[i].events & (INET_POLLRDNORM | INET_POLLIN)) && (virtRead(inetSock) || (hostReady && FD_ISSET(inetSock->sock, &readfds))))
				fdarray[i].revents |= (INET_POLLRDNORM | INET_POLLIN); // POLLIN_SET
			if ((fdarray[i].events & (INET_POLLWRNORM | INET_POLLOUT)) && (virtWrite(inetSock) || (hostReady && FD_ISSET(inetSock->sock, &writefds))))
				fdarray[i].revents |= (INET_POLLWRNORM | INET_POLLOUT); // POLLOUT_SET
			fdarray[i].revents &= fdarray[i].events;
			if (hostReady && FD_ISSET(inetSock->sock, &exceptfds))
				fdarray[i].revents |= (INET_POLLRDBAND | INET_POLLPRI | INET_POLLERR); // POLLEX_SET
			// Out-of-band data on a socket with no host fd.
			if ((fdarray[i].events & (INET_POLLRDBAND | INET_POLLPRI)) && virtExcept(inetSock))
				fdarray[i].revents |= fdarray[i].events & (INET_POLLRDBAND | INET_POLLPRI);
		}
		if (fdarray[i].revents)
			count++;
	}
	return count;
}

// Poll waits had a tick of their own before they became ops. A savestate from then may hold
// one scheduled, so the event stays registered and does nothing.
static int netInetPollEvent = -1;
static void __NetInetPollTick(u64 userdata, int cyclesLate) {
}

void __NetInetRegisterEvents() {
	netInetOpEvent = CoreTiming::RegisterEvent("__NetInetOpTick", __NetInetOpTick);
	netInetPollEvent = CoreTiming::RegisterEvent("__NetInetPollTick", __NetInetPollTick);
}

void __NetInetRestoreEvents() {
	CoreTiming::RestoreRegisterEvent(netInetOpEvent, "__NetInetOpTick", __NetInetOpTick);
	CoreTiming::RestoreRegisterEvent(netInetPollEvent, "__NetInetPollTick", __NetInetPollTick);
}

bool netInetInited = false;

void __NetInetShutdown()
{
	if (!netInetInited)
	{
		return;
	}

	netInetInited = false;
	__NetInetOpShutdown();
	g_socketManager.CloseAll();
	g_inetLastErrno.clear();
	g_inetPeers.Clear();
}

static int sceNetInetInit()
{
	if (netInetInited)
		return hleLogError(Log::sceNet, SCE_NET_INET_ERROR_ALREADY_INITIALIZED);
	g_inetLastErrno.clear();
	netInetInited = true;
	return hleLogDebug(Log::sceNet, 0);
}

static int sceNetInetTerm()
{
	INFO_LOG(Log::sceNet, "sceNetInetTerm()");
	__NetInetShutdown();
	return hleLogDebug(Log::sceNet, 0);
}

static int sceNetInetGetErrno()
{
	int threadID = __KernelGetCurThread();
	const int lastErrno = g_inetLastErrno[threadID];

	if (lastErrno == ERROR_INET_EAGAIN)
	{
		return hleLogVerbose(Log::sceNet, lastErrno, "returning %s at %08x", convertInetErrno2str(lastErrno), currentMIPS->pc);
	}
	else
	{
		return hleLogDebug(Log::sceNet, lastErrno, "returning %s at %08x", convertInetErrno2str(lastErrno), currentMIPS->pc);
	}
}

int sceNetInetGetPspError()
{
	if (hleCall(ThreadManForUser, int, sceKernelCheckThreadStack) < 0xff0)
		return hleLogError(Log::sceNet, 0x80410005, "Socket Stack Error");
	int threadID = __KernelGetCurThread();
	const int errorno = g_inetLastErrno[threadID];
	if (errorno == 0)
		return hleLogVerbose(Log::sceNet, 0, "Success");
	const int psp_error_code = 0x80010000 | (errorno & 0xFFFF); // Correct convertInetErrno2PSPError conversion
	// Official firmware uses 

	// uint32_t error = convertInetErrno2PSPError(lastErrno);
	if (errorno == ERROR_INET_EAGAIN || errorno == ERROR_INET_EINPROGRESS || errorno == ERROR_INET_EWOULDBLOCK)
		return hleLogVerbose(Log::sceNet, psp_error_code, "returning %s converted to %08x at %08x", convertInetErrno2str(errorno), psp_error_code, currentMIPS->pc);
	return hleLogInfo(Log::sceNet, psp_error_code, "returning %s converted to %08x at %08x", convertInetErrno2str(errorno), psp_error_code, currentMIPS->pc);
}

static int sceNetInetInetPton(int af, const char *hostname, u32 inAddrPtr)
{
	_sce_pspnet_set_thread_errno(0);
	if (!Memory::IsValidAddress(inAddrPtr))
	{
		return hleLogError(Log::sceNet, 0, "invalid arg"); //-1
	}

	int retval = inet_pton(convertSocketDomainPSP2Host(af), hostname, (void*)Memory::GetPointerOrException(inAddrPtr));
	// Note that inet_pton can set errno!
	if (retval < 0)
	{
		_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
		// UpdateErrnoFromHost(__KernelGetCurThread(), socket_errno, __FUNCTION__);
		return hleLogError(Log::sceNet, retval);
	}
	return hleLogDebug(Log::sceNet, retval);
}

static int sceNetInetInetAton(const char *hostname, u32 inAddrPtr)
{
	_sce_pspnet_set_thread_errno(0);
	if (!Memory::IsValidAddress(inAddrPtr))
	{
		return hleLogError(Log::sceNet, 0, "invalid arg"); //-1
	}

	// TODO: Wait what, we're calling pton in aton?
	int retval = inet_pton(AF_INET, hostname, (void*)Memory::GetPointerOrException(inAddrPtr));
	// inet_aton() returns nonzero if the address is valid, zero if not.
	return hleLogDebug(Log::sceNet, retval);
}

// TODO: Need to find out whether it's possible to get partial output or not, since Coded Arms Contagion is using a small bufsize(4)
static u32 sceNetInetInetNtop(int af, u32 srcInAddrPtr, u32 dstBufPtr, u32 bufsize)
{
	WARN_LOG(Log::sceNet, "UNTESTED sceNetInetInetNtop(%i, %08x, %08x, %d)", af, srcInAddrPtr, dstBufPtr, bufsize);
	_sce_pspnet_set_thread_errno(0);
	if (!Memory::IsValidAddress(srcInAddrPtr))
	{
		return hleLogError(Log::sceNet, 0, "invalid arg");
	}
	if (!Memory::IsValidAddress(dstBufPtr) || bufsize < 1 /*8*/)
	{ // usually 8 or 16, but Coded Arms Contagion is using bufsize = 4
		_sce_pspnet_set_thread_errno(convertInetErrnoHost2PSP(ENOSPC));
		// UpdateErrnoFromHost(__KernelGetCurThread(), ENOSPC, __FUNCTION__);
		return hleLogError(Log::sceNet, 0, "invalid arg");
	}

	// Full temporary buffer (large enough for IPv6)
	char temp[64] = {0};
	if (inet_ntop(convertSocketDomainPSP2Host(af), Memory::GetCharPointer(srcInAddrPtr), temp, sizeof(temp)) == NULL)
	{
		// if (inet_ntop(convertSocketDomainPSP2Host(af), Memory::GetCharPointer(srcInAddrPtr), (char*)Memory::GetCharPointer(dstBufPtr), bufsize) == NULL) {
		return hleLogDebug(Log::sceNet, 0, "invalid arg?"); // Temporarily commented out in case it's allowed to have partial output
	}

	if (strcmp(temp, "0.0.0.0") == 0)
		WARN_LOG(Log::sceNet, "null-ip detected");

	size_t copyLen = std::min<size_t>(strlen(temp), bufsize - 1);
	memcpy((char *)Memory::GetCharPointer(dstBufPtr), temp, copyLen);
	memset((char *)Memory::GetCharPointer(dstBufPtr) + copyLen, '\0', 1);

	INFO_LOG(Log::sceNet, "sceNetInetInetNtop -> '%s'", safe_string(Memory::GetCharPointer(dstBufPtr)));

	return hleLogDebug(Log::sceNet, dstBufPtr, "-> '%s'", safe_string(Memory::GetCharPointer(dstBufPtr)));
}

static u32_le sceNetInetInetAddr(const char *hostname)
{
	_sce_pspnet_set_thread_errno(0);
	if (hostname == nullptr || hostname[0] == '\0')
	{
		return hleLogError(Log::sceNet, INADDR_NONE, "invalid arg");
	}

	u32 retval = INADDR_NONE;			   // inet_addr(hostname); // deprecated?
	inet_pton(AF_INET, hostname, &retval); // Alternative to the deprecated inet_addr

	return hleLogDebug(Log::sceNet, retval);
}

static int sceNetInetGetpeername(int socket, u32 namePtr, u32 namelenPtr)
{
	_sce_pspnet_set_thread_errno(0);
	if (!Memory::IsValidAddress(namePtr) || !Memory::IsValidAddress(namelenPtr))
	{
		_sce_pspnet_set_thread_errno(convertInetErrnoHost2PSP(EFAULT));
		return hleLogError(Log::sceNet, -1, "invalid arg");
	}

	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		return hleLogError(Log::sceNet, ERROR_INET_EBADF, "Bad socket #%d", socket);
	}

	SceNetInetSockaddr* name = (SceNetInetSockaddr*)Memory::GetPointerOrException(namePtr);
	int* namelen = (int*)Memory::GetPointerOrException(namelenPtr);
	if (inetSock->type == PSP_NET_INET_SOCK_DGRAM || inetSock->type == PSP_NET_INET_SOCK_CONN_DGRAM)
	{
		// No host socket to ask. sceNetInetGetpeername (pspnet_inet 0x7be8) is ENOTCONN on a
		// socket that is not connected, and PRU_PEERADDR then writes 16 bytes: the peer's port
		// and address, and for type 6 (FUN_0001e294 case 0x10) its vport in bytes 8-9.
		if (inetSock->pcb.state != InetConnDgram::PCB_CONNECTED)
		{
			_sce_pspnet_set_thread_errno(ERROR_INET_ENOTCONN);
			return hleLogError(Log::sceNet, -1, "not connected");
		}
		SceNetInetSockaddrIn peer{};
		peer.sin_len = sizeof(peer);
		peer.sin_family = PSP_NET_INET_AF_INET;
		peer.sin_port = inetSock->pcb.peerPort;
		peer.sin_addr = inetSock->pcb.peerAddr;
		if (inetSock->type == PSP_NET_INET_SOCK_CONN_DGRAM)
			peer.sin_vport = inetSock->pcb.peerVport;
		const int copy = std::min(*namelen > 0 ? *namelen : 0, static_cast<int>(sizeof(peer)));
		memcpy(name, &peer, copy);
		*namelen = copy;
		return hleLogInfo(Log::sceNet, 0);
	}
	if (inetSock->type == PSP_NET_INET_SOCK_STREAM2)
	{
		// ENOTCONN as above, then PRU_PEERADDR (pspnet_inet FUN_00028358 case 0x10): the peer's
		// address and TCP port, with its UDP port (+0xba) in bytes 8-9.
		InetTcp::Engine &tcp = g_socketManager.Tcp();
		u32 addr = 0;
		u16 port = 0;
		u16 udpPort = 0;
		if (!tcp.IsConnected(inetSock->tcpConn) || !tcp.GetPeerName(inetSock->tcpConn, &addr, &port, &udpPort))
		{
			_sce_pspnet_set_thread_errno(ERROR_INET_ENOTCONN);
			return hleLogError(Log::sceNet, -1, "not connected");
		}
		SceNetInetSockaddrIn peer{};
		peer.sin_len = sizeof(peer);
		peer.sin_family = PSP_NET_INET_AF_INET;
		peer.sin_port = htons(port);
		peer.sin_addr = addr;
		peer.sin_vport = htons(udpPort);
		const int copy = std::min(*namelen > 0 ? *namelen : 0, static_cast<int>(sizeof(peer)));
		memcpy(name, &peer, copy);
		*namelen = copy;
		return hleLogInfo(Log::sceNet, 0);
	}
	SockAddrIN4 saddr{};
	// TODO: Should've created convertSockaddrPSP2Host (and Host2PSP too) function as it's being used pretty often, thus fixing a bug on it will be tedious when scattered all over the places
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(*namelen > 0 ? *namelen : 0, static_cast<int>(sizeof(saddr)));
	name->sa_len = len;
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	int retval = getpeername(inetSock->sock, (sockaddr *)&saddr, (socklen_t *)&len);
	DEBUG_LOG(Log::sceNet, "Getpeername: Family = %s, Address = %s, Port = %d", inetSocketDomain2str(saddr.addr.sa_family).c_str(), ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	*namelen = len;
	if (retval < 0)
	{
		_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
		// UpdateErrnoFromHost(__KernelGetCurThread(), socket_errno, __FUNCTION__);
		return hleLogError(Log::sceNet, retval);
	}

	// We shouldn't use the returned len here, because the returned len is the actual size needed, which can be larger than the inputted len
	memcpy(name->sa_data, saddr.addr.sa_data, name->sa_len - (sizeof(name->sa_len) + sizeof(name->sa_family)));
	name->sa_family = saddr.addr.sa_family;
	return hleLogInfo(Log::sceNet, 0);
}

static int sceNetInetGetsockname(int socket, u32 namePtr, u32 namelenPtr)
{
	_sce_pspnet_set_thread_errno(0);
	if (!Memory::IsValidAddress(namePtr) || !Memory::IsValidAddress(namelenPtr))
	{
		_sce_pspnet_set_thread_errno(convertInetErrnoHost2PSP(EFAULT));
		// UpdateErrnoFromHost(__KernelGetCurThread(), , __FUNCTION__);
		return hleLogError(Log::sceNet, -1, "invalid arg");
	}

	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, ERROR_INET_EBADF, "Bad socket #%d", socket);
	}

	SceNetInetSockaddr* name = (SceNetInetSockaddr*)Memory::GetPointerOrException(namePtr);
	int* namelen = (int*)Memory::GetPointerOrException(namelenPtr);
	SockAddrIN4 saddr{};
	saddr.addr.sa_family = name->sa_family;
	int len = std::min(*namelen > 0 ? *namelen : 0, static_cast<int>(sizeof(saddr)));
	name->sa_len = len;
	memcpy(saddr.addr.sa_data, name->sa_data, sizeof(name->sa_data));

	int retval = 0;
	if (inetSock->type == PSP_NET_INET_SOCK_CONN_DGRAM)
	{
		// PRU_SOCKADDR (pspnet_inet FUN_0001e294 case 0xf): local port and address, and the
		// socket's own vport in bytes 8-9. Zero until bound.
		saddr.in = sockaddr_in{};
		saddr.in.sin_family = AF_INET;
		saddr.in.sin_addr.s_addr = inetSock->pcb.localAddr;
		saddr.in.sin_port = inetSock->pcb.localPort;
		memcpy(saddr.in.sin_zero, &inetSock->pcb.ownVport, sizeof(inetSock->pcb.ownVport));
		len = sizeof(saddr.in);
	}
	else if (inetSock->type == PSP_NET_INET_SOCK_DGRAM)
	{
		// No host socket to ask. The local address and port, as PRU_SOCKADDR reads them from
		// the pcb: zero until bound.
		saddr.in = sockaddr_in{};
		saddr.in.sin_family = AF_INET;
		saddr.in.sin_addr.s_addr = inetSock->bindAddr;
		saddr.in.sin_port = inetSock->bound ? inetSock->src.virt.port : 0;
		len = sizeof(saddr.in);
	}
	else if (inetSock->type == PSP_NET_INET_SOCK_STREAM2)
	{
		// PRU_SOCKADDR (pspnet_inet FUN_00028358 case 0xf): the local address and TCP port,
		// with the socket's UDP port (+0xb8) in bytes 8-9. Zero until bound.
		u32 addr = 0;
		u16 port = 0;
		u16 udpPort = 0;
		g_socketManager.Tcp().GetSockName(inetSock->tcpConn, &addr, &port, &udpPort);
		const u16 udpPortNet = htons(udpPort);
		saddr.in = sockaddr_in{};
		saddr.in.sin_family = AF_INET;
		saddr.in.sin_addr.s_addr = addr;
		saddr.in.sin_port = htons(port);
		memcpy(saddr.in.sin_zero, &udpPortNet, sizeof(udpPortNet));
		len = sizeof(saddr.in);
	}
	else
	{
		retval = getsockname(inetSock->sock, (sockaddr *)&saddr, (socklen_t *)&len);
		// The host socket of a socket the game left on INADDR_ANY sits on the network
		// configuration's address. The pcb's local address stays INADDR_ANY until it connects.
		if (retval == 0 && inetSock->bindAddr == 0 && inetSock->type == PSP_NET_INET_SOCK_STREAM &&
			(inetSock->tcpState == InetTcp::TCPS_CLOSED || inetSock->tcpState == InetTcp::TCPS_LISTEN))
		{
			saddr.in.sin_addr.s_addr = htonl(INADDR_ANY);
		}
	}
	DEBUG_LOG(Log::sceNet, "Getsockname: Family = %s, Address = %s, Port = %d", inetSocketDomain2str(saddr.addr.sa_family).c_str(), ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port));
	*namelen = len;
	if (retval < 0)
	{
		_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
		// UpdateErrnoFromHost(__KernelGetCurThread(), socket_errno, __FUNCTION__);
		return hleLogError(Log::sceNet, retval);
	}

	// We shouldn't use the returned len here, because the returned len is the actual size needed, which can be larger than the inputted len
	memcpy(name->sa_data, saddr.addr.sa_data, name->sa_len - (sizeof(name->sa_len) + sizeof(name->sa_family)));
	name->sa_family = saddr.addr.sa_family;
	return hleLogInfo(Log::sceNet, 0);
}

class SelectTarget
{
public:
	SOCKET sock = 0;
	bool wantsRead = false;
	bool wantsWrite = false;
	bool wantsExcept = false;
	bool host = false;  // has a host fd to ask
};
// FIXME: select is being used here without an inetSocket pointer
// FIXME: nfds is number of fd(s) as in posix poll, or was it maximum fd value as in posix select? Star Wars Battlefront Renegade seems to set the nfds to 64, while Coded Arms Contagion is using 256
// One look at a select: reads the three sets as the caller filled them and rewrites them with
// what is ready. Returns how many are, or -1 with socket_errno set if the host's select failed.
static int __NetInetSelectScan(int nfds, SceNetInetFdSet *readfds, SceNetInetFdSet *writefds, SceNetInetFdSet *exceptfds) {
	timeval tmout = {0, 0}; // never blocks the host
	// First, translate the specified fd_sets to host sockets.

	fd_set rdfds, wrfds, exfds;
	FD_ZERO(&rdfds);
	FD_ZERO(&wrfds);
	FD_ZERO(&exfds);

	if (nfds > 256)
	{
		// Probably never happens, just for safety.
		ERROR_LOG(Log::sceNet, "Bad nfds value, resetting to 256: %d", nfds);
		nfds = 256;
	}

	int rdcnt = 0, wrcnt = 0, excnt = 0;
	int realfds = 0; // Windows compatibility for virtual sockets

	int maxHostSocket = 0;
	// Save the mapping during setup.
	SelectTarget hostSockets[256]{};

	InetSocket *inetSock = nullptr;
	for (int i = SocketManager::MIN_VALID_INET_SOCKET; i < nfds; i++)
	{
		// Ignore invalid sockets
		if (!g_socketManager.GetInetSocket(i, &inetSock))
			continue;
		// Dead socket
		if (inetSock->sock == 0)
			continue;
		// A socket on the port table has no host fd: its own buffers are all there is to ask.
		const bool host = inetSock->HasHostSocket();
		hostSockets[i].host = host;
		hostSockets[i].sock = inetSock->sock;
		if (host && inetSock->sock > maxHostSocket) {
			maxHostSocket = inetSock->sock;
		}

		bool virtReadReady = false;
		bool virtWriteReady = false;
		inetSock->select(&virtReadReady, &virtWriteReady, nullptr);
		if (readfds && (NetInetFD_ISSET(i, readfds)))
		{
			hostSockets[i].wantsRead = true;
			VERBOSE_LOG(Log::sceNet, "Input Read FD #%i (host: %d)", i, inetSock->sock);
			if (rdcnt < FD_SETSIZE)
			{
				// Skip host checks on virtual sockets: the socket reports its own
				// virtual read-readiness
				if (virtReadReady)
				{
					// We have existing data on one of the virtual sockets. Force an instant return for any other host sockets
					tmout.tv_sec = 0;
					tmout.tv_usec = 0;
				}
				else if (host)
				{
					FD_SET(inetSock->sock, &rdfds); // This might pointed to a non-existing socket or sockets belonged to other programs on Windows, because most of the time Windows socket have an id above 1k instead of 0-255
					realfds++;
				}
				rdcnt++;
			}
			else
			{
				ERROR_LOG(Log::sceNet, "Hit set size (rd)");
			}
		}
		if (writefds && (NetInetFD_ISSET(i, writefds)))
		{
			hostSockets[i].wantsWrite = true;
			VERBOSE_LOG(Log::sceNet, "Input Write FD #%i (host: %d)", i, inetSock->sock);
			if (wrcnt < FD_SETSIZE)
			{
				// Skip host checks on virtual sockets: the socket reports its own
				// virtual write-readiness
				if (virtWriteReady)
				{
					// We have existing data on one of the virtual sockets. Force an instant return for any other host sockets
					tmout.tv_sec = 0;
					tmout.tv_usec = 0;
				}
				else if (host)
				{
					FD_SET(inetSock->sock, &wrfds);
					realfds++;
				}
				wrcnt++;
			}
			else
			{
				ERROR_LOG(Log::sceNet, "Hit set size (wr)");
			}
		}
		if (exceptfds && (NetInetFD_ISSET(i, exceptfds)))
		{
			hostSockets[i].wantsExcept = true;
			VERBOSE_LOG(Log::sceNet, "Input Except FD #%i (host: %d)", i, inetSock->sock);
			if (excnt < FD_SETSIZE)
			{
				// Skip host checks on virtual sockets
				// if (inetSock->protocol == PSP_NET_INET_IPPROTO_TCP && (inetSock->has_pending_data(true) || inetSock->has_pending_connection())) {
				// 	// skip
				// } else if (inetSock->protocol == PSP_NET_INET_IPPROTO_UDP && inetSock->has_pending_data()) {
				// 	// skip
				// } else {
				if (host)
				{
					FD_SET(inetSock->sock, &exfds);
					realfds++;
				}
				// }
				excnt++;
			}
			else
			{
				ERROR_LOG(Log::sceNet, "Hit set size (exc)");
			}
		}
	}

	// Unlikely to hit these.
	_dbg_assert_(rdcnt < FD_SETSIZE);
	_dbg_assert_(wrcnt < FD_SETSIZE);
	_dbg_assert_(excnt < FD_SETSIZE);

	VERBOSE_LOG(Log::sceNet, "Select(host: %d): Read count: %d, Write count: %d, Except count: %d, TimeVal: %u.%u", maxHostSocket + 1, rdcnt, wrcnt, excnt, (int)tmout.tv_sec, (int)tmout.tv_usec);
	int retval = 0;
	if (realfds > 0) // Windows returns EINVAL when you select with no FDS
		retval = select(maxHostSocket + 1, readfds ? &rdfds : nullptr, writefds ? &wrfds : nullptr, exceptfds ? &exfds : nullptr, &tmout);
	int ready_count = 0; // Number of waiting FD's
	// Convert the results back to PSP fd_sets.
	if (readfds)
		NetInetFD_ZERO(readfds);
	if (writefds)
		NetInetFD_ZERO(writefds);
	if (exceptfds)
		NetInetFD_ZERO(exceptfds);

	// Don't need to loop through and set any bits if the sum total returned is 0.
	// But we do need to check any virtual buffers

	std::string _log = "";
	for (int i = SocketManager::MIN_VALID_INET_SOCKET; i < nfds; i++)
	{
		// Skip sockets that weren't requested
		if (!hostSockets[i].wantsRead && !hostSockets[i].wantsWrite && !hostSockets[i].wantsExcept)
			continue;
		if (!g_socketManager.GetInetSocket(i, &inetSock))
		{
			// _sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
			// retval = -1;
			continue; // Should we break here? Or populate all known data first?
		}
		_log += std::to_string(i) + "[";
		// Each socket reports its own virtual readiness; OR it with the host fd result.
		bool virtRead = false, virtWrite = false, virtExcept = false;
		inetSock->select(&virtRead, &virtWrite, &virtExcept);
		// Linger supports recv on CloseWait
		if (readfds && hostSockets[i].wantsRead)
		{
			// No arrival delay is added here any more (it was a 50 ms hold, RX_ARRIVAL_DELAY_US).
			// The pacing games rely on comes from the sockets themselves: PSP2i gives its
			// streams one-byte buffers, so each byte waits for the reader.
			const bool rdy = (hostSockets[i].host && FD_ISSET(hostSockets[i].sock, &rdfds)) || virtRead;
			if (rdy)
			{
				NetInetFD_SET(i, readfds);
				ready_count++;
				_log += "R";
			}
		}
		if (writefds && hostSockets[i].wantsWrite && ((hostSockets[i].host && FD_ISSET(hostSockets[i].sock, &wrfds)) || virtWrite))
		{
			NetInetFD_SET(i, writefds);
			ready_count++;
			_log += "W";
		}
		if (exceptfds && hostSockets[i].wantsExcept && ((hostSockets[i].host && FD_ISSET(hostSockets[i].sock, &exfds)) || virtExcept))
		{
			NetInetFD_SET(i, exceptfds);
			ready_count++;
			_log += "E";
		}
		_log += "] ";
	}
	DEBUG_LOG(Log::sceNet, "Select(host: %d): %s", maxHostSocket + 1, _log.c_str());

	if (retval < 0)
		return -1;
	return ready_count;
}

int sceNetInetSelect(int nfds, u32 readfdsPtr, u32 writefdsPtr, u32 exceptfdsPtr, u32 timeoutPtr) {
	SceNetInetFdSet	*readfds = readfdsPtr ? (SceNetInetFdSet*)Memory::GetPointerWriteOrException(readfdsPtr) : nullptr;
	SceNetInetFdSet	*writefds = writefdsPtr ? (SceNetInetFdSet*)Memory::GetPointerWriteOrException(writefdsPtr) : nullptr;
	SceNetInetFdSet	*exceptfds = exceptfdsPtr ? (SceNetInetFdSet*)Memory::GetPointerWriteOrException(exceptfdsPtr) : nullptr;
	SceNetInetTimeval *timeout = timeoutPtr ? (SceNetInetTimeval*)Memory::GetPointerWriteOrException(timeoutPtr) : nullptr;

	// A look overwrites the sets with its answer, so a later look needs what was asked.
	SceNetInetFdSet wanted[3]{};
	if (readfds)
		wanted[0] = *readfds;
	if (writefds)
		wanted[1] = *writefds;
	if (exceptfds)
		wanted[2] = *exceptfds;

	int count = __NetInetSelectScan(nfds, readfds, writefds, exceptfds);
	if (count < 0)
	{
		_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
		return hleLogDebug(Log::sceNet, count);
	}
	// A zero timeout is a pure status check. No timeout at all waits for as long as it takes.
	const bool statusOnly = timeout && timeout->tv_sec == 0 && timeout->tv_usec == 0;
	if (count != 0 || statusOnly)
		return hleLogDebug(Log::sceNet, count);

	const s64 deadlineUs = timeout ? (s64)CoreTiming::GetGlobalTimeUs() + (s64)timeout->tv_sec * 1000000 + (s64)timeout->tv_usec : -1;
	return __NetInetParkOp(nullptr, -1, [nfds, readfds, writefds, exceptfds, wanted, deadlineUs]() {
		if (readfds)
			*readfds = wanted[0];
		if (writefds)
			*writefds = wanted[1];
		if (exceptfds)
			*exceptfds = wanted[2];
		const int ready = __NetInetSelectScan(nfds, readfds, writefds, exceptfds);
		return ready < 0 ? ready : __NetInetReadyOrPending(ready, deadlineUs);
	}, "sceNetInetSelect");
}

int sceNetInetPoll(u32 fdsPtr, u32 nfds, int timeout)
{ // timeout is in MILLISECONDS - firmware multiplies it by 1000 into its u32 microsecond sleep
	DEBUG_LOG(Log::sceNet, "sceNetInetPoll(%08x, %d, %i) at %08x", fdsPtr, nfds, timeout, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);

	if (nfds > FD_SETSIZE)
		nfds = FD_SETSIZE;
	if (!Memory::IsValidRange(fdsPtr, nfds * sizeof(SceNetInetPollfd))) {
		_sce_pspnet_set_thread_errno(ERROR_INET_EFAULT);
		return hleLogError(Log::sceNet, -1, "invalid fd array");
	}
	SceNetInetPollfd *fdarray = (SceNetInetPollfd *)Memory::GetPointerOrException(fdsPtr); // SceNetInetPollfd/pollfd, sceNetInetPoll() have similarity to BSD poll() but pollfd have different size on 64bit
	for (u32 i = 0; i < nfds; i++) {
		fdarray[i].revents = 0;
		if (fdarray[i].fd < 0) {
			// In Unix, this is OK and means the fd should be ignored (revents zeroed), but
			// keep the established EINVAL behavior here.
			_sce_pspnet_set_thread_errno(ERROR_INET_EINVAL);
			return hleLogError(Log::sceNet, -1, "invalid socket id");
		}
	}
	// Firmware rejects any timeout whose microsecond form doesn't fit in u32
	// (>= 0x418938 ms, ~49.7 days). -1 (and, leniently, other negatives) = infinite.
	if (timeout >= 0x418938) {
		_sce_pspnet_set_thread_errno(ERROR_INET_EINVAL);
		return hleLogError(Log::sceNet, -1, "timeout out of range");
	}

	int count = __NetInetPollScan(fdarray, nfds);
	if (count != 0 || timeout == 0) {
		// Something is already ready (or this is a pure status poll) - no need to park.
		return hleLogDebug(Log::sceNet, count);
	}

	// Nothing ready: park the PSP thread until an fd becomes ready, the timeout lapses
	// (result 0, no errno), or a socket dies. -1 (and, leniently, other negatives) = no deadline.
	const s64 deadlineUs = timeout < 0 ? -1 : (s64)CoreTiming::GetGlobalTimeUs() + (s64)timeout * 1000;
	return __NetInetParkOp(nullptr, -1, [fdarray, nfds, deadlineUs]() {
		return __NetInetReadyOrPending(__NetInetPollScan(fdarray, nfds), deadlineUs);
	}, "sceNetInetPoll");
}

static int sceNetInetRecv(int socket, u32 bufPtr, u32 bufLen, u32 flags)
{
	DEBUG_LOG(Log::sceNet, "%s(%i, %08x, %i, %i) at %08x", __FUNCTION__, socket, bufPtr, bufLen, flags, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, ERROR_INET_EBADF, "Bad socket #%d", socket);
	}

	if (inetSock->threadID > 0) {
		_sce_pspnet_set_thread_errno(ERROR_INET_EINTR);
		_dbg_assert_msg_(false, "Socket currently running an operation in another thread.")
		return hleLogError(Log::sceNet, -1, "Socket is busy with previous operation");
    }

	// One attempt that never waits (the socket's own buffer, or a non-blocking host read);
	// blocking is simulated by the op tick.
	const bool blocking = !inetSock->nonblocking && !(flags & PSP_NET_INET_MSG_DONTWAIT);
	const u32 hostFlags = flags | PSP_NET_INET_MSG_DONTWAIT;
	auto run = [bufPtr, bufLen, hostFlags, inetSock]() -> int {
		return inetSock->recv((char*)Memory::GetPointerOrException(bufPtr), bufLen, hostFlags);
	};
	if (!blocking)
		return __NetInetRunInline(NetOpClass::Recv, run);
	// SO_RCVTIMEO ends the wait with EWOULDBLOCK, or with what has arrived.
	const s64 deadlineUs = __NetInetDeadline(inetSock->rcvTimeo);

	// A BLOCKING MSG_WAITALL recv must return the FULL requested length - that's
	// how a length-framed reader (PSP2i's HTTPS/ComSize thread) pulls an exact
	// frame. The single-shot tick would resume on the first partial chunk and
	// desync the reader (it lands its next length read on image/GIM payload), so
	// accumulate across tick retries until full, EOF, or a hard error. Each
	// attempt is non-blocking (DONTWAIT, WAITALL stripped) so it can't stall.
	if (flags & PSP_NET_INET_MSG_WAITALL) {
		auto got = std::make_shared<int>(0);
		const u32 pollFlags = (flags & ~PSP_NET_INET_MSG_WAITALL) | PSP_NET_INET_MSG_DONTWAIT;
		auto waitall = [bufPtr, bufLen, pollFlags, inetSock, got, deadlineUs]() -> int {
			int r = inetSock->recv((char*)Memory::GetPointerOrException(bufPtr) + *got, (int)bufLen - *got, pollFlags);
			if (r > 0) {
				*got += r;
				if (*got >= (int)bufLen || __NetInetExpired(deadlineUs))
					return *got; // full, or out of time with some of it
				return NETINET_OP_PENDING; // need more
			}
			if (r == 0)
				return *got; // peer closed: return what we have (0 = clean EOF)
			if (*got > 0 && __NetInetExpired(deadlineUs))
				return *got;
			return r; // <0: EWOULDBLOCK keeps waiting (real errno), hard error completes
		};
		return __NetInetParkOp(inetSock, socket, std::move(waitall), "sceNetInetRecv", deadlineUs);
	}
	return __NetInetParkOp(inetSock, socket, std::move(run), "sceNetInetRecv", deadlineUs);
}

static int sceNetInetSend(int socket, u32 bufPtr, u32 bufLen, u32 flags)
{
	INFO_LOG(Log::sceNet, "%s(%i, %08x, %i, %i) at %08x", __FUNCTION__, socket, bufPtr, bufLen, flags, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, ERROR_INET_EBADF, "Bad socket #%d", socket);
	}

	// Only build the hex dump when VERBOSE sceNet logging is actually on - this
	// runs on every send on the emu thread, so unconditionally formatting the
	// whole buffer is wasted work (and host CPU) during normal play.
	if (GenericLogEnabled(Log::sceNet, LogLevel::LVERBOSE)) {
		std::string datahex;
		DataToHexString(10, 0, Memory::GetPointerOrException(bufPtr), bufLen, &datahex);
		VERBOSE_LOG(Log::sceNet, "Data Dump (%d bytes):\n%s", bufLen, datahex.c_str());
	}

	if (inetSock->threadID > 0) {
		_sce_pspnet_set_thread_errno(ERROR_INET_EINTR);
		_dbg_assert_msg_(false, "Socket currently running an operation in another thread.")
		return hleLogError(Log::sceNet, -1, "Socket is busy with previous operation");
    }

	// One attempt that never waits, so a full send buffer can never stall the emu thread;
	// a blocking send is retried on the op tick.
	const bool blocking = !inetSock->nonblocking && !(flags & PSP_NET_INET_MSG_DONTWAIT);
	const u32 hostFlags = flags | PSP_NET_INET_MSG_DONTWAIT;
	auto run = [bufPtr, bufLen, hostFlags, inetSock]() -> int {
		return inetSock->send((char*)Memory::GetPointerOrException(bufPtr), bufLen, hostFlags);
	};
	if (!blocking)
		return __NetInetRunInline(NetOpClass::Send, run);
	const s64 deadlineUs = __NetInetDeadline(inetSock->sndTimeo);
	if (inetSock->type == PSP_NET_INET_SOCK_STREAM || inetSock->type == PSP_NET_INET_SOCK_STREAM2) {
		// sosend (pspnet_inet FUN_00003420) on a blocking stream sleeps until the send buffer
		// has taken all of it. Each attempt moves what fits; the rest is offered again. A wait
		// that ends early (SO_SNDTIMEO) reports the bytes that moved, as sendit does.
		auto sent = std::make_shared<int>(0);
		auto sendall = [bufPtr, bufLen, hostFlags, inetSock, sent, deadlineUs]() -> int {
			int r = inetSock->send((char*)Memory::GetPointerOrException(bufPtr) + *sent, (int)bufLen - *sent, hostFlags);
			if (r >= 0) {
				*sent += r;
				if (*sent >= (int)bufLen || __NetInetExpired(deadlineUs))
					return *sent;
				return NETINET_OP_PENDING;
			}
			if (*sent > 0 && __NetInetExpired(deadlineUs))
				return *sent;
			return r; // <0: EWOULDBLOCK keeps waiting, a hard error completes
		};
		return __NetInetParkOp(inetSock, socket, std::move(sendall), "sceNetInetSend", deadlineUs);
	}
	return __NetInetParkOp(inetSock, socket, std::move(run), "sceNetInetSend", deadlineUs);
}

int sceNetInetSocket(int domain, int type, int protocol)
{
	INFO_LOG(Log::sceNet, "sceNetInetSocket(%d, %d, %d) at %08x - Socket: Domain = %s, Type = %s, Protocol = %s",
			 domain, type, protocol, currentMIPS->pc, inetSocketDomain2str(domain).c_str(), inetSocketType2str(type).c_str(), inetSocketProto2str(protocol).c_str());
	_sce_pspnet_set_thread_errno(0);

	int socket;
	int pspErrno = 0;
	InetSocket *inetSock = g_socketManager.CreateSocket(&socket, &pspErrno, SocketState::UsedNetInet, domain, type, protocol);
	if (!inetSock)
	{
		_sce_pspnet_set_thread_errno(pspErrno);
		return hleLogError(Log::sceNet, -1, "errno %d", pspErrno);
	}
	// Ignore SIGPIPE when supported (ie. BSD/MacOS)
	// setSockNoSIGPIPE(inetSock->sock, 1);
	// TODO: We should always use non-blocking mode and simulate blocking mode
	// changeBlockingMode(inetSock->sock, 1);
	// Enable Port Re-use, required for multiple-instance
	// setSockReuseAddrPort(inetSock->sock);
	// Disable Connection Reset error on UDP to avoid strange behavior
	// setUDPConnReset(inetSock->sock, false);
	return hleLogDebug(Log::sceNet, socket);
}

static int sceNetInetSetsockopt(int socket, int level, int optname, u32 optvalPtr, int optlen)
{
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	const u32 optval = Memory::IsValid4AlignedAddress(optvalPtr) ? Memory::ReadUnchecked_U32(optvalPtr) : 0;
	INFO_LOG(Log::sceNet, "sceNetInetSetsockopt(%i, %i, %i, %08x, %i) at %08x: Level = %s, OptName = %s, OptValue = %d",
			 socket, level, optname, optvalPtr, optlen, currentMIPS->pc,
			 inetSockoptLevel2str(level).c_str(), inetSockoptName2str(optname, level).c_str(), optval);

	// An unreadable value pointer acts as zeroes, as it did when the value was read up front.
	static const char zeroes[16]{};
	const char *optvalHost = zeroes;
	if (optlen > 0 && Memory::IsValidRange(optvalPtr, optlen)) {
		optvalHost = (const char *)Memory::GetPointerUnchecked(optvalPtr);
	} else if (optlen > (int)sizeof(zeroes)) {
		optlen = (int)sizeof(zeroes);
	}

	int retval = inetSock->setsockopt(level, optname, optvalHost, optlen > 0 ? optlen : 0);
	if (retval < 0)
	{
		// UpdateErrnoFromHost(__KernelGetCurThread(), socket_errno, __FUNCTION__);
		_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
		return hleLogError(Log::sceNet, retval);
	}
	return hleLogDebug(Log::sceNet, retval);
}

static int sceNetInetGetsockopt(int socket, int level, int optname, u32 optvalPtr, u32 optlenPtr)
{
	WARN_LOG(Log::sceNet, "sceNetInetGetsockopt(%i, %i, %i, %08x, %08x) at %08x", socket, level, optname, optvalPtr, optlenPtr, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);

	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	u32_le* optval = (u32_le*)Memory::GetPointerOrException(optvalPtr);
	socklen_t* optlen = (socklen_t*)Memory::GetPointerOrException(optlenPtr);
	DEBUG_LOG(Log::sceNet, "SockOpt: Level = %s, OptName = %s", inetSockoptLevel2str(level).c_str(), inetSockoptName2str(optname, level).c_str());
	timeval tval{};

	int retval = inetSock->getsockopt(level, optname, (char *)optval, optlen);
	if (retval < 0)
	{
		// UpdateErrnoFromHost(__KernelGetCurThread(), socket_errno, __FUNCTION__);
		_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
		return hleLogError(Log::sceNet, retval);
	}
	DEBUG_LOG(Log::sceNet, "SockOpt: OptValue = %d", *optval);
	return hleLogDebug(Log::sceNet, retval);
}

static int sceNetInetBind(int socket, u32 namePtr, int namelen)
{
	INFO_LOG(Log::sceNet, "%s(%i, %08x, %i) at %08x", __FUNCTION__, socket, namePtr, namelen, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);

	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	SceNetInetSockaddr *name = (SceNetInetSockaddr *)Memory::GetPointerOrException(namePtr);

	int retval = inetSock->bind(name, namelen);
	// retval = bind(inetSock->sock, (struct sockaddr*)&saddr, len);
	if (retval < 0)
	{
		// UpdateErrnoFromHost(__KernelGetCurThread(), socket_errno, __FUNCTION__);
		_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
		// changeBlockingMode(inetSock->sock, 1);
		return hleLogError(Log::sceNet, retval);
	}

	// FIXME: Not all ports require port forwarding, especially in Infra P2P
	if (inetSock->type == PSP_NET_INET_SOCK_STREAM2)
	{
		// A type-10 socket's TCP port never reaches the host: what a router has to let in is
		// its UDP port. Sign-in maps 3658.
		if (inetSock->hostPort != 0 && inetSock->hostPort != SCE_SIGN_PORT)
			UPnP_Add(IP_PROTOCOL_UDP, inetSock->hostPort, inetSock->hostPort);
	}
	else if (inetSock->src.host.sin_port != htons(SCE_SIGN_PORT))
	{
		// TCP for the stream and raw types, UDP for the datagram types.
		const int t = inetSock->type;
		const bool tcpLike = (t == PSP_NET_INET_SOCK_STREAM || t == PSP_NET_INET_SOCK_RAW);
		UPnP_Add(tcpLike ? IP_PROTOCOL_TCP : IP_PROTOCOL_UDP, ntohs(inetSock->src.virt.port), ntohs(inetSock->src.virt.port));
	}

	// Workaround: Send a dummy 0 size message to AdhocServer IP to make sure the socket actually bound to an address when binded with INADDR_ANY before using getsockname, seems to fix sending DGRAM from incorrect port issue on Android
	/*saddr.in.sin_addr.s_addr = g_adhocServerIP.in.sin_addr.s_addr;
	saddr.in.sin_port = 0;
	sendto(socket, dummyPeekBuf64k, 0, MSG_NOSIGNAL, (struct sockaddr*)&saddr, sizeof(saddr));
	*/
	return hleLogInfo(Log::sceNet, retval);
}

static int sceNetInetConnect(int socket, u32 sockAddrPtr, int sockAddrLen)
{
	INFO_LOG(Log::sceNet, "sceNetInetConnect(%i, %08x, %i) at %08x", socket, sockAddrPtr, sockAddrLen, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	// Still using warn log here so it stands out in the log

	SceNetInetSockaddr *dst = (SceNetInetSockaddr *)Memory::GetPointerOrException(sockAddrPtr);

	if (inetSock->threadID > 0) {
		_sce_pspnet_set_thread_errno(ERROR_INET_EINTR);
		_dbg_assert_msg_(false, "Socket currently running an operation in another thread.")
		return hleLogError(Log::sceNet, -1, "Socket is busy with previous operation");
    }

	// A copy: the socket's connect() takes a writable name.
	SceNetInetSockaddr addrCopy = *dst;
	const bool blocking = !inetSock->nonblocking;

	// A datagram connect only records the peer (PRU_CONNECT then soisconnected): it never waits.
	// A stream connect is one attempt that answers "in progress" (EINPROGRESS, or the host's
	// EAGAIN). sceNetInetConnect (pspnet_inet FUN_000069b4) hands that to a non-blocking socket
	// and sleeps a blocking one until SS_ISCONNECTING clears, then returns so_error.
	int r = inetSock->connect(&addrCopy, sockAddrLen);
	int pe = r < 0 ? InetSocketErrorPSP() : 0;
	const bool stream = inetSock->type == PSP_NET_INET_SOCK_STREAM || inetSock->type == PSP_NET_INET_SOCK_STREAM2;
	if (stream && pe == ERROR_INET_EAGAIN)
		pe = ERROR_INET_EINPROGRESS; // POSIX/Windows parity for non-blocking connect
	// On type 1 a connect that finds the host socket already connected is success. Type 10
	// answers EISCONN, as the firmware does.
	if (inetSock->type == PSP_NET_INET_SOCK_STREAM && pe == ERROR_INET_EISCONN) {
		r = 0;
		pe = 0;
	}
	if (stream && blocking && pe == ERROR_INET_EINPROGRESS) {
		INFO_LOG(Log::sceNet, "%s: blocking connect on socket #%d, parked", __FUNCTION__, socket);
		return __NetInetParkOp(inetSock, socket, [inetSock]() -> int {
			return inetSock->ConnectResult();
		}, "sceNetInetConnect");
	}
	if (r < 0)
		_sce_pspnet_set_thread_errno(pe);
	hleEatMicro(50);
	return hleNoLog(r);
}

static int sceNetInetListen(int socket, int backlog)
{
	INFO_LOG(Log::sceNet, "%s(%i, %i) at %08x", __FUNCTION__, socket, backlog, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	// The backlog as the game gave it: solisten (pspnet_inet FUN_00004ee4) clamps it.
	int retval = inetSock->listen(backlog);
	if (retval < 0)
	{
		// UpdateErrnoFromHost(__KernelGetCurThread(), socket_errno, __FUNCTION__);
		_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
		return hleLogError(Log::sceNet, retval);
	}

	return hleLogInfo(Log::sceNet, retval);
}

static int sceNetInetAccept(int socket, u32 addrPtr, u32 addrLenPtr)
{
	INFO_LOG(Log::sceNet, "%s(%i, %08x, %08x) at %08x", __FUNCTION__, socket, addrPtr, addrLenPtr, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	if (inetSock->threadID > 0) {
		_sce_pspnet_set_thread_errno(ERROR_INET_EINTR);
		_dbg_assert_msg_(false, "Socket currently running an operation in another thread.")
		return hleLogError(Log::sceNet, -1, "Socket is busy with previous operation");
	}

	// One attempt: the socket's accept() takes a queued connection or says EWOULDBLOCK. A
	// blocking socket is parked and tries again, as sceNetInetAccept (pspnet_inet FUN_000066dc)
	// sleeps on the listener until a connection or an error turns up. The address pointers
	// live in the (parked, therefore frozen) caller stack, so they stay valid.
	auto run = [addrPtr, addrLenPtr, inetSock]() -> int {
		SceNetInetSockaddr *src = (SceNetInetSockaddr *)Memory::GetCharPointer(addrPtr);
		socklen_t *srclen = src ? (socklen_t *)Memory::GetCharPointer(addrLenPtr) : nullptr;
		SockAddrIN4 saddr{};
		socklen_t hostLen = sizeof(saddr);
		const int newSocket = inetSock->accept((struct sockaddr *)&saddr.addr, &hostLen);
		if (newSocket < 0)
			return newSocket;
		if (src && srclen) {
			// The firmware copies the 16-byte name, cut to the length the caller gave.
			SceNetInetSockaddr name{};
			name.sa_len = sizeof(name);
			name.sa_family = PSP_NET_INET_AF_INET;
			memcpy(name.sa_data, saddr.addr.sa_data, sizeof(name.sa_data));
			const socklen_t copy = std::min(*srclen, (socklen_t)sizeof(name));
			memcpy(src, &name, copy);
			*srclen = copy;
		}
		INFO_LOG(Log::sceNet, "Accept: Address = %s, Port = %u, bytes 8-9 = %u", ip2str(saddr.in.sin_addr).c_str(), ntohs(saddr.in.sin_port), (saddr.in.sin_zero[0] << 8) | saddr.in.sin_zero[1]);
		return newSocket;
	};
	if (inetSock->nonblocking)
		return __NetInetRunInline(NetOpClass::Other, run);
	return __NetInetParkOp(inetSock, socket, std::move(run), "sceNetInetAccept");
}

// TODO: Drop all p2p packets related to this socket
static int sceNetInetShutdown(int socket, int how)
{
	INFO_LOG(Log::sceNet, "%s(%i, %i) at %08x", __FUNCTION__, socket, how, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	// Convert HOW from PSP to Host
	int hostHow = how;
	switch (how)
	{
	case PSP_NET_INET_SHUT_RD:
		hostHow = SHUT_RD;
		break;
	case PSP_NET_INET_SHUT_WR:
		hostHow = SHUT_WR;
		break;
	case PSP_NET_INET_SHUT_RDWR:
		hostHow = SHUT_RDWR;
		break;
	}

	int retVal = inetSock->shutdown(hostHow);
	// retVal = shutdown(inetSock->sock, hostHow);  // no translation
	if (retVal < 0)
	{
		_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
/*#ifdef PPSSPP_PLATFORM_WINDOWS
		auto err = WSAGetLastError();
		switch (err)
		{
		case WSANOTINITIALISED:
			return hleLogError(Log::sceNet, ERROR_NET_WLAN_DEVICE_NOT_READY, "Socket Not Initialized");
		case WSAENETDOWN:
			return hleLogError(Log::sceNet, ERROR_NET_WLAN_INTERNAL_FAIL, "Network Failure");
		case WSAENOTSOCK:
			return hleLogError(Log::sceNet, ERROR_NET_WLAN_INVALID_ARG, "Invalid Argument");
		case WSAEINPROGRESS:
			return hleLogError(Log::sceNet, ERROR_NET_WLAN_DEVICE_NOT_READY, "Socket Is Busy");
		case WSAEINTR:
			return hleLogWarning(Log::sceNet, 0, "Socket Interrupted");
		case WSAEWOULDBLOCK:
			return hleLogWarning(Log::sceNet, 0, "Non-Blocking Socket");
		case WSAENOTCONN:
			return hleLogWarning(Log::sceNet, 0, "Socket Not Connected");
		default:
			return hleLogWarning(Log::sceNet, 0, "Unhandled Error: %d", err);
		}
#else
		int err = errno;
		switch (err)
		{
		case EBADF:
		case EINVAL:
		case ENOTSOCK:
			return hleLogError(Log::sceNet, ERROR_NET_WLAN_INVALID_ARG, "Invalid Argument");
		case ENOTCONN:
			return hleLogError(Log::sceNet, ERROR_NET_WLAN_DEVICE_NOT_READY, "Socket Not Initialized");
		default:
			return hleLogWarning(Log::sceNet, 0, "Unhandled Error: %d", err);
		}
#endif*/
	}
	return hleLogInfo(Log::sceNet, 0);
}

// This function should never touch a connection directly.
// It's purpose is to stop the target sockets blocking actions, and report ERROR_INET_EINTR for that socket's actions
// This function will only report Bad Thread Stack, Bad Socket, or 0 (success)
static int sceNetInetSocketAbort(int socket)
{
	INFO_LOG(Log::sceNet, "%s(%i) at %08x", __FUNCTION__, socket, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	inetSock->abortPending = true;
	int tid = inetSock->threadID.exchange(-1);
	if (tid > 0) {
		_sce_pspnet_set_thread_errno(ERROR_INET_EINTR, tid);
		__KernelResumeThreadFromWait(tid, -1);
	}
	// Drop the queued op entry (the parked thread was just resumed above).
	__NetInetCancelOp(socket, false);

	// FIXME: either using shutdown/close or select? probably using select if blocking mode is being simulated with non-blocking
	// int retval = inetSock->shutdown(SHUT_RDWR);
	// if (retval < 0) {
	// 	_sce_pspnet_set_thread_errno(InetSocketErrorPSP());
	// 	return hleLogError(Log::sceNet, retval);
	// }
	// retVal = shutdown(inetSock->sock, SHUT_RDWR);
	return hleLogInfo(Log::sceNet, 0);
}

int sceNetInetClose(int socket)
{
	INFO_LOG(Log::sceNet, "%s(%i) at %08x", __FUNCTION__, socket, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}
	// Wake (with EINTR) any PSP thread still parked on a blocking op for this
	// socket before it goes away, so it can't hang waiting for a dead socket.
	__NetInetCancelOp(socket, true);
	g_socketManager.Close(inetSock);
	return hleLogInfo(Log::sceNet, 0);
}

// soabort before soclose (pspnet_inet 0x8ea4): a connected stream ends with an RST whatever
// its SO_LINGER says.
static int sceNetInetCloseWithRST(int socket)
{
	INFO_LOG(Log::sceNet, "%s(%i) at %08x", __FUNCTION__, socket, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	// Based on http://deepix.github.io/2016/10/21/tcprst.html
	SceNetInetLinger sl{};
	sl.l_onoff = 1;	 // non-zero value enables linger option in kernel
	sl.l_linger = 0; // timeout interval in seconds
	// A host TCP socket is made to reset by a zero linger. Type 10 aborts in the engine.
	if (inetSock->type != PSP_NET_INET_SOCK_STREAM2)
		inetSock->setsockopt(PSP_NET_INET_SOL_SOCKET, PSP_NET_INET_SO_LINGER, (const char *)&sl, sizeof(sl));
	__NetInetCancelOp(socket, true);
	g_socketManager.Close(inetSock, true);
	return hleLogInfo(Log::sceNet, 0);
}

static int sceNetInetRecvfrom(int socket, u32 bufferPtr, int len, int flags, u32 fromPtr, u32 fromlenPtr)
{
	DEBUG_LOG(Log::sceNet, "%s(%i, %08x, %i, %i, %08x, %08x) at %08x", __FUNCTION__, socket, bufferPtr, len, flags, fromPtr, fromlenPtr, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	if (inetSock->threadID > 0) {
		_sce_pspnet_set_thread_errno(ERROR_INET_EINTR);
		_dbg_assert_msg_(false, "Socket currently running an operation in another thread.")
		return hleLogError(Log::sceNet, -1, "Socket is busy with previous operation");
    }

	// One attempt that never waits. The from/fromlen pointers live in the (parked, therefore
	// frozen) caller stack, so they stay valid.
	const bool blocking = !inetSock->nonblocking && !(flags & PSP_NET_INET_MSG_DONTWAIT);
	const u32 hostFlags = flags | PSP_NET_INET_MSG_DONTWAIT;
	auto run = [bufferPtr, len, hostFlags, fromPtr, fromlenPtr, inetSock]() -> int {
		SceNetInetSockaddr *src = (SceNetInetSockaddr *)Memory::GetCharPointer(fromPtr);
		socklen_t *srclen = (socklen_t *)Memory::GetCharPointer(fromlenPtr);
		return inetSock->recvfrom((char *)Memory::GetPointerOrException(bufferPtr), len, hostFlags, src, srclen);
	};
	if (!blocking)
		return __NetInetRunInline(NetOpClass::Recv, run);
	return __NetInetParkOp(inetSock, socket, std::move(run), "sceNetInetRecvfrom", __NetInetDeadline(inetSock->rcvTimeo));
}

static int sceNetInetSendto(int socket, u32 bufferPtr, int len, int flags, u32 toPtr, int tolen)
{
	INFO_LOG(Log::sceNet, "%s(%i, %08x, %i, %i, %08x, %i) at %08x", __FUNCTION__, socket, bufferPtr, len, flags, toPtr, tolen, currentMIPS->pc);
	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	if (inetSock->threadID > 0) {
		_sce_pspnet_set_thread_errno(ERROR_INET_EINTR);
		_dbg_assert_msg_(false, "Socket currently running an operation in another thread.")
		return hleLogError(Log::sceNet, -1, "Socket is busy with previous operation");
    }

	// One attempt that never waits; the to-address lives in the (parked, frozen) caller stack
	// and stays valid.
	const bool blocking = !inetSock->nonblocking && !(flags & PSP_NET_INET_MSG_DONTWAIT);
	const u32 hostFlags = flags | PSP_NET_INET_MSG_DONTWAIT;
	auto run = [bufferPtr, len, hostFlags, toPtr, tolen, inetSock]() -> int {
		SceNetInetSockaddr *dst = (SceNetInetSockaddr *)Memory::GetCharPointer(toPtr);
		return inetSock->sendto((char *)Memory::GetPointerOrException(bufferPtr), len, hostFlags, dst, tolen);
	};
	if (!blocking)
		return __NetInetRunInline(NetOpClass::Send, run);
	return __NetInetParkOp(inetSock, socket, std::move(run), "sceNetInetSendto", __NetInetDeadline(inetSock->sndTimeo));
}

// Similar to POSIX's sendmsg or Winsock2's WSASendMsg? Are their packets compatible one another?
// Games using this: The Warrior's Code
static int sceNetInetSendmsg(int socket, u32 msghdrPtr, int flags)
{
	INFO_LOG(Log::sceNet, "%s(%i, %08x, %i) at %08x", __FUNCTION__, socket, msghdrPtr, flags, currentMIPS->pc);
	// Note: sendmsg is concatenating iovec buffers before sending it, and send/sendto is just a wrapper for sendmsg according to https://stackoverflow.com/questions/4258834/how-sendmsg-works
	int retval = -1;
	if (!Memory::IsValidAddress(msghdrPtr))
	{
		// UpdateErrnoFromHost(__KernelGetCurThread(), , __FUNCTION__);
		_sce_pspnet_set_thread_errno(convertInetErrnoHost2PSP(EFAULT));
		return hleLogError(Log::sceNet, retval);
	}

	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	// Gather the pieces and send them as sendto would: on a PSP sendmsg and sendto end in the
	// same worker (pspnet_inet FUN_00006ea4). Control data is not passed on (a type-6 or TCP
	// send with any is EINVAL on a PSP).
	InetMsghdr *pspMsghdr = (InetMsghdr *)Memory::GetPointerUnchecked(msghdrPtr);
	std::vector<char> gathered;
	if (pspMsghdr->msg_iov != 0)
	{
		const SceNetIovec *pspIov = (const SceNetIovec *)Memory::GetPointerOrException(pspMsghdr->msg_iov);
		for (int i = 0; i < pspMsghdr->msg_iovlen; i++)
		{
			if (pspIov[i].iov_base == 0 || pspIov[i].iov_len == 0)
			{
				continue;
			}
			const char *piece = (const char *)Memory::GetPointerOrException(pspIov[i].iov_base);
			gathered.insert(gathered.end(), piece, piece + pspIov[i].iov_len);
		}
	}
	const SceNetInetSockaddr *to = pspMsghdr->msg_name != 0 ? (const SceNetInetSockaddr *)Memory::GetPointerOrException(pspMsghdr->msg_name) : nullptr;
	const int tolen = (int)pspMsghdr->msg_namelen;
	const u32 hostFlags = flags | PSP_NET_INET_MSG_DONTWAIT;
	// A stream sends to its peer: tcp_usrreq PRU_SEND does not read the name.
	const bool stream = inetSock->type == PSP_NET_INET_SOCK_STREAM || inetSock->type == PSP_NET_INET_SOCK_STREAM2;
	int sent = __NetInetRunInline(NetOpClass::Send, [&]() -> int {
		if (stream || !to)
			return inetSock->send(gathered.data(), (int)gathered.size(), hostFlags);
		return inetSock->sendto(gathered.data(), (int)gathered.size(), hostFlags, to, tolen);
	});
	return hleLogDebug(Log::sceNet, sent);
}

// Similar to POSIX's recvmsg or Mswsock's WSARecvMsg? Are their packets compatible one another?
// Games using this: World of Poker
static int sceNetInetRecvmsg(int socket, u32 msghdrPtr, int flags)
{
	ERROR_LOG(Log::sceNet, "UNIMPL %s(%i, %08x, %08x) at %08x", __FUNCTION__, socket, msghdrPtr, flags, currentMIPS->pc);

	_sce_pspnet_set_thread_errno(0);
	InetSocket *inetSock;
	if (!g_socketManager.GetInetSocket(socket, &inetSock))
	{
		_sce_pspnet_set_thread_errno(ERROR_INET_EBADF);
		return hleLogError(Log::sceNet, -1, "Bad socket #%d", socket);
	}

	// Reference: http://www.masterraghu.com/subjects/np/introduction/unix_network_programming_v1.3/ch14lev1sec5.html
	int retval = -1;
	if (!Memory::IsValidAddress(msghdrPtr))
	{
		// UpdateErrnoFromHost(__KernelGetCurThread(), , __FUNCTION__);
		_sce_pspnet_set_thread_errno(ERROR_INET_EFAULT);
		return hleLogError(Log::sceNet, retval);
	}
	InetMsghdr* pspMsghdr = (InetMsghdr*)Memory::GetPointerOrException(msghdrPtr);
	int flgs = flags & ~PSP_NET_INET_MSG_DONTWAIT; // removing non-POSIX flag, which is an alternative way to use non-blocking mode
	flgs = convertMSGFlagsPSP2Host(flgs);
	SockAddrIN4 saddr{};
#if defined(_WIN32)
	WSAMSG hdr;
	WSACMSGHDR *chdr = NULL;
	size_t iovecsize = sizeof(WSABUF);
	WSABUF *iov = (WSABUF *)malloc(pspMsghdr->msg_iovlen * iovecsize);
#else
	msghdr hdr;
	cmsghdr *chdr = nullptr;
	size_t iovecsize = sizeof(iovec);
	iovec *iov = (iovec *)malloc(pspMsghdr->msg_iovlen * iovecsize);
#endif
	if (iov == NULL)
	{
		// UpdateErrnoFromHost(__KernelGetCurThread(), , __FUNCTION__);
		_sce_pspnet_set_thread_errno(ERROR_INET_ENOBUFS);
		return hleLogError(Log::sceNet, retval);
	}
	memset(iov, 0, pspMsghdr->msg_iovlen * iovecsize);
	memset(&hdr, 0, sizeof(hdr));

	// TODO: Do similar to the already working sceNetInetSendmsg but in reverse
	// if (pspMsghdr->msg_name != 0) { ... }

	// UNFINISHED
	free(iov);

	return hleLogError(Log::sceNet, retval); // returns number of bytes received?
}

// cbStatLenPtr = NULL causes null-pointer dereference; else inputs an element count, and outputs a byte-length
// cbStatPtr = NULL generates a count-only probe;
int sceNetInetGetUdpcbstat(u32 cbStatLenPtr, u32 cbStatPtr) {
    const int cap = (Memory::IsValidAddress(cbStatLenPtr)? (int)Memory::ReadUnchecked_U32(cbStatLenPtr) : 0);
	WARN_LOG(Log::sceNet, "UNTESTED %s(%08x[%i], %08x) at %08x", __FUNCTION__, cbStatLenPtr, cap, cbStatPtr, currentMIPS->pc);
	if (!Memory::IsValidAddress(cbStatLenPtr) && !Memory::IsValidAddress(cbStatPtr))
		return hleLogError(Log::sceNet, SCE_NET_INET_ERROR_INVALID_ARG, "No request provided");
	PSPPointer<PSPList<SceNetInetUdpCbStat>> stat_list;

	int count = 0;
	InetSocket *inetSock = nullptr;
	PSPPointer<PSPList<SceNetInetUdpCbStat>> lastCbStat;
	for (int i = SocketManager::MIN_VALID_INET_SOCKET; i <= SocketManager::VALID_INET_SOCKET_COUNT; i++)
	{
		if (!g_socketManager.GetInetSocket(i, &inetSock))
			continue;
		if (inetSock->type != PSP_NET_INET_SOCK_DGRAM)
			continue;
		
		// Format space as another linked-list UdpCbStat
		// Only write if the request is asking for data
        if (cbStatPtr != 0) {
			// Have we reached the limit of allowed elements?
			if ((count+1) > cap) break;
			stat_list = PSPPointer<PSPList<SceNetInetUdpCbStat>>::Create(cbStatPtr + (count * SceNetInetUdpCbStatSize));
			if (lastCbStat.ptr != 0)
				lastCbStat->next.ptr = stat_list.ptr;
            stat_list->next = 0;

			// A datagram is on the wire before the send returns. The receive buffer is counted
			// as the firmware counts it (sockaddr included).
			stat_list->data.sndCc = 0;
			stat_list->data.rcvCc = inetSock->rcvCc;

			stat_list->data.local_ip = inetSock->src.host.sin_addr.s_addr;
			stat_list->data.local_port = inetSock->src.host.sin_port;
			stat_list->data.dest_ip = inetSock->dst.host.sin_addr.s_addr;	// Should naturally default to 0 for UDP/Unreliable sockets
			stat_list->data.dest_port = inetSock->dst.host.sin_port;		// Should naturally default to 0 for UDP/Unreliable sockets
        }
        count++;
		lastCbStat = stat_list; // Cache shit stat_list for next InetSock
    }
	// Only write if the request is asking for size
	if (cbStatLenPtr)
	    Memory::WriteUnchecked_U32(cbStatLenPtr, count * SceNetInetUdpCbStatSize);  // OUT: total bytes
    return hleLogDebug(Log::sceNet, 0);
}

// cbStatLenPtr = NULL causes null-pointer dereference; else inputs an element count, and outputs a byte-length
// cbStatPtr = NULL generates a count-only probe;
int sceNetInetGetTcpcbstat(u32 cbStatLenPtr, u32 cbStatPtr) {
    const int cap = (Memory::IsValidAddress(cbStatLenPtr)? (int)Memory::ReadUnchecked_U32(cbStatLenPtr) : 0);
	WARN_LOG(Log::sceNet, "UNTESTED %s(%08x[%i], %08x) at %08x", __FUNCTION__, cbStatLenPtr, cap, cbStatPtr, currentMIPS->pc);
	if (!Memory::IsValidAddress(cbStatLenPtr) && !Memory::IsValidAddress(cbStatPtr))
		return hleLogError(Log::sceNet, SCE_NET_INET_ERROR_INVALID_ARG, "No request provided");
	PSPPointer<PSPList<SceNetInetTcpCbStat>> stat_list;

	int count = 0;
	InetSocket *inetSock = nullptr;
	PSPPointer<PSPList<SceNetInetTcpCbStat>> lastCbStat;
	for (int i = SocketManager::MIN_VALID_INET_SOCKET; i <= SocketManager::VALID_INET_SOCKET_COUNT; i++)
	{
		if (!g_socketManager.GetInetSocket(i, &inetSock))
			continue;
		if (inetSock->type != PSP_NET_INET_SOCK_STREAM && inetSock->type != PSP_NET_INET_SOCK_STREAM2)
			continue;
		
		// Format space as another linked-list TcpCbStat
        if (cbStatPtr != 0) {
			// Have we reached the limit of allowed elements?
			if ((count+1) > cap) break;
			stat_list = PSPPointer<PSPList<SceNetInetTcpCbStat>>::Create(cbStatPtr + (count * SceNetInetTcpCbStatSize));
			if (lastCbStat.ptr != 0)
				lastCbStat->next.ptr = stat_list.ptr;
            stat_list->next = 0;
			
			// Type 10 is answered from its control block and socket buffers. A type-1 socket's
			// are the host's: its buffer counts read 0 and its state is what its calls imply.
			InetTcp::ConnInfo info;
			if (inetSock->type == PSP_NET_INET_SOCK_STREAM2 && g_socketManager.Tcp().GetInfo(inetSock->tcpConn, &info)) {
				stat_list->data.sndCc = info.sndCc;
				stat_list->data.rcvCc = info.rcvCc;
				stat_list->data.local_ip = info.localAddr;
				stat_list->data.local_port = htons(info.localPort);
				stat_list->data.dest_ip = info.peerAddr;
				stat_list->data.dest_port = htons(info.peerPort);
				stat_list->data.tcp_state = (u16)info.state;
			} else {
				stat_list->data.sndCc = 0;
				stat_list->data.rcvCc = 0;
				stat_list->data.local_ip = inetSock->src.host.sin_addr.s_addr;
				stat_list->data.local_port = inetSock->src.host.sin_port;
				stat_list->data.dest_ip = inetSock->dst.host.sin_addr.s_addr;	// Should naturally default to 0
				stat_list->data.dest_port = inetSock->dst.host.sin_port;		// Should naturally default to 0
				stat_list->data.tcp_state = (u16)inetSock->tcpState;
			}
        }
        count++;
		lastCbStat = stat_list; // Cache shit stat_list for next InetSock
    }
	if (cbStatLenPtr)
    	Memory::WriteUnchecked_U32(cbStatLenPtr, count * SceNetInetTcpCbStatSize);  // OUT: total bytes
    return hleLogDebug(Log::sceNet, 0);
}

// TODO: fix retmasks
const HLEFunction sceNetInet[] = {
	{0X17943399, &WrapI_V<sceNetInetInit>,           "sceNetInetInit",                  'i', ""       },
	{0X4CFE4E56, &WrapI_II<sceNetInetShutdown>,      "sceNetInetShutdown",              'i', "ii"     },
	{0XA9ED66B9, &WrapI_V<sceNetInetTerm>,           "sceNetInetTerm",                  'i', ""       },
	{0X8B7B220F, &WrapI_III<sceNetInetSocket>,       "sceNetInetSocket",                'i', "iii"    },
	{0X2FE71FE7, &WrapI_IIIUI<sceNetInetSetsockopt>, "sceNetInetSetsockopt",            'i', "iiixi"  },
	{0X4A114C7C, &WrapI_IIIUU<sceNetInetGetsockopt>, "sceNetInetGetsockopt",            'i', "iiixx"  },
	{0X410B34AA, &WrapI_IUI<sceNetInetConnect>,      "sceNetInetConnect",               'i', "ixi"    },
	{0X805502DD, &WrapI_I<sceNetInetCloseWithRST>,   "sceNetInetCloseWithRST",          'i', "i"      },
	{0XD10A1A7A, &WrapI_II<sceNetInetListen>,        "sceNetInetListen",                'i', "ii"     },
	{0XDB094E1B, &WrapI_IUU<sceNetInetAccept>,       "sceNetInetAccept",                'i', "ixx"    },
	{0XFAABB1DD, &WrapI_UUI<sceNetInetPoll>,         "sceNetInetPoll",                  'i', "xxi"    },
	{0X5BE8D595, &WrapI_IUUUU<sceNetInetSelect>,     "sceNetInetSelect",                'i', "ixxxx"  },
	{0X8D7284EA, &WrapI_I<sceNetInetClose>,          "sceNetInetClose",                 'i', "i"      },
	{0XCDA85C99, &WrapI_IUUU<sceNetInetRecv>,        "sceNetInetRecv",                  'i', "ixxx"   },
	{0XC91142E4, &WrapI_IUIIUU<sceNetInetRecvfrom>,  "sceNetInetRecvfrom",              'i', "ixiixx" },
	{0XEECE61D2, &WrapI_IUI<sceNetInetRecvmsg>,      "sceNetInetRecvmsg",               'i', "ixi"    },
	{0X7AA671BC, &WrapI_IUUU<sceNetInetSend>,        "sceNetInetSend",                  'i', "ixxx"   },
	{0X05038FC7, &WrapI_IUIIUI<sceNetInetSendto>,	 "sceNetInetSendto",                'i', "ixiixi" },
	{0X774E36F4, &WrapI_IUI<sceNetInetSendmsg>,      "sceNetInetSendmsg",               'i', "ixi"    },
	{0XFBABE411, &WrapI_V<sceNetInetGetErrno>,       "sceNetInetGetErrno",              'i', ""       },
	{0X1A33F9AE, &WrapI_IUI<sceNetInetBind>,         "sceNetInetBind",                  'i', "ixi"    },
	{0XB75D5B0A, &WrapU_C<sceNetInetInetAddr>,       "sceNetInetInetAddr",              'x', "s"      },
	{0X1BDF5D13, &WrapI_CU<sceNetInetInetAton>,      "sceNetInetInetAton",              'i', "sx"     },
	{0XD0792666, &WrapU_IUUU<sceNetInetInetNtop>,    "sceNetInetInetNtop",              'x', "ixxx"   },
	{0XE30B8C19, &WrapI_ICU<sceNetInetInetPton>,     "sceNetInetInetPton",              'i', "isx"    },
	{0X8CA3A97E, &WrapI_V<sceNetInetGetPspError>,    "sceNetInetGetPspError",           'i', ""       },
	{0XE247B6D6, &WrapI_IUU<sceNetInetGetpeername>,  "sceNetInetGetpeername",           'i', "ixx"    },
	{0X162E6FD5, &WrapI_IUU<sceNetInetGetsockname>,  "sceNetInetGetsockname",           'i', "ixx"    },
	{0X80A21ABD, &WrapI_I<sceNetInetSocketAbort>,    "sceNetInetSocketAbort",           'i', "i"      },
	{0X39B0C7D3, &WrapI_UU<sceNetInetGetUdpcbstat>,  "sceNetInetGetUdpcbstat",          'i', "xx"     },
	{0XB3888AD4, &WrapI_UU<sceNetInetGetTcpcbstat>,  "sceNetInetGetTcpcbstat",          'i', "xx"     },
	{0X2D5868C0, nullptr,                            "sceNetInetDelArp",                '?', ""       },
	{0XCCC18C45, nullptr,                            "sceNetInetAddArp",                '?', ""       }
};

void Register_sceNetInet()
{
	RegisterHLEModule("sceNetInet", std::size(sceNetInet), sceNetInet);
}
