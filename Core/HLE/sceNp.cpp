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

// This is pretty much a stub implementation. Doesn't actually do anything, just tries to return values
// to keep games happy anyway.

#include <atomic>
#include <mutex>
#include <deque>
#include <thread>
#include <vector>

#include "Common/System/OSD.h"
#include "Common/Thread/ThreadUtil.h"
#include "Core/Net/InfraServerList.h"
#include "Common/Data/Text/I18n.h"
#include "Common/StringUtils.h"
#include "Common/TimeUtil.h"
#include "Core/MemMapHelpers.h"
#include "Core/CoreTiming.h"
#include "Core/Config.h"
#include "Core/HLE/HLE.h"
#include "Core/HLE/HLEUtil.h"
#include "Core/HLE/FunctionWrappers.h"
#include "Core/HLE/sceNp.h"
#include <Core/Net/NPAgent.h>
#include "Core/Net/NPAgents/RPCN.h"
#include "Core/Net/NPAgents/RPCNBeta.h"
#include "Core/HLE/sceKernelThread.h"
#include "Core/HLE/sceKernelInterrupt.h"
#include "Core/HLE/sceNet.h"
#include "sceKernelMemory.h"
#include "ErrorCodes.h"
#include "Core/Net/NPAgent.h"
#include "Core/HLE/sceNpSignaling.h"
// #include <Core/Net/SignalingHandler.h>


std::shared_ptr<net::NPAuthAgent> npAuthServer;
bool npAuthInited = false;

// One connection attempt. The worker keeps the agent alive, so an abandoned attempt can
// finish on its own after the dialog has gone.
struct NpConnectJob {
	std::shared_ptr<net::NPAuthAgent> agent;
	std::string host;
	std::thread thread;
	std::atomic<NpConnectState> state{NpConnectState::Connecting};
	std::atomic<NpConnectError> error{NpConnectError::None};
	std::atomic<bool> abandoned{false};
	std::atomic<bool> done{false};
};
// The firmware's timing for the connect step. One attempt: the sign-in dialog gives the whole
// connect the same two seconds.
static const double NP_HANDSHAKE_TIMEOUT_S = 2.0;
// The protocol each server announced when we last connected to it, by host.
static std::mutex npServerVersionsMtx;
static std::map<std::string, u32> npServerVersions;
// Only touched from the emulated thread.
static std::shared_ptr<NpConnectJob> npConnectJob;
static std::vector<std::shared_ptr<NpConnectJob>> npConnectJobs;
int npSigninState = NP_SIGNIN_STATUS_NONE;
SceNpAuthMemoryStat npAuthMemStat = {};
SceNpAuthMemoryStat npServiceMemStat = {};
PSPTimeval npSigninTimestamp{};

// TODO: These should probably be grouped in a struct, since they're used to generate an auth ticket
constexpr int npParentalControl = PARENTAL_CONTROL_ENABLED;
constexpr int npUserAge = 24; // faking user Age to 24 yo
constexpr int npChatRestriction = 0; // default/initial value on Patapon 3 is 1 (restricted boolean?)
static const SceNpMyLanguages npMyLangList = { 1033, 2057, 1036 };  // Languages the user is assumed to know. No known games make use of this.
// Fields are 4-sized, so the data needs to be too.
static const char npCountryCode[4] = "us"; // dummy data taken from https://www.psdevwiki.com/ps3/X-I-5-Ticket. Mainly affects what EULA is downloaded.
static const char npRegionCode[4] = "c9"; // not sure what "c9" meant, since it was close to country code data, might be region-related data?
std::string npServiceId = ""; // UNO game uses EP2006-NPEH00020_00

//std::string npOnlineId = "DummyOnlineId"; // SceNpOnlineId struct?
//std::string npAvatarUrl = "http://DummyAvatarUrl"; // SceNpAvatarUrl struct?
SceNpId npId;
std::atomic<s64> user_id;
SceNpOnlineName online_name;
SceNpAvatarUrl avatar_url;
addrinfo* STUN_addr = nullptr;

// Game-specific ID, I guess we can use this to auto-choose DNS?
SceNpCommunicationId npTitleId;

std::recursive_mutex npAuthEvtMtx;
std::deque<NpAuthArgs> npAuthEvents;
std::map<int, NpAuthHandler> npAuthHandlers;

// The state byte np_auth.prx keeps at request+8.
enum NpAuthRequestState : u8 {
	NPAUTH_REQUEST_RUNNING = 2,  // waiting for the server
	NPAUTH_REQUEST_ABORTED = 3,
	NPAUTH_REQUEST_DONE = 4,
};

struct NpAuthRequest {
	u64 serial = 0;         // tells a late server reply apart from a newer request reusing the id
	u8 state = NPAUTH_REQUEST_RUNNING;
	u32 cbArgAddr = 0;
	double deadline = 0.0;  // time_now_d() after which a request still waiting gets the local ticket
	net::NpTicketRequest info;
	std::vector<u8> ticket;
	size_t readPos = 0;
};

// By request id, guarded by npAuthEvtMtx.
static std::map<int, NpAuthRequest> npAuthRequests;
static u64 npAuthNextSerial = 1;
static const double NPAUTH_SERVER_TIMEOUT = 10.0;

// The server's answer to a Title Small Storage request. Filled in on the agent's read thread.
struct NpTssReply {
	std::mutex mtx;
	bool done = false;
	int error = 0;
	std::vector<u8> data;
};

// A sceNpLookupTitleSmallStorage call whose thread sleeps until the server has answered.
struct NpTssWait {
	u32 dataAddr = 0;
	u32 maxSize = 0;
	u32 contentLengthAddr = 0;
	std::string titleId;
	double deadline = 0.0;  // time_now_d() after which the server is given up on
	std::shared_ptr<NpTssReply> reply;
};

// By waiting thread. Only touched from the emulated thread.
static std::map<SceUID, NpTssWait> npTssWaits;
static const double NP_TSS_SERVER_TIMEOUT = 10.0;
// The wait id of a thread in npTssWaits (WAITTYPE_NET).
static const SceUID NP_TSS_WAIT_ID = 0x545353;

static void NpTssProcessWaits();

void __NpInit() {
	npAuthInited = false;
	npSigninState = NP_SIGNIN_STATUS_NONE;
	npAuthMemStat = {};
	npSigninTimestamp = {};
	npTitleId = {};
	npTssWaits.clear();

	memcpy(&online_name.data, "DummyOnlineId", 14);
	memcpy(&avatar_url.data, "http://DummyAvatarUrl", 22);
	user_id.store(0); // Zero indicates no-linked-user - will be update by the NPServer login
}
static void NpConnectWorker(std::shared_ptr<NpConnectJob> job) {
	SetCurrentThreadName("NpConnect");
	// Connect() reads the server's saved certificate, and on Android a file check goes through Java.
	AndroidJNIThreadContext jniContext;
	net::NPAuthAgent *agent = job->agent.get();
	NpConnectError error = NpConnectError::None;
	if (agent->NeedsServer() && job->host.empty()) {
		error = NpConnectError::NoServer;
	} else if (agent->NeedsServer() && !agent->Resolve()) {
		error = NpConnectError::ResolveFailed;
	} else if (!agent->Connect(1, NP_HANDSHAKE_TIMEOUT_S)) {
		error = agent->VersionRefused() ? NpConnectError::VersionMismatch : NpConnectError::ConnectFailed;
	}
	if (agent->ServerVersion() != 0) {
		{
			std::lock_guard<std::mutex> guard(npServerVersionsMtx);
			npServerVersions[job->host] = agent->ServerVersion();
		}
		InfraSetServerVersion(job->host, (int)agent->ServerVersion());
	}
	if (job->abandoned) {
		agent->Disconnect();
	}
	job->error = error;
	job->state = error == NpConnectError::None ? NpConnectState::Connected : NpConnectState::Failed;
	job->done = true;
}

// Joins the workers that have finished. One still inside a connect is left alone, or let go
// of on shutdown: it holds everything it uses.
static void NpConnectReap(bool shuttingDown) {
	for (auto it = npConnectJobs.begin(); it != npConnectJobs.end(); ) {
		NpConnectJob &job = **it;
		if (job.done) {
			job.thread.join();
		} else if (shuttingDown) {
			job.abandoned = true;
			job.agent->AbortConnect();
			job.thread.detach();
		} else {
			++it;
			continue;
		}
		it = npConnectJobs.erase(it);
	}
}

// The RPCN protocol a server is known to speak: what it announced last time, or else what the
// server list says. 0 if neither knows.
static u32 NpKnownServerVersion(const std::string &host) {
	{
		std::lock_guard<std::mutex> guard(npServerVersionsMtx);
		auto it = npServerVersions.find(host);
		if (it != npServerVersions.end()) {
			return it->second;
		}
	}
	InfraServerListEntry entry;
	if (InfraGetServerByHost(host, &entry) && entry.rpcnVersion > 0) {
		return (u32)entry.rpcnVersion;
	}
	return 0;
}

std::shared_ptr<net::NPAuthAgent> NpCreateAuthAgent() {
	// TODO: split address and port from g_Config.proInfraServer
	const net::NPAgentType type = (net::NPAgentType)g_Config.proInfraServerType;
	const std::string &host = g_Config.proInfraServer;
	if (type == net::NPAgentType::RPCN && g_Config.bInfraRpcnBeta) {
		// With the beta allowed it goes first, unless the server is known to speak the other one.
		// A wrong guess fails the version check, which records the answer for the next try.
		const u32 known = NpKnownServerVersion(host);
		const bool stableOnly = known == net::RPCN::GetVersion() && known != net::RPCNBeta::GetVersion();
		if (!stableOnly) {
			return std::make_shared<net::RPCNBeta::Auth>(host, 31313);
		}
	}
	return net::CreateNPAuthAgent(type, host, 31313);
}

void NpConnectBegin(const std::shared_ptr<net::NPAuthAgent> &agent) {
	NpConnectReap(false);
	if (npConnectJob && !npConnectJob->done) {
		npConnectJob->abandoned = true;
	}
	npConnectJob = std::make_shared<NpConnectJob>();
	npConnectJob->agent = agent;
	npConnectJob->host = g_Config.proInfraServer;
	npConnectJobs.push_back(npConnectJob);
	npConnectJob->thread = std::thread(NpConnectWorker, npConnectJob);
}

NpConnectState NpConnectPoll(const std::shared_ptr<net::NPAuthAgent> &agent, NpConnectError *error) {
	if (!npConnectJob || npConnectJob->agent != agent) {
		return NpConnectState::Idle;
	}
	if (!npConnectJob->done) {
		return NpConnectState::Connecting;
	}
	const NpConnectState state = npConnectJob->state;
	if (error) {
		*error = npConnectJob->error;
	}
	npConnectJob.reset();
	NpConnectReap(false);
	return state;
}

void NpConnectAbandon(const std::shared_ptr<net::NPAuthAgent> &agent) {
	if (npConnectJob && npConnectJob->agent == agent) {
		npConnectJob->abandoned = true;
		agent->AbortConnect();
		npConnectJob.reset();
	}
	NpConnectReap(false);
}

void __NpSignOut() {
	if (npAuthServer && npAuthServer->IsConnected()) {
		npAuthServer->Disconnect();
	}
}

void __NpShutdown() {
	npConnectJob.reset();
	NpConnectReap(true);
	__NpSignOut();
	std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
	npAuthRequests.clear();
	npTssWaits.clear();
}

static void notifyNpAuthHandlers(u32 id, u32 result, u32 argAddr) {
	std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
	npAuthEvents.push_back({ { id, result, argAddr } });
}

// Stores the ticket and queues the game's callback, cb(requestId, ticket size or error, arg) as
// np_auth.prx calls it (FUN_000015ec). An aborted request gets SCE_NP_AUTH_ERROR_ABORTED there.
// Caller holds npAuthEvtMtx.
static void finishNpAuthRequest(int requestId, NpAuthRequest &req, std::vector<u8> ticket) {
	const bool aborted = req.state == NPAUTH_REQUEST_ABORTED;
	req.state = NPAUTH_REQUEST_DONE;
	req.readPos = 0;
	if (aborted) {
		req.ticket.clear();
		notifyNpAuthHandlers(requestId, SCE_NP_AUTH_ERROR_ABORTED, req.cbArgAddr);
		return;
	}
	req.ticket = std::move(ticket);
	notifyNpAuthHandlers(requestId, (u32)req.ticket.size(), req.cbArgAddr);
}

bool NpAuthProcessEvents() {
	NpTssProcessWaits();

	// Requests the server never answered (or refused) get the local ticket.
	const double now = time_now_d();
	for (auto &[requestId, req] : npAuthRequests) {
		if (req.state != NPAUTH_REQUEST_DONE && now >= req.deadline) {
			WARN_LOG(Log::sceNet, "NpAuth request %d: no ticket from the server, aborting", requestId);
			req.state = NPAUTH_REQUEST_ABORTED;
			std::vector<u8> out(512, 0);
			finishNpAuthRequest(requestId, req, out);

			return hleLogError(Log::sceNet, requestId, "Invalid Handle");
		}
	}

	if (npAuthEvents.empty()) {
		return false;
	}

	auto& args = npAuthEvents.front();
	auto& id = args.data[0];
	auto& result = args.data[1];
	auto& argAddr = args.data[2];
	npAuthEvents.pop_front();

	int handlerID = id;
	for (std::map<int, NpAuthHandler>::iterator it = npAuthHandlers.begin(); it != npAuthHandlers.end(); ++it) {
		if (it->first == handlerID) {
			WARN_LOG(Log::sceNet, "NpAuthCallback [HandlerID=%i][RequestID=%d][Result=%d][ArgsPtr=%08x]", it->first, id, result, it->second.argument);
			// TODO: Update result / args.data[1] with the actual ticket length (or error code?)
			hleEnqueueCall(it->second.entryPoint, 3, args.data);
		}
	}
	return true;
}

static int sceNpInit()
{
	WARN_LOG(Log::sceNet, "UNTESTED %s()", __FUNCTION__);

	// Instantiate NPID, Online_Name, and Avatar URL
	std::memset(&npId, 0, sizeof(npId));
	std::memset(&online_name, 0, sizeof(online_name));
	std::memset(&avatar_url, 0, sizeof(avatar_url));

	NpGetNpId();

	return hleLogWarning(Log::sceNet, 0);
}

static int sceNpTerm()
{
	// Reset sign in state.
	npSigninState = NP_SIGNIN_STATUS_NONE;
	// Not every game calls sceNpServiceTerm on its way out.
	__NpSignOut();

	// No parameters
	return hleLogError(Log::sceNet, 0, "UNIMPL");
}

static int sceNpGetContentRatingFlag(u32 parentalControlAddr, u32 userAgeAddr)
{
	if (!Memory::IsValidAddress(parentalControlAddr) || !Memory::IsValidAddress(userAgeAddr))
		return hleLogError(Log::sceNet, SCE_NP_ERROR_INVALID_ARGUMENT, "invalid arg");

	INFO_LOG(Log::sceNet, "%s - Parental Control: %d", __FUNCTION__, npParentalControl);
	INFO_LOG(Log::sceNet, "%s - User Age: %d", __FUNCTION__, npUserAge);

	Memory::WriteOrException_U32(npParentalControl, parentalControlAddr);
	Memory::WriteOrException_U32(npUserAge, userAgeAddr);

	return hleLogWarning(Log::sceNet, 0, "UNTESTED");
}

static int sceNpGetChatRestrictionFlag(u32 flagAddr)
{
	if (!Memory::IsValidAddress(flagAddr))
		return hleLogError(Log::sceNet, SCE_NP_ERROR_INVALID_ARGUMENT, "invalid arg");

	Memory::WriteOrException_U32(npChatRestriction, flagAddr);

	return hleLogWarning(Log::sceNet, 0, "Chat restriction: %d", npChatRestriction);
}
// FIXME: Patapon3 triggers a read error after this, before SceNpMatching2CreateJoinRoom
// Said error is related to the WorldID
static int sceNpGetOnlineId(u32 idPtr)
{
	WARN_LOG(Log::sceNet, "UNTESTED %s(%08x) at %08x", __FUNCTION__, idPtr, currentMIPS->pc);

	auto id = PSPPointer<SceNpOnlineId>::Create(idPtr);
	if (!id.IsValid())
		return hleLogError(Log::sceNet, SCE_NP_ERROR_INVALID_ARGUMENT, "invalid arg");

	id.FillWithZero();
	memcpy(id->data, online_name.data, std::min<size_t>(48+1, std::strlen(online_name.data)));
	id.NotifyWrite("NpGetOnlineId");

	return hleLogWarning(Log::sceNet, 0, "Online ID: %s", id->data);
}

void NpSetNpId(std::string newNpId) {
	memset(&npId, 0, sizeof(npId));
	memcpy(&npId.handle.data, newNpId.c_str(),
		std::min<size_t>(16, newNpId.length()));
	if (sigServer)
		sigServer->set_self_sig_info(npId);
}

SceNpId* NpGetNpId() {
	return &npId;
}

std::string* NpGetLogin() {
	std::string* creds = new std::string[3];
	creds[0] = g_Config.sInfraNpId;
	creds[1] = g_Config.sInfraPassword;
	creds[2] = g_Config.sInfraToken;
	return creds;
}

static int sceNpGetNpId(u32 idPtr)
{
	auto npid = PSPPointer<SceNpId>::Create(idPtr);
	if (!npid.IsValid())
		return hleLogError(Log::sceNet, SCE_NP_ERROR_INVALID_ARGUMENT, "invalid arg");

	std::string system_hex;
	DataToHexString(npid->opt, sizeof(npid->opt), &system_hex);
	std::string stored_hex;
	DataToHexString(npId.opt, sizeof(npId.opt), &stored_hex);
	if (system_hex != stored_hex)
		WARN_LOG(Log::sceNet, "%s(%08x) - CHANGED - NpId: %s  Options: %s", __FUNCTION__, idPtr, npId.handle.data, system_hex.c_str());

	// Save options?
	memcpy(&npId.opt, npid->opt, 8);
	// Set all to 0?
	memset(npid, 0, sizeof(SceNpId));
	// Write npId to PSP Memory
	memcpy(&npid->handle.data, npId.handle.data, 16);
	// TODO: Should we save this pointer for future requests? It changes every request

	npid.NotifyWrite("NpGetNpId");

	return 0;
}

static int sceNpGetAccountRegion(u32 countryCodePtr, u32 regionCodePtr)
{
	WARN_LOG(Log::sceNet, "UNTESTED %s(%08x, %08x)", __FUNCTION__, countryCodePtr, regionCodePtr);

	auto countryCode = PSPPointer<SceNpCountryCode>::Create(countryCodePtr);
	auto regionCode = PSPPointer<SceNpCountryCode>::Create(regionCodePtr);
	if (!countryCode.IsValid() || !regionCode.IsValid())
		return hleLogError(Log::sceNet, SCE_NP_ERROR_INVALID_ARGUMENT, "invalid arg");

	countryCode.FillWithZero();
	memcpy(countryCode->data, npCountryCode, sizeof(countryCode->data));
	regionCode.FillWithZero();
	memcpy(regionCode->data, npRegionCode, sizeof(regionCode->data));

	INFO_LOG(Log::sceNet, "%s - Country Code: %s", __FUNCTION__, countryCode->data);
	INFO_LOG(Log::sceNet, "%s - Region? Code: %s", __FUNCTION__, regionCode->data);

	countryCode.NotifyWrite("NpGetAccountRegion");
	regionCode.NotifyWrite("NpGetAccountRegion");

	return hleNoLog(0);
}

static int sceNpGetMyLanguages(u32 langListPtr)
{
	WARN_LOG(Log::sceNet, "UNTESTED %s(%08x)", __FUNCTION__, langListPtr);

	auto langList = PSPPointer<SceNpMyLanguages>::Create(langListPtr);
	if (!langList.IsValid())
		return hleLogError(Log::sceNet, SCE_NP_ERROR_INVALID_ARGUMENT, "invalid arg");

	INFO_LOG(Log::sceNet, "%s - Language1 Code: %d", __FUNCTION__, npMyLangList.language1);
	INFO_LOG(Log::sceNet, "%s - Language2 Code: %d", __FUNCTION__, npMyLangList.language2);
	INFO_LOG(Log::sceNet, "%s - Language3 Code: %d", __FUNCTION__, npMyLangList.language3);

	*langList = npMyLangList;
	langList.NotifyWrite("NpGetMyLanguages");

	return hleNoLog(0);
}

// Conflicting Information. PSPSDK suggests this uses SceNpUserInfo2, but PPSSPP originally used SceNpUserInformation
// Fat Princess allocates 216 bytes for this
// PSN pulls from http://getprof.fi.np.community.playstation.net/basic_view/func/get_profile
// - with POST_DATA <?xml version="1.0" encoding="utf-8"?><profile platform="psp2" sv="3.74"><jid>YourNpIdHere@a9.fi.np.playstation.net</jid><avatar size="m" /></profile>
static int sceNpGetUserProfile(u32 profilePtr)
{
	WARN_LOG(Log::sceNet, "UNTESTED %s(%08x)", __FUNCTION__, profilePtr);

	auto profile = PSPPointer<SceNpUserInfo>::Create(profilePtr);
	if (!Memory::IsValidAddress(profilePtr))
		return hleLogError(Log::sceNet, SCE_NP_ERROR_INVALID_ARGUMENT, "invalid arg");

	profile.FillWithZero();
	strncpy(profile->userId.handle.data, npId.handle.data, 16);
	strncpy(profile->name.data, online_name.data, 49);
	strncpy(profile->icon.data, avatar_url.data, 127);

	INFO_LOG(Log::sceNet, "%s - NpId: %s", __FUNCTION__, profile->userId.handle.data);
	INFO_LOG(Log::sceNet, "%s - Online Name: %s", __FUNCTION__, profile->name.data);
	INFO_LOG(Log::sceNet, "%s - Avatar URL: %s", __FUNCTION__, profile->icon.data);

	profile.NotifyWrite("NpGetUserProfile");

	return hleNoLog(0);
}

const HLEFunction sceNp[] = {
	{0X857B47D3, &WrapI_V<sceNpInit>,					"sceNpInit",					'i', ""   },
	{0X37E1E274, &WrapI_V<sceNpTerm>,					"sceNpTerm",					'i', ""   },
	{0XBB069A87, &WrapI_UU<sceNpGetContentRatingFlag>,	"sceNpGetContentRatingFlag",	'i', "xx" },
	{0X1D60AE4B, &WrapI_U<sceNpGetChatRestrictionFlag>,	"sceNpGetChatRestrictionFlag",	'i', "x"  },
	{0x4B5C71C8, &WrapI_U<sceNpGetOnlineId>,			"sceNpGetOnlineId",				'i', "x"  },
	{0x633B5F71, &WrapI_U<sceNpGetNpId>,				"sceNpGetNpId",					'i', "x"  },
	{0x7E0864DF, &WrapI_U<sceNpGetUserProfile>,			"sceNpGetUserProfile",			'i', "x"  },
	{0xA0BE3C4B, &WrapI_UU<sceNpGetAccountRegion>,		"sceNpGetAccountRegion",		'i', "xx" },
	{0xCDCC21D3, &WrapI_U<sceNpGetMyLanguages>,			"sceNpGetMyLanguages",			'i', "x"  },
	{0x4B09907A, nullptr,								"sceNp_0x4B09907A",				'i', "xxx"},
	{0x9A264EF2, nullptr,								"sceNp_0x9A264EF2",				'i', "xx"},
};

void Register_sceNp()
{
	RegisterHLEModule("sceNp", ARRAY_SIZE(sceNp), sceNp);
}

static int sceNpAuthTerm()
{
	DEBUG_LOG(Log::sceNet, "%s(%08x) at %08x", __FUNCTION__, currentMIPS->pc);
	// The sign-in outlives sceNpAuth: sceNpMatching2 uses the same session afterwards. It ends
	// in sceNpServiceTerm.
	// No parameters
	npAuthInited = false;
	{
		std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
		npAuthRequests.clear();
	}
	return hleLogWarning(Log::sceNet, 0, "UNIMPL");
}

static int sceNpAuthInit(u32 poolSize, u32 stackSize, u32 threadPrio) 
{
	npAuthMemStat.npMemSize = poolSize - 0x20;
	npAuthMemStat.npMaxMemSize = 0x4050; // Dummy maximum foot print
	npAuthMemStat.npFreeMemSize = npAuthMemStat.npMemSize;
	{
		std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
		npAuthEvents.clear();
		npAuthRequests.clear();
	}

	npAuthInited = true;
	return hleLogWarning(Log::sceNet, 0);
}

int sceNpAuthGetMemoryStat(u32 memStatAddr)
{
	ERROR_LOG(Log::sceNet, "UNIMPL %s(%08x)", __FUNCTION__, memStatAddr);

	auto memStat = PSPPointer<SceNpAuthMemoryStat>::Create(memStatAddr);
	if (!memStat.IsValid())
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_INVALID_ARGUMENT, "invalid arg");

	*memStat = npAuthMemStat;
	memStat.NotifyWrite("NpAuthGetMemoryStat");

	return hleLogWarning(Log::sceNet, 0);
}

// Finds the given Request ID
// Uses 0 requestPtr to find the next available request slot?
// Returns the Request Slot
int npAuthFindRequestSlot(int requestId, u32 requestPtr) {
	for (std::map<int, NpAuthHandler>::iterator it = npAuthHandlers.begin(); it != npAuthHandlers.end(); it++) {
		if (it->second.entryPoint == requestPtr) {
			return it->first;
		}
	}
	return SCP_NP_AUTH_ERROR_INVALID_HANDLE;
}

// Create Request (0x50) with onlineId (len <= 0x18) at offset 2
// Throw SCE_NP_AUTH_ERROR_INVALID_SERVICE_ID when onlineId is too long
// Throw SCE_NP_AUTH_ERROR_ENOMEM when 0x50 cannot be allocated
// Throw SCP_NP_AUTH_ERROR_INVALID_HANDLE when we can't find the next Request slot
// Outputs the slot in outHandle u32 at offset 0
// Returns Request Slot # (requestId)
int npAuthCreateRequest(SceNpAuthRequestParameter* params) {
	u32 lastUsedSlot = 1;
	// Allocate new Request 0x50
	// Set Request.type
	// Find next unused Request Slot that != 0x10?
	u32 reqSlot = 0;
	u32 lastSlot = -1;
	u32 tgt = 1;
	do {
		u32 slot = npAuthFindRequestSlot(reqSlot, 0);
		tgt = 1;
		if (reqSlot != 0x10)
			tgt = reqSlot + 1;
		lastSlot = reqSlot;
		if (slot == 0) goto LAB_00000dbc;
	} while (tgt != lastUsedSlot);
	reqSlot = SCP_NP_AUTH_ERROR_INVALID_HANDLE;
	lastSlot = lastUsedSlot;
LAB_00000dbc:
	lastUsedSlot = lastSlot;
	// TODO: Finished implementation
	
	return reqSlot;
}

// Populates the Request Parameters
// Returns 0 on success
// Patapon 3 will only Abort & Destroy AuthRequest if the ID is larger than 0. Is 0 a valid request id?
int npAuthGetTicketHandle(NpAuthHandler* outHandler, SceNpAuthRequestParameter* params) {
	// Finds the Request Slot
	memset(&outHandler, 0, sizeof(NpAuthHandler));
	u32 reqSlot = npAuthFindRequestSlot(0, 0);
	if (reqSlot < 0) {
		ERROR_LOG(Log::sceNet, "No free handles");
		return reqSlot;
	}

	outHandler->entryPoint = params->ticketCbAddr;
	outHandler->argument = params->cbArgAddr;

	for (std::map<int, NpAuthHandler>::iterator it = npAuthHandlers.begin(); it != npAuthHandlers.end(); it++) {
		if (it->second.entryPoint == outHandler->entryPoint) {
			u32 retval = it->first;

			if (Memory::IsValidAddress(outHandler->entryPoint)) {
				npAuthHandlers[retval] = *outHandler;
				WARN_LOG(Log::sceNet, "%s - Added handler(%08x, %08x) : %d", __FUNCTION__, outHandler->entryPoint, outHandler->argument, retval);
			}
			else {
				ERROR_LOG(Log::sceNet, "%s - Same handler(%08x, %08x) already exists", __FUNCTION__, outHandler->entryPoint, outHandler->argument);
			}
			return it->first;
		}
	}
	return SCE_NP_AUTH_ERROR_EINVAL;
}

// Allocate or Creates Request, and returns the slot number and handle
int sceNpAuth_CE85B3B8(u32 outHandlePtr) {
	if (!npAuthInited)
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_NOT_INITIALIZED, "NpAuth not Initialized");

	return 0; // FIXME: Only called internally by sceNpAuthCreateStartRequest, so I didn't implement correct handling
}

// Finds the Request at reqSlot and sets parameters
int sceNpAuth_B714FBDD(u32 requestId, u32 param_2, u32 param_3) {
	if (!npAuthInited)
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_NOT_INITIALIZED, "NpAuth not Initialized");

	return 0; // FIXME: Only called internally by sceNpAuthCreateStartRequest, so I didn't implement correct handling
}
/* 
"Authenticating matching server usage license" on Patapon 3. Could be waiting for a state change for eternity? probably need to trigger a callback handler?
TODO: Login to "https://auth.np.ac.playstation.net/nav/auth" based on https://www.psdevwiki.com/ps3/Online_Connections
param seems to be a struct where offset:
	+00: 32-bit is the size of the struct (ie. 36 bytes),
	+04: 32-bit is also a small number (ie. 3) a mode/event/flag/version may be?,
	+08: 32-bit is a pointer to a productId? (ie. "EP9000-UCES01421_00"),
	+0C: 4x 32-bit reserved? all zero
	+1C: 32-bit callback handler? optional handler? seems to be a valid pointer and pointing to a starting point of a function (have a label on the disassembly)
	+20: 32-bit a pointer to a random data (4 to 8-bytes data max? both 2x 32-bit seems to be a valid pointer). optional handler args?
return value >= 0 and <0 seems to be stored at a different location by the game (valid result vs error code?)
*/
int sceNpAuthCreateStartRequest(u32 paramAddr) {
	int v = hleCall(ThreadManForUser, int, sceKernelCheckThreadStack);
	if (0xfef >= v)
		return hleLogError(Log::sceNp2, SCE_NP_ERROR_INVALID_THREAD, "Invalid Thread Stack?");

	SceNpAuthRequestParameter params = {};
	// OFW checks not-null and first value not 0x24
	if (!ReadVariableSizedStruct(paramAddr, &params))
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_EINVAL, "invalid arg");

	if (!npAuthInited)
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_NOT_INITIALIZED, "NpAuth not Initialized");

	if (!npAuthServer || !npAuthServer->IsConnected())
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_NOT_INITIALIZED, "NpAuth not Connected");

	npServiceId = Memory::GetCharPointer(params.serviceIdAddr);

	INFO_LOG(Log::sceNet, "%s - Max Version: %u.%u", __FUNCTION__, params.version.major, params.version.minor);
	INFO_LOG(Log::sceNet, "%s - Service ID: %s", __FUNCTION__, Memory::GetCharPointer(params.serviceIdAddr));
	INFO_LOG(Log::sceNet, "%s - Entitlement ID: %s", __FUNCTION__, Memory::GetCharPointer(params.entitlementIdAddr));
	INFO_LOG(Log::sceNet, "%s - Consumed Count: %d", __FUNCTION__, params.consumedCount);
	INFO_LOG(Log::sceNet, "%s - Cookie (size = %d): %s", __FUNCTION__, params.cookieSize, Memory::GetCharPointer(params.cookieAddr));

	
	if (params.size != 0x24 || params.ticketCbAddr == 0)
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_EINVAL, "invalid request");


	struct NpAuthHandler handler;
	memset(&handler, 0, sizeof(handler));

	u32 nextReqId = 0;

	handler.entryPoint = params.ticketCbAddr;
	handler.argument = params.cbArgAddr;

	// Check for existing handler
	for (std::map<int, NpAuthHandler>::iterator it = npAuthHandlers.begin(); it != npAuthHandlers.end(); it++) {
		if (it->second.entryPoint == handler.entryPoint) {
			nextReqId = it->first;
			break;
		}
	}
	++nextReqId; // Set as next handler

	// Patapon 3 will only Abort & Destroy AuthRequest if the ID is larger than 0. Is 0 a valid request id?
	// retval++;

	// The callback gets (request id, ticket size or error, cbArg) once the ticket is in.
	const int requestId = (int)nextReqId;
	npAuthHandlers[requestId] = handler;

	net::NpTicketRequest info;
	info.serviceId = npServiceId;
	if (params.cookieSize > 0 && Memory::IsValidRange(params.cookieAddr, params.cookieSize)) {
		const u8 *cookiePtr = Memory::GetPointerUnchecked(params.cookieAddr);
		info.cookie.assign(cookiePtr, cookiePtr + params.cookieSize);
	}
	info.onlineId = g_Config.sInfraNpId;
	memcpy(info.countryCode, npCountryCode, sizeof(info.countryCode));
	memcpy(info.regionCode, npRegionCode, sizeof(info.regionCode));
	PSPTimeval tv; //npSigninTimestamp
	__RtcTimeOfDay(&tv);
	info.issuedMs = 1000ULL*tv.tv_sec + tv.tv_usec/1000ULL; // in milliseconds, since 1900?
	if (npParentalControl == PARENTAL_CONTROL_ENABLED) {
		info.status |= STATUS_ACCOUNT_PARENTAL_CONTROL_ENABLED;
	}
	info.status |= (npUserAge & 0x7F) << 24;

	u64 serial;
	{
		std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
		serial = npAuthNextSerial++;
		NpAuthRequest &req = npAuthRequests[requestId];
		req = NpAuthRequest();
		req.serial = serial;
		req.cbArgAddr = (params.size >= 36) ? params.cbArgAddr : 0;
		req.deadline = time_now_d() + NPAUTH_SERVER_TIMEOUT;
		req.info = info;
	}

	WARN_LOG(Log::sceNet, "%s - Added handler(%08x, %08x) : %d", __FUNCTION__, handler.entryPoint, handler.argument, requestId);
	if (!Memory::IsValidAddress(handler.entryPoint)) {
		std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
		auto it = npAuthRequests.find(requestId);
		if (it != npAuthRequests.end()) {
			it->second.state = NPAUTH_REQUEST_ABORTED;
			std::vector<u8> out(512, 0);
			finishNpAuthRequest(requestId, it->second, out);
		}
		return hleLogError(Log::sceNet, requestId, "Invalid Handle");
		// ERROR_LOG(Log::sceNet, "%s - Same handler(%08x, %08x) already exists", __FUNCTION__, handler.entryPoint, handler.argument);
	}

	// The agent supplies the ticket: RPCN's comes from the server, signed, so the game's own
	// server can tell who vouches for this user; the PSN agent makes one up. npAuthEvtMtx must
	// not be held here: an RPCN reply takes it on the agent's read thread while holding the
	// agent's own lock.
	npAuthServer->RequestTicket(info, [requestId, serial](int error, std::vector<u8> ticket) {
		std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
		auto it = npAuthRequests.find(requestId);
		if (it == npAuthRequests.end() || it->second.serial != serial || it->second.state == NPAUTH_REQUEST_DONE) {
			return;
		}
		if (error != 0 || ticket.empty()) {
			ERROR_LOG(Log::sceNet, "NpAuth request %d: the server refused the ticket (error %d)", requestId, error);
			// NpAuthProcessEvents picks it up from here.
			it->second.deadline = 0.0;
			return;
		}
		finishNpAuthRequest(requestId, it->second, std::move(ticket));
	});

	//hleDelayResult(0, "give time", 500000);
	return hleLogWarning(Log::sceNet, requestId);
}

// Used within callback of sceNpAuthCreateStartRequest (arg1 = callback's args[0], arg2 = output structPtr?, arg3 = callback's args[1])
// Is this using request id for Arg1 or cbId?
// JPCSP is using length = 248 for dummy ticket
// Returning an error here will flag any game that had a license (Patapon3 / Phantasy Star)
// Patapon3 has a specific error message related
// Phantasy Star Portable 2 / Infinity only rendered the PSN error code
int sceNpAuthGetTicket(u32 requestId, u32 bufferAddr, u32 length) {
	if (!Memory::IsValidAddress(bufferAddr)) {
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_INVALID_ARGUMENT, "invalid arg");
	}

	// We have validated, and this will be empty if the ID is bad.
	if (g_Config.sInfraNpId.empty() || g_Config.sInfraNpId != SanitizeString(g_Config.sInfraNpId, StringRestriction::AlphaNumUnderscore, 3, 16)) {
		auto n = GetI18NCategory(I18NCat::NETWORKING);
		// Temporary message.
		g_OSD.Show(OSDType::MESSAGE_ERROR, n->T("To play in Infrastructure Mode, you must enter a username"), 5.0f);
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_UNKNOWN, "Missing npOnlineId");
	}
	// Forced Ticket Failure for testing purposes
	//return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_INVALID_TICKET_VERSION);

	if (!Memory::IsValidRange(bufferAddr, length)) {
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_INVALID_ARGUMENT, "invalid arg");
	}

	std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
	auto it = npAuthRequests.find((int)requestId);
	if (it == npAuthRequests.end()) {
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_ESRCH, "unknown request");
	}
	NpAuthRequest &req = it->second;
	if (req.state != NPAUTH_REQUEST_DONE || req.ticket.empty()) {
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_EINVAL, "no ticket yet");
	}

	// The firmware reads the ticket out of the HTTP response as a stream, so a second call
	// continues where the first stopped (np_auth.prx FUN_00001bf8). It fails with 0x80550384
	// if fewer than `length` bytes are left; we hand over what there is.
	Memory::Memset(bufferAddr, 0, length, "NpAuthGetTicket");
	const u32 count = (u32)std::min<size_t>(length, req.ticket.size() - req.readPos);
	if (count > 0) {
		Memory::Memcpy(bufferAddr, req.ticket.data() + req.readPos, count, "NpAuthGetTicket");
		req.readPos += count;
	}
	return hleLogWarning(Log::sceNet, (int)count);
}

// Used within callback of sceNpAuthCreateStartRequest (arg1 = structPtr?, arg2 = callback's args[1], arg3 = DLCcode? ie. "EP9000-UCES01421_00-DLL001", arg4 = Patapon 3 always set to 0?)
// Patapon 3 will loop (for each DLC?) through an array of 4+4 bytes, ID addr (pchar) + result (int). Each loop calls this function using the same ticket addr but use different ID addr (arg3) and store the return value in result field (default/initial = -1)
int sceNpAuthGetEntitlementById(u32 ticketBufferAddr, u32 ticketLength, u32 entitlementIdAddr, u32 arg4)
{
	const char *entitlementID = Memory::GetCharPointer(entitlementIdAddr);
	// Do we return the entitlement through function result? or update the ticket content? or replace the arg3 data with SceNpEntitlement struct?
	// dummy value 1 assuming it's a boolean/flag, since we don't know how to return the entitlement result yet
	return hleLogWarning(Log::sceNet, 1, "Entitlement ID: %s", entitlementID ? entitlementID : "N/A");
}

int sceNpAuthAbortRequest(int requestId)
{
	// TODO: Disconnect HTTPS connection & cancel the callback event
	std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
	auto req = npAuthRequests.find(requestId);
	if (req != npAuthRequests.end() && req->second.state < NPAUTH_REQUEST_DONE) {
		req->second.state = NPAUTH_REQUEST_ABORTED;
	}
	for (auto it = npAuthEvents.begin(); it != npAuthEvents.end(); ) {
		(it->data[0] == requestId) ? it = npAuthEvents.erase(it) : ++it;
	}

	return hleLogWarning(Log::sceNet, 0);
}

int sceNpAuthDestroyRequest(int requestId)
{
	WARN_LOG(Log::sceNet, "UNTESTED %s(%i)", __FUNCTION__, requestId);
	{
		std::lock_guard<std::recursive_mutex> npAuthGuard(npAuthEvtMtx);
		npAuthRequests.erase(requestId);
	}
	// Remove callback handler
	int handlerID = requestId - 1;
	if (npAuthHandlers.find(handlerID) != npAuthHandlers.end()) {
		npAuthHandlers.erase(handlerID);
		WARN_LOG(Log::sceNet, "%s: Deleted handler %d", __FUNCTION__, handlerID);
	}
	else {
		ERROR_LOG(Log::sceNet, "%s: Invalid request ID %d", __FUNCTION__, requestId);
	}

	// Patapon 3 is checking for error code 0x80550402
	return hleNoLog(0);
}

int sceNpAuthGetTicketParam(u32 ticketBufPtr, int ticketLen, int paramNum, u32 bufferPtr)
{
	const u32 PARAM_BUFFER_MAX_SIZE = 256;
	Memory::Memset(bufferPtr, 0, PARAM_BUFFER_MAX_SIZE); // JPCSP: This clear is always done, even when an error is returned
	if (paramNum < 0 || paramNum >= NUMBER_PARAMETERS) {
		return hleLogError(Log::sceNet, SCE_NP_MANAGER_ERROR_INVALID_ARGUMENT);
	}

	SceNpTicket* ticket = (SceNpTicket*)Memory::GetPointerOrException(ticketBufPtr);
	u32 inbuf = ticketBufPtr;
	inbuf += sizeof(ticket->header);
	inbuf += ticket->section.size + sizeof(ticket->section);
	u32 outbuf = bufferPtr;
	for (int i = 0; i < paramNum; i++) {
		SceNpTicketParamData* ticketParam = (SceNpTicketParamData*)Memory::GetPointerOrException(inbuf);
		u32 sz = (u32)sizeof(SceNpTicketParamData) + ticketParam->length;
		Memory::Memcpy(outbuf, inbuf, sz);
		DEBUG_LOG(Log::sceNet, "%s - Param #%d: Type = %04x, Length = %u", __FUNCTION__, i, static_cast<unsigned int>(ticketParam->type), static_cast<unsigned int>(ticketParam->length));
		outbuf += sz;
		inbuf += sz;
		if (outbuf - bufferPtr >= PARAM_BUFFER_MAX_SIZE || inbuf - ticketBufPtr >= (u32)ticketLen)
			break;
	}

	return hleLogWarning(Log::sceNet, 0);
}

const HLEFunction sceNpAuth[] = {
	{0X4EC1F667, &WrapI_V<sceNpAuthTerm>,						"sceNpAuthTerm",					'i', ""     },
	{0XA1DE86F8, &WrapI_UUU<sceNpAuthInit>,						"sceNpAuthInit",					'i', "xxx"  },
	{0XF4531ADC, &WrapI_U<sceNpAuthGetMemoryStat>,				"sceNpAuthGetMemoryStat",			'i', "x"    },
	{0XCD86A656, &WrapI_U<sceNpAuthCreateStartRequest>,			"sceNpAuthCreateStartRequest",		'i', "x"    },
	{0X3F1C1F70, &WrapI_UUU<sceNpAuthGetTicket>,				"sceNpAuthGetTicket",				'i', "xxx"  },
	{0X6900F084, &WrapI_UUUU<sceNpAuthGetEntitlementById>,		"sceNpAuthGetEntitlementById",		'i', "xxxx" },
	{0XD99455DD, &WrapI_I<sceNpAuthAbortRequest>,				"sceNpAuthAbortRequest",			'i', "i"    },
	{0X72BB0467, &WrapI_I<sceNpAuthDestroyRequest>,				"sceNpAuthDestroyRequest",			'i', "i"    },
	{0x5A3CB57A, &WrapI_UIIU<sceNpAuthGetTicketParam>,			"sceNpAuthGetTicketParam",			'i', "xiix" },
	{0x75FB0AE3, nullptr,										"sceNpAuthGetEntitlementIdList",	'i', ""     },
};

void Register_sceNpAuth()
{
	RegisterHLEModule("sceNpAuth", ARRAY_SIZE(sceNpAuth), sceNpAuth);
}

static int sceNpServiceTerm()
{
	DEBUG_LOG(Log::sceNet, "%s(%08x) at %08x", __FUNCTION__, currentMIPS->pc);

	__NpSignOut();
	// No parameters
	return hleLogError(Log::sceNet, 0, "UNIMPL");
}

void np2ValidateLoopMemory() {
	// Allocate Memory if it wasn't valid/allocated after loaded from old SaveState
	// The tag must match the one __Np2Init gives the block (via __CreateHLELoop), or every call
	// allocates a new block, which can land where a dialog's freed helper code was.
	if (!npMatching2ThreadHackAddr || (npMatching2ThreadHackAddr && strcmp("npMatching2ThreadHack", kernelMemory.GetBlockTag(npMatching2ThreadHackAddr)) != 0)) {
		u32 blockSize = sizeof(npMatching2ThreadCode);
		npMatching2ThreadHackAddr = kernelMemory.Alloc(blockSize, false, "npMatching2ThreadHack");
		if (npMatching2ThreadHackAddr) {
			Memory::Memcpy(npMatching2ThreadHackAddr, npMatching2ThreadCode, sizeof(npMatching2ThreadCode));
			currentMIPS->InvalidateICacheRangeDeferred(npMatching2ThreadHackAddr, sizeof(npMatching2ThreadCode));
		}
	}
}

static int sceNpServiceInit(u32 poolSize, u32 stackSize, u32 threadPrio) 
{
	npServiceMemStat.npMemSize = poolSize - 0x20;
	npServiceMemStat.npMaxMemSize = 0x4050; // Dummy maximum foot print
	npServiceMemStat.npFreeMemSize = npServiceMemStat.npMemSize;
	// Create APctl fake-Thread
	np2ValidateLoopMemory();

	//SceNetUpnpThreadID = __KernelCreateThread("SceNetUpnpThread", __KernelGetCurThreadModuleId(), SceNetUpnpThreadHackAddr, threadPrio, stackSize, PSP_THREAD_ATTR_USER, 0, true);

	return hleLogInfo(Log::sceNet, 0, "UNTESTED");
}

static int sceNpServiceGetMemoryStat(u32 memStatAddr) {
	ERROR_LOG(Log::sceNet, "UNIMPL %s(%08x) at %08x", __FUNCTION__, memStatAddr, currentMIPS->pc);

	auto memStat = PSPPointer<SceNpAuthMemoryStat>::Create(memStatAddr);
	if (!memStat.IsValid())
		return hleLogError(Log::sceNet, SCE_NP_AUTH_ERROR_INVALID_ARGUMENT, "invalid arg");

	*memStat = npServiceMemStat;
	memStat.NotifyWrite("NpAuthGetMemoryStat");

	return hleLogWarning(Log::sceNet, 0);
}

// FIXME: On Patapon 3 the Arg is pointing to a String, but based on RPCS3 the Arg is an Id integer ?
// The title the lookup context was made for. Only one context is handed out (id 1).
static SceNpCommunicationId npLookupCommId;

// Stands in for the Title Small Storage file of a title no server has one for. Empty for a
// title we have nothing for.
static std::vector<u8> NpFakeTitleSmallStorage(const std::string &titleId) {
	std::u16string text;
	// NPWR01616 is the Japanese release. Its parser has not been read: the file is assumed
	// to be the one the European release takes.
	if (titleId == "NPWR01693" || titleId == "NPWR01616") {
		// White Knight Chronicles: Origins (UCES01511, FUN_089955e0 and FUN_08995478). UTF-16,
		// one section per language. Inside it: 30 unlock flags ('0' or '1', kept in the
		// save once the message is confirmed), a heading line, then the message. Exactly one
		// LF after each part.
		static const char16_t * const languages[] = {
			u"Japanese", u"English", u"French", u"Spanish", u"German", u"Italian", u"U.S.English",
		};
		for (const char16_t *language : languages) {
			text += u"<";
			text += language;
			text += u">\n000000000000000000000000000000\nPPSSPP\nNo news from the server.\n</";
			text += language;
			text += u">\n";
		}
	}
	std::vector<u8> blob;
	blob.reserve(text.size() * 2);
	for (char16_t c : text) {
		blob.push_back((u8)(c & 0xFF));
		blob.push_back((u8)(c >> 8));
	}
	return blob;
}

// Writes a Title Small Storage file where the game asked for it. A file that doesn't fit is
// a failure, which leaves everything as it was (np_service.prx FUN_00006bf4). Returns the
// length written, or -1.
static int NpTssDeliver(const NpTssWait &wait, const std::vector<u8> &blob) {
	if (!Memory::IsValidAddress(wait.contentLengthAddr)) {
		return -1;
	}
	if (blob.size() > wait.maxSize || (!blob.empty() && !Memory::IsValidRange(wait.dataAddr, (u32)blob.size()))) {
		ERROR_LOG(Log::sceNet, "TSS data for '%s' doesn't fit: %d bytes, room for %d", wait.titleId.c_str(), (int)blob.size(), (int)wait.maxSize);
		return -1;
	}
	if (!blob.empty()) {
		Memory::Memcpy(wait.dataAddr, blob.data(), (u32)blob.size(), "NpLookupTitleSmallStorage");
	}
	Memory::WriteUnchecked_U32((u32)blob.size(), wait.contentLengthAddr);
	return (int)blob.size();
}

// Wakes the threads whose answer has come, or whose server has gone quiet. Runs on the
// emulated thread, from the Apctl thread's loop.
static void NpTssProcessWaits() {
	for (auto it = npTssWaits.begin(); it != npTssWaits.end(); ) {
		const SceUID threadID = it->first;
		const NpTssWait &wait = it->second;
		u32 error = 0;
		if (__KernelGetWaitID(threadID, WAITTYPE_NET, error) != NP_TSS_WAIT_ID || error != 0) {
			// The thread is gone, or something else woke it.
			it = npTssWaits.erase(it);
			continue;
		}

		bool done;
		int replyError = 0;
		std::vector<u8> data;
		{
			std::lock_guard<std::mutex> guard(wait.reply->mtx);
			done = wait.reply->done;
			if (done) {
				replyError = wait.reply->error;
				data = std::move(wait.reply->data);
			}
		}
		const bool lost = !npAuthServer || !npAuthServer->IsLoggedIn();
		if (!done && !lost && time_now_d() < wait.deadline) {
			++it;
			continue;
		}

		int length;
		if (done && replyError == (int)ErrorType::NoError) {
			length = NpTssDeliver(wait, data);
			INFO_LOG(Log::sceNet, "TSS data for '%s' from the server: %d bytes", wait.titleId.c_str(), length);
		} else {
			// The server has no file for this title (NotFound), or never said. Without a
			// stand-in, the first is the firmware's 404 (length 0) and the second its network
			// failure (nothing written).
			const std::vector<u8> blob = NpFakeTitleSmallStorage(wait.titleId);
			const bool notFound = done && replyError == (int)ErrorType::NotFound;
			length = (blob.empty() && !notFound) ? -1 : NpTssDeliver(wait, blob);
			WARN_LOG(Log::sceNet, "No TSS data for '%s' from the server (%s), %d bytes of stand-in", wait.titleId.c_str(), done ? PacketTypeNames[replyError < (int)ARRAY_SIZE(PacketTypeNames) ? replyError : 0] : (lost ? "connection lost" : "timed out"), length);
		}
		it = npTssWaits.erase(it);
		__KernelResumeThreadFromWait(threadID, 0);
	}
}

// Ends every lookup still waiting, as a failed request: nothing written.
static void NpTssAbortWaits() {
	for (const auto &[threadID, wait] : npTssWaits) {
		u32 error = 0;
		if (__KernelGetWaitID(threadID, WAITTYPE_NET, error) == NP_TSS_WAIT_ID && error == 0) {
			__KernelResumeThreadFromWait(threadID, 0);
		}
	}
	npTssWaits.clear();
}

// The argument is a SceNpCommunicationId: the 9 characters of the title id, a NUL, then the
// number that follows the underscore in the 12-character form ("NPWR01693_00").
static int sceNpLookupCreateTransactionCtx(u32 lookupTitleCtxIdAddr) {
	npLookupCommId = {};
	if (Memory::IsValidRange(lookupTitleCtxIdAddr, sizeof(SceNpCommunicationId))) {
		memcpy(&npLookupCommId, Memory::GetPointerUnchecked(lookupTitleCtxIdAddr), sizeof(SceNpCommunicationId));
		npLookupCommId.term = 0;
	}
	// Patapon 3 will only Destroy if returned Id > 0. Is 0 a valid id? Probably not.
	return hleLogWarning(Log::sceNet, 1, "UNIMPL - title ID: %s_%02d", npLookupCommId.data, npLookupCommId.num); // returning dummy transaction id
}

// transId: id returned from sceNpLookupCreateTransactionCtx
static int sceNpLookupDestroyTransactionCtx(s32 transId) {
	return hleLogError(Log::sceNet, 0, "UNIMPL");
}

// transId: id returned from sceNpLookupCreateTransactionCtx
// Patapon 3 always set Arg5 to 0
// Addr args have something to do with GameUpdate?
// FIXME: maxSize and contentLength are u64 based on https://github.com/RPCS3/rpcs3/blob/master/rpcs3/Emu/Cell/Modules/sceNp.cpp ? But on Patapon 3 optionAddr will be deadbeef if maxSize is u64 ?
// The firmware fetches <commId>-0.tss over HTTPS, blocking the caller, and returns 0 whatever
// happens: the caller only learns the outcome from *contentLength, which stays untouched on
// a failure (np_service.prx 0xbb64, FUN_0000bc0c, FUN_00006bf4). Ours comes from the server
// we are signed in to, if it keeps these files. Otherwise a title we know gets a stand-in
// and the rest get what a 404 gives: length 0, buffer untouched.
static int sceNpLookupTitleSmallStorage(s32 transId, u32 dataAddr, u32 maxSize, u32 contentLengthAddr, u32 optionAddr) {
	if (maxSize > 0x10000) {
		return hleLogError(Log::sceNet, 0x80550704, "maxSize too large");
	}
	// With an option the firmware does nothing at all.
	if (optionAddr != 0 || !Memory::IsValidAddress(contentLengthAddr)) {
		return hleLogWarning(Log::sceNet, 0, "nothing done");
	}
	NpTssWait wait;
	wait.dataAddr = dataAddr;
	wait.maxSize = maxSize;
	wait.contentLengthAddr = contentLengthAddr;
	wait.titleId = npLookupCommId.data;

	// The reply is picked up by NpTssProcessWaits, which the Apctl thread runs.
	const bool canWait = g_netApctlInited && __KernelIsDispatchEnabled() && !__IsInInterrupt();
	if (canWait && npAuthServer && npAuthServer->IsLoggedIn()) {
		auto reply = std::make_shared<NpTssReply>();
		const bool sent = npAuthServer->GetTss(npLookupCommId, 0, [reply](int error, std::vector<u8> data) {
			std::lock_guard<std::mutex> guard(reply->mtx);
			reply->error = error;
			reply->data = std::move(data);
			reply->done = true;
		});
		if (sent) {
			wait.reply = reply;
			wait.deadline = time_now_d() + NP_TSS_SERVER_TIMEOUT;
			npTssWaits[__KernelGetCurThread()] = std::move(wait);
			__KernelWaitCurThread(WAITTYPE_NET, NP_TSS_WAIT_ID, 0, 0, false, "np tss lookup");
			return hleLogDebug(Log::sceNet, 0, "waiting for the server");
		}
	}

	const int length = NpTssDeliver(wait, NpFakeTitleSmallStorage(wait.titleId));
	return hleLogWarning(Log::sceNet, 0, "%d bytes of stand-in TSS data for '%s'", length, wait.titleId.c_str());
}

// transId: id returned from sceNpLookupCreateTransactionCtx
// A lookup that is waiting for the server returns to its caller with nothing written.
static int sceNpLookupAbortTransaction(s32 transId) {
	NpTssAbortWaits();
	return hleLogWarning(Log::sceNet, 0, "UNIMPL");
}

// On Resistance Retribution:
//		unknownAddr pointing to a struct of:
//			32-bit pointer (ie. 08efc6c4)? or a timestamp combined with the next 32-bit value?
//			32-bit pointer (ie. 08f9d101)? but unaligned (the lowest byte seems to be intentionally set to 1)? so probably not a pointer, may be a timestamp combined with previous 32-bit value?
//			32-bit pointer? Seems to be pointing to dummy ticket data generated by sceNpAuthGetTicket
//			32-bit value (248) dummy ticket length from NpAuth Ticket?
//			There could be more data in the struct? (at least 48-bytes?)
static int sceNpRosterCreateRequest(u32 unknownAddr) {
	// returning dummy roster id
	return hleLogError(Log::sceNet, 1, "UNIMPL");
}

// On Resistance Retribution: 
//		unknown1 set to 50 (max entries?), 
//		unknown2 set to 0, 
//		unknown3Addr pointing to unset buffer? (output entry data? usually located right after number of entries?), 
//		unknown4Addr pointing to 32-bit value set to 0 (output number of entries?), 
//		unknown5Addr pointing to zeroed buffer?,
//		unknown6 set to 0
static int sceNpRosterGetFriendListEntry(s32 rosterId, u32 unknown1, u32 unknown2, u32 unknown3Addr, u32 unknown4Addr, u32 unknown5Addr, u32 unknown6) {
	return hleLogError(Log::sceNet, 0, "UNIMPL");
}

static int sceNpRosterAbort(s32 rosterId) {
	return hleLogError(Log::sceNet, 0, "UNIMPL");
}

static int sceNpRosterDeleteRequest(s32 rosterId) {
	return hleLogError(Log::sceNet, 0, "UNIMPL");
}

static int sceNpManagerSigninUpdateInitStart(u32 paramPtr) {
	WARN_LOG(Log::sceNet, "UNIMPL %s(%08x) at %08x", __FUNCTION__, paramPtr, currentMIPS->pc);

	if (npAuthServer->GetAuthType() != net::NPAgentType::PSN)
		return 0;

	return hleLogError(Log::sceNet, 0, "UNIMPL");
}

// sceNpManagerSigninUpdateGetStatus returns 0-2, SceNpManagerSigninUpdateParam error can trigger on return 2
static int sceNpManagerSigninUpdateGetStatus() {
	WARN_LOG(Log::sceNet, "UNIMPL %s() at %08x", __FUNCTION__, currentMIPS->pc);
	if (npAuthServer->GetAuthType() != net::NPAgentType::PSN)
		return 2;

	if (!npServer->Connect()) {
		return hleLogError(Log::sceNet, SCE_NP_MATCHING2_SERVER_ERROR_SERVICE_UNAVAILABLE, "Could not connect.");
	}

	std::string* creds = NpGetLogin();
	int ret = npServer->Login(creds[0].c_str(), creds[2].c_str(), creds[1].c_str(), std::nullopt);

	/* 0 == Network Busy
	*  1 == Network Busy
	*/
	return hleLogError(Log::sceNet, 2, "UNIMPL");
}

static int sceNpManagerSigninUpdateShutdownStart() {
	WARN_LOG(Log::sceNet, "UNIMPL %s() at %08x", __FUNCTION__, currentMIPS->pc);

	if (npAuthServer->GetAuthType() != net::NPAgentType::PSN)
		return 0;

	return hleLogError(Log::sceNet, 0, "UNIMPL");
}

const HLEFunction sceNpService[] = {
	{0X00ACFAC3, &WrapI_V<sceNpServiceTerm>,						"sceNpServiceTerm",						'i', ""       },
	{0X0F8F5821, &WrapI_UUU<sceNpServiceInit>,						"sceNpServiceInit",						'i', "xxx"    },
	{0X5494274B, &WrapI_U<sceNpLookupCreateTransactionCtx>,			"sceNpLookupCreateTransactionCtx",		'i', "x"      },
	{0XA670D3A3, &WrapI_I<sceNpLookupDestroyTransactionCtx>,		"sceNpLookupDestroyTransactionCtx",		'i', "i"      },
	{0XC76F55ED, &WrapI_IUUUU<sceNpLookupTitleSmallStorage>,		"sceNpLookupTitleSmallStorage",			'i', "ixxxx"  },
	{0XBE22EEA3, &WrapI_U<sceNpRosterCreateRequest>,				"sceNpRosterCreateRequest",				'i', "x"      },
	{0X4E851B10, &WrapI_IUUUUUU<sceNpRosterGetFriendListEntry>,		"sceNpRosterGetFriendListEntry",		'i', "ixxxxxx"},
	{0X5F5E32AF, &WrapI_I<sceNpRosterAbort>,						"sceNpRosterAbort",						'i', "i"      },
	{0X66C64821, &WrapI_I<sceNpRosterDeleteRequest>,				"sceNpRosterDeleteRequest",				'i', "i"      },
	{0X506C318D, nullptr,											"sceNpRosterGetBlockListEntry",         'i', "" },
	{0X58251346, nullptr,											"sceNpRosterGetFriendListEntryCount",   'i', "" },
	{0X788F2B5E, nullptr,											"sceNpRosterAddFriendListEntry",        'i', "" },
	{0XA01443AA, nullptr,											"sceNpRosterGetBlockListEntryCount",    'i', "" },
	{0X250488F9, &WrapI_U<sceNpServiceGetMemoryStat>,				"sceNpServiceGetMemoryStat",            'i', "" },
	{0X4B4E4E71, &WrapI_I<sceNpLookupAbortTransaction>,				"sceNpLookupAbortTransaction",          'i', "i"      },
	{0x174d0d24, nullptr,											"sceNpService_174d0d24",                'i', "" },
	{0x268c009d, nullptr,											"sceNpService_268c009d",                'i', "" },
	{0xfc0bc8db, nullptr,											"sceNpService_fc0bc8db",                'i', "" },
	// Extracted from PSP2i Debugging - FoxLovesYou
	{0x1da3e950, &WrapI_U<sceNpManagerSigninUpdateInitStart>,		"sceNpManagerSigninUpdateInitStart",	'i', "x"   },
	{0x168b8de5, &WrapI_V<sceNpManagerSigninUpdateGetStatus>,		"sceNpManagerSigninUpdateGetStatus",	'i', ""   },
	{0x78802d5f, &WrapI_V<sceNpManagerSigninUpdateShutdownStart>,	"sceNpManagerSigninUpdateShutdownStart",'i', ""   },
};

void Register_sceNpService()
{
	RegisterHLEModule("sceNpService", ARRAY_SIZE(sceNpService), sceNpService);
}

static int sceNpCommerce2Init()
{
	// Required by PSP2i
	return hleLogWarning(Log::sceNet, 0, "UNIMPL");
}

static int sceNpCommerce2Term()
{
	// Required by PSP2i
	return hleLogWarning(Log::sceNet, 0, "UNIMPL");
}

// TODO: Move NpCommerce2-related stuff to sceNpCommerce2.cpp?
const HLEFunction sceNpCommerce2[] = {
	{0X005B5F20, nullptr,                            "sceNpCommerce2GetProductInfoStart",						'?', ""   },
	{0x05E7AFBC, nullptr,                            "sceNpCommerce2GetGameProductInfoFromContentInfo",			'?', ""   },
	{0X0E9956E3, &WrapI_V<sceNpCommerce2Init>,       "sceNpCommerce2Init",										'i', ""   },
	{0X1888A9FE, nullptr,                            "sceNpCommerce2DestroyReq",								'?', ""   },
	{0x1C85ED88, nullptr,                            "sceNpCommerce2GetPrice",									'?', ""   },
	{0X1C952DCB, nullptr,                            "sceNpCommerce2GetGameProductInfo",						'?', ""   },
	{0X2B25F6E9, nullptr,                            "sceNpCommerce2CreateSessionStart",						'?', ""   },
	{0X3371D5F1, nullptr,                            "sceNpCommerce2GetProductInfoCreateReq",					'?', ""   },
	{0x490210E0, nullptr,                            "sceNpCommerce2DestroyGetProductInfoResult",				'?', ""   },
	{0X4ECD4503, nullptr,                            "sceNpCommerce2CreateSessionCreateReq",					'?', ""   },
	{0x54FE8871, nullptr,                            "sceNpCommerce2GetCategoryInfo",							'?', ""   },
	{0x57C8BD4E, nullptr,                            "sceNpCommerce2GetCategoryInfoFromContentInfo",			'?', ""   },
	{0X590A3229, nullptr,                            "sceNpCommerce2GetSessionInfo",							'?', ""   },
	{0x5D8C2D99, nullptr,                            "sceNpCommerce2GetCategoryContentsCreateReq",				'?', ""   },
	{0x6592FE83, nullptr,                            "sceNpCommerce2GetContentRatingDescriptor",				'?', ""   },
	{0x6A2AE572, nullptr,                            "sceNpCommerce2GetContentRatingInfoFromGameProductInfo",	'?', ""   },
	{0X6F1FE37F, nullptr,                            "sceNpCommerce2CreateCtx",									'?', ""   },
	{0x80A7AFDB, nullptr,                            "sceNpCommerce2GetCategoryContentsGetResult",				'?', ""   },
	{0XA5A34EA4, &WrapI_V<sceNpCommerce2Term>,       "sceNpCommerce2Term",										'i', ""   },
	{0XAA4A1E3D, nullptr,                            "sceNpCommerce2GetProductInfoGetResult",					'?', ""   },
	{0xB0D7AA90, nullptr,                            "sceNpCommerce2GetContentInfo",							'?', ""   },
	{0XBC61FFC8, nullptr,                            "sceNpCommerce2CreateSessionGetResult",					'?', ""   },
	{0xC5505A19, nullptr,                            "sceNpCommerce2GetContentRatingInfoFromCategoryInfo",		'?', ""   },
	{0XC7F32242, nullptr,                            "sceNpCommerce2AbortReq",									'?', ""   },
	{0xCEAB1829, nullptr,                            "sceNpCommerce2InitGetCategoryContentsResult",				'?', ""   },
	{0xDD6758FA, nullptr,                            "sceNpCommerce2GetCategoryContentsStart",					'?', ""   },
	{0xED85ACCE, nullptr,                            "sceNpCommerce2DestroyGetCategoryContentsResult",			'?', ""   },
	{0XF2278B90, nullptr,                            "sceNpCommerce2GetGameSkuInfoFromGameProductInfo",			'?', ""   },
	{0XF297AB9C, nullptr,                            "sceNpCommerce2DestroyCtx",								'?', ""   },
	{0XFC30C19E, nullptr,                            "sceNpCommerce2InitGetProductInfoResult",					'?', ""   },
};

void Register_sceNpCommerce2()
{
	RegisterHLEModule("sceNpCommerce2", ARRAY_SIZE(sceNpCommerce2), sceNpCommerce2);
}

