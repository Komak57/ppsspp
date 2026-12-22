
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
#include <Core/HLE/InetPort.h>
#include <Core/HLE/InetPeerRegistry.h>
#include <Core/Net/InetDropLog.h>
#include <Core/Net/InetFrame.h>
#include <Core/HLE/sceNetInet.h>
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

int sceNpSignalingReceiveRelay(const NpRoomMessageInfo &info) {
	if (!sigServer || !sigServer->IsInitialized()) {
		WARN_LOG(Log::Signaling, "Relayed signaling message from member %d of room %llu dropped: signaling is not up", info.memberId, (unsigned long long)info.roomId);
		return 0;
	}
	sigServer->ReceiveRelay(info);
	return 0;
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

   The messages and packets are the firmware's byte for byte. The relayed ones ride a room
   message marked as signaling (see the RPCN backends). The UDP ones are the firmware's on the
   wire too: datagrams of a type-6 socket bound to port 3658, vport 0xFFFE, with no crypto
   option, so mode 3 (SceNpSignalingEcho_thread, np_matching2.prx FUN_0002b178).

   COMPATIBILITY: builds before 2.0 sent the UDP packets behind a 3-byte header of ours
   ("vport 0, subset 1"). The two cannot talk. Each side drops what the other sends, so a
   mixed pair never connects and gives up when the setup budget runs out. An offer says which
   wire format its sender speaks (SIG_TAG_WIRE_REVISION), so two builds that both say so and
   differ end the connection at once.

   A console whose NAT gives each destination another port (type 3) opens a socket pair on a
   port of its own for every connection, asks the server where that port is seen, and offers
   that port and one guess at the next (FUN_00023ef4, FUN_00027f2c, FUN_00023ac4). The whole
   trace is devtools/np_signaling_port_prediction.md.

   Not done here: the bandwidth probe (UDP type 3) and GetPeerNetInfo over the relay
   (commands 5 and 6).
*/

// Used for things like 10s
using namespace std::chrono_literals;

namespace net {
    // np_matching2.prx: FUN_00022920 / FUN_000230ac (budget), FUN_00022f14 (probe window),
    // FUN_0002b690 (probe and ping intervals), FUN_0002bcd4 (grace, liveness).
    static constexpr u64 SETUP_BUDGET_US = 30'000'000;
    static constexpr u64 NAT_WAIT_INTERVAL_US = 100'000;  // FUN_00023ef4
    static constexpr u64 PROBE_WINDOW_US = 10'000'000;
    static constexpr u64 PROBE_INTERVAL_US = 500'000;
    static constexpr u64 BETTER_CANDIDATE_GRACE_US = 1'000'000;
    static constexpr u64 PING_INTERVAL_US = 10'000'000;
    static constexpr u64 LIVENESS_US = 60'000'000;
    // A STUN transaction (pspnet_upnp.prx 0x76c0): 9 sends, the first wait 100 ms, doubling
    // to 1.6 s, 9.5 s in all. The question to the server from a connection's pair keeps to it.
    static constexpr u64 STUN_FIRST_WAIT_US = 100'000;
    static constexpr u64 STUN_MAX_WAIT_US = 1'600'000;
    static constexpr int STUN_SENDS = 9;
    static constexpr u64 STUN_TRANSACTION_US = 9'500'000;
    // How long the mapping of the main port is good for (FUN_00022be8).
    static constexpr u64 GLOBAL_MAPPING_LIFE_US = 30'000'000;

    // The vport of the signaling socket (the bind in np_matching2.prx FUN_0002b178 puts FF FE
    // in bytes 8-9 of its sockaddr).
    static constexpr u16 SIGNALING_VPORT = 0xFFFE;
    // The buffer FUN_0002c888 receives into.
    static constexpr size_t SIG_RECV_BUFFER_SIZE = 0x800;
    // An RPCN server answers the keep-alive behind its own header: vport 0 (u16) and subset 0.
    static constexpr size_t SERVER_HEADER_SIZE = 3;

    // conn+8 in the firmware's connection record.
    enum : u32 {
        SIG_STATE_DEAD = 0,
        SIG_STATE_NEW = 1,
        SIG_STATE_NAT_WAIT = 2,       // nothing is offered before our own NAT type is known
        SIG_STATE_GLOBAL_WAIT = 3,    // waiting for where the server sees the main port
        SIG_STATE_STUN_WAIT = 4,      // waiting for where the server sees this connection's pair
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
        SIG_FLAG_STUN_PENDING = 0x08, // the server has been asked about the pair
        SIG_FLAG_STUN_SLOT = 0x10,    // holds the slot until its first ping
        SIG_FLAG_SENT_ACTIVATE = 0x40,
        SIG_FLAG_PEER_ACTIVATED = 0x80,
        // Ours: the server's view of the main port is too old to offer (the firmware's
        // mgr+0x50 back at 0 after message 8).
        SIG_FLAG_GLOBAL_STALE = 0x10000,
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
        // Ours, in an offer only: the wire format of the sender's P2P sockets
        // (InetFrame::WIRE_REVISION). The firmware uses tags 1 to 0x14 and its lookups
        // (np_matching2.prx FUN_000290e0, FUN_0002a47c) step over a tag they are not looking
        // for, so a PSP ignores it. It goes last and never inside a candidate. A PSP sends
        // none, so an offer without it is not turned down.
        SIG_TAG_WIRE_REVISION = 0x5050,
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
    // Type 3, which we don't send: the header and 0x400 bytes of filler.
    static constexpr size_t SIG_BANDWIDTH_PACKET_SIZE = 0x458;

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
        bool hasWireRevision = false;
        u32 wireRevision = 0;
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
        if (msg.cmd == SIG_CMD_OFFER) {
            PutTagBE32(out, SIG_TAG_WIRE_REVISION, InetFrame::WIRE_REVISION);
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
        if (msg->cmd == SIG_CMD_OFFER) {
            msg->hasWireRevision = GetTagBE32(data, size, SIG_TAG_WIRE_REVISION, &msg->wireRevision);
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

    // A socket of the agent's own, in a slot no game fd reaches, bound as a game would bind it.
    static InetSocket *OpenAgentSocket(int type, u16 port, u16 vport) {
        int index = 0;
        int pspErrno = 0;
        InetSocket *inetSocket = g_socketManager.CreateSocket(&index, &pspErrno, SocketState::UsedNetInet, PSP_NET_INET_AF_INET, type, PSP_NET_INET_IPPROTO_UNSPEC, true);
        if (!inetSocket) {
            ERROR_LOG(Log::Signaling, "Unable to create a type-%d socket: errno %d", type, pspErrno);
            return nullptr;
        }
        SceNetInetSockaddrIn name{};
        name.sin_len = sizeof(name);
        name.sin_family = PSP_NET_INET_AF_INET;
        name.sin_port = htons(port);
        name.sin_vport = htons(vport);
        if (inetSocket->bind(reinterpret_cast<SceNetInetSockaddr *>(&name), sizeof(name)) < 0) {
            ERROR_LOG(Log::Signaling, "Unable to bind the type-%d socket to port %d vport %d", type, port, vport);
            g_socketManager.Close(inetSocket);
            return nullptr;
        }
        return inetSocket;
    }

    static void CloseAgentSocket(InetSocket *&inetSocket) {
        // __NetInetShutdown may have closed every socket already.
        if (inetSocket && inetSocket->state != SocketState::Unused) {
            g_socketManager.Close(inetSocket);
        }
        inetSocket = nullptr;
    }

    // NAT measurement. A real PSP learns how its NAT hands out ports from STUN, once per
    // network connection (pspnet_upnp.prx 0x6ca8: one throwaway socket, three destinations).
    // There is one server address here, so the step is taken between fresh sockets: each
    // asks the server where it is seen, once per sign-in. They ask as nobody, which the
    // server answers without recording the address (NPAuthAgent::SignalingProbe).
    namespace {
    struct NatProbe {
        SOCKET sock = INVALID_SOCKET;
        u16 localPort = 0;
        std::chrono::steady_clock::time_point sentAt;
        int done = 0;        // probes answered
        bool finished = false;
        NpSigNat::Sample samples[NpSigNat::MAX_SAMPLES];
    };
    NatProbe g_natProbe;
    constexpr int NAT_PROBE_COUNT = NpSigNat::MAX_SAMPLES;

    void NatProbeClose() {
        if (g_natProbe.sock != INVALID_SOCKET) {
            closesocket(g_natProbe.sock);
            g_natProbe.sock = INVALID_SOCKET;
        }
    }

    void NatProbeReset() {
        NatProbeClose();
        g_natProbe = NatProbe();
    }

    void NatProbeFill(NpSigNat::Observations *obs) {
        obs->probeDone = g_natProbe.finished;
        obs->sampleCount = g_natProbe.done;
        for (int i = 0; i < g_natProbe.done; i++) {
            obs->samples[i] = g_natProbe.samples[i];
        }
    }

    // Called from the keep-alive loop once the main socket's mapping is known. Never blocks.
    // True on the call that ends the measurement.
    bool NatProbeTick(const sockaddr_in *server, u16 mainMapped) {
        NatProbe &np = g_natProbe;
        if (np.finished || !server || mainMapped == 0) {
            return false;
        }
        const auto now = std::chrono::steady_clock::now();
        if (np.sock != INVALID_SOCKET) {
            u8 buf[64];
            sockaddr_in from{};
            socklen_t fromLen = sizeof(from);
            const int n = (int)recvfrom(np.sock, reinterpret_cast<char *>(buf), sizeof(buf), 0, reinterpret_cast<sockaddr *>(&from), &fromLen);
            u32 seenAddr = 0;
            u16 seenPort = 0;
            if (n > (int)SERVER_HEADER_SIZE && from.sin_addr.s_addr == server->sin_addr.s_addr && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 &&
                npAuthServer && npAuthServer->SignalingPong(std::vector<u8>(buf + SERVER_HEADER_SIZE, buf + n), &seenAddr, &seenPort)) {
                NpSigNat::Sample &sample = np.samples[np.done];
                sample.localPort = np.localPort;
                sample.mappedAddr = seenAddr;
                sample.mappedPort = seenPort;
                INFO_LOG(Log::Signaling, "NAT measurement %d: local port %d is seen by the server as %s:%d", np.done + 1, np.localPort, ip2str(seenAddr).c_str(), seenPort);
                np.done++;
                NatProbeClose();
                np.finished = np.done >= NAT_PROBE_COUNT;
                return np.finished;
            }
            if (n >= 0) {
                // Read and let go: not the server's answer. detail: the probe's port.
                InetDropLog(InetDropDir::RX, InetDropRule::SIG_NOT_SERVER_ANSWER, from.sin_addr.s_addr, from.sin_port, np.localPort, n);
            }
            if (now - np.sentAt > std::chrono::seconds(3)) {
                // Some servers may only answer a signed-in user's ping.
                NOTICE_LOG(Log::Signaling, "NAT measurement: no answer to a ping from another socket (local port %d), after %d answered", np.localPort, np.done);
                NatProbeClose();
                np.finished = true;
                return true;
            }
            return false;
        }

        const std::vector<u8> ping = npAuthServer ? npAuthServer->SignalingProbe() : std::vector<u8>();
        if (ping.empty()) {
            NOTICE_LOG(Log::Signaling, "NAT measurement: this server has no ping that goes unrecorded. Not measured.");
            np.finished = true;
            return true;
        }
        const u32 bindAddr = InetHostBindAddress(0);
        if (bindAddr == 0) {
            return false;
        }
        const SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock == INVALID_SOCKET) {
            np.finished = true;
            return true;
        }
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = bindAddr;
        socklen_t localLen = sizeof(local);
        if (bind(sock, reinterpret_cast<const sockaddr *>(&local), sizeof(local)) != 0 || getsockname(sock, reinterpret_cast<sockaddr *>(&local), &localLen) != 0) {
            closesocket(sock);
            np.finished = true;
            return true;
        }
        changeBlockingMode(sock, 1);
        if (sendto(sock, reinterpret_cast<const char *>(ping.data()), (int)ping.size(), 0, reinterpret_cast<const sockaddr *>(server), sizeof(*server)) != (int)ping.size()) {
            closesocket(sock);
            np.finished = true;
            return true;
        }
        np.sock = sock;
        np.localPort = ntohs(local.sin_port);
        np.sentAt = now;
        return false;
    }
    }  // namespace

    SIGAgent::~SIGAgent() {
        NatProbeReset();
        for (auto& [conn_id, si] : sig_peers) {
            ClosePair(si);
        }
        DrainClosing();
        CloseAgentSocket(signaling_sock_);
        CloseAgentSocket(server_sock_);
        // What np_matching2 does on the way out: forget the peers and the key (ioctl
        // 0x200050c8) and put the mapped port back to 3658 (FUN_0002b178). Not when a newer
        // agent has taken the registry over.
        u8 registered[INET_PEER_KEY_SIZE];
        g_inetPeers.GetOwnKey(registered);
        if (memcmp(registered, local_key_, sizeof(registered)) == 0) {
            g_inetPeers.Flush();
            g_inetPeers.SetGlobalMappedPort(htons(SCE_SIGN_PORT));
        }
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
        INFO_LOG(Log::Signaling, "Signaling: local addr from netconfig: %s", ip2str(netInfo.localAddr.load()).c_str());

        // The key a PSP hands its kernel for decrypting what peers send it (ioctl 0x802450c9,
        // InitializeSignalingEcho FUN_00025588). It goes out in every offer, and a peer's
        // socket with option 0x1000 or 0x2000 encrypts and signs with it (InetCrypto).
        for (int i = 0; i < 16; i++) {
            local_key_[i] = (u8)(rand() & 0xFF);
        }
        g_inetPeers.Flush();
        g_inetPeers.SetOwnKey(local_key_);

        // SceNpSignalingEcho_thread (FUN_0002b178) first takes a type-2 socket for the real
        // port and tells the kernel that port is what 3658 is mapped to (ioctl 0x800250cf),
        // then opens the type-6 socket on INADDR_ANY:3658 vport 0xFFFE. Here the real port is
        // the one behind the port table's 3658 entry, and the type-2 socket is the server's:
        // connected to it, so plain UDP from anyone else on that port is not taken by it.
        STUN_addr = npAuthServer ? npAuthServer->SignalingServer() : nullptr;
        if (STUN_addr) {
            server_sock_ = OpenAgentSocket(PSP_NET_INET_SOCK_DGRAM, SCE_SIGN_PORT, 0);
            if (server_sock_) {
                const sockaddr_in *server = reinterpret_cast<const sockaddr_in *>(STUN_addr->ai_addr);
                SceNetInetSockaddrIn name{};
                name.sin_len = sizeof(name);
                name.sin_family = PSP_NET_INET_AF_INET;
                name.sin_port = server->sin_port;
                name.sin_addr = server->sin_addr.s_addr;
                if (server_sock_->connect(reinterpret_cast<SceNetInetSockaddr *>(&name), sizeof(name)) < 0) {
                    ERROR_LOG(Log::Signaling, "Unable to connect the keep-alive socket to %s:%d", ip2str(server->sin_addr).c_str(), ntohs(server->sin_port));
                    CloseAgentSocket(server_sock_);
                }
            }
        }
        const u16 realPort = g_inetPorts.RealPort(SCE_SIGN_PORT);
        g_inetPeers.SetGlobalMappedPort(htons(realPort != 0 ? realPort : SCE_SIGN_PORT));
        signaling_sock_ = OpenAgentSocket(PSP_NET_INET_SOCK_CONN_DGRAM, SCE_SIGN_PORT, SIGNALING_VPORT);

        if (!signaling_sock_ || (STUN_addr && !server_sock_)) {
            ERROR_LOG(Log::Signaling, "Could not initialize Signaling Sockets.");
            _dbg_assert_msg_(false, "Could not initialize Signaling Sockets.");
            return;
        }

        next_txid_ = (u32)(rand() & 0xFFFF);
        next_wire_id_ = (u16)(rand() & 0xFFFF);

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
        // The server's answers are plain UDP: they do not start with 0xFF, so the type-6 demux
        // passes on them and they reach the type-2 socket (pspnet_inet FUN_0001c900).
        while (server_sock_) {
            u8 buf[1500];
            SceNetInetSockaddr src{};
            socklen_t slen = sizeof(src);
            const int n = server_sock_->recvfrom(reinterpret_cast<char*>(buf), sizeof(buf), 0, &src, &slen);
            if (n < 0) {
                // Ran out of messages, move on and process them
                break;
            }
            DEBUG_HEXLOG(Log::Signaling, "recv_loop::server", reinterpret_cast<const char*>(buf), n, 386);
            if ((size_t)n < SERVER_HEADER_SIZE || buf[0] != 0 || buf[1] != 0 || buf[2] != 0) {
                VERBOSE_LOG(Log::Signaling, "%d bytes from the server that are not a keep-alive answer", n);
                continue;
            }
            std::vector<u8> data(buf + SERVER_HEADER_SIZE, buf + n);
            // push_back to rpcn_msgs
            {
                std::lock_guard lock(rpcn_mtx_);
                rpcn_msgs.push_back(std::move(data));
            }
            rpcn_msg_cv.notify_all();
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
                if (new_addr_sig != old_addr_sig || new_port_sig != old_port_sig) {
                    Reclassify();
                }
            }
            else
            {
                VERBOSE_HEXLOG(Log::Signaling, "Received a faulty UDP message from the server!", msg.data(), msg.size(), 256);
            }
        }

        if (STUN_addr && NatProbeTick(reinterpret_cast<const sockaddr_in *>(STUN_addr->ai_addr), netInfo.publicPort.load())) {
            Reclassify();
        }

        // This ping is the server's: it learns each player's UDP address from it and hands
        // that to the others, and its round trip is the signal strength the game shows. A PSP
        // has nothing like it (it asks STUN once per network connection, then once per
        // connection start, and the 10 s pings between peers keep the mapping), so it is
        // not to be re-timed to the firmware's STUN.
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

    u16 SIGAgent::MainRealPort() {
        const u16 realPort = g_inetPorts.RealPort(SCE_SIGN_PORT);
        return realPort != 0 ? realPort : SCE_SIGN_PORT;
    }

    // Our NAT type and how its ports step (pspnet_upnp.prx 0x30b4, 0x6ca8), from what one
    // server address and the peers can show: NpSigNat::Classify has the rule. Runs when the
    // server's view of the main port changes, when the fresh-socket measurement ends, and
    // when a peer's pong says something new. Signaling threads only.
    void SIGAgent::Reclassify() {
        NpSigNat::Observations obs;
        obs.localAddr = netInfo.localAddr.load();
        obs.realPort = MainRealPort();
        obs.publicAddr = netInfo.publicAddr.load();
        obs.publicPort = netInfo.publicPort.load();
        obs.upnpMapped = netInfo.upnpStatus.load() == SCE_NP_SIGNALING_NETINFO_UPNP_STATUS_VALID;
        NatProbeFill(&obs);
        obs.peers = nat_evidence_;
        const NpSigNat::Classification c = NpSigNat::Classify(obs);
        const bool changed = c.status != nat_.status || c.natType != nat_.natType || c.basis != nat_.basis || c.preserved != nat_.preserved || c.delta != nat_.delta || c.usePair != nat_.usePair;
        nat_ = c;
        if (c.status == 0) {
            return;
        }
        netInfo.natMappingType.store(c.mappingType);
        netInfo.natPreserved.store(c.preserved);
        netInfo.natDelta.store(c.delta);
        netInfo.natType.store(c.natType);
        if (!changed) {
            return;
        }
        NOTICE_LOG(Log::Signaling, "NAT type %d: %s (server sees port %d as %s:%d)", c.natType, NpSigNat::BasisText(c.basis), obs.realPort, ip2str(obs.publicAddr).c_str(), obs.publicPort);
        if (obs.sampleCount == 0) {
            if (c.natType == 3) {
                NOTICE_LOG(Log::Signaling, "NAT: no second socket could be measured, so connections use the signaling port alone");
            }
            return;
        }
        std::string steps;
        for (int i = 0; i < c.stepCount; i++) {
            steps += StringFromFormat("%s%+d", i ? ", " : "", c.steps[i]);
        }
        if (c.preserved) {
            NOTICE_LOG(Log::Signaling, "NAT: new sockets keep their own port");
        } else if (c.deltaPlausible) {
            NOTICE_LOG(Log::Signaling, "NAT: new sockets get ports in even steps (%s): the next port can be predicted, step %+d", steps.c_str(), c.delta);
        } else if (c.stepCount == 0) {
            NOTICE_LOG(Log::Signaling, "NAT: one new socket measured, no step to predict from");
        } else {
            // The firmware has one sample and uses it whatever it is; so do we.
            NOTICE_LOG(Log::Signaling, "NAT: new sockets get ports with no pattern (steps %s): looks random. A predicted port (step %+d) is unlikely to be right", steps.c_str(), c.delta);
        }
        if (c.usePair) {
            NOTICE_LOG(Log::Signaling, "NAT: each connection gets a socket pair on a port of its own");
        }
    }

    bool SIGAgent::send_upnp_packet(const std::vector<u8>& data, sockaddr_in* dest) {
        INFO_LOG(Log::Signaling, "send_upnp_packet(size: %d, ip: %s, port: %d)", data.size(), ip2str(dest->sin_addr).c_str(), ntohs(dest->sin_port));
        
        if (!sendto(data, *dest)) {
            ERROR_LOG(Log::Signaling, "Failed to send signaling packet on IPv4 socket %s:%d", ip2str(dest->sin_addr).c_str(), ntohs(dest->sin_port));
            return false;
        }
        return true;
    }

    // The keep-alive, from the type-2 socket: the server sees the mapping of the port the
    // players' datagrams come from.
    bool SIGAgent::sendto(const std::vector<u8>& data, sockaddr_in dest) {
        DEBUG_HEXLOG(Log::Signaling, "SIGAgent::sendto", reinterpret_cast<const char*>(data.data()), data.size(), 386);
        if (!server_sock_) {
            ERROR_LOG(Log::sceNet, "Socket not found");
            return false;
        }
        // Never send from or to nowhere. A zero local address means our own side isn't up.
        if (dest.sin_addr.s_addr == 0 || dest.sin_port == 0) {
            ERROR_LOG(Log::Signaling, "Not sending: destination %s:%d is not set", ip2str(dest.sin_addr).c_str(), ntohs(dest.sin_port));
            return false;
        }
        if (netInfo.localAddr.load() == 0) {
            ERROR_LOG(Log::Signaling, "Not sending: no local address");
            return false;
        }
        if (server_sock_->pcb.peerAddr != dest.sin_addr.s_addr || server_sock_->pcb.peerPort != dest.sin_port) {
            ERROR_LOG(Log::Signaling, "Not sending: %s:%d is not the server the keep-alive socket is connected to", ip2str(dest.sin_addr).c_str(), ntohs(dest.sin_port));
            return false;
        }
        const int ret = server_sock_->send(reinterpret_cast<const char*>(data.data()), (int)data.size(), 0);
        if (ret < 0) {
            ERROR_LOG(Log::sceNet, "SendTo Failed: %d", (int)socket_errno);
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

    u32 SIGAgent::WorstRtt() {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        u32 worst = 0;
        for (auto const& [id, peer] : sig_peers) {
            if (peer && peer->conn_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE)
                worst = std::max(worst, peer->rtt);
        }
        return worst;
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

    // Only the way down is anyone else's to ask for: the member has left the room. It happens
    // here and now, so that a connection ended for one room is over before the same player is
    // met in the next. The error code is not for the game (see Drop).
    void SIGAgent::update_si_status(std::shared_ptr<SceSignalingPeer>& si, s32 new_status, s32 error_code) {
        if (!si || new_status != SCE_NP_SIGNALING_CONN_STATUS_INACTIVE)
            return;
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        Drop(si);
    }

    // We left the room, or it is gone.
    void SIGAgent::DisconnectUsers(SceNpMatching2RoomId room_id) {
        std::lock_guard<std::recursive_mutex> lock(mtx_);
        for (auto& [conn_id, si] : sig_peers) {
            if (si->room_id == room_id)
                Drop(si);
        }
    }

    // A connection the room no longer calls for: the member left, the room is gone, or we left
    // it. np_matching2.prx's room reconcile (FUN_00026168) ends these through FUN_000250e8,
    // which takes the context off the connection before the teardown, so the game's signaling
    // callback hears nothing (FUN_00025340 has no context left to call). No close is sent
    // either: FUN_0002890c looks for a room the two still share and finds none (FUN_00025f98).
    // A Dead with an error code here is an Infra error to PSP2i when the member was the room's
    // owner (matching2_room_signaling_cbfunc 08cb35fc), and a close sent on leaving is that
    // same error to everyone who stays.
    void SIGAgent::Drop(std::shared_ptr<SceSignalingPeer>& si) {
        Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TERMINATED_BY_MYSELF, true);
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

    // FUN_0002c0fc's packets leave through sceNetInetSendto on a type-6 socket (FUN_0002bff8
    // names which: the main one or a connection's own), to the peer's address and port with
    // FF FE in bytes 8-9: vport 0xFFFE.
    void SIGAgent::SendPacket(InetSocket *from, const std::vector<u8> &payload, u32 addr, u16 port) {
        if (addr == 0 || port == 0 || !from) {
            return;
        }
        SceNetInetSockaddrIn dest{};
        dest.sin_len = sizeof(dest);
        dest.sin_family = PSP_NET_INET_AF_INET;
        dest.sin_addr = addr;
        dest.sin_port = htons(port);
        dest.sin_vport = htons(SIGNALING_VPORT);
        if (from->sendto(reinterpret_cast<const char*>(payload.data()), (int)payload.size(), 0, reinterpret_cast<const SceNetInetSockaddr *>(&dest), sizeof(dest)) < 0) {
            ERROR_LOG(Log::Signaling, "Failed to send a signaling packet to %s:%d", ip2str(addr).c_str(), port);
        }
    }

    void SIGAgent::SendPing(std::shared_ptr<SceSignalingPeer>& si, InetSocket *from, u32 addr, u16 port) {
        NpSigPacket pkt;
        pkt.type = SIG_PACKET_PING;
        pkt.from = self_npid_;
        pkt.to = si->npid;
        pkt.srcId = si->wire_id;
        pkt.dstId = si->peer_wire_id;
        pkt.timestamp = NowUs();
        SendPacket(from, BuildPacket(pkt), addr, port);
    }

    // The addresses we can be reached on, in wire order (FUN_00023ac4; the rule is
    // NpSigNat::BuildOwnCandidates). A PSP learns its outside address from Sony's STUN server;
    // ours is what the matching server's keep-alive answer says.
    std::vector<NpSigCandidate> SIGAgent::LocalCandidates(const SceSignalingPeer &si) {
        NpSigNat::OwnCandidateInput in;
        in.localAddr = netInfo.localAddr.load();
        in.realPort = MainRealPort();
        in.mappedAddr = netInfo.publicAddr.load();
        // Without a server there is no measurement to wait for: the address is what it is.
        in.stunDone = nat_.status == 2 || in.mappedAddr != 0;
        in.direct = nat_.direct;
        in.upnpMapped = netInfo.upnpStatus.load() == SCE_NP_SIGNALING_NETINFO_UPNP_STATUS_VALID;
        // The gateway's external address (netinfo +0x26) is not known here, so a UPnP
        // mapping behind a second NAT offers no type-4 address.
        in.upnpAddr = 0;
        // The firmware's global mapping (mgr+0x48) is a STUN answer at most 30 s old. Here the
        // keep-alive answer is it, and FUN_00023ef4's wait for a fresh one is state 3.
        in.globalAddr = in.mappedAddr;
        in.globalPort = netInfo.publicPort.load();
        in.globalValid = in.globalAddr != 0 && in.globalPort != 0 && !(si.flags & SIG_FLAG_GLOBAL_STALE);
        in.hasPair = si.pair_sock != nullptr;
        in.pairPort = si.pair_port;
        in.pairMappedAddr = si.pair_mapped_addr;
        in.pairMappedPort = si.pair_mapped_port;
        in.delta = nat_.delta;

        std::vector<NpSigCandidate> list;
        for (const NpSigNat::OwnCandidate &own : NpSigNat::BuildOwnCandidates(in)) {
            NpSigCandidate cand;
            cand.type = own.type;
            cand.addr = own.addr;
            cand.port = own.port;
            list.push_back(cand);
        }
        return list;
    }

    // FUN_00027f2c: a type-2 socket on a port the system picks, and a type-6 socket on that
    // port, vport 0xFFFE. The firmware binds both to INADDR_ANY; here every host socket sits
    // on the network configuration's address (InetPortTable::Open), which for a console with
    // one address is the same thing. Emu thread.
    bool SIGAgent::OpenPair(std::shared_ptr<SceSignalingPeer>& si) {
        if (si->pair_sock) {
            return true;
        }
        InetSocket *dgram = OpenAgentSocket(PSP_NET_INET_SOCK_DGRAM, 0, 0);
        if (!dgram) {
            return false;
        }
        const u16 port = g_inetPorts.RealPort(dgram->hostPort);
        InetSocket *sock = port != 0 ? OpenAgentSocket(PSP_NET_INET_SOCK_CONN_DGRAM, port, SIGNALING_VPORT) : nullptr;
        if (!sock) {
            CloseAgentSocket(dgram);
            return false;
        }
        si->pair_dgram = dgram;
        si->pair_sock = sock;
        si->pair_port = port;
        si->pair_mapped_addr = 0;
        si->pair_mapped_port = 0;
        return true;
    }

    // FUN_000280c0. The sockets themselves are closed by DrainClosing.
    void SIGAgent::ClosePair(std::shared_ptr<SceSignalingPeer>& si) {
        if (si->pair_dgram) {
            closing_.push_back(si->pair_dgram);
        }
        if (si->pair_sock) {
            closing_.push_back(si->pair_sock);
        }
        si->pair_dgram = nullptr;
        si->pair_sock = nullptr;
        si->pair_port = 0;
        si->pair_mapped_addr = 0;
        si->pair_mapped_port = 0;
    }

    // Emu thread. What is still queued on a socket goes with it, and is said to.
    void SIGAgent::DrainClosing() {
        std::vector<InetSocket *> closing;
        {
            std::lock_guard<std::recursive_mutex> lock(mtx_);
            closing.swap(closing_);
        }
        for (InetSocket *inetSocket : closing) {
            if (inetSocket->state != SocketState::Unused) {
                for (;;) {
                    u8 buf[SIG_RECV_BUFFER_SIZE];
                    SceNetInetSockaddr src{};
                    socklen_t slen = sizeof(src);
                    const int n = inetSocket->recvfrom(reinterpret_cast<char*>(buf), sizeof(buf), 0, &src, &slen);
                    if (n < 0) {
                        break;
                    }
                    SockAddrIN4 saddr{};
                    memcpy(saddr.addr.sa_data, src.sa_data, sizeof(src.sa_data));
                    InetDropLog(InetDropDir::RX, InetDropRule::SIG_SOCKET_GONE, saddr.in.sin_addr.s_addr, saddr.in.sin_port, inetSocket->hostPort, n);
                }
            }
            CloseAgentSocket(inetSocket);
        }
    }

    // sceNetStun_6CA54FC9's one binding request from the pair's type-2 socket, as far as one
    // server address goes: the server's ping, sent as nobody so the address it has for us
    // stays the main port's. Retried on the STUN schedule by RunTimers.
    void SIGAgent::SendObservation(std::shared_ptr<SceSignalingPeer>& si) {
        const u64 now = NowUs();
        const u64 wait = std::min(STUN_FIRST_WAIT_US << si->stun_sends, STUN_MAX_WAIT_US);
        si->stun_sends++;
        si->next_tick = now + wait;
        const std::vector<u8> ping = npAuthServer ? npAuthServer->SignalingProbe() : std::vector<u8>();
        if (ping.empty() || !STUN_addr || !si->pair_dgram) {
            return;
        }
        const sockaddr_in *server = reinterpret_cast<const sockaddr_in *>(STUN_addr->ai_addr);
        SceNetInetSockaddrIn dest{};
        dest.sin_len = sizeof(dest);
        dest.sin_family = PSP_NET_INET_AF_INET;
        dest.sin_addr = server->sin_addr.s_addr;
        dest.sin_port = server->sin_port;
        if (si->pair_dgram->sendto(reinterpret_cast<const char*>(ping.data()), (int)ping.size(), 0, reinterpret_cast<const SceNetInetSockaddr *>(&dest), sizeof(dest)) < 0) {
            ERROR_LOG(Log::Signaling, "Failed to ask the server about port %d", si->pair_port);
        }
    }

    void SIGAgent::ReleaseStunSlot(std::shared_ptr<SceSignalingPeer>& si) {
        if (!(si->flags & SIG_FLAG_STUN_SLOT)) {
            return;
        }
        si->flags &= ~SIG_FLAG_STUN_SLOT;
        if (stun_slot_ == si->conn_id) {
            stun_slot_ = 0;
        }
    }

    // States 1 to 4 (FUN_00023ef4): what has to be known before the offer can go.
    void SIGAgent::Begin(std::shared_ptr<SceSignalingPeer>& si) {
        if (si->state != SIG_STATE_NEW && si->state != SIG_STATE_NAT_WAIT && si->state != SIG_STATE_GLOBAL_WAIT) {
            return;
        }
        const u64 now = NowUs();
        if (si->state == SIG_STATE_NEW)
            si->budget_deadline = now + SETUP_BUDGET_US;
        const bool server = npAuthServer && npAuthServer->NeedsServer();
        // With no NAT status yet the connection sits in state 2 and looks again every 100 ms,
        // out of the same budget. A peer's offer is kept meanwhile (FUN_000230ac) and ours
        // follows when the status is in. A player the server never answers offers nothing to
        // anyone, and each of their connections times out on its own.
        if (server && netInfo.natType.load() == SCE_NP_SIGNALING_NETINFO_NAT_STATUS_UNKNOWN) {
            if (si->state == SIG_STATE_NEW)
                INFO_LOG(Log::Signaling, "No NAT type yet");
            si->state = SIG_STATE_NAT_WAIT;
            si->next_tick = now + NAT_WAIT_INTERVAL_US;
            return;
        }

        if (server && nat_.usePair) {
            // Our own NAT is type 3, whatever the peer's is.
            if (nat_.preserved) {
                // The NAT keeps a socket's port: the pair's port is its outside port, and
                // nobody has to be asked.
                if (OpenPair(si)) {
                    INFO_LOG(Log::Signaling, "%s: socket pair on port %d, which the NAT keeps", si->npid.ToString().c_str(), si->pair_port);
                }
            } else {
                if (stun_slot_ != 0 && stun_slot_ != si->conn_id) {
                    // Another connection is between its answer and its first ping.
                    si->state = SIG_STATE_NAT_WAIT;
                    si->next_tick = now + NAT_WAIT_INTERVAL_US;
                    return;
                }
                if (OpenPair(si)) {
                    stun_slot_ = si->conn_id;
                    si->flags |= SIG_FLAG_STUN_PENDING | SIG_FLAG_STUN_SLOT;
                    si->state = SIG_STATE_STUN_WAIT;
                    si->stun_sends = 0;
                    SendObservation(si);
                    return;
                }
                // The firmware goes on into state 4 here with nothing asked (its STUN call
                // failed on the missing socket), which only the budget ends. Offer without.
            }
        } else if (server && last_pong_time_ipv4 != std::chrono::steady_clock::time_point() &&
            std::chrono::steady_clock::now() - last_pong_time_ipv4 > std::chrono::microseconds(GLOBAL_MAPPING_LIFE_US)) {
            // Type 1 or 2 with a mapping of the main port older than 30 s: the firmware asks
            // STUN again and waits in state 3 (message 7 or 8 ends it). Here the keep-alive
            // is already asking, every 500 ms.
            if (si->state != SIG_STATE_GLOBAL_WAIT) {
                si->state = SIG_STATE_GLOBAL_WAIT;
                si->deadline = now + STUN_TRANSACTION_US;
                si->next_tick = now + NAT_WAIT_INTERVAL_US;
                return;
            }
            if (now < si->deadline) {
                si->next_tick = now + NAT_WAIT_INTERVAL_US;
                return;
            }
            // Message 8: the offer goes without a type-3 address.
            WARN_LOG(Log::Signaling, "The server has not said where it sees us for over 30 s: offering %s no outside address", si->npid.ToString().c_str());
            si->flags |= SIG_FLAG_GLOBAL_STALE;
        }
        SendOffer(si);
    }

    // The server's answer about a connection's pair (message 0x1e, FUN_00022d40), or with
    // port 0 the lack of one (0x1f).
    void SIGAgent::HandleObserved(u32 conn_id, u32 addr, u16 port) {
        auto it = sig_peers.find(conn_id);
        if (it == sig_peers.end()) {
            return;
        }
        auto& si = it->second;
        if (!(si->flags & SIG_FLAG_STUN_PENDING)) {
            return;
        }
        si->flags &= ~SIG_FLAG_STUN_PENDING;
        if (port != 0) {
            si->pair_mapped_addr = addr;
            si->pair_mapped_port = port;
            const u16 predicted = NpSigNat::PredictedPort(port, nat_.delta);
            INFO_LOG(Log::Signaling, "%s: socket pair on port %d, server sees it as %s:%d; predicting port %d for the peer (step %+d%s)", si->npid.ToString().c_str(), si->pair_port,
                ip2str(addr).c_str(), port, predicted, nat_.delta, nat_.deltaPlausible ? "" : ", unlikely to be right: the NAT's ports show no pattern");
            if (addr != netInfo.publicAddr.load()) {
                NOTICE_LOG(Log::Signaling, "%s: the NAT gave this socket another address (%s) than the signaling port's (%s)", si->npid.ToString().c_str(), ip2str(addr).c_str(), ip2str(netInfo.publicAddr.load()).c_str());
            }
        } else {
            WARN_LOG(Log::Signaling, "%s: the server did not say where it sees port %d; offering without the socket pair", si->npid.ToString().c_str(), si->pair_port);
            ClosePair(si);
        }
        if (si->state == SIG_STATE_STUN_WAIT) {
            SendOffer(si);
        }
    }

    // State 5 (FUN_00023ac4).
    void SIGAgent::SendOffer(std::shared_ptr<SceSignalingPeer>& si) {
        // A new id for every attempt, as the firmware's new record would have, so a peer can
        // tell we started over. Never 0: that means "not known yet".
        next_wire_id_ = next_wire_id_ == 0xFFFF ? 1 : next_wire_id_ + 1;
        si->wire_id = next_wire_id_;

        NpSigRelay msg;
        msg.cmd = SIG_CMD_OFFER;
        msg.natType = (u16)netInfo.natType.load();
        msg.candidates = LocalCandidates(*si);
        if (msg.candidates.empty()) {
            ERROR_LOG(Log::Signaling, "No address of our own to offer %s", si->npid.ToString().c_str());
            Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TIMEOUT);
            return;
        }
        std::string list;
        const u16 predicted = si->pair_mapped_port != 0 ? NpSigNat::PredictedPort(si->pair_mapped_port, nat_.delta) : 0;
        for (const NpSigCandidate &cand : msg.candidates) {
            const bool guess = cand.type == SIG_CAND_MAPPED && predicted != 0 && cand.port == predicted && cand.port != si->pair_mapped_port;
            list += StringFromFormat("%s%s:%d (%d%s)", list.empty() ? "" : ", ", ip2str(cand.addr).c_str(), cand.port, cand.type, guess ? ", predicted" : "");
        }
        INFO_LOG(Log::Signaling, "OFFER -> %s (%d addresses, NAT type %d): %s", si->npid.ToString().c_str(), (int)msg.candidates.size(), msg.natType, list.c_str());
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
            // conn+0x130 / +0x134: the socket this address answered through.
            si->sock = cand.sock;
            si->local_port = cand.localPort;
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

        if (!si->sock) {
            si->sock = signaling_sock_;
            si->local_port = MainRealPort();
        }
        // Where a PSP registers the peer with its kernel (ioctl 0x802450cb, FUN_00023944): the
        // address and port the connection settled on, the key from the peer's offer, and as
        // mapped port the real port of the socket that reached it (conn+0x134): the main one,
        // or the pair's. From here the game's datagrams and stream segments for this peer
        // leave from that port, and what the peer sends to it arrives as if on 3658
        // (pspnet_inet FUN_0001dadc, FUN_0001df34, FUN_0001d47c).
        g_inetPeers.QueueAdd(si->addr, htons(si->port), si->peer_key, htons(si->local_port));

        NOTICE_LOG(Log::Signaling, "Established with %s at %s:%d, local port %d", si->npid.ToString().c_str(), ip2str(si->addr).c_str(), si->port, si->local_port);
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
    void SIGAgent::Die(std::shared_ptr<SceSignalingPeer>& si, s32 error_code, bool quiet) {
        if (si->state == SIG_STATE_DEAD && si->conn_status == SCE_NP_SIGNALING_CONN_STATUS_INACTIVE)
            return;
        if (!quiet && si->state > SIG_STATE_NEW && si->state >= SIG_STATE_OFFER_SENT) {
            NpSigRelay msg;
            msg.cmd = SIG_CMD_CLOSE;
            SendRelay(si, msg);
        }
        if (si->conn_status == SCE_NP_SIGNALING_CONN_STATUS_ACTIVE) {
            // ioctl 0x802450cc. One reference less; at none the entry goes.
            g_inetPeers.QueueRemove(si->addr, htons(si->port), si->peer_key);
        }
        // FUN_000278f8 gives the slot back and closes the pair (FUN_000280c0).
        ReleaseStunSlot(si);
        ClosePair(si);
        const bool told = !quiet && si->conn_status != SCE_NP_SIGNALING_CONN_STATUS_INACTIVE;
        NOTICE_LOG(Log::Signaling, "Connection to %s is over (state %d): %08x%s", si->npid.ToString().c_str(), si->state, error_code, quiet ? " (dropped with the room, the game is not told)" : "");
        // A handshake that never finished is no fault in the session the game has: the other
        // side spoke another protocol, or no address of its got through a NAT. The game hears
        // that this player's connection is dead and nothing more. PSP2i takes an error code
        // here as its own Infra error (matching2_room_signaling_cbfunc 08cb35fc) and leaves
        // the room it was in.
        if (si->state != SIG_STATE_ESTABLISHED) {
            // The player is told what the game is not. Leaving in the middle of it is no failure.
            if (error_code != SCE_NP_MATCHING2_SIGNALING_ERROR_TERMINATED_BY_MYSELF && error_code != SCE_NP_MATCHING2_SIGNALING_ERROR_TERMINATED_BY_PEER) {
                auto n = GetI18NCategory(I18NCat::NETWORKING);
                if (si->state == SIG_STATE_NAT_WAIT) {
                    g_OSD.Show(OSDType::MESSAGE_ERROR, std::string(n->T("SH: No NAT type yet. A firewall may be blocking UDP.")), 0.0f, "signat");
                } else {
                    g_OSD.Show(OSDType::MESSAGE_WARNING, std::string(n->T("SH: Player Failed to Connect")) + std::string(" [") + si->npid.ToString() + std::string("]"), 0.0f, "userjoinroom");
                }
            }
            error_code = SCE_NP_MATCHING2_OKAY;
        }

        si->state = SIG_STATE_DEAD;
        si->conn_status = SCE_NP_SIGNALING_CONN_STATUS_INACTIVE;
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
        si->sock = nullptr;
        si->local_port = 0;
        si->stun_sends = 0;
        si->nat_noted = false;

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
            {
                std::string list;
                for (const NpSigCandidate &cand : msg.candidates) {
                    list += StringFromFormat("%s%s:%d (%d)", list.empty() ? "" : ", ", ip2str(cand.addr).c_str(), cand.port, cand.type);
                }
                INFO_LOG(Log::Signaling, "OFFER <- %s (%d addresses, NAT type %d): %s", npid.ToString().c_str(), (int)msg.candidates.size(), msg.natType, list.c_str());
            }
            si->peer_wire_revision = msg.hasWireRevision ? msg.wireRevision : 0;
            if (msg.hasWireRevision && msg.wireRevision != InetFrame::WIRE_REVISION) {
                // Its datagrams and ours cannot be read by each other. Without this the two
                // would probe each other in vain until the setup budget ran out.
                ERROR_LOG(Log::Signaling, "OFFER from %s says wire revision %u, ours is %u: ending the connection", npid.ToString().c_str(), msg.wireRevision, InetFrame::WIRE_REVISION);
                auto n = GetI18NCategory(I18NCat::NETWORKING);
                g_OSD.Show(OSDType::MESSAGE_ERROR, std::string(n->T("SH: Player is on an incompatible PPSSPP version")) + std::string(" [") + npid.ToString() + std::string("]"), 0.0f, "sigwirerev");
                Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TERMINATED_BY_MYSELF);
                return;
            }
            // FUN_000230ac.
            si->peer_wire_id = msg.srcId;
            memcpy(si->peer_key, msg.key, 16);
            if (msg.natType != 0)
                si->nat_type = (u8)msg.natType;
            si->candidates = msg.candidates;
            si->flags |= SIG_FLAG_PEER_OFFER;
            // In states 2 to 4 it is only kept (flag 0x02).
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
            // The socket for the peer's address is the one we pinged it from. Failing that,
            // the main one, or the pair when the peer picked a type-3 address.
            si->sock = nullptr;
            for (const NpSigCandidate &own : si->candidates) {
                if (own.addr == si->addr && own.port == si->port && own.sock) {
                    si->sock = own.sock;
                    si->local_port = own.localPort;
                }
            }
            if (!si->sock) {
                si->sock = signaling_sock_;
                si->local_port = MainRealPort();
                if (si->pair_sock && cand.type == SIG_CAND_MAPPED) {
                    si->sock = si->pair_sock;
                    si->local_port = si->pair_port;
                }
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

    // What a peer's first pong on an address says about our NAT: where it saw the socket our
    // ping left from, against where the server saw that socket. Once per peer in the log.
    void SIGAgent::NoteSeen(std::shared_ptr<SceSignalingPeer>& si, const NpSigCandidate &cand) {
        const bool viaPair = si->pair_sock && cand.sock == si->pair_sock;
        const u32 localAddr = netInfo.localAddr.load();
        u32 serverAddr = netInfo.publicAddr.load();
        u16 serverPort = netInfo.publicPort.load();
        if (viaPair) {
            // A pair on a NAT that keeps ports was never asked about: its port is the answer.
            serverAddr = si->pair_mapped_addr != 0 ? si->pair_mapped_addr : serverAddr;
            serverPort = si->pair_mapped_port != 0 ? si->pair_mapped_port : si->pair_port;
        }
        const NpSigNat::PeerEvidence seen = NpSigNat::CompareSeen(localAddr, serverAddr, serverPort, cand.mappedAddr, cand.mappedPort);
        if (seen == NpSigNat::PeerEvidence::NONE) {
            return;
        }
        if (!si->nat_noted) {
            si->nat_noted = true;
            const std::string who = si->npid.ToString();
            if (viaPair && si->pair_mapped_port != 0) {
                const u16 predicted = NpSigNat::PredictedPort(si->pair_mapped_port, nat_.delta);
                if (seen == NpSigNat::PeerEvidence::SAME) {
                    NOTICE_LOG(Log::Signaling, "NAT kept port %d for %s: it does not map per destination", serverPort, who.c_str());
                } else if (cand.mappedAddr == serverAddr && cand.mappedPort == predicted) {
                    NOTICE_LOG(Log::Signaling, "Port prediction was right: server sees port %d, %s sees %d (step %+d)", serverPort, who.c_str(), cand.mappedPort, nat_.delta);
                } else {
                    NOTICE_LOG(Log::Signaling, "Port prediction missed: server sees %s:%d, predicted port %d, %s sees %s:%d", ip2str(serverAddr).c_str(), serverPort, predicted, who.c_str(), ip2str(cand.mappedAddr).c_str(), cand.mappedPort);
                }
            } else if (seen == NpSigNat::PeerEvidence::DIFFERENT) {
                NOTICE_LOG(Log::Signaling, "NAT maps per destination: server sees %s:%d, %s sees %s:%d", ip2str(serverAddr).c_str(), serverPort, who.c_str(), ip2str(cand.mappedAddr).c_str(), cand.mappedPort);
            } else {
                INFO_LOG(Log::Signaling, "NAT gives %s the port the server sees (%d)", who.c_str(), serverPort);
            }
        }
        const NpSigNat::PeerEvidence merged = NpSigNat::MergeEvidence(nat_evidence_, seen);
        if (merged != nat_evidence_) {
            nat_evidence_ = merged;
            Reclassify();
        }
    }

    // A ping or a pong off the wire (FUN_0002c888, FUN_0002baa0, FUN_0002bcd4). Each drop is a
    // peer that still thinks it has a connection we don't have (any more): it will time out a
    // minute later, so say why its packets go unanswered.
    void SIGAgent::HandlePacket(const UdpPacket &udp) {
        const u32 dropAddr = udp.addr;
        const u16 dropPort = htons(udp.port);
        const int dropLen = (int)udp.data.size();
        NpSigPacket pkt;
        if (!ParsePacket(udp.data.data(), udp.data.size(), &pkt)) {
            // Most likely a build from before this protocol. See COMPATIBILITY above.
            VERBOSE_LOG(Log::Signaling, "Dropping %d bytes from %s:%d that are not a signaling packet", (int)udp.data.size(), ip2str(udp.addr).c_str(), udp.port);
            InetDropLog(InetDropDir::RX, InetDropRule::SIG_MALFORMED, dropAddr, dropPort, 0, dropLen);
            return;
        }
        const char *kind = pkt.type == SIG_PACKET_PING ? "PING" : pkt.type == SIG_PACKET_PONG ? "PONG" : "packet";
        if (!SameNpId(pkt.to, self_npid_)) {
            DEBUG_LOG(Log::Signaling, "Dropping %s from %s (%s:%d): addressed to %s, not us", kind, pkt.from.ToString().c_str(), ip2str(udp.addr).c_str(), udp.port, pkt.to.ToString().c_str());
            InetDropLog(InetDropDir::RX, InetDropRule::SIG_NOT_FOR_US, dropAddr, dropPort, pkt.type, dropLen);
            return;
        }
        auto it = npid_to_conn_id.find(pkt.from.ToString());
        if (it == npid_to_conn_id.end()) {
            DEBUG_LOG(Log::Signaling, "Dropping %s from %s (%s:%d): no connection to that peer", kind, pkt.from.ToString().c_str(), ip2str(udp.addr).c_str(), udp.port);
            InetDropLog(InetDropDir::RX, InetDropRule::SIG_NO_CONNECTION, dropAddr, dropPort, pkt.type, dropLen);
            return;
        }
        auto& si = sig_peers.at(it->second);
        if (pkt.srcId != si->peer_wire_id || pkt.dstId != si->wire_id) {
            DEBUG_LOG(Log::Signaling, "Dropping %s from %s: connection ids %04x/%04x, ours are %04x/%04x (state %d)", kind, si->npid.ToString().c_str(), pkt.srcId, pkt.dstId, si->peer_wire_id, si->wire_id, si->state);
            InetDropLog(InetDropDir::RX, InetDropRule::SIG_CONNECTION_IDS, dropAddr, dropPort, si->state, dropLen);
            return;
        }
        if (si->state < SIG_STATE_PROBING || si->state > SIG_STATE_ESTABLISHED) {
            DEBUG_LOG(Log::Signaling, "Dropping %s from %s: connection is in state %d", kind, si->npid.ToString().c_str(), si->state);
            InetDropLog(InetDropDir::RX, InetDropRule::SIG_STATE, dropAddr, dropPort, si->state, dropLen);
            return;
        }
        // The socket it came in on is answered from and remembered. A pair's socket that has
        // been closed since (another connection's, or this one's before it started over) is
        // neither.
        if (udp.sock != signaling_sock_ && udp.sock != si->pair_sock) {
            InetDropLog(InetDropDir::RX, InetDropRule::SIG_SOCKET_GONE, dropAddr, dropPort, si->state, dropLen);
            return;
        }
        const u64 now = NowUs();
        si->time_last_msg_recvd = std::chrono::steady_clock::now();

        if (pkt.type == SIG_PACKET_PING) {
            if (si->state == SIG_STATE_PROBING) {
                bool known = false;
                for (const NpSigCandidate &cand : si->candidates)
                    known = known || (cand.addr == udp.addr && cand.port == udp.port);
                if (!known) {
                    // FUN_0002baa0: a type-2 address, at the head of the list, reached
                    // through the socket its ping arrived on.
                    NpSigCandidate cand;
                    cand.type = SIG_CAND_LEARNED;
                    cand.addr = udp.addr;
                    cand.port = udp.port;
                    cand.sock = udp.sock;
                    cand.localPort = udp.sock == si->pair_sock ? si->pair_port : MainRealPort();
                    si->candidates.insert(si->candidates.begin(), cand);
                    INFO_LOG(Log::Signaling, "PING from %s on an address it didn't offer: %s:%d (to our port %d)", si->npid.ToString().c_str(), ip2str(udp.addr).c_str(), udp.port, cand.localPort);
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
            // Out of the socket the ping arrived on.
            SendPacket(udp.sock, BuildPacket(pong), udp.addr, udp.port);
            return;
        }
        if (pkt.type != SIG_PACKET_PONG)
            return;

        // From our ping to the pong's arrival, not to when this thread got round to it.
        const u32 rtt = udp.time > pkt.timestamp ? (u32)(udp.time - pkt.timestamp) : 0;
        if (si->state != SIG_STATE_PROBING) {
            if (udp.addr == si->addr && udp.port == si->port) {
                si->last_rtts[si->rtt_counters % 6] = rtt;
                si->rtt_counters++;
                si->rtt = rtt;
                si->deadline = now + LIVENESS_US;
            } else {
                DEBUG_LOG(Log::Signaling, "Ignoring PONG from %s: it came from %s:%d, the connection uses %s:%d", si->npid.ToString().c_str(), ip2str(udp.addr).c_str(), udp.port, ip2str(si->addr).c_str(), si->port);
                InetDropLog(InetDropDir::RX, InetDropRule::SIG_PONG_OTHER_ADDRESS, dropAddr, dropPort, si->state, dropLen);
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
            INFO_LOG(Log::Signaling, "PONG <- %s %s:%d (type %d): it sees us as %s:%d", si->npid.ToString().c_str(), ip2str(cand.addr).c_str(), cand.port, cand.type, ip2str(cand.mappedAddr).c_str(), cand.mappedPort);
            {
                const NpSigCandidate seen = cand;
                NoteSeen(si, seen);
            }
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
        // A pong from an address that was never pinged.
        InetDropLog(InetDropDir::RX, InetDropRule::SIG_PONG_OTHER_ADDRESS, dropAddr, dropPort, si->state, dropLen);
    }

    // What a connection has coming by the clock (FUN_0002b690, FUN_000236fc).
    void SIGAgent::RunTimers() {
        const u64 now = NowUs();
        for (auto& [conn_id, si] : sig_peers) {
            if (si->state == SIG_STATE_DEAD || si->state == SIG_STATE_NEW)
                continue;
            if (si->state < SIG_STATE_ESTABLISHED && si->budget_deadline != 0 && now >= si->budget_deadline) {
                // A peer that named no wire revision is a PSP or a build from before 2.0, and the
                // latter cannot read our datagrams.
                ERROR_LOG(Log::Signaling, "No connection to %s within the setup budget (state %d)%s", si->npid.ToString().c_str(), si->state,
                    (si->flags & SIG_FLAG_PEER_OFFER) && si->peer_wire_revision == 0 ? "; its offer named no wire revision (a PSP, or a PPSSPP older than 2.0)" : "");
                Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TIMEOUT);
                continue;
            }
            if ((si->state == SIG_STATE_NAT_WAIT || si->state == SIG_STATE_GLOBAL_WAIT) && now >= si->next_tick) {
                Begin(si);
                continue;
            }
            if (si->state == SIG_STATE_STUN_WAIT && now >= si->next_tick) {
                if (si->stun_sends < STUN_SENDS) {
                    SendObservation(si);
                } else {
                    HandleObserved(conn_id, 0, 0);
                }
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
                        ERROR_LOG(Log::Signaling, "None of %s's %d addresses answered%s", si->npid.ToString().c_str(), (int)si->candidates.size(),
                            si->peer_wire_revision == 0 ? "; its offer named no wire revision (a PSP, or a PPSSPP older than 2.0)" : "");
                        Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_PEER_UNREACHABLE);
                    } else {
                        const NpSigCandidate chosen = *best;
                        Select(si, chosen);
                    }
                    ReleaseStunSlot(si);
                    continue;
                }
                for (NpSigCandidate &cand : si->candidates) {
                    if (cand.disabled)
                        continue;
                    if (!cand.sock) {
                        // On first use: the main socket, or for a type-3 address the
                        // connection's own when it has one. So the first new destination the
                        // pair's port talks to is the peer, at the address it was told last
                        // and so pings first: the predicted one.
                        cand.sock = signaling_sock_;
                        cand.localPort = MainRealPort();
                        if (si->pair_sock && cand.type == SIG_CAND_MAPPED) {
                            cand.sock = si->pair_sock;
                            cand.localPort = si->pair_port;
                        }
                        INFO_LOG(Log::Signaling, "PING -> %s %s:%d (type %d) from port %d", si->npid.ToString().c_str(), ip2str(cand.addr).c_str(), cand.port, cand.type, cand.localPort);
                    }
                    cand.probes++;
                    SendPing(si, cand.sock, cand.addr, cand.port);
                }
                si->next_tick = now + PROBE_INTERVAL_US;
                // The pair has sent its first ping: the next connection may ask about its own.
                ReleaseStunSlot(si);
                continue;
            }

            // States 8 to 10: the keep-alive.
            if (now >= si->deadline) {
                ERROR_LOG(Log::Signaling, "Nothing from %s for a minute", si->npid.ToString().c_str());
                Die(si, SCE_NP_MATCHING2_SIGNALING_ERROR_TIMEOUT);
                continue;
            }
            // From the socket the connection settled on (conn+0x130), which keeps that
            // port's mapping alive.
            SendPing(si, si->sock ? si->sock : signaling_sock_, si->addr, si->port);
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
            // States 2 to 4 poll, 7 to 10 ping.
            if ((si->state >= SIG_STATE_PROBING || si->state < SIG_STATE_OFFER_SENT) && now >= si->next_tick) {
                return true;
            }
        }
        return !closing_.empty();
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
                case Command::Observed:
                    HandleObserved(command.conn_id, command.addr, command.port);
                    break;
                }
            }
            for (const UdpPacket &packet : packets)
                HandlePacket(packet);
            RunTimers();
        }
        DrainClosing();

        if (sigWakeEvent >= 0)
            hleCall(ThreadManForUser, int, sceKernelWaitEventFlag, sigWakeEvent, 1u,
                    (u32)(PSP_EVENT_WAITOR | PSP_EVENT_WAITCLEAR), 0u, 0u);
        else
            hleCall(ThreadManForUser, int, sceKernelDelayThread, 2000);
        return 0;
    }

    // The firmware's SceNpSignalingEcho: the UDP side, and what wakes the main thread.
    int SIGAgent::EchoThreadTick(BlockAllocator* signaling_memory) {
        // FUN_0002c4bc reads the main type-6 socket and every connection's own (the list at
        // mgr+0xc0), and each packet is handed on with the socket it arrived on.
        struct Pair {
            u32 conn_id;
            InetSocket *dgram;
            InetSocket *sock;
            bool asked;
        };
        std::vector<Pair> pairs;
        {
            std::lock_guard<std::recursive_mutex> lock(mtx_);
            for (auto const& [conn_id, si] : sig_peers) {
                if (si->pair_sock) {
                    pairs.push_back({ conn_id, si->pair_dgram, si->pair_sock, (si->flags & SIG_FLAG_STUN_PENDING) != 0 });
                }
            }
        }
        // FUN_0002c888: one recvfrom is one datagram. A bandwidth probe (type 3, 0x458 bytes)
        // fits the buffer and is parsed and ignored further on.
        auto readSocket = [&](InetSocket *from) {
            while (from) {
                u8 buf[SIG_RECV_BUFFER_SIZE];
                SceNetInetSockaddr src{};
                socklen_t slen = sizeof(src);
                const int n = from->recvfrom(reinterpret_cast<char*>(buf), sizeof(buf), 0, &src, &slen);
                if (n < 0) {
                    break;
                }
                SockAddrIN4 saddr{};
                memcpy(saddr.addr.sa_data, src.sa_data, sizeof(src.sa_data));
                DEBUG_HEXLOG(Log::Signaling, ("recv_loop::SIGN " + ip2str(saddr.in.sin_addr)).c_str(), reinterpret_cast<const char*>(buf), n, 386);

                UdpPacket packet;
                packet.sock = from;
                packet.addr = saddr.in.sin_addr.s_addr;
                packet.port = ntohs(saddr.in.sin_port);
                packet.time = NowUs();
                packet.data.assign(buf, buf + n);
                std::lock_guard<std::mutex> lock(inbox_mtx_);
                udp_.push_back(std::move(packet));
            }
        };
        readSocket(signaling_sock_);
        const sockaddr_in *server = STUN_addr ? reinterpret_cast<const sockaddr_in *>(STUN_addr->ai_addr) : nullptr;
        for (const Pair &pair : pairs) {
            readSocket(pair.sock);
            // The pair's type-2 socket gets what the type-6 demux passed on: the server's
            // answer, which does not start with 0xFF (pspnet_inet FUN_0001c5cc's order).
            for (;;) {
                u8 buf[1500];
                SceNetInetSockaddr src{};
                socklen_t slen = sizeof(src);
                const int n = pair.dgram->recvfrom(reinterpret_cast<char*>(buf), sizeof(buf), 0, &src, &slen);
                if (n < 0) {
                    break;
                }
                SockAddrIN4 saddr{};
                memcpy(saddr.addr.sa_data, src.sa_data, sizeof(src.sa_data));
                u32 seenAddr = 0;
                u16 seenPort = 0;
                // The firmware takes a STUN answer by its address alone (pspnet_upnp 0x76c0).
                if (pair.asked && server && saddr.in.sin_addr.s_addr == server->sin_addr.s_addr && (size_t)n > SERVER_HEADER_SIZE && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 &&
                    npAuthServer && npAuthServer->SignalingPong(std::vector<u8>(buf + SERVER_HEADER_SIZE, buf + n), &seenAddr, &seenPort) && seenPort != 0) {
                    Command command;
                    command.type = Command::Observed;
                    command.conn_id = pair.conn_id;
                    command.addr = seenAddr;
                    command.port = seenPort;
                    Post(std::move(command));
                    continue;
                }
                // detail: the pair's port.
                InetDropLog(InetDropDir::RX, InetDropRule::SIG_NOT_SERVER_ANSWER, saddr.in.sin_addr.s_addr, saddr.in.sin_port, pair.dgram->hostPort, n);
            }
        }
        DrainClosing();

        if (sigWakeEvent >= 0 && WorkPending())
            hleCall(ThreadManForUser, int, sceKernelSetEventFlag, sigWakeEvent, 1);

        // Fast while any connection is still being set up. With connections up, often enough
        // that a ping is answered within a few milliseconds: the wait here is part of the round
        // trip the other side measures. Lazy with nobody to talk to.
        bool handshaking = false;
        bool connected = false;
        {
            std::lock_guard<std::recursive_mutex> lock(mtx_);
            for (auto const& [conn_id, si] : sig_peers) {
                handshaking = handshaking || (si->state != SIG_STATE_DEAD && si->state != SIG_STATE_ESTABLISHED);
                connected = connected || si->state == SIG_STATE_ESTABLISHED;
            }
        }
        hleCall(ThreadManForUser, int, sceKernelDelayThread, handshaking ? 1000 : (connected ? 5000 : 100000));
        return 0;
    }
}
