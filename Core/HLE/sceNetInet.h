#pragma once

#include "ppsspp_config.h"

#include "Core/HLE/HLE.h"

#include "Common/Net/SocketCompat.h"

#include <memory>
#include "Core/HLE/sceNet.h"
#include "Core/HLE/NetInetTypes.h"

// Using constants instead of numbers for readability reason, since PSP_THREAD_ATTR_KERNEL/USER is located in sceKernelThread.cpp instead of sceKernelThread.h
#ifndef PSP_THREAD_ATTR_KERNEL
#define PSP_THREAD_ATTR_KERNEL 0x00001000
#endif
#ifndef PSP_THREAD_ATTR_USER
#define PSP_THREAD_ATTR_USER 0x80000000
#endif

class PointerWrap;

#define SceNetInetUdpCbStatSize 0x18
// sizeof 0x18
struct SceNetInetUdpCbStat {
	u32 sndCc;
	u32 rcvCc;
	u32 local_ip;
	u32 dest_ip;
	u16 local_port;
	u16 dest_port;
};
#define SceNetInetTcpCbStatSize 0x1C
// sizeof 0x1C
struct SceNetInetTcpCbStat {
	u32 sndCc;
	u32 rcvCc;
	u32 local_ip;
	u32 dest_ip;
	u16 local_port;
	u16 dest_port;
	u16 tcp_state;
	u8 padding[2];
};

extern bool g_netInited;
extern bool netInetInited;
extern bool g_netApctlInited;
extern u32 netApctlState;
extern SceNetApctlInfoInternal netApctlInfo;
extern const char *const defaultNetConfigName;
extern const char *const defaultNetSSID;

void Register_sceNetInet();

// Measured on hardware (2026-10): time the PSP net stack spends in the call itself.
static const int NETINET_OP_PENDING = -2;
static const int NETINET_SEND_BASE_US  = 80;  // + bytes/40
static const int NETINET_SEND_PER_DIV  = 40;
static const int NETINET_RECV_BASE_US  = 30;  // + bytes/70, only when data arrived
static const int NETINET_RECV_PER_DIV  = 70;
static const int NETINET_FAIL_US       = 4;   // error, EOF, or nothing available
static const int NETINET_RESUME_POLL_US = 200;
static const int NETINET_IDLE_POLL_US = 200;

// P2P session table (firmware DAT_00035a94 registry equivalent). Owned by
// sceNetInet as a module global. Higher layers (e.g. the signaling agent)
// register peers DOWN into it; sceNetInet consults it to decide P2P routing.
// sceNetInet itself must never depend on the signaling/NP layer - this is the
// one-way seam that keeps it a standalone socket system.
//   addr/port are network order; port 0 = wildcard (any port at that address).
//
// A peer is keyed by an alias address, which is what the game and every socket see. The real
// endpoint is only used for the physical send and to recognise where a datagram came from, so
// two peers behind one public address stay apart.
// 240.0.x.y, the room member id in the low 16 bits. 0 for member id 0.
u32 SessionPeerAlias(u16 memberId);
void RegisterSessionPeer(u32 alias, u32 addr, u16 port);
void UnregisterSessionPeer(u32 alias);
bool IsSessionPeer(u32 alias);
u16 GetSessionPeerPort(u32 alias);
// The peer's real address, or 0 if the alias is not registered.
u32 GetSessionPeerAddr(u32 alias);
// The alias of the peer a datagram from addr:port belongs to, or 0. Falls back to the address
// alone when exactly one peer has it, for a NAT that moved the port.
u32 FindSessionPeer(u32 addr, u16 port);

void __NetInetShutdown();
// CoreTiming event used to apply async-op results on the emu thread (worker
// threads must never resume PSP threads directly - scheduler isn't thread-safe)
void __NetInetRegisterEvents();
void __NetInetRestoreEvents();
void __NetInetWakeCheck(bool checkDeadlines);
// One completion pass over blocking recv/send/connect ops; true if any still
// pending. Lets sceHttp deliver ready command-stream recvs before HTTP responses.
bool __NetInetDrainOps();

// int UpdateErrnoFromHost(int threadID, int hostErrno, const char *func);
int _sce_pspnet_set_thread_errno(int error, int thread_id);
int NetApctl_GetState();
int sceNetInetPoll(u32 fdsPtr, u32 nfds, int timeout);
int sceNetInetSocket(int domain, int type, int protocol);
int sceNetInetGetPspError();
int sceNetInetClose(int socket);