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

#pragma once

#include "Core/HLE/proAdhoc.h"

#include "Core/HLE/NetInetConstants.h"

// Using constants instead of numbers for readability reason, since PSP_THREAD_ATTR_KERNEL/USER is located in sceKernelThread.cpp instead of sceKernelThread.h
#ifndef PSP_THREAD_ATTR_KERNEL
#define PSP_THREAD_ATTR_KERNEL 0x00001000
#endif
#ifndef PSP_THREAD_ATTR_USER
#define PSP_THREAD_ATTR_USER 0x80000000
#endif

// Option Names
#define PSP_SO_REUSEPORT		0x0200
#define PSP_SO_NBIO				0x1009

// On-Demand Nonblocking Flag
// #define INET_MSG_DONTWAIT	0x80

// TODO: Determine how many handlers we can actually have
const size_t MAX_APCTL_HANDLERS = 32;

typedef void(*sceNetApctlHandler)(int oldState, int newState, int event, int error, void* pArg);

#define APCTL_PROFILENAME_MAXLEN 64
#define APCTL_SSID_MAXLEN 32
#define APCTL_IPADDR_MAXLEN 16
#define APCTL_URL_MAXLEN 128
typedef struct SceNetApctlInfoInternal { // Using struct instead of union for internal use
	char 			name[APCTL_PROFILENAME_MAXLEN];
	u8 				bssid[ETHER_ADDR_LEN];
	char 			ssid[APCTL_SSID_MAXLEN];
	unsigned int 	ssidLength; // ssid string length (excluding null terminator)
	unsigned int 	securityType; // a value of PSP_NET_APCTL_INFO_SECURITY_TYPE_NONE..PSP_NET_APCTL_INFO_SECURITY_TYPE_WPA?
	u8			 	strength; // Signal strength in %
	u8			 	channel;
	u8			 	powerSave; // 1 on, 0 off
	char 			ip[APCTL_IPADDR_MAXLEN]; // PSP's IP
	char 			subNetMask[APCTL_IPADDR_MAXLEN];
	char 			gateway[APCTL_IPADDR_MAXLEN];
	char 			primaryDns[APCTL_IPADDR_MAXLEN];
	char 			secondaryDns[APCTL_IPADDR_MAXLEN];
	unsigned int 	useProxy; // 1 for proxy, 0 for no proxy
	char 			proxyUrl[APCTL_URL_MAXLEN];
	unsigned short 	proxyPort;
	unsigned int 	eapType; // 0 is none, 1 is EAP-MD5
	unsigned int 	startBrowser; // 1 = start browser
	unsigned int 	wifisp; // 1 if connection is for Wifi service providers (WISP) for sharing internet connection
} SceNetApctlInfoInternal;

class NetApctlInfo {
public:
	// "takes the struct as input" - the snapshot side, written at GOT_IP:
	void UpdateFromApctl(const SceNetApctlInfoInternal &info);  // parses once, stores raw
    void Reset();                                               // NetApctl_Term / disconnect

    // Discovered (atomics - updated from sig/keepalive threads at runtime):
    std::atomic<u32> localAddr{0};		// 
    std::atomic<u32> subnetMask{0};		// 
    std::atomic<u32> gateway{0};		// 
    std::atomic<u32> primaryDns{0};		// 
    std::atomic<u32> secondaryDns{0};	// 

    std::atomic<u16> localPort{0};		// 
    std::atomic<u32> publicAddr{0};		// 
    std::atomic<u16> publicPort{0};		// 
    std::atomic<u8>  natType{SCE_NP_SIGNALING_NETINFO_NAT_STATUS_UNKNOWN};	// 
    // What pspnet_upnp's netinfo has beside the NAT type (FUN_000030b4): +0x10 how the mapped
    // port depends on the destination (0 not at all, 2 it does), +0x14 the NAT keeps a
    // socket's own port, +0x18 the step from one mapping to the next.
    std::atomic<u8>  natMappingType{0};
    std::atomic<bool> natPreserved{false};
    std::atomic<int> natDelta{0};
    std::atomic<u8>  upnpStatus{SCE_NP_SIGNALING_NETINFO_UPNP_STATUS_INVALID};	// 
	std::atomic<u8>  npportStatus{SCE_NP_SIGNALING_NETINFO_NPPORT_STATUS_OPEN};	// 
    std::atomic<u64> latency{0};												// 
};

struct ApctlHandler {
	u32 entryPoint;
	u32 argument;
};

struct ApctlArgs {
	u32_le data[5]; // OldState, NewState, Event, Error, ArgsAddr
};

class PointerWrap;

class AfterApctlMipsCall : public PSPAction {
public:
	AfterApctlMipsCall() {}
	static PSPAction* Create() { return new AfterApctlMipsCall(); }
	void DoState(PointerWrap& p) override;
	void run(MipsCall& call) override;
	void SetData(int HandlerID, int OldState, int NewState, int Event, int Error, u32_le ArgsAddr);

private:
	int handlerID = -1;
	int oldState = 0;
	int newState = 0;
	int event = 0;
	int error = 0;
	u32_le argsAddr = 0;
};

extern bool g_netInited;
extern bool g_netApctlInited;
extern u32 netApctlState;
extern SceNetApctlInfoInternal netApctlInfo;
extern NetApctlInfo netInfo;
extern const char * const defaultNetConfigName;
extern const char * const defaultNetSSID;

// Resolves the DNS servers a net config reports: the config's explicit override
// when set, otherwise AutoDNS / the manual config setting (the infra json can
// arrive after config generation, so this is evaluated at read time).
// Both outputs must hold APCTL_IPADDR_MAXLEN bytes.
struct NetApctlConfig;
void NetApctl_ResolveDNS(const NetApctlConfig *conf, char *primaryOut, char *secondaryOut);

extern u32 SceNetUpnpThreadHackAddr;
extern u32_le SceNetUpnpThreadCode[3];
extern SceUID SceNetUpnpThreadID;

void Register_sceNet();
void Register_sceNetApctl();
void Register_sceWlanDrv();
void Register_sceNetUpnp();
void Register_sceNetIfhandle();

void __NetInit();
void __NetShutdown();
void __NetDoState(PointerWrap &p);

int NetApctl_GetState();

bool __NetApctlConnected();

int sceNetApctlConnect(int connIndex);

// Are we connected - for the purpose of disabling speed consoles and savestates etc.
bool IsNetworkConnected();

// Kicks off a fetch of the json download, unless it's cached and new enough.
void StartInfraJsonDownload();
// Polls the fetch, if returns true, jsonOutput should be looked at. If it's empty, something went very wrong as we fallback on the asset file.
bool PollInfraJsonDownload(std::string *jsonOutput);
bool LoadAutoDNS(std::string_view json);
void DeleteAutoDNSCacheFile();
std::string ProcessHostnameWithInfraDNS(const std::string &hostname);

// These return false if allowed to be consistent with the similar function for achievements.
bool NetworkWarnUserIfOnlineAndCantSavestate();
bool NetworkWarnUserIfOnlineAndCantSpeed();

bool NetworkAllowSaveState();
bool NetworkAllowSpeedControl();

enum class InfraGameState {
	Unknown,
	Working,
	NotWorking,
};

enum NETINTR_BIT : u32
{
	NETINTR_BIT_ETH_ATTACH = 0x01,
	NETINTR_BIT_ETH_DETACH = 0x02,
	NETINTR_BIT_RX = 0x04,
	NETINTR_BIT_IF_SERVICE = 0x08,
	NETINTR_BIT_ALT_ATTACH = 0x20,
	NETINTR_BIT_ALT_DETACH = 0x40,
	NETINTR_BIT_SHUTDOWN = 0x80000000, // Emulator-only; Exit the thread loop cleanly
	NETINTR_BIT_QUIT = 0xFFFFFFFF,
};

enum CALLOUT_BIT : u32
{
	CALLOUT_BIT_KICK = 0x01,
	CALLOUT_BIT_SHUTDOWN = 0x80000000,
	CALLOUT_BIT_QUIT = 0xFFFFFFFF,
};

// Loaded an interpreted for a specific game from the JSON - doesn't represent the entire JSON.
struct InfraDNSConfig {
	bool loaded;
	std::string gameName;
	std::string dns;
	std::string dyn_dns;
	InfraGameState state;
	std::map<std::string, std::string> fixedDNS;
	int score;
	std::string comment;

	std::string revivalTeam;
	std::string revivalTeamURL;

	// PPSSPP can suggest other version of the game if one is known not to work.
	std::vector<std::string> workingIDs;

	bool connectAdHocForGrouping;

	std::string ToString() const;
};

const InfraDNSConfig &GetInfraDNSConfig();
int sceNetFreeThreadinfo(SceUID thid);

int sceNetApctlConnect(int connIndex);
int sceNetApctlDisconnect();
void __NetUpnpInit();
void __NetUpnpShutdown();
int sceNetUpnpTerm();