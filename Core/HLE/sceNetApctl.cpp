// TODO: move apctl here

#include "ppsspp_config.h"

#include <cstring>
#include <vector>

#if PPSSPP_PLATFORM(WINDOWS)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "Common/Data/Encoding/Utf8.h"
#if defined(_MSC_VER)
#pragma comment(lib, "iphlpapi.lib")
#endif
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
// getifaddrs first appeared in glibc 2.3. On Android it's officially supported
// since API 24 (same availability logic as getLocalIp in proAdhoc.cpp).
#if !PPSSPP_PLATFORM(SWITCH) && (defined(__APPLE__) || (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 3))) || (defined(__ANDROID_API__) && __ANDROID_API__ >= 24) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__))
#define PPSSPP_HAS_IFADDRS 1
#include <ifaddrs.h>
#include <net/if.h>
#elif defined(__ANDROID__)
// We build against API 21, so the declarations are missing, but bionic has had
// getifaddrs since API 24: look it up at runtime.
#define PPSSPP_HAS_IFADDRS 1
#define PPSSPP_IFADDRS_DLSYM 1
#include <dlfcn.h>
#include <ifaddrs.h>
#include <net/if.h>
#endif
#endif

#include <algorithm>

#include "Common/Log.h"
#include "Common/StringUtils.h"
#include "Common/File/FileUtil.h"
#include "Common/File/Path.h"
#include "Core/Config.h"
#include "Core/HLE/proAdhoc.h"   // getLocalIp for the fallback config
#include "Core/HLE/sceNet.h"     // defaultNetConfigName / defaultNetSSID
#include "Core/HLE/sceNetApctl.h"

const char *ApctlStateToString(int apctlState) {
	switch (apctlState) {
	case PSP_NET_APCTL_STATE_DISCONNECTED: return "DISCONNECTED";
	case PSP_NET_APCTL_STATE_SCANNING: return "SCANNING";
	case PSP_NET_APCTL_STATE_JOINING: return "JOINING";
	case PSP_NET_APCTL_STATE_GETTING_IP: return "GETTING_IP";
	case PSP_NET_APCTL_STATE_GOT_IP: return "GOT_IP";
	case PSP_NET_APCTL_STATE_EAP_AUTH: return "EAP_AUTH";
	case PSP_NET_APCTL_STATE_KEY_EXCHANGE: return "KEY_EXCHANGE";
	default: return "N/A";
	}
}

// The generated config list (see NetApctlGenerateConfigs). Session-only state:
// regenerated on every sceNetApctlInit, never persisted.
static std::vector<NetApctlConfig> g_apctlConfigs;

// One config per usable (up, IPv4, non-loopback) host adapter.
static void EnumerateHostAdapters(std::vector<NetApctlConfig> *out) {
#if PPSSPP_PLATFORM(WINDOWS)
	ULONG bufLen = 16 * 1024;
	std::vector<u8> buffer(bufLen);
	PIP_ADAPTER_ADDRESSES addresses = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
	ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
	ULONG ret = GetAdaptersAddresses(AF_INET, flags, nullptr, addresses, &bufLen);
	if (ret == ERROR_BUFFER_OVERFLOW) {
		buffer.resize(bufLen);
		addresses = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
		ret = GetAdaptersAddresses(AF_INET, flags, nullptr, addresses, &bufLen);
	}
	if (ret != NO_ERROR) {
		WARN_LOG(Log::sceNet, "GetAdaptersAddresses failed: %lu", ret);
		return;
	}

	for (PIP_ADAPTER_ADDRESSES aa = addresses; aa; aa = aa->Next) {
		if (aa->OperStatus != IfOperStatusUp || aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
			continue;
		for (PIP_ADAPTER_UNICAST_ADDRESS ua = aa->FirstUnicastAddress; ua; ua = ua->Next) {
			if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET)
				continue;
			NetApctlConfig conf;
			conf.adapterId = aa->AdapterName;  // stable GUID string
			conf.cnf_name = aa->FriendlyName ? ConvertWStringToUTF8(aa->FriendlyName) : conf.adapterId;
			conf.rawIp = reinterpret_cast<sockaddr_in *>(ua->Address.lpSockaddr)->sin_addr.s_addr;
			if (ua->OnLinkPrefixLength > 0 && ua->OnLinkPrefixLength <= 32)
				conf.rawNetmask = htonl(0xFFFFFFFFu << (32 - ua->OnLinkPrefixLength));
			if (aa->FirstGatewayAddress && aa->FirstGatewayAddress->Address.lpSockaddr &&
				aa->FirstGatewayAddress->Address.lpSockaddr->sa_family == AF_INET) {
				conf.rawGateway = reinterpret_cast<sockaddr_in *>(aa->FirstGatewayAddress->Address.lpSockaddr)->sin_addr.s_addr;
			}
			for (PIP_ADAPTER_DNS_SERVER_ADDRESS dns = aa->FirstDnsServerAddress; dns; dns = dns->Next) {
				if (!dns->Address.lpSockaddr || dns->Address.lpSockaddr->sa_family != AF_INET)
					continue;
				char str[INET_ADDRSTRLEN]{};
				inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in *>(dns->Address.lpSockaddr)->sin_addr, str, sizeof(str));
				if (conf.hostPrimaryDns.empty())
					conf.hostPrimaryDns = str;
				else if (conf.hostSecondaryDns.empty())
					conf.hostSecondaryDns = str;
			}
			if (conf.rawIp != 0)
				out->push_back(std::move(conf));
			break;  // first IPv4 unicast address per adapter is enough
		}
	}
#elif defined(PPSSPP_HAS_IFADDRS)
	struct ifaddrs *ifAddrStruct = nullptr;
#ifdef PPSSPP_IFADDRS_DLSYM
	typedef int (*GetIfAddrsFunc)(struct ifaddrs **);
	typedef void (*FreeIfAddrsFunc)(struct ifaddrs *);
	static const GetIfAddrsFunc getifaddrsFunc = (GetIfAddrsFunc)dlsym(RTLD_DEFAULT, "getifaddrs");
	static const FreeIfAddrsFunc freeifaddrsFunc = (FreeIfAddrsFunc)dlsym(RTLD_DEFAULT, "freeifaddrs");
	if (!getifaddrsFunc || !freeifaddrsFunc)
		return;  // Older than Android 7: the fallback config carries us.
#else
	int (*getifaddrsFunc)(struct ifaddrs **) = &getifaddrs;
	void (*freeifaddrsFunc)(struct ifaddrs *) = &freeifaddrs;
#endif
	if (getifaddrsFunc(&ifAddrStruct) != 0 || !ifAddrStruct)
		return;

	for (struct ifaddrs *ifa = ifAddrStruct; ifa; ifa = ifa->ifa_next) {
		if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
			continue;
		if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
			continue;
		NetApctlConfig conf;
		conf.adapterId = ifa->ifa_name ? ifa->ifa_name : "";
		conf.cnf_name = conf.adapterId;
		conf.rawIp = reinterpret_cast<sockaddr_in *>(ifa->ifa_addr)->sin_addr.s_addr;
		if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET)
			conf.rawNetmask = reinterpret_cast<sockaddr_in *>(ifa->ifa_netmask)->sin_addr.s_addr;
		// Gateway isn't available through getifaddrs - fabricated when reported.
		if (conf.rawIp != 0 && !conf.adapterId.empty())
			out->push_back(std::move(conf));
	}
	freeifaddrsFunc(ifAddrStruct);

	// DNS servers are system-wide here: the first two IPv4 nameservers.
	std::string resolvConf;
	std::string dns[2];
	if (File::ReadSysTextFileToString(Path("/etc/resolv.conf"), &resolvConf)) {
		std::vector<std::string> lines;
		SplitString(resolvConf, '\n', lines, true);
		int count = 0;
		for (const std::string &line : lines) {
			std::vector<std::string> parts;
			SplitString(line, ' ', parts, true);
			in_addr addr;
			if (count < 2 && parts.size() >= 2 && parts[0] == "nameserver" && inet_pton(AF_INET, parts[1].c_str(), &addr) == 1)
				dns[count++] = parts[1];
		}
	}
	for (NetApctlConfig &conf : *out) {
		conf.hostPrimaryDns = dns[0];
		conf.hostSecondaryDns = dns[1];
	}
#else
	// No adapter enumeration on this platform - the fallback config carries us.
#endif
}

// The local address the host would use to reach the Internet: the source address its routing
// picks for an outside destination. Connecting a UDP socket sends nothing; it only makes the
// host choose the route. 0 when the host has no route.
static u32 HostDefaultRouteAddress() {
	const SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (sock == INVALID_SOCKET) {
		return 0;
	}
	sockaddr_in outside{};
	outside.sin_family = AF_INET;
	outside.sin_port = htons(53);
	inet_pton(AF_INET, "8.8.8.8", &outside.sin_addr);
	u32 addr = 0;
	if (connect(sock, (const sockaddr *)&outside, sizeof(outside)) == 0) {
		sockaddr_in name{};
		socklen_t nameLen = sizeof(name);
		if (getsockname(sock, (sockaddr *)&name, &nameLen) == 0) {
			addr = name.sin_addr.s_addr;
		}
	}
	closesocket(sock);
	if ((ntohl(addr) >> 24) == 127) {
		addr = 0;
	}
	return addr;
}

std::vector<NetApctlConfig> NetApctlEnumerateHostConfigs() {
	std::vector<NetApctlConfig> configs;
	EnumerateHostAdapters(&configs);

	// Auto is the first entry, so the first entry has to be the adapter the host really sends
	// Internet traffic through. The order adapters are listed in says nothing about that: a
	// phone lists a VPN app's tunnel (tun0) beside Wi-Fi, and on mobile data its real interface
	// may not be listed at all. Ask the host's routing, and make an entry for its answer if no
	// listed adapter has that address.
	const u32 routeAddr = HostDefaultRouteAddress();
	if (routeAddr != 0) {
		auto iter = std::find_if(configs.begin(), configs.end(), [&](const NetApctlConfig &conf) { return conf.rawIp == routeAddr; });
		if (iter == configs.end()) {
			NetApctlConfig conf;
			conf.cnf_name = "Default route";
			conf.adapterId = NET_ADAPTER_DEFAULT_ROUTE;
			conf.rawIp = routeAddr;
			conf.rawNetmask = htonl(0xFFFFFF00u);  // unknown, as for the legacy fallback below
			if (!configs.empty()) {
				conf.hostPrimaryDns = configs[0].hostPrimaryDns;
				conf.hostSecondaryDns = configs[0].hostSecondaryDns;
			}
			INFO_LOG(Log::sceNet, "No listed adapter has the host's route address %s: adding it as 'Default route'", ip2str(routeAddr).c_str());
			configs.insert(configs.begin(), std::move(conf));
		} else if (iter != configs.begin()) {
			std::rotate(configs.begin(), iter, iter + 1);
		}
	}

	if (configs.empty()) {
		// No usable adapter found (or no enumeration on this platform): a single
		// legacy config so nothing regresses - name/ssid as before, addressing
		// from the old getLocalIp guesswork.
		NetApctlConfig conf;
		conf.cnf_name = std::string(defaultNetConfigName) + "1";
		conf.ssid = defaultNetSSID;
		sockaddr_in localAddr{};
		if (getLocalIp(&localAddr) == 0)
			conf.rawIp = localAddr.sin_addr.s_addr;
		conf.rawNetmask = htonl(0xFFFFFF00u);  // 255.255.255.0
		configs.push_back(std::move(conf));
	}

	for (size_t i = 0; i < configs.size(); i++) {
		NetApctlConfig &conf = configs[i];
		conf.device = (int)i;  // the adapter selector, netparam "device" slot
		if (conf.ssid.empty())
			conf.ssid = conf.cnf_name;
		if (conf.ssid.length() >= APCTL_SSID_MAXLEN)
			conf.ssid.resize(APCTL_SSID_MAXLEN - 1);
		conf.ip_address = ip2str(conf.rawIp);
		conf.netmask = ip2str(conf.rawNetmask);
		u32 gateway = conf.rawGateway;
		if (gateway == 0 && conf.rawIp != 0) {
			// Fabricate the conventional .1 on the local subnet, like the old
			// NetApctl_InitInfo did.
			gateway = conf.rawIp;
			((u8 *)&gateway)[3] = 1;
		}
		conf.default_route = ip2str(gateway);
		// primary_dns/secondary_dns stay empty: resolved from AutoDNS/config at
		// read time, since the infra json may not have arrived yet at Init.

		DEBUG_LOG(Log::sceNet, "Host adapter %d: '%s' (adapter '%s', ip %s, mask %s, gw %s)",
			(int)i + 1, conf.cnf_name.c_str(), conf.adapterId.c_str(),
			conf.ip_address.c_str(), conf.netmask.c_str(), conf.default_route.c_str());
	}
	return configs;
}

const char *const NET_ADAPTER_DEFAULT_ROUTE = "default-route";

// Takes the adapter's current address, mask and router into a saved connection. True if any
// of them changed.
static bool RenewAddressFromAdapter(const NetApctlConfig &adapter, NetConnectionConfig *saved) {
	u32 gateway = adapter.rawGateway;
	if (gateway == 0 && adapter.rawIp != 0) {
		// Same .1 guess as NetApctlEnumerateHostConfigs.
		gateway = adapter.rawIp;
		((u8 *)&gateway)[3] = 1;
	}
	// Unmasked: these are parsed back.
	const std::string ip = ip2str(adapter.rawIp, false);
	const std::string netmask = ip2str(adapter.rawNetmask, false);
	const std::string route = ip2str(gateway, false);
	if (saved->ip_address == ip && saved->netmask == netmask && saved->default_route == route) {
		return false;
	}
	saved->ip_address = ip;
	saved->netmask = netmask;
	saved->default_route = route;
	return true;
}

void NetApctlSetConnectionAdapter(const NetApctlConfig &host, NetConnectionConfig *conn) {
	conn->adapter = host.adapterId;
	RenewAddressFromAdapter(host, conn);
	if (host.adapterId == NET_ADAPTER_DEFAULT_ROUTE) {
		conn->how_to_set_ip = 1;
	}
}

void NetApctlDeleteSavedConnection(int index) {
	if (index < 0 || index >= (int)g_Config.vNetConnections.size()) {
		return;
	}
	g_Config.vNetConnections.erase(g_Config.vNetConnections.begin() + index);
	// Keep the latest id on the same connection, or clear it.
	if (g_Config.iNetConfigLatest == index + 1) {
		g_Config.iNetConfigLatest = 0;
	} else if (g_Config.iNetConfigLatest > index + 1) {
		g_Config.iNetConfigLatest--;
	}
}

std::string NetApctlDisplayAddress(const std::string &address) {
	u32 addr = 0;
	if (inet_pton(AF_INET, address.c_str(), &addr) != 1) {
		return address;
	}
	return ip2str(addr, true);
}

void NetApctlGenerateConfigs() {
	const std::vector<NetApctlConfig> host = NetApctlEnumerateHostConfigs();  // never empty
	std::vector<NetApctlConfig> configs;
	if (g_Config.vNetConnections.empty()) {
		// Nothing saved: one unsaved entry from the Auto pick, so games can still connect.
		configs.push_back(host[0]);
	}
	bool savedChanged = false;
	for (NetConnectionConfig &saved : g_Config.vNetConnections) {
		const NetApctlConfig *pick = &host[0];
		bool missing = false;

		// DHCP: the address is the one the connection's own adapter has now, and only that
		// adapter's. If the adapter is not there (a VPN can hide it), the last address stays
		// and the connection fails; another adapter's address is never taken.
		const bool dhcp = saved.how_to_set_ip != 1 && saved.adapter != NET_ADAPTER_DEFAULT_ROUTE;
		if (dhcp) {
			auto iter = host.end();
			if (!saved.adapter.empty()) {
				iter = std::find_if(host.begin(), host.end(), [&](const NetApctlConfig &conf) { return conf.adapterId == saved.adapter; });
			} else {
				// Saved with the adapter left on Auto: it is the adapter that has the saved
				// address, from now on.
				u32 lastIp = 0;
				if (inet_pton(AF_INET, saved.ip_address.c_str(), &lastIp) == 1 && lastIp != 0) {
					iter = std::find_if(host.begin(), host.end(), [&](const NetApctlConfig &conf) { return conf.rawIp == lastIp; });
				}
				if (iter != host.end() && !iter->adapterId.empty() && iter->adapterId != NET_ADAPTER_DEFAULT_ROUTE) {
					saved.adapter = iter->adapterId;
					savedChanged = true;
				}
			}
			if (iter != host.end()) {
				pick = &*iter;
				if (RenewAddressFromAdapter(*iter, &saved)) {
					INFO_LOG(Log::sceNet, "Net config '%s': adapter '%s' now has %s", saved.cnf_name.c_str(), iter->adapterId.c_str(), saved.ip_address.c_str());
					savedChanged = true;
				}
			} else {
				missing = true;
				WARN_LOG(Log::sceNet, "Net config '%s': its adapter '%s' was not found, keeping its last address %s", saved.cnf_name.c_str(), saved.adapter.c_str(), saved.ip_address.c_str());
			}
		}

		// Static: the address, mask and router are the ones stored, never re-read from the
		// host. The host is only asked which adapter has that address now. If none does, the
		// connection is not usable until it is edited or a new one is made.
		u32 savedIp = 0, savedMask = 0, savedGateway = 0;
		const bool hasAddress = inet_pton(AF_INET, saved.ip_address.c_str(), &savedIp) == 1 && savedIp != 0;
		inet_pton(AF_INET, saved.netmask.c_str(), &savedMask);
		inet_pton(AF_INET, saved.default_route.c_str(), &savedGateway);

		if (dhcp) {
			// Settled above.
		} else if (hasAddress) {
			auto iter = std::find_if(host.begin(), host.end(), [&](const NetApctlConfig &conf) { return conf.rawIp == savedIp; });
			if (iter != host.end()) {
				pick = &*iter;
			} else {
				missing = true;
				WARN_LOG(Log::sceNet, "Net config '%s': this device has no adapter with its address %s", saved.cnf_name.c_str(), saved.ip_address.c_str());
			}
		} else {
			// Saved by a build that left the address to the adapter. Taken from it this once.
			if (!saved.adapter.empty()) {
				auto iter = std::find_if(host.begin(), host.end(), [&](const NetApctlConfig &conf) { return conf.adapterId == saved.adapter; });
				if (iter != host.end()) {
					pick = &*iter;
				} else {
					missing = true;
				}
			}
			WARN_LOG(Log::sceNet, "Net config '%s' has no address saved: using adapter '%s' for now. Edit it to fix its address.", saved.cnf_name.c_str(), pick->adapterId.c_str());
		}
		NetApctlConfig conf = *pick;
		conf.hostMissing = missing;
		if (hasAddress) {
			conf.rawIp = savedIp;
			conf.rawNetmask = savedMask;
			conf.rawGateway = savedGateway;
			conf.ip_address = saved.ip_address;
			conf.netmask = saved.netmask;
			conf.default_route = saved.default_route;
		}
		// What the game is told about how the address was set (DHCP or fixed). It changes
		// nothing here.
		conf.how_to_set_ip = saved.how_to_set_ip == 1 ? 1 : 0;
		conf.cnf_name = saved.cnf_name;
		conf.ssid = saved.ssid;
		if (conf.ssid.length() >= APCTL_SSID_MAXLEN)
			conf.ssid.resize(APCTL_SSID_MAXLEN - 1);
		conf.auth_proto = saved.auth_proto;
		conf.wep_key = saved.wep_key;
		conf.wpa_key = saved.wpa_key;
		// Empty keeps the automatic DNS (resolved at read time).
		conf.primary_dns = saved.primary_dns;
		conf.secondary_dns = saved.secondary_dns;
		conf.http_proxy_flag = saved.http_proxy_flag;
		conf.http_proxy_server = saved.http_proxy_server;
		conf.http_proxy_port = saved.http_proxy_port;
		configs.push_back(std::move(conf));
	}

	for (size_t i = 0; i < configs.size(); i++) {
		const NetApctlConfig &conf = configs[i];
		INFO_LOG(Log::sceNet, "Net config %d: '%s' (adapter '%s', ip %s, mask %s, gw %s, dns '%s'/'%s')",
			(int)i + 1, conf.cnf_name.c_str(), conf.adapterId.c_str(), conf.ip_address.c_str(), conf.netmask.c_str(),
			conf.default_route.c_str(), conf.primary_dns.c_str(), conf.secondary_dns.c_str());
	}
	g_apctlConfigs = std::move(configs);
	if (savedChanged) {
		g_Config.Save("NetApctlGenerateConfigs");
	}
}

int NetApctlConfCount() {
	return (int)g_apctlConfigs.size();
}

const NetApctlConfig *NetApctlGetConf(int confId) {
	if (confId == 0) {
		// "latest", else the first.
		const int latest = NetApctlGetLatestConf();
		confId = latest >= 1 && latest <= (int)g_apctlConfigs.size() ? latest : 1;
	}
	if (confId < 1 || confId > (int)g_apctlConfigs.size())
		return nullptr;
	return &g_apctlConfigs[confId - 1];
}

void NetApctlSetLatestConf(int confId) {
	if (g_Config.iNetConfigLatest != confId) {
		g_Config.iNetConfigLatest = confId;
		g_Config.Save("NetApctlSetLatestConf");
	}
}

int NetApctlGetLatestConf() {
	return g_Config.iNetConfigLatest;
}

void NetApctlSetAutoConnect(bool on, const char *reason) {
	if (g_Config.bNetAutoConnect != on) {
		INFO_LOG(Log::sceNet, "Netconf auto-connect %s: %s", on ? "on" : "off", reason);
		g_Config.bNetAutoConnect = on;
		g_Config.Save("NetApctlSetAutoConnect");
	}
}

const char *NetApctlConfProblem(const NetApctlConfig &conf) {
	if (conf.hostMissing)
		return "adapter missing";
	if (conf.rawIp == 0)
		return "no IPv4 address";
	return nullptr;
}
