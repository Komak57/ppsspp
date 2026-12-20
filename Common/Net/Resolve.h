#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct addrinfo;
struct sockaddr;

namespace net {

// All platforms should call these on process start and end.
void Init();
void Shutdown();

// Whether we have a working HTTPS backend. False if PPSSPP was built without one, and on
// Linux also if libcurl couldn't be loaded at runtime. Safe to call before Init().
// Platform ports should factor this into SYSPROP_SUPPORTS_HTTPS.
bool HTTPSAvailable();

enum class DNSType {
	ANY = 0,
	IPV4 = 1,
	IPV6 = 2,
};

inline const char* DNSTypeAsString(net::DNSType type) {
	switch (type) {
	case net::DNSType::IPV4:
		return "IPV4";
	case net::DNSType::IPV6:
		return "IPV6";
	case net::DNSType::ANY:
		return "ANY";
	default:
		return "N/A";
	}
}
// This checks whether a TCP connection to host : port can be established within a given timeout.
// It does this by attempting a new, non - blocking TCP connect() and waiting for it to succeed or time out.
// The socket is closed immediately after the check.
// It does not inspect or detect existing connections from other applications; it only tests reachability by making its own connection attempt.
// bindAddr: the local IPv4 address (network order) to connect from, 0 for the host's choice.
bool HostPortExists(const std::string &host, int port, int timeout_ms, uint32_t bindAddr = 0);

// Uses OS getaddrinfo to resolve an address. Blocking.
bool DNSResolve(const std::string &host, const std::string &service, addrinfo **res, std::string &error, DNSType type = DNSType::ANY);
// Call this when you're done using the result of DNSResolve.
void DNSResolveFree(addrinfo *res);

// Uses tricks like getifaddrs to get a list of local IPv4 addresses. Returns false on failure, true on success (even if the list is empty).
bool GetLocalIP4List(std::vector<std::string>& IP4s);

// IP address parser.
int inet_pton(int af, const char* src, void* dst);

// Does a DNS lookup without involving the OS, so you can ask any DNS server you want, instead of
// just the one configured in the OS. Also blocking, currently.
// NOTE: This contains an internal cache that cannot be invalidated currently. TODO: At least add a timeout,
// although a process restart will clear it up anyway so maybe not that important...
// bindAddr: the local IPv4 address (network order) to ask from, 0 for the outbound address.
bool DirectDNSLookupIPV4(const char *dnsServer, const char *host, uint32_t *ipv4_addr, uint32_t bindAddr = 0);

// The local IPv4 address (network order) every outgoing socket binds to before it connects or
// sends, so traffic leaves by the chosen network and not by whichever the host prefers. 0 (the
// start-up value) leaves sockets unbound. Set while a network configuration is connected.
void SetOutboundBindAddress(uint32_t addr);
uint32_t GetOutboundBindAddress();
// Binds sock (port 0) for a connection to dest. Nothing to do, and true, when no address is
// set, dest is not IPv4, or dest is this machine. False when the host refuses the bind.
bool BindOutbound(intptr_t sock, const sockaddr *dest);

}  // namespace net
