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

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>

#include "Common/Data/Format/JSONReader.h"
#include "Common/Data/Text/I18n.h"
#include "Common/File/FileUtil.h"
#include "Common/File/VFS/VFS.h"
#include "Common/Log.h"
#include "Common/Net/Resolve.h"
#include "Common/Net/SocketCompat.h"
#include "Common/StringUtils.h"
#include "Common/System/Request.h"
#include "Common/System/System.h"
#include "Common/TimeUtil.h"
#include "Common/UI/PopupScreens.h"
#include "Common/UI/ScreenManager.h"
#include "Common/UI/ScrollView.h"
#include "Core/Config.h"
#include "Core/HLE/sceNet.h"
#include "Core/HLE/sceNetApctl.h"
#include "Core/System.h"
#include "Core/Util/PortManager.h"
#include "UI/NetConnectionsScreen.h"

// RPCN's ports: TCP for the login connection (see NpCreateAuthAgent), UDP for
// the signaling keep-alive (SCE_RPCN_PORT in Core/Net/NPAgent.h).
static const int RPCN_TCP_PORT = 31313;
static const u16 RPCN_SIGNALING_PORT = 3657;
// The UDP port a game's P2P traffic and its keep-alive to the server leave from.
static const u16 RPCN_P2P_PORT = 3658;

// Security choice index <-> OFW auth_proto. WEP is stored as 1; the OFW also
// uses 2 for WEP (presumably the other key length).
static const int securityAuthProto[] = { 0, 1, 3, 4 };

static int AuthProtoToSecurity(int authProto) {
	switch (authProto) {
	case 1:
	case 2:
		return 1;
	case 3: return 2;
	case 4: return 3;
	default: return 0;
	}
}

static bool IsValidIPv4(const std::string &str) {
	unsigned int a, b, c, d;
	char trailing;
	if (sscanf(str.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &trailing) != 4) {
		return false;
	}
	return a <= 255 && b <= 255 && c <= 255 && d <= 255;
}

// addr is in network byte order, like NetApctlConfig's raw fields.
static std::string FormatIPv4(u32 addr) {
	const u8 *b = (const u8 *)&addr;
	return StringFromFormat("%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static u32 ParseIPv4(const std::string &str) {
	unsigned int a = 0, b = 0, c = 0, d = 0;
	sscanf(str.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d);
	u32 addr;
	u8 *bytes = (u8 *)&addr;
	bytes[0] = (u8)a;
	bytes[1] = (u8)b;
	bytes[2] = (u8)c;
	bytes[3] = (u8)d;
	return addr;
}

// The adapter the Auto path uses: NetApctlGetConf(0) falls back to the first config.
static const NetApctlConfig *AutoHostConfig(const std::vector<NetApctlConfig> &configs) {
	return configs.empty() ? nullptr : &configs[0];
}

static const NetApctlConfig *FindHostConfig(const std::vector<NetApctlConfig> &configs, const std::string &adapter) {
	if (adapter.empty()) {
		return AutoHostConfig(configs);
	}
	for (const auto &conf : configs) {
		if (conf.adapterId == adapter) {
			return &conf;
		}
	}
	return nullptr;
}

// Pre-configured public DNS servers: PS Rewired from infra-dns.json's default,
// then dns-servers.json (same shape as adhoc-servers.json). That list loads like
// infra-servers.json: the memstick copy, else the bundled asset (seeding the
// memstick copy), else the built-in list below.
static const char *g_builtinDnsServerListJson = R"json({
	"servers": [
		{ "name": "Google", "host": "8.8.8.8", "web": "https://developers.google.com/speed/public-dns" },
		{ "name": "Cloudflare", "host": "1.1.1.1", "web": "https://one.one.one.one/" }
	]
})json";

static bool ParseDnsServerListJSON(std::string_view json, std::vector<DnsServerListEntry> *out) {
	json::JsonReader reader(json.data(), json.length());
	if (!reader.ok() || !reader.root()) {
		return false;
	}
	const JsonNode *servers = reader.root().getArray("servers");
	if (!servers) {
		return false;
	}
	for (const JsonNode *iter : servers->value) {
		json::JsonGet server = iter->value;
		DnsServerListEntry entry;
		entry.name = server.getStringOr("name", "");
		entry.host = server.getStringOr("host", "");
		entry.web = server.getStringOr("web", "");
		entry.description = server.getStringOr("description", "");
		if (!entry.host.empty()) {
			out->push_back(entry);
		}
	}
	return true;
}

std::vector<DnsServerListEntry> GetDnsServerList() {
	std::vector<DnsServerListEntry> list;

	size_t size = 0;
	std::unique_ptr<uint8_t[]> infraDns(g_VFS.ReadFile("infra-dns.json", &size));
	if (infraDns) {
		json::JsonReader reader((const char *)infraDns.get(), size);
		const json::JsonGet def = reader.root().getDict("default");
		if (reader.ok() && def) {
			DnsServerListEntry entry;
			entry.host = def.getStringOr("dns", "");
			if (def.hasChild("revival_credits", JSON_OBJECT)) {
				const json::JsonGet credits = def.getDict("revival_credits");
				entry.name = credits.getStringOr("group", "");
				entry.web = credits.getStringOr("url", "");
			}
			if (entry.name.empty()) {
				entry.name = entry.host;
			}
			if (!entry.host.empty()) {
				list.push_back(entry);
			}
		}
	}

	const Path userPath = GetSysDirectory(DIRECTORY_SYSTEM) / "dns-servers.json";
	std::string userJson;
	if (File::ReadTextFileToString(userPath, &userJson)) {
		if (ParseDnsServerListJSON(userJson, &list)) {
			return list;
		}
		WARN_LOG(Log::sceNet, "Bad JSON in %s, falling back to the bundled list.", userPath.ToVisualString().c_str());
	}

	std::unique_ptr<uint8_t[]> asset(g_VFS.ReadFile("dns-servers.json", &size));
	std::string_view json;
	if (asset) {
		json = std::string_view((const char *)asset.get(), size);
	} else {
		WARN_LOG(Log::sceNet, "dns-servers.json asset missing, using the built-in list.");
		json = g_builtinDnsServerListJson;
	}
	if (ParseDnsServerListJSON(json, &list) && !File::Exists(userPath)) {
		File::WriteDataToFile(true, json.data(), json.size(), userPath);
	}
	return list;
}

// Overwrites the addressing fields with what the host adapter currently has.
static void FillFromHost(const NetApctlConfig &host, NetConnectionConfig *conf) {
	// From the raw values: the generated strings mask public addresses.
	conf->ip_address = FormatIPv4(host.rawIp);
	conf->netmask = FormatIPv4(host.rawNetmask);
	u32 gateway = host.rawGateway;
	if (gateway == 0 && host.rawIp != 0) {
		// Same .1 guess as NetApctlEnumerateHostConfigs.
		gateway = host.rawIp;
		((u8 *)&gateway)[3] = 1;
	}
	conf->default_route = FormatIPv4(gateway);
	conf->primary_dns = host.hostPrimaryDns;
	conf->secondary_dns = host.hostSecondaryDns;
	if (conf->primary_dns.empty() && conf->secondary_dns.empty()) {
		// The adapter reports no DNS (Android, for one): the first listed server, PS Rewired.
		std::vector<DnsServerListEntry> list = GetDnsServerList();
		if (!list.empty()) {
			conf->primary_dns = list[0].host;
		}
	}
}

NetConnectionConfig NetConnectionFromAdapter(const std::string &adapter) {
	NetConnectionConfig conf;
	std::vector<NetApctlConfig> configs = NetApctlEnumerateHostConfigs();
	const NetApctlConfig *host = FindHostConfig(configs, adapter);
	if (host) {
		// Auto is settled here: DHCP renews from this one adapter, by its id.
		conf.adapter = host->adapterId;
		conf.cnf_name = host->cnf_name;
		conf.ssid = host->ssid;
		// A route is not an adapter to renew from.
		conf.how_to_set_ip = host->adapterId == NET_ADAPTER_DEFAULT_ROUTE ? 1 : 0;
		FillFromHost(*host, &conf);
	}
	return conf;
}

struct NetConnectionTestState {
	std::mutex lock;
	bool done = false;

	// Inputs, captured on the UI thread.
	std::string adapter;
	bool manualIP = false;
	std::string ip;
	std::vector<std::string> dnsServers;  // Tried in order.
	std::string host;
	int port = RPCN_TCP_PORT;
	bool rpcn = false;

	// Results.
	bool adapterFound = false;
	std::string adapterName;
	u32 adapterIp = 0;
	bool ipOnHost = false;
	std::string serverIp;  // Empty if DNS failed.
	std::string dnsUsed;
	bool connected = false;
	int connectMs = 0;
	bool natReplied = false;
	u16 natLocalPort = 0;
	u32 natExternalAddr = 0;
	u16 natExternalPort = 0;
	int natRttMs = 0;
	// False when 3658 was taken (a game is running) and another port was tested.
	bool natOnSignalingPort = false;
	bool upnpEnabled = false;
	UPnPTestResult upnp;
};

// Sends RPCN's signaling keep-alive (1, user id, local address) from a temporary UDP socket on
// the configuration's adapter, on port 3658 as a game would (or any port when that is taken).
// The reply is 9 bytes (udp_server.rs): vport 0 (2 bytes), subset 0, then the address and port
// the server saw it from. The user id is 0: this isn't a signed-in
// session, and the server answers any well-formed ping.
static void ProbeRpcnSignaling(u32 serverAddr, NetConnectionTestState *state) {
	SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (sock == INVALID_SOCKET) {
		return;
	}
	sockaddr_in local{};
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = state->adapterIp;
	local.sin_port = htons(RPCN_P2P_PORT);
	bool onSignalingPort = true;
	if (bind(sock, (const sockaddr *)&local, sizeof(local)) != 0) {
		onSignalingPort = false;
		local.sin_port = 0;
		if (bind(sock, (const sockaddr *)&local, sizeof(local)) != 0) {
			closesocket(sock);
			return;
		}
	}
	state->natOnSignalingPort = onSignalingPort;
	sockaddr_in bound{};
	socklen_t boundLen = sizeof(bound);
	getsockname(sock, (sockaddr *)&bound, &boundLen);
	const u16 localPort = ntohs(bound.sin_port);

	u8 ping[13]{};
	ping[0] = 1;
	memcpy(&ping[9], &state->adapterIp, sizeof(u32));

	sockaddr_in server{};
	server.sin_family = AF_INET;
	server.sin_addr.s_addr = serverAddr;
	server.sin_port = htons(RPCN_SIGNALING_PORT);

	for (int attempt = 0; attempt < 3; attempt++) {
		const double start = time_now_d();
		if (sendto(sock, (const char *)ping, sizeof(ping), 0, (const sockaddr *)&server, sizeof(server)) < 0) {
			break;
		}
		fd_set readSet;
		FD_ZERO(&readSet);
		FD_SET(sock, &readSet);
		timeval timeout{ 1, 0 };
		if (select((int)sock + 1, &readSet, nullptr, nullptr, &timeout) <= 0) {
			continue;
		}
		u8 reply[64];
		sockaddr_in from{};
		socklen_t fromLen = sizeof(from);
		const int received = (int)recvfrom(sock, (char *)reply, sizeof(reply), 0, (sockaddr *)&from, &fromLen);
		if (received == 9 && from.sin_addr.s_addr == serverAddr && reply[0] == 0 && reply[1] == 0 && reply[2] == 0) {
			// Address, then port, both in network order.
			u16 port;
			memcpy(&state->natExternalAddr, &reply[3], sizeof(u32));
			memcpy(&port, &reply[7], sizeof(port));
			state->natExternalPort = ntohs(port);
			state->natLocalPort = localPort;
			state->natRttMs = (int)((time_now_d() - start) * 1000.0);
			state->natReplied = true;
			break;
		}
	}
	closesocket(sock);
}

static void RunNetConnectionTest(std::shared_ptr<NetConnectionTestState> state) {
	std::vector<NetApctlConfig> configs = NetApctlEnumerateHostConfigs();
	const NetApctlConfig *adapter = FindHostConfig(configs, state->adapter);
	bool ipOnHost = false;
	for (const auto &conf : configs) {
		if (FormatIPv4(conf.rawIp) == state->ip) {
			ipOnHost = true;
		}
	}
	{
		std::lock_guard<std::mutex> guard(state->lock);
		state->adapterFound = adapter && adapter->rawIp != 0;
		if (adapter) {
			state->adapterName = adapter->cnf_name;
			state->adapterIp = adapter->rawIp;
		}
		state->ipOnHost = ipOnHost;
	}

	// Only the configured DNS servers and the selected infra server are contacted.
	std::string serverIp;
	std::string dnsUsed;
	if (IsValidIPv4(state->host)) {
		serverIp = state->host;
	} else if (!state->host.empty()) {
		for (const std::string &dns : state->dnsServers) {
			uint32_t addr = 0;
			dnsUsed = dns;
			if (net::DirectDNSLookupIPV4(dns.c_str(), state->host.c_str(), &addr, state->adapterIp)) {
				serverIp = FormatIPv4(addr);
				break;
			}
		}
	}

	bool connected = false;
	int connectMs = 0;
	if (!serverIp.empty()) {
		const double start = time_now_d();
		connected = net::HostPortExists(serverIp, state->port, 5000, state->adapterIp);
		connectMs = (int)((time_now_d() - start) * 1000.0);
	}

	if (!serverIp.empty() && state->rpcn && state->adapterIp != 0) {
		ProbeRpcnSignaling(ParseIPv4(serverIp), state.get());
	}
	// Also with the setting off: the test says whether turning it on would work.
	UPnPTestResult upnp;
	if (state->adapterIp != 0) {
		upnp = UPnP_TestPort(state->adapterIp, IP_PROTOCOL_UDP, RPCN_P2P_PORT);
	}

	std::lock_guard<std::mutex> guard(state->lock);
	state->serverIp = serverIp;
	state->dnsUsed = dnsUsed;
	state->connected = connected;
	state->connectMs = connectMs;
	state->upnp = upnp;
	state->done = true;
}

NetConnectionsScreen::NetConnectionsScreen(std::string_view title)
	: UI::PopupScreen(title, T(I18NCat::DIALOG, "Back")) {}

void NetConnectionsScreen::CreatePopupContents(UI::ViewGroup *parent) {
	using namespace UI;
	auto di = GetI18NCategory(I18NCat::DIALOG);

	Choice *newConnection = parent->Add(new Choice(di->T("New Connection"), ImageID("I_PLUS")));
	newConnection->SetEnabled((int)g_Config.vNetConnections.size() < MAX_NET_CONNECTIONS);
	newConnection->OnClick.Add([this](UI::EventParams &e) {
		// First the adapter; the editor opens from dialogFinished once the picker is gone.
		auto n = GetI18NCategory(I18NCat::NETWORKING);
		screenManager()->push(new NetAdapterPickerScreen(n->T("Network adapter"), [this](const std::string &adapter) {
			adapterPicked_ = true;
			pickedAdapter_ = adapter;
		}));
	});

	parent->Add(new Spacer(5.0f));

	ScrollView *scrollView = parent->Add(new ScrollView(ORIENT_VERTICAL, new LinearLayoutParams(1.0f)));
	LinearLayout *list = scrollView->Add(new LinearLayout(ORIENT_VERTICAL, new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT)));
	list->SetSpacing(5.0f);

	for (int i = 0; i < (int)g_Config.vNetConnections.size(); i++) {
		const NetConnectionConfig &conn = g_Config.vNetConnections[i];
		LinearLayout *row = list->Add(new LinearLayout(ORIENT_HORIZONTAL, new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT)));
		row->SetSpacing(5.0f);

		Choice *edit = row->Add(new ChoiceWithFixedValueDisplay(conn.ssid, conn.cnf_name, new LinearLayoutParams(1.0f)));
		edit->OnClick.Add([this, i](UI::EventParams &e) {
			auto n = GetI18NCategory(I18NCat::NETWORKING);
			if (i < (int)g_Config.vNetConnections.size()) {
				screenManager()->push(new NetConnectionEditScreen(i, g_Config.vNetConnections[i], n->T("Edit connection")));
			}
		});

		Choice *deleteButton = row->Add(new Choice(ImageID("I_TRASHCAN"), new LinearLayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity::G_VCENTER, Margins(0, 0, 5, 0))));
		deleteButton->OnClick.Add([this, i, name = conn.cnf_name](UI::EventParams &e) {
			auto di = GetI18NCategory(I18NCat::DIALOG);
			const std::string message = ApplySafeSubstitutions(di->T("Are you sure you want to delete %1?"), "\"" + name + "\"");
			screenManager()->push(new UI::MessagePopupScreen(di->T("Delete"), message, di->T("Delete"), di->T("Cancel"), [i](bool confirmed) {
				if (!confirmed || i >= (int)g_Config.vNetConnections.size()) {
					return;
				}
				NetApctlDeleteSavedConnection(i);
			}));
		});
	}

	auto n = GetI18NCategory(I18NCat::NETWORKING);
	// The flag itself follows the connections (on after a success, off after a failure). This
	// only clears it, so the next netconf shows the picker. Greyed out while already clear.
	Choice *askNext = parent->Add(new Choice(n->T("Ask on Next Connect")));
	askNext->SetEnabledFunc([] { return g_Config.bNetAutoConnect; });
	askNext->OnClick.Add([](UI::EventParams &e) {
		g_Config.bNetAutoConnect = false;
	});
}

void NetConnectionsScreen::dialogFinished(const Screen *dialog, DialogResult result) {
	if (adapterPicked_) {
		adapterPicked_ = false;
		auto di = GetI18NCategory(I18NCat::DIALOG);
		screenManager()->push(new NetConnectionEditScreen(-1, NetConnectionFromAdapter(pickedAdapter_), di->T("New Connection")));
	}
	RecreateViews();
}

NetAdapterPickerScreen::NetAdapterPickerScreen(std::string_view title, std::function<void(const std::string &)> callback)
	: UI::PopupScreen(title, T(I18NCat::DIALOG, "Cancel")), callback_(callback) {}

void NetAdapterPickerScreen::CreatePopupContents(UI::ViewGroup *parent) {
	using namespace UI;
	auto n = GetI18NCategory(I18NCat::NETWORKING);

	ScrollView *scrollView = parent->Add(new ScrollView(ORIENT_VERTICAL, new LinearLayoutParams(1.0f)));
	LinearLayout *list = scrollView->Add(new LinearLayout(ORIENT_VERTICAL, new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT)));

	auto pick = [this](const std::string &adapter) {
		return [this, adapter](UI::EventParams &e) {
			// Called before closing, so the caller can act on it in its own dialogFinished.
			if (callback_) {
				callback_(adapter);
			}
			TriggerFinish(DR_OK);
		};
	};

	const std::vector<NetApctlConfig> configs = NetApctlEnumerateHostConfigs();
	const NetApctlConfig *autoHost = AutoHostConfig(configs);
	std::string autoDetails(n->T("Choose this if you're not sure"));
	if (autoHost && autoHost->rawIp != 0) {
		autoDetails = ApplySafeSubstitutions("%1 (%2, %3)", autoDetails, autoHost->cnf_name, FormatIPv4(autoHost->rawIp));
	}
	list->Add(new Choice(n->T("Auto"), autoDetails))->OnClick.Add(pick(""));

	for (const NetApctlConfig &conf : configs) {
		// The fallback config (no enumeration on this OS) has no id: Auto covers it.
		if (!conf.adapterId.empty()) {
			list->Add(new Choice(conf.cnf_name, FormatIPv4(conf.rawIp)))->OnClick.Add(pick(conf.adapterId));
		}
	}
}

NetConnectionEditScreen::NetConnectionEditScreen(int index, const NetConnectionConfig &initial, std::string_view title)
	: UI::PopupScreen(title, T(I18NCat::DIALOG, "OK"), T(I18NCat::DIALOG, "Cancel")), index_(index), edit_(initial) {
	security_ = AuthProtoToSecurity(edit_.auth_proto);
	key_ = security_ == 1 ? edit_.wep_key : edit_.wpa_key;
	// Our choices only cover DHCP / static (no PPPoE).
	edit_.how_to_set_ip = edit_.how_to_set_ip == 1 ? 1 : 0;
	edit_.http_proxy_flag = edit_.http_proxy_flag ? 1 : 0;
	hostConfigs_ = NetApctlEnumerateHostConfigs();
	UpdateAdapterLabel();
}

void NetConnectionEditScreen::PollAdapter() {
	hostConfigs_ = NetApctlEnumerateHostConfigs();
	const NetApctlConfig *host = FindHostConfig(hostConfigs_, edit_.adapter);
	if (host) {
		// Auto becomes the adapter it picked.
		edit_.adapter = host->adapterId;
		if (host->adapterId == NET_ADAPTER_DEFAULT_ROUTE) {
			edit_.how_to_set_ip = 1;
		}
		FillFromHost(*host, &edit_);
	}
	UpdateAdapterLabel();
}

void NetConnectionEditScreen::UpdateAdapterLabel() {
	auto n = GetI18NCategory(I18NCat::NETWORKING);
	if (edit_.adapter.empty()) {
		adapterLabel_ = n->T("Auto");
		return;
	}
	adapterLabel_ = edit_.adapter;  // Shown as-is if the adapter is gone.
	for (const NetApctlConfig &conf : hostConfigs_) {
		if (conf.adapterId == edit_.adapter) {
			adapterLabel_ = conf.cnf_name;
		}
	}
}

void NetConnectionEditScreen::CreatePopupContents(UI::ViewGroup *parent) {
	using namespace UI;
	auto n = GetI18NCategory(I18NCat::NETWORKING);
	auto di = GetI18NCategory(I18NCat::DIALOG);

	ScrollView *scrollView = parent->Add(new ScrollView(ORIENT_VERTICAL, new LinearLayoutParams(1.0f)));
	LinearLayout *content = scrollView->Add(new LinearLayout(ORIENT_VERTICAL, new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT)));

	// Max lengths follow the OFW registry field sizes.
	content->Add(new PopupTextInputChoice(GetRequesterToken(), &edit_.cnf_name, di->T("ConnectionName", "Connection name"), "", 63, screenManager()));

	// Same picker as New Connection; choosing re-reads the adapter into the fields.
	Choice *adapter = content->Add(new ChoiceWithValueDisplay(&adapterLabel_, n->T("Network adapter"), I18NCat::NONE));
	adapter->OnClick.Add([this](UI::EventParams &e) {
		auto n = GetI18NCategory(I18NCat::NETWORKING);
		screenManager()->push(new NetAdapterPickerScreen(n->T("Network adapter"), [this](const std::string &id) {
			edit_.adapter = id;
			PollAdapter();
		}));
	});

	content->Add(new PopupTextInputChoice(GetRequesterToken(), &edit_.ssid, di->T("SSID"), "", 32, screenManager()));

	static const char *securityChoices[] = { "None", "WEP", "WPA-PSK (TKIP)", "WPA-PSK (AES)" };
	PopupMultiChoice *security = content->Add(new PopupMultiChoice(&security_, n->T("Security"), securityChoices, 0, ARRAY_SIZE(securityChoices), I18NCat::NETWORKING, screenManager()));
	security->SetChoicesUntranslated(1, ARRAY_SIZE(securityChoices) - 1);
	security->OnChoice.Add([this](UI::EventParams &e) {
		UpdateVisibility();
	});
	PopupTextInputChoice *key = content->Add(new PopupTextInputChoice(GetRequesterToken(), &key_, n->T("Security key"), "", 64, screenManager()));
	key->SetPasswordDisplay();
	keyChoice_ = key;

	// DHCP: the addresses are the adapter's, read again from that adapter at every connect (the
	// ones shown are the last seen). Static: they are typed here and used as they are.
	static const char *ipAssignmentChoices[] = { "DHCP", "Static" };
	PopupMultiChoice *ipSetting = content->Add(new PopupMultiChoice(&edit_.how_to_set_ip, n->T("IP assignment"), ipAssignmentChoices, 0, ARRAY_SIZE(ipAssignmentChoices), I18NCat::NETWORKING, screenManager()));
	ipSetting->SetChoicesUntranslated(0, 0);
	ipSetting->OnChoice.Add([this](UI::EventParams &e) {
		// Back to DHCP: read the adapter again now.
		if (edit_.how_to_set_ip != 1) {
			// The DNS servers are the user's choice and stay.
			const std::string primary = edit_.primary_dns, secondary = edit_.secondary_dns;
			PollAdapter();
			edit_.primary_dns = primary;
			edit_.secondary_dns = secondary;
		}
	});
	auto manualIP = [this]() { return edit_.how_to_set_ip == 1; };
	content->Add(new PopupTextInputChoice(GetRequesterToken(), &edit_.ip_address, n->T("IP address"), "", 15, screenManager()))->SetEnabledFunc(manualIP);
	content->Add(new PopupTextInputChoice(GetRequesterToken(), &edit_.netmask, n->T("Subnet mask"), "", 15, screenManager()))->SetEnabledFunc(manualIP);
	content->Add(new PopupTextInputChoice(GetRequesterToken(), &edit_.default_route, n->T("Default router"), "", 15, screenManager()))->SetEnabledFunc(manualIP);

	auto addDnsChoice = [&](std::string *value, std::string_view title) {
		Choice *choice = content->Add(new ChoiceWithValueDisplay(value, title, I18NCat::NONE));
		choice->OnClick.Add([this, value, title = std::string(title)](UI::EventParams &e) {
			std::vector<std::string> adapterDns;
			if (const NetApctlConfig *host = FindHostConfig(hostConfigs_, edit_.adapter)) {
				adapterDns = { host->hostPrimaryDns, host->hostSecondaryDns };
			}
			screenManager()->push(new DnsServerPickerScreen(value, adapterDns, title));
		});
	};
	addDnsChoice(&edit_.primary_dns, n->T("Primary DNS"));
	addDnsChoice(&edit_.secondary_dns, n->T("Secondary DNS"));

	static const char *proxyChoices[] = { "Do not use", "Use" };
	PopupMultiChoice *proxySetting = content->Add(new PopupMultiChoice(&edit_.http_proxy_flag, n->T("Proxy server"), proxyChoices, 0, ARRAY_SIZE(proxyChoices), I18NCat::NETWORKING, screenManager()));
	proxySetting->OnChoice.Add([this](UI::EventParams &e) {
		UpdateVisibility();
	});
	LinearLayout *proxy = content->Add(new LinearLayout(ORIENT_VERTICAL, new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT)));
	proxy->Add(new PopupTextInputChoice(GetRequesterToken(), &edit_.http_proxy_server, n->T("Proxy address"), "", 127, screenManager()));
	proxy->Add(new PopupSliderChoice(&edit_.http_proxy_port, 0, 65535, 8080, n->T("Proxy port"), screenManager()));
	proxyGroup_ = proxy;

	testButton_ = content->Add(new Choice(n->T("Test connection")));
	testButton_->OnClick.Add([this](UI::EventParams &e) {
		StartTest();
	});
	testResults_ = content->Add(new LinearLayout(ORIENT_VERTICAL, new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT, Margins(5, 0))));
	ShowTestResults();

	validationNotice_ = parent->Add(new NoticeView(NoticeLevel::WARN, "", "", new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT, Margins(8, 4))));

	UpdateVisibility();
}

void NetConnectionEditScreen::UpdateVisibility() {
	using namespace UI;
	keyChoice_->SetVisibility(security_ != 0 ? V_VISIBLE : V_GONE);
	proxyGroup_->SetVisibility(edit_.http_proxy_flag == 1 ? V_VISIBLE : V_GONE);
}

// Empty when the settings are complete.
std::string_view NetConnectionEditScreen::Validate() const {
	auto n = GetI18NCategory(I18NCat::NETWORKING);
	const bool manualIP = edit_.how_to_set_ip == 1;
	if (edit_.cnf_name.empty()) {
		return n->T("Enter a connection name.");
	}
	// The address is saved with the connection either way, so it has to be there.
	if (!IsValidIPv4(edit_.ip_address) || !IsValidIPv4(edit_.netmask) || !IsValidIPv4(edit_.default_route)) {
		return n->T("Enter a valid IP address.");
	}
	// A static IP needs a DNS server, as on the PSP.
	if ((manualIP || !edit_.primary_dns.empty()) && !IsValidIPv4(edit_.primary_dns)) {
		return n->T("Enter a valid IP address.");
	}
	if (!edit_.secondary_dns.empty() && !IsValidIPv4(edit_.secondary_dns)) {
		return n->T("Enter a valid IP address.");
	}
	if (edit_.http_proxy_flag == 1 && edit_.http_proxy_server.empty()) {
		return n->T("Enter a proxy address.");
	}
	return "";
}

// PopupScreen::update() calls this every frame to enable the OK button, so it
// must not touch the view tree.
bool NetConnectionEditScreen::CanComplete(DialogResult result) {
	return result != DR_OK || Validate().empty();
}

void NetConnectionEditScreen::update() {
	PopupScreen::update();

	if (validationNotice_) {
		std::string_view error = Validate();
		validationNotice_->SetText(error);
		validationNotice_->SetVisibility(error.empty() ? UI::V_GONE : UI::V_VISIBLE);
	}

	// Local reference: test_ is reset below while the lock is held.
	std::shared_ptr<NetConnectionTestState> test = test_;
	if (!test) {
		return;
	}
	auto n = GetI18NCategory(I18NCat::NETWORKING);
	std::lock_guard<std::mutex> guard(test->lock);
	if (!test->done) {
		return;
	}

	testLines_.clear();
	const std::string adapterLabel(n->T("Network adapter"));
	if (test->adapterFound) {
		testLines_.push_back({ NoticeLevel::SUCCESS, adapterLabel, ApplySafeSubstitutions("%1 (%2)", test->adapterName, FormatIPv4(test->adapterIp)) });
	} else {
		testLines_.push_back({ NoticeLevel::ERROR, adapterLabel, std::string(n->T("Not found on this computer")) });
	}
	if (test->manualIP) {
		const std::string ipLabel(n->T("IP address"));
		if (test->ipOnHost) {
			testLines_.push_back({ NoticeLevel::SUCCESS, ipLabel, test->ip });
		} else {
			testLines_.push_back({ NoticeLevel::ERROR, ipLabel, std::string(n->T("Not assigned to this computer")) });
		}
	}

	TestLine dnsLine{ NoticeLevel::INFO, std::string(n->T("DNS lookup")), "" };
	if (test->host.empty()) {
		dnsLine.details = n->T("No infrastructure server selected");
	} else if (IsValidIPv4(test->host)) {
		dnsLine.details = n->T("The server address is an IP address, no lookup needed");
	} else if (test->dnsServers.empty()) {
		dnsLine.level = NoticeLevel::ERROR;
		dnsLine.details = n->T("No DNS server");
	} else if (!test->serverIp.empty()) {
		dnsLine.level = NoticeLevel::SUCCESS;
		dnsLine.details = ApplySafeSubstitutions(n->T("%1 resolved to %2 via %3"), test->host, test->serverIp, test->dnsUsed);
	} else {
		dnsLine.level = NoticeLevel::ERROR;
		dnsLine.details = ApplySafeSubstitutions(n->T("%1 could not be resolved via %2"), test->host, test->dnsUsed);
	}
	testLines_.push_back(dnsLine);

	if (!test->serverIp.empty()) {
		const std::string target = StringFromFormat("%s:%d", test->serverIp.c_str(), test->port);
		const std::string serverLabel(n->T("Server connection"));
		if (test->connected) {
			testLines_.push_back({ NoticeLevel::SUCCESS, serverLabel, ApplySafeSubstitutions(n->T("Connected to %1 in %2 ms"), target, std::to_string(test->connectMs)) });
		} else {
			testLines_.push_back({ NoticeLevel::ERROR, serverLabel, ApplySafeSubstitutions(n->T("Could not connect to %1"), target) });
		}

		TestLine natLine{ NoticeLevel::INFO, std::string(n->T("NAT")), "" };
		if (!test->rpcn) {
			natLine.details = n->T("Only RPCN servers report the external address");
		} else if (!test->natReplied) {
			natLine.level = NoticeLevel::WARN;
			natLine.details = n->T("No reply from the server (it may only answer signed-in clients)");
		} else {
			natLine.level = NoticeLevel::SUCCESS;
			const std::string local = StringFromFormat("%s:%d", FormatIPv4(test->adapterIp).c_str(), test->natLocalPort);
			const std::string external = StringFromFormat("%s:%d", FormatIPv4(test->natExternalAddr).c_str(), test->natExternalPort);
			std::string_view verdict;
			if (test->natExternalAddr == test->adapterIp) {
				verdict = n->T("No NAT: this computer's address is public");
			} else if (test->natExternalPort == test->natLocalPort) {
				verdict = n->T("Behind NAT, port preserved");
			} else {
				verdict = n->T("Behind NAT, port changed");
			}
			natLine.details = ApplySafeSubstitutions(n->T("Local %1, seen by the server as %2, round trip %3 ms"), local, external, std::to_string(test->natRttMs));
			natLine.details += "\n";
			natLine.details += verdict;
			if (!test->natOnSignalingPort) {
				natLine.details += "\n";
				natLine.details += n->T("Port 3658 is in use, so another port was tested");
			}
		}
		testLines_.push_back(natLine);
	}

	if (test->adapterFound && test->upnp.supported) {
		const UPnPTestResult &upnp = test->upnp;
		// A failure is an error only when the setting relies on it.
		const NoticeLevel failed = test->upnpEnabled ? NoticeLevel::ERROR : NoticeLevel::INFO;
		bool works = false;
		TestLine upnpLine{ failed, "UPnP", "" };
		if (!upnp.deviceFound) {
			upnpLine.details = n->T("No UPnP device answered on this network");
		} else if (!upnp.gatewayFound) {
			upnpLine.details = n->T("UPnP devices answered, but none is a router that maps ports");
		} else {
			const std::string router = upnp.externalIp.empty() ? std::string(n->T("unknown")) : upnp.externalIp;
			upnpLine.details = ApplySafeSubstitutions(n->T("Router found, external address %1"), router);
			upnpLine.details += "\n";
			if (upnp.alreadyMapped) {
				works = true;
				upnpLine.level = NoticeLevel::SUCCESS;
				upnpLine.details += ApplySafeSubstitutions(n->T("UDP port 3658 is already mapped to %1"), upnp.mappedTo);
			} else if (upnp.mapped) {
				works = true;
				upnpLine.level = NoticeLevel::SUCCESS;
				upnpLine.details += n->T("The router accepted a mapping for UDP port 3658");
			} else {
				upnpLine.details += ApplySafeSubstitutions(n->T("The router refused a mapping for UDP port 3658 (error %1)"), std::to_string(upnp.mapError));
			}
			// The server saw another address than the router's own: something else translates in between.
			if (test->natReplied && !upnp.externalIp.empty() && upnp.externalIp != FormatIPv4(test->natExternalAddr)) {
				upnpLine.level = NoticeLevel::WARN;
				upnpLine.details += "\n";
				upnpLine.details += n->T("The server sees a different address: another NAT sits beyond this router, which UPnP cannot open");
			}
		}
		if (!test->upnpEnabled) {
			upnpLine.details += "\n";
			upnpLine.details += works ? n->T("UPnP is turned off in the settings. It can be turned on.") : n->T("UPnP is turned off in the settings");
		}
		testLines_.push_back(upnpLine);
	}

	test_.reset();
	ShowTestResults();
}

void NetConnectionEditScreen::StartTest() {
	if (test_) {
		return;
	}

	auto state = std::make_shared<NetConnectionTestState>();
	state->adapter = edit_.adapter;
	state->upnpEnabled = g_Config.bEnableUPnP;
	// The saved address is what gets used, however it was set, so it is always checked.
	state->manualIP = true;
	state->ip = edit_.ip_address;
	if (!edit_.primary_dns.empty()) {
		state->dnsServers.push_back(edit_.primary_dns);
	}
	if (!edit_.secondary_dns.empty()) {
		state->dnsServers.push_back(edit_.secondary_dns);
	}
	if (state->dnsServers.empty()) {
		// No DNS of its own: what games are given today.
		char primary[APCTL_IPADDR_MAXLEN]{}, secondary[APCTL_IPADDR_MAXLEN]{};
		NetApctl_ResolveDNS(nullptr, primary, secondary);
		if (IsValidIPv4(primary) && strcmp(primary, "0.0.0.0") != 0) {
			state->dnsServers.push_back(primary);
		}
	}

	// The selected infra server, "host" or "host:port".
	std::string host(StripSpaces(g_Config.proInfraServer));
	size_t colon = host.find(':');
	if (colon != std::string::npos && host.find(':', colon + 1) == std::string::npos) {
		int port = atoi(host.c_str() + colon + 1);
		if (port > 0 && port <= 65535) {
			state->port = port;
		}
		host.resize(colon);
	}
	state->host = host;
	state->rpcn = g_Config.proInfraServerType == 0;
	test_ = state;

	auto n = GetI18NCategory(I18NCat::NETWORKING);
	testLines_.clear();
	testLines_.push_back({ NoticeLevel::INFO, std::string(n->T("Testing...")), "" });
	ShowTestResults();

	std::thread(RunNetConnectionTest, state).detach();
}

void NetConnectionEditScreen::ShowTestResults() {
	using namespace UI;
	if (!testResults_) {
		return;
	}
	testResults_->Clear();
	for (const TestLine &line : testLines_) {
		NoticeView *notice = testResults_->Add(new NoticeView(line.level, line.text, line.details, new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT, Margins(0, 2))));
		notice->SetWrapText(true);
	}
	if (testButton_) {
		testButton_->SetEnabled(test_ == nullptr);
	}
}

void NetConnectionEditScreen::OnCompleted(DialogResult result) {
	if (result != DR_OK) {
		return;
	}

	edit_.auth_proto = securityAuthProto[security_];
	edit_.wep_key = security_ == 1 ? key_ : "";
	edit_.wpa_key = security_ >= 2 ? key_ : "";
	edit_.dns_flag = (!edit_.primary_dns.empty() || !edit_.secondary_dns.empty()) ? 1 : 0;

	if (index_ >= 0 && index_ < (int)g_Config.vNetConnections.size()) {
		g_Config.vNetConnections[index_] = edit_;
	} else if ((int)g_Config.vNetConnections.size() < MAX_NET_CONNECTIONS) {
		g_Config.vNetConnections.push_back(edit_);
	}
}

DnsServerPickerScreen::DnsServerPickerScreen(std::string *value, const std::vector<std::string> &adapterDns, std::string_view title)
	: UI::PopupScreen(title, T(I18NCat::DIALOG, "OK"), T(I18NCat::DIALOG, "Cancel")), value_(value), editValue_(*value) {
	for (const std::string &dns : adapterDns) {
		if (!dns.empty()) {
			adapterDns_.push_back(dns);
		}
	}
	list_ = GetDnsServerList();
}

void DnsServerPickerScreen::CreatePopupContents(UI::ViewGroup *parent) {
	using namespace UI;
	auto n = GetI18NCategory(I18NCat::NETWORKING);

	parent->Add(new PopupTextInputChoice(GetRequesterToken(), &editValue_, n->T("Enter address manually"), "", 15, screenManager()));

	ScrollView *scrollView = parent->Add(new ScrollView(ORIENT_VERTICAL, new LinearLayoutParams(1.0f)));
	LinearLayout *list = scrollView->Add(new LinearLayout(ORIENT_VERTICAL, new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT)));

	// Picking an entry takes it and closes.
	auto pick = [this](const std::string &host) {
		return [this, host](UI::EventParams &e) {
			editValue_ = host;
			TriggerFinish(DR_OK);
		};
	};

	list->Add(new ItemHeader(n->T("From the network adapter")));
	if (adapterDns_.empty()) {
		list->Add(new TextView(n->T("The adapter reports no DNS servers"), new LinearLayoutParams(Margins(10, 5))))->SetTextSize(TextSize::Small);
	}
	for (const std::string &dns : adapterDns_) {
		list->Add(new Choice(dns))->OnClick.Add(pick(dns));
	}

	list->Add(new ItemHeader(n->T("Public DNS servers")));
	for (const DnsServerListEntry &entry : list_) {
		LinearLayout *row = list->Add(new LinearLayout(ORIENT_HORIZONTAL, new LinearLayoutParams(FILL_PARENT, WRAP_CONTENT)));
		std::string details = entry.host;
		if (!entry.description.empty()) {
			details += " - " + entry.description;
		}
		row->Add(new Choice(entry.name, details, new LinearLayoutParams(1.0f)))->OnClick.Add(pick(entry.host));
		if (!entry.web.empty()) {
			Choice *link = row->Add(new Choice(ImageID("I_LINK_OUT"), new LinearLayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity::G_VCENTER, Margins(0, 0, 5, 0))));
			link->OnClick.Add([url = entry.web](UI::EventParams &e) {
				System_LaunchUrl(LaunchUrlType::BROWSER_URL, url);
			});
		}
	}

	list->Add(new Choice(n->T("None")))->OnClick.Add(pick(""));
}

void DnsServerPickerScreen::OnCompleted(DialogResult result) {
	if (result == DR_OK) {
		*value_ = StripSpaces(editValue_);
	}
}
