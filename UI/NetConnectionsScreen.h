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

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "Common/UI/PopupScreens.h"
#include "Common/UI/Notice.h"
#include "Core/Config.h"
#include "Core/HLE/sceNetApctl.h"

// Lists the saved PSP network configurations (g_Config.vNetConnections), with
// New Connection and Delete. Clicking one edits it. Changes apply directly to g_Config.
class NetConnectionsScreen : public UI::PopupScreen {
public:
	NetConnectionsScreen(std::string_view title);

	void CreatePopupContents(UI::ViewGroup *parent) override;

	const char *tag() const override { return "NetConnections"; }

protected:
	UI::Size PopupWidth() const override { return 650; }

	void dialogFinished(const Screen *dialog, DialogResult result) override;

private:
	bool adapterPicked_ = false;  // Set by the New Connection adapter picker.
	std::string pickedAdapter_;
};

// Lists Auto and the host's adapters (none where the OS doesn't provide them).
// Picking one calls back with its adapter id, empty for Auto.
class NetAdapterPickerScreen : public UI::PopupScreen {
public:
	NetAdapterPickerScreen(std::string_view title, std::function<void(const std::string &)> callback);

	void CreatePopupContents(UI::ViewGroup *parent) override;

	const char *tag() const override { return "NetAdapterPicker"; }

protected:
	UI::Size PopupWidth() const override { return 600; }

private:
	std::function<void(const std::string &)> callback_;
};

struct NetConnectionTestState;

// Edits one configuration. index < 0 creates a new one on OK.
class NetConnectionEditScreen : public UI::PopupScreen {
public:
	NetConnectionEditScreen(int index, const NetConnectionConfig &initial, std::string_view title);

	void CreatePopupContents(UI::ViewGroup *parent) override;

	const char *tag() const override { return "NetConnectionEdit"; }

protected:
	UI::Size PopupWidth() const override { return 650; }
	bool CanComplete(DialogResult result) override;
	void OnCompleted(DialogResult result) override;
	void update() override;

private:
	struct TestLine {
		NoticeLevel level;
		std::string text;
		std::string details;
	};

	void UpdateVisibility();
	void PollAdapter();
	void UpdateAdapterLabel();
	std::string_view Validate() const;
	void StartTest();
	void ShowTestResults();

	int index_;
	NetConnectionConfig edit_;
	int security_ = 0;  // Index into the security choice list.
	std::string key_;  // The WEP or WPA key, depending on security_.
	std::vector<NetApctlConfig> hostConfigs_;
	std::string adapterLabel_;  // What the Network adapter row shows.

	std::shared_ptr<NetConnectionTestState> test_;
	std::vector<TestLine> testLines_;

	UI::View *keyChoice_ = nullptr;
	UI::View *proxyGroup_ = nullptr;
	UI::Choice *testButton_ = nullptr;
	UI::ViewGroup *testResults_ = nullptr;
	NoticeView *validationNotice_ = nullptr;
};

// Defaults for a new configuration: the given adapter (empty = Auto), polled.
NetConnectionConfig NetConnectionFromAdapter(const std::string &adapter);

// A pre-configured public DNS server (assets/dns-servers.json, same shape as adhoc-servers.json).
struct DnsServerListEntry {
	std::string name;
	std::string host;
	std::string web;
	std::string description;
};

// PS Rewired (infra-dns.json's default) first, then the dns-servers.json list.
std::vector<DnsServerListEntry> GetDnsServerList();

// Picks a DNS server for one field: the adapter's own servers, the public list,
// or an address typed in.
class DnsServerPickerScreen : public UI::PopupScreen {
public:
	DnsServerPickerScreen(std::string *value, const std::vector<std::string> &adapterDns, std::string_view title);

	void CreatePopupContents(UI::ViewGroup *parent) override;

	const char *tag() const override { return "DnsServerPicker"; }

protected:
	UI::Size PopupWidth() const override { return 600; }
	void OnCompleted(DialogResult result) override;

private:
	std::string *value_;
	std::string editValue_;
	std::vector<std::string> adapterDns_;
	std::vector<DnsServerListEntry> list_;
};
