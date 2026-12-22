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
#include "Common/StringUtils.h"
#include "Common/TimeUtil.h"
#include "Common/System/Request.h"
#include "Common/Data/Text/I18n.h"
#include "Common/Serialize/Serializer.h"
#include "Common/Serialize/SerializeFuncs.h"
#include "Core/Config.h"
#include "Core/MemMapHelpers.h"
#include "Core/Util/PPGeDraw.h"
#include "Core/HLE/HLE.h"
#include "Core/HLE/HLEUtil.h"
#include "Core/HLE/ErrorCodes.h"
#include "Core/HLE/sceKernelMemory.h"
#include "Core/HLE/sceCtrl.h"
#include "Core/HLE/sceUtility.h"
#include "Core/HLE/sceNet.h"
#include "Core/HLE/sceNetAdhoc.h"
#include "Core/HLE/sceNetApctl.h"
#include "Core/HLE/NetInetConstants.h"
#include "Core/Dialog/PSPNetconfDialog.h"
#include "Common/Data/Encoding/Utf8.h"


#define NETCONF_CONNECT_APNET 0
#define NETCONF_STATUS_APNET 1
#define NETCONF_CONNECT_ADHOC 2
#define NETCONF_CONNECT_APNET_LAST 3
#define NETCONF_CREATE_ADHOC 4
#define NETCONF_JOIN_ADHOC 5

static const float FONT_SCALE = 0.65f;

// Needs testing.
const static int NET_INIT_DELAY_US = 200000;
const static int NET_SHUTDOWN_DELAY_US = 200000;
const static int NET_CONNECT_TIMEOUT = 15000000; // Using 15 secs to match the timeout on Adhoc Server side (SERVER_USER_TIMEOUT)

struct ScanInfos {
	s32_le sz;
	SceNetAdhocctlScanInfoEmu si;
} PACK;

int PSPNetconfDialog::Init(u32 paramAddr) {
	// Already running
	if (ReadStatus() != SCE_UTILITY_STATUS_NONE)
		return SCE_ERROR_UTILITY_INVALID_STATUS;

	jsonReady_ = false;
	// Kick off a request to the infra-dns.json since we'll need it later.
	StartInfraJsonDownload();

	requestAddr = paramAddr;
	if (!ReadVariableSizedStruct(paramAddr, &request)) {
		return SCE_KERNEL_ERROR_BAD_ARGUMENT;  // untested
	}
	NOTICE_LOG(Log::sceUtility, "PSPNetconfDialog Init (netAction=%d)", request.netAction);

	ChangeStatusInit(NET_INIT_DELAY_US);

	// Eat any keys pressed before the dialog inited.
	InitCommon();
	UpdateButtons();

	connResult = -1;
	scanInfosAddr = 0;
	scanStep = 0;
	startTime = (u64)(time_now_d() * 1000000.0);
	stage = NetconfStage::INIT;
	stageEntered_ = false;
	selectedRow_ = -1;
	chosenConfId_ = 1;
	listTop_ = 0;
	finishResult_ = SCE_UTILITY_DIALOG_RESULT_ABORT;

	StartFade(true);
	return 0;
}

void PSPNetconfDialog::DrawBanner() {
	PPGeDrawRect(0, 0, 480, 22, CalcFadedColor(0x65636358));

	PPGeStyle textStyle = FadedStyle(PPGeAlign::BOX_VCENTER, 0.6f);
	textStyle.hasShadow = false;

	// TODO: Draw a hexagon icon
	PPGeDrawImage(10, 5, 11.0f, 10.0f, 1, 10, 1, 10, 10, 10, FadedImageStyle());
	auto di = GetI18NCategory(I18NCat::DIALOG);
	PPGeDrawText(di->T("Network Connection"), 31, 10, textStyle);
}

void PSPNetconfDialog::DrawIndicator() {
	// TODO: Draw animated circle as processing indicator
	PPGeDrawImage(456, 248, 20.0f, 20.0f, 1, 10, 1, 10, 10, 10, FadedImageStyle());
}

void PSPNetconfDialog::Transition(NetconfStage next) {
	stage = next;
	stageEntered_ = false;  // arm the next stage's one-shot work
}

// The results netconf_plugin.prx (6.60) hands back: 0 when connected, 1 when the user backs
// out (its cancel handler, FUN_0000de00), the error's own code once an error message is
// dismissed (FUN_000055a0), and 2 only when it is stopped while still open (ForceClose).
void PSPNetconfDialog::Finish(int result) {
	finishResult_ = result;
	Transition(NetconfStage::CANCELLED);
}

void PSPNetconfDialog::FreeScanInfos() {
	if (Memory::IsValidAddress(scanInfosAddr))
		userMemory.Free(scanInfosAddr);
	scanInfosAddr = 0;
}

// Fade out and schedule the FINISHED status; the caller has already set
// request.common.result as appropriate.
void PSPNetconfDialog::FinishDialog() {
	// Checking pendingStatus to make sure ChangeStatus not to continously extending the delay ticks on every call for eternity
	if (pendingStatus != SCE_UTILITY_STATUS_FINISHED) {
		StartFade(false);
		ChangeStatus(SCE_UTILITY_STATUS_FINISHED, NET_SHUTDOWN_DELAY_US);
	}
	FreeScanInfos();
}

// "A connection error has occurred. The Wireless switch on the PSP system is
// off." - infra actions with WLAN disabled in settings.
void PSPNetconfDialog::UpdateNoWlan() {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	auto err = GetI18NCategory(I18NCat::ERRORS);
	const float WRAP_WIDTH = 254.0f;

	PPGeStyle textStyle = FadedStyle(PPGeAlign::BOX_CENTER, 0.5f);
	PPGeStyle buttonStyle = FadedStyle(PPGeAlign::BOX_LEFT, 0.5f);

	PPGeDrawRect(0, 0, 480, 272, CalcFadedColor(0x63636363));
	DrawBanner();
	PPGeDrawTextWrapped(err->T("WirelessSwitchOffError", "A connection error has occurred.\nThe Wireless switch on the PSP system is off (network is disabled)."), 241, 132, WRAP_WIDTH, 0, textStyle);
	// Glyph and input follow the game's buttonSwap (set in UpdateCommon).
	PPGeDrawImage(cancelButtonImg, 255, 240, 20, 20, buttonStyle);
	PPGeDrawText(di->T("Cancel"), 285, 243, buttonStyle);

	// Let the player read the message and choose to bail out (ie. for testing networks API).
	// The firmware shows its WLAN switch message for this code (FUN_0000ea50), and the code
	// of a dismissed error message is the result.
	if (IsButtonPressed(cancelButtonFlag)) {
		Finish(ERROR_NET_WLAN_POWER_OFF);
	}
}

// Positions on the pages below come from the OFW 6.60 netconf_dialog.rco, whose origin is the
// screen centre with Y up. A row's text is drawn from its top, 8 above its RCO position.
static const float ROW_SPACING = 24.0f;  // itemSpacing of the MLists
static const float ROW_TEXT_SCALE = 0.5f;
static const int SELECTOR_VISIBLE = 5;   // numVisibleElements of [AD]'s list
static const float SELECTOR_X = 180.0f, SELECTOR_Y = 105.0f;

typedef std::vector<std::pair<std::string, std::string>> SettingRows;

// Moves a list's focus and keeps it inside the visible window.
static void MoveFocus(int *focus, int *top, int count, int visible, int delta) {
	*focus = std::clamp(*focus + delta, 0, std::max(count - 1, 0));
	if (*focus < *top) {
		*top = *focus;
	} else if (*focus >= *top + visible) {
		*top = *focus - visible + 1;
	}
	*top = std::clamp(*top, 0, std::max(count - visible, 0));
}

static SettingRows BuildSettingRows(const std::string &name, const std::string &adapter, int authProto, bool staticIp,
	const std::string &ip, const std::string &netmask, const std::string &route, const std::string &dns1, const std::string &dns2) {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	auto n = GetI18NCategory(I18NCat::NETWORKING);
	std::string security(n->T("None"));
	if (authProto == 1 || authProto == 2) {
		security = "WEP";
	} else if (authProto == 3) {
		security = "WPA-PSK (TKIP)";
	} else if (authProto == 4) {
		security = "WPA-PSK (AES)";
	}
	SettingRows rows;
	// The firmware's labels, but for the interface (its SSID) and DHCP or Static (its
	// Automatic or Manual).
	rows.emplace_back(di->T("ConnectionName", "Connection Name"), name);
	rows.emplace_back(n->T("Network Interface"), adapter);
	rows.emplace_back(n->T("Security"), security);
	rows.emplace_back(n->T("IP Address Setting"), staticIp ? std::string(n->T("Static")) : "DHCP");
	rows.emplace_back(n->T("IP Address"), NetApctlDisplayAddress(ip));
	rows.emplace_back(n->T("Subnet Mask"), netmask);
	rows.emplace_back(n->T("Default Router"), NetApctlDisplayAddress(route));
	rows.emplace_back(n->T("Primary DNS"), dns1.empty() ? std::string(n->T("Automatic")) : dns1);
	if (!dns2.empty()) {
		rows.emplace_back(n->T("Secondary DNS"), dns2);
	}
	return rows;
}

// A column of rows with the selector's focus (an opaque fill behind the focused row's text,
// hugging it). x is the rows' left edge, or their centre.
// A heading, centred on its RCO position.
void PSPNetconfDialog::DrawHeading(std::string_view text, float rcoY) {
	PPGeStyle style = FadedStyle(PPGeAlign::BOX_CENTER, ROW_TEXT_SCALE);
	PPGeDrawText(text, 240.0f, 136.0f - rcoY, style);
}

// A filled triangle pointing left or right, centred on (x, y). Drawn here because the fonts
// PPGe ends up with don't all have the arrow characters.
void PSPNetconfDialog::DrawArrow(float x, float y, float width, float height, bool left, u32 color) {
	const int columns = std::max((int)width, 1);
	for (int column = 0; column < columns; column++) {
		const int fromTip = left ? column : columns - 1 - column;
		const float half = height * 0.5f * (fromTip + 1) / columns;
		const float cx = x - width * 0.5f + column;
		PPGeDrawRect(cx, y - half, cx + 1.0f, y + half, color);
	}
}

// One centred line of text, where %1 is drawn as the left arrow, %2 as the right arrow and
// %3 as the Enter button.
void PSPNetconfDialog::DrawGlyphLine(std::string_view text, float y, float scale) {
	const float GLYPH = 12.0f, PAD = 3.0f;
	std::vector<std::pair<std::string, int>> parts;  // text, then the glyph after it (0 = none)
	size_t start = 0;
	while (start <= text.size()) {
		size_t at = text.find('%', start);
		int glyph = 0;
		if (at != std::string_view::npos && at + 1 < text.size() && text[at + 1] >= '1' && text[at + 1] <= '3') {
			glyph = text[at + 1] - '0';
		} else {
			at = text.size();
		}
		parts.emplace_back(std::string(text.substr(start, at - start)), glyph);
		start = glyph ? at + 2 : text.size() + 1;
	}

	float total = 0.0f;
	std::vector<float> widths;
	for (const auto &part : parts) {
		float w = 0.0f, h = 0.0f;
		if (!part.first.empty()) {
			PPGeMeasureText(&w, &h, part.first, scale);
		}
		widths.push_back(w);
		total += w + (part.second ? GLYPH + PAD * 2.0f : 0.0f);
	}

	PPGeStyle style = FadedStyle(PPGeAlign::BOX_VCENTER, scale);
	float x = 240.0f - total * 0.5f;
	for (size_t i = 0; i < parts.size(); i++) {
		if (!parts[i].first.empty()) {
			PPGeDrawText(parts[i].first, x, y, style);
		}
		x += widths[i];
		if (parts[i].second == 3) {
			PPGeDrawImage(okButtonImg, x + PAD, y - GLYPH * 0.5f, GLYPH, GLYPH, style);
		} else if (parts[i].second) {
			DrawArrow(x + PAD + GLYPH * 0.5f, y, GLYPH - 3.0f, GLYPH - 2.0f, parts[i].second == 1, CalcFadedColor(0xFFFFFFFF));
		}
		x += parts[i].second ? GLYPH + PAD * 2.0f : 0.0f;
	}
}

void PSPNetconfDialog::DrawRows(const std::vector<std::string> &rows, int focus, int top, int visible, float x, float y, float spacing, bool centered) {
	PPGeStyle rowStyle = FadedStyle(centered ? PPGeAlign::BOX_HCENTER : PPGeAlign::BOX_LEFT, ROW_TEXT_SCALE);
	const int end = std::min((int)rows.size(), top + visible);
	for (int row = top; row < end; row++) {
		const float rowY = y + (row - top) * spacing;
		if (row == focus) {
			float w = 0.0f, h = 0.0f;
			PPGeMeasureText(&w, &h, rows[row], ROW_TEXT_SCALE);
			const float left = centered ? x - w / 2.0f : x;
			PPGeDrawRect(left - 6.0f, rowY - 3.0f, left + w + 6.0f, rowY + h + 3.0f, CalcFadedColor(0xFF666666));
		}
		PPGeDrawText(rows[row], x, rowY, rowStyle);
	}

	if (!centered && (int)rows.size() > visible) {
		// The scroll bar sits 14 left of the list and spans the visible rows.
		const float trackTop = y, trackHeight = (visible - 1) * spacing + 16.0f;
		const float barX = x - 20.0f;
		PPGeDrawRect(barX, trackTop, barX + 3.0f, trackTop + trackHeight, CalcFadedColor(0x60FFFFFF));
		const float thumbHeight = trackHeight * visible / rows.size();
		const float thumbTop = trackTop + trackHeight * top / rows.size();
		PPGeDrawRect(barX, thumbTop, barX + 3.0f, thumbTop + thumbHeight, CalcFadedColor(0xFFFFFFFF));
	}
}

// Label and value rows, as the info lists [ZS, NS]. Up and down scroll when they don't fit.
void PSPNetconfDialog::DrawSettingList(const SettingRows &rows, float top, float bottom, float spacing) {
	const int visible = std::max((int)((bottom - top) / spacing), 1);
	const int maxScroll = std::max((int)rows.size() - visible, 0);
	if (IsButtonPressed(CTRL_UP)) {
		listScroll_--;
	} else if (IsButtonPressed(CTRL_DOWN)) {
		listScroll_++;
	}
	listScroll_ = std::clamp(listScroll_, 0, maxScroll);

	PPGeStyle labelStyle = FadedStyle(PPGeAlign::BOX_RIGHT, ROW_TEXT_SCALE);
	PPGeStyle valueStyle = FadedStyle(PPGeAlign::BOX_LEFT, ROW_TEXT_SCALE);
	const int end = std::min((int)rows.size(), listScroll_ + visible);
	for (int row = listScroll_; row < end; row++) {
		const float rowY = top + (row - listScroll_) * spacing;
		PPGeDrawText(rows[row].first, 232.0f, rowY, labelStyle);
		PPGeDrawText(rows[row].second, 248.0f, rowY, valueStyle);
	}

	if (maxScroll > 0) {
		// 195 left of centre, like the lists' Scroll objects.
		const float trackHeight = visible * spacing;
		PPGeDrawRect(45.0f, top, 48.0f, top + trackHeight, CalcFadedColor(0x60FFFFFF));
		const float thumbTop = top + trackHeight * listScroll_ / rows.size();
		PPGeDrawRect(45.0f, thumbTop, 48.0f, thumbTop + trackHeight * visible / rows.size(), CalcFadedColor(0xFFFFFFFF));
	}
}

void PSPNetconfDialog::ShowMessage(std::string_view message, NetconfStage next) {
	message_ = message;
	messageReturn_ = next;
	Transition(NetconfStage::MESSAGE);
}

// The Select Connection screen [AD], laid out to match the OFW netconf dialog:
// transparent background (the game stays visible behind it), centered heading,
// left-aligned rows, five visible, [New Connection] first, and a focus fill hugging
// the selected entry's text. The rows are the saved connections (see
// NetApctlGenerateConfigs).
void PSPNetconfDialog::DrawSelectConnection() {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	const int confCount = NetApctlConfCount();

	// No background rect: this screen is fully transparent on hardware. The
	// banner strip and button bar carry their own translucency.
	DrawBanner();

	DrawHeading(di->T("Select connection."), 63.0f);

	std::vector<std::string> rows;
	rows.push_back("[" + std::string(di->T("New Connection")) + "]");
	for (int confId = 1; confId <= confCount; confId++) {
		const NetApctlConfig *conf = NetApctlGetConf(confId);  // row index == confId
		rows.push_back(conf ? conf->cnf_name : "?");
	}
	DrawRows(rows, selectedRow_, listTop_, SELECTOR_VISIBLE, SELECTOR_X, SELECTOR_Y, ROW_SPACING, false);
}

void PSPNetconfDialog::UpdateSelectConnection() {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	const int confCount = NetApctlConfCount();
	const int rowCount = confCount + 1;  // row 0 = [New Connection]

	if (selectedRow_ < 0) {
		// Initial focus: the last connection that succeeded, like the OFW
		// (which highlighted latest_id), else the first real config.
		const int latest = NetApctlGetLatestConf();
		selectedRow_ = (latest >= 1 && latest <= confCount) ? latest : (confCount >= 1 ? 1 : 0);
	}
	MoveFocus(&selectedRow_, &listTop_, rowCount, SELECTOR_VISIBLE, 0);

	DrawSelectConnection();

	// Default captions are "Enter"/"Back". Both the glyphs and the input flags
	// (okButtonFlag/cancelButtonFlag, set in UpdateCommon) follow the GAME's
	// requested buttonSwap - a JP title like PSP2i gets circle=Enter - so input
	// must use those flags, never GetConfirmButton()/GetCancelButton() (those
	// read the emulator's Button Preference and can contradict the labels).
	DisplayButtons(DS_BUTTON_OK | DS_BUTTON_CANCEL);

	// "(triangle) Options" in the lower right, like the OFW.
	{
		PPGeStyle buttonStyle = FadedStyle(PPGeAlign::BOX_LEFT, FONT_SCALE);
		PPGeDrawImage(ImageID("I_TRIANGLE"), 402, 256, 11.5f, 11.5f, buttonStyle);
		PPGeDrawText(di->T("Options"), 416.5f, 252, buttonStyle);
	}

	if (IsButtonPressed(CTRL_UP)) {
		MoveFocus(&selectedRow_, &listTop_, rowCount, SELECTOR_VISIBLE, -1);
	} else if (IsButtonPressed(CTRL_DOWN)) {
		MoveFocus(&selectedRow_, &listTop_, rowCount, SELECTOR_VISIBLE, 1);
	} else if (IsButtonPressed(CTRL_TRIANGLE)) {
		if (selectedRow_ >= 1) {
			menuRow_ = 0;
			Transition(NetconfStage::OPTIONS);
		}
	} else if (IsButtonPressed(okButtonFlag)) {
		if (selectedRow_ == 0) {
			if ((int)g_Config.vNetConnections.size() >= MAX_NET_CONNECTIONS) {
				auto n = GetI18NCategory(I18NCat::NETWORKING);
				ShowMessage(n->T("You can save up to 10 network connections."), NetconfStage::SELECT_CONNECTION);
			} else {
				StartWizard(-1);
			}
		} else {
			// The latest config is set once the connection reaches "got IP".
			chosenConfId_ = selectedRow_;
			StartFade(true);
			Transition(NetconfStage::APNET_CONNECT);
		}
	} else if (IsButtonPressed(cancelButtonFlag)) {
		Finish(SCE_UTILITY_DIALOG_RESULT_CANCEL);
	}
}

// The options menu [WJ], a panel on the right over the selector. With nothing saved the one
// row is the unsaved Auto entry, which can only be looked at.
void PSPNetconfDialog::UpdateOptions() {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	const bool saved = selectedRow_ >= 1 && selectedRow_ <= (int)g_Config.vNetConnections.size();

	DrawSelectConnection();

	std::vector<std::string> items;
	if (saved) {
		items.emplace_back(di->T("Edit"));
		items.emplace_back(di->T("Delete"));
	}
	items.emplace_back(di->T("Information"));
	menuRow_ = std::clamp(menuRow_, 0, (int)items.size() - 1);

	PPGeDrawRect(320, 22, 480, 272, CalcFadedColor(0xD0302C2C));
	DrawRows(items, menuRow_, 0, (int)items.size(), 340.0f, 124.0f, 20.0f, false);
	DisplayButtons(DS_BUTTON_OK | DS_BUTTON_CANCEL);

	if (IsButtonPressed(CTRL_UP)) {
		menuRow_ = std::max(menuRow_ - 1, 0);
	} else if (IsButtonPressed(CTRL_DOWN)) {
		menuRow_ = std::min(menuRow_ + 1, (int)items.size() - 1);
	} else if (IsButtonPressed(okButtonFlag)) {
		const int action = saved ? menuRow_ : 2;
		if (action == 0) {
			StartWizard(selectedRow_ - 1);
		} else if (action == 1) {
			yesnoChoice = 0;
			Transition(NetconfStage::CONFIRM_DELETE);
		} else {
			listScroll_ = 0;
			Transition(NetconfStage::INFO);
		}
	} else if (IsButtonPressed(cancelButtonFlag) || IsButtonPressed(CTRL_TRIANGLE)) {
		Transition(NetconfStage::SELECT_CONNECTION);
	}
}

void PSPNetconfDialog::UpdateConfirmDelete() {
	auto di = GetI18NCategory(I18NCat::DIALOG);

	PPGeDrawRect(0, 0, 480, 272, CalcFadedColor(0xC0C8B2AC));
	DrawBanner();
	DisplayMessage2(di->T("NetconfDeleteAsk", "Do you want to delete this connection?"), "", "", "", "", true);
	DisplayButtons(DS_BUTTON_OK | DS_BUTTON_CANCEL);

	if (IsButtonPressed(okButtonFlag) && yesnoChoice == 1) {
		NetApctlDeleteSavedConnection(selectedRow_ - 1);
		g_Config.Save("PSPNetconfDialog");
		NetApctlGenerateConfigs();
		ShowMessage(di->T("Delete completed"), NetconfStage::SELECT_CONNECTION);
	} else if (IsButtonPressed(okButtonFlag) || IsButtonPressed(cancelButtonFlag)) {
		Transition(NetconfStage::SELECT_CONNECTION);
	}
}

// One connection's settings [ZS]: rows from 71 above the centre down to 83 below it.
void PSPNetconfDialog::UpdateInfo() {
	const NetApctlConfig *conf = NetApctlGetConf(selectedRow_);
	if (!conf) {
		Transition(NetconfStage::SELECT_CONNECTION);
		return;
	}

	PPGeDrawRect(0, 0, 480, 272, CalcFadedColor(0xC0C8B2AC));
	DrawBanner();
	SettingRows rows = BuildSettingRows(conf->cnf_name, conf->ssid, conf->auth_proto, conf->how_to_set_ip == 1,
		conf->ip_address, conf->netmask, conf->default_route, conf->primary_dns, conf->secondary_dns);
	if (conf->hostMissing) {
		auto n = GetI18NCategory(I18NCat::NETWORKING);
		rows[1].second = n->T("Not found on this computer");
	}
	DrawSettingList(rows, 65.0f, 219.0f, ROW_SPACING);
	DisplayButtons(DS_BUTTON_CANCEL);

	if (IsButtonPressed(cancelButtonFlag)) {
		Transition(NetconfStage::SELECT_CONNECTION);
	}
}

// [New Connection] and Edit. On the PSP this walks through the WLAN scan, security, address,
// DNS, proxy and browser pages. A connection here is a host adapter and how its address is
// kept, so the pages are: name, adapter, DHCP or Static, the setting list, save.
void PSPNetconfDialog::StartWizard(int index) {
	wizardIndex_ = index;
	if (index >= 0 && index < (int)g_Config.vNetConnections.size()) {
		wizard_ = g_Config.vNetConnections[index];
	} else {
		wizardIndex_ = -1;
		wizard_ = NetConnectionConfig();
		// "Connection N", with the first number not in use.
		auto n = GetI18NCategory(I18NCat::NETWORKING);
		for (int number = 1; number <= MAX_NET_CONNECTIONS + 1; number++) {
			wizard_.cnf_name = ApplySafeSubstitutions(n->T("NetConf%1"), number);
			const bool used = std::any_of(g_Config.vNetConnections.begin(), g_Config.vNetConnections.end(),
				[&](const NetConnectionConfig &conn) { return conn.cnf_name == wizard_.cnf_name; });
			if (!used) {
				break;
			}
		}
	}
	{
		std::lock_guard<std::mutex> guard(nameLock_);
		namePending_ = false;
	}
	Transition(NetconfStage::WIZARD_NAME);
}

// Page [B], shown over every wizard page: the arrows 220 either side of the centre and the
// direction hint 111 below it, where the other pages have their button bar.
bool PSPNetconfDialog::WizardCommon(bool canGoBack, bool canContinue, NetconfStage back) {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	DrawBanner();

	const u32 arrowColor = CalcFadedColor(0xFFFFFFFF);
	if (canGoBack) {
		DrawArrow(20.0f, 136.0f, 12.0f, 18.0f, true, arrowColor);
	}
	if (canContinue) {
		DrawArrow(460.0f, 136.0f, 12.0f, 18.0f, false, arrowColor);
	}
	std::string_view hint;
	if (canGoBack && canContinue) {
		hint = di->T("NetconfDirectionLR", "Press the %1 button to go back, or the %2 button to continue.");
	} else if (canContinue) {
		hint = di->T("NetconfDirectionR", "Press the %2 button to continue.");
	} else {
		hint = di->T("NetconfDirectionL", "Press the %1 button to go back.");
	}
	DrawGlyphLine(hint, 247.0f, 0.46f);

	if (IsButtonPressed(cancelButtonFlag)) {
		wizardReturn_ = stage;
		yesnoChoice = 0;
		Transition(NetconfStage::WIZARD_CANCEL);
		return true;
	}
	if (canGoBack && IsButtonPressed(CTRL_LEFT)) {
		Transition(back);
		return true;
	}
	return false;
}

// [GA]: heading 24 above the centre, the label, then the 356x27 text field. Enter opens the
// host's text input, as the sign-in dialog does.
void PSPNetconfDialog::UpdateWizardName() {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	auto n = GetI18NCategory(I18NCat::NETWORKING);

	{
		std::lock_guard<std::mutex> guard(nameLock_);
		if (namePending_) {
			namePending_ = false;
			wizard_.cnf_name = pendingName_;
			// The netparam name holds 64 bytes. Cut on a character boundary.
			if (wizard_.cnf_name.size() > 63) {
				size_t length = 63;
				while (length > 0 && ((u8)wizard_.cnf_name[length] & 0xC0) == 0x80) {
					length--;
				}
				wizard_.cnf_name.resize(length);
			}
		}
	}

	PPGeStyle leftStyle = FadedStyle(PPGeAlign::BOX_LEFT, ROW_TEXT_SCALE);
	DrawHeading(di->T("Enter the connection name."), 24.0f);
	PPGeDrawText(di->T("ConnectionName", "Connection Name"), 83, 136, leftStyle);
	// The focus highlight the sign-in dialog puts behind its fields.
	PPGeDrawRect(58, 148, 422, 183, CalcFadedColor(0xC0C8B2AC));
	DrawInputBox(wizard_.cnf_name, 62, 152, 418, 179, CalcFadedColor(0x40000000), leftStyle);

	if (WizardCommon(false, true, NetconfStage::WIZARD_NAME)) {
		return;
	}

	if (IsButtonPressed(okButtonFlag)) {
		System_InputBoxGetString(NON_EPHEMERAL_TOKEN, di->T("ConnectionName", "Connection Name"), wizard_.cnf_name, false,
			[this](std::string_view value, int) {
				std::lock_guard<std::mutex> guard(nameLock_);
				pendingName_ = value;
				namePending_ = true;
			});
	} else if (IsButtonPressed(CTRL_RIGHT)) {
		bool taken = false;
		for (int i = 0; i < (int)g_Config.vNetConnections.size(); i++) {
			taken = taken || (i != wizardIndex_ && g_Config.vNetConnections[i].cnf_name == wizard_.cnf_name);
		}
		if (wizard_.cnf_name.empty()) {
			ShowMessage(di->T("NetconfNoName", "No connection name was entered.\nEnter a name of at least 1 character."), NetconfStage::WIZARD_NAME);
		} else if (taken) {
			ShowMessage(n->T("The name for an existing connection cannot be used."), NetconfStage::WIZARD_NAME);
		} else {
			wizardHosts_ = NetApctlEnumerateHostConfigs();
			adapterRow_ = 0;
			for (int i = 0; i < (int)wizardHosts_.size(); i++) {
				if (!wizard_.adapter.empty() && wizardHosts_[i].adapterId == wizard_.adapter) {
					adapterRow_ = i;
				}
			}
			listScroll_ = 0;
			Transition(NetconfStage::WIZARD_ADAPTER);
		}
	}
}

// Where the PSP scans for access points [GN, then a list like AD's], the host's adapters. The
// first is the one the host routes Internet traffic through.
void PSPNetconfDialog::UpdateWizardAdapter() {
	auto n = GetI18NCategory(I18NCat::NETWORKING);
	if (wizardHosts_.empty()) {
		Transition(NetconfStage::WIZARD_NAME);
		return;
	}
	const int count = (int)wizardHosts_.size();
	MoveFocus(&adapterRow_, &listScroll_, count, SELECTOR_VISIBLE, 0);

	// The firmware's "Select the access point to be used."
	DrawHeading(n->T("Select the network interface to be used."), 63.0f);
	std::vector<std::string> rows;
	for (const NetApctlConfig &host : wizardHosts_) {
		rows.push_back(host.cnf_name);
	}
	DrawRows(rows, adapterRow_, listScroll_, SELECTOR_VISIBLE, SELECTOR_X, SELECTOR_Y, ROW_SPACING, false);

	// The focused interface's address, below the fifth row.
	const NetApctlConfig &host = wizardHosts_[adapterRow_];
	PPGeStyle hintStyle = FadedStyle(PPGeAlign::BOX_HCENTER, 0.45f);
	PPGeDrawText(std::string(n->T("IP Address")) + "  " + ip2str(host.rawIp, true), 240, 223, hintStyle);

	if (WizardCommon(true, true, NetconfStage::WIZARD_NAME)) {
		return;
	}

	if (IsButtonPressed(CTRL_UP)) {
		MoveFocus(&adapterRow_, &listScroll_, count, SELECTOR_VISIBLE, -1);
	} else if (IsButtonPressed(CTRL_DOWN)) {
		MoveFocus(&adapterRow_, &listScroll_, count, SELECTOR_VISIBLE, 1);
	} else if (IsButtonPressed(CTRL_RIGHT) || IsButtonPressed(okButtonFlag)) {
		// The address is always the adapter's current one. Its name and DNS servers are
		// only taken when the adapter changes, so an edit keeps what was set.
		if (wizardIndex_ < 0 || wizard_.adapter != host.adapterId) {
			wizard_.ssid = host.ssid;
			wizard_.primary_dns = host.hostPrimaryDns;
			wizard_.secondary_dns = host.hostSecondaryDns;
		}
		NetApctlSetConnectionAdapter(host, &wizard_);
		menuRow_ = wizard_.how_to_set_ip == 1 ? 1 : 0;
		Transition(NetconfStage::WIZARD_IP);
	}
}

// [KB] "IP Address Setting": heading 39 above the centre, then centred rows. A route is not
// an adapter to renew from, so it is Static only.
void PSPNetconfDialog::UpdateWizardIP() {
	auto n = GetI18NCategory(I18NCat::NETWORKING);
	const bool routeOnly = wizard_.adapter == NET_ADAPTER_DEFAULT_ROUTE;

	std::vector<std::string> rows;
	if (!routeOnly) {
		rows.emplace_back("DHCP");
	}
	rows.emplace_back(n->T("Static"));
	menuRow_ = std::clamp(menuRow_, 0, (int)rows.size() - 1);
	const bool staticIp = routeOnly || menuRow_ == 1;

	DrawHeading(n->T("IP Address Setting"), 39.0f);
	DrawRows(rows, menuRow_, 0, (int)rows.size(), 240.0f, 120.0f, ROW_SPACING, true);

	if (WizardCommon(true, true, NetconfStage::WIZARD_ADAPTER)) {
		return;
	}

	if (IsButtonPressed(CTRL_UP)) {
		menuRow_ = std::max(menuRow_ - 1, 0);
	} else if (IsButtonPressed(CTRL_DOWN)) {
		menuRow_ = std::min(menuRow_ + 1, (int)rows.size() - 1);
	} else if (IsButtonPressed(CTRL_RIGHT) || IsButtonPressed(okButtonFlag)) {
		wizard_.how_to_set_ip = staticIp ? 1 : 0;
		listScroll_ = 0;
		Transition(NetconfStage::WIZARD_LIST);
	}
}

// [NS] "Setting List": heading 49 above the centre, then a 73 tall window of rows 20 apart.
void PSPNetconfDialog::UpdateWizardList() {
	auto di = GetI18NCategory(I18NCat::DIALOG);

	DrawHeading(di->T("Setting List"), 49.0f);
	SettingRows rows = BuildSettingRows(wizard_.cnf_name, wizard_.ssid, wizard_.auth_proto, wizard_.how_to_set_ip == 1,
		wizard_.ip_address, wizard_.netmask, wizard_.default_route, wizard_.primary_dns, wizard_.secondary_dns);
	DrawSettingList(rows, 129.0f, 209.0f, 20.0f);

	if (WizardCommon(true, true, NetconfStage::WIZARD_IP)) {
		return;
	}

	if (IsButtonPressed(CTRL_RIGHT) || IsButtonPressed(okButtonFlag)) {
		Transition(NetconfStage::WIZARD_SAVE);
	}
}

// [OR]: the one line at the centre, with the Enter button's glyph in it.
void PSPNetconfDialog::UpdateWizardSave() {
	auto di = GetI18NCategory(I18NCat::DIALOG);

	DrawGlyphLine(di->T("NetconfSave", "Press the %3 button to save settings."), 136.0f, ROW_TEXT_SCALE);

	if (WizardCommon(true, false, NetconfStage::WIZARD_LIST)) {
		return;
	}

	if (IsButtonPressed(okButtonFlag)) {
		wizard_.dns_flag = (!wizard_.primary_dns.empty() || !wizard_.secondary_dns.empty()) ? 1 : 0;
		if (wizardIndex_ >= 0 && wizardIndex_ < (int)g_Config.vNetConnections.size()) {
			g_Config.vNetConnections[wizardIndex_] = wizard_;
			selectedRow_ = wizardIndex_ + 1;
		} else if ((int)g_Config.vNetConnections.size() < MAX_NET_CONNECTIONS) {
			g_Config.vNetConnections.push_back(wizard_);
			selectedRow_ = (int)g_Config.vNetConnections.size();
		}
		g_Config.Save("PSPNetconfDialog");
		NetApctlGenerateConfigs();
		ShowMessage(di->T("Save completed"), NetconfStage::SELECT_CONNECTION);
	}
}

void PSPNetconfDialog::UpdateWizardCancel() {
	auto di = GetI18NCategory(I18NCat::DIALOG);

	PPGeDrawRect(0, 0, 480, 272, CalcFadedColor(0xC0C8B2AC));
	DrawBanner();
	DisplayMessage2(di->T("NetconfCancelAsk", "Do you want to cancel?\nThe settings you have made so far will not be saved if you cancel."), "", "", "", "", true);
	DisplayButtons(DS_BUTTON_OK | DS_BUTTON_CANCEL);

	if (IsButtonPressed(okButtonFlag) && yesnoChoice == 1) {
		Transition(NetconfStage::SELECT_CONNECTION);
	} else if (IsButtonPressed(okButtonFlag) || IsButtonPressed(cancelButtonFlag)) {
		Transition(wizardReturn_);
	}
}

void PSPNetconfDialog::UpdateMessage() {
	PPGeDrawRect(0, 0, 480, 272, CalcFadedColor(0xC0C8B2AC));
	DrawBanner();
	DisplayMessage2(message_);
	DisplayButtons(DS_BUTTON_CANCEL);

	if (IsButtonPressed(okButtonFlag) || IsButtonPressed(cancelButtonFlag)) {
		Transition(messageReturn_);
	}
}

// DISCONNECTED -> fire sceNetApctlConnect once, then wait for the apctl state
// machine to start moving. "Connecting to the access point. Please wait..."
void PSPNetconfDialog::UpdateApnetConnect(u64 now) {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	int state = NetApctl_GetState();

	PPGeDrawRect(0, 0, 480, 272, CalcFadedColor(0xC0C8B2AC));
	DrawBanner();
	DrawIndicator();
	// The apctl info holds placeholders until the address arrives, so name the chosen config.
	const NetApctlConfig *conf = NetApctlGetConf(chosenConfId_);
	DisplayMessage2(di->T("ConnectingAP", "Connecting to the access point...\nPlease wait."), di->T("ConnectionName", "Connection Name"), conf ? conf->cnf_name.c_str() : netApctlInfo.name, di->T("SSID"), conf ? conf->ssid.c_str() : netApctlInfo.ssid);
	DisplayButtons(DS_BUTTON_CANCEL, di->T("Cancel"));

	if (state == PSP_NET_APCTL_STATE_DISCONNECTED && connResult < 0) {
		// Connect with the config chosen on the Select Connection screen (or
		// the latest for NETCONF_CONNECT_APNET_LAST with auto-connect).
		connResult = hleCall(sceNetApctl, int, sceNetApctlConnect, chosenConfId_);
	}

	if (state == PSP_NET_APCTL_STATE_JOINING) {
		// Switch to the next message
		StartFade(true);
	} else if (state == PSP_NET_APCTL_STATE_GETTING_IP || state == PSP_NET_APCTL_STATE_GOT_IP) {
		Transition(NetconfStage::APNET_GETTING_IP);
	}
}

// "Obtaining IP address. Please wait..." - the dialog stays visible until the
// network reaches PSP_NET_APCTL_STATE_GOT_IP *AND* we have the infra json.
void PSPNetconfDialog::UpdateApnetGettingIP(u64 now) {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	int state = NetApctl_GetState();

	PPGeDrawRect(0, 0, 480, 272, CalcFadedColor(0xC0C8B2AC));
	DrawBanner();
	DrawIndicator();
	const NetApctlConfig *conf = NetApctlGetConf(chosenConfId_);
	DisplayMessage2(di->T("ObtainingIP", "Obtaining IP address...\nPlease wait."), di->T("ConnectionName", "Connection Name"), conf ? conf->cnf_name.c_str() : netApctlInfo.name, di->T("SSID"), conf ? conf->ssid.c_str() : netApctlInfo.ssid);
	DisplayButtons(DS_BUTTON_CANCEL, di->T("Cancel"));

	if (state == PSP_NET_APCTL_STATE_GOT_IP && jsonReady_) {
		Transition(NetconfStage::SUCCESS);
	}
}

// Adhocctl group create/scan+join/connect flow. "Connecting. Please wait..."
void PSPNetconfDialog::UpdateAdhocConnect(u64 now) {
	auto di = GetI18NCategory(I18NCat::DIALOG);
	int state = NetAdhocctl_GetState();

	if (state == ADHOCCTL_STATE_DISCONNECTED && now - startTime > NET_CONNECT_TIMEOUT) {
		Transition(NetconfStage::FAIL);
		return;
	}

	PPGeDrawRect(0, 0, 480, 272, CalcFadedColor(0xC0C8B2AC));
	DrawBanner();
	DrawIndicator();

	std::string channel = std::to_string(g_Config.iWlanAdhocChannel);
	if (g_Config.iWlanAdhocChannel == PSP_SYSTEMPARAM_ADHOC_CHANNEL_AUTOMATIC)
		channel = "Automatic";

	DisplayMessage2(di->T("ConnectingPleaseWait", "Connecting.\nPlease wait..."), std::string(di->T("Channel:")) + std::string(" ") + std::string(di->T(channel)));

	// Only Join mode is showing Cancel button on KHBBS and the button will fade out before the dialog is fading out, probably because it's already connected thus can't be canceled anymore
	if (request.netAction == NETCONF_JOIN_ADHOC)
		DisplayButtons(DS_BUTTON_CANCEL, di->T("Cancel"));

	// KHBBS will first enter the arena using NETCONF_CONNECT_ADHOC (auto-create group when not exist yet?), but when the event started the event's creator use NETCONF_CREATE_ADHOC while the joining players use NETCONF_JOIN_ADHOC
	if (request.NetconfData.IsValid() && state == ADHOCCTL_STATE_DISCONNECTED) {
		switch (request.netAction)
		{
		case NETCONF_CREATE_ADHOC:
			if (connResult < 0) {
				connResult = hleCall(sceNetAdhocctl, int, sceNetAdhocctlCreate, request.NetconfData->groupName);
			}
			break;
		case NETCONF_JOIN_ADHOC:
			// FIXME: Should we Scan for a matching group first before Joining a Group (like adhoc games normally do)? Or Is it really allowed to join non-existing group?
			if (scanStep == 0) {
				if (hleCall(sceNetAdhocctl, int, sceNetAdhocctlScan) >= 0) {
					u32 structsz = sizeof(ScanInfos);
					FreeScanInfos();
					scanInfosAddr = userMemory.Alloc(structsz, false, "NetconfScanInfo");
					// TODO: What if scanInfosAddr is not valid?
					Memory::WriteOrException_U32(sizeof(SceNetAdhocctlScanInfoEmu), scanInfosAddr);
					scanStep = 1;
				}
			}
			else if (scanStep == 1) {
				s32 sz = Memory::ReadOrException_U32(scanInfosAddr);
				// Get required buffer size
				if (hleCall(sceNetAdhocctl, int, sceNetAdhocctlGetScanInfo, scanInfosAddr, 0) >= 0) {
					s32 reqsz = Memory::ReadOrException_U32(scanInfosAddr);
					if (reqsz > sz) {
						sz = reqsz;
						userMemory.Free(scanInfosAddr);
						u32 structsz = sz + sizeof(s32);
						scanInfosAddr = userMemory.Alloc(structsz, false, "NetconfScanInfo");
						// TODO: What if scanInfosAddr is not valid?
						Memory::WriteOrException_U32(sz, scanInfosAddr);
					}
					if (reqsz > 0) {
						if (hleCall(sceNetAdhocctl, int, sceNetAdhocctlGetScanInfo, scanInfosAddr, scanInfosAddr + (u32)sizeof(s32)) >= 0) {
							ScanInfos* scanInfos = (ScanInfos*)Memory::GetPointerOrException(scanInfosAddr);
							int n = scanInfos->sz / sizeof(SceNetAdhocctlScanInfoEmu);
							// Assuming returned SceNetAdhocctlScanInfoEmu(s) are contiguous where next is pointing to current addr + sizeof(SceNetAdhocctlScanInfoEmu)
							while (n > 0) {
								SceNetAdhocctlScanInfoEmu* si = (SceNetAdhocctlScanInfoEmu*)Memory::GetPointerOrException(scanInfosAddr + sizeof(s32) + sizeof(SceNetAdhocctlScanInfoEmu) * (n - 1LL));
								if (memcmp(si->group_name.data, request.NetconfData->groupName, ADHOCCTL_GROUPNAME_LEN) == 0) {
									// Moving found group info to the front so we can use it on sceNetAdhocctlJoin easily
									memcpy((char*)scanInfos + sizeof(s32), si, sizeof(SceNetAdhocctlScanInfoEmu));
									scanStep = 2;
									break;
								}
								n--;
							}
							// Target group not found, try to scan again later
							if (n <= 0) {
								scanStep = 0;
							}
						}
					}
					// No group found, try to scan again later
					else {
						scanStep = 0;
					}
				}
			}
			else if (scanStep == 2) {
				if (connResult < 0) {
					connResult = hleCall(sceNetAdhocctl, int, sceNetAdhocctlJoin, scanInfosAddr + (u32)sizeof(s32));
					if (connResult >= 0) {
						// We are done!
						FreeScanInfos();
					}
				}
			}
			break;
		default:
			if (connResult < 0) {
				connResult = hleCall(sceNetAdhocctl, int, sceNetAdhocctlConnect, request.NetconfData->groupName);
			}
			break;
		}
	}

	// The Netconf dialog stays visible until the network reaches the state ADHOCCTL_STATE_CONNECTED.
	if (state == ADHOCCTL_STATE_CONNECTED) {
		Transition(NetconfStage::SUCCESS);
		return;
	}

	if (request.netAction == NETCONF_JOIN_ADHOC && IsButtonPressed(cancelButtonFlag)) {
		Transition(NetconfStage::CANCELLED);
	}
}

// Adhoc connect timed out. "An internal error has occurred." + Back.
void PSPNetconfDialog::UpdateFail() {
	auto di = GetI18NCategory(I18NCat::DIALOG);

	// A connection that lands late still completes the dialog (the original code
	// kept checking for ADHOCCTL_STATE_CONNECTED even on the timeout screen).
	if (NetAdhocctl_GetState() == ADHOCCTL_STATE_CONNECTED) {
		Transition(NetconfStage::SUCCESS);
		return;
	}

	PPGeDrawRect(0, 0, 480, 272, CalcFadedColor(0xC0C8B2AC));
	DrawBanner();
	DrawIndicator();

	// FIXME: Do we need to show error message?
	std::string message(di->T("InternalError", "An internal error has occurred."));
	DisplayMessage2(message + StringFromFormat("\n(%08X)", connResult));
	DisplayButtons(DS_BUTTON_CANCEL, di->T("Back"));

	if (IsButtonPressed(cancelButtonFlag)) {
		Transition(NetconfStage::CANCELLED);
	}
}

int PSPNetconfDialog::Update(int animSpeed) {
	if (ReadStatus() != SCE_UTILITY_STATUS_RUNNING) {
		return SCE_ERROR_UTILITY_INVALID_STATUS;
	}

	UpdateButtons();
	UpdateCommon();
	u64 now = (u64)(time_now_d() * 1000000.0);

	// The infra json download runs alongside whatever stage is active.
	std::string json;
	if (!jsonReady_ && PollInfraJsonDownload(&json)) {
		if (!json.empty()) {
			if (!LoadAutoDNS(json)) {
				// If the JSON parse fails, throw away the cache file at least.
				ERROR_LOG(Log::sceNet, "Failed to parse bad json. Deleting cache file.");
				DeleteAutoDNSCacheFile();
			} else {
				DEBUG_LOG(Log::sceNet, "Got and processed the AutoDNS json.");
			}
		} else {
			// TODO: Show a notice?
			WARN_LOG(Log::sceNet, "Failed to get json file. Autoconfig will not work.");
		}
		jsonReady_ = true;
	}

	UpdateFade(animSpeed);
	StartDraw();

	switch (stage) {
	case NetconfStage::INIT:
		// Route by requested action. It seems JPCSP doesn't check for NETCONF_STATUS_APNET.
		switch (request.netAction) {
		case NETCONF_CONNECT_APNET:
		case NETCONF_STATUS_APNET:
		case NETCONF_CONNECT_APNET_LAST:
			if (!g_Config.bEnableWlan) {
				Transition(NetconfStage::NO_WLAN);
				break;
			}
			// Pick up connections edited since sceNetApctlInit, and the adapters' current state.
			NetApctlGenerateConfigs();
			if (request.netAction == NETCONF_CONNECT_APNET_LAST && g_Config.bNetAutoConnect && NetApctlGetLatestConf() > 0) {
				// "Connect to the last-used config" without the picker, unless the
				// latest config has a connection problem: that turns auto-connect
				// off (any later successful connection turns it back on).
				const NetApctlConfig *conf = NetApctlGetConf(NetApctlGetLatestConf());
				const char *problem = conf ? NetApctlConfProblem(*conf) : nullptr;
				if (conf && !problem) {
					chosenConfId_ = NetApctlGetLatestConf();
					Transition(NetconfStage::APNET_CONNECT);
					break;
				}
				if (problem) {
					WARN_LOG(Log::sceNet, "Netconf: auto-connect to '%s' skipped (%s)", conf->cnf_name.c_str(), problem);
					NetApctlSetAutoConnect(false, problem);
				}
			}
			Transition(NetconfStage::SELECT_CONNECTION);
			break;
		case NETCONF_CONNECT_ADHOC:
		case NETCONF_CREATE_ADHOC:
		case NETCONF_JOIN_ADHOC:
			Transition(NetconfStage::ADHOC_CONNECT);
			break;
		default:
			WARN_LOG(Log::sceUtility, "PSPNetconfDialog: unknown netAction %d", request.netAction);
			Transition(NetconfStage::CANCELLED);
			break;
		}
		break;

	case NetconfStage::NO_WLAN:
		UpdateNoWlan();
		break;

	case NetconfStage::SELECT_CONNECTION:
		UpdateSelectConnection();
		break;

	case NetconfStage::OPTIONS:
		UpdateOptions();
		break;

	case NetconfStage::CONFIRM_DELETE:
		UpdateConfirmDelete();
		break;

	case NetconfStage::INFO:
		UpdateInfo();
		break;

	case NetconfStage::WIZARD_NAME:
		UpdateWizardName();
		break;

	case NetconfStage::WIZARD_ADAPTER:
		UpdateWizardAdapter();
		break;

	case NetconfStage::WIZARD_IP:
		UpdateWizardIP();
		break;

	case NetconfStage::WIZARD_LIST:
		UpdateWizardList();
		break;

	case NetconfStage::WIZARD_SAVE:
		UpdateWizardSave();
		break;

	case NetconfStage::WIZARD_CANCEL:
		UpdateWizardCancel();
		break;

	case NetconfStage::MESSAGE:
		UpdateMessage();
		break;

	case NetconfStage::APNET_CONNECT:
		UpdateApnetConnect(now);
		break;

	case NetconfStage::APNET_GETTING_IP:
		UpdateApnetGettingIP(now);
		break;

	case NetconfStage::ADHOC_CONNECT:
		UpdateAdhocConnect(now);
		break;

	case NetconfStage::FAIL:
		UpdateFail();
		break;

	case NetconfStage::SUCCESS:
		FinishDialog();
		break;

	case NetconfStage::CANCELLED:
		// PSP2i exits quietly on 1 and shows its error 2001 for anything else that isn't 0.
		request.common.result = finishResult_;
		FinishDialog();
		break;
	}

	EndDraw();

	if (ReadStatus() == SCE_UTILITY_STATUS_FINISHED || pendingStatus == SCE_UTILITY_STATUS_FINISHED)
		Memory::Memcpy(requestAddr, &request, request.common.size, "NetConfDialogParam");

	return 0;
}

int PSPNetconfDialog::Shutdown(bool force) {
	if (ReadStatus() != SCE_UTILITY_STATUS_FINISHED && !force)
		return SCE_ERROR_UTILITY_INVALID_STATUS;

	PSPDialog::Shutdown(force);
	if (!force) {
		ChangeStatusShutdown(NET_SHUTDOWN_DELAY_US);
	} else {
		// Update() no longer runs to write the result or drop the scan list.
		FreeScanInfos();
		if (request.common.result == SCE_UTILITY_DIALOG_RESULT_ABORT && Memory::IsValidRange(requestAddr, request.common.size)) {
			Memory::Memcpy(requestAddr, &request, request.common.size, "NetConfDialogParam");
		}
	}

	return 0;
}

void PSPNetconfDialog::DoState(PointerWrap &p) {
	PSPDialog::DoState(p);

	auto s = p.Section("PSPNetconfigDialog", 0, 4);
	if (!s)
		return;

	Do(p, request);
	if (s >= 2) {
		Do(p, scanInfosAddr);
		Do(p, scanStep);
		Do(p, connResult);
	}
	else {
		scanInfosAddr = 0;
		scanStep = 0;
		connResult = -1;
	}
	if (s >= 3) {
		Do(p, stage);
	} else {
		// Old save: INIT re-routes by netAction, and the connect stages only act
		// on the live apctl/adhocctl state, so recovery is natural.
		stage = NetconfStage::INIT;
	}
	if (s >= 4) {
		Do(p, selectedRow_);
		Do(p, chosenConfId_);
	} else {
		selectedRow_ = -1;
		chosenConfId_ = 1;
	}

	if (p.mode == p.MODE_READ) {
		startTime = 0;
		listTop_ = 0;
		// The option and wizard pages keep their state out of the savestate.
		if (stage > NetconfStage::CANCELLED) {
			stage = NetconfStage::SELECT_CONNECTION;
		}
	}
}

pspUtilityDialogCommon* PSPNetconfDialog::GetCommonParam()
{
	return &request.common;
}
