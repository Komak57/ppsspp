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

#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "Core/Config.h"
#include "Core/Dialog/PSPDialog.h"
#include "Core/HLE/sceNetApctl.h"
#include "Core/MemMapHelpers.h"

struct SceUtilityNetconfData {
	char groupName[8];
	int timeout;
};

struct SceUtilityNetconfParam {
	pspUtilityDialogCommon common;
	int netAction;				// sets how to connect
	PSPPointer<SceUtilityNetconfData> NetconfData;
	int netHotspot;				// Flag to allow hotspot connections
	int netHotspotConnected;	// Flag to check if a hotspot connection is active
	int netWifiSpot;			// Flag to allow WIFI connections
};

// Stage machine, modeled after PSPNpSigninDialog. Each stage owns one screen (or
// one wait), INIT routes by netAction, and every exit funnels through SUCCESS /
// CANCELLED / FAIL so the finish bookkeeping lives in exactly one place each.
enum class NetconfStage {
	INIT,              // param parsed; route by netAction and WLAN switch
	NO_WLAN,           // "The Wireless switch is off" error screen (infra only)
	SELECT_CONNECTION, // reserved: interface/connection picker (currently pass-through)
	APNET_CONNECT,     // issue sceNetApctlConnect, "Connecting to the access point..."
	APNET_GETTING_IP,  // "Obtaining IP address..." until GOT_IP (and infra json ready)
	ADHOC_CONNECT,     // create/scan+join/connect adhocctl group, "Connecting..."
	SUCCESS,           // finish the dialog with the current (OK) result
	FAIL,              // timeout/internal error screen, Back -> CANCELLED
	CANCELLED,         // finish the dialog with finishResult_

	// Savestates store the value, so new stages go at the end. The pages below are laid out
	// after the OFW 6.60 netconf_dialog.rco (page names in brackets) and cut down to what a
	// saved connection holds here. Their state is not saved: a loaded state lands on the selector.
	OPTIONS,           // [WJ] triangle menu on the selector: Edit / Delete / Information
	CONFIRM_DELETE,    // "Do you want to delete this connection?"
	INFO,              // [ZS] one connection's settings, read-only
	WIZARD_NAME,       // [GA] "Enter the connection name."
	WIZARD_ADAPTER,    // [GN/AD] the host adapter, in place of the WLAN scan
	WIZARD_IP,         // [KB] DHCP or Static
	WIZARD_LIST,       // [NS] "Setting List"
	WIZARD_SAVE,       // [OR] confirm, then write the connection
	WIZARD_CANCEL,     // "Do you want to cancel?"
	MESSAGE,           // one message, then on to messageReturn_
};

class PSPNetconfDialog : public PSPDialog {
public:
	PSPNetconfDialog(UtilityDialogType type) : PSPDialog(type) {}

	int Init(u32 paramAddr);
	int Update(int animSpeed) override;
	int Shutdown(bool force = false) override;
	void DoState(PointerWrap &p) override;
	pspUtilityDialogCommon* GetCommonParam() override;

protected:
	bool UseAutoStatus() override {
		return false;
	}

private:
	void DrawBanner();
	void DrawIndicator();
	void Transition(NetconfStage next);
	void FinishDialog();
	void FreeScanInfos();

	// Stage handlers (one per drawing/waiting stage).
	void UpdateNoWlan();
	void DrawSelectConnection();
	void UpdateSelectConnection();
	void UpdateOptions();
	void UpdateConfirmDelete();
	void UpdateInfo();
	void UpdateWizardName();
	void UpdateWizardAdapter();
	void UpdateWizardIP();
	void UpdateWizardList();
	void UpdateWizardSave();
	void UpdateWizardCancel();
	void UpdateMessage();

	void StartWizard(int index);
	void ShowMessage(std::string_view message, NetconfStage next);
	// Left/right page hint and the cancel prompt. True if the page was left.
	bool WizardCommon(bool canGoBack, bool canContinue, NetconfStage back);
	void DrawHeading(std::string_view text, float rcoY);
	void DrawArrow(float x, float y, float width, float height, bool left, u32 color);
	void DrawGlyphLine(std::string_view text, float y, float scale);
	void DrawRows(const std::vector<std::string> &rows, int focus, int top, int visible, float x, float y, float spacing, bool centered);
	void DrawSettingList(const std::vector<std::pair<std::string, std::string>> &rows, float top, float bottom, float spacing);
	void UpdateApnetConnect(u64 now);
	void UpdateApnetGettingIP(u64 now);
	void UpdateAdhocConnect(u64 now);
	void UpdateFail();

	SceUtilityNetconfParam request{};
	u32 requestAddr = 0;
	int connResult = -1;
	// What the CANCELLED stage reports. Not in savestates: a loaded dialog that is closing
	// reports an abort.
	int finishResult_ = SCE_UTILITY_DIALOG_RESULT_ABORT;
	void Finish(int result);

	u32 scanInfosAddr = 0;
	int scanStep = 0;
	u64 startTime = 0;

	NetconfStage stage = NetconfStage::INIT;
	bool stageEntered_ = false;  // one-shot work guard, armed by Transition()
	bool jsonReady_ = false;

	// Select Connection screen: row 0 = [New Connection], rows 1..N = confIds.
	int selectedRow_ = -1;   // -1 = initialize from the session's latest on entry
	int chosenConfId_ = 1;   // what APNET_CONNECT hands to sceNetApctlConnect
	int listTop_ = 0;        // first visible selector row

	int menuRow_ = 0;        // focus in the options menu or the current wizard list
	int adapterRow_ = 0;     // focus on the wizard's adapter page
	int listScroll_ = 0;     // first visible row of a setting list
	std::string message_;
	NetconfStage messageReturn_ = NetconfStage::SELECT_CONNECTION;

	int wizardIndex_ = -1;   // g_Config.vNetConnections index being edited, -1 = new
	NetConnectionConfig wizard_;
	std::vector<NetApctlConfig> wizardHosts_;
	NetconfStage wizardReturn_ = NetconfStage::WIZARD_NAME;  // where "No" on the cancel prompt goes
	// The host's text input answers on another thread.
	std::mutex nameLock_;
	std::string pendingName_;
	bool namePending_ = false;
};
