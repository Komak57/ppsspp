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
#include <vector>

#include "Common/CommonTypes.h"

// The P2P peer registry of OFW 6.60 pspnet_inet.prx (list head DAT_00035a94), with the state the
// 'P' ioctls keep beside it. The np modules program it through sceNetInet_lib_AEE60F84; the
// handler is FUN_0001e8b0. Addresses and ports are in network order throughout.
//
// The firmware runs all of this under spl. Here the state has a mutex so any thread may read
// it, but mutations belong to the emu thread (removing an entry resets that peer's streams).
// Other threads use the Queue calls, and the emu thread applies them with ApplyQueued().

const int INET_PEER_KEY_SIZE = 16;

struct InetPeerEntry {
	u32 addr = 0;        // entry+0xc
	u16 port = 0;        // entry+0xa
	u8 key[INET_PEER_KEY_SIZE]{};  // entry+0x18
	u16 mappedPort = 0;  // entry+0x28: the local real port to use for this peer, 0 for the global one
	int refCount = 0;    // entry+0x2c
};

// Runs when an entry goes away (FUN_00027a9c: every framed stream to that peer is reset).
typedef void (*InetPeerResetHook)(u32 addr, u16 port);

class InetPeerRegistry {
public:
	// ioctl 0x802450CB, FUN_0001eb98. A new entry starts with count 1. An existing one with the
	// same key gains a reference; with another key it takes the new key and count 1 (its mapped
	// port is left as it was).
	void Add(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE], u16 mappedPort);
	// ioctl 0x802450CC, FUN_0001ecbc. Returns the PSP errno: ENOENT (2) when absent. A different
	// key is success with nothing done. Otherwise one reference less, and at zero the entry is
	// unlinked and the reset hook runs.
	int Remove(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE]);
	// ioctl 0x200050C8, FUN_0001ea58: forgets the own key and every entry, each through the hook.
	void Flush();
	// ioctl 0x802450C9: stores the key, files a self entry under 127.0.0.1:3658 with it and no
	// mapped port, and enables the registry (DAT_000324b0).
	void SetOwnKey(const u8 key[INET_PEER_KEY_SIZE]);
	// ioctl 0xC02450CA.
	void GetOwnKey(u8 key[INET_PEER_KEY_SIZE]);
	bool Enabled();
	// ioctls 0x800250CF / 0xC00250D0, DAT_00035a98.
	void SetGlobalMappedPort(u16 port);
	u16 GlobalMappedPort();

	// FUN_0001eae0. When addr is one of the console's own (FUN_0001f694), an entry filed under
	// 127.0.0.1 with that port wins; then the exact (addr, port). False when there is none.
	bool Lookup(u32 addr, u16 port, InetPeerEntry *entry = nullptr);

	std::vector<InetPeerEntry> Snapshot();

	// Any thread. Applied in order by the next ApplyQueued().
	void QueueAdd(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE], u16 mappedPort);
	void QueueRemove(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE]);
	// QueueAdd unless the exact (addr, port) is already there (no extra reference).
	void QueueAddOnce(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE], u16 mappedPort);
	// Emu thread.
	void ApplyQueued();

	void SetResetHook(InetPeerResetHook hook);
	// Drops everything without the hook, for shutdown.
	void Clear();

private:
	enum class QueuedOp {
		ADD,
		ADD_ONCE,
		REMOVE,
	};
	struct Queued {
		QueuedOp op;
		InetPeerEntry entry;
	};

	int FindExact(u32 addr, u16 port) const;
	int FindLocked(u32 addr, u16 port) const;
	void AddLocked(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE], u16 mappedPort);

	std::mutex lock_;
	std::vector<InetPeerEntry> entries_;
	std::vector<Queued> queue_;
	u8 ownKey_[INET_PEER_KEY_SIZE]{};
	bool enabled_ = false;
	u16 globalMappedPort_ = 0;
	InetPeerResetHook resetHook_ = nullptr;
};

extern InetPeerRegistry g_inetPeers;

// Whether addr (network order) is one of the console's own (pspnet_inet FUN_0001f694).
bool InetIsOwnAddress(u32 addr);
