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

#include <cstring>

#include "Common/Net/SocketCompat.h"
#include "Core/HLE/InetPeerRegistry.h"
#include "Core/HLE/NpTypes.h"
#include "Core/HLE/sceNet.h"

InetPeerRegistry g_inetPeers;

static const int INET_ENOENT = 2;

// FUN_0001f694 walks the interface address list: the loopback interface sceNetInetInit
// configures (127.0.0.1) and the one address the emulated console has.
bool InetIsOwnAddress(u32 addr) {
	return addr != 0 && (addr == htonl(INADDR_LOOPBACK) || addr == netInfo.localAddr.load());
}

int InetPeerRegistry::FindExact(u32 addr, u16 port) const {
	for (size_t i = 0; i < entries_.size(); i++) {
		if (entries_[i].addr == addr && entries_[i].port == port) {
			return (int)i;
		}
	}
	return -1;
}

int InetPeerRegistry::FindLocked(u32 addr, u16 port) const {
	if (InetIsOwnAddress(addr)) {
		const int local = FindExact(htonl(INADDR_LOOPBACK), port);
		if (local >= 0) {
			return local;
		}
	}
	return FindExact(addr, port);
}

void InetPeerRegistry::AddLocked(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE], u16 mappedPort) {
	const int index = FindLocked(addr, port);
	if (index < 0) {
		InetPeerEntry entry;
		entry.addr = addr;
		entry.port = port;
		memcpy(entry.key, key, INET_PEER_KEY_SIZE);
		entry.mappedPort = mappedPort;
		entry.refCount = 1;
		// The firmware links new entries at the head.
		entries_.insert(entries_.begin(), entry);
		return;
	}
	InetPeerEntry &entry = entries_[index];
	if (memcmp(entry.key, key, INET_PEER_KEY_SIZE) == 0) {
		entry.refCount++;
	} else {
		memcpy(entry.key, key, INET_PEER_KEY_SIZE);
		entry.refCount = 1;
	}
}

void InetPeerRegistry::Add(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE], u16 mappedPort) {
	std::lock_guard<std::mutex> guard(lock_);
	AddLocked(addr, port, key, mappedPort);
}

int InetPeerRegistry::Remove(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE]) {
	InetPeerEntry removed;
	InetPeerResetHook hook = nullptr;
	{
		std::lock_guard<std::mutex> guard(lock_);
		const int index = FindLocked(addr, port);
		if (index < 0) {
			return INET_ENOENT;
		}
		InetPeerEntry &entry = entries_[index];
		if (memcmp(entry.key, key, INET_PEER_KEY_SIZE) != 0) {
			return 0;
		}
		if (--entry.refCount >= 1) {
			return 0;
		}
		removed = entry;
		entries_.erase(entries_.begin() + index);
		hook = resetHook_;
	}
	if (hook) {
		hook(removed.addr, removed.port);
	}
	return 0;
}

void InetPeerRegistry::Flush() {
	std::vector<InetPeerEntry> removed;
	InetPeerResetHook hook = nullptr;
	{
		std::lock_guard<std::mutex> guard(lock_);
		enabled_ = false;
		memset(ownKey_, 0, sizeof(ownKey_));
		removed.swap(entries_);
		hook = resetHook_;
	}
	if (hook) {
		for (const InetPeerEntry &entry : removed) {
			hook(entry.addr, entry.port);
		}
	}
}

void InetPeerRegistry::SetOwnKey(const u8 key[INET_PEER_KEY_SIZE]) {
	std::lock_guard<std::mutex> guard(lock_);
	memcpy(ownKey_, key, INET_PEER_KEY_SIZE);
	AddLocked(htonl(INADDR_LOOPBACK), htons(SCE_SIGN_PORT), key, 0);
	enabled_ = true;
}

void InetPeerRegistry::GetOwnKey(u8 key[INET_PEER_KEY_SIZE]) {
	std::lock_guard<std::mutex> guard(lock_);
	memcpy(key, ownKey_, INET_PEER_KEY_SIZE);
}

bool InetPeerRegistry::Enabled() {
	std::lock_guard<std::mutex> guard(lock_);
	return enabled_;
}

void InetPeerRegistry::SetGlobalMappedPort(u16 port) {
	std::lock_guard<std::mutex> guard(lock_);
	globalMappedPort_ = port;
}

u16 InetPeerRegistry::GlobalMappedPort() {
	std::lock_guard<std::mutex> guard(lock_);
	return globalMappedPort_;
}

bool InetPeerRegistry::Lookup(u32 addr, u16 port, InetPeerEntry *entry) {
	std::lock_guard<std::mutex> guard(lock_);
	const int index = FindLocked(addr, port);
	if (index < 0) {
		return false;
	}
	if (entry) {
		*entry = entries_[index];
	}
	return true;
}

std::vector<InetPeerEntry> InetPeerRegistry::Snapshot() {
	std::lock_guard<std::mutex> guard(lock_);
	return entries_;
}

void InetPeerRegistry::QueueAdd(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE], u16 mappedPort) {
	Queued queued;
	queued.op = QueuedOp::ADD;
	queued.entry.addr = addr;
	queued.entry.port = port;
	memcpy(queued.entry.key, key, INET_PEER_KEY_SIZE);
	queued.entry.mappedPort = mappedPort;
	std::lock_guard<std::mutex> guard(lock_);
	queue_.push_back(queued);
}

void InetPeerRegistry::QueueAddOnce(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE], u16 mappedPort) {
	Queued queued;
	queued.op = QueuedOp::ADD_ONCE;
	queued.entry.addr = addr;
	queued.entry.port = port;
	memcpy(queued.entry.key, key, INET_PEER_KEY_SIZE);
	queued.entry.mappedPort = mappedPort;
	std::lock_guard<std::mutex> guard(lock_);
	queue_.push_back(queued);
}

void InetPeerRegistry::QueueRemove(u32 addr, u16 port, const u8 key[INET_PEER_KEY_SIZE]) {
	Queued queued;
	queued.op = QueuedOp::REMOVE;
	queued.entry.addr = addr;
	queued.entry.port = port;
	memcpy(queued.entry.key, key, INET_PEER_KEY_SIZE);
	std::lock_guard<std::mutex> guard(lock_);
	queue_.push_back(queued);
}

void InetPeerRegistry::ApplyQueued() {
	std::vector<Queued> queue;
	{
		std::lock_guard<std::mutex> guard(lock_);
		if (queue_.empty()) {
			return;
		}
		queue.swap(queue_);
	}
	for (const Queued &queued : queue) {
		const InetPeerEntry &entry = queued.entry;
		switch (queued.op) {
		case QueuedOp::ADD:
			Add(entry.addr, entry.port, entry.key, entry.mappedPort);
			break;
		case QueuedOp::ADD_ONCE:
		{
			std::lock_guard<std::mutex> guard(lock_);
			if (FindExact(entry.addr, entry.port) < 0) {
				AddLocked(entry.addr, entry.port, entry.key, entry.mappedPort);
			}
			break;
		}
		case QueuedOp::REMOVE:
			Remove(entry.addr, entry.port, entry.key);
			break;
		}
	}
}

void InetPeerRegistry::SetResetHook(InetPeerResetHook hook) {
	std::lock_guard<std::mutex> guard(lock_);
	resetHook_ = hook;
}

void InetPeerRegistry::Clear() {
	std::lock_guard<std::mutex> guard(lock_);
	entries_.clear();
	queue_.clear();
	memset(ownKey_, 0, sizeof(ownKey_));
	enabled_ = false;
	globalMappedPort_ = 0;
}
