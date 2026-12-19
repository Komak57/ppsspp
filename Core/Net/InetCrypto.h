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

#include <cstddef>
#include <vector>

#include "Common/CommonTypes.h"

// The payload crypto of OFW 6.60 pspnet_inet.prx for its P2P socket types: what socket options
// 0x1000 (encrypt) and 0x2000 (MAC) do to a type-6 datagram's payload or a type-10 TCP segment.
// Pure functions over byte buffers. The caller supplies the keys and the IV.
//
// What follows the frame header (after the vports on type 6):
//   modes 4, 8:   [IV 8][ciphertext]
//   modes 5, 9:   [MAC 8][data]
//   modes 6, 10:  [IV 8][MAC 8][ciphertext]
//
// Cipher (FUN_000093ec, FUN_00009570): AES-128 in CBC with the 16-byte registry key used as it
// is. The 8 sent IV bytes twice over are the 16-byte IV. There is no padding: a tail shorter
// than a block is XORed with the AES encryption of the last ciphertext block (of the IV when
// there is none), so the ciphertext is as long as the plaintext. Data is taken 0x640 bytes at a
// time, and every such piece starts again from the IV.
//
// MAC (sceNet_lib_8D34E686 / 3A0668D5 / 4A3E75C1 in pspnet.prx): HMAC-SHA1 with the same key
// over the ciphertext alone (not the header, the vports or the IV), first 8 bytes sent.
//
// The sender uses the key of the destination's registry entry (FUN_0001ed68), the receiver
// its own (DAT_000324b8, FUN_0001f1e4): a key is the one its owner put in its offer.
namespace InetCrypto {

const size_t KEY_SIZE = 16;
// The IV and the MAC as sent. In the compact form (mode bit 0x80), which the firmware reads
// and never sends, each is 4 bytes.
const size_t FIELD_SIZE = 8;
const size_t FIELD_SIZE_COMPACT = 4;
const size_t BLOCK_SIZE = 16;
const size_t PIECE_SIZE = 0x640;
const size_t DIGEST_SIZE = 20;

// By the low nibble of the mode byte (FUN_0001f1e4): 4, 6, 8 and 10 are encrypted; 5, 6, 9
// and 10 carry a MAC.
bool ModeEncrypts(u8 mode);
bool ModeHasMac(u8 mode);

// Bytes Seal adds: 8 for the IV, 8 for the MAC. tcp_segsize (FUN_00026084) gives up the same.
size_t Overhead(bool encrypt, bool mac);

// FUN_0001ed68. Appends [IV][MAC][data] to *out, each part only when asked for. peerKey is
// the destination's registry key; iv is two sceNetRand words on a PSP.
void Seal(const u8 peerKey[KEY_SIZE], bool encrypt, bool mac, const u8 iv[FIELD_SIZE], const u8 *data, size_t len, std::vector<u8> *out);

// In the order FUN_0001f1e4 fails.
enum class OpenResult {
	OK,
	IV_SHORT,    // no room for the IV
	MAC_SHORT,   // no room for the MAC
	NO_OWN_KEY,  // DAT_000324b0 clear: ioctl 0x802450c9 has not run
	BAD_MAC,
	EMPTY,       // an encrypted body of no bytes comes back as no packet
};

// FUN_0001f1e4. body is what follows the frame header, mode the whole mode byte. ownKey is
// null when the console has no key. A mode with neither part copies body to *out.
OpenResult Open(const u8 *ownKey, u8 mode, const u8 *body, size_t len, std::vector<u8> *out);

const char *OpenResultName(OpenResult result);

// The two primitives, for tests against published vectors.
// FUN_000093ec on one piece. src and dst may be the same buffer.
void EncryptPiece(const u8 key[KEY_SIZE], const u8 iv[BLOCK_SIZE], const u8 *src, u8 *dst, size_t len);
// FUN_00009570.
void DecryptPiece(const u8 key[KEY_SIZE], const u8 iv[BLOCK_SIZE], const u8 *src, u8 *dst, size_t len);
void HmacSha1(const u8 *key, size_t keyLen, const u8 *data, size_t len, u8 digest[DIGEST_SIZE]);

}  // namespace InetCrypto
