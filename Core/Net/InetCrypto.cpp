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

#include "Common/Crypto/sha1.h"
#include "Core/Net/InetCrypto.h"
#include "Core/Net/InetFrame.h"
#include "ext/libkirk/AES.h"

namespace InetCrypto {

bool ModeEncrypts(u8 mode) {
	const u8 kind = mode & InetFrame::MODE_KIND_MASK;
	return kind == InetFrame::DGRAM_ENCRYPT || kind == InetFrame::DGRAM_ENCRYPT_MAC ||
		kind == InetFrame::STREAM_ENCRYPT || kind == InetFrame::STREAM_ENCRYPT_MAC;
}

bool ModeHasMac(u8 mode) {
	const u8 kind = mode & InetFrame::MODE_KIND_MASK;
	return kind == InetFrame::DGRAM_MAC || kind == InetFrame::DGRAM_ENCRYPT_MAC ||
		kind == InetFrame::STREAM_MAC || kind == InetFrame::STREAM_ENCRYPT_MAC;
}

size_t Overhead(bool encrypt, bool mac) {
	return (encrypt ? FIELD_SIZE : 0) + (mac ? FIELD_SIZE : 0);
}

static void EncryptPieceCtx(AES_ctx *aes, const u8 iv[BLOCK_SIZE], const u8 *src, u8 *dst, size_t len) {
	const size_t whole = len & ~(BLOCK_SIZE - 1);
	const size_t tail = len - whole;
	u8 chain[BLOCK_SIZE];
	memcpy(chain, iv, BLOCK_SIZE);
	for (size_t at = 0; at < whole; at += BLOCK_SIZE) {
		u8 block[BLOCK_SIZE];
		for (size_t i = 0; i < BLOCK_SIZE; i++) {
			block[i] = src[at + i] ^ chain[i];
		}
		AES_encrypt(aes, block, chain);
		memcpy(dst + at, chain, BLOCK_SIZE);
	}
	if (tail != 0) {
		u8 pad[BLOCK_SIZE];
		AES_encrypt(aes, chain, pad);
		for (size_t i = 0; i < tail; i++) {
			dst[whole + i] = src[whole + i] ^ pad[i];
		}
	}
}

static void DecryptPieceCtx(AES_ctx *aes, const u8 iv[BLOCK_SIZE], const u8 *src, u8 *dst, size_t len) {
	const size_t whole = len & ~(BLOCK_SIZE - 1);
	const size_t tail = len - whole;
	u8 chain[BLOCK_SIZE];
	memcpy(chain, iv, BLOCK_SIZE);
	for (size_t at = 0; at < whole; at += BLOCK_SIZE) {
		u8 cipher[BLOCK_SIZE];
		u8 block[BLOCK_SIZE];
		memcpy(cipher, src + at, BLOCK_SIZE);
		AES_decrypt(aes, cipher, block);
		for (size_t i = 0; i < BLOCK_SIZE; i++) {
			dst[at + i] = block[i] ^ chain[i];
		}
		memcpy(chain, cipher, BLOCK_SIZE);
	}
	if (tail != 0) {
		u8 pad[BLOCK_SIZE];
		AES_encrypt(aes, chain, pad);
		for (size_t i = 0; i < tail; i++) {
			dst[whole + i] = src[whole + i] ^ pad[i];
		}
	}
}

void EncryptPiece(const u8 key[KEY_SIZE], const u8 iv[BLOCK_SIZE], const u8 *src, u8 *dst, size_t len) {
	AES_ctx aes;
	AES_set_key(&aes, key, 128);
	EncryptPieceCtx(&aes, iv, src, dst, len);
}

void DecryptPiece(const u8 key[KEY_SIZE], const u8 iv[BLOCK_SIZE], const u8 *src, u8 *dst, size_t len) {
	AES_ctx aes;
	AES_set_key(&aes, key, 128);
	DecryptPieceCtx(&aes, iv, src, dst, len);
}

void HmacSha1(const u8 *key, size_t keyLen, const u8 *data, size_t len, u8 digest[DIGEST_SIZE]) {
	// sha1_hmac only reads through these.
	u8 none = 0;
	sha1_hmac(const_cast<u8 *>(key), (int)keyLen, data ? const_cast<u8 *>(data) : &none, (int)len, digest);
}

void Seal(const u8 peerKey[KEY_SIZE], bool encrypt, bool mac, const u8 iv[FIELD_SIZE], const u8 *data, size_t len, std::vector<u8> *out) {
	const size_t start = out->size();
	const size_t overhead = Overhead(encrypt, mac);
	out->resize(start + overhead + len);
	u8 *body = out->data() + start + overhead;
	if (encrypt) {
		// local_120..local_114: the two random words, then the same two again.
		u8 fullIv[BLOCK_SIZE];
		memcpy(fullIv, iv, FIELD_SIZE);
		memcpy(fullIv + FIELD_SIZE, iv, FIELD_SIZE);
		AES_ctx aes;
		AES_set_key(&aes, peerKey, 128);
		for (size_t at = 0; at < len; at += PIECE_SIZE) {
			const size_t piece = len - at < PIECE_SIZE ? len - at : PIECE_SIZE;
			EncryptPieceCtx(&aes, fullIv, data + at, body + at, piece);
		}
		memcpy(out->data() + start, iv, FIELD_SIZE);
	} else if (len > 0) {
		memcpy(body, data, len);
	}
	if (mac) {
		// Over what is sent after the two fields: the ciphertext when encrypting.
		u8 digest[DIGEST_SIZE];
		HmacSha1(peerKey, KEY_SIZE, body, len, digest);
		memcpy(out->data() + start + (encrypt ? FIELD_SIZE : 0), digest, FIELD_SIZE);
	}
}

OpenResult Open(const u8 *ownKey, u8 mode, const u8 *body, size_t len, std::vector<u8> *out) {
	const bool encrypt = ModeEncrypts(mode);
	const bool mac = ModeHasMac(mode);
	const size_t field = (mode & InetFrame::MODE_NO_LENGTH) ? FIELD_SIZE_COMPACT : FIELD_SIZE;
	out->clear();

	u8 fullIv[BLOCK_SIZE];
	if (encrypt) {
		if (len < field) {
			return OpenResult::IV_SHORT;
		}
		for (size_t at = 0; at < BLOCK_SIZE; at += field) {
			memcpy(fullIv + at, body, field);
		}
		body += field;
		len -= field;
	}
	if (mac) {
		if (len < field) {
			return OpenResult::MAC_SHORT;
		}
		const u8 *sent = body;
		body += field;
		len -= field;
		if (!ownKey) {
			return OpenResult::NO_OWN_KEY;
		}
		u8 digest[DIGEST_SIZE];
		HmacSha1(ownKey, KEY_SIZE, body, len, digest);
		if (memcmp(digest, sent, field) != 0) {
			return OpenResult::BAD_MAC;
		}
	}
	if (!encrypt) {
		out->assign(body, body + len);
		return OpenResult::OK;
	}
	if (!ownKey) {
		return OpenResult::NO_OWN_KEY;
	}
	if (len == 0) {
		return OpenResult::EMPTY;
	}
	out->resize(len);
	AES_ctx aes;
	AES_set_key(&aes, ownKey, 128);
	for (size_t at = 0; at < len; at += PIECE_SIZE) {
		const size_t piece = len - at < PIECE_SIZE ? len - at : PIECE_SIZE;
		DecryptPieceCtx(&aes, fullIv, body + at, out->data() + at, piece);
	}
	return OpenResult::OK;
}

const char *OpenResultName(OpenResult result) {
	switch (result) {
	case OpenResult::OK: return "ok";
	case OpenResult::IV_SHORT: return "iv-short";
	case OpenResult::MAC_SHORT: return "mac-short";
	case OpenResult::NO_OWN_KEY: return "no-own-key";
	case OpenResult::BAD_MAC: return "bad-mac";
	case OpenResult::EMPTY: return "empty";
	default: return "?";
	}
}

}  // namespace InetCrypto
