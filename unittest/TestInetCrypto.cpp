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
#include <cstdio>
#include <vector>

#include "Common/CommonTypes.h"
#include "Core/Net/InetCrypto.h"
#include "Core/Net/InetFrame.h"
#include "Core/HLE/InetConnDgram.h"
#include "UnitTest.h"

using namespace InetCrypto;

static std::vector<u8> FromHex(const char *hex) {
	std::vector<u8> out;
	for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
		unsigned int byte = 0;
		sscanf(hex + i, "%2x", &byte);
		out.push_back((u8)byte);
	}
	return out;
}

static std::vector<u8> Pattern(size_t len, u8 seed) {
	std::vector<u8> out(len);
	for (size_t i = 0; i < len; i++) {
		out[i] = (u8)(i * 7 + seed + (i >> 8));
	}
	return out;
}

static const u8 KEY_A[KEY_SIZE] = { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00 };
static const u8 KEY_B[KEY_SIZE] = { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x01 };
static const u8 IV_A[FIELD_SIZE] = { 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18 };

// Published vectors through the two primitives everything else is made of.
static bool TestPrimitives() {
	// NIST SP 800-38A F.2.1 and F.2.2, CBC-AES128.
	const std::vector<u8> key = FromHex("2b7e151628aed2a6abf7158809cf4f3c");
	const std::vector<u8> iv = FromHex("000102030405060708090a0b0c0d0e0f");
	const std::vector<u8> plain = FromHex(
		"6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
		"30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
	const std::vector<u8> cipher = FromHex(
		"7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
		"73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
	std::vector<u8> out(plain.size());
	EncryptPiece(key.data(), iv.data(), plain.data(), out.data(), plain.size());
	EXPECT_TRUE(out == cipher);
	DecryptPiece(key.data(), iv.data(), cipher.data(), out.data(), cipher.size());
	EXPECT_TRUE(out == plain);
	// In place, as the firmware runs it.
	out = plain;
	EncryptPiece(key.data(), iv.data(), out.data(), out.data(), out.size());
	EXPECT_TRUE(out == cipher);
	DecryptPiece(key.data(), iv.data(), out.data(), out.data(), out.size());
	EXPECT_TRUE(out == plain);

	// A piece shorter than a block is XORed with E(IV): the first block of NIST's CFB128
	// vector (F.3.13) has the same key, IV and plaintext.
	const std::vector<u8> cfb = FromHex("3b3fd92eb72dad20333449f8e83cfb4a");
	for (size_t len = 1; len < BLOCK_SIZE; len++) {
		out.assign(len, 0);
		EncryptPiece(key.data(), iv.data(), plain.data(), out.data(), len);
		EXPECT_TRUE(memcmp(out.data(), cfb.data(), len) == 0);
		DecryptPiece(key.data(), iv.data(), cfb.data(), out.data(), len);
		EXPECT_TRUE(memcmp(out.data(), plain.data(), len) == 0);
	}
	// A tail after whole blocks is XORed with E(last ciphertext block), which is how block 2
	// of the same CFB128 vector is made from block 1: C2 = P2 ^ E(C1).
	{
		const std::vector<u8> cfb2 = FromHex("c8a64537a0b3a93fcde3cdad9f1ce58b");
		std::vector<u8> in(cfb);
		in.insert(in.end(), cfb2.begin(), cfb2.begin() + 9);
		out.assign(in.size(), 0);
		DecryptPiece(key.data(), iv.data(), in.data(), out.data(), in.size());
		EXPECT_TRUE(memcmp(out.data() + 16, plain.data() + 16, 9) == 0);
		// And back: the same 25 bytes of plaintext give those 9 bytes again.
		std::vector<u8> back(out.size());
		EncryptPiece(key.data(), iv.data(), out.data(), back.data(), out.size());
		EXPECT_TRUE(back == in);
	}

	// RFC 2202, HMAC-SHA1 test cases 1, 2 and 3.
	u8 digest[DIGEST_SIZE];
	const std::vector<u8> key1(20, 0x0b);
	HmacSha1(key1.data(), key1.size(), (const u8 *)"Hi There", 8, digest);
	EXPECT_TRUE(FromHex("b617318655057264e28bc0b6fb378c8ef146be00") == std::vector<u8>(digest, digest + DIGEST_SIZE));
	HmacSha1((const u8 *)"Jefe", 4, (const u8 *)"what do ya want for nothing?", 28, digest);
	EXPECT_TRUE(FromHex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79") == std::vector<u8>(digest, digest + DIGEST_SIZE));
	const std::vector<u8> key3(20, 0xaa);
	const std::vector<u8> data3(50, 0xdd);
	HmacSha1(key3.data(), key3.size(), data3.data(), data3.size(), digest);
	EXPECT_TRUE(FromHex("125d7342b9ac11cd91a39af48aa17b4f63f175d3") == std::vector<u8>(digest, digest + DIGEST_SIZE));
	return true;
}

// A whole sealed body, worked out with openssl (aes-128-cbc -nopad over the 32 whole bytes,
// aes-128-ecb of the last ciphertext block for the 5-byte tail) and Python's hmac.
static bool TestSealVector() {
	std::vector<u8> plain(37);
	for (size_t i = 0; i < plain.size(); i++) {
		plain[i] = (u8)(i * 7 + 3);
	}
	static const u8 cipher[37] = {
		0x59, 0x26, 0x27, 0xae, 0x81, 0x8e, 0x04, 0x82, 0x00, 0xd6, 0xc2, 0x57, 0x9e, 0x61, 0xdf, 0xb0,
		0xa4, 0x85, 0x85, 0xd6, 0x93, 0x87, 0x65, 0xc8, 0x08, 0x58, 0x5f, 0x1f, 0xb2, 0x08, 0x36, 0xfa,
		0x42, 0x07, 0x46, 0x2c, 0x12,
	};
	static const u8 macOfCipher[FIELD_SIZE] = { 0x70, 0xab, 0x71, 0x7f, 0x82, 0xfa, 0xad, 0x2f };
	static const u8 macOfPlain[FIELD_SIZE] = { 0x53, 0x28, 0xb8, 0x7a, 0x62, 0x3f, 0x93, 0xf6 };

	std::vector<u8> out;
	// Modes 6 and 10: [IV][MAC over the ciphertext][ciphertext].
	Seal(KEY_A, true, true, IV_A, plain.data(), plain.size(), &out);
	EXPECT_EQ_INT((int)out.size(), 8 + 8 + 37);
	EXPECT_TRUE(memcmp(out.data(), IV_A, 8) == 0);
	EXPECT_TRUE(memcmp(out.data() + 8, macOfCipher, 8) == 0);
	EXPECT_TRUE(memcmp(out.data() + 16, cipher, 37) == 0);
	// Modes 4 and 8: [IV][ciphertext].
	out.clear();
	Seal(KEY_A, true, false, IV_A, plain.data(), plain.size(), &out);
	EXPECT_EQ_INT((int)out.size(), 8 + 37);
	EXPECT_TRUE(memcmp(out.data(), IV_A, 8) == 0);
	EXPECT_TRUE(memcmp(out.data() + 8, cipher, 37) == 0);
	// Modes 5 and 9: [MAC over the data][data].
	out.clear();
	Seal(KEY_A, false, true, IV_A, plain.data(), plain.size(), &out);
	EXPECT_EQ_INT((int)out.size(), 8 + 37);
	EXPECT_TRUE(memcmp(out.data(), macOfPlain, 8) == 0);
	EXPECT_TRUE(memcmp(out.data() + 8, plain.data(), 37) == 0);
	// Neither: the data. Seal appends.
	Seal(KEY_A, false, false, IV_A, plain.data(), plain.size(), &out);
	EXPECT_EQ_INT((int)out.size(), 8 + 37 + 37);
	EXPECT_TRUE(memcmp(out.data() + 45, plain.data(), 37) == 0);

	EXPECT_EQ_INT((int)Overhead(false, false), 0);
	EXPECT_EQ_INT((int)Overhead(true, false), 8);
	EXPECT_EQ_INT((int)Overhead(false, true), 8);
	EXPECT_EQ_INT((int)Overhead(true, true), 16);
	return true;
}

static bool TestModes() {
	const bool encrypts[] = { false, true, false, true, false, true, false, true };
	const bool macs[] = { false, false, true, true, false, false, true, true };
	for (u8 mode = 3; mode <= 10; mode++) {
		EXPECT_TRUE(ModeEncrypts(mode) == encrypts[mode - 3]);
		EXPECT_TRUE(ModeHasMac(mode) == macs[mode - 3]);
		EXPECT_TRUE(ModeEncrypts(mode | 0xC0) == encrypts[mode - 3]);
	}
	EXPECT_EQ_INT(InetFrame::ConnDgramMode(true, true), 6);
	EXPECT_EQ_INT(InetFrame::StreamMode(true, true), 10);
	return true;
}

static bool TestRoundTrip() {
	// The largest type-6 payload with both fields: FUN_0001dadc's 0xFFFF limit on the IP
	// packet, less IP, UDP, the 8-byte header and the 16 bytes of crypto.
	const size_t largest = InetConnDgram::MAX_PAYLOAD - 16;
	const size_t sizes[] = { 0, 1, 15, 16, 17, 31, 32, 33, 1436, 1599, 1600, 1601, 3199, 3200, 3201, 9216, largest };
	for (u8 mode = 3; mode <= 10; mode++) {
		const bool encrypt = ModeEncrypts(mode);
		const bool mac = ModeHasMac(mode);
		for (size_t size : sizes) {
			const std::vector<u8> plain = Pattern(size, mode);
			std::vector<u8> sealed;
			Seal(KEY_A, encrypt, mac, IV_A, plain.data(), plain.size(), &sealed);
			EXPECT_EQ_INT((int)sealed.size(), (int)(size + Overhead(encrypt, mac)));
			std::vector<u8> opened;
			const OpenResult result = Open(KEY_A, mode, sealed.data(), sealed.size(), &opened);
			if (encrypt && size == 0) {
				// FUN_0001f1e4 hands back no packet for an encrypted body of no bytes.
				EXPECT_TRUE(result == OpenResult::EMPTY);
				continue;
			}
			EXPECT_TRUE(result == OpenResult::OK);
			EXPECT_TRUE(opened == plain);
			if (encrypt && size >= BLOCK_SIZE) {
				EXPECT_TRUE(memcmp(sealed.data() + Overhead(encrypt, mac), plain.data(), size) != 0);
			}
		}
	}
	return true;
}

// Each 0x640-byte piece starts again from the IV: equal pieces encrypt alike.
static bool TestPieces() {
	std::vector<u8> plain = Pattern(PIECE_SIZE, 9);
	const std::vector<u8> first = plain;
	plain.insert(plain.end(), first.begin(), first.end());
	plain.insert(plain.end(), first.begin(), first.begin() + 21);
	std::vector<u8> sealed;
	Seal(KEY_A, true, false, IV_A, plain.data(), plain.size(), &sealed);
	const u8 *cipher = sealed.data() + FIELD_SIZE;
	EXPECT_TRUE(memcmp(cipher, cipher + PIECE_SIZE, PIECE_SIZE) == 0);
	// The 21-byte last piece is a piece of its own: one block and a tail chained off it.
	std::vector<u8> last(21);
	u8 iv[BLOCK_SIZE];
	memcpy(iv, IV_A, 8);
	memcpy(iv + 8, IV_A, 8);
	EncryptPiece(KEY_A, iv, first.data(), last.data(), 21);
	EXPECT_TRUE(memcmp(cipher + 2 * PIECE_SIZE, last.data(), 21) == 0);
	EXPECT_TRUE(memcmp(cipher, last.data(), 16) == 0);
	EXPECT_TRUE(memcmp(cipher + 16, last.data() + 16, 5) != 0);
	// One piece on its own is what EncryptPiece gives with the doubled IV.
	std::vector<u8> piece(PIECE_SIZE);
	EncryptPiece(KEY_A, iv, first.data(), piece.data(), PIECE_SIZE);
	EXPECT_TRUE(memcmp(cipher, piece.data(), PIECE_SIZE) == 0);
	return true;
}

static bool TestTamper() {
	const std::vector<u8> plain = Pattern(100, 1);
	std::vector<u8> opened;
	// With a MAC, any change to the MAC or to what it covers is caught.
	for (u8 mode : { (u8)5, (u8)6, (u8)9, (u8)10 }) {
		const bool encrypt = ModeEncrypts(mode);
		std::vector<u8> sealed;
		Seal(KEY_A, encrypt, true, IV_A, plain.data(), plain.size(), &sealed);
		const size_t macAt = encrypt ? FIELD_SIZE : 0;
		for (size_t i = macAt; i < sealed.size(); i++) {
			std::vector<u8> bad = sealed;
			bad[i] ^= 0x01;
			EXPECT_TRUE(Open(KEY_A, mode, bad.data(), bad.size(), &opened) == OpenResult::BAD_MAC);
			EXPECT_TRUE(opened.empty());
		}
		// The wrong key.
		EXPECT_TRUE(Open(KEY_B, mode, sealed.data(), sealed.size(), &opened) == OpenResult::BAD_MAC);
		// A byte cut off the end, or added.
		EXPECT_TRUE(Open(KEY_A, mode, sealed.data(), sealed.size() - 1, &opened) == OpenResult::BAD_MAC);
		std::vector<u8> longer = sealed;
		longer.push_back(0);
		EXPECT_TRUE(Open(KEY_A, mode, longer.data(), longer.size(), &opened) == OpenResult::BAD_MAC);
		// No own key (ioctl 0x802450c9 never ran).
		EXPECT_TRUE(Open(nullptr, mode, sealed.data(), sealed.size(), &opened) == OpenResult::NO_OWN_KEY);
	}
	// The IV is outside the MAC: a changed IV opens, with the first block wrong.
	{
		std::vector<u8> sealed;
		Seal(KEY_A, true, true, IV_A, plain.data(), plain.size(), &sealed);
		sealed[0] ^= 0x01;
		EXPECT_TRUE(Open(KEY_A, 6, sealed.data(), sealed.size(), &opened) == OpenResult::OK);
		EXPECT_TRUE(opened != plain);
		EXPECT_TRUE(memcmp(opened.data() + 16, plain.data() + 16, plain.size() - 16) == 0);
	}
	// Without a MAC nothing is checked: the wrong key opens to other bytes.
	for (u8 mode : { (u8)4, (u8)8 }) {
		std::vector<u8> sealed;
		Seal(KEY_A, true, false, IV_A, plain.data(), plain.size(), &sealed);
		EXPECT_TRUE(Open(KEY_B, mode, sealed.data(), sealed.size(), &opened) == OpenResult::OK);
		EXPECT_EQ_INT((int)opened.size(), (int)plain.size());
		EXPECT_TRUE(opened != plain);
		EXPECT_TRUE(Open(nullptr, mode, sealed.data(), sealed.size(), &opened) == OpenResult::NO_OWN_KEY);
	}
	return true;
}

static bool TestTruncated() {
	const u8 bytes[32] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	std::vector<u8> opened;
	for (size_t len = 0; len < 8; len++) {
		EXPECT_TRUE(Open(KEY_A, 4, bytes, len, &opened) == OpenResult::IV_SHORT);
		EXPECT_TRUE(Open(KEY_A, 6, bytes, len, &opened) == OpenResult::IV_SHORT);
		EXPECT_TRUE(Open(KEY_A, 10, bytes, len, &opened) == OpenResult::IV_SHORT);
		EXPECT_TRUE(Open(KEY_A, 5, bytes, len, &opened) == OpenResult::MAC_SHORT);
		EXPECT_TRUE(Open(KEY_A, 9, bytes, len, &opened) == OpenResult::MAC_SHORT);
	}
	for (size_t len = 8; len < 16; len++) {
		EXPECT_TRUE(Open(KEY_A, 6, bytes, len, &opened) == OpenResult::MAC_SHORT);
	}
	// Just the IV: nothing to decrypt.
	EXPECT_TRUE(Open(KEY_A, 4, bytes, 8, &opened) == OpenResult::EMPTY);
	// The short checks come before the key is asked for.
	EXPECT_TRUE(Open(nullptr, 6, bytes, 15, &opened) == OpenResult::MAC_SHORT);
	EXPECT_TRUE(Open(nullptr, 6, bytes, 16, &opened) == OpenResult::NO_OWN_KEY);
	// A plain mode is a copy, key or no key.
	EXPECT_TRUE(Open(nullptr, 3, bytes, 5, &opened) == OpenResult::OK);
	EXPECT_EQ_INT((int)opened.size(), 5);
	EXPECT_TRUE(Open(nullptr, 7, bytes, 0, &opened) == OpenResult::OK);
	EXPECT_TRUE(opened.empty());
	return true;
}

// Mode bit 0x80: the IV and the MAC are 4 bytes, the IV taken four times over. Nothing on a
// PSP sends this; FUN_0001f1e4 reads it.
static bool TestCompact() {
	const std::vector<u8> plain = Pattern(45, 5);
	const u8 iv4[4] = { 0xde, 0xad, 0xbe, 0xef };
	u8 iv[BLOCK_SIZE];
	for (int i = 0; i < 4; i++) {
		memcpy(iv + i * 4, iv4, 4);
	}
	std::vector<u8> cipher(plain.size());
	EncryptPiece(KEY_A, iv, plain.data(), cipher.data(), plain.size());
	u8 digest[DIGEST_SIZE];
	HmacSha1(KEY_A, KEY_SIZE, cipher.data(), cipher.size(), digest);
	std::vector<u8> body(iv4, iv4 + 4);
	body.insert(body.end(), digest, digest + 4);
	body.insert(body.end(), cipher.begin(), cipher.end());
	std::vector<u8> opened;
	EXPECT_TRUE(Open(KEY_A, 0x86, body.data(), body.size(), &opened) == OpenResult::OK);
	EXPECT_TRUE(opened == plain);
	EXPECT_TRUE(Open(KEY_A, 0x8A, body.data(), body.size(), &opened) == OpenResult::OK);
	EXPECT_TRUE(opened == plain);
	body[5] ^= 0x80;
	EXPECT_TRUE(Open(KEY_A, 0x86, body.data(), body.size(), &opened) == OpenResult::BAD_MAC);
	EXPECT_TRUE(Open(KEY_A, 0x86, body.data(), 7, &opened) == OpenResult::MAC_SHORT);
	EXPECT_TRUE(Open(KEY_A, 0x86, body.data(), 3, &opened) == OpenResult::IV_SHORT);
	// The same bytes read in the long form do not open.
	EXPECT_TRUE(Open(KEY_A, 0x06, body.data(), body.size(), &opened) == OpenResult::BAD_MAC);
	return true;
}

bool TestInetCrypto() {
	RET(TestPrimitives());
	RET(TestSealVector());
	RET(TestModes());
	RET(TestRoundTrip());
	RET(TestPieces());
	RET(TestTamper());
	RET(TestTruncated());
	RET(TestCompact());
	return true;
}
