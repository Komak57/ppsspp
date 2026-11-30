#pragma once

#include <cstdint>
#include <functional>

#include "Common/Net/NetBuffer.h"
#include "HTTPS.h"

namespace core {

	class RequestProgress {
	public:
		explicit RequestProgress(bool* c) : cancelled(c) {
			bytes_read = 0;
		}

		void Update(int64_t downloaded, int64_t totalBytes, bool done);

		float progress = 0.0f;
		float kBps = 0.0f;
		int64_t bytes_read = 0;
		bool* cancelled = nullptr;
		std::function<void(int64_t, int64_t, bool)> callback;
	};

	class Buffer : public net::Buffer {
	public:
		bool FlushSocketSSL(HTTPS_Config* tls, double timeout, bool* cancelled = nullptr);

		int ReadAllWithProgress(int fd, int knownSize, RequestProgress* progress, HTTPS_Config* tls);

		// Returned when nothing was read within `timeout`. Distinct from mbedtls
		// error codes (<= -0x1000) and recv()'s -1.
		static constexpr int READ_ERROR_TIMEOUT = -2;

		// < 0: error
		// >= 0: number of bytes read
		// waitAll=true: loop until sz bytes, EOF, or error (host-thread use).
		// waitAll=false: return as soon as one read produced data (short read,
		// matches firmware ReadData semantics); block only while ZERO bytes are
		// available, bounded by `timeout` seconds (< 0 = unbounded).
		int Read(int fd, size_t sz, HTTPS_Config* tls, double timeout = -1.0, bool *cancelled = nullptr, bool waitAll = true);
		int ReadHTML(int fd, HTTPS_Config* tls);
	};

}
