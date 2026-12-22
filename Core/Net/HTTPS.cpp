#include "Core/Net/HTTPS.h"
#include "Common/Log.h"
#include "Core/HLE/HLE.h"
#include "Common/Net/SocketCompat.h"
#include "Common/Net/Resolve.h"
#include "Common/File/FileDescriptor.h"
#include "Common/TimeUtil.h"

int NetConnectFromConfig(mbedtls_net_context *ctx, const char *host, const char *port) {
	if (net::GetOutboundBindAddress() == 0) {
		ERROR_LOG(Log::sceNet, "Not connecting to %s:%s: no network configuration address to connect from", host, port);
		return MBEDTLS_ERR_NET_BIND_FAILED;
	}
	addrinfo hints{};
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_protocol = IPPROTO_TCP;
	addrinfo *list = nullptr;
	if (getaddrinfo(host, port, &hints, &list) != 0) {
		return MBEDTLS_ERR_NET_UNKNOWN_HOST;
	}
	int ret = MBEDTLS_ERR_NET_UNKNOWN_HOST;
	for (addrinfo *cur = list; cur != nullptr; cur = cur->ai_next) {
		const SOCKET sock = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
		if (sock == INVALID_SOCKET) {
			ret = MBEDTLS_ERR_NET_SOCKET_FAILED;
			continue;
		}
		if (!net::BindOutbound((intptr_t)sock, cur->ai_addr)) {
			closesocket(sock);
			ret = MBEDTLS_ERR_NET_BIND_FAILED;
			continue;
		}
		if (connect(sock, cur->ai_addr, (int)cur->ai_addrlen) == 0) {
			ctx->fd = (int)sock;
			ret = 0;
			break;
		}
		closesocket(sock);
		ret = MBEDTLS_ERR_NET_CONNECT_FAILED;
	}
	freeaddrinfo(list);
	return ret;
}

// mbedtls debug callback (moved out of Log.h - as a static in that header it
// tripped -Werror=unused-function in every TU on Android).
static void ssl_debug(void* ctx, int level, const char* file, int line, const char* str) {
	((void)level);
	VERBOSE_LOG(Log::sceNet, "%s:%04d: %s", file, line, str);
}
#if defined(_WIN32)
#include <windows.h>
#include <wincrypt.h>
#pragma comment(lib, "crypt32.lib")
#include <winapifamily.h>
#if !WINAPI_FAMILY_PARTITION(WINAPI_PARTITION_DESKTOP)
// UWP: no wincrypt entropy - mbedtls is configured with
// MBEDTLS_ENTROPY_HARDWARE_ALT (see ext/mbedtls.h), backed by BCryptGenRandom.
#include <bcrypt.h>
#include "mbedtls/entropy.h"
#include "mbedtls/entropy_poll.h"
extern "C" int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
	(void)data;
	if (BCryptGenRandom(NULL, output, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
		return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
	*olen = len;
	return 0;
}
#endif
#elif defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_OSX
// Security.framework anchor enumeration is macOS-only (SecTrustCopyAnchorCertificates
// is marked __IPHONE_NA); on iOS there is no API to walk the system trust store.
#include <Security/Security.h>
#endif
#elif defined(__linux__)
#include <unistd.h>
#endif

int HTTPS::LoadDefaultCerts() {
	int certsLoaded = 0;
#if defined(_WIN32)
	HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, NULL, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT");
	if (store) {
		PCCERT_CONTEXT ctx = NULL;
		while ((ctx = CertEnumCertificatesInStore(store, ctx))) {
			if (ctx->pbCertEncoded && ctx->cbCertEncoded > 0) {
				// MbedTLS natively handles the ASN1/DER encoding from the Windows store
				int ret = mbedtls_x509_crt_parse_der(&tls.caCert, ctx->pbCertEncoded, ctx->cbCertEncoded);
				if (ret == 0) certsLoaded++;
				else {
					WARN_LOG(Log::sceNet, "InitializeSSL: Failed to load a CA cert: -0x%04x", -ret);
				}
			}
		}
		CertFreeCertificateContext(ctx);
		CertCloseStore(store, 0);
	}
#elif defined(__linux__)
	const char* linux_cert_paths[] = {
		"/etc/ssl/certs/ca-certificates.crt",               // Debian/Ubuntu
		"/etc/pki/tls/certs/ca-bundle.crt",                 // Fedora/RHEL/CentOS
		"/etc/ssl/ca-bundle.pem",                           // OpenSUSE
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem" // Newer Fedora
	};
	for (const char* path : linux_cert_paths) {
		if (access(path, R_OK) == 0) {
			// MbedTLS parses the entire bundle file at once
			int ret = mbedtls_x509_crt_parse_file(&tls.caCert, path);
			if (ret == 0) {
				certsLoaded++;
				break; 
			} else {
				WARN_LOG(Log::sceNet, "InitializeSSL: Error loading CA certificate from file: -0x%04x", -ret);
			}
		}
	}
	if (certsLoaded == 0) {
		ERROR_LOG(Log::sceNet, "InitializeSSL: No trusted CA certs found on Linux");
	}
#elif defined(__APPLE__) && TARGET_OS_OSX
	CFArrayRef certs = NULL;
	OSStatus status = SecTrustCopyAnchorCertificates(&certs);
	if (status == errSecSuccess && certs) {
		for (CFIndex i = 0; i < CFArrayGetCount(certs); ++i) {
			SecCertificateRef cert = (SecCertificateRef)CFArrayGetValueAtIndex(certs, i);
			CFDataRef data = SecCertificateCopyData(cert);
			if (data) {
				int ret = mbedtls_x509_crt_parse_der(&tls.caCert, CFDataGetBytePtr(data), CFDataGetLength(data));
				if (ret == 0) certsLoaded++;
				else {
					WARN_LOG(Log::sceNet, "InitializeSSL: Failed to load an Apple CA cert: -0x%04x", -ret);
				}
				CFRelease(data);
			}
		}
		CFRelease(certs);
	}
#endif
	INFO_LOG(Log::sceNet, "InitializeSSL: Loaded %d OS default certificates", certsLoaded);
	return certsLoaded;
}

int HTTPS::InitializeSSL(std::string certPEM) {
	WARN_LOG(Log::sceNet, "UNTESTED InitializeSSL()");
	//this->useAuth = useAuth;
	if (tls.enabled)
		return hleLogError(Log::sceNet, -1, "Already Initialized");

	mbedtls_net_init(&tls.netCtx);
	mbedtls_ssl_init(&tls.sslCtx);
	mbedtls_ssl_config_init(&tls.sslConfig);
	mbedtls_ctr_drbg_init(&tls.ctrDrbg);
	mbedtls_entropy_init(&tls.entropy);
	mbedtls_debug_set_threshold(4);

	if (mbedtls_ctr_drbg_seed(&tls.ctrDrbg, mbedtls_entropy_func, &tls.entropy, NULL, 0) != 0) {
		return hleLogError(Log::sceNet, -1, "Failed to seed RNG");
	}

	// MPO Doesn't provide a cert here
	mbedtls_x509_crt_init(&tls.caCert);
	if (certPEM.size() == 0) {
		if (useDefaultCerts)
			LoadDefaultCerts();
		else
			WARN_LOG(Log::sceNet, "InitializeSSL: No cert provided.");
	} else {
		// Initialize CA certificate store
		// Note: certPEM MUST be pointing to a valid certificate, or it will cause a strlen crash
		// PSP2i has it at 0x08e73a04
		int ret = mbedtls_x509_crt_parse(&tls.caCert, (const unsigned char*)certPEM.c_str(), certPEM.size() + 1);
		if (ret < 0) {
			return hleLogError(Log::sceNet, -1, "Failed to parse cert: -0x%04x", -ret);
		}
	}

	// Setup SSL config
	if (mbedtls_ssl_config_defaults(&tls.sslConfig,
		MBEDTLS_SSL_IS_CLIENT,
		MBEDTLS_SSL_TRANSPORT_STREAM,
		MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
		return hleLogError(Log::sceNet, -1, "Failed to set SSL config defaults");
	}

	/* OPTIONAL is not optimal for security,
	 * but makes interop easier in this simplified example */
	if (useAuth)
		mbedtls_ssl_conf_authmode(&tls.sslConfig, MBEDTLS_SSL_VERIFY_OPTIONAL);
	else
		mbedtls_ssl_conf_authmode(&tls.sslConfig, MBEDTLS_SSL_VERIFY_NONE);
	if (certPEM.size() > 0)
		mbedtls_ssl_conf_ca_chain(&tls.sslConfig, &tls.caCert, NULL);
	mbedtls_ssl_conf_rng(&tls.sslConfig, mbedtls_ctr_drbg_random, &tls.ctrDrbg);
	mbedtls_ssl_conf_dbg(&tls.sslConfig, ssl_debug, NULL);

	// Check compiled Ciphers
	/*const int* ciphers = mbedtls_ssl_list_ciphersuites();
	int cipherCount = 0;
	for (const int* c = ciphers; *c != 0; ++c)
		++cipherCount;
	INFO_LOG(Log::sceNet, "sceHttpsInit: Parsing %i ciphers", cipherCount);
	for (int i = 0; i < cipherCount; i++) {
		INFO_LOG(Log::sceNet, "sceHttpsInit: ciphers[%i] = 0x%04x = %s", i, ciphers[i], mbedtls_ssl_get_ciphersuite_name(ciphers[i]));
	}*/

	// Enable Legacy Cipher
	//mbedtls_ssl_conf_ciphersuites(&tls.sslConfig, legacy_ciphersuites_array); // optional if you’ve recompiled with weak cipher support
	// Limit to TLS 1.0 - TLS 1.2 to match Hardware Limitations
	mbedtls_ssl_conf_min_version(&tls.sslConfig, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_1);
	mbedtls_ssl_conf_max_version(&tls.sslConfig, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_2);

	tls.enabled = true;
	return 0;
}

// Tells the server the session is over and waits a moment for it to close its side, before the
// socket is closed. A plain close can end a connection with a single reset packet (when data
// from the server is still unread), and a reset is never sent twice. RPCN 1.12 keeps no watch
// on a connection that falls silent and refuses a second sign-in for the same account, so one
// lost packet left the account signed in until the server was restarted. A close_notify is
// data: TCP repeats it until the server has it, as long as the socket is still there.
void HTTPS::EndSession(double waitSeconds) {
	if (!tls.enabled || tls.netCtx.fd < 0 || tls.sslCtx.state != MBEDTLS_SSL_HANDSHAKE_OVER) {
		return;
	}
	const double deadline = time_now_d() + waitSeconds;
	int ret;
	while ((ret = mbedtls_ssl_close_notify(&tls.sslCtx)) == MBEDTLS_ERR_SSL_WANT_WRITE || ret == MBEDTLS_ERR_SSL_WANT_READ) {
		if (time_now_d() > deadline || !fd_util::WaitUntilReady(tls.netCtx.fd, 0.05, true)) {
			break;
		}
	}
	// No more from us (SHUT_WR, SD_SEND). The server answers by closing: read until it has.
	shutdown(tls.netCtx.fd, 1);
	char scratch[512];
	while (time_now_d() < deadline) {
		if (!fd_util::WaitUntilReady(tls.netCtx.fd, 0.05, false)) {
			continue;
		}
		const int got = (int)recv(tls.netCtx.fd, scratch, sizeof(scratch), MSG_NOSIGNAL);
		if (got <= 0 && !(got < 0 && (socket_errno == EAGAIN || socket_errno == EWOULDBLOCK))) {
			break;
		}
	}
}

void HTTPS::ResetSSL() {
	// Nothing to free, and resetting a context that was already freed crashes.
	if (!tls.enabled)
		return;
	// No mbedtls_ssl_session_reset() first: it writes to the context's buffers, which don't
	// exist if the connection never got as far as mbedtls_ssl_setup().
	mbedtls_ssl_free(&tls.sslCtx);
	mbedtls_ssl_init(&tls.sslCtx);
	mbedtls_ssl_config_free(&tls.sslConfig);
	mbedtls_net_free(&tls.netCtx);
	tls.enabled = false;
}
