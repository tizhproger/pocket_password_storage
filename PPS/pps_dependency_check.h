#ifndef PPS_DEPENDENCY_CHECK_H
#define PPS_DEPENDENCY_CHECK_H
#include <mbedtls/version.h>
#if MBEDTLS_VERSION_MAJOR != 3
#error "PPS requires Mbed TLS 3.x from the Arduino-ESP32 SDK; review new major APIs."
#elif MBEDTLS_VERSION_NUMBER < 0x03060300
#error "Mbed TLS before 3.6.3 is unsupported (CVE-2025-27810). Update the Espressif board package."
#elif MBEDTLS_VERSION_NUMBER < 0x03060700
#ifndef PPS_VERIFIED_MBEDTLS_BACKPORT
#error "Use a patched SDK with Mbed TLS >=3.6.7, or explicitly qualify the vendor security backport."
#endif
#endif
#endif
