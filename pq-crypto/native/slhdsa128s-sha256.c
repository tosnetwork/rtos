/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT */
/* SHA-256 for the SLH-DSA verifier, with a hardware compression path: SHA-NI on x86-64 and the
 * ARMv8 SHA2 extension on little-endian aarch64 Linux. Other targets keep the portable path.
 *
 * Port of the reference node's crypto/pq/slhdsa-sha256.c for this crate's single translation
 * unit (slhdsa128s-native.c), which includes this file in place of slhdsa-c/sha2_256.c. The
 * imported slhdsa-c/sha2_256.c is not modified: its portable compression function is compiled
 * here under a private name and stays the fallback. The hardware compression is the vendored,
 * unmodified transform in bitcoin-sha256, reached through slhdsa-sha256-shani.cpp or
 * slhdsa-sha256-armv8.cpp (byte-identical copies of the reference adapters). The buffering and
 * padding routines below are copied from the imported file unchanged (hence its license on this
 * file): the SLH code reaches the compression function through them as well as directly, so
 * replacing only the compression symbol would leave most hashing on the portable path.
 * State layout is the imported one: s[0..7] hold the chaining value as big-endian words,
 * s[8..23] the 64-byte block.
 *
 * The including file maps the public sha2_256_* names to namespaced symbols. Those mappings are
 * saved, replaced by private names while the imported file is compiled, and then restored, so
 * every definition below still gets its namespaced symbol. */
#include <string.h>
#include "sha2_api.h"

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define RTOS_SLHDSA_HARDWARE_SHA256 1
#include <cpuid.h>
#elif defined(__aarch64__) && defined(__linux__) && (defined(__GNUC__) || defined(__clang__)) && \
    defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define RTOS_SLHDSA_HARDWARE_SHA256 1
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

#ifdef RTOS_SLHDSA_HARDWARE_SHA256
#include "slhdsa-sha256.h"
#endif

/* The imported implementation under private names; only its compression function is used. */
#pragma push_macro("sha2_256_compress")
#pragma push_macro("sha2_256_init")
#pragma push_macro("sha2_256_copy")
#pragma push_macro("sha2_256_update")
#pragma push_macro("sha2_256_final_pad")
#pragma push_macro("sha2_256_final_len")
#undef sha2_256_compress
#undef sha2_256_init
#undef sha2_256_copy
#undef sha2_256_update
#undef sha2_256_final_pad
#undef sha2_256_final_len
#define sha2_256_compress rtos_slhdsa_portable_sha256_compress
#define sha2_256_init_h0 rtos_slhdsa_portable_sha256_init_h0
#define sha2_256_init rtos_slhdsa_portable_sha256_init
#define sha2_256_copy rtos_slhdsa_portable_sha256_copy
#define sha2_256_update rtos_slhdsa_portable_sha256_update
#define sha2_256_final_pad rtos_slhdsa_portable_sha256_final_pad
#define sha2_256_final_len rtos_slhdsa_portable_sha256_final_len
void rtos_slhdsa_portable_sha256_compress(void *v);
void rtos_slhdsa_portable_sha256_init(sha2_256_t *sha);
void rtos_slhdsa_portable_sha256_copy(sha2_256_t *dst, const sha2_256_t *src);
void rtos_slhdsa_portable_sha256_update(sha2_256_t *sha, const uint8_t *m, size_t m_sz);
void rtos_slhdsa_portable_sha256_final_pad(sha2_256_t *sha);
void rtos_slhdsa_portable_sha256_final_len(sha2_256_t *sha, uint8_t *h, size_t h_sz);
#include "slhdsa-c/sha2_256.c"
#undef sha2_256_compress
#undef sha2_256_init_h0
#undef sha2_256_init
#undef sha2_256_copy
#undef sha2_256_update
#undef sha2_256_final_pad
#undef sha2_256_final_len
#pragma pop_macro("sha2_256_final_len")
#pragma pop_macro("sha2_256_final_pad")
#pragma pop_macro("sha2_256_update")
#pragma pop_macro("sha2_256_copy")
#pragma pop_macro("sha2_256_init")
#pragma pop_macro("sha2_256_compress")

/* === Backend selection. The value depends only on the CPU, so concurrent first calls may both
 * probe and store the same result; relaxed atomics keep that free of data races. */

#ifdef RTOS_SLHDSA_HARDWARE_SHA256
enum { backend_unknown = 0, backend_portable = 1, backend_hardware = 2 };
static int backend_state = backend_unknown;

#if defined(__x86_64__)
#define HARDWARE_BACKEND_NAME "sha-ni"

/* The vendored transform is compiled with -msse4.1 -msse4 -msha, so every one of those
 * extensions must be present, not only SHA. */
static int accepts_cpu(unsigned leaf1_ecx, unsigned leaf7_ebx)
{
  const unsigned leaf1_needed = bit_SSSE3 | bit_SSE4_1 | bit_SSE4_2;
  return (leaf1_ecx & leaf1_needed) == leaf1_needed && (leaf7_ebx & bit_SHA) != 0;
}

static int cpu_has_hardware_sha256(void)
{
  unsigned a, b1, c1, d;
  unsigned b7, c7;
  if (!__get_cpuid(1, &a, &b1, &c1, &d) || !__get_cpuid_count(7, 0, &a, &b7, &c7, &d))
  {
    return 0;
  }
  return accepts_cpu(c1, b7);
}

static void hardware_compress(uint32_t *sp)
{
  tos_slhdsa_sha_ni_compress(sp);
}

int rtos_slhdsa_sha256_accepts_cpu(unsigned leaf1_ecx, unsigned leaf7_ebx)
{
  return accepts_cpu(leaf1_ecx, leaf7_ebx);
}
#else
#define HARDWARE_BACKEND_NAME "armv8-sha2"

/* The vendored transform is compiled with -march=armv8-a+crypto, which lets the compiler use
 * the AES, PMULL, SHA1 and SHA2 instructions, so every one of those must be present, not only
 * SHA2 (the rule the x86-64 probe follows). */
static int accepts_hwcap(unsigned long hwcap)
{
  const unsigned long needed = HWCAP_AES | HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2;
  return (hwcap & needed) == needed;
}

static int cpu_has_hardware_sha256(void)
{
  return accepts_hwcap(getauxval(AT_HWCAP));
}

static void hardware_compress(uint32_t *sp)
{
  tos_slhdsa_armv8_sha2_compress(sp);
}

int rtos_slhdsa_sha256_accepts_hwcap(unsigned long hwcap)
{
  return accepts_hwcap(hwcap);
}
#endif

static int backend(void)
{
  int s = __atomic_load_n(&backend_state, __ATOMIC_RELAXED);
  if (s == backend_unknown)
  {
    s = cpu_has_hardware_sha256() ? backend_hardware : backend_portable;
    __atomic_store_n(&backend_state, s, __ATOMIC_RELAXED);
  }
  return s;
}

const char *rtos_slhdsa_sha256_backend(void)
{
  return backend() == backend_hardware ? HARDWARE_BACKEND_NAME : "portable";
}

/* Nonzero pins the portable path, zero returns to CPU detection. The crate's tests use it to
 * compare both paths on the same inputs; production code never calls it. */
void rtos_slhdsa_sha256_force_portable(int on)
{
  __atomic_store_n(&backend_state, on ? backend_portable : backend_unknown, __ATOMIC_RELAXED);
}

/* === Compression: the vendored hardware transform when the probe accepts the CPU, otherwise
 * the imported portable function. */

void sha2_256_compress(void *v)
{
  if (backend() == backend_hardware)
  {
    hardware_compress((uint32_t *)v);
    return;
  }
  rtos_slhdsa_portable_sha256_compress(v);
}
#else
const char *rtos_slhdsa_sha256_backend(void)
{
  return "portable";
}

void rtos_slhdsa_sha256_force_portable(int on)
{
  (void)on;
}

void sha2_256_compress(void *v)
{
  rtos_slhdsa_portable_sha256_compress(v);
}
#endif

/* One compression of the SLH state layout, for the crate's differential tests. */
void rtos_slhdsa_sha256_compress_for_test(uint32_t *sp)
{
  sha2_256_compress(sp);
}

/* === Copied unchanged from slhdsa-c/sha2_256.c. */

/* initialize */

static void sha2_256_init_h0(sha2_256_t *sha, const uint8_t h0[32])
__contract__(
  requires(memory_no_alias(sha, sizeof(sha2_256_t)))
  requires(memory_no_alias(h0, 32))
  assigns(object_whole(sha))
)
{
  memcpy(sha->s, h0, 32);
  sha->i = 0;
  sha->len = 0;
}

void sha2_256_init(sha2_256_t *sha)
{
  /* SHA-256 initial values H0, Sect 5.3.3. */
  const uint8_t sha2_256_h0[32] = {
      0x6A, 0x09, 0xE6, 0x67, 0xBB, 0x67, 0xAE, 0x85, 0x3C, 0x6E, 0xF3,
      0x72, 0xA5, 0x4F, 0xF5, 0x3A, 0x51, 0x0E, 0x52, 0x7F, 0x9B, 0x05,
      0x68, 0x8C, 0x1F, 0x83, 0xD9, 0xAB, 0x5B, 0xE0, 0xCD, 0x19};

  sha2_256_init_h0(sha, sha2_256_h0);
}

void sha2_256_copy(sha2_256_t *dst, const sha2_256_t *src)
{
  dst->i = src->i;
  dst->len = src->len;
  memcpy(dst->s, src->s, 32 + src->i);
}

/* SHA2-256 process input */

void sha2_256_update(sha2_256_t *sha, const uint8_t *m, size_t m_sz)
{
  size_t l;
  uint8_t *mp = (uint8_t *)&sha->s[8];

  sha->len += m_sz;
  l = 64 - sha->i;

  if (m_sz < l)
  {
    memcpy(mp + sha->i, m, m_sz);
    sha->i += m_sz;
    return;
  }
  if (sha->i > 0)
  {
    memcpy(mp + sha->i, m, l);
    sha2_256_compress(sha->s);
    m_sz -= l;
    m += l;
    sha->i = 0;
  }
  while (m_sz >= 64)
  {
    memcpy(mp, m, 64);
    sha2_256_compress(sha->s);
    m_sz -= 64;
    m += 64;
  }
  memcpy(mp, m, m_sz);
  sha->i = m_sz;
}

/* perform final padding */

void sha2_256_final_pad(sha2_256_t *sha)
{
  uint8_t *mp = (uint8_t *)&sha->s[8];
  uint64_t x;
  size_t i;

  i = sha->i; /* last data block */
  mp[i++] = 0x80;
  if (i > 56)
  {
    memset(mp + i, 0x00, 64 - i);
    sha2_256_compress(sha->s);
    i = 0;
  }
  memset(mp + i, 0x00, 64 - i); /* clear rest */

  x = ((uint64_t)sha->len) << 3; /* process length */
  i = 64;
  while (x > 0)
  {
    mp[--i] = x & 0xFF;
    x >>= 8;
  }
}

/* produce h_sz byte hash */

void sha2_256_final_len(sha2_256_t *sha, uint8_t *h, size_t h_sz)
{
  sha2_256_final_pad(sha);
  sha2_256_compress(sha->s);

  memcpy(h, sha->s, h_sz);
}
