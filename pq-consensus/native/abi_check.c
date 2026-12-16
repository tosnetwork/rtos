/* Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later */
#include "mldsa_native.h"
typedef char seed_size[(MLDSA_SEEDBYTES == 32) ? 1 : -1];
typedef char random_size[(MLDSA_RNDBYTES == 32) ? 1 : -1];
typedef char secret_size[(MLDSA44_SECRETKEYBYTES == 2560) ? 1 : -1];
typedef char public_size[(MLDSA44_PUBLICKEYBYTES == 1312) ? 1 : -1];
typedef char signature_size[(MLDSA44_BYTES == 2420) ? 1 : -1];
typedef char secret65_size[(MLDSA65_SECRETKEYBYTES == 4032) ? 1 : -1];
typedef char public65_size[(MLDSA65_PUBLICKEYBYTES == 1952) ? 1 : -1];
typedef char signature65_size[(MLDSA65_BYTES == 3309) ? 1 : -1];
typedef char secret87_size[(MLDSA87_SECRETKEYBYTES == 4896) ? 1 : -1];
typedef char public87_size[(MLDSA87_PUBLICKEYBYTES == 2592) ? 1 : -1];
typedef char signature87_size[(MLDSA87_BYTES == 4627) ? 1 : -1];
