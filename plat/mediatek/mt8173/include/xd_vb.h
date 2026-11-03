/*
 * Boot measurement for verified boot with a user key.
 * Copyright (c) 2026 António Sarmento
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * At LK's kernel-boot call BL31 hashes the kernel Image, the ramdisk and
 * the final DTB, and writes the record below plus a copy of the DTB into a
 * buffer OP-TEE registered in its own memory. OP-TEE checks the signature.
 */

#ifndef XD_VB_H
#define XD_VB_H

#include <stdint.h>

/* Secure caller only: x1 = buffer PA, x2 = size. Accepted once. */
#define XD_SIP_VB_REGISTER	0xC2000310

#define XDVB_MAGIC		0x42564458U	/* "XDVB" */
#define XDVB_VERSION		1U
#define XDVB_HDR_SIZE		256U

/* Image header res3 (offset 40): high word marker, low word file length */
#define XDVB_IMAGE_LEN_OFF	40U
#define XDVB_IMAGE_LEN_MARK	0x4C564458U	/* "XDVL" */

#define XDVB_F_IMAGE		(1U << 0)
#define XDVB_F_RAMDISK		(1U << 1)
#define XDVB_F_DTB		(1U << 2)

struct xdvb_record {
	uint32_t magic;
	uint32_t version;
	uint32_t flags;
	uint32_t image_len;
	uint64_t image_pa;
	uint64_t rd_pa;
	uint64_t rd_len;
	uint64_t dtb_pa;
	uint32_t dtb_len;
	uint32_t reserved;
	uint8_t image_sha256[32];
	uint8_t rd_sha256[32];
	uint8_t dtb_sha256[32];
};

uint64_t xd_vb_register(uint64_t pa, uint64_t size);
void xd_vb_measure(uint64_t entry, uint64_t dtb);

#endif /* XD_VB_H */
