/*
 * Boot measurement for verified boot with a user key.
 * Copyright (c) 2026 António Sarmento
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Nothing here decides trust: BL31 only records what LK is about to start,
 * and OP-TEE compares it with the signed manifest.
 */

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include <arch.h>
#include <arch_helpers.h>
#include <lib/mmio.h>

#include <common/debug.h>
#include <mtk_sip_svc.h>
#include <wdt.h>
#include <mtk_vb.h>

/* Normal-world DRAM LK loads into; mapped read-only at EL3 */
#define NS_DRAM_BASE		0x40000000ULL
#define NS_DRAM_END		0xFFA00000ULL
/* OP-TEE's TZDRAM; the record buffer must lie inside it */
#define TEE_DRAM_BASE		0xFFC00000ULL
#define TEE_DRAM_END		0x100000000ULL

#define IMAGE_MAX		(64U << 20)
#define DTB_MAX			(128U << 10)

#define FDT_MAGIC		0xD00DFEEDU
#define FDT_BEGIN_NODE		1U
#define FDT_END_NODE		2U
#define FDT_PROP		3U
#define FDT_NOP			4U
#define FDT_END			9U

void mtk_sha256_blocks(uint32_t state[8], const uint8_t *data, size_t nblocks);

static uint64_t vb_buf;
static uint64_t vb_size;

static bool ns_range_ok(uint64_t pa, uint64_t len)
{
	return pa >= NS_DRAM_BASE && len <= NS_DRAM_END - pa;
}

static void sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
	uint32_t st[8] = {
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
	};
	uint8_t tail[128];
	size_t full = len / 64U, rem = len % 64U, tl;
	uint64_t bits = (uint64_t)len * 8U;
	unsigned int i;

	mtk_sha256_blocks(st, data, full);
	memset(tail, 0, sizeof(tail));
	memcpy(tail, data + full * 64U, rem);
	tail[rem] = 0x80;
	tl = (rem < 56U) ? 64U : 128U;
	for (i = 0; i < 8U; i++)
		tail[tl - 1U - i] = (uint8_t)(bits >> (8U * i));
	mtk_sha256_blocks(st, tail, tl / 64U);
	for (i = 0; i < 8U; i++) {
		out[4U * i] = (uint8_t)(st[i] >> 24);
		out[4U * i + 1U] = (uint8_t)(st[i] >> 16);
		out[4U * i + 2U] = (uint8_t)(st[i] >> 8);
		out[4U * i + 3U] = (uint8_t)st[i];
	}
}

static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t be_cell(const uint8_t *p, uint32_t len)
{
	return (len == 8U) ? ((uint64_t)be32(p) << 32) | be32(p + 4) :
			     be32(p);
}

/* Reads linux,initrd-start/end from /chosen; false if absent or malformed */
static bool fdt_initrd(const uint8_t *fdt, uint32_t size,
		       uint64_t *start, uint64_t *end)
{
	uint32_t off = be32(fdt + 8), str = be32(fdt + 12);
	uint32_t ssz = be32(fdt + 32), depth = 0, chosen = 0;
	bool have_s = false, have_e = false;

	if (off >= size || str >= size || ssz > size - str)
		return false;
	while (off + 4U <= size) {
		uint32_t tok = be32(fdt + off);

		off += 4U;
		if (tok == FDT_BEGIN_NODE) {
			const char *name = (const char *)fdt + off;
			uint32_t n = 0;

			while (off + n < size && fdt[off + n] != 0U)
				n++;
			if (off + n >= size)
				return false;
			depth++;
			if (depth == 2U && n == 6U &&
			    memcmp(name, "chosen", 6) == 0)
				chosen = depth;
			off += (n + 4U) & ~3U;
		} else if (tok == FDT_END_NODE) {
			if (depth == 0U)
				return false;
			if (chosen != 0U && depth == chosen)
				break;
			depth--;
		} else if (tok == FDT_PROP) {
			uint32_t len, nameoff;
			const char *pn;

			if (off + 8U > size)
				return false;
			len = be32(fdt + off);
			nameoff = be32(fdt + off + 4U);
			off += 8U;
			if (len > size - off || nameoff >= ssz)
				return false;
			pn = (const char *)fdt + str + nameoff;
			if (chosen != 0U && depth == chosen &&
			    (len == 4U || len == 8U)) {
				if (strncmp(pn, "linux,initrd-start",
					    ssz - nameoff) == 0) {
					*start = be_cell(fdt + off, len);
					have_s = true;
				} else if (strncmp(pn, "linux,initrd-end",
						   ssz - nameoff) == 0) {
					*end = be_cell(fdt + off, len);
					have_e = true;
				}
			}
			off += (len + 3U) & ~3U;
		} else if (tok == FDT_END) {
			break;
		} else if (tok != FDT_NOP) {
			return false;
		}
	}
	return have_s && have_e && *end > *start;
}

uint64_t mtk_vb_register(uint64_t pa, uint64_t size)
{
	if (vb_buf != 0U || (pa & 0xFFFU) != 0U ||
	    size < MTK_VB_HDR_SIZE + DTB_MAX ||
	    pa < TEE_DRAM_BASE || size > TEE_DRAM_END - pa)
		return MTK_SIP_E_INVALID_PARAM;
	vb_buf = pa;
	vb_size = size;
	return MTK_SIP_E_SUCCESS;
}

void mtk_vb_measure(uint64_t entry, uint64_t dtb)
{
	struct mtk_vb_record *r = (struct mtk_vb_record *)vb_buf;
	const uint8_t *img = (const uint8_t *)entry;
	const uint8_t *fdt = (const uint8_t *)dtb;
	uint64_t mark, isz, rs = 0, re = 0, cptr;
	uint32_t dsz;

	if (r == NULL)
		return;
	/* EL3 entry sets CPTR_EL3.TFP; the SHA-2 instructions need SIMD */
	cptr = read_cptr_el3();
	write_cptr_el3(cptr & ~TFP_BIT);
	isb();
	memset(r, 0, MTK_VB_HDR_SIZE);
	r->image_pa = entry;
	r->dtb_pa = dtb;

	if (ns_range_ok(entry, 64U) &&
	    be32(img + 56) == 0x41524D64U /* "ARM\x64" */) {
		memcpy(&mark, img + MTK_VB_IMAGE_LEN_OFF, sizeof(mark));
		memcpy(&isz, img + 16, sizeof(isz));
		r->image_len = (uint32_t)mark;
		if ((mark >> 32) == MTK_VB_IMAGE_LEN_MARK &&
		    r->image_len >= 64U && r->image_len <= isz &&
		    r->image_len <= IMAGE_MAX &&
		    ns_range_ok(entry, r->image_len)) {
			sha256(img, r->image_len, r->image_sha256);
			r->flags |= MTK_VB_F_IMAGE;
		}
	}

	if (ns_range_ok(dtb, 40U) && be32(fdt) == FDT_MAGIC) {
		dsz = be32(fdt + 4);
		if (dsz >= 40U && dsz <= DTB_MAX &&
		    dsz <= vb_size - MTK_VB_HDR_SIZE && ns_range_ok(dtb, dsz)) {
			memcpy((uint8_t *)vb_buf + MTK_VB_HDR_SIZE, fdt, dsz);
			r->dtb_len = dsz;
			fdt = (const uint8_t *)vb_buf + MTK_VB_HDR_SIZE;
			sha256(fdt, dsz, r->dtb_sha256);
			r->flags |= MTK_VB_F_DTB;
			if (fdt_initrd(fdt, dsz, &rs, &re) &&
			    ns_range_ok(rs, re - rs)) {
				r->rd_pa = rs;
				r->rd_len = re - rs;
				sha256((const uint8_t *)rs, re - rs,
				       r->rd_sha256);
				r->flags |= MTK_VB_F_RAMDISK;
			}
		}
	}

	r->version = MTK_VB_VERSION;
	r->magic = MTK_VB_MAGIC;
	flush_dcache_range(vb_buf, MTK_VB_HDR_SIZE + r->dtb_len);
	write_cptr_el3(cptr);
	isb();
}

#if MTK_VB_ENFORCE
void mtk_vb_enforce(void)
{
	uint64_t r = opteed_fast_call(MTK_VB_SMC_VERDICT);

	if (r == 0U || r == MTK_VB_REASON_VERITY_OFF)
		return;
	/* Not signed with the owner's key: no jump; the reset reaches the DA */
	ERROR("mtk_vb: boot refused, reason %llu\n", (unsigned long long)r);
	wdt_trigger_reset();
	panic();
}
#endif
