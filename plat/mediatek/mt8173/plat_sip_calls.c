/*
 * Copyright (c) 2015, ARM Limited and Contributors. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <common/debug.h>
#include <arch_helpers.h>
#include <common/bl_common.h>
#include <common/runtime_svc.h>
#include <lib/el3_runtime/context_mgmt.h>
#include <lib/utils.h>
#include <lib/mmio.h>

#include <crypt.h>
#include <mtcmos.h>
#include <mtk_sip_svc.h>
#include <plat_sip_calls.h>
#include <wdt.h>
#include <mtk_vb.h>

/* Authorized secure register list */
enum {
	SREG_HDMI_COLOR_EN = 0x14000904
};

static const uint32_t authorized_sreg[] = {
	SREG_HDMI_COLOR_EN
};

#define authorized_sreg_cnt	\
	(sizeof(authorized_sreg) / sizeof(authorized_sreg[0]))

uint64_t mt_sip_set_authorized_sreg(uint32_t sreg, uint32_t val)
{
	uint64_t i;

	for (i = 0; i < authorized_sreg_cnt; i++) {
		if (authorized_sreg[i] == sreg) {
			mmio_write_32(sreg, val);
			return MTK_SIP_E_SUCCESS;
		}
	}

	return MTK_SIP_E_INVALID_PARAM;
}

static uint64_t mt_sip_pwr_on_mtcmos(uint32_t val)
{
	uint32_t ret;

	ret = mtcmos_non_cpu_ctrl(1, val);
	if (ret)
		return MTK_SIP_E_INVALID_PARAM;
	else
		return MTK_SIP_E_SUCCESS;
}

static uint64_t mt_sip_pwr_off_mtcmos(uint32_t val)
{
	uint32_t ret;

	ret = mtcmos_non_cpu_ctrl(0, val);
	if (ret)
		return MTK_SIP_E_INVALID_PARAM;
	else
		return MTK_SIP_E_SUCCESS;
}

static uint64_t mt_sip_pwr_mtcmos_support(void)
{
	return MTK_SIP_E_SUCCESS;
}

/*
 * LK is AArch32 and boots the AArch64 kernel through this call:
 * x1 = kernel entry, x2 = DTB, x4 = 1 for a 64-bit kernel. Boot flow only.
 */
static bool kernel_booted;

static void boot_kernel64(uint64_t pc, uint64_t dtb)
{
	entry_point_info_t ep;
	unsigned int el = (el_implemented(2U) != EL_IMPL_NONE) ? MODE_EL2 : MODE_EL1;

	SET_PARAM_HEAD(&ep, PARAM_EP, VERSION_1, 0);
	SET_SECURITY_STATE(ep.h.attr, NON_SECURE);
	ep.pc = pc;
	ep.spsr = SPSR_64(el, MODE_SP_ELX, DISABLE_ALL_EXCEPTIONS);
	zeromem(&ep.args, sizeof(ep.args));
	ep.args.arg0 = dtb;

	cm_init_my_context(&ep);
	cm_prepare_el3_exit(NON_SECURE);
}

uint64_t mediatek_plat_sip_handler(uint32_t smc_fid,
				   uint64_t x1,
				   uint64_t x2,
				   uint64_t x3,
				   uint64_t x4,
				   void *cookie,
				   void *handle,
				   uint64_t flags)
{
	uint64_t ret;

	switch (smc_fid) {
	case MTK_SIP_KERNEL_BOOT_AARCH32:
		if (kernel_booted || x4 != 1U)
			SMC_RET1(handle, SMC_UNK);
		kernel_booted = true;
		mtk_vb_measure(x1, x2);
		mtk_vb_enforce();
		boot_kernel64(x1, x2);
		/* the context now belongs to the kernel; keep its x0 */
		SMC_RET1(handle, x2);

	case MTK_SIP_VB_REGISTER:
		if (is_caller_non_secure(flags))
			SMC_RET1(handle, SMC_UNK);
		ret = mtk_vb_register(x1, x2);
		SMC_RET1(handle, ret);

	case MTK_SIP_PWR_ON_MTCMOS:
		ret = mt_sip_pwr_on_mtcmos((uint32_t)x1);
		SMC_RET1(handle, ret);

	case MTK_SIP_PWR_OFF_MTCMOS:
		ret = mt_sip_pwr_off_mtcmos((uint32_t)x1);
		SMC_RET1(handle, ret);

	case MTK_SIP_PWR_MTCMOS_SUPPORT:
		ret = mt_sip_pwr_mtcmos_support();
		SMC_RET1(handle, ret);

	case MTK_SIP_SET_HDCP_KEY_EX:
		ret = crypt_set_hdcp_key_ex(x1, x2, x3);
		SMC_RET1(handle, ret);

	case MTK_SIP_SET_HDCP_KEY_NUM:
		ret = crypt_set_hdcp_key_num((uint32_t)x1);
		SMC_RET1(handle, ret);

	case MTK_SIP_CLR_HDCP_KEY:
		ret = crypt_clear_hdcp_key();
		SMC_RET1(handle, ret);

	case MTK_SIP_SMC_WATCHDOG:
		return wdt_smc_handler(x1, x2, handle);

	default:
		ERROR("%s: unhandled SMC (0x%x)\n", __func__, smc_fid);
		break;
	}

	SMC_RET1(handle, SMC_UNK);
}
