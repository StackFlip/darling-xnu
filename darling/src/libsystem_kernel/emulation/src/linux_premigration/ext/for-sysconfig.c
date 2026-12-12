/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <darling/emulation/linux_premigration/ext/for-sysconfig.h>

#include <sys/errno.h>

#include <darling/emulation/conversion/errno.h>

#include <xsim_rpc_features.h>

// darlingserver calls return 0 or a negative Linux errno value
#if defined(XSIM_RPC_HAS_GET_SYSTEM_CONFIG) || defined(XSIM_RPC_HAS_SET_SYSTEM_CONFIG) || defined(XSIM_RPC_HAS_WAIT_SYSTEM_CONFIG)
static int to_bsd_error(int result) {
	return (result < 0) ? -errno_linux_to_bsd(result) : 0;
};
#endif

int __darling_get_system_config(dserver_system_config_t* config) {
#ifdef XSIM_RPC_HAS_GET_SYSTEM_CONFIG
	return to_bsd_error(dserver_rpc_get_system_config(config, sizeof(*config)));
#else
	(void)config;
	return ENOSYS;
#endif
};

int __darling_set_system_config(const dserver_system_config_t* config) {
#ifdef XSIM_RPC_HAS_SET_SYSTEM_CONFIG
	return to_bsd_error(dserver_rpc_set_system_config(config, sizeof(*config)));
#else
	(void)config;
	return ENOSYS;
#endif
};

int __darling_wait_system_config(void) {
#ifdef XSIM_RPC_HAS_WAIT_SYSTEM_CONFIG
	return to_bsd_error(dserver_rpc_wait_system_config());
#else
	return ENOSYS;
#endif
};
