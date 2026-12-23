/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  Copyright (C) 2002-2026 OpenVPN Inc <sales@openvpn.net>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2
 *  as published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, see <https://www.gnu.org/licenses/>.
 */

#ifndef FD_MISC_H
#define FD_MISC_H

#include "basic.h"
#include "error.h"
#include "syshead.h"

bool set_nonblock_action(socket_descriptor_t fd);

bool set_cloexec_action(socket_descriptor_t fd);

void set_nonblock(socket_descriptor_t fd);

void set_cloexec(socket_descriptor_t fd);

static inline void
openvpn_fd_set(socket_descriptor_t fd, fd_set *setp)
{
#ifndef _WIN32 /* The Windows FD_SET() implementation does not overflow */
    ASSERT(fd >= 0 && fd < FD_SETSIZE);
    /* fd is known to be non-negative here; the cast avoids
     * -Wsign-conversion with libc implementations (e.g. musl)
     * whose FD_SET() does unsigned arithmetic on the descriptor */
    FD_SET((unsigned int)fd, setp);
#else
    FD_SET(fd, setp);
#endif
}

/* FD_ISSET() for an fd that was added with openvpn_fd_set() */
static inline bool
openvpn_fd_isset(socket_descriptor_t fd, const fd_set *setp)
{
#ifndef _WIN32
    return FD_ISSET((unsigned int)fd, setp); /* see openvpn_fd_set() */
#else
    return FD_ISSET(fd, setp);
#endif
}

#undef FD_SET /* prevent direct use of FD_SET() */

#endif        /* FD_MISC_H */
