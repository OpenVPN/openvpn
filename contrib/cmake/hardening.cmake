#
#  OpenVPN -- An application to securely tunnel IP networks
#             over a single UDP port, with support for SSL/TLS-based
#             session authentication and key exchange,
#             packet encryption, packet authentication, and
#             packet compression.
#
#  Copyright (C) 2026 OpenVPN Inc <sales@openvpn.net>
#  Copyright (C) 2026 Aravind O R <aravindor@gmail.com>
#
#  This program is free software; you can redistribute it and/or modify
#  it under the terms of the GNU General Public License version 2
#  as published by the Free Software Foundation.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#  GNU General Public License for more details.
#
#  You should have received a copy of the GNU General Public License along
#  with this program; if not, see <https://www.gnu.org/licenses/>.
#

include(CheckCSourceCompiles)

# Hardening flags for GCC and Clang: the same flags and checks as in
# configure.ac, see the comment there for why each flag is used or left
# out. CMakeLists.txt includes this when ENABLE_HARDENING is ON, except
# on Windows.
#
# A flag is only used if a small program with a stack buffer and calls to
# fortified libc functions still compiles and links with -Werror and
# without "warning:" in the output, which also catches linker warnings
# (GNU ld and lld only warn about an unknown -z option). The checks run on
# every configure, as the result depends on the flags. The accepted flags
# go in front of CMAKE_C_FLAGS and CMAKE_*_LINKER_FLAGS, so a choice made
# there by the user (e.g. -fno-stack-protector or -Wl,-z,lazy) takes
# precedence; add_compile_options() and add_link_options() would come
# after it. _FORTIFY_SOURCE needs optimization and can hide an overflow
# from ASan, so it is only added to the Release flags, and all flags are
# checked with those.
function(check_hardening_flag kind flag prologue)
    string(MAKE_C_IDENTIFIER "HARDENING${flag}" result)
    unset(${result} CACHE)
    set(CMAKE_TRY_COMPILE_CONFIGURATION Release)
    set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
    set(c_flags "${HARDENING_FORTIFY_FLAG} ${HARDENING_C_FLAGS}")
    set(linker_flags "${HARDENING_LINKER_FLAGS}")
    if (kind STREQUAL "ldflags")
        string(APPEND linker_flags " ${flag}")
    else ()
        string(APPEND c_flags " ${flag}")
    endif ()
    set(CMAKE_C_FLAGS "-Werror ${c_flags} ${CMAKE_C_FLAGS}")
    set(CMAKE_EXE_LINKER_FLAGS "${linker_flags} ${CMAKE_EXE_LINKER_FLAGS}")
    # The warnings are translated, so check in the C locale like
    # check_linker_flag() does.
    foreach (var LC_ALL LC_MESSAGES LANG)
        set(saved_${var} "$ENV{${var}}")
        set(ENV{${var}} C)
    endforeach ()
    check_c_source_compiles("${prologue}
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv)
{
    char buf[16];
    snprintf(buf, sizeof(buf), \"%s\", argv[0]);
    memcpy(buf, argv[0], (size_t)argc);
    return buf[0];
}" ${result} FAIL_REGEX "warning:")
    foreach (var LC_ALL LC_MESSAGES LANG)
        set(ENV{${var}} "${saved_${var}}")
    endforeach ()
    if (${result})
        if (kind STREQUAL "fortify")
            set(HARDENING_FORTIFY_FLAG "${flag}" PARENT_SCOPE)
        elseif (kind STREQUAL "ldflags")
            set(HARDENING_LINKER_FLAGS "${HARDENING_LINKER_FLAGS} ${flag}" PARENT_SCOPE)
        else ()
            set(HARDENING_C_FLAGS "${HARDENING_C_FLAGS} ${flag}" PARENT_SCOPE)
        endif ()
    endif ()
endfunction()

set(HARDENING_C_FLAGS "")
set(HARDENING_FORTIFY_FLAG "")
set(HARDENING_LINKER_FLAGS "")
# Level 3 needs GCC 12 or clang 9, so fall back to 2. Not added when
# the flags already set another level or -U_FORTIFY_SOURCE, or for ASan.
foreach (level 3 2)
    check_hardening_flag(fortify -D_FORTIFY_SOURCE=${level} "
#if !defined(_FORTIFY_SOURCE) || _FORTIFY_SOURCE != ${level}
#error _FORTIFY_SOURCE is set elsewhere
#endif
#if defined(__SANITIZE_ADDRESS__)
#error ASan build
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#error ASan build
#endif
#endif")
    if (HARDENING_FORTIFY_FLAG)
        break ()
    endif ()
endforeach ()
check_hardening_flag(cflags -fstack-protector-strong "")
check_hardening_flag(cflags -fstack-clash-protection "")
# As in configure: left to the user if CC or the C flags already set
# them, and each only tried on x86 or arm64.
set(user_c_flags "${CMAKE_C_COMPILER_ARG1} ${CMAKE_C_FLAGS}")
foreach (config ${CMAKE_CONFIGURATION_TYPES} ${CMAKE_BUILD_TYPE})
    string(TOUPPER "${config}" config)
    string(APPEND user_c_flags " ${CMAKE_C_FLAGS_${config}}")
endforeach ()
if (user_c_flags MATCHES "-fcf-protection")
    message(STATUS "Not adding -fcf-protection=full, set by the user")
else ()
    check_hardening_flag(cflags -fcf-protection=full "
#if !defined(__x86_64__) && !defined(__i386__)
#error not x86
#endif")
endif ()
if (user_c_flags MATCHES "-mbranch-protection")
    message(STATUS "Not adding -mbranch-protection=standard, set by the user")
else ()
    check_hardening_flag(cflags -mbranch-protection=standard "
#if !defined(__aarch64__)
#error not arm64
#endif")
endif ()
check_hardening_flag(ldflags -Wl,-z,relro "")
check_hardening_flag(ldflags -Wl,-z,now "")
check_hardening_flag(ldflags -Wl,-z,noexecstack "")
string(STRIP "${HARDENING_C_FLAGS}" HARDENING_C_FLAGS)
string(STRIP "${HARDENING_LINKER_FLAGS}" HARDENING_LINKER_FLAGS)
message(STATUS "Hardening flags: ${HARDENING_C_FLAGS}; Release configuration only: ${HARDENING_FORTIFY_FLAG}; linker: ${HARDENING_LINKER_FLAGS}")
set(CMAKE_C_FLAGS "${HARDENING_C_FLAGS} ${CMAKE_C_FLAGS}")
set(CMAKE_C_FLAGS_RELEASE "${HARDENING_FORTIFY_FLAG} ${CMAKE_C_FLAGS_RELEASE}")
foreach (type EXE SHARED MODULE)
    set(CMAKE_${type}_LINKER_FLAGS "${HARDENING_LINKER_FLAGS} ${CMAKE_${type}_LINKER_FLAGS}")
endforeach ()
