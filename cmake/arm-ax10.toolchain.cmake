# CMake toolchain for cross-compiling to the TP-Link Archer AX10 (BCM6750,
# armv7 soft-float armel, glibc 2.26, OpenSSL 1.0.2, zlib 1.2.7).
#
#   cmake -B build-arm -DCMAKE_TOOLCHAIN_FILE=cmake/arm-ax10.toolchain.cmake
#
# Needs, on the build host:
#   - the Bootlin toolchain  ~/x-tools/armv5-eabi--glibc--stable-2018.02-1
#     (GCC 6.4, glibc 2.26) wrapped as  ~/x-tools/ax10-cc  (sets LD_LIBRARY_PATH
#     to the toolchain's bundled host libs, e.g. libmpfr)
#   - a link dir of the device's shared objects  ~/x-tools/ax10-libs
#     (libcrypto.so.1.0.0, libz.so.1.2.7 + .so symlinks, libc/ld)
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR arm)

set(_tc   "$ENV{HOME}/x-tools/armv5-eabi--glibc--stable-2018.02-1")
set(_libs "$ENV{HOME}/x-tools/ax10-libs")

set(CMAKE_C_COMPILER   "$ENV{HOME}/x-tools/ax10-cc")
set(CMAKE_LIBRARY_PATH "${_libs}")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-L${_libs} -Wl,-rpath-link,${_libs}")

# Find libs in the device sysroot; keep programs (compiler) from the host.
set(CMAKE_FIND_ROOT_PATH "${_tc}" "${_libs}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)

# Hardware builds ship neither the host simulation backend nor the unit tests.
set(UNIFI_SIM OFF CACHE BOOL "no simulation backend on hardware" FORCE)
set(UNIFI_BUILD_TESTS OFF CACHE BOOL "no host tests on hardware" FORCE)
