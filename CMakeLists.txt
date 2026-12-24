cmake_minimum_required(VERSION 3.13)
project(unifi_ax10 C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE MinSizeRel)
endif()

option(UNIFI_BUILD_APP   "Build the ax10 agent executable" ON)
option(UNIFI_BUILD_TESTS "Build unit tests (host/sim)"     ON)
option(UNIFI_STATIC      "Link the app fully static (portable across libc, e.g. musl/Alpine)" OFF)

add_compile_options(-Os -Wall -Wextra -Wno-unused-parameter
                    -ffunction-sections -fdata-sections)
add_link_options(-Wl,--gc-sections)

# Public headers for every target.
include_directories(${CMAKE_SOURCE_DIR}/src/include)

# --- src/lib/unifi : generic UniFi protocol + device model -----------------
# Pure, portable logic (no direct hardware access): crypto, TNBU inform,
# discovery, config parse, the plan/hostapd device model, and the inform
# client + agent framework. All I/O goes through the platform HAL.
add_library(unifi STATIC
  src/lib/unifi/buf.c
  src/lib/unifi/log.c
  src/lib/unifi/json.c
  src/lib/unifi/crypto.c
  src/lib/unifi/syscfg.c
  src/lib/unifi/inform.c
  src/lib/unifi/discovery.c
  src/lib/unifi/plan.c
  src/lib/unifi/hostapd.c
  src/lib/unifi/apply.c
  src/lib/unifi/platform.c
  src/lib/unifi/client.c
  src/lib/unifi/agent.c
)

# Crypto + zlib: the device ships OpenSSL 1.0.2 + zlib 1.2.7, the host its own.
# We call only the stable EVP/zlib subset (src/lib/unifi/openssl_min.h) so one
# source links against either; the cross toolchain file adds the device .so dir.
# For a portable, dependency-free binary (e.g. to run on a musl/Alpine box with
# no glibc), link everything static against the host's .a archives.
if(UNIFI_STATIC)
  set(CMAKE_FIND_LIBRARY_SUFFIXES .a)
  add_link_options(-static)
endif()
find_library(UNIFI_CRYPTO NAMES crypto libcrypto.so.1.0.0)
find_library(UNIFI_Z      NAMES z libz.so.1)
if(NOT UNIFI_CRYPTO)
  message(FATAL_ERROR "libcrypto not found (set CMAKE_LIBRARY_PATH or use cmake/arm-ax10.toolchain.cmake)")
endif()
target_link_libraries(unifi PUBLIC ${UNIFI_CRYPTO} ${UNIFI_Z})
if(UNIFI_STATIC)
  target_link_libraries(unifi PUBLIC zstd dl pthread)   # OpenSSL 3 static deps
endif()

# --- src/lib/platform/* : HAL backends (one dir each) ----------------------
# The same agent runs against either; the choice is the platform object passed
# in at runtime.
add_library(platform_ax10 STATIC src/lib/platform/ax10/platform_ax10.c)
target_link_libraries(platform_ax10 PUBLIC unifi)

add_library(platform_sim STATIC src/lib/platform/sim/platform_sim.c)
target_link_libraries(platform_sim PUBLIC unifi)

# --- src/apps/ax10 : the agent executable ----------------------------------
if(UNIFI_BUILD_APP)
  add_executable(ax10 src/apps/ax10/main.c)
  target_link_libraries(ax10 PRIVATE platform_ax10 platform_sim unifi)
  set_target_properties(ax10 PROPERTIES LINK_FLAGS "-s")
endif()

# --- tests : host/sim, no hardware -----------------------------------------
if(UNIFI_BUILD_TESTS)
  enable_testing()
  foreach(t crypto syscfg plan hostapd inform agent_sim)
    add_executable(test_${t} tests/test_${t}.c)
    target_link_libraries(test_${t} PRIVATE platform_sim unifi)
    add_test(NAME ${t} COMMAND test_${t})
  endforeach()
endif()
