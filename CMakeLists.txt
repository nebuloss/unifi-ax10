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
option(UNIFI_SIM         "Build the simulation backend + --sim (host only; off for hardware)" ON)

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
  src/lib/unifi/collect.c
  src/lib/unifi/sysinfo.c
  src/lib/unifi/command.c
  src/lib/unifi/sshd.c
  src/lib/unifi/client.c
  src/lib/unifi/agent.c
)

# --- vendored crypto: BearSSL (constant-time AES-128 + GCM + MD5) -----------
# Upstream, unmodified subset in src/lib/unifi/bearssl/ (MIT). Built as its own
# lib with warnings off, since it is third-party code we do not lint.
file(GLOB UNIFI_BEARSSL_SRC ${CMAKE_SOURCE_DIR}/src/lib/unifi/bearssl/*.c)
add_library(bearssl STATIC ${UNIFI_BEARSSL_SRC})
target_include_directories(bearssl PUBLIC ${CMAKE_SOURCE_DIR}/src/lib/unifi/bearssl)
target_compile_options(bearssl PRIVATE -w)

# zlib stays the one external library (device ships 1.2.7, host its own),
# declared via zlib_min.h so no cross sysroot headers are needed. For a
# portable, dependency-free binary (e.g. a musl/Alpine box), link it static.
if(UNIFI_STATIC)
  set(CMAKE_FIND_LIBRARY_SUFFIXES .a)
  add_link_options(-static)
endif()
find_library(UNIFI_Z NAMES z libz.so.1)
if(NOT UNIFI_Z)
  message(FATAL_ERROR "libz not found (set CMAKE_LIBRARY_PATH or use cmake/arm-ax10.toolchain.cmake)")
endif()
target_link_libraries(unifi PUBLIC bearssl ${UNIFI_Z})

# --- src/lib/platform/* : HAL backends (one dir each) ----------------------
# The same agent runs against either; the choice is the platform object passed
# in at runtime.
add_library(platform_ax10 STATIC src/lib/platform/ax10/platform_ax10.c)
target_link_libraries(platform_ax10 PUBLIC unifi)

# The simulation backend is host-only: a hardware build excludes it so no sim
# code ships on the device (UNIFI_SIM is forced OFF by the cross toolchain).
if(UNIFI_SIM)
  add_library(platform_sim STATIC src/lib/platform/sim/platform_sim.c)
  target_link_libraries(platform_sim PUBLIC unifi)
endif()

# --- src/apps/ax10 : the agent executable ----------------------------------
if(UNIFI_BUILD_APP)
  add_executable(ax10 src/apps/ax10/main.c)
  if(UNIFI_SIM)
    target_link_libraries(ax10 PRIVATE platform_ax10 platform_sim unifi)
    target_compile_definitions(ax10 PRIVATE UNIFI_HAVE_SIM=1)
  else()
    target_link_libraries(ax10 PRIVATE platform_ax10 unifi)
  endif()
  set_target_properties(ax10 PROPERTIES LINK_FLAGS "-s")
endif()

# --- tests : host/sim, no hardware -----------------------------------------
if(UNIFI_BUILD_TESTS)
  enable_testing()
  # Pure-library tests need no platform backend.
  foreach(t crypto syscfg plan hostapd inform collect sysinfo)
    add_executable(test_${t} tests/test_${t}.c)
    target_link_libraries(test_${t} PRIVATE unifi)
    add_test(NAME ${t} COMMAND test_${t})
  endforeach()
  # The agent end-to-end test and the reconcile test drive the sim backend
  # (it records the mutating commands they assert on).
  if(UNIFI_SIM)
    add_executable(test_agent_sim tests/test_agent_sim.c)
    target_link_libraries(test_agent_sim PRIVATE platform_sim unifi)
    add_test(NAME agent_sim COMMAND test_agent_sim)

    add_executable(test_reconcile tests/test_reconcile.c)
    target_link_libraries(test_reconcile PRIVATE platform_sim unifi)
    add_test(NAME reconcile COMMAND test_reconcile)

    add_executable(test_heal tests/test_heal.c)
    target_link_libraries(test_heal PRIVATE platform_sim unifi)
    add_test(NAME heal COMMAND test_heal)

    add_executable(test_command tests/test_command.c)
    target_link_libraries(test_command PRIVATE platform_sim unifi)
    add_test(NAME command COMMAND test_command)

    add_executable(test_report_ip tests/test_report_ip.c)
    target_link_libraries(test_report_ip PRIVATE platform_sim unifi)
    add_test(NAME report_ip COMMAND test_report_ip)

    add_executable(test_reboot tests/test_reboot.c)
    target_link_libraries(test_reboot PRIVATE platform_sim unifi)
    add_test(NAME reboot COMMAND test_reboot)

    add_executable(test_sshd tests/test_sshd.c)
    target_link_libraries(test_sshd PRIVATE platform_sim unifi)
    add_test(NAME sshd COMMAND test_sshd)
  endif()
endif()
