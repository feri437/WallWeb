# WallWeb libwallwebovpn.so — OpenVPN3 core + JNI glue, all deps static.
# Driven by ../../tools-build-openvpn.sh (NDK toolchain + -DANDROID_ABI=...).
cmake_minimum_required(VERSION 3.22)
project(wallwebovpn CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(APP_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../..)
# Upstream checkouts live in third_party/ (gitignored); tools-build-openvpn.sh
# fetches them pinned and passes these explicitly.
set(OVPN3_DIR ${APP_DIR}/third_party/openvpn3 CACHE PATH "OpenVPN3 checkout")
set(DEPS_DIR ${APP_DIR}/third_party/openvpn-deps CACHE PATH "Pinned deps")

# --- static deps (built from pinned release tarballs by build.sh) ---
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(FMT_INSTALL OFF CACHE BOOL "" FORCE)
add_subdirectory(${DEPS_DIR}/fmt-11.0.2 fmt EXCLUDE_FROM_ALL)

set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
add_subdirectory(${DEPS_DIR}/mbedtls-3.6.2 mbedtls EXCLUDE_FROM_ALL)

# lz4: compile the single-file library directly (its CMake is optional).
add_library(lz4_static STATIC ${DEPS_DIR}/lz4-1.10.0/lib/lz4.c)
target_include_directories(lz4_static PUBLIC ${DEPS_DIR}/lz4-1.10.0/lib)

add_library(wallwebovpn SHARED
  wallweb_ovpn_jni.cpp
  ${OVPN3_DIR}/client/ovpncli.cpp
  ${OVPN3_DIR}/openvpn/crypto/data_epoch.cpp
)

target_include_directories(wallwebovpn PRIVATE
  ${OVPN3_DIR}
  ${DEPS_DIR}/asio-asio-1-30-2/asio/include
)

target_compile_definitions(wallwebovpn PRIVATE
  ASIO_STANDALONE
  USE_ASIO
  USE_TUN_BUILDER
  USE_MBEDTLS
  HAVE_LZ4
)

target_compile_options(wallwebovpn PRIVATE
  -O2 -fvisibility=hidden -ffunction-sections -fdata-sections
  -Wno-unused-parameter
)

target_link_libraries(wallwebovpn PRIVATE
  fmt::fmt
  mbedtls mbedx509 mbedcrypto
  lz4_static
  log
  dl
)

target_link_options(wallwebovpn PRIVATE
  -Wl,--gc-sections
  -Wl,--exclude-libs,ALL
  # 16 KB page-size alignment (Android 15+ devices)
  -Wl,-z,max-page-size=16384
)
