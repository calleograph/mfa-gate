# Ядро VPN: OpenVPN 3 (MPL-2.0) с mbed TLS. Исходники скачиваются закреплёнными версиями с проверкой SHA-256.
cmake_minimum_required(VERSION 3.22)
project(mfagate_vpn C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
include(FetchContent)

set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(mbedtls URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2
    URL_HASH SHA256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b)
FetchContent_MakeAvailable(mbedtls)
# mbed TLS 3.6.3+ без имени узла обрывает рукопожатие, а OpenVPN имя узла не задаёт: сервер проверяется по своему CA из профиля, remote-cert-tls и verify-x509-name
target_compile_definitions(mbedtls PRIVATE MBEDTLS_SSL_CLI_ALLOW_WEAK_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME)

# Заголовочные библиотеки: SOURCE_SUBDIR без CMakeLists.txt — только скачать
FetchContent_Declare(openvpn3 URL https://github.com/OpenVPN/openvpn3/archive/refs/tags/release/3.11.9.tar.gz
    URL_HASH SHA256=18cff8ea50407d0c48aa4826d118ac6bd9a5a932bf21aff8874ecf769b395bbe SOURCE_SUBDIR none)
# заплатки asio — из поставки OpenVPN 3 (deps/asio/patches): через них сокет клиента исключается из туннеля
FetchContent_MakeAvailable(openvpn3)
FetchContent_Declare(asio URL https://github.com/chriskohlhoff/asio/archive/refs/tags/asio-1-24-0.tar.gz
    URL_HASH SHA256=cbcaaba0f66722787b1a7c33afe1befb3a012b5af3ad7da7ff0f6b8c9b7a8a5b SOURCE_SUBDIR none
    PATCH_COMMAND sh -c "cat '${openvpn3_SOURCE_DIR}'/deps/asio/patches/*.patch | patch -p1 -N")
FetchContent_Declare(lz4 URL https://github.com/lz4/lz4/releases/download/v1.10.0/lz4-1.10.0.tar.gz
    URL_HASH SHA256=537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b SOURCE_SUBDIR none)
FetchContent_MakeAvailable(asio lz4)

add_library(mfagate_vpn SHARED engine.cpp ${openvpn3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp ${lz4_SOURCE_DIR}/lib/lz4.c)
target_include_directories(mfagate_vpn PRIVATE ${openvpn3_SOURCE_DIR} ${openvpn3_SOURCE_DIR}/client ${asio_SOURCE_DIR}/asio/include ${lz4_SOURCE_DIR}/lib)
target_compile_definitions(mfagate_vpn PRIVATE USE_MBEDTLS USE_ASIO ASIO_STANDALONE HAVE_LZ4)
target_compile_options(mfagate_vpn PRIVATE -fvisibility=hidden -ffunction-sections -fdata-sections -Wno-deprecated-declarations)
target_link_options(mfagate_vpn PRIVATE -Wl,--gc-sections -Wl,-z,max-page-size=16384)
target_link_libraries(mfagate_vpn PRIVATE mbedtls mbedx509 mbedcrypto log)
