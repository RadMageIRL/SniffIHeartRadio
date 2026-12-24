cmake_minimum_required(VERSION 3.21)
project(SniffIHeartRadio VERSION 1.0.0 LANGUAGES CXX)
set(SNIFF_PRERELEASE "rc.3" CACHE STRING "Pre-release label, empty for a final build")
set(SNIFF_VERSION "${PROJECT_VERSION}")
if(SNIFF_PRERELEASE)
  string(APPEND SNIFF_VERSION "-${SNIFF_PRERELEASE}")
endif()
option(SNIFF_STATIC "Link libraries statically (single file executable)" ${WIN32})
option(SNIFF_TESTS "Build the tests" ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
configure_file(cmake/version.h.in generated/version.h @ONLY)

# The browser edition. Configure with emcmake; scripts/build_site.py does it.
if(EMSCRIPTEN)
  add_executable(sniff src/browser/browser.cpp src/web/requests.cpp src/core/result.cpp src/core/net.cpp src/core/tls.cpp
    src/core/parse.cpp src/core/audio.cpp src/core/protect.cpp src/core/diagnostics.cpp src/core/render.cpp src/core/cache.cpp src/core/files.cpp)
  target_include_directories(sniff PRIVATE include src/web ${CMAKE_BINARY_DIR}/generated)
  target_include_directories(sniff SYSTEM PRIVATE ${CMAKE_SOURCE_DIR})
  target_compile_options(sniff PRIVATE -Wall -Wextra -fexceptions -ffile-prefix-map=${CMAKE_SOURCE_DIR}=.)
  target_link_options(sniff PRIVATE -fexceptions -sASYNCIFY -sASYNCIFY_STACK_SIZE=65536 -sSTACK_SIZE=1MB -sALLOW_MEMORY_GROWTH
    -sMODULARIZE -sEXPORT_ES6 -sEXPORT_NAME=createSniff -sENVIRONMENT=web,worker,node -sFILESYSTEM=1
    -sEXPORTED_RUNTIME_METHODS=ccall,UTF8ToString,stringToNewUTF8 -sEXPORTED_FUNCTIONS=_malloc,_free --no-entry)
  return()
endif()

find_package(Threads REQUIRED)

# libcurl: pkg-config lists the private libraries a static link needs.
set(SNIFF_CURL_PREFIX "" CACHE PATH "Use the libcurl installed here, for example by scripts/build_curl_windows.sh")
if(NOT "${SNIFF_CURL_PREFIX}" STREQUAL "${SNIFF_CURL_PREFIX_USED}")  # forget the library found before
  get_cmake_property(cached CACHE_VARIABLES)
  foreach(v IN LISTS cached)
    if(v MATCHES "^(CURL_|pkgcfg_lib_CURL_|__pkg_config_)")
      unset(${v} CACHE)
    endif()
  endforeach()
  set(SNIFF_CURL_PREFIX_USED "${SNIFF_CURL_PREFIX}" CACHE INTERNAL "")
endif()
if(SNIFF_CURL_PREFIX)
  set(ENV{PKG_CONFIG_PATH} "${SNIFF_CURL_PREFIX}/lib/pkgconfig")
  # The program depends on the patch: it turns certificate downloads off and writes the line that names certificate
  # problems. A library built before the patch changed must not slip in under the same folder name.
  file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/third_party/curl/no-certificate-fetch.patch" patch_now)
  set(patch_built "none")
  if(EXISTS "${SNIFF_CURL_PREFIX}/sniff-patch.sha256")
    file(STRINGS "${SNIFF_CURL_PREFIX}/sniff-patch.sha256" patch_built LIMIT_COUNT 1)
  endif()
  if(NOT patch_built STREQUAL patch_now)
    message(FATAL_ERROR "The libcurl in ${SNIFF_CURL_PREFIX} was not built with the current third_party/curl/no-certificate-fetch.patch "
                        "(recorded: ${patch_built}). Build it again: sh scripts/build_curl_windows.sh \"${SNIFF_CURL_PREFIX}\"")
  endif()
endif()
find_package(PkgConfig REQUIRED)
pkg_check_modules(CURL REQUIRED libcurl>=7.85)
add_library(sniff_curl INTERFACE)
if(SNIFF_STATIC)
  target_include_directories(sniff_curl SYSTEM INTERFACE ${CURL_STATIC_INCLUDE_DIRS})
  target_compile_definitions(sniff_curl INTERFACE CURL_STATICLIB)
  target_link_options(sniff_curl INTERFACE -static ${CURL_STATIC_LDFLAGS_OTHER})
  target_link_directories(sniff_curl INTERFACE ${CURL_STATIC_LIBRARY_DIRS})
  target_link_libraries(sniff_curl INTERFACE -Wl,--start-group ${CURL_STATIC_LIBRARIES} -Wl,--end-group)
else()
  target_include_directories(sniff_curl SYSTEM INTERFACE ${CURL_INCLUDE_DIRS})
  target_link_directories(sniff_curl INTERFACE ${CURL_LIBRARY_DIRS})
  target_link_libraries(sniff_curl INTERFACE ${CURL_LIBRARIES})
endif()

add_compile_options(-Wall -Wextra -ffile-prefix-map=${CMAKE_SOURCE_DIR}=. -ffile-prefix-map=${CMAKE_BINARY_DIR}=build)
if(WIN32)
  add_compile_definitions(_WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN NOMINMAX)
  add_link_options(-Wl,--no-insert-timestamp)
endif()

add_library(sniffcore STATIC
  src/core/result.cpp src/core/net.cpp src/core/tls.cpp src/core/curl_transport.cpp src/core/parse.cpp src/core/audio.cpp src/core/protect.cpp
  src/core/files.cpp src/core/cache.cpp src/core/diagnostics.cpp src/core/render.cpp)
target_include_directories(sniffcore PUBLIC include ${CMAKE_BINARY_DIR}/generated)
target_include_directories(sniffcore SYSTEM PUBLIC ${CMAKE_SOURCE_DIR})  # json.hpp lives at the top level
target_link_libraries(sniffcore PUBLIC sniff_curl Threads::Threads)

# Web files are compiled into the executable.
set(WEB_FILES index.html app.js style.css icon.svg)
list(TRANSFORM WEB_FILES PREPEND ${CMAKE_SOURCE_DIR}/web/ OUTPUT_VARIABLE WEB_PATHS)
add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/generated/web_assets.cpp
  COMMAND ${CMAKE_COMMAND} -DOUT=${CMAKE_BINARY_DIR}/generated/web_assets.cpp "-DFILES=${WEB_PATHS}" -P ${CMAKE_SOURCE_DIR}/cmake/embed.cmake
  DEPENDS ${WEB_PATHS} cmake/embed.cmake VERBATIM)
add_library(sniffweb STATIC src/web/jobs.cpp src/web/requests.cpp src/web/server.cpp ${CMAKE_BINARY_DIR}/generated/web_assets.cpp)
target_include_directories(sniffweb PUBLIC src/web src/cli)
target_include_directories(sniffweb SYSTEM PUBLIC third_party/httplib)
target_link_libraries(sniffweb PUBLIC sniffcore)
if(WIN32)
  target_link_libraries(sniffweb PUBLIC ws2_32 crypt32)
endif()

add_executable(SniffIHeartRadio src/cli/main.cpp src/cli/legacy.cpp)
target_link_libraries(SniffIHeartRadio PRIVATE sniffweb)
if(WIN32)
  enable_language(RC)
  configure_file(cmake/app.rc.in generated/app.rc @ONLY)
  target_sources(SniffIHeartRadio PRIVATE ${CMAKE_BINARY_DIR}/generated/app.rc)
endif()
if(CMAKE_BUILD_TYPE STREQUAL "Release")
  target_link_options(SniffIHeartRadio PRIVATE -s)
endif()
install(TARGETS SniffIHeartRadio RUNTIME DESTINATION bin)

if(SNIFF_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
