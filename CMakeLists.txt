cmake_minimum_required(VERSION 3.20)
project(ItsMine VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(im
    src/main.cpp
    src/console_io.cpp
    src/privileges.cpp
    src/path_utils.cpp
    src/acl_engine.cpp
)

target_include_directories(im PRIVATE src)

target_compile_definitions(im PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)

target_link_libraries(im PRIVATE
    advapi32
)

if(MSVC)
    # Static CRT (/MT) so im.exe is a single standalone binary with zero VC++ redist dependency.
    set_property(TARGET im PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

    target_compile_options(im PRIVATE
        /W4
        /WX
        /utf-8
        /permissive-
        /EHsc
    )

    target_link_options(im PRIVATE
        /SUBSYSTEM:CONSOLE
        /MANIFEST:EMBED
        /MANIFESTUAC:NO
        "/MANIFESTINPUT:${CMAKE_CURRENT_SOURCE_DIR}/app.manifest"
    )
endif()
