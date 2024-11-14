cmake_minimum_required(VERSION 3.15)
project(Alcatraz-Deobfuscator)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_WARN_DEPRECATED OFF CACHE BOOL "" FORCE)

add_subdirectory(dependencies/argparse)
add_subdirectory(dependencies/loguru)
add_subdirectory(dependencies/Zydis)

add_executable(Alcatraz-Deobfuscator
    src/main.cpp
    src/alcatraz/alcatraz.cpp
    src/alcatraz/cfsolver.cpp
    src/alcatraz/mutation.cpp
    include/alcatraz/mutation.h)

target_include_directories(Alcatraz-Deobfuscator PRIVATE
    include
    dependencies/Zydis/include
    dependencies/argparse/include
    dependencies/loguru
)

target_link_libraries(Alcatraz-Deobfuscator PRIVATE
    Zydis
    loguru
)