cmake_minimum_required(VERSION 3.15)
project(EZFN-Deobfuscator)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_WARN_DEPRECATED OFF CACHE BOOL "" FORCE)

add_subdirectory(dependencies/argparse)
add_subdirectory(dependencies/loguru)
add_subdirectory(dependencies/Zydis)

add_executable(EZFN-Deobfuscator
    src/main.cpp
    src/alcatraz/alcatraz.cpp
    src/alcatraz/cfsolver.cpp
    src/alcatraz/mutation.cpp
    include/alcatraz/mutation.h)

target_include_directories(EZFN-Deobfuscator PRIVATE
    include
    dependencies/Zydis/include
    dependencies/argparse/include
    dependencies/loguru
)

target_link_libraries(EZFN-Deobfuscator PRIVATE
    Zydis
    loguru
)