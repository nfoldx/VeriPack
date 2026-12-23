cmake_minimum_required(VERSION 3.16)
project(veripack_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(veripack INTERFACE)
target_include_directories(veripack INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_features(veripack INTERFACE cxx_std_20)
