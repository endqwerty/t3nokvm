cmake_minimum_required(VERSION 3.24)
project(nokvm-vhid LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT DEFINED KARABINER_VHID_INCLUDE)
  set(KARABINER_VHID_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/vendor/Karabiner-DriverKit-VirtualHIDDevice/include")
endif()

add_executable(nokvm-vhid src/main.cpp)
target_include_directories(nokvm-vhid PRIVATE
  "${KARABINER_VHID_INCLUDE}"
  "${CMAKE_CURRENT_SOURCE_DIR}/vendor/Karabiner-DriverKit-VirtualHIDDevice/src/Client/vendor/include"
)
target_link_libraries(nokvm-vhid PRIVATE
  "-framework CoreGraphics"
  "-framework CoreFoundation"
  "-framework IOKit"
)
