cmake_minimum_required(VERSION 3.14)

project(mitm LANGUAGES CXX)

include(GNUInstallDirs)

set(PROXY_RUNTIME_LIBRARY "${CMAKE_CURRENT_SOURCE_DIR}/libproxy.so")

if(EXISTS "${PROXY_RUNTIME_LIBRARY}")
  add_library(mitm SHARED IMPORTED GLOBAL)
  set_target_properties(mitm PROPERTIES IMPORTED_LOCATION "${PROXY_RUNTIME_LIBRARY}")
  install(FILES "${PROXY_RUNTIME_LIBRARY}" DESTINATION "${CMAKE_INSTALL_LIBDIR}" COMPONENT Runtime)
  set(mitm_bundled_libraries "${PROXY_RUNTIME_LIBRARY}" PARENT_SCOPE)
else()
  add_library(mitm INTERFACE)
  set(mitm_bundled_libraries "" PARENT_SCOPE)
  message(WARNING "mitm Linux runtime was not found at ${PROXY_RUNTIME_LIBRARY}")
endif()
