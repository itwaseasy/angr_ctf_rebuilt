cmake_minimum_required(VERSION 3.24)
project(angr_ctf_rebuilt C)

# Arch (x64|x86) and the -m32/-m64 flags come from the toolchain file.
if(NOT DEFINED ANGRCTF_ARCH)
  message(FATAL_ERROR "Set -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/x86_64-linux-gnu.cmake (or i686-...).")
endif()

set(ANGRCTF_SEED "default" CACHE STRING "Seed for deterministic challenge generation")
find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(GEN_DIR "${CMAKE_BINARY_DIR}/generated")
set(GENERATOR "${CMAKE_SOURCE_DIR}/generator/generate.py")
set(DIST_DIR "${CMAKE_SOURCE_DIR}/dist/${ANGRCTF_ARCH}")

# Stage 1: generate the sources and the manifest at configure time. Levels 15-17
# get their linker flags from the seed, so the manifest has to exist before the
# targets are defined.
file(GLOB _templates "${CMAKE_SOURCE_DIR}/generator/templates/*")
file(GLOB _randomizers "${CMAKE_SOURCE_DIR}/generator/randomizers/*.py")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  "${GENERATOR}" "${CMAKE_SOURCE_DIR}/generator/levels.py"
  ${_randomizers} ${_templates})

execute_process(
  COMMAND "${Python3_EXECUTABLE}" "${GENERATOR}"
          --arch "${ANGRCTF_ARCH}" --seed "${ANGRCTF_SEED}" --out "${GEN_DIR}"
  RESULT_VARIABLE _rc OUTPUT_VARIABLE _out ERROR_VARIABLE _err)
if(NOT _rc EQUAL 0)
  message(FATAL_ERROR "challenge generation failed:\n${_out}\n${_err}")
endif()
string(STRIP "${_out}" _out)
message(STATUS "angr_ctf: ${_out}")

# Stage 2: the manifest calls this once per level.
function(angrctf_add_level)
  cmake_parse_arguments(L "" "NAME;KIND" "SOURCES;LIB_SOURCES;CFLAGS;LDFLAGS" ${ARGN})

  if(L_KIND STREQUAL "exe")
    add_executable(${L_NAME} ${L_SOURCES})
    target_compile_options(${L_NAME} PRIVATE ${L_CFLAGS})
    target_link_options(${L_NAME} PRIVATE ${L_LDFLAGS})
    set_target_properties(${L_NAME} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${DIST_DIR}")

  elseif(L_KIND STREQUAL "shared")
    # Two artifacts: the .so that angr analyzes, and a harness exe linked against it,
    # so you can still run the challenge (`echo pw | binary`). The .so always gets
    # the same flags (PIC, no canary), and the harness gets the level's own
    # CFLAGS/LDFLAGS like any exe.
    add_library(${L_NAME}_lib SHARED ${L_LIB_SOURCES})
    set_target_properties(${L_NAME}_lib PROPERTIES
      OUTPUT_NAME "${L_NAME}"                 # gives lib${L_NAME}.so (CMake adds lib and .so)
      LIBRARY_OUTPUT_DIRECTORY "${DIST_DIR}")
    target_compile_options(${L_NAME}_lib PRIVATE -fpic -fno-stack-protector)

    add_executable(${L_NAME} ${L_SOURCES})
    target_compile_options(${L_NAME} PRIVATE ${L_CFLAGS})
    target_link_options(${L_NAME} PRIVATE ${L_LDFLAGS})
    target_link_libraries(${L_NAME} PRIVATE ${L_NAME}_lib)
    # $ORIGIN rpath: the exe finds its .so next to it in dist/<arch>/.
    set_target_properties(${L_NAME} PROPERTIES
      RUNTIME_OUTPUT_DIRECTORY "${DIST_DIR}"
      BUILD_RPATH "$ORIGIN")

  else()
    message(FATAL_ERROR "level ${L_NAME}: unsupported KIND '${L_KIND}'")
  endif()
endfunction()

include("${GEN_DIR}/manifest.cmake")
