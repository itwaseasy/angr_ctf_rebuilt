# Target: Linux x86-64 ELF, glibc, gcc.
set(ANGRCTF_ARCH "x64" CACHE STRING "angr_ctf target arch key")
set(CMAKE_C_COMPILER gcc)
set(CMAKE_C_FLAGS_INIT "-m64")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-m64")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-m64")
