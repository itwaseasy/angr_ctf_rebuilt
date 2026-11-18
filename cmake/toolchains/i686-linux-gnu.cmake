# Target: Linux i386 ELF, glibc, gcc -m32 (needs multilib; provided by the build image).
set(ANGRCTF_ARCH "x86" CACHE STRING "angr_ctf target arch key")
set(CMAKE_C_COMPILER gcc)
set(CMAKE_C_FLAGS_INIT "-m32")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-m32")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-m32")
