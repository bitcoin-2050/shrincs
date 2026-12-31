/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* After an example that was included below disk_steps.h: the calls that follow are those of the system. */
#ifdef _WIN32
#undef WriteFile
#undef FlushFileBuffers
#undef SetFileInformationByHandle
#undef LockFileEx
#undef Sleep
#undef _open_osfhandle
#undef _close
#else
#undef write
#undef fsync
#undef fcntl
#undef rename
#undef flock
#undef close
#endif
