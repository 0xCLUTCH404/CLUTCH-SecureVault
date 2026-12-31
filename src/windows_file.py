"""Windows-only regular-file reader. Keep the read handle locked against writes/deletion."""
import os


def open_readonly(path):
    # Imports are deferred so this module works on other platforms and PyInstaller
    # can still discover the standard-library Windows dependencies.
    import ctypes
    from ctypes import wintypes
    import msvcrt

    class FileInformation(ctypes.Structure):
        _fields_ = [
            ("attributes", wintypes.DWORD),
            ("created", wintypes.FILETIME),
            ("accessed", wintypes.FILETIME),
            ("modified", wintypes.FILETIME),
            ("volume", wintypes.DWORD),
            ("size_high", wintypes.DWORD),
            ("size_low", wintypes.DWORD),
            ("links", wintypes.DWORD),
            ("index_high", wintypes.DWORD),
            ("index_low", wintypes.DWORD),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    info = kernel.GetFileInformationByHandle
    info.argtypes = [wintypes.HANDLE, ctypes.POINTER(FileInformation)]
    info.restype = wintypes.BOOL
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    get_type = kernel.GetFileType
    get_type.argtypes = [wintypes.HANDLE]
    get_type.restype = wintypes.DWORD
    # GENERIC_READ, FILE_SHARE_READ (no write/delete), OPEN_EXISTING,
    # FILE_FLAG_OPEN_REPARSE_POINT (inspect rather than follow a leaf link).
    handle = create(os.fspath(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        data = FileInformation()
        if not info(handle, ctypes.byref(data)):
            raise ctypes.WinError(ctypes.get_last_error())
        if get_type(handle) != 1 or data.attributes & (0x10 | 0x400):
            raise ValueError("Expected a regular non-reparse disk file")
        if not (data.index_high or data.index_low):
            raise ValueError("File system did not supply a file identity")
        # Transfer ownership to the file descriptor; fdopen will close it.
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        close(handle)
        raise
    return fd
