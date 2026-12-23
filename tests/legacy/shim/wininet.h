// Fake WinINet used to build the ORIGINAL, unmodified programs against recorded
// fixtures. It shadows <wininet.h> through the include path, so the original
// sources compile without edits and produce repeatable baseline output.
#pragma once
#include <windows.h>

using HINTERNET = void*;
#define INTERNET_OPEN_TYPE_PRECONFIG 0
#define INTERNET_FLAG_RELOAD 0x80000000u
#define INTERNET_FLAG_NO_CACHE_WRITE 0x04000000u
#define INTERNET_FLAG_PRAGMA_NOCACHE 0x00000100u
#define INTERNET_FLAG_KEEP_CONNECTION 0x00400000u
#define INTERNET_FLAG_SECURE 0x00800000u
#define INTERNET_FLAG_NO_AUTO_REDIRECT 0x00200000u
#define INTERNET_OPTION_CONNECT_TIMEOUT 2
#define INTERNET_OPTION_SEND_TIMEOUT 5
#define INTERNET_OPTION_RECEIVE_TIMEOUT 6
#define INTERNET_OPTION_URL 34
#define HTTP_QUERY_CONTENT_TYPE 1
#define HTTP_QUERY_STATUS_CODE 19
#define HTTP_QUERY_LOCATION 33
#define HTTP_QUERY_CUSTOM 65535
#define HTTP_QUERY_FLAG_NUMBER 0x20000000

HINTERNET InternetOpenA(const char*, DWORD, const char*, const char*, DWORD);
HINTERNET InternetOpenUrlA(HINTERNET, const char*, const char*, DWORD, DWORD, DWORD_PTR);
BOOL InternetReadFile(HINTERNET, void*, DWORD, DWORD*);
BOOL InternetCloseHandle(HINTERNET);
BOOL InternetSetOptionA(HINTERNET, DWORD, void*, DWORD);
BOOL InternetQueryOptionA(HINTERNET, DWORD, void*, DWORD*);
BOOL HttpQueryInfoA(HINTERNET, DWORD, void*, DWORD*, DWORD*);

void shimSleep(DWORD ms);
#define Sleep(ms) shimSleep(ms)
#define GetTickCount() 1234u
